// Package pktio is the backend-neutral packet-I/O adapter: it turns a
// github.com/atoonk/packetio Device into the dataplane's Source/Sink (and the
// runner's pollSource), so one implementation carries every backend packetio
// supports.
//
// Where internal/afxdp drives packetio's AF_XDP backend through a port type of
// its own -- it has a zero-copy UMEM pool and NIC tuning that nothing else
// shares -- this package is the copy-mode path the other backends want:
// AF_PACKET today, mlx5 and DPDK when they are wired up. The rule that keeps
// it neutral is that it branches on CAPABILITIES, never on a backend name.
//
// One goroutine drives a Port, which is packetio's contract as well as the
// runner's: a worker owns its ports and nothing else touches their queues.
package pktio

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/txretry"
)

// Device is what a Port needs from a backend: packetio's Device, which every
// backend implements. Kept as an interface so this package never imports a
// specific backend -- the callers (runner) choose one and hand it over.
type Device interface {
	Capabilities() packetio.Capabilities
	NumTxQueues() int
	NumRxQueues() int
	TxQueue(i int) packetio.TxQueue
	RxQueue(i int) packetio.RxQueue
	Close() error
}

// pollFDer is the optional escape hatch for a combined idle wait: a receive
// queue that can name its file descriptor lets one worker park on every port
// it owns at once, plus the runner's wake eventfds. packetio's neutral Poll
// covers one queue only, which is not the shape a multi-port worker needs.
//
// A receive queue of a backend without it (mlx5, DPDK) has to be polled all the
// time: MustPoll below.
type pollFDer interface{ Fd() int }

// Port is one interface's traffic: a packetio Device driven as one queue pair.
// A device with several queues gets one Port per queue (NewPortOnQueue), which
// is how the multi-queue drivers give each worker a queue of its own.
//
// AF_PACKET receives on one queue only: its receive multi-queue would be a
// PACKET_FANOUT group, a different steering model from the one-socket-per-
// interface shape every config in this tree uses, and the config layer refuses
// queues > 1 on afpacket. It does open several TRANSMIT queues (one socket
// each), so that in a multi-interface topology every worker has its own; the
// Ports above the receive count are transmit-only, and Receives says which.
type Port struct {
	dev  Device
	txq  packetio.TxQueue
	rxq  packetio.RxQueue
	reg  packetio.Region
	fd   int // -1 when the backend cannot name one
	caps packetio.Capabilities
	// maxFrame is what the backend says it can actually deliver into one
	// frame, which is NOT the frame size: a backend that reserves headroom
	// reports the remainder. Read it rather than deriving it -- the two
	// happen to agree for the geometry used today, and a silent truncation
	// of large packets is what disagreeing would look like.
	maxFrame int
	// offRx/offTx are set when the backend carries segmentation offload, and
	// gso follows them: a super-frame may then cross this port whole instead
	// of being cut up in software first. See offload_linux.go.
	offRx packetio.OffloadReceiver
	offTx packetio.OffloadTransmitter
	// ownsDev is false for a Port that shares a device with its siblings (the
	// multi-queue shape): closing the device from one worker would pull the
	// rings out from under the others, so the opener closes it instead.
	ownsDev bool
	// MismatchSaid is set once the runner has logged this port's
	// copy_mismatch count, so the warning is said once a port and not once a
	// second (Runner.RxRingMismatch).
	MismatchSaid atomic.Bool
	// FailedSaid is the same for a queue that has failed (Runner.FailedQueues).
	FailedSaid atomic.Bool
	// gatherTx is set when the backend can transmit straight from caller
	// memory: a chain then goes out as segments aimed at pool bytes, no copy.
	// txSegs/txCnts are its per-batch scratch. See writeGather.
	gatherTx packetio.GatherTransmitter
	txSegs   [][]byte
	txCnts   []int
	// txBuild is the frame-filling callback writeIDs hands to SendFunc, bound
	// once per port; txPool and txRem are the batch it reads. A closure
	// written at the call site escapes (the queue is an interface), which was
	// one heap allocation per transmit call: 360 MB/s at 15 Mpps, and packets
	// dropped at every collection it caused. A port's transmit side has one
	// writer at a time (its worker, or the shared queue's lock), so plain
	// fields are enough.
	txBuild func(k int, frame []byte) int
	txPool  *dataplane.BufferPool
	txRem   []dataplane.BufferID
	// multiBuf is set when the receiving device lays a large packet across
	// several frames; rxSegs accumulates one packet's pieces.
	multiBuf bool
	rxSegs   [][]byte
	gso      bool
	offs     []packetio.Offload

	ifName string
	queue  int
	// Port is the logical dataplane port id; the opener assigns it, and the
	// graph's OutputIf is matched against it.
	Port uint16

	// Counters. Named to match internal/afpacket's so the runner's plumbing
	// and the CLI read the same things regardless of which backend is under
	// the interface.
	RxPackets  uint64
	RxBytes    uint64
	RxNoBuffer uint64
	Sweeps     uint64
	TxPackets  uint64
	TxBytes    uint64
	TxErrors   uint64
	TxDropped  uint64
	// TxRingFull counts frames a transmit ring refused on an attempt. The
	// port retries the remainder of a burst (internal/txretry), so most of
	// these went out on a later attempt; the ones that did not are also in
	// TxDropped. Nonzero is normal under bursts: ixgbe frees descriptors 32
	// at a time, so a ring that is full on one call has room on the next.
	TxRingFull uint64
	// TxRetry is what the retry policy did with those refusals: attempts per
	// burst, waits for the wire, and why a burst was given up (see
	// internal/txretry).
	TxRetry txretry.Stats
	// TxBadDescriptor counts packets refused before submission because their
	// offload descriptor would have been rejected by the backend. Nonzero
	// means the receive side built a descriptor the transmit side cannot use,
	// which is a bug here, not congestion.
	TxBadDescriptor uint64
	// TxOversize counts packets longer than a backend frame, dropped whole
	// rather than sent short; included in TxDropped. Never congestion: a
	// jumbo reached a port whose frames cannot hold it, which the egress MTU
	// check should have refused first.
	TxOversize uint64
	// RxOversize counts packets dropped whole because they cannot be carried:
	// larger than the backend will accept, or spanning several frames with no
	// GSO type to mark them as a chain. Nothing is ever delivered short: a
	// packet that does not fit is lost here and counted here, because a
	// clipped packet forwarded is worse than one dropped.
	RxOversize uint64
	// RxMalformed counts packets the backend described in a way this adapter
	// cannot build a buffer from (an empty segment run).
	RxMalformed uint64
	// RxSegmented/RxSegBytes count the super-frames and their bytes, apart
	// from ordinary frames. The scatter is paid per super-frame BYTE, so the
	// split says whether it is a cost on a few packets or on most of the
	// traffic -- and packets and bytes disagree sharply here.
	RxSegmented uint64
	RxSegBytes  uint64
	// RxHolds counts the sweeps that left this port's packets in its ring to
	// gather a batch (rxhold_linux.go). Zero on a port that is never held.
	RxHolds uint64
	// RxSocketErrors counts the waits that found the receive descriptor
	// reporting something other than data or a link gone down (a hung-up
	// socket, an error the backend does not know). Each one leaves the
	// descriptor out of the rest of that wait; see pollwait_linux.go.
	RxSocketErrors uint64

	// into is set when the driver copies packets into the graph's buffers itself,
	// see batch_linux.go. light: the next turn is an ordinary one, because the
	// last brought little, or the port has to see how its driver receives.
	into      packetio.BatchReceiver
	intoDescs [rxVector]packetio.Desc
	light     bool
	intoLeft  int // turns with into until the port has to look again
	trust     int // how many the last look was good for
	// from is set when the driver copies packets out of them, too.
	from      packetio.BatchTransmitter
	fromDescs [dataplane.MaxFrame]packetio.Desc
	// rxFailed and txFailed: the worker has noticed that this queue has failed for good
	// (see QueueErr), and does not use it again. Only the drivers that go the ordinary
	// way have such queues, so the segmentation offload path does not look.
	rxFailed, txFailed bool

	// shared is set for a port that has its packets in the graph's own memory.
	shared *sharedQueues

	hold rxHold
	// oneCall: the worker reads so many ports that each gets one call a turn.
	// For a port that copies.
	oneCall bool
	// workerPorts is how many ports the port's worker reads, itself included, and
	// besideCopying that one of them copies. For a port that does not: sharedTurn.
	workerPorts   int
	besideCopying bool
	// workerVector is how large the vectors of the port's worker are, as its set or
	// its own last turn saw them. See sendUnit.
	workerVector int
	last         bool // no other port is read after this one in this sweep; see ReadLast
	// sockEv answers for what poll reports on fd besides readable data; nil
	// when the backend has no such method.
	sockEv socketEventer

	extraFDs []int32
	// pfds and self are Wait's poll set, the receive descriptor then the
	// wake ones, and the port behind the first; rebuilt when a wake
	// descriptor is added.
	pfds []unix.PollFd
	self []*Port
}

var (
	_ dataplane.Source = (*Port)(nil)
	_ dataplane.Sink   = (*Port)(nil)
)

// NewPort adapts an open Device. The Device belongs to the Port from here on:
// Close closes it.
func NewPort(ifName string, dev Device) *Port {
	return newPort(ifName, dev, 0, true)
}

// NewPortOnQueue adapts ONE queue pair of a device that has several, for the
// multi-queue shape where each worker owns a queue and never touches another
// worker's. The device is shared, so no Port closes it: the caller closes it
// once, after every worker that drives one of its queues has stopped.
func NewPortOnQueue(ifName string, dev Device, q int) *Port {
	return newPort(ifName, dev, q, false)
}

func newPort(ifName string, dev Device, q int, owns bool) *Port {
	p := &Port{dev: dev, ifName: ifName, queue: q, caps: dev.Capabilities(), fd: -1, ownsDev: owns}
	p.maxFrame = p.caps.MaxFrameSize
	p.txq = dev.TxQueue(q)
	p.rxq = dev.RxQueue(q)
	if p.rxq != nil {
		p.reg = p.rxq.Region()
		if f, ok := p.rxq.(pollFDer); ok {
			p.fd = f.Fd()
		}
		p.sockEv, _ = p.rxq.(socketEventer)
	}
	// After the queues exist, not before: these are type assertions ON them.
	if p.caps.Offload && p.txq != nil {
		rx, rxOK := p.rxq.(packetio.OffloadReceiver)
		tx, txOK := p.txq.(packetio.OffloadTransmitter)
		// Both directions or neither: a port that could receive a super-frame
		// but not send one would hand the graph chains it must then segment
		// at egress anyway, which is the cost of both paths and the benefit
		// of neither. A port with NO receive queue is the exception -- a
		// worker that only transmits on this interface (its receive queues
		// belong to other workers) still has to carry a super-frame out
		// whole, because the interface as a whole is offload-capable and the
		// graph decides segmentation per interface, not per worker.
		if txOK && (rxOK || p.rxq == nil) {
			p.offRx, p.offTx, p.gso = rx, tx, true
			p.offs = make([]packetio.Offload, 0, dataplane.MaxFrame)
			p.multiBuf = p.caps.MultiBuffer
			p.rxSegs = make([][]byte, 0, dataplane.MaxFrame*2)
			// Gather transmit only where the backend SAYS it can, not merely
			// where the method exists: a backend whose device reads the memory
			// after the call returns has to register it first, and may carry
			// the method while declaring the capability false.
			if g, ok := p.txq.(packetio.GatherTransmitter); ok && p.caps.GatherTx {
				p.gatherTx = g
				p.txSegs = make([][]byte, 0, dataplane.MaxFrame*2)
				p.txCnts = make([]int, 0, dataplane.MaxFrame)
			}
		} else if p.caps.MultiBuffer {
			// A device that chains on receive without offload in both
			// directions would have its chains shredded into per-frame
			// "packets" by the plain receive path. Nothing here opens one;
			// say so rather than corrupt traffic quietly if something does.
			slog.Warn("pktio: backend chains packets across frames but does not "+
				"offer offload in both directions; multi-buffer receive is off",
				"interface", ifName, "backend", p.caps.Backend)
		}
	}
	if !p.gso {
		p.into, _ = p.rxq.(packetio.BatchReceiver)
		p.light = true
		p.from, _ = p.txq.(packetio.BatchTransmitter)
	}
	return p
}

// DisableGatherTx forces the copying transmit path even when the backend can
// transmit from caller memory -- the A/B measurement hook, nothing else.
func (p *Port) DisableGatherTx() { p.gatherTx = nil }

// GatherTxActive reports whether transmit goes straight from caller memory.
func (p *Port) GatherTxActive() bool { return p.gatherTx != nil }

// MultiBufReceive reports whether the device lays a large packet across
// several small frames on receive.
func (p *Port) MultiBufReceive() bool { return p.multiBuf }

// Name is the interface this port is bound to.
func (p *Port) Name() string { return p.ifName }

// Queue is the device queue index this port drives.
func (p *Port) Queue() int { return p.queue }

// Receives reports whether the port has a receive queue at all. A transmit-
// only port (the queues an interface opened above its receive count, for
// the workers that own no receive queue on it) answers false: nothing is
// swept from it and it raises no descriptor.
func (p *Port) Receives() bool { return p.rxq != nil || p.shared != nil && p.shared.rx != nil }

// Backend names the packetio backend underneath, for logs and diagnostics.
func (p *Port) Backend() string { return p.caps.Backend }

// Mix reports the receive split: ordinary packets and bytes, then segmented
// ones. The scatter cost follows the segmented BYTES, not the packet count.
func (p *Port) Mix() (pkts, bytes, segPkts, segBytes uint64) {
	return p.RxPackets, p.RxBytes, p.RxSegmented, p.RxSegBytes
}

// MaxFrame is the largest frame this port can carry, as the BACKEND reports
// it -- frame size less whatever headroom it reserves, not the frame size.
func (p *Port) MaxFrame() int { return p.maxFrame }

// Frames is how many frames the port's region maps: what its resident memory
// follows. Zero for a port with no region.
func (p *Port) Frames() int {
	if p.shared != nil {
		return p.shared.frames
	}
	if p.reg == nil {
		return 0
	}
	return p.reg.NumFrames()
}

// FD is the receive descriptor for a combined wait, or -1 when the backend
// cannot name one.
func (p *Port) FD() int { return p.fd }

// Blocking reports whether packet arrival raises a descriptor a worker can
// sleep on. False for a backend that has none (mlx5, DPDK), whose queue has
// to be polled through Pending.
func (p *Port) Blocking() bool { return p.caps.BlockingPoll && p.fd >= 0 }

// MustPoll reports whether this port receives and nothing wakes a sleeping
// worker when a packet arrives: the NIC drivers mlx5 and DPDK. Packets that
// come during a sleep fill the receive ring, and what does not fit is lost, so
// Wait does not sleep on such a port. Not the opposite of Blocking: a port
// that only transmits is neither.
func (p *Port) MustPoll() bool { return p.Receives() && !p.caps.BlockingPoll }

// IdlePolls reports whether Wait never sleeps.
func (p *Port) IdlePolls() bool { return p.MustPoll() }

// WaitFDs appends the descriptor a parked worker polls for this port's
// receive queue. It appends nothing when the backend has none (mlx5, DPDK):
// the caller then has to spin on Pending instead of sleeping.
func (p *Port) WaitFDs(dst []int32) []int32 {
	if p.fd < 0 {
		return dst
	}
	return append(dst, int32(p.fd))
}

// Pending reports whether the receive queue has work, without taking any.
// It is what a worker spins on for a backend with no descriptor to sleep on.
func (p *Port) Pending() bool {
	if p.shared != nil {
		return p.Receives() && !p.rxFailed // to know it takes a receive
	}
	if p.rxq == nil || p.rxFailed {
		return false
	}
	n, _ := p.rxq.Poll(0)
	return n > 0
}

// GSOEnabled reports whether this port can carry buffer chains out intact.
//
// The graph asks before it decides whether to segment in software, so a false
// answer here is not a missing optimisation -- it is every super-frame cut up
// on the CPU, which this tree measures at about three times the cost.
func (p *Port) GSOEnabled() bool { return p.gso }

// KernelDrops is what the kernel discarded before the ring, cumulative. The
// afpacket backend reads PACKET_STATISTICS, whose kernel counter is
// destructive on read, and accumulates it; other backends report their own.
func (p *Port) KernelDrops() uint64 {
	if p.rxq == nil {
		return 0
	}
	st, err := p.rxq.Stats()
	if err != nil {
		return 0
	}
	return st.Dropped
}

// BackendCounter reads one of the counters only this port's backend keeps
// (packetio's RxStats.Backend), and whether the backend keeps it at all.
func (p *Port) BackendCounter(name string) (uint64, bool) {
	if p.rxq == nil {
		return 0, false
	}
	st, err := p.rxq.Stats()
	if err != nil {
		return 0, false
	}
	v, ok := st.Backend[name]
	return v, ok
}

// QueueErr says how many of this port's queues have failed for good, and why.
// Only opening the port again brings it back. The worker leaves it alone once it has
// noticed, which with Receive can take askTurns turns; until then the queue gives nothing.
// A queue that was closed has not failed. Any goroutine may ask.
func (p *Port) QueueErr() (failed int, why error) {
	if p.shared != nil {
		return p.shared.queueErr()
	}
	var rx, tx error
	if p.rxq != nil {
		rx = p.rxq.Err()
	}
	if p.txq != nil {
		tx = p.txq.Err()
	}
	if errors.Is(rx, packetio.ErrQueueFailed) {
		failed, why = 1, fmt.Errorf("receive queue %d: %w", p.queue, forOperator{rx})
	}
	if errors.Is(tx, packetio.ErrQueueFailed) {
		failed++
		if why == nil {
			why = fmt.Errorf("transmit queue %d: %w", p.queue, forOperator{tx})
		}
	}
	return failed, why
}

// packetioAdvice ends packetio's error for a failed dpdk queue. It is for programs. The one
// for a driver that delivers packets in other memory does not have it, because opening the
// device again would not help.
const (
	packetioAdvice    = ". Close the device and open it again"
	packetioElsewhere = "other memory than the buffer it was given"
)

// forOperator is a failed queue's error without packetio's advice. What to do is in
// api.FailedQueueAdvice, and here only when that does not help.
type forOperator struct{ error }

func (e forOperator) Unwrap() error { return e.error }
func (e forOperator) Error() string {
	s := strings.TrimSuffix(e.error.Error(), packetioAdvice)
	if strings.Contains(s, packetioElsewhere) {
		s += ". A restart does not help: the driver would do the same again. Look at the devargs of the interface"
	}
	return s
}

// driverBurst is the most that ixgbe's vector receive returns in a call, however
// many packets wait.
const driverBurst = 32

// rxVector is how many packets a port that copies takes in its turn, with such a
// driver. On an X550 (64 bytes, one worker) at a fixed 1.78 GHz, 64 saved 22 of
// 413 cycles a packet without NAT and 31 of 795 with it. Receive is called at
// most once more, so there raising this alone does nothing for a driver that
// gives 32; ReceiveInto is asked for this many. A port that does not copy takes
// its share of the vector: see sharedTurn.
const rxVector = 64

// sharedTurn rounds down to whole calls with a mask.
var _ = [1]struct{}{}[driverBurst&(driverBurst-1)]

// moreCallPorts is up to how many ports a worker makes that second call, and up
// to how many share a vector by sharedTurn. With more of them the vector is
// large already, and it would hold fewer of them: a port with little traffic
// beside busy ones waited four times as long. Then each has one call.
const moreCallPorts = 4

// askTurns is how many turns apart a port with nothing to receive asks whether its queue
// has failed. It is a power of two.
const askTurns = 1024

// SharesWorker tells the port how many ports its worker reads, itself included.
// Called where such a set is built or changed; a port on its own needs no call.
func (p *Port) SharesWorker(ports int) {
	p.oneCall = ports > moreCallPorts
	p.workerPorts = max(ports, 1)
}

// SharesMemory reports whether the port has its packets in the graph's own memory.
func (p *Port) SharesMemory() bool { return p.shared != nil }

// BesideCopying tells the port whether its worker also reads a port that copies,
// of any kind. Called with SharesWorker.
func (p *Port) BesideCopying(yes bool) { p.besideCopying = yes }

// WorkerVector tells the port how large its worker's vectors are. A set of ports
// tells all that it sends by, also those it does not read: see sendUnit.
func (p *Port) WorkerVector(size int) { p.workerVector = size }

// sharedTurn is how many packets a port that shares the pool's memory takes in
// its turn, when its worker has vectors of this size and reads so many ports:
// its share of the vector, in whole calls to the driver, and never less than
// the rxVector it took before. What is paid once for a turn and once for a call
// into the driver is then paid for more packets: on an X550 (64 bytes, one
// worker, two ports at overload) 128 for each took 158 cycles a packet where 64
// took 166, and on a ConnectX-6 Lx (one port) 256 took 172 where 128 took 176
// and 64 took 193. So of a vector of 256 one port takes all and two take 128
// each, and of one of 128 a port on its own takes all. Everything else is as it
// was: 64 with three or four ports or a smaller vector, one call with more
// ports, and 64 beside a port that copies, which cannot take a share. A port
// takes what waits and no turn waits for packets.
//
// The first of two ports does not take the whole vector: that was no faster
// than 128 for each, and the other would wait a turn.
func sharedTurn(vector, ports int, besideCopying bool) int {
	if ports > moreCallPorts {
		return driverBurst
	}
	share := vector / max(ports, 1) &^ (driverBurst - 1)
	if besideCopying || share < rxVector {
		share = rxVector
	}
	return min(share, max(vector, driverBurst)) // a vector smaller than that has one call
}

// ReadLast tells the port, before its turn, that the worker reads no other after it in this
// sweep. Only one of more than moreCallPorts ports has a use for it.
func (p *Port) ReadLast() { p.last = true }

// readBatch copies up to max ready frames into pool buffers. No blocking.
func (p *Port) readBatch(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if p.gso {
		return p.readBatchOffload(dp, f, max)
	}
	p.Sweeps++
	last := p.last
	p.last = false // it was said for this turn
	if p.shared != nil {
		return p.readShared(f, max)
	}
	if p.rxq == nil || p.rxFailed {
		return 0
	}
	if p.into != nil && !p.light {
		return p.readInto(dp, f, max)
	}
	return p.readOrdinary(dp, f, max, last)
}

// readOrdinary is readBatch with Receive. last: see ReadLast.
func (p *Port) readOrdinary(dp *dataplane.Dataplane, f *dataplane.Frame, max int, last bool) int {
	asked, more := min(max, dataplane.MaxFrame-f.N), 0
	n, taken := p.readBurst(dp, f, max)
	// The graph costs less a packet with a larger vector, so ask once more
	// after a full burst. After exactly 32 packets, more may be waiting.
	// One of many ports asks only when it has to see how its driver receives, and when
	// no port behind it in this sweep needs the room.
	looks := last && p.into != nil && p.intoLeft == 0 && asked >= seesMore
	if taken == driverBurst && (looks || !p.oneCall) && p.mayTakeMore(dp, f) {
		var k int
		k, more = p.readBurst(dp, f, min(max, rxVector)-driverBurst)
		n += k
	}
	if p.into != nil {
		p.watch(asked, taken, more)
	}
	return n
}

// mayTakeMore reports whether a port may take more than one burst in its turn. Only
// when the pool has buffers for all that this vector can still take, or the frames
// would cost the next port its own. A port with a receive hold may have been left
// alone until a batch had gathered: it is read once.
func (p *Port) mayTakeMore(dp *dataplane.Dataplane, f *dataplane.Frame) bool {
	return p.hold.waiter == nil && dp.Pool.NumFree() >= dataplane.MaxFrame-f.N
}

// readBurst is one Receive of up to max frames: n are now in the vector, of
// taken that came out of the ring.
func (p *Port) readBurst(dp *dataplane.Dataplane, f *dataplane.Frame, max int) (n, taken int) {
	if room := dataplane.MaxFrame - f.N; max > room {
		max = room
	}
	if max <= 0 {
		return 0, 0
	}
	descs := p.rxq.Receive(max)
	if len(descs) == 0 {
		// Top the queue up before giving up. A backend whose NIC writes
		// straight into caller memory receives nothing until it has been
		// given somewhere to put it, so a receiver that only fills after a
		// successful Receive never gets a first one: empty, return, empty
		// again, forever. AF_PACKET hides this -- the kernel owns that ring
		// and fills it itself -- which is why it took a NIC to find it.
		p.fillRx()
		// A failed queue looks like a quiet one. An idle port comes here at every
		// turn, and with DPDK the question takes a lock, so it is asked now and then.
		if p.Sweeps%askTurns == 0 {
			p.rxFailed = errors.Is(p.rxq.Err(), packetio.ErrQueueFailed)
		}
		return 0, 0
	}
	// One buffer for each frame, taken in one go. The pool may have fewer. ids
	// is the frame's own array, so a buffer is already in place; it becomes the
	// graph's when f.N moves past it. n is both the packets kept and the next
	// unused buffer.
	pool := dp.Pool
	ids := f.Buffers[f.N : f.N+len(descs)]
	have := pool.AllocN(ids)
	// What Region.Frame gives for a descriptor, without a call per packet
	// through the interface. Do not keep this slice: the memory is unmapped when
	// the device closes.
	mem := p.reg.Bytes()
	bytes := uint64(0)
	for i := range descs {
		if n == have {
			// The frames are already out of the ring; there is nowhere to put
			// them, so they are lost. Counted apart from truncation because
			// the fix is a bigger pool, not a bigger MTU.
			p.RxNoBuffer += uint64(len(descs) - i)
			break
		}
		var src []byte // stays empty for a descriptor that names nothing in the region
		if at, end := descs[i].Addr, descs[i].Addr+uint64(descs[i].Len); at < uint64(len(mem)) && end <= uint64(len(mem)) {
			src = mem[at:end:end]
		}
		// Deposit at Headroom: ip4-rewrite may prepend a longer L2 header.
		// Frames arrive as they came off the wire -- VLAN tags are the
		// graph's business (ethernet-input demuxes subinterfaces).
		id := ids[n]
		buf := pool.Arrival(id)
		if len(src) > len(buf) {
			// Dropped whole, never delivered short: a clipped packet is one
			// whose IP length promises bytes that are not there, and every
			// node past this one would forward it as if they were. Its buffer
			// goes to the next frame.
			p.RxOversize++
			continue
		}
		copy(buf, src)
		pool.Meta(id).Reset(dataplane.Headroom, uint16(len(src)), p.Port)
		bytes += uint64(len(src))
		n++
	}
	for have > n { // unused, back in the order they were in
		have--
		pool.Free(ids[have])
	}
	f.N += n
	p.RxBytes += bytes
	// Every descriptor goes home, including any the pool could not take:
	// they belong to the receive pool, and holding one back leaks a frame.
	p.rxq.Recycle(descs)
	p.fillRx()
	p.RxPackets += uint64(n)
	return n, len(descs)
}

// fillRx hands the receive queue every free buffer it will take. Cheap and
// idempotent: a backend that fills its own ring reports no free slots.
//
// Fill is called even when the queue says it has room for nothing, which looks
// like a wasted call and is not. On DPDK the frames the driver hands back go
// into a ring of their own, and Fill is what moves them from there into the
// pool; skipping it when the pool reads as empty is therefore self-sustaining
// starvation -- no frames, so no Fill, so the frames never come back. It cost
// a rig afternoon: an mlx5 port under DPDK took its 2,048 frames at open,
// returned them, received not one packet, and counted every offered frame as
// imissed while every queue counter sat at zero. The other backends make
// Fill(0) a no-op (AF_XDP additionally pokes a parked driver, which is what
// its own fill ring wants anyway).
func (p *Port) fillRx() {
	if p.rxq == nil {
		return
	}
	p.rxq.Fill(p.rxq.NumFreeFillSlots())
}

// Read implements dataplane.Source: sweep, and park briefly only when idle.
func (p *Port) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if n := p.readBatch(dp, f, max); n > 0 {
		return n
	}
	if !p.Wait(p.WaitTimeout()) {
		return 0
	}
	return p.readBatch(dp, f, max)
}

// writeIDs copies a run of pool buffers into the backend's frames and sends
// them as one batch. The buffers return to the pool either way.
func (p *Port) writeIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	if len(ids) == 0 {
		return
	}
	if p.gso {
		p.writeIDsOffload(dp, ids)
		return
	}
	if p.shared != nil {
		p.writeShared(ids, false)
		return
	}
	pool := dp.Pool
	if p.txFailed {
		p.TxDropped += uint64(len(ids))
		pool.FreeChainN(ids)
		return
	}
	// A GSO super-frame chain cannot go out of a port that has no offload
	// path: drop it whole rather than put half a packet on the wire. The
	// graph software-segments at any chain-incapable egress, so this is a
	// backstop, not the normal route.
	//
	// A packet longer than a backend frame goes the same way: SendFunc's copy
	// would send the head, and the wire would carry a packet whose IP length
	// promises bytes that were cut off. The pool is sized from the biggest
	// MTU in the config and this frame from this port's, so the two can
	// differ; the graph's MTU check keeps this unreachable, and TxOversize
	// says when it was not.
	maxLen := uint16(p.maxFrame)
	if maxLen == 0 { // no limit
		maxLen = math.MaxUint16
	}
	from := p.from
	if len(ids) > len(p.fromDescs) {
		from = nil // more than a vector: there are no descriptors for all of them
	}
	var w int
	var bytes uint64
	if from != nil {
		w, bytes = leaving(ids, p.fromDescs[:], pool.Metas(), pool.Stride(), maxLen)
	} else {
		w, bytes = pool.PlainRun(ids, maxLen)
	}
	for _, id := range ids[w:] { // nearly always none
		m := pool.Meta(id)
		if m.GSOType != 0 {
			p.TxDropped++
			pool.FreeChain(id)
			continue
		}
		if m.Length > maxLen {
			p.TxOversize++
			p.TxDropped++
			pool.Free(id)
			continue
		}
		ids[w] = id
		if from != nil {
			p.fromDescs[w] = departure(id, m, pool.Stride())
		}
		w++
		bytes += uint64(m.Length)
	}
	ids = ids[:w]
	if len(ids) == 0 {
		return
	}
	// SendFunc is the whole transmit cycle: it completes finished frames, allocates,
	// lets us fill in place, transmits, and returns anything the ring would not take to
	// its own pool. TransmitFrom is the same, but does the copy itself, from where
	// fromDescs says the packets are. A short send is retried for the
	// remainder (internal/txretry): the ring being full on one call is not the
	// packet's fault. What is still unsent after the last attempt is dropped
	// and counted.
	if from == nil {
		if p.txBuild == nil {
			p.txBuild = p.buildFrame
		}
		p.txPool = pool
	}
	sent := 0
	for b := txretry.Begin(&p.TxRetry); b.Next(p.txq, len(ids)-sent); {
		rem := ids[sent:]
		var n int
		var err error
		if from != nil {
			n, err = from.TransmitFrom(pool.Arena(), p.fromDescs[sent:len(ids)])
		} else {
			p.txRem = rem
			n, err = p.txq.SendFunc(len(rem), p.txBuild)
		}
		if n == 0 && err == nil {
			// Not every backend's SendFunc says that its queue has failed.
			// Waiting for such a queue would only hold up the other ports.
			err = p.txq.Err()
		}
		if err != nil {
			// The reachable error is a queue that is closed or has failed: what
			// is still in ids fits a frame. Only a packet of no bytes, which the
			// graph does not make, ends the batch with an error here too, from
			// TransmitFrom; SendFunc ends it without one. Counted so a dead
			// port is distinguishable from ordinary congestion; the packets
			// themselves are in TxDropped below.
			p.TxErrors++
			p.txFailed = errors.Is(err, packetio.ErrQueueFailed)
		}
		if n < len(rem) {
			p.TxRingFull += uint64(len(rem) - n)
		}
		sent += n
		b.Took(n, err)
	}
	// Bytes are counted for what went out, not for what was built: a retried
	// frame is copied again, and a dropped one was never on the wire.
	for _, id := range ids[sent:] { // nearly always none
		bytes -= uint64(pool.Meta(id).Length)
	}
	p.TxBytes += bytes
	p.TxPackets += uint64(sent)
	p.TxDropped += uint64(len(ids) - sent)
	p.txRem = nil // the ids belong to the caller's frame, not to the port
	pool.FreeN(ids)
}

// buildFrame copies packet k of the batch in hand into a backend frame. It is
// SendFunc's callback (see Port.txBuild).
func (p *Port) buildFrame(k int, frame []byte) int {
	id := p.txRem[k]
	return copy(frame, p.txPool.Bytes(id, p.txPool.Meta(id)))
}

// Write implements dataplane.Sink for the single-port case.
func (p *Port) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	p.writeIDs(dp, f.Buffers[:f.N])
}

// WritePlain implements dataplane.PlainSink.
func (p *Port) WritePlain(dp *dataplane.Dataplane, _ uint16, ids []dataplane.BufferID) {
	if p.shared != nil {
		p.writeShared(ids, true)
		return
	}
	p.writeIDs(dp, ids)
}

// Close releases the device, unless the device is shared with sibling ports on
// its other queues -- then the opener closes it once, after every worker has
// stopped.
func (p *Port) Close() error {
	var first error
	if !p.ownsDev {
		p.dev = nil
		return nil
	}
	if p.dev != nil {
		if err := p.dev.Close(); err != nil && first == nil {
			first = err
		}
		p.dev = nil
	}
	return first
}

// --- pollSource on a single Port -------------------------------------------

// Sweep is one non-blocking read.
func (p *Port) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return p.readBatch(dp, f, max)
}

// WaitTimeout is the idle wait cap.
func (p *Port) WaitTimeout() time.Duration { return DefaultPollTimeout }

// AddWaitFD includes a descriptor in the idle wait set. Idempotent; called on
// the worker goroutine, never concurrently with Wait.
func (p *Port) AddWaitFD(fd int) {
	for _, f := range p.extraFDs {
		if f == int32(fd) {
			return
		}
	}
	p.extraFDs = append(p.extraFDs, int32(fd))
}

// Wait parks until the port or a wake FD is readable, or the timeout passes.
// It does not wait for a port that must be polled: the worker goes round its
// loop, which serves its mailbox and sweeps the queue again.
func (p *Port) Wait(d time.Duration) bool {
	if p.MustPoll() {
		return false
	}
	if p.fd < 0 {
		return waitFDs(p.extraFDs, p.rxq, d)
	}
	if len(p.pfds) != 1+len(p.extraFDs) {
		p.pfds = append(p.pfds[:0], unix.PollFd{Fd: int32(p.fd), Events: unix.POLLIN})
		for _, fd := range p.extraFDs {
			p.pfds = append(p.pfds, unix.PollFd{Fd: fd, Events: unix.POLLIN})
		}
		p.self = []*Port{p}
	}
	return PollPorts(p.pfds, p.self, MsRound(d))
}
