package afxdp

import (
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// MultiPort bundles AF_XDP Ports into one dataplane Source/Sink, mirroring
// the afpacket/afpacketmmap MultiPorts: non-blocking round-robin RX sweep
// (ring reads only), a short blocking poll on one port when everything is
// idle, and per-OutputIf TX runs.
type MultiPort struct {
	// Ports is the TX set, indexed by dataplane port: Write dispatches a
	// frame's OutputIf into Ports[OutputIf]. Every port is reachable.
	Ports []*Port
	// RX is the set this MultiPort SWEEPS -- the queues whose RX and fill
	// rings this worker alone consumes. NewMultiPort sets RX = Ports (one
	// worker, every queue of every port). A worker that owns only some of the
	// queues it can transmit on gets a narrower RX via NewMultiPortRxTx.
	//
	// The split is between receive placement and transmit placement: an RX queue
	// has one owner, a TX queue has a set of users. Keeping them as two fields
	// is what lets a future shape share a TX port between workers (behind a
	// per-port lock) without any worker ever sharing an RX ring.
	RX []*Port

	rr    int
	Drops uint64 // packets whose OutputIf named no port

	// PollTimeout caps the idle wait; it is the latency floor for work that
	// arrives via a wake FD (tunnel queues) when the rings are idle.
	PollTimeout time.Duration

	// extraFDs are non-port descriptors included in the idle wait (AddWaitFD):
	// a userspace tunnel queue's eventfd wakes the worker the instant it has
	// work. Before this existed the idle path parked BLIND on one XSK ring for
	// 50 ms, so tunnel bursts waited out the park: 100-200 ms idle tunnel RTT
	// and burst-overflowed inbound queues under load.
	extraFDs []int32
	pfds     []unix.PollFd
}

// DefaultPollTimeout for the idle wait: it bounds locally-originated TX
// latency (ARP, ping) when no wake FD fires. 5ms, coarser than afpacket's 1ms
// because unix.Poll rounds to whole milliseconds and the XSK rings are also
// serviced by the need-wakeup path; anything latency-critical arrives via a
// wake FD anyway.
const DefaultPollTimeout = 5 * time.Millisecond

var (
	_ dataplane.Source = (*MultiPort)(nil)
	_ dataplane.Sink   = (*MultiPort)(nil)
)

// NewMultiPort assembles ports; each Port's logical id is its index, and the
// worker sweeps every one of them.
func NewMultiPort(ports ...*Port) *MultiPort {
	return NewMultiPortSets(PortSets{TX: ports, RX: ports})
}

// PortSets names a worker's two port sets. A struct rather than two []*Port
// parameters because they have the same type: a swapped call would compile,
// and would only start misbehaving once RX and TX genuinely differ -- which is
// exactly the case the split exists for.
type PortSets struct {
	// TX is indexed by dataplane port; each Port's logical id becomes its index.
	TX []*Port
	// RX is the subset this worker sweeps.
	RX []*Port
}

// NewMultiPortSets assembles a worker's port set with its RX ownership stated
// separately from its TX reach. Today every caller passes the same queue set
// for both -- worker k owns queue k of each interface -- so the distinction is
// a seam, not a behaviour.
func NewMultiPortSets(s PortSets) *MultiPort {
	mp := &MultiPort{Ports: s.TX, RX: s.RX}
	for i, p := range s.TX {
		p.Port = uint16(i)
	}
	return mp
}

// Read implements dataplane.Source across all ports.
func (mp *MultiPort) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if n := mp.sweep(dp, f, max); n > 0 {
		return n
	}
	if !mp.Wait(mp.WaitTimeout()) {
		return 0
	}
	return mp.sweep(dp, f, max)
}

// --- pollSource: a combined idle wait over every XSK ring plus any wake FDs.

// Sweep is the non-blocking ring read across all ports.
func (mp *MultiPort) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return mp.sweep(dp, f, max)
}

// WaitTimeout returns the idle wait cap.
func (mp *MultiPort) WaitTimeout() time.Duration {
	if mp.PollTimeout > 0 {
		return mp.PollTimeout
	}
	return DefaultPollTimeout
}

// AddWaitFD includes a descriptor in the idle wait set. Idempotent, like the
// afpacket implementation: re-registering a device must not duplicate wakeups.
// Called on the worker goroutine (via the runner mailbox), never concurrently
// with Wait.
func (mp *MultiPort) AddWaitFD(fd int) {
	for _, f := range mp.extraFDs {
		if f == int32(fd) {
			return
		}
	}
	mp.extraFDs = append(mp.extraFDs, int32(fd))
	mp.pfds = nil // rebuild lazily
}

// Wait parks until any ring or wake FD is readable, or the timeout passes.
// Reports whether it was woken (vs timed out).
//
// Unlike the single Port's Wait, this one still hand-rolls poll(2): the
// library's PollWith covers ONE socket plus extras, and this path waits on N
// sockets at once. The hand-rolled poll's fd-reuse hazard is not reachable
// here in practice — ports are only closed by the runner after its workers
// have stopped, never concurrently with a parked Wait.
func (mp *MultiPort) Wait(d time.Duration) bool {
	if mp.pfds == nil {
		// Wait on the RX set: a port this worker only transmits to has nothing
		// to wake it for.
		mp.pfds = make([]unix.PollFd, 0, len(mp.RX)+len(mp.extraFDs))
		for _, p := range mp.RX {
			mp.pfds = append(mp.pfds, unix.PollFd{Fd: int32(p.FD()), Events: unix.POLLIN})
		}
		for _, fd := range mp.extraFDs {
			mp.pfds = append(mp.pfds, unix.PollFd{Fd: fd, Events: unix.POLLIN})
		}
	}
	for i := range mp.pfds {
		mp.pfds[i].Revents = 0
	}
	ms := int(d / time.Millisecond)
	if ms <= 0 {
		ms = 1
	}
	n, err := unix.Poll(mp.pfds, ms)
	for err == unix.EINTR {
		n, err = unix.Poll(mp.pfds, ms)
	}
	return err == nil && n > 0
}

func (mp *MultiPort) sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	total := 0
	np := len(mp.RX) // RX ownership, not TX reach: only the queues this worker owns
	for i := 0; i < np && total < max; i++ {
		total += mp.RX[(mp.rr+i)%np].readBatch(dp, f, max-total)
	}
	mp.rr++
	return total
}

// --- pollSource on a single Port -------------------------------------------
//
// In multi-queue mode each worker owns one Port directly, with no MultiPort
// around it, so the Port itself must offer the split sweep/wait the runner's
// tunnel ingress needs. Same contract as the MultiPort implementation above;
// without this, a tailscale interface on a multi-queue setup would fall back
// to Port.Read's blind 100ms park.

// Sweep is one non-blocking ring read.
func (p *Port) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return p.readBatch(dp, f, max)
}

// WaitTimeout returns the idle wait cap.
func (p *Port) WaitTimeout() time.Duration { return DefaultPollTimeout }

// AddWaitFD includes a descriptor in the idle wait set. Idempotent; worker
// goroutine only (via the runner mailbox), never concurrent with Wait.
func (p *Port) AddWaitFD(fd int) {
	for _, f := range p.extraFDs {
		if f == int32(fd) {
			return
		}
	}
	p.extraFDs = append(p.extraFDs, int32(fd))
}

// Wait parks until the ring or any wake FD is readable, or the timeout
// passes. Reports whether it was woken (vs timed out). Delegates to the
// library's PollWith rather than hand-rolling poll(2) over FD(): PollWith
// refcounts the socket fd (a concurrent Close cannot recycle it mid-poll) and
// includes Close's wake descriptor (a closing port wakes the worker instead
// of leaving it parked for the full timeout). One semantic difference from a
// raw poll: with an EMPTY fill ring PollWith reports woken immediately (the
// kernel cannot deliver without fill descriptors), so a fully-drained UMEM
// pool re-sweeps instead of parking; the sweep's housekeeping refills, so
// the window is one iteration, not a spin.
func (p *Port) Wait(d time.Duration) bool {
	if d <= 0 {
		d = time.Millisecond
	}
	woken, err := p.sock.PollWith(p.extraFDs, d)
	return err == nil && woken
}

// Write implements dataplane.Sink: per-OutputIf runs, one TX burst per run.
func (mp *MultiPort) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	pool := dp.Pool
	i := 0
	for i < f.N {
		port := pool.Meta(f.Buffers[i]).OutputIf
		j := i + 1
		for j < f.N && pool.Meta(f.Buffers[j]).OutputIf == port {
			j++
		}
		if int(port) < len(mp.Ports) {
			mp.Ports[port].writeIDs(dp, f.Buffers[i:j])
		} else { // misconfigured adjacency or hot-removed port: count and free
			mp.Drops += uint64(j - i)
			// FreeChainN, not FreeN: a GSO super-frame dropped here would
			// otherwise leak its tails and put a head with a live link back on
			// the free list, which a later recycle would transmit.
			pool.FreeChainN(f.Buffers[i:j])
		}
		i = j
	}
}

// Close closes every port.
func (mp *MultiPort) Close() error {
	var first error
	for _, p := range mp.Ports {
		if err := p.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Stats sums per-port counters.
func (mp *MultiPort) Stats() (rxPkts, txPkts, rxBytes, txBytes uint64) {
	for _, p := range mp.Ports {
		rxPkts += p.RxPackets
		txPkts += p.TxPackets
		rxBytes += p.RxBytes
		txBytes += p.TxBytes
	}
	return
}
