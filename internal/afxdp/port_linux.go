// Package afxdp is the AF_XDP backend: kernel-bypass I/O via XSK sockets,
// driven through github.com/atoonk/packetio's afxdp backend (which wraps
// github.com/atoonk/go-afxdp). RX descriptors and TX slots live in
// mmap'd rings shared with the driver; the only steady-state syscalls are
// one poll(2) when idle and one sendto(2) kick per TX burst — and with a
// native zero-copy driver (ixgbe, ena) packets never become skbs at all,
// which is precisely the cost that owned 80%+ of every AF_PACKET profile
// (see docs/RESULTS-THREEWAY.md).
//
// The datapath verbs (Receive/Recycle/Transmit/SendFunc/Alloc/Complete and
// the frame Region) go through packetio's backend-neutral TxQueue/RxQueue
// interfaces, so this package exercises the same contract a future mlx5 or
// DPDK port would. The fleet is still opened HERE with go-afxdp options
// (packetio's afxdp.Open would force need-wakeup on, breaking the
// TERAPLANE_AFXDP_NEED_WAKEUP A/B knob) and wrapped via pktafxdp.NewDevice.
// A few things the neutral API cannot express stay on the raw socket, each
// marked "escape hatch" where used: PollWith (the worker wake-eventfd
// contract), the disaggregated kernel XSK stats, the env-gated fill-ring
// wakeup, and the /debug/afxdp introspection counters.
//
// v1 is copy-mode at the pool boundary, mirroring the other backends: Read
// copies RX UMEM frames into dataplane pool buffers, Write copies pool
// buffers into TX UMEM frames. This is forced by more than convenience:
// go-afxdp keeps disjoint per-socket RX/TX frame pools (its 1RX+1TX
// lock-free guarantee), and a router forwards between *ports* — different
// sockets, different UMEMs — so a byte copy per direction is inherent to
// the design until UMEM sharing exists. docs/DESIGN-AFXDP.md discusses the
// measured cost and the v2 options.
//
// One Port = one (interface, queue 0) socket. Multi-queue fan-out is the
// planned multi-worker step: one Dataplane instance per queue via Fleet.
//
// Requires root. Works on veth via generic/SKB mode (correctness tests
// only — see the design doc for why veth numbers are not representative).
package afxdp

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/txretry"
	"net/http"
	"os"
	"sync"
	"time"

	xdp "github.com/atoonk/go-afxdp"
	"github.com/atoonk/packetio"
	pktafxdp "github.com/atoonk/packetio/afxdp"
	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// portReg tracks every open Port for /debug/afxdp. The counters this dumps
// (RxKicks, need-wakeup state, the library's fill/kick stats) exist nowhere
// else: teractl's counters are dataplane-level, and the round-72 A/B ended
// with its deciding diagnostic unread because there was no way to read it.
var portReg struct {
	sync.Mutex
	ports []*Port
}

func regPort(p *Port) {
	portReg.Lock()
	portReg.ports = append(portReg.ports, p)
	portReg.Unlock()
}

// unregPort drops a closed port so the registry (and /debug/afxdp) do not
// accumulate dead ports across daemon config commits, which rebuild the runner.
func unregPort(p *Port) {
	portReg.Lock()
	for i, x := range portReg.ports {
		if x == p {
			portReg.ports = append(portReg.ports[:i], portReg.ports[i+1:]...)
			break
		}
	}
	portReg.Unlock()
}

func init() {
	// teraplane's -debug-addr serves http.DefaultServeMux (that is how pprof is
	// exposed); this rides the same server.
	http.HandleFunc("/debug/afxdp", func(w http.ResponseWriter, _ *http.Request) {
		portReg.Lock()
		ports := append([]*Port(nil), portReg.ports...)
		portReg.Unlock()
		for _, p := range ports {
			s, _ := p.sock.Stats()
			fmt.Fprintf(w, "%s q%-2d sweeps=%d rx=%d rxkicks=%d rxnobuf=%d needwake_rx=%v txkicks=%d txkicks_supp=%d polls=%d fill_empty=%d ring_full=%d tx=%d txdrop=%d\n",
				p.ifName, p.queue, p.Sweeps, p.RxPackets, p.RxKicks, p.RxNoBuffer,
				p.sock.NeedsWakeupRx(), s.Kicks, s.KicksSuppressed, s.Polls,
				s.KernelStats.Rx_fill_ring_empty_descs, s.KernelStats.Rx_ring_full,
				p.TxPackets, p.TxDropped)
			fmt.Fprintf(w, "%s q%-2d cons=%d\n", p.ifName, p.queue, s.Transmitted)
			fmt.Fprintf(w, "%s q%-2d txinval=%d rxinval=%d\n", p.ifName, p.queue,
				s.KernelStats.Tx_invalid_descs, s.KernelStats.Rx_invalid_descs)
			avg := uint64(0)
			if p.WriteCalls > 0 {
				avg = p.WriteIDsIn / p.WriteCalls
			}
			fmt.Fprintf(w, "%s q%-2d wcalls=%d idsin=%d batchavg=%d\n",
				p.ifName, p.queue, p.WriteCalls, p.WriteIDsIn, avg)
			fmt.Fprintf(w, "%s q%-2d sendreq=%d sendgot=%d submitted=%d ringfull=%d inflighthw=%d needwake_tx=%v completed=%d\n",
				p.ifName, p.queue, s.SendReq, s.SendGot, s.Submitted, s.RingFull,
				s.InflightHW, p.sock.NeedsWakeupTx(), s.Completed)
			// In-place pool occupancy. poolfree is the Alloc credit the graph
			// has for packets it ORIGINATES (tunnel ciphertext, ICMP, ARP):
			// it is capped at zcAllocReserve and refilled once per Read from
			// the socket's tx region, so a poolfree pinned at 0 with txfree
			// also low is the signature of originated traffic starving. The
			// three tripwires must all read 0.
			if p.zcPool != nil {
				fmt.Fprintf(w, "%s q%-2d poolfree=%d/%d txfree=%d rxfree=%d completedq=%d dupdesc=%d badoff=%d recyc_txregion=%d\n",
					p.ifName, p.queue, p.zcPool.NumFree(), zcAllocReserve,
					p.sock.FreeTxFrames(), p.sock.FreeRxFrames(), p.sock.NumCompleted(),
					p.TxDupDesc, p.TxBadOff, p.RecycledTxRegion)
			}
		}
	})
}

// Config controls socket setup.
type Config struct {
	// Generic forces SKB/copy mode (veth and other virtual devices).
	Generic bool
	// ZeroCopy requires native zero-copy and fails without it (benchmark
	// runs should set this so a silent copy-mode fallback can't skew
	// results). Default: auto-negotiate best available.
	ZeroCopy bool
	// TxReuseRxFrames enables in-place transmit of received frames (the UMEM-pool
	// zero-copy mode): completions route back to the rx pool by address.
	// Only valid with the one-goroutine-per-Port drive model, which is this
	// package's contract anyway.
	TxReuseRxFrames bool
	// HasVLANs says this port carries 802.1Q subinterfaces, which is the only
	// case where the NIC's RX VLAN offloads matter: they lift the tag out of
	// the frame, and AF_XDP -- unlike afpacket -- has no way to get it back.
	// See vlanoffload_linux.go.
	HasVLANs bool
	// FrameSize is the UMEM chunk size; 0 leaves go-afxdp's choice (2048, or
	// 4096 on an ENA, whose zero-copy path needs page-sized chunks). A
	// single-buffer socket delivers one packet per chunk with 256 bytes of
	// XDP headroom in front of it, so the chunk bounds the MTU the port can
	// carry: MaxFrame reports what was actually opened.
	FrameSize int
	// MultiBuffer binds with XDP_USE_SG so a packet larger than one chunk
	// crosses the rings as a chain of chunks instead of being dropped by the
	// kernel: RX gathers the chain into one pool buffer, TX scatters a pool
	// buffer over as many chunks as it needs. The pool buffer then bounds
	// the port (MaxFrame reports 0), not the chunk. It is a copy-mode
	// contract -- in-place (UmemPool) treats one chunk as one buffer -- so
	// it excludes TxReuseRxFrames, and native zero-copy binds only where
	// the driver reports xdp-zc-max-segs > 1 (ENA does not; mlx5 does).
	MultiBuffer bool
}

// check refuses a Config whose fields contradict each other before any NIC
// state is touched.
func (c Config) check(ifName string) error {
	if c.MultiBuffer && c.TxReuseRxFrames {
		return fmt.Errorf("afxdp %s: multi-buffer and in-place transmit are exclusive (a chain is not one buffer)", ifName)
	}
	return nil
}

// UMEM and ring depths: round 5 concluded "cadence not capacity" and left the
// library defaults, but that was at ~1M pps. At 8M pps ingress the fill-empty
// stalls ARE capacity (round 63: rx_no_dma 3.34M/s) because the RX pool equals
// the fill ring. The fix that held is readBatch refilling the fill ring right
// after Recycle instead of one iteration late (deeper rings regressed, see
// ringOpts).

// Port is one AF_XDP-bound interface queue. Implements dataplane.Source
// and dataplane.Sink via the copy-mode strategy described above.
//
// A Port must be driven by one goroutine (its socket's RX and TX sides are
// used from the same loop), unless ShareTX was called: then one goroutine
// sweeps and any number Write, serialized among themselves by the caller.
// Ports from OpenMulti share a Fleet but are otherwise independent — the
// intended use is one Port, one worker goroutine, one private Dataplane per
// RX queue.
type Port struct {
	fleet    *xdp.Fleet
	ownFleet bool // this Port closes the fleet (single-queue Open)
	// vtune is the NIC RX VLAN offload change this Port applied, if any;
	// restored on close alongside qtune.
	vtune *vlanTuning
	// gtune is the receive-coalescing change applied to the devices BELOW a
	// generic-mode port (lowergro_linux.go), if any; restored on close.
	gtune *groTuning
	// promisc keeps the NIC delivering every frame while the port is bound
	// (promisc_linux.go); released with the fleet.
	promisc *promiscHold
	// qtune is the NIC rx-queue narrowing this Port applied, if any; restored
	// on the close that owns the fleet. nil when the NIC already matched.
	qtune *queueTuning
	// dev is the packetio view over the fleet; txq/rxq/reg are this queue's
	// backend-neutral datapath verbs and frame memory (reg.Bytes() IS the
	// socket's UMEM). dev.Close closes the fleet and flips the queues' dead
	// flags, so it replaces fleet.Close on every close path.
	dev *pktafxdp.Device
	txq packetio.TxQueue
	rxq packetio.RxQueue
	reg packetio.Region
	// sock is the escape hatch for what the neutral API cannot express:
	// PollWith(extraFDs) — the worker wake-eventfd contract — the
	// disaggregated kernel XSK stats, the env-gated fill wakeup
	// (wakeAfterFill; packetio's RxQueue.Fill kicks unconditionally, which
	// would change measured behaviour), and /debug/afxdp introspection.
	sock   *xdp.Socket
	ifName string
	queue  int
	zcPool *dataplane.BufferPool // UMEM-backed pool (UmemPool); nil = copy mode
	// txShared: other workers Write here under their own lock, so the
	// receive path keeps off the transmit rings. See ShareTX.
	txShared bool
	// txBuild is the frame-filling callback the copy-mode writeIDs hands to
	// SendFunc, bound once per port; txPool and txRem are the batch it reads.
	// Written as a closure at the call site it escaped (the queue is an
	// interface): one heap allocation per transmit burst, and garbage on the
	// forwarding path is packets lost at every collection. Transmit has one
	// writer at a time (the owner, or the shared queue's lock).
	txBuild func(k int, frame []byte) int
	txPool  *dataplane.BufferPool
	txRem   []dataplane.BufferID
	zcScr   []packetio.Desc // scratch for recycling drained free-stack frames
	zcTxScr []packetio.Desc // scratch for in-place TX descriptors (writeIDsZC)
	// zcTxRegionStart is the UMEM byte offset where the socket's TX frame
	// region begins (frames below it are the RX/fill region). Completions
	// route home by this boundary, so it is also how we detect a tx-region
	// frame being recycled rx-ward. 0 = unknown (copy mode / generic).
	zcTxRegionStart uint64
	txSeen          map[uint64]struct{} // writeIDsZC duplicate-address scratch
	// mb: the socket was bound multi-buffer (Config.MultiBuffer). RX and
	// TX go through the chain-aware readBatchMB/writeIDsMB, on the raw
	// socket: ReceivePackets and Receive must not mix on one ring, and the
	// neutral RxQueue only speaks the latter.
	mb    bool
	mbScr [][]byte // writeIDsMB: the batch's frames, pool memory, no alloc
	Port  uint16

	// Counters
	RxPackets uint64
	RxBytes   uint64
	// RxOversize counts frames larger than a pool buffer, dropped whole on
	// the way in (a frame delivered short would be forwarded as a packet
	// whose IP length lies). RxNoBuffer counts frames dropped because the
	// pool was empty — a different loss with a different fix (pool size, not
	// MTU), so it gets its own counter rather than being summed in.
	RxOversize uint64
	RxNoBuffer uint64
	// Sweeps counts readBatch calls -- how often anyone LOOKED at this queue,
	// independent of whether traffic arrived. RxPackets == 0 is ambiguous
	// between "no traffic" and "nobody polls this queue"; the ixgbe RSS
	// blackhole sat in exactly that ambiguity. Sweeps == 0 resolves it.
	Sweeps uint64
	// RxKicks counts fill-ring wakeups: the driver had parked (NEED_WAKEUP on
	// the fill ring) and a Fill outside Poll restarted it. See wakeAfterFill.
	RxKicks uint64
	// TX submission shape (writeIDs), for localizing where a TX rate is lost.
	// WriteCalls = writeIDs invocations; WriteIDsIn = packets handed in; their
	// ratio (batchavg) says whether the tx node is flushing full vectors.
	WriteCalls uint64
	WriteIDsIn uint64
	TxPackets  uint64
	TxBytes    uint64
	TxErrors   uint64 // transmit calls that failed outright (the socket is closed); those packets are already in TxDropped
	TxDropped  uint64 // packets dropped: no TX frame free, an unsendable chain, or a frame the UMEM chunk cannot hold (TxOversize)
	TxRingFull uint64 // frames the TX ring refused on an attempt; retried (internal/txretry), so most went out later and the rest are in TxDropped

	// TxRetry is what the retry policy did with those refusals:
	// attempts per burst, waits for the wire, and why a burst was given
	// up (internal/txretry).
	TxRetry txretry.Stats

	// TxOversize counts packets longer than one UMEM chunk, dropped whole
	// rather than sent short. A pool buffer can be larger than the chunk
	// (the pool is sized from the biggest MTU in the config, the chunk from
	// this port's), so this is where a jumbo aimed at a small-chunk port
	// dies; it is a configuration or MTU-enforcement failure, never
	// congestion, and it is included in TxDropped.
	TxOversize uint64

	// UMEM ownership tripwires (in-place mode). All three must stay ZERO; a
	// nonzero value localizes a frame-ownership bug that shows up on the wire
	// as DUPLICATED packets, because one UMEM frame reaching the TX ring twice
	// is transmitted twice and completes twice (and so is freed twice, which
	// compounds). See docs/RESULTS-WIREGUARD-100G.md.
	TxDupDesc        uint64 // one submit vector carried the same frame address twice
	TxBadOff         uint64 // DataOff >= frame size: the descriptor would address a DIFFERENT frame
	RecycledTxRegion uint64 // a tx-region frame went back through Recycle, which pushes to the RX pool unconditionally

	// pollSource state for the single-port shape (multi-queue mode: each
	// worker owns one Port directly, with no MultiPort around it). See
	// multiport_linux.go for the methods and the contract.
	//
	// Read and Wait both poll these alongside the socket, so a registered fd
	// must outlive every Read/Wait on this Port. The runner registers its
	// per-worker wake eventfd here and closes it only after that worker's loop
	// has returned, which satisfies that.
	extraFDs []int32
}

var (
	_ dataplane.Source = (*Port)(nil)
	_ dataplane.Sink   = (*Port)(nil)
)

// needWakeup reports whether to bind with XDP_USE_NEED_WAKEUP.
//
// Without the flag the driver has no way to say "I have no receive buffers", so
// ixgbe_clean_rx_irq_zc returns work==budget on every NAPI poll, napi_complete
// is never reached, and ksoftirqd re-polls in a tight loop. Measured on the 10G
// rig with 8 queues: 25M NAPI polls/s and 65% of a 12-core box in softirq while
// forwarding ZERO packets, which is why years of tunnel optimizations kept
// measuring "null" — they were competing for the third of the box that was left.
//
// Gated so it can be A/B'd against the recorded baselines. Set
// TERAPLANE_AFXDP_NEED_WAKEUP=0 to restore the old spinning behaviour.
func needWakeup() bool {
	return os.Getenv("TERAPLANE_AFXDP_NEED_WAKEUP") != "0"
}

// Open binds queue 0 of the named interface. The XSK filter is MatchAll:
// a router owns its port. (Traffic for the kernel on the same NIC — e.g. a
// management VLAN — would need a narrower filter; see the design doc.)
func Open(ifName string, cfg Config) (*Port, error) {
	if err := cfg.check(ifName); err != nil {
		return nil, err
	}
	// Before any socket exists: an AF_XDP socket covers ONE queue, and traffic
	// RSS puts on a queue with no socket is XDP_ABORTED, not spread. Changing
	// the channel count reinitialises the driver's rings, so it has to happen
	// before the sockets are created rather than after.
	qtune, err := reconcileQueues(ifName, 1)
	if err != nil {
		return nil, err
	}
	// Also before any socket: a NIC that strips 802.1Q tags hands this port
	// frames the graph cannot attribute to a subinterface, silently.
	vtune, err := reconcileVlanOffloads(ifName, cfg.HasVLANs)
	if err != nil {
		qtune.restore()
		return nil, err
	}
	promisc, err := holdPromiscuous(ifName)
	if err != nil {
		vtune.restore()
		qtune.restore()
		return nil, err
	}
	opts := []xdp.Option{
		xdp.WithQueues(1),
		xdp.WithFilter(xdp.MatchAll()),
	}
	if needWakeup() {
		opts = append(opts, xdp.WithNeedWakeup())
	}
	opts = append(opts, ringOpts(cfg.Generic, cfg.TxReuseRxFrames, cfg.FrameSize)...)
	if cfg.Generic {
		opts = append(opts, xdp.WithGenericMode())
	}
	if cfg.ZeroCopy {
		opts = append(opts, xdp.WithZeroCopy())
	}
	if cfg.MultiBuffer {
		opts = append(opts, xdp.WithMultiBuffer())
	}
	fleet, err := xdp.Open(ifName, opts...)
	if err != nil {
		promisc.release()
		vtune.restore()
		qtune.restore()
		return nil, fmt.Errorf("afxdp %s: %w", ifName, err)
	}
	// After the attach, because only then is the mode known: auto falls back
	// to generic on a device with no native XDP (every VLAN device).
	gtune := reconcileLowerGRO(ifName, attachedMode(fleet, cfg.Generic))
	dev := pktafxdp.NewDevice(fleet)
	p := &Port{fleet: fleet, ownFleet: true, dev: dev, promisc: promisc,
		txq: dev.TxQueue(0), rxq: dev.RxQueue(0), reg: dev.RxQueue(0).Region(),
		sock: fleet.Socket(0), ifName: ifName, mb: fleet.Socket(0).MultiBuffer(),
		qtune: qtune, vtune: vtune, gtune: gtune}
	regPort(p)
	return p, nil
}

// ringOpts sizes the UMEM and rings. It uses the go-afxdp library defaults
// (8192 frames / 4096 rings) deliberately: deeper rings were a measured
// REGRESSION on forwarding (round 64: 5.64M -> 3.07M, the larger UMEM working
// set thrashes the RX-copy cache) and a NULL on the TX-campaign wall (round
// 105: hw/xsk depth ladders all landed ~12-13M, because under overload the ring
// is permanently full and depth only changes WHERE the drop is counted). The
// fill-ring starvation this once tried to fix by depth is instead fixed by the
// refill-after-recycle in readBatch.
// txFramesNative is the TX-region size ringOpts requests on the native path;
// kept as a constant so the region boundary can be recomputed for the
// ownership tripwires without a library accessor.
const txFramesNative = 4096

// mpwqeTuneEnabled gates go-afxdp v0.11.0's automatic xdp_tx_mpwqe tuning,
// which turns the mlx5 private flag OFF for fleets of four queues or fewer
// (pointer transmit descriptors instead of copied multi-packet ones) and
// restores it on Close.
//
// It is off by default here because it is a measured REGRESSION for this
// forwarding plane, which is the opposite of what it does for a generator.
// Measured on the 100G CX6-Dx rig, 64B tagged, medians of three, forwarding
// with the port's own counters (docs/RESULTS-PACKETIO-AFXDP.md):
//
//	queues   autotune on   autotune left alone
//	     1     9.17 Mpps            10.05 Mpps
//	     4    38.02 Mpps            41.28 Mpps
//	     8    61.97 Mpps            63.43 Mpps   (autotune does not fire >4)
//
// The pointer path wins per core on a pure transmitter and walls at ~75 Mpps
// device-wide; a forwarder is bounded by the kernel TX drain long before
// that, and pays the mode's cost without reaching its benefit. The 8-queue
// row, where the tuning never fires, is the control: most of the low-queue
// gap goes with the flag.
//
// Set TERAPLANE_AFXDP_MPWQE_TUNE=1 to let the library tune it, for an A/B on
// a different NIC or workload. The flag is HOST state on the interface: it
// is restored on a clean Close and leaks if the daemon is killed, which is
// the other reason not to touch it by default.
func mpwqeTuneEnabled() bool {
	return os.Getenv("TERAPLANE_AFXDP_MPWQE_TUNE") == "1"
}

func ringOpts(generic, hairpin bool, frameSize int) []xdp.Option {
	// Generic/SKB mode (veth, correctness tests only) cannot sustain multi-Mpps
	// and chokes on the deep rings, so leave it on the library defaults; the
	// deep sizing is for the native zero-copy datapath where it matters.
	var opts []xdp.Option
	if frameSize > 0 {
		opts = append(opts, xdp.WithFrameSize(frameSize))
	}
	if !mpwqeTuneEnabled() {
		opts = append(opts, xdp.WithoutMPWQETune())
	}
	if hairpin {
		opts = append(opts, xdp.WithTxReuseRxFrames())
	}
	if generic {
		return opts
	}
	return append(opts,
		xdp.WithNumFrames(8192),
		xdp.WithTxFrames(txFramesNative),
		xdp.WithRingSize(4096),
	)
}

// OpenMulti binds the first `queues` RX queues of an interface under one
// XDP program and returns one Port per queue (Port i ↔ queue i; the NIC's
// RSS spreads flows across them). The returned close function detaches the
// program and releases every socket; individual Port.Close calls on
// multi-queue Ports are no-ops.
func OpenMulti(ifName string, queues int, cfg Config) ([]*Port, func() error, error) {
	if err := cfg.check(ifName); err != nil {
		return nil, nil, err
	}
	qtune, err := reconcileQueues(ifName, queues) // see Open: before any socket
	if err != nil {
		return nil, nil, err
	}
	vtune, err := reconcileVlanOffloads(ifName, cfg.HasVLANs)
	if err != nil {
		qtune.restore()
		return nil, nil, err
	}
	promisc, err := holdPromiscuous(ifName)
	if err != nil {
		vtune.restore()
		qtune.restore()
		return nil, nil, err
	}
	opts := []xdp.Option{
		xdp.WithQueues(queues),
		xdp.WithFilter(xdp.MatchAll()),
	}
	if needWakeup() {
		opts = append(opts, xdp.WithNeedWakeup())
	}
	opts = append(opts, ringOpts(cfg.Generic, cfg.TxReuseRxFrames, cfg.FrameSize)...)
	if cfg.Generic {
		opts = append(opts, xdp.WithGenericMode())
	}
	if cfg.ZeroCopy {
		opts = append(opts, xdp.WithZeroCopy())
	}
	if cfg.MultiBuffer {
		opts = append(opts, xdp.WithMultiBuffer())
	}
	fleet, err := xdp.Open(ifName, opts...)
	if err != nil {
		promisc.release()
		vtune.restore()
		qtune.restore()
		return nil, nil, fmt.Errorf("afxdp %s: %w", ifName, err)
	}
	// NumQueues() is len(sockets), so this catches "the fleet gave me fewer
	// sockets than I asked for" -- NOT "the NIC has more queues than I bound",
	// which is the silent blackhole reconcileQueues above exists to prevent.
	if fleet.NumQueues() < queues {
		fleet.Close()
		promisc.release()
		vtune.restore()
		qtune.restore()
		return nil, nil, fmt.Errorf("afxdp %s: bound %d queues, want %d (check ethtool -l)",
			ifName, fleet.NumQueues(), queues)
	}
	gtune := reconcileLowerGRO(ifName, attachedMode(fleet, cfg.Generic)) // see Open
	dev := pktafxdp.NewDevice(fleet)
	ports := make([]*Port, queues)
	for i := 0; i < queues; i++ {
		ports[i] = &Port{fleet: fleet, dev: dev,
			txq: dev.TxQueue(i), rxq: dev.RxQueue(i), reg: dev.RxQueue(i).Region(),
			sock: fleet.Socket(i), ifName: ifName, queue: i,
			mb: fleet.Socket(i).MultiBuffer()}
		regPort(ports[i])
	}
	closeAll := func() error {
		for _, p := range ports {
			unregPort(p)
		}
		err := dev.Close() // closes the fleet and marks every queue dead
		promisc.release()
		gtune.restore()
		vtune.restore()
		qtune.restore()
		return err
	}
	return ports, closeAll, nil
}

// Queue returns the RX queue this port is bound to.
func (p *Port) Queue() int { return p.queue }

// xdpHeadroom is XDP_PACKET_HEADROOM: the kernel writes a received packet
// this far into its UMEM chunk, whatever the socket asked for.
const xdpHeadroom = 256

// MaxFrame is the longest packet this socket carries in one UMEM chunk, in
// either direction: the chunk less the XDP headroom the kernel keeps in front
// of every received packet. Transmit could use the whole chunk, but a port
// that sends a frame it could not receive is not an MTU anyone can reason
// about, so one number covers both. A multi-buffer port reports 0: a packet
// spans as many chunks as it needs, and the pool buffer it is gathered into
// is the bound -- the caller's, not this port's.
func (p *Port) MaxFrame() int {
	if p.mb {
		return 0
	}
	return p.reg.FrameSize() - xdpHeadroom
}

// MultiBuffer reports whether the socket was bound with XDP_USE_SG (the
// kernel may have declined native zero-copy for it; see Config.MultiBuffer).
func (p *Port) MultiBuffer() bool { return p.mb }

// UmemPool switches the port to zero-copy RX and returns the pool the
// owning Dataplane must use: a dataplane.BufferPool whose arena IS this
// socket's UMEM (BufferID = frame index). Read then wraps received frames
// as BufferIDs instead of copying them out, and the graph parses/rewrites
// packets in the memory the NIC DMA'd them into. Freed buffers park on the
// pool's free stack and are drained back to the kernel's fill ring during
// Read's housekeeping. TX still copies (into the socket's TX frame pool):
// transmitting an RX frame in place needs go-afxdp support for
// cross-pool descriptors — the measured step after this one.
//
// The pool is bound to this port; using it as another port's Dataplane
// pool would hand one socket's frames to another socket's rings.
func (p *Port) UmemPool() *dataplane.BufferPool {
	if p.mb {
		// A chain is several chunks; in-place mode's BufferID = chunk
		// identity cannot describe one. The runner keeps the two apart.
		panic("afxdp: UmemPool on a multi-buffer port")
	}
	if p.zcPool == nil {
		// reg.Bytes() is the socket's UMEM (packetio's afxdp Region aliases
		// it, no copy), so BufferID = Addr/Stride arithmetic below holds.
		// FrameSize is how far apart the frames lie. An AF_XDP chunk also holds
		// that much. With another backend a frame may hold less, and then its
		// capacity is that and not FrameSize: nothing would notice the mistake.
		pool, err := dataplane.NewExternalPool(p.reg.Bytes(), p.reg.FrameSize(), p.reg.FrameSize())
		if err != nil {
			panic("afxdp: " + err.Error()) // the socket is open: its region has frames
		}
		p.zcPool = pool
		// Mirror the library's own split (NumFrames-TxFrames frames of RX,
		// then the TX region); ringOpts asks for 8192/4096 on the native
		// path. Recomputed from the live UMEM so an auto-bumped FrameSize
		// (ENA) stays correct.
		if fs := p.reg.FrameSize(); fs > 0 {
			if n := p.reg.NumFrames(); n >= txFramesNative*2 {
				p.zcTxRegionStart = uint64(n-txFramesNative) * uint64(fs)
			}
		}
		if os.Getenv("TERAPLANE_POOL_DEBUG") == "1" {
			// Ownership tripwire for the in-place path: Receive/Transmit are
			// tracked via LoanIn/LoanOut, so double-delivery, transmit-of-
			// freed, and double-free all panic at the bug. Debug rigs only.
			p.zcPool.EnableDebug()
		}
		p.zcScr = make([]packetio.Desc, 0, 512)
	}
	return p.zcPool
}

func (p *Port) Name() string { return p.ifName }

// Close releases the backend. For single-queue Ports it detaches the XDP
// program and closes the socket (idempotent); Ports from OpenMulti defer to
// the fleet-level close function instead.
func (p *Port) Close() error {
	if p.ownFleet {
		unregPort(p)
		err := p.dev.Close() // closes the fleet and marks the queues dead
		p.promisc.release()
		p.gtune.restore()
		p.vtune.restore()
		p.qtune.restore()
		return err
	}
	return nil
}

// ZeroCopy reports the mode actually granted by the driver.
func (p *Port) ZeroCopy() (bool, error) { return p.sock.ZeroCopy() }

// FD exposes the XSK socket descriptor for a combined idle wait (MultiPort).
func (p *Port) FD() int { return p.sock.FD() }

// XskStats is the disaggregated XDP_STATISTICS view: the kernel-side XSK
// counters, frames the kernel handled or discarded before this process ever
// saw them (the AF_XDP analogue of AF_PACKET's tp_drops, upstream of every
// dataplane counter and absent from netdev statistics). An aggregate hid the
// diagnosis: each counter implies a DIFFERENT fix (ring_full = worker cadence,
// fill_empty = frame recycling, dropped = the XDP program or unserved queues,
// invalid = descriptor bugs), so they are kept apart. All cumulative (the
// kernel does not reset on read).
type XskStats struct {
	// Kernel ring counters (XDP_STATISTICS).
	RxDropped   uint64 // kernel dropped before the ring (program/queue issues)
	RxInvalid   uint64 // invalid rx descriptors
	RxRingFull  uint64 // rx ring full: the worker did not consume in time
	FillEmpty   uint64 // fill ring empty: frames not recycled back in time
	TxInvalid   uint64 // invalid tx descriptors
	TxRingEmpty uint64 // tx ring empty wakeups (informational)

	// Syscall counters (go-afxdp >= v0.5.2). These answer "what is the loop
	// doing with syscalls", which is the usual question when a queue is slower
	// than its packet rate suggests it should be.
	Received        uint64 // frames consumed from the rx ring
	Polls           uint64 // blocking poll(2) calls on the receive side
	Kicks           uint64 // sendto(2) transmit kicks issued
	KicksSuppressed uint64 // transmit kicks skipped because need-wakeup showed the driver awake
}

// PacketsPerPoll is how many packets each receive syscall paid for: the batching
// efficiency of the receive loop. A loaded zero-copy queue reads in the dozens;
// a value near 1 means a syscall per packet, usually a loop draining less per
// wakeup than is already waiting. 0 when the queue has never blocked (all reads
// were served straight from the ring, which is the ideal).
func (s XskStats) PacketsPerPoll() float64 {
	if s.Polls == 0 {
		return 0
	}
	return float64(s.Received) / float64(s.Polls)
}

// RxDrops sums the RX-side drop counters, for callers that need one number to
// compare against a link's loss (the display keeps the breakdown).
func (s XskStats) RxDrops() uint64 {
	return s.RxDropped + s.RxInvalid + s.RxRingFull + s.FillEmpty
}

// Stats returns the disaggregated kernel-side XSK counters.
// NAPITuning reports the NAPI settings go-afxdp applied to this interface, or
// "untuned" when it left them alone (generic mode, or no permission to write
// /sys). These are HOST netdev settings, not process state: they change how the
// kernel schedules receive work for everything on the NIC, they are restored
// when the daemon stops cleanly, and nothing restores them if it is killed. So
// they are worth showing rather than applying invisibly.
func (p *Port) NAPITuning() string {
	if p.fleet == nil {
		return ""
	}
	info, err := p.fleet.Info()
	if err != nil {
		return ""
	}
	return info.Tuning
}

func (p *Port) Stats() (XskStats, error) {
	st, err := p.sock.Stats()
	if err != nil {
		return XskStats{}, err
	}
	k := st.KernelStats
	return XskStats{
		RxDropped: k.Rx_dropped, RxInvalid: k.Rx_invalid_descs,
		RxRingFull: k.Rx_ring_full, FillEmpty: k.Rx_fill_ring_empty_descs,
		TxInvalid: k.Tx_invalid_descs, TxRingEmpty: k.Tx_ring_empty_descs,
		Received: st.Received, Polls: st.Polls,
		Kicks: st.Kicks, KicksSuppressed: st.KicksSuppressed,
	}, nil
}

// rxKickEnabled gates the fill-ring wakeup (TERAPLANE_AFXDP_RX_KICK=0
// disables, for the paired A/B). The need-wakeup contract says a caller that
// Fills without blocking in Poll must wake a parked driver, or the filled
// descriptors sit unposted until the worker's next idle Poll -- which made the
// workers' park rate (9.5k/s) the descriptor-posting clock and capped delivery
// at ~5.5M pps with the box two-thirds idle (round 70). The flag check is one
// atomic load; the recvfrom is paid only when the driver actually parked.
var rxKickEnabled = os.Getenv("TERAPLANE_AFXDP_RX_KICK") != "0"

// wakeAfterFill completes the Fill contract: if the driver parked waiting for
// fill descriptors, one non-blocking recvfrom restarts it.
func (p *Port) wakeAfterFill() {
	if rxKickEnabled && p.sock.NeedsWakeupRx() {
		p.RxKicks++
		_ = p.sock.WakeupRx()
	}
}

// housekeep reclaims completed TX frames and replenishes the fill ring —
// ring operations, plus the fill wakeup when the driver parked.
//
// Fill stays on the raw socket (escape hatch): packetio's RxQueue.Fill wakes
// a parked driver unconditionally, while this path's wakeup is env-gated
// (TERAPLANE_AFXDP_RX_KICK) so the recorded A/B baselines stay comparable.
//
// The completion reap is the one place the receive path touches transmit
// state. A Port whose transmit side belongs to several workers (ShareTX)
// leaves it out: those workers' writes are serialized among themselves, and
// SendFunc reaps completions before every send anyway, so nothing is lost
// but a reap during idle sweeps.
func (p *Port) housekeep() {
	if !p.txShared {
		if n := p.txq.NumCompleted(); n > 0 {
			p.txq.Complete(n)
		}
	}
	if n := p.rxq.NumFreeFillSlots(); n > 0 {
		p.sock.Fill(n)
		p.wakeAfterFill()
	}
}

// readBatchZC is the zero-copy variant (UmemPool mode): received frames
// become BufferIDs directly — the graph works on the DMA'd bytes in place.
// Housekeeping recycles dataplane-freed frames (parked on the pool's free
// stack by drop/tx) back toward the fill ring.
// zcAllocReserve is how many parked frames the recycle drain leaves on the
// pool's free stack instead of returning them all to the kernel fill ring.
// The graph allocates buffers for packets it ORIGINATES (ARP requests, ICMP
// errors, GSO segmentation, LCP/host-stack injection); with an external pool
// Alloc can only serve parked frames, so draining to zero would make every
// generated packet fail at line rate. One vector's worth is plenty: these
// are control-plane-rate events.
const zcAllocReserve = dataplane.MaxFrame

func (p *Port) readBatchZC(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if n := p.txq.NumCompleted(); n > 0 {
		p.txq.Complete(n)
	}
	// Keep the Alloc reserve topped up from the socket's TX-region frames,
	// which in-place mode never uses for forwarding: forwarded frames hairpin
	// through the rx region, so the tx region is free capacity for packets
	// the graph ORIGINATES. Their completions route back to the socket's tx
	// pool (hairpin routes by address), so this loop is also what reclaims
	// them: generate -> transmit -> completion -> tx pool -> here -> reserve.
	//
	// Invariant this leans on: this adapter never calls txq.Free, so
	// packetio's spare list stays empty and every Alloc draws straight from
	// the socket's TX frame pool (addresses in the TX region, never a
	// recycled RX frame).
	if need := zcAllocReserve - p.zcPool.NumFree(); need > 0 {
		fs := uint64(p.zcPool.Stride())
		for _, d := range p.txq.Alloc(need) {
			// Park, not Free: these frames come from the socket's own pools
			// and were never dataplane-owned (the debug checker knows the
			// difference).
			p.zcPool.Park(dataplane.BufferID(d.Addr / fs))
		}
	}
	p.zcScr = p.zcScr[:0]
	for len(p.zcScr) < cap(p.zcScr) && p.zcPool.NumFree() > zcAllocReserve {
		id, ok := p.zcPool.PopFree()
		if !ok {
			break
		}
		p.zcScr = append(p.zcScr, packetio.Desc{Addr: uint64(id) * uint64(p.zcPool.Stride())})
	}
	if len(p.zcScr) > 0 {
		// Recycle pushes unconditionally to the socket's RX pool, while
		// completions route back by ADDRESS region. A tx-region frame going
		// through here therefore migrates rx-ward permanently, draining the
		// region the Alloc reserve is refilled from. Count it.
		if txStart := p.zcTxRegionStart; txStart > 0 {
			for _, d := range p.zcScr {
				if d.Addr >= txStart {
					p.RecycledTxRegion++
				}
			}
		}
		p.rxq.Recycle(p.zcScr)
	}
	// Raw-socket Fill, no wakeup: today's ZC fill path never kicks (the TX
	// kick drives the same NAPI); packetio's rxq.Fill would add one. Keeping
	// parity here is deliberate — rationalizing onto rxq.Fill is a separate,
	// measured change.
	if n := p.rxq.NumFreeFillSlots(); n > 0 {
		p.sock.Fill(n)
	}

	if room := dataplane.MaxFrame - f.N; max > room {
		max = room
	}
	descs := p.rxq.Receive(max)
	if len(descs) == 0 {
		return 0
	}
	fs := uint64(p.zcPool.Stride())
	n := 0
	for i := range descs {
		d := descs[i]
		id := dataplane.BufferID(d.Addr / fs)
		off := uint16(d.Addr % fs)
		ln := uint16(d.Len)
		p.zcPool.LoanIn(id) // kernel -> dataplane; panics under debug on double-delivery
		// Frames are delivered as-is, exactly like the copy path: VLAN tags
		// are the graph's business (ethernet-input demuxes subinterfaces).
		p.zcPool.Meta(id).Reset(off, ln, p.Port)
		f.Buffers[f.N] = id
		f.N++
		n++
		p.RxBytes += uint64(ln)
	}
	// NB: no Recycle here — the dataplane owns these frames until it frees
	// them (drop node or post-TX-copy), which parks them for the drain above.
	p.RxPackets += uint64(n)
	return n
}

// readBatch copies up to max ready RX frames into pool buffers. No
// syscalls; returns 0 when the RX ring is empty.
func (p *Port) readBatch(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	p.Sweeps++
	if p.zcPool != nil {
		return p.readBatchZC(dp, f, max)
	}
	p.housekeep()
	if room := dataplane.MaxFrame - f.N; max > room {
		max = room
	}
	if p.mb {
		return p.readBatchMB(dp, f, max)
	}
	descs := p.rxq.Receive(max)
	if len(descs) == 0 {
		return 0
	}
	pool := dp.Pool
	n := 0
	for i := range descs {
		id, ok := pool.Alloc()
		if !ok {
			// pool exhausted: recycle the remainder unread (they were
			// already consumed from the ring; dropping is the only option)
			p.RxNoBuffer += uint64(len(descs) - i)
			break
		}
		src := p.reg.Frame(descs[i])
		// deposit at Headroom: ip4-rewrite may prepend a longer L2 header.
		// Frames are delivered as-is — VLAN tags are the graph's business
		// (ethernet-input demuxes them to logical subinterfaces).
		buf := pool.Data(id)[dataplane.Headroom:]
		ln := len(src)
		if ln > len(buf) {
			// Dropped whole, never delivered short: a clipped packet is one
			// whose IP length promises bytes that are not there, and every
			// node past this one would forward it as if they were.
			p.RxOversize++
			pool.Free(id)
			continue
		}
		copy(buf[:ln], src)
		pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), p.Port)
		f.Buffers[f.N] = id
		f.N++
		n++
		p.RxBytes += uint64(ln)
	}
	p.rxq.Recycle(descs)
	// Re-post the just-freed frames to the fill ring NOW, in the same iteration.
	// housekeep() fills at the START of readBatch, so without this the frames we
	// just Recycled do not reach the fill ring until the NEXT call -- a one-
	// iteration lag that, at multi-Mpps, empties the fill ring and the NIC drops
	// incoming packets for want of a DMA buffer (rx_no_dma_resources). Filling
	// after Recycle keeps the ring supplied. Fill is a ring write, no syscall.
	// (Raw-socket Fill: see housekeep for why not rxq.Fill.)
	if k := p.rxq.NumFreeFillSlots(); k > 0 {
		p.sock.Fill(k)
		p.wakeAfterFill()
	}
	p.RxPackets += uint64(n)
	return n
}

// Read implements dataplane.Source: drain the RX ring; block briefly in
// poll(2) only when idle.
func (p *Port) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if n := p.readBatch(dp, f, max); n > 0 {
		return n
	}
	// PollWith, not Poll: extraFDs carries the worker's control-plane wake
	// eventfd, so a posted command interrupts this park instead of waiting it
	// out. Plain Poll watches only the socket, which made every mailbox
	// round-trip on an idle queue cost up to the full timeout below — and with
	// ExecEach fanning out to every worker, the LCP inject path was capped at
	// ~20 frames/s on a 12-queue box (measured: 100% loss at 50 pps).
	// PollWith keeps both of Poll's safety properties: the socket fd is
	// refcounted against a concurrent Close, and Close's own wake descriptor
	// stays in the set.
	if _, err := p.sock.PollWith(p.extraFDs, 100*time.Millisecond); err != nil {
		return 0 // closed or timeout
	}
	return p.readBatch(dp, f, max)
}

// readBatchMB is readBatch for a multi-buffer socket: the kernel delivers a
// packet longer than one chunk as a chain of descriptors (XDP_PKT_CONTD on
// every fragment but the last), and go-afxdp's ReceivePackets regroups them
// into whole packets -- holding a chain the batch boundary splits until its
// tail arrives, so nothing here is ever short. Each packet is gathered into
// ONE pool buffer at Headroom: the graph's fast path is single-buffer, and a
// pool sized for the port's MTU holds any packet the port accepts. One that
// does not fit is dropped whole (RxOversize), same rule as the copy path.
//
// max is a frame budget, so a batch of jumbos yields fewer packets than max;
// the vector-width bound is on packets, which a frame budget can only
// undershoot.
func (p *Port) readBatchMB(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	pkts := p.sock.ReceivePackets(max)
	if len(pkts) == 0 {
		return 0
	}
	pool := dp.Pool
	n := 0
	for i, pkt := range pkts {
		id, ok := pool.Alloc()
		if !ok {
			p.RxNoBuffer += uint64(len(pkts) - i)
			break
		}
		buf := pool.Data(id)[dataplane.Headroom:]
		ln := pkt.Len()
		if ln > len(buf) {
			p.RxOversize++
			pool.Free(id)
			continue
		}
		p.sock.CopyOut(pkt, buf[:ln])
		pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), p.Port)
		f.Buffers[f.N] = id
		f.N++
		n++
		p.RxBytes += uint64(ln)
	}
	p.sock.RecyclePackets(pkts)
	if k := p.rxq.NumFreeFillSlots(); k > 0 { // see readBatch: refill now, not next sweep
		p.sock.Fill(k)
		p.wakeAfterFill()
	}
	p.RxPackets += uint64(n)
	return n
}

// minTxFrame is the minimum Ethernet frame length (without FCS) this layer
// hands to the NIC. ixgbe pads runt TX frames in hardware, but mlx5 XDP TX
// silently drops any descriptor shorter than this, so a 46-byte VLAN-tagged
// ARP request (the only sub-60 frame the graph originates) never reaches the
// wire and next-hops never resolve. Pad here, at the one place every egress
// frame passes, with explicit zeros: pool frames are recycled, so the pad
// region would otherwise leak stale packet bytes onto the wire.
const minTxFrame = 60

// padRunt zero-pads buf's frame to minTxFrame and returns the padded length.
// buf is the full frame slice starting at the L2 header; ln is the current
// frame length. Callers guarantee cap(buf) >= minTxFrame (UMEM frames and
// pool buffers are KBs).
func padRunt(buf []byte, ln int) int {
	for i := ln; i < minTxFrame; i++ {
		buf[i] = 0
	}
	return minTxFrame
}

// writeIDs copies a run of pool buffers into TX UMEM frames and transmits
// them as one burst (one kick). Buffers return to the pool.
// writeIDsZC transmits UMEM-pool frames IN PLACE: the descriptor points at
// the frame the graph just rewrote, no copy. Requires the socket's hairpin
// mode (completions route back to the rx pool by address, so the frame
// becomes fill-ring-eligible again). Frames the ring cannot take are freed
// to the pool (drop-at-tail, same policy as the copy path); frames that ARE
// queued belong to the kernel until completion and must NOT be freed here.
func (p *Port) writeIDsZC(ids []dataplane.BufferID) {
	pool := p.zcPool
	fs, room := uint64(pool.Stride()), pool.Capacity()
	p.zcTxScr = p.zcTxScr[:0]
	for _, id := range ids {
		m := pool.Meta(id)
		if m.GSOType != 0 { // no chains in a UMEM frame; same backstop as copy path
			p.TxDropped++
			pool.FreeChain(id)
			continue
		}
		if int(m.DataOff) >= room {
			// The descriptor address is id*fs+DataOff and every disposition
			// below recovers the id as Addr/fs, so an out-of-frame DataOff
			// would transmit, loan out and later FREE a different, live
			// frame -- seeding exactly the double-ownership that duplicates
			// packets. Drop it instead; it can only come from a rewrite bug.
			p.TxBadOff++
			p.TxDropped++
			pool.Free(id)
			continue
		}
		ln := int(m.Length)
		if ln < minTxFrame {
			ln = padRunt(pool.Data(id)[m.DataOff:], ln)
		}
		p.zcTxScr = append(p.zcTxScr, packetio.Desc{
			Addr: uint64(id)*fs + uint64(m.DataOff),
			Len:  uint32(ln),
		})
	}
	p.WriteCalls++
	p.WriteIDsIn += uint64(len(p.zcTxScr))
	if n := p.txq.NumCompleted(); n > 0 { // reclaim before submitting
		p.txq.Complete(n)
	}
	// Tripwire: the same frame twice in one vector means the pool handed one
	// id out twice. Both descriptors would be sent (duplicate on the wire)
	// and the dispositions below would split ownership of one frame between
	// the kernel and the pool. Cheap because a submit vector is <= 256 and
	// this only touches the scratch already in cache.
	if len(p.zcTxScr) > 1 {
		if p.txSeen == nil {
			p.txSeen = make(map[uint64]struct{}, dataplane.MaxFrame)
		}
		clear(p.txSeen)
		for _, d := range p.zcTxScr {
			if _, dup := p.txSeen[d.Addr]; dup {
				p.TxDupDesc++
			}
			p.txSeen[d.Addr] = struct{}{}
		}
	}
	// txq.Transmit bounds-checks each descriptor (a bad one truncates the
	// batch to the prefix before it); the TxBadOff prefilter above keeps that
	// unreachable, so behaviour matches the raw Transmit. The unaccepted tail
	// stays caller-owned per the packetio contract — freed to the pool below.
	// A short transmit is offered again for its tail (internal/txretry):
	// the ring being full on one call is not the packet's fault.
	sent := 0
	for b := txretry.Begin(&p.TxRetry); b.Next(p.txq, len(p.zcTxScr)-sent); {
		n := p.txq.Transmit(p.zcTxScr[sent:])
		if n < len(p.zcTxScr)-sent {
			p.TxRingFull += uint64(len(p.zcTxScr) - sent - n)
		}
		sent += n
		b.Took(n, nil)
	}
	for _, d := range p.zcTxScr[:sent] {
		p.TxBytes += uint64(d.Len)
		p.zcPool.LoanOut(dataplane.BufferID(d.Addr / fs)) // dataplane -> kernel until completion
	}
	for _, d := range p.zcTxScr[sent:] { // still refused after the last attempt: drop
		pool.Free(dataplane.BufferID(d.Addr / fs))
	}
	p.TxPackets += uint64(sent)
	p.TxDropped += uint64(len(p.zcTxScr) - sent)
}

func (p *Port) writeIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	if p.zcPool != nil {
		p.writeIDsZC(ids)
		return
	}
	if p.mb {
		p.writeIDsMB(dp, ids)
		return
	}
	pool := dp.Pool
	// A GSO super-frame chain does not fit a UMEM frame: drop it whole rather
	// than truncate it (the graph software-segments super-frames at any
	// chain-incapable egress, so none should reach here; this is the backstop
	// that guarantees no half-packet ever hits the wire).
	// A frame longer than the chunk is dropped the same way: SendFunc's copy
	// would silently send the head and the wire would carry a packet whose
	// IP length says more than arrived.
	maxLen := uint16(p.MaxFrame())
	w := 0
	for _, id := range ids {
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
		w++
	}
	ids = ids[:w]
	// TX submission shape: one writeIDs call per graph tx-node flush, batch =
	// len(ids).
	p.WriteCalls++
	p.WriteIDsIn += uint64(len(ids))
	if p.txBuild == nil {
		p.txBuild = p.buildFrame
	}
	p.txPool = pool
	// A short send is offered again for its remainder (internal/txretry).
	sent := 0
	for b := txretry.Begin(&p.TxRetry); b.Next(p.txq, len(ids)-sent); {
		rem := ids[sent:]
		p.txRem = rem
		n, err := p.txq.SendFunc(len(rem), p.txBuild)
		if err != nil {
			// The only reachable error here is a closed socket: go-afxdp
			// rejects an out-of-range build length, and this callback returns
			// copy(), which never is. Count it so a dead socket is
			// distinguishable from ordinary congestion drops; the packets
			// themselves are counted by TxDropped below.
			p.TxErrors++
		}
		if n < len(rem) {
			p.TxRingFull += uint64(len(rem) - n)
		}
		sent += n
		b.Took(n, err)
	}
	// Bytes for what went out (padded to the wire minimum as the frame was),
	// not for what was built: a retried copy is not counted twice.
	for _, id := range ids[:sent] {
		ln := int(pool.Meta(id).Length)
		if ln < minTxFrame {
			ln = minTxFrame
		}
		p.TxBytes += uint64(ln)
	}
	p.TxPackets += uint64(sent)
	p.TxDropped += uint64(len(ids) - sent)
	p.txRem = nil // the ids belong to the caller's frame, not to the port
	pool.FreeN(ids)
}

// buildFrame copies packet k of the batch in hand into a transmit frame,
// padded to the wire minimum. It is SendFunc's callback (see Port.txBuild).
func (p *Port) buildFrame(k int, frame []byte) int {
	id := p.txRem[k]
	ln := copy(frame, p.txPool.Bytes(id, p.txPool.Meta(id)))
	if ln < minTxFrame {
		ln = padRunt(frame, ln)
	}
	return ln
}

// writeIDsMB is writeIDs for a multi-buffer socket: SendBatch scatters each
// frame over as many TX chunks as it needs (XDP_PKT_CONTD on all but the
// last) and queues whole packets only, so nothing here can reach the wire
// short. The chunk no longer bounds a frame -- the pool buffer does, and a
// jumbo-tier buffer is 3 chunks of 4096, far under the 18 a copy-mode chain
// may span -- so the oversize guard of the copy path has nothing to catch;
// SendBatch refusing a batch outright would say so in TxErrors. GSO
// super-frame chains are still dropped whole: a chain of pool buffers is
// not one contiguous payload.
func (p *Port) writeIDsMB(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	pool := dp.Pool
	w := 0
	scr := p.mbScr[:0]
	for _, id := range ids {
		m := pool.Meta(id)
		if m.GSOType != 0 {
			p.TxDropped++
			pool.FreeChain(id)
			continue
		}
		// Pad a runt in place: the pool buffer has the room (Headroom in
		// front, the buffer's tail behind) and SendBatch copies what it is
		// given.
		frame := pool.Data(id)[m.DataOff:]
		ln := int(m.Length)
		if ln < minTxFrame {
			ln = padRunt(frame, ln)
		}
		scr = append(scr, frame[:ln])
		ids[w] = id
		w++
	}
	ids = ids[:w]
	p.mbScr = scr
	p.WriteCalls++
	p.WriteIDsIn += uint64(len(ids))
	sent, err := p.sock.SendBatch(scr)
	if err != nil {
		p.TxErrors++
	}
	for _, b := range scr[:sent] {
		p.TxBytes += uint64(len(b))
	}
	p.TxPackets += uint64(sent)
	p.TxDropped += uint64(len(ids) - sent)
	pool.FreeN(ids)
	// Keep no reference to pool memory past the call.
	for i := range scr {
		scr[i] = nil
	}
}

// Pin places the calling goroutine on this queue's CPU, if the socket was
// opened with an affinity plan (native mode). go-afxdp does this itself on
// the first call from any goroutine; calling it here first is how the
// worker that sweeps the queue is guaranteed to be that goroutine when
// another worker also transmits on it. Best-effort, as the automatic form
// is: a refusal is recorded by the socket, not returned.
func (p *Port) Pin() {
	if p.sock != nil {
		_, _ = p.sock.Pin()
	}
}

// ShareTX declares that workers other than the one sweeping this queue will
// Write on it, under a lock of their own. The receive path then stays off
// the transmit rings entirely (see housekeep), so the sweep and a locked
// Write never touch the same state. Copy mode only: in-place transmit
// hairpins receive frames through the transmit ring and cannot be shared.
//
// The owner still poll(2)s the socket when idle while another worker may be in
// sendto(2) on it. Before Linux 5.6 those two raced inside the kernel (fixed by
// kernel commit 11cc2d21499c). A lock around both syscalls would cover older
// kernels, but here the idle poll happens in the worker framework where no such
// lock could be taken -- so an older kernel is refused rather than trusted.
func (p *Port) ShareTX() error {
	if p.zcPool != nil {
		return fmt.Errorf("afxdp %s queue %d: in-place transmit cannot be shared between workers", p.ifName, p.queue)
	}
	if maj, min, ok := kernelVersion(); ok && (maj < 5 || (maj == 5 && min < 6)) {
		return fmt.Errorf("afxdp %s queue %d: sharing a transmit queue between workers needs Linux >= 5.6 "+
			"(poll and sendto on one XSK race before that); this kernel is %d.%d", p.ifName, p.queue, maj, min)
	}
	p.txShared = true
	return nil
}

// kernelVersion parses the running kernel's major.minor; ok is false when
// uname is unavailable or the release string is not of that form.
func kernelVersion() (maj, min int, ok bool) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return 0, 0, false
	}
	rel := unix.ByteSliceToString(u.Release[:])
	if _, err := fmt.Sscanf(rel, "%d.%d", &maj, &min); err != nil {
		return 0, 0, false
	}
	return maj, min, true
}

// Write implements dataplane.Sink for the single-port case.
func (p *Port) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	p.writeIDs(dp, f.Buffers[:f.N])
}
