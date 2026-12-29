package runner

import (
	"fmt"
	"log/slog"
	"strconv"
	"time"

	pktafp "github.com/atoonk/packetio/afpacket"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/pktio"
)

// pktioAFPacketEnabled selects the packetio-backed AF_PACKET datapath
// (internal/pktio) instead of this tree's own implementation.
//
// DEFAULT ON since the full lab sweep ran green on it and the offload path
// measured ahead of native saturated (docs/RESULTS-PKTIO-AFPACKET.md).
// TERAPLANE_AFPACKET_PKTIO=0 is the escape hatch back to the native
// implementation, kept for one release; the native datapath halves are
// deleted when it goes.
func pktioAFPacketEnabled() bool { return envknob.Get("AFPACKET_PKTIO") != "0" }

// afpacketLowLatency selects packetio's low-latency receive ring for the
// single-worker AF_PACKET shape, which is every port of a Kubernetes node:
// the uplink, the host port and each pod's.
//
// ON by default. The other ring (packetio's own default) hands packets over a
// block at a time and a block can be a millisecond old, which is where a
// pod-to-pod ping's 3 to 5 ms went: four ring crossings there and back, and a
// mixed node measures no better (with the pods on this ring and the uplink on
// the block ring a ping is still 2 ms). This ring wakes the worker per packet,
// and the receive hold (pktio.HoldConfig) keeps packets moving in batches
// under load.
//
// TERAPLANE_AFPACKET_LOW_LATENCY=0 is the way back to the block ring, for a
// kernel that does not keep this ring and its socket queue in step
// (warnRingMismatch) or a workload that measures better on blocks. One is
// known: bulk TCP in both directions at once through one saturated 10G X550
// port measured 2.4% lower on this ring. A frame too large for its slot waits
// on the socket queue and holds the card's receive pages until the worker
// reads it, so at the card's default ring of 512 descriptors ixgbe cannot
// reuse a page and allocates one for a third of all packets (alloc_rx_page in
// ethtool -S; the block ring allocates none). `ethtool -G <nic> rx 4096` gives
// the pages time to come back and leaves 0.5%, and is the fix to reach for
// before this knob. The multi-queue shape keeps the block ring whatever the
// knob says: its worker loop has no hold, and this ring without one forwards
// a flood packet by packet.
func afpacketLowLatency() bool { return envknob.Get("AFPACKET_LOW_LATENCY") != "0" }

// afpacketLowLatencyAsked reports that the operator set the knob to 1 rather
// than leaving the default to decide. A port that cannot take the ring says
// so only then: by default it is not a request that went unanswered.
func afpacketLowLatencyAsked() bool { return envknob.Get("AFPACKET_LOW_LATENCY") == "1" }

// warnRingMismatch is the one thing the low-latency ring cannot rule out for
// itself: it relies on the kernel keeping the ring and the socket queue in
// step (PACKET_COPY_THRESH), and copy_mismatch is how a kernel that does not
// would show. Said at any value above zero, once a port.
func warnRingMismatch(name string, n uint64) {
	slog.Warn("pktio: packets from the socket queue did not match their ring slot; "+
		"this kernel does not behave as the low-latency receive ring expects. "+
		"Set TERAPLANE_AFPACKET_LOW_LATENCY=0, restart, and report the kernel version",
		"interface", name, "copy_mismatch", n)
}

// afpacketHold is the receive hold for low-latency ports. Three knobs tune it
// without a rebuild: TERAPLANE_AFPACKET_HOLD_US (0 turns the hold off and
// leaves the ring), TERAPLANE_AFPACKET_HOLD_RATE (packets a millisecond) and
// TERAPLANE_AFPACKET_HOLD_BATCH.
var afpacketHold = func() pktio.HoldConfig {
	h := pktio.DefaultHold
	knob := func(name string, lo, hi int, set func(int)) {
		v := envknob.Get(name)
		if v == "" {
			return
		}
		if n, err := strconv.Atoi(v); err == nil && n >= lo && n <= hi {
			set(n)
			return
		}
		slog.Warn("pktio: ignoring TERAPLANE_"+name+", out of range",
			"value", v, "min", lo, "max", hi)
	}
	knob("AFPACKET_HOLD_US", 0, 1000, func(n int) { h.Hold = time.Duration(n) * time.Microsecond })
	knob("AFPACKET_HOLD_RATE", 1, 1<<20, func(n int) { h.Rate = n })
	knob("AFPACKET_HOLD_BATCH", 1, 256, func(n int) { h.Batch = n })
	return h
}()

// The frame size of a multi-buffer device is chainFrameSizeFor (portmtu.go):
// big enough to hold one dataplane pool buffer, so a super-frame arrives
// across frames that map one-to-one onto the chain it becomes. It is 4096
// and not 2048 in the default tier because a frame is handed out with 64
// bytes of headroom already taken, leaving 1984 writable -- and a chain TAIL
// carries a full 2048, having no headroom of its own. Sizing it to the buffer
// rather than the buffer plus that headroom silently drops every
// super-frame, which is exactly what it did.

// gsoFrames is how many chain frames a multi-buffer GSO device maps.
// packetio splits the region between the device's queues, so the default is
// 4096 receive and 4096 transmit frames -- 32 MiB per device, resident, and
// deep enough that a 256-packet vector of super-frames (17 frames each at the
// 64 KiB ceiling) never finds the pool empty in either direction.
//
// TERAPLANE_PKTIO_GSO_FRAMES overrides it. The floor keeps a typo from opening
// a device too shallow to hold one vector; the ceiling keeps one from mapping
// tens of gigabytes, which fails at Open in a way that reads as a packetio bug.
var gsoFrames, gsoFramesSet = func() (int, bool) {
	const def, lo, hi = 8192, 1024, 1 << 20
	if v := envknob.Get("PKTIO_GSO_FRAMES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= lo && n <= hi {
			return n, true
		}
		slog.Warn("pktio: ignoring TERAPLANE_PKTIO_GSO_FRAMES, out of range",
			"value", v, "min", lo, "max", hi, "using", def)
	}
	return def, false
}()

// hotplugGSOFrames is the same count for a hot-plugged port: one workload's
// interface, of which a Kubernetes node has one per pod. The region is
// resident, so at the configured-port depth every pod cost the daemon 32 MiB
// for it; at 2048 frames it is 8 MiB. Bulk TCP between pods measured the same
// at 1024, 2048, 4096 and 8192 frames (two-node k3s in VMs, three runs each,
// one and four streams, same node and across nodes), and a receive that finds
// the region empty leaves the packets in the kernel's ring for the next poll
// rather than dropping them. TERAPLANE_PKTIO_GSO_FRAMES, when set, sizes
// these ports too.
const hotplugGSOFramesDefault = 2048

func hotplugGSOFrames() int {
	if gsoFramesSet {
		return gsoFrames
	}
	return hotplugGSOFramesDefault
}

// bigFrames sizes the fallback receive region, whose frames are 64 KiB each.
const bigFrames = 1024

// One queue each: AF_PACKET's multi-queue is a PACKET_FANOUT group, a
// different steering model from the one-socket-per-interface shape every
// config here uses, and the config layer refuses queues > 1 on this driver.
//
// GSO is requested when this tree is configured for it, because the
// alternative is not "no offload" but software segmentation of every
// coalesced frame, measured here at about three times the CPU. WithGSO raises
// the backend's frame size to 64 KiB, so the frame count is what sizes the
// region: 1024 frames is 64 MiB per device, split between its queues.

// logPktioStatsAtClose registers the per-port summary every packetio-backed
// driver prints on the way down. Shared by the AF_PACKET and mlx5 openers so
// the two report the same things: an operator should not have to know which
// backend is underneath to read the same numbers.
func (r *Runner) logPktioStatsAtClose(ports []*pktio.Port) {
	// The receive mix: the scatter is paid per segmented
	// byte, and knowing what share of the traffic that is decides whether it
	// is worth avoiding. The loss counters ride along, because a handful of
	// TCP retransmits in a benchmark is either this plane dropping or the
	// rig hiccuping, and only these numbers can say which.
	for _, p := range ports {
		pp := p
		r.closeAll = append(r.closeAll, func() error {
			logPktioPortStats(pp)
			return nil
		})
	}
}

// logPktioPortStats prints one port's summary. A hot-plugged port gets the
// same lines when it is detached or the runner stops: on a Kubernetes node
// the pods' ports are where the traffic starts, and they are in no boot list.
func logPktioPortStats(pp *pktio.Port) {
	pk, by, sp, sb := pp.Mix()
	if d := pp.TxDropped + pp.TxErrors + pp.RxNoBuffer +
		pp.RxOversize + pp.RxMalformed + pp.TxBadDescriptor +
		pp.KernelDrops() + pp.RxSocketErrors; d > 0 {
		slog.Info("pktio loss", "interface", pp.Name(),
			"tx_dropped", pp.TxDropped, "tx_ring_full", pp.TxRingFull, "tx_errors", pp.TxErrors,
			"rx_no_buffer", pp.RxNoBuffer,
			"rx_oversize", pp.RxOversize, "rx_malformed", pp.RxMalformed,
			"tx_bad_descriptor", pp.TxBadDescriptor,
			"kernel_drops", pp.KernelDrops(), "rx_socket_errors", pp.RxSocketErrors)
	}
	if pk > 0 {
		var pctBytes uint64
		if by > 0 {
			pctBytes = 100 * sb / by
		}
		// sweeps and rx_holds read together: packets over (sweeps less
		// rx_holds) is how many packets a read took, which is what the
		// receive hold exists to keep above one under load.
		attrs := []any{"interface", pp.Name(),
			"packets", pk, "bytes", by,
			"segmented_packets", sp, "segmented_bytes", sb,
			"sweeps", pp.Sweeps, "rx_holds", pp.RxHolds,
			"segmented_pct_of_packets", 100 * sp / pk,
			"segmented_pct_of_bytes", pctBytes}
		// Only the low-latency ring has these: packets too big for a ring
		// slot, fetched from the socket queue one system call each.
		if copies, ok := pp.BackendCounter("socket_copies"); ok {
			attrs = append(attrs, "socket_copies", copies)
		}
		slog.Info("pktio receive mix", attrs...)
	}
	// Normally said while the port runs (Runner.RxRingMismatch); this covers
	// a port that closed before anything looked.
	if mm, _ := pp.BackendCounter("copy_mismatch"); mm > 0 && !pp.MismatchSaid.Swap(true) {
		warnRingMismatch(pp.Name(), mm)
	}
}

// openPktioAFPDevice opens one packetio AF_PACKET device and wraps it in the
// adapter, choosing the receive geometry. Preferred: multi-buffer receive
// over small frames, so a super-frame arrives across several instead of
// demanding one 64 KiB frame -- the copies are the same bytes either way, but
// they land in memory small enough to stay warm, and the region is sized like
// the traffic rather than like the largest possible packet. Falls back to
// one-big-frame receive, because a backend may refuse the combination -- and
// refusing it is the shape of the thing being asked for, so this has to keep
// working either way. Shared by the configured-port open and the
// ephemeral-port hot-plug, which must not drift apart in geometry: they
// differ only in frames, how many chain frames the region maps (gsoFrames
// for a configured port, hotplugGSOFrames for a hot-plugged one).
func openPktioAFPDevice(n string, poolBufSize, frames int) (*pktio.Port, error) {
	low := afpacketLowLatency()
	var (
		dev    *pktafp.Device
		gather bool
		err    error
	)
	if low {
		dev, gather, err = openPktioAFPGeometry(n, 1, 1, poolBufSize, frames, pktafp.WithLowLatency())
		if err != nil {
			// Run on the block ring rather than not at all: for a pod's
			// port, not opening is a pod with no network.
			slog.Warn("pktio: the low-latency receive ring did not open; "+
				"using the block ring, which adds up to a millisecond per hop",
				"interface", n, "err", err)
			low = false
		}
	}
	if !low {
		dev, gather, err = openPktioAFPGeometry(n, 1, 1, poolBufSize, frames)
	}
	if err != nil {
		return nil, err
	}
	p := pktio.NewPort(n, dev)
	if !gather {
		p.DisableGatherTx()
	}
	if low && !p.HoldUnderLoad() {
		slog.Warn("pktio: the receive queue cannot say what is waiting; "+
			"this port forwards packet by packet under load", "interface", n)
	}
	return p, nil
}

// openPktioAFPQueues opens one device with rx receive queues and tx transmit
// queues and returns tx ports, one per worker: port q is queue pair q for
// q < rx and a transmit-only queue above that. AF_PACKET's transmit is a
// synchronous sendmmsg on a socket with no shared state, so a per-worker
// socket is a transmit queue that needs no lock -- which is what lets a
// one-queue AF_PACKET port sit beside a 16-queue NIC. Receive stays at one
// queue: more would be a PACKET_FANOUT group, which the config layer does
// not offer on this driver.
//
// The device is opened once and closed once, by the runner, after every
// worker that drives one of its queues has stopped (NewPortOnQueue).
func (r *Runner) openPktioAFPQueues(cfg *config.Config, n string, rx, tx int, port uint16) ([]ioPort, error) {
	if !pktioAFPacketEnabled() {
		return nil, fmt.Errorf("afpacket %s: several transmit queues need the packetio "+
			"implementation; unset TERAPLANE_AFPACKET_PKTIO=0", n)
	}
	if err := r.ensureNetdevMTU(n, portNetdevMTU(cfg, n)); err != nil {
		return nil, fmt.Errorf("afpacket %w", err)
	}
	if afpacketLowLatencyAsked() {
		// Said per interface, not left to be noticed: the knob was set and
		// this port's round trips keep their milliseconds.
		slog.Warn("TERAPLANE_AFPACKET_LOW_LATENCY=1 does not apply to an AF_PACKET port with several "+
			"transmit queues: it keeps the block receive ring", "interface", n)
	}
	dev, gather, err := openPktioAFPGeometry(n, rx, tx, r.poolBufSize, gsoFrames)
	if err != nil {
		return nil, err
	}
	if dev.NumRxQueues() < rx || dev.NumTxQueues() < tx {
		dev.Close()
		return nil, fmt.Errorf("afpacket %s: asked for %d receive and %d transmit queues and the "+
			"device made %d and %d", n, rx, tx, dev.NumRxQueues(), dev.NumTxQueues())
	}
	r.closeAll = append(r.closeAll, dev.Close)
	out := make([]ioPort, tx)
	ports := make([]*pktio.Port, tx)
	for q := 0; q < tx; q++ {
		p := pktio.NewPortOnQueue(n, dev, q)
		if !gather {
			p.DisableGatherTx()
		}
		p.Port = port
		ports[q] = p
		out[q] = p
		r.trackPktioPort(port, p) // TxDrops/RxOversize/KernelRxDrops
	}
	if err := r.checkPortFrame(cfg, n, "afpacket", ports[0].MaxFrame()); err != nil {
		return nil, err
	}
	r.logPktioStatsAtClose(ports)
	slog.Info("afpacket via packetio (multi-queue transmit)", "interface", n,
		"rx_queues", rx, "tx_queues", tx, "backend", ports[0].Backend(),
		"offload", ports[0].GSOEnabled(), "max_frame", ports[0].MaxFrame(),
		"multibuf", ports[0].MultiBufReceive(), "gather_tx", ports[0].GatherTxActive())
	return out, nil
}

// openPktioAFPGeometry opens the device with rx receive and tx transmit
// queues, walking the offload fallback chain, and reports whether gather
// transmit is to be used on it. The frame count scales with the queue count
// because packetio splits one region evenly between every queue: sixteen
// transmit queues at the one-queue count would leave each with a sixteenth
// of the depth it was sized for.
func openPktioAFPGeometry(n string, rx, tx, poolBufSize, frames int, extra ...pktafp.Option) (*pktafp.Device, bool, error) {
	// Promiscuous, like mlx5 and dpdk: the dataplane joins no multicast group
	// on the NIC, so without it the hardware filter drops IPv6 neighbour
	// solicitations, routing-protocol multicast and bridged frames before the
	// socket sees them (see afxdp/promisc_linux.go for the IPv6 trial that
	// found it). The kernel releases the membership with the socket.
	//
	// WithAllowDown: a port opens whatever its link. One that is down, set
	// down or without carrier, is simply not eligible until it comes up
	// (link.go follows it); refusing it took the whole dataplane with it,
	// at boot and in a commit that restarts the ports. Receive is one queue
	// here, which is all packetio opens on a down interface.
	queues := []pktafp.Option{pktafp.WithRxQueues(rx), pktafp.WithTxQueues(tx), pktafp.WithPromiscuous(),
		pktafp.WithAllowDown()}
	queues = append(queues, extra...) // the receive ring: every geometry below takes the same one
	// A plain frame holds one packet whole; the ring delivers up to its 64 KiB
	// block either way, so the size only decides how much the region maps.
	plainFrame := tierFrameSize(poolBufSize)
	chainFrame := chainFrameSizeFor(poolBufSize)
	scale := func(frames, frameSize int) pktafp.Option {
		// Keep each queue's share at the one-queue-pair figure, within the
		// backend's region ceiling; above it every queue gets less rather
		// than the open failing.
		f := frames * (rx + tx) / 2
		if bytes := int64(f) * int64(frameSize); bytes > pktafpRegionCeiling {
			f = int(pktafpRegionCeiling / int64(frameSize))
		}
		return pktafp.WithFrames(f)
	}
	open := func(opts ...pktafp.Option) (*pktafp.Device, error) {
		return pktafp.Open(n, append(queues, opts...)...)
	}
	if !afpacket.GSOConfigured() {
		dev, err := open(pktafp.WithFrameSize(plainFrame), scale(pktafpDefaultFrames, plainFrame))
		return dev, false, err
	}
	dev, err := open(pktafp.WithGSO(), pktafp.WithMultiBuffer(),
		pktafp.WithFrameSize(chainFrame), scale(frames, chainFrame))
	if err != nil {
		// Which of the two fallbacks is in force, and why: without this
		// the startup line reports multibuf=false gather_tx=false for a
		// refusing backend, an old library, and the A/B knob alike.
		slog.Warn("pktio: backend refused multi-buffer receive; falling "+
			"back to one 64 KiB frame per packet, which costs a copy of "+
			"every super-frame", "interface", n, "err", err)
		dev, err = open(pktafp.WithGSO(), scale(bigFrames, 1<<16))
	}
	if err != nil {
		// Neither offload geometry opened -- an old kernel, a memlock
		// limit, a restricted container. Forward without offload rather
		// than refuse to run: the native implementation degrades exactly
		// this way (GSO ring, then plain ring, then recvmmsg), and losing
		// that here would mean a router that used to start slower now
		// does not start at all.
		slog.Warn("pktio: no offload-capable device; falling back to a "+
			"plain socket. Segmentation now happens in software, which "+
			"this tree measures at about three times the CPU of carrying "+
			"a super-frame whole", "interface", n, "err", err)
		dev, err = open(pktafp.WithFrameSize(plainFrame), scale(pktafpDefaultFrames, plainFrame))
		return dev, false, err
	}
	// The A/B knob for the zero-copy transmit path: force the copying path
	// so the two can be compared on the same binary.
	gather := envknob.Get("PKTIO_GATHER_TX") != "0"
	probe := pktio.NewPortOnQueue(n, dev, 0)
	if probe.MultiBufReceive() && !(gather && probe.GatherTxActive()) {
		// Small receive frames and gather egress only work as a pair: a
		// super-frame that arrives across 4 KiB frames must leave as
		// gathered caller memory, because no 4 KiB transmit frame can
		// carry it whole. Without TransmitGather -- older packetio, or
		// the knob above -- fall back to the one-big-frame device, where
		// the copying transmit still fits every packet.
		dev.Close()
		dev, err = open(pktafp.WithGSO(), scale(bigFrames, 1<<16))
		if err != nil {
			return nil, false, err
		}
		gather = false
	}
	return dev, gather, nil
}

// packetio's own AF_PACKET defaults, restated so the queue scaling above
// has a base: 4096 frames (of 2 KiB in the default tier), and a region of at
// most 512 MiB.
const (
	pktafpDefaultFrames = 4096
	pktafpRegionCeiling = 512 << 20
)

// openMultiPktioAFPacket opens one packetio AF_PACKET device per interface and
// bundles them into the neutral adapter's MultiPort.
func (r *Runner) openMultiPktioAFPacket(cfg *config.Config, ifNames []string) (ioPort, error) {
	// Each device maps its own frame memory and the adapter copies across the
	// boundary, which costs about 50 ns on a 1500-byte packet and nothing
	// measurable on a small one. Sharing one region with the dataplane pool
	// removes that copy -- an earlier version had it working -- but it needs a
	// caller-owned-region API that packetio deliberately held back for its own
	// review, so the version here is the one with a copy. See
	// docs/RESULTS-PKTIO-AFPACKET.md; the in-place implementation is in the
	// history at d4f05a1 if the API lands.
	ports := make([]*pktio.Port, len(ifNames))
	for i, n := range ifNames {
		if err := r.ensureNetdevMTU(n, portNetdevMTU(cfg, n)); err != nil {
			for _, q := range ports[:i] {
				q.Close()
			}
			return nil, fmt.Errorf("afpacket %w", err)
		}
		p, err := openPktioAFPDevice(n, r.poolBufSize, gsoFrames)
		if err != nil {
			for _, q := range ports[:i] {
				q.Close()
			}
			return nil, err
		}
		ports[i] = p
		r.closeAll = append(r.closeAll, p.Close)
	}
	// The backend's own limit, not the frame size: it reserves headroom and
	// reports the remainder. Refuse at Open if it cannot carry the largest
	// frame this port's mtu needs, because the alternative is dropping big
	// packets at run time and counting them as if the wire had done it.
	for _, p := range ports {
		if err := r.checkPortFrame(cfg, p.Name(), "afpacket", p.MaxFrame()); err != nil {
			for _, q := range ports {
				q.Close()
			}
			return nil, err
		}
	}
	r.logPktioStatsAtClose(ports)
	mp := pktio.NewMultiPort(ports...)
	r.pktioMulti = mp // enables ephemeral-port hot-plug (AttachPort/DetachPort)
	if afpacketLowLatency() {
		// Set whether or not a port here took the ring: a port hot-plugged
		// later may, and the hold only ever applies to ports that did.
		mp.Hold = afpacketHold
	}
	for i, p := range ports {
		r.trackPktioPort(uint16(i), p) // port -> adapter, for kernel RX-ring drops
	}
	// Say so: which implementation is under an interface is otherwise
	// invisible, and a run measured against the wrong one is worse than no
	// measurement.
	slog.Info("afpacket via packetio (default; TERAPLANE_AFPACKET_PKTIO=0 reverts)",
		"interfaces", ifNames, "backend", ports[0].Backend(),
		"offload", ports[0].GSOEnabled(), "max_frame", ports[0].MaxFrame(),
		"multibuf", ports[0].MultiBufReceive(), "gather_tx", ports[0].GatherTxActive())
	if afpacketLowLatency() {
		slog.Info("afpacket low-latency receive (default; TERAPLANE_AFPACKET_LOW_LATENCY=0 reverts)",
			"interfaces", ifNames, "ring", ports[0].Holds(),
			"hold", mp.Hold.Hold, "hold_rate_per_ms", mp.Hold.Rate, "hold_batch", mp.Hold.Batch)
	} else {
		// Said for the same reason as the line above: a run measured on the
		// wrong ring is worse than no measurement.
		slog.Info("afpacket block receive ring (TERAPLANE_AFPACKET_LOW_LATENCY=0): "+
			"a packet waits up to a millisecond at each hop", "interfaces", ifNames)
	}
	mp.PollTimeout = afpacketRxTimeout // idle poll cap = locally-originated TX latency floor
	// Ask the port rather than assume: a device opened without GSO, or one
	// whose backend does not implement both offload directions, answers false
	// and the graph segments in software at that egress. Then ask the netdev
	// which super-frame types it segments (afpacketGSOTypes): the rest are
	// segmented in software too.
	r.portGSO = make([]uint8, len(ports))
	for i, p := range ports {
		r.portGSO[i] = afpacketGSOTypes(p.Name(), p.GSOEnabled())
		warnUDPGSOReceive(p.Name(), p.GSOEnabled())
	}
	return mp, nil
}
