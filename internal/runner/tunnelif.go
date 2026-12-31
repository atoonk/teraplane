package runner

// Userspace tunnel terminator interfaces in the runner (docs/DESIGN-TAILSCALE.md).
// A tunnel-terminator device (Tailscale today, static WireGuard next) is a
// VIRTUAL routed interface: it has an ifID, a table, addresses, ACLs and NAT
// like any interface, but no kernel netdev, no port, and no MAC of its own.
// WireGuard is terminated in userspace (package tundev), so:
//
//	ingress: tundev queue -> tunnelSource.drainTunnels -> TunnelRxBatch -> ip4-input (InputIf = ifID)
//	egress:  graph tx -> tunnelSplitSink -> the interface's tundev queue -> wireguard
//
// Egress uses a SPLITTER sink rather than a change to the tx node: the runner
// wraps the physical sink so packets whose OutputIf names a tunnel interface
// are peeled off to that device, and everything else goes to the wire
// untouched. Nothing on the physical hot path changes, and the wrapper is only
// installed when a tunnel-terminator interface is configured.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/bits"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/eventfd"
	"github.com/atoonk/teraplane/internal/tundev"
)

// stageProfile holds the process-wide /debug/stageprofile state. The handler is
// registered ONCE on http.DefaultServeMux (a second HandleFunc on the same
// pattern panics, and runner.Start builds a fresh Runner on every config
// commit); it profiles whichever Runner is current via the atomic pointer, and
// serializes requests so two concurrent Arm/Disarm windows cannot corrupt each
// other.
var stageProfile struct {
	once    sync.Once
	mu      sync.Mutex
	current atomic.Pointer[Runner]
}

// registerStageProfile exposes the dataplane's own per-node cycle profiler
// (internal/dataplane/profiler.go) on the LIVE daemon at
// /debug/stageprofile?ms=NNN. Arms profiling on every worker, samples for ms,
// then reports the fleet totals. The rdtsc bracket cost is calibrated and
// subtracted (ProfileOverhead).
func (r *Runner) registerStageProfile() {
	stageProfile.current.Store(r)
	stageProfile.once.Do(func() {
		http.HandleFunc("/debug/stageprofile", stageProfileHandler)
	})
}

func stageProfileHandler(w http.ResponseWriter, req *http.Request) {
	r := stageProfile.current.Load()
	if r == nil {
		http.Error(w, "no dataplane", http.StatusServiceUnavailable)
		return
	}
	ms := 1000
	if v := req.URL.Query().Get("ms"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 10000 {
			ms = n
		}
	}
	// One profiling window at a time: Arm/sample/Disarm on shared worker state.
	stageProfile.mu.Lock()
	defer stageProfile.mu.Unlock()
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.ArmProfiling() })
	time.Sleep(time.Duration(ms) * time.Millisecond)
	type snap struct {
		stats []dataplane.StageStat
		over  uint64
	}
	snaps := make([]snap, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		dp.DisarmProfiling()
		snaps[i] = snap{stats: dp.StageProfile(), over: dp.ProfileOverhead()}
	})
	fmt.Fprintf(w, "window_ms=%d workers=%d bracket_overhead_cycles=%d\n",
		ms, len(snaps), snaps[0].over)
	// Fleet totals per node: vectors and cycles/packet (mean over workers).
	type agg struct {
		vec   uint64
		cyc   float64
		calls uint64
		n     int
	}
	tot := map[string]*agg{}
	for _, s := range snaps {
		for _, st := range s.stats {
			a := tot[st.Name]
			if a == nil {
				a = &agg{}
				tot[st.Name] = a
			}
			a.vec += st.Vectors
			a.calls += st.Calls
			a.cyc += st.CyclesPerVec
			a.n++
		}
	}
	names := make([]string, 0, len(tot))
	for k := range tot {
		names = append(names, k)
	}
	sort.Slice(names, func(i, j int) bool {
		return tot[names[i]].cyc/float64(max(tot[names[i]].n, 1)) >
			tot[names[j]].cyc/float64(max(tot[names[j]].n, 1))
	})
	fmt.Fprintf(w, "%-22s %14s %12s %14s %10s\n", "NODE", "VECTORS", "CALLS", "CYC/PKT(mean)", "VEC/CALL")
	for _, nm := range names {
		a := tot[nm]
		vc := float64(a.vec) / float64(max(a.calls, 1))
		fmt.Fprintf(w, "%-22s %14d %12d %14.1f %10.1f\n", nm, a.vec, a.calls, a.cyc/float64(max(a.n, 1)), vc)
	}
}

// tunnelSplitSink dispatches a frame between the physical sink and per-interface
// userspace tunnel sinks, keyed by OutputIf.
//
// The sink table is published atomically: the engine registers a device after
// the workers are running, and a worker reads the table once per frame.
//
// A packet for a tunnel interface belongs to that interface's device and to
// nothing else. When the interface has no device (its node is stopped, failed
// to start, or has not started yet) the packet is dropped here and counted as
// tunnel-down. It is never handed to the physical sink: a MultiPort would free
// it, but a router with one physical interface and several queues gives each
// worker the raw port as its sink, and a raw port transmits whatever it is
// handed. The packet meant for the tunnel would leave the NIC unencrypted.
type tunnelSplitSink struct {
	base dataplane.Sink
	// tun marks the userspace tunnel interfaces, indexed by ifID. Fixed when
	// the runner is built, which is the only time such an interface is
	// created, so a worker reads it without synchronisation.
	tun   []bool
	table atomic.Pointer[[]dataplane.Sink] // indexed by ifID; nil entry = no device attached
	open  []*dataplane.Frame               // per-ifID open frame during one Write (worker-only scratch)
}

// ResetAfterPanic forgets the packets of a Write that did not come to its end. The pool has them back.
func (s *tunnelSplitSink) ResetAfterPanic() { clear(s.open) }

// newTunnelSplitSink wraps base for the tunnel interfaces ifIDs.
func newTunnelSplitSink(base dataplane.Sink, ifIDs ...uint16) *tunnelSplitSink {
	s := &tunnelSplitSink{base: base}
	n := 0
	for _, id := range ifIDs {
		n = max(n, int(id)+1)
	}
	s.tun = make([]bool, n)
	for _, id := range ifIDs {
		s.tun[id] = true
	}
	t := make([]dataplane.Sink, n)
	s.table.Store(&t)
	return s
}

// set registers (or clears, with nil) the sink for one tunnel interface, and
// reports whether ifID is one. Copy-on-write so a concurrent reader keeps a
// consistent view.
func (s *tunnelSplitSink) set(ifID uint16, sink dataplane.Sink) bool {
	if int(ifID) >= len(s.tun) || !s.tun[ifID] {
		return false
	}
	old := *s.table.Load()
	t := make([]dataplane.Sink, len(old))
	copy(t, old)
	for int(ifID) >= len(t) {
		t = append(t, nil)
	}
	t[ifID] = sink
	s.table.Store(&t)
	return true
}

// Write implements dataplane.Sink.
func (s *tunnelSplitSink) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	tun := s.tun
	// Fast path: nothing in this frame is for a tunnel (the common case even
	// with tailscale configured, since most traffic is wire-to-wire).
	tunnel := false
	for i := 0; i < f.N; i++ {
		if o := int(dp.Pool.Meta(f.Buffers[i]).OutputIf); o < len(tun) && tun[o] {
			tunnel = true
			break
		}
	}
	if !tunnel {
		s.base.Write(dp, f)
		return
	}
	t := *s.table.Load() // never shorter than tun
	// Split: build one frame per destination sink, keep the rest for the wire.
	// s.open is worker-local scratch indexed by ifID (a handful of tunnel
	// interfaces at most), reused across Writes so the split path allocates
	// nothing per vector.
	if len(s.open) < len(t) {
		s.open = append(s.open, make([]*dataplane.Frame, len(t)-len(s.open))...)
	}
	keep := 0
	for i := 0; i < f.N; i++ {
		id := f.Buffers[i]
		o := dp.Pool.Meta(id).OutputIf
		if int(o) >= len(tun) || !tun[o] {
			f.Buffers[keep] = id // compact in place: stays for the base sink
			keep++
			continue
		}
		if t[o] == nil {
			// A tunnel with no device. FreeChain, not Free: a GSO super-frame
			// dropped here would otherwise leak its tails.
			dp.Drops[dataplane.ErrTunnelDown]++
			dp.Pool.FreeChain(id)
			continue
		}
		g := s.open[o]
		if g == nil {
			g = dp.GetFrame()
			s.open[o] = g
		}
		g.Buffers[g.N] = id
		g.N++
		if g.N == dataplane.MaxFrame { // full: hand it off and start a new one
			t[o].Write(dp, g)
			dp.PutFrame(g) // ours (GetFrame'd), and the sink has copied out
			s.open[o] = nil
		}
	}
	for o, g := range s.open {
		if g == nil {
			continue
		}
		t[o].Write(dp, g) // the sink frees the BUFFERS (synchronously, copy-out)
		dp.PutFrame(g)    // ...but the frame is ours: we GetFrame'd it
		s.open[o] = nil
	}
	f.N = keep
	if keep > 0 {
		s.base.Write(dp, f)
	}
	// Never PutFrame(f) here: the input frame belongs to RunPending, which
	// recycles every dispatched frame after its node returns. Recycling it here
	// as well put the same frame on the free list twice, so two later nodes
	// were handed the SAME frame and overwrote each other's buffer IDs. That
	// double-recycle fired exactly when a frame was 100% tunnel-bound (a pure
	// ACK train under load) and silently lost ~12% of tunnel egress with no
	// drop counter anywhere. Ownership rule: a sink never recycles its input
	// frame; it only consumes the buffers.
}

// Close implements dataplane.Sink; the tunnel devices own their own lifecycle.
func (s *tunnelSplitSink) Close() error { return s.base.Close() }

// tunnelTermIfNames returns the configured userspace tunnel-terminator
// interfaces (tailscale and wireguard), sorted. They share the splitter sink,
// the ingress drain source, and the outer-transport TX shards.
func tunnelTermIfNames(cfg *config.Config) []string {
	var out []string
	for _, n := range sortedIfNames(cfg) {
		if cfg.Interfaces[n].Tailscale != nil || cfg.Interfaces[n].Wireguard != nil {
			out = append(out, n)
		}
	}
	return out
}

// programTailscale creates the virtual interface for each configured tailscale
// device and applies its logical config (table, MTU; addresses come from the
// tailnet, not the config). Mirrors programLoopbacks.
func (r *Runner) programTailscale(dp *dataplane.Dataplane, cfg *config.Config) {
	// TERAPLANE_TUNNEL_GRO=1 turns on tunnel-ingress TCP aggregation
	// (dataplane/tunnelgro.go): decrypted same-flow TCP trains merge into GSO
	// chains and traverse the graph once. Off by default while it earns its
	// numbers on the rig; the aggregation applies per worker that drains
	// tunnels, so programming it here (per-dataplane, tailscale present)
	// keeps every other configuration untouched.
	if envknob.Get("TUNNEL_GRO") == "1" {
		dp.SetTunnelGRO(true)
	}
	for _, name := range tunnelTermIfNames(cfg) {
		ifc := cfg.Interfaces[name]
		ifID := dp.AddTunnelInterface(tsIfaceMAC(name))
		r.IfIDs[config.LogicalIf{Device: name}] = ifID
		// Record the port so egress resolution can tell "this destination
		// leaves through a tunnel" from "this destination leaves through a
		// NIC". A tunnel exists only inside the forwarding graph, so anything
		// that would otherwise write straight to a kernel socket (the host
		// stack's egress) has to inject into the graph instead.
		if r.tunnelPorts == nil {
			r.tunnelPorts = map[uint16]bool{}
		}
		r.tunnelPorts[ifID] = true // a tunnel interface's port == its ifID
		// The default is the interface's own in the dataplane, so an mtu taken
		// out of the config live, or put back by a revert, is this again and
		// not 1500.
		dp.SetInterfaceDefaultMTU(ifID, tundev.DefaultMTU)
		// No addresses: the tailnet assigns the node's address, and the engine
		// programs it once the node registers.
		r.programLogical(dp, ifID, logicalCfg{ifc.Table, nil, "", ifc.MTU, ifc.TCPMSS})
	}
}

// tsIfaceMAC derives the stable synthetic MAC a tailscale interface uses for
// its adjacencies. There is no real L2 on a tunnel: ip4-rewrite still prepends
// an Ethernet header, which the device strips before handing the bare IP packet
// to wireguard (tundev.Sink). Locally administered, derived from the name so it
// is stable across restarts.
func tsIfaceMAC(name string) [6]byte {
	mac := [6]byte{0x02, 0x74, 0x73, 0, 0, 0} // 02:ts:...
	h := uint32(2166136261)
	for i := 0; i < len(name); i++ {
		h = (h ^ uint32(name[i])) * 16777619
	}
	mac[3] = byte(h >> 16)
	mac[4] = byte(h >> 8)
	mac[5] = byte(h)
	return mac
}

// programWireguard creates the virtual interface for each configured
// wireguard device and applies its logical config. Mirrors programTailscale,
// with one deliberate difference: a wireguard interface's addresses are
// CONFIGURED (static peers, no control plane to learn from), so they take the
// normal programLogical path — connected + local routes like any routed
// interface.
func (r *Runner) programWireguard(dp *dataplane.Dataplane, cfg *config.Config) {
	for _, name := range sortedIfNames(cfg) {
		ifc := cfg.Interfaces[name]
		if ifc.Wireguard == nil {
			continue
		}
		ifID := dp.AddTunnelInterface(wgIfaceMAC(name))
		r.IfIDs[config.LogicalIf{Device: name}] = ifID
		if r.tunnelPorts == nil {
			r.tunnelPorts = map[uint16]bool{}
		}
		r.tunnelPorts[ifID] = true                                  // a tunnel interface's port == its ifID
		dp.SetInterfaceDefaultMTU(ifID, tundev.WireguardDefaultMTU) // as for tailscale above
		r.programLogical(dp, ifID, logicalCfg{ifc.Table, ifc.Addrs, "", ifc.MTU, ifc.TCPMSS})
	}
}

// wgIfaceMAC derives the stable synthetic MAC a wireguard interface uses for
// its adjacencies, exactly like tsIfaceMAC (02:77:67 = "wg"): there is no real
// L2 on the tunnel, and tundev.Sink strips the header before encrypting.
func wgIfaceMAC(name string) [6]byte {
	mac := [6]byte{0x02, 0x77, 0x67, 0, 0, 0} // 02:wg:...
	h := uint32(2166136261)
	for i := 0; i < len(name); i++ {
		h = (h ^ uint32(name[i])) * 16777619
	}
	mac[3] = byte(h >> 16)
	mac[4] = byte(h >> 8)
	mac[5] = byte(h)
	return mac
}

// UDPPortBusy reports whether a dataplane UDP port already has a live claim
// (a tailscale dataplane transport or another wireguard bind). Config
// validation prevents collisions between configured transports; this is the
// runtime backstop for the claims validation cannot see, because
// ClaimUDPPort itself is last-writer-wins and a silent steal blackholes the
// earlier claimant.
func (r *Runner) UDPPortBusy(port uint16) bool {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	return r.udpClaimed[port]
}

// noteUDPClaim tracks the claim registry behind UDPPortBusy.
func (r *Runner) noteUDPClaim(port uint16, claimed bool) {
	r.mapMu.Lock()
	if r.udpClaimed == nil {
		r.udpClaimed = map[uint16]bool{}
	}
	if claimed {
		r.udpClaimed[port] = true
	} else {
		delete(r.udpClaimed, port)
	}
	r.mapMu.Unlock()
}

// wrapSink installs the tunnel egress splitter around a worker's physical sink
// when any userspace tunnel interface (tailscale, wireguard) is configured, and
// records it so the engine can attach devices later. The splitter is told every
// such interface, so it holds their packets back from the wire from the first
// frame, before any device exists. With no tunnel interface it returns base
// unchanged, so nothing pays for the feature.
func (r *Runner) wrapSink(cfg *config.Config, base dataplane.Sink) dataplane.Sink {
	if len(tunnelTermIfNames(cfg)) == 0 {
		return base
	}
	var ifIDs []uint16
	for _, n := range tunnelTermIfNames(cfg) {
		if id, ok := r.IfIDs[config.LogicalIf{Device: n}]; ok {
			ifIDs = append(ifIDs, id)
		}
	}
	s := newTunnelSplitSink(base, ifIDs...)
	r.tunnelSplitters = append(r.tunnelSplitters, s)
	return s
}

// SetTunnelSink attaches (or with nil detaches) the egress queue for a
// tailscale interface on every worker. Callers serialize through e.mu (the
// splitter's set is copy-on-write: safe against concurrent readers, but two
// concurrent writers would lose an update); readers are lock-free. The
// sink table is copy-on-write (set publishes a new slice atomically), so a
// worker mid-Write keeps a consistent view. Contrast SetTunnelIngress,
// which must run on the worker because it mutates the poll set.
func (r *Runner) SetTunnelSink(ifID uint16, sink dataplane.Sink) {
	for _, s := range r.tunnelSplitters {
		if !s.set(ifID, sink) {
			// Cannot happen while the splitter and the engine both take the
			// tunnel interfaces from the config the runner was built with.
			slog.Error("tunnel sink for an interface the splitter does not know as a tunnel", "ifID", ifID)
			return
		}
	}
}

// SetTailscaleAddrs programs the addresses a tailnet assigned to a tailscale
// interface. Unlike every other interface these are LEARNED at runtime (control
// plane assigned, DHCP-like), so they arrive after the config was applied. Runs
// through the worker mailbox on every worker, so it never races the hot path.
//
// Declarative: the given set replaces what was programmed for this interface.
// The control plane can reassign a node's address (a re-registration, a new
// state dir), and an address left behind would stay a LOCAL route: traffic to
// it would be swallowed by this router instead of reaching whichever tailnet
// node holds it now.
func (r *Runner) SetTailscaleAddrs(ifID uint16, addrs []netip.Prefix) {
	r.tsAddrMu.Lock() // not while Rebind is between two tables
	defer r.tsAddrMu.Unlock()
	r.mapMu.Lock()
	if r.tsAddrs == nil {
		r.tsAddrs = map[uint16][]netip.Prefix{}
	}
	old := r.tsAddrs[ifID]
	r.tsAddrs[ifID] = append([]netip.Prefix(nil), addrs...)
	r.mapMu.Unlock()

	r.Exec(func(dp *dataplane.Dataplane) { applyTailscaleAddrs(dp, ifID, old, addrs) })
}

// applyTailscaleAddrs moves one worker's dataplane from the old address set to
// the new one (see SetTailscaleAddrs).
func applyTailscaleAddrs(dp *dataplane.Dataplane, ifID uint16, old, addrs []netip.Prefix) {
	for _, a := range old { // withdraw what the tailnet no longer assigns
		if containsPrefix(addrs, a) {
			continue
		}
		if a.Addr().Is4() {
			dp.RemoveInterfaceAddr(ifID, be32(a.Addr()), 32)
		} else {
			dp.RemoveInterfaceAddr6(ifID, dataplane.IP6(a.Addr().As16()), 128)
		}
	}
	for _, a := range addrs {
		// LOCAL only, deliberately no connected route. A tailnet address is a
		// host route (/32, /128), so a connected insert for the same prefix
		// would overwrite the local entry with a GLEAN adjacency and the
		// node's own address would stall behind ARP on an interface that has
		// no L2. Peers are reached by the tailnet routes instead, which are
		// RIB routes of the source `tailscale` (engine/tailscale_routes.go).
		if a.Addr().Is4() {
			dp.SetInterfaceAddr(ifID, be32(a.Addr()))
		} else {
			dp.SetInterfaceAddr6(ifID, dataplane.IP6(a.Addr().As16()))
		}
	}
}

func containsPrefix(s []netip.Prefix, p netip.Prefix) bool {
	for _, x := range s {
		if x == p {
			return true
		}
	}
	return false
}

// TunnelDevice is the ingress half of a userspace tunnel terminator, as the
// runner needs it (kept as an interface so the runner does not depend on the
// terminator package).
type TunnelDevice interface {
	// DrainInbound hands up to max decrypted inner packets from one shard to fn.
	// Called on the forwarding worker goroutine that owns that shard.
	DrainInbound(shard, max int, fn func(pkt []byte)) int
	// HasInbound reports whether DrainInbound would deliver anything for a shard,
	// so an idle loop iteration can skip the batch setup entirely.
	HasInbound(shard int) bool
	// WakeFD is a descriptor that becomes readable when the terminator has
	// packets waiting for a shard, so the shard's worker can park on it together
	// with its ports. -1 if unavailable.
	WakeFD(shard int) int
	// ClearWake consumes a pending wake signal for a shard; used to disarm a
	// stale signal after a wake that found nothing queued.
	ClearWake(shard int)
	// NumShards is how many inbound shards this device fans out across.
	NumShards() int
	// SetDirectDrain registers (nil clears) a shard's direct sink: the on-core
	// fastpath hands decrypted packets straight to the shard's own worker,
	// bypassing the inbound queue. fn runs on that worker's goroutine and must
	// copy synchronously.
	SetDirectDrain(shard int, fn func(pt []byte) bool)
}

// pollSource is a packet source whose non-blocking sweep and idle wait can be
// driven separately, so one worker can service its ports AND a userspace queue
// in the same loop. afpacket.MultiPort implements it.
type pollSource interface {
	Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int
	Wait(d time.Duration) bool
	WaitTimeout() time.Duration
	AddWaitFD(fd int)
}

// tunnelSource wraps a worker's packet source so the worker DRAINS tunnel ingress
// itself, on its own goroutine, instead of the terminator handing packets over
// through the command mailbox.
//
// The mailbox path costs a global lock plus a round-trip that only completes
// when the worker returns from its RX poll, so a tunnel writer was capped at
// roughly one packet per poll timeout (measured: ~750 pps, ~7 Mbit/s). Draining
// here removes both: wireguard's goroutine only enqueues, and a whole burst is
// injected per iteration.
type tunnelSource struct {
	base    dataplane.Source
	devices atomic.Pointer[[]tunnelIngress] // published copy-on-write
	outer   *outerTxQueue                   // worker 0 only: outer-transport TX queue
	// shard is which inbound shard of every registered device THIS worker drains.
	// A packet is routed to a shard by its inner (src,dst) IP pair, so a flow
	// stays on one shard/worker and keeps its order; sharding lifts the old
	// worker-0-only forwarding funnel (round 58). shard 0 with one shard is the
	// original single-drainer behaviour.
	shard int
}

// outerTxQueue carries fully-built outer IP/UDP datagrams (either family) (the tunnel's
// ENCRYPTED traffic) from magicsock's send goroutines to the forwarding worker,
// which injects them in bursts. This replaces a synchronous mailbox round-trip
// per datagram, which capped the outer transport at a few thousand packets per
// second: the whole reason `transport dataplane` was slow while being loss-free.
//
// SHARDED, one queue per forwarding worker. It was a SINGLE queue owned by
// worker 0, and that made the send direction structurally different from the
// receive direction: RSS spreads inbound ciphertext across every worker, each
// decrypts on its own core with no shared lock, and that path reaches ~20M pps.
// Outbound, all 48 workers converged on one mutex, paid an eventfd syscall PER
// PACKET, and one worker drained the lot -- measured ceiling ~1.1M pps with the
// router only 41% busy, i.e. the plumbing after encryption was the wall, not
// the crypto. Sharding gives the send path the same shape the receive path
// already had.
//
// The mutex is real contention, NOT a formality: producers pick a shard
// ROUND-ROBIN (see pick), so a batch is routinely enqueued by one worker and
// drained by another. An earlier version of this comment claimed each shard was
// enqueued and drained by the same worker and was therefore uncontended; that
// was never true of the code. What sharding bought was N mutexes instead of
// one, not per-core locality -- see pick's comment for why the worker identity
// is not available at the enqueue point.
type outerTxQueue struct {
	mu   sync.Mutex
	pkts [][]byte // producer side, under mu
	wake *eventfd.Wakeup

	// drain/drainOff are the consumer side, touched ONLY by the owning
	// worker, so pacing a burst across several turns costs no lock and no
	// copy: the two slices are swapped when the consumer runs dry, and the
	// producer inherits the emptied array.
	drain    [][]byte
	drainOff int
}

// outerTxShards is the per-worker fan-out of the outer transport queue.
type outerTxShards struct {
	q []*outerTxQueue
}

// pick chooses a shard BY DESTINATION, so one peer's ciphertext always takes
// one queue and one drainer: per-peer FIFO all the way to the NIC. QueueUDP is
// reached deep inside SendBuffers -> bind -> magicsock, which has no worker
// identity to thread through, so a packet may be queued by one worker and
// drained by another; that cross-core enqueue/drain is not the cost that
// mattered (before sharding EVERY packet went through worker 0's one mutex; N
// shards means N mutexes, N eventfds and N drainers, and producer/shard
// affinity -- TERAPLANE_OUTERTX_SELF, round 117 -- moved nothing).
//
// This was round-robin until the WireGuard encrypt ladder: RR sprays one
// peer's batches across queues whose drains skew independently, so the peer
// receives its nonces out of order by up to the queue depth and drops
// everything past its 8128-packet replay window as replays. Order is a
// per-DESTINATION property, so the shard choice must be one too. Distinct
// peers still spread across shards, which is what the sharding was for.
func (s *outerTxShards) pick(dst netip.AddrPort) *outerTxQueue {
	if s == nil || len(s.q) == 0 {
		return nil
	}
	if outerTxRoundRobin {
		// A/B INSTRUMENT ONLY (TERAPLANE_OUTERTX_PICK=rr). Restores the old
		// round-robin spread, which reorders one peer's nonce stream past its
		// replay window and loses packets SILENTLY at the far peer. Never a
		// production setting: it exists so the order/throughput trade-off can
		// be measured on the same binary.
		return s.q[int(outerTxRR.Add(1))%len(s.q)]
	}
	a := dst.Addr().As16()
	h := uint32(2166136261)
	for _, b := range a {
		h = (h ^ uint32(b)) * 16777619
	}
	h = (h ^ uint32(dst.Port())) * 16777619
	return s.q[int(h)%len(s.q)]
}

// outerTxRoundRobin is the A/B instrument described in pick.
var outerTxRoundRobin = envknob.Get("OUTERTX_PICK") == "rr"

var outerTxRR atomic.Uint32

// outerTxCap bounds the queue so a stalled worker cannot hold unbounded memory.
// At tunnel line rate the worker drains every loop, so depth stays tiny; the cap
// only matters when forwarding has genuinely wedged.
const outerTxCap = 8192

// enqueue hands one built datagram to the worker. Called from magicsock's send
// goroutines; ownership of pkt transfers (never reused by the caller).
func (q *outerTxQueue) enqueue(pkt []byte) error {
	q.mu.Lock()
	if len(q.pkts) >= outerTxCap {
		q.mu.Unlock()
		return errOuterTxFull // the caller (tsconn) counts this in OuterTxErrs
	}
	// Signal only on the 0->1 transition. The eventfd write is a SYSCALL, and
	// paying it per packet is exactly the cost AF_XDP exists to avoid: at
	// multi-Mpps it dominated the send path. A drainer that is already awake
	// will take everything appended since, and drainOuterTx clears before it
	// swaps, so a producer appending after the swap re-signals and no wakeup is
	// lost.
	first := len(q.pkts) == 0
	q.pkts = append(q.pkts, pkt)
	q.mu.Unlock()
	if first {
		q.wake.Signal()
	}
	return nil
}

// enqueueBatch hands a whole burst over under ONE lock and ONE wakeup. This is
// the write half of the batching.Conn upgrade: wireguard-go sends in batches
// of up to 128, which used to cost a lock+signal each.
func (q *outerTxQueue) enqueueBatch(pkts [][]byte) error {
	q.mu.Lock()
	if len(q.pkts)+len(pkts) > outerTxCap {
		q.mu.Unlock()
		return errOuterTxFull
	}
	first := len(q.pkts) == 0
	q.pkts = append(q.pkts, pkts...)
	q.mu.Unlock()
	if first {
		q.wake.Signal()
	}
	return nil
}

var errOuterTxFull = errors.New("runner: outer-transport tx queue full")

type tunnelIngress struct {
	ifID uint16
	dev  TunnelDevice
}

func newTunnelSource(base dataplane.Source) *tunnelSource {
	s := &tunnelSource{base: base}
	empty := []tunnelIngress{}
	s.devices.Store(&empty)
	return s
}

func (s *tunnelSource) set(ifID uint16, dev TunnelDevice) {
	// Register the terminator's wakeup with the port wait, so its packets wake
	// this worker exactly like a packet on a port.
	if dev != nil {
		if ps, ok := s.base.(pollSource); ok {
			if fd := dev.WakeFD(s.shard); fd >= 0 {
				ps.AddWaitFD(fd)
			}
		} else if _, ok := s.base.(waitPoller); ok {
			// Adaptive-parking backend (vhost-user): the worker's idle sleep
			// already polls the tunnel wake descriptors via tunnelIOPort.WaitFDs,
			// so nothing to register here.
		} else {
			// Never let this degrade silently again. A backend without a
			// combined wait means tunnel packets sit in their queues until the
			// backend's own idle timeout expires: on afxdp that was a blind
			// 50 ms park, which read as 200 ms tunnel RTT and, under load,
			// as queue-overflow loss with no drop counter pointing anywhere.
			// Every packet backend that carries a tunnel must implement
			// pollSource (afpacket and afxdp now do).
			slog.Warn("tailscale: packet backend lacks a combined idle wait (pollSource); "+
				"tunnel latency is floored by the backend poll timeout and bursts may overflow queues",
				"ifID", ifID)
		}
	}
	old := *s.devices.Load()
	next := make([]tunnelIngress, 0, len(old)+1)
	for _, e := range old {
		if e.ifID != ifID {
			next = append(next, e)
		}
	}
	if dev != nil {
		next = append(next, tunnelIngress{ifID: ifID, dev: dev})
	}
	s.devices.Store(&next)
}

// tunnelDrainBudget bounds how many tunnel packets one iteration injects, so a busy
// tunnel cannot starve the physical ports.
const tunnelDrainBudget = 256

// Read implements dataplane.Source: it services the tunnel queues AND the
// physical ports on every call, and sleeps only when both are idle.
//
// The order matters and was learned the hard way. Draining the tunnel and then
// RETURNING (skipping the port sweep) starves the ports: their kernel RX rings
// overflow and the loss is invisible, because it happens before any dataplane
// counter (see docs/INVESTIGATION-NAT-PERF.md). Always calling the blocking
// Read instead is no better: it parks on the ports while tunnel packets wait.
// Doing both non-blocking, and parking on a wait that includes the tunnel's own
// wakeup descriptor, is the only shape that starves neither.
func (s *tunnelSource) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	drained := s.drainTunnels(dp) + s.drainOuterTx(dp)

	ps, ok := s.base.(pollSource)
	if !ok {
		// Backend without a split sweep/wait: always do the physical read, even
		// after draining the tunnel. The ports must never be skipped (their
		// kernel RX rings overflow invisibly, the exact failure the comment
		// above describes); the price on such a backend is that tunnel packets
		// arriving mid-Read wait out its poll timeout, which is what the
		// startup Warn in set() already announces.
		return s.base.Read(dp, f, max)
	}
	if n := ps.Sweep(dp, f, max); n > 0 {
		return n
	}
	if drained > 0 {
		// Tunnel work is already queued as pending frames: run it now rather
		// than sleeping. The ports were just swept and were empty.
		return 0
	}
	// Both idle: one wait covering the ports and the tunnel wakeup.
	if !ps.Wait(ps.WaitTimeout()) {
		return 0
	}
	if n := ps.Sweep(dp, f, max); n > 0 {
		return n
	}
	if s.drainTunnels(dp)+s.drainOuterTx(dp) == 0 {
		// Woken, but nothing anywhere: a stale tunnel wake (a packet that
		// arrived mid-drain and was consumed by that same drain leaves its
		// eventfd readable). Disarm them, or this level-triggered signal
		// turns every Wait into an instant return — a busy spin until the
		// next real packet. One syscall per device, only on this rare path.
		for _, e := range *s.devices.Load() {
			e.dev.ClearWake(s.shard)
		}
	}
	return 0
}

// wakeFDs appends every wake descriptor a sleeping worker must watch: one per
// tunnel device plus the outer-transport TX queue's. Reads the copy-on-write
// device list, so safe from the worker goroutine at any time.
func (s *tunnelSource) wakeFDs(dst []int32) []int32 {
	for _, e := range *s.devices.Load() {
		if fd := e.dev.WakeFD(s.shard); fd >= 0 {
			dst = append(dst, int32(fd))
		}
	}
	if s.outer != nil {
		dst = append(dst, int32(s.outer.wake.FD()))
	}
	return dst
}

// outerTxDrainBudget bounds how many outer datagrams one turn injects.
// 0 disables pacing (drain everything each turn); 256 is the default.
//
// Pacing is what makes per-destination queueing viable. InjectLocalBurst
// needs one pool buffer per packet AT ONCE, and in AF_XDP in-place mode the
// worker's pool IS its queue's UMEM: its free list is a 256-frame credit
// (zcAllocReserve) topped up once per Read from the tx region. Handing that
// pool a whole peer's burst -- up to workers x txBatchMax = 6144 -- cannot
// work, so the excess died as ErrNoBuffer before ever reaching the wire.
// Round-robin queueing hid the problem by spreading each burst over 48
// workers; destination affinity, which is what keeps a peer's nonce stream
// in order, concentrates it on one. Measured at 5M offered: 4.22M pps on the
// wire paced, versus 1.31M unpaced.
//
// This default was briefly 0 because the benchmark fleet reported the paced
// wire carrying millions of DUPLICATE datagrams. That was the fleet's own
// AF_XDP receive path re-delivering frames, not us: with pacing on, the
// router's outerTx equals its innerTx exactly (one datagram queued per
// packet), all three UMEM ownership tripwires read zero, the pool-debug
// checker never fires, DUT tx_packets_phy matches the peer's rx_packets_phy,
// and -- the decisive test -- an independent KERNEL WireGuard receiver
// running TCP through the paced router sees 0.027% retransmits and full
// throughput, which 36% duplicate delivery could not produce.
var outerTxDrainBudget = func() int {
	if n, err := strconv.Atoi(envknob.GetOr("OUTERTX_DRAIN", "256")); err == nil && n >= 0 {
		return n
	}
	return 256
}()

// drainOuterTx injects queued outer-transport datagrams as full frames, at
// most outerTxDrainBudget per turn, in FIFO order (the order IS the peer's
// nonce order -- see outerTxShards.pick). Worker goroutine only.
//
// Wakeup discipline. Clear-before-swap: a producer appending after the swap
// re-signals, so no wakeup is lost. But a producer only signals on the 0->1
// transition, so whenever this leaves work behind -- an unfinished chunk, or
// packets that arrived during the drain -- it must re-signal ITSELF, or the
// worker can park with a full queue.
func (s *tunnelSource) drainOuterTx(dp *dataplane.Dataplane) int {
	q := s.outer
	if q == nil {
		return 0
	}
	if q.drainOff == len(q.drain) {
		// Consumer buffer is spent: swap the producer's queue in and hand it
		// back the emptied array (no allocation, no copy, order preserved).
		q.wake.Clear()
		q.mu.Lock()
		q.drain, q.pkts = q.pkts, q.drain[:0]
		q.mu.Unlock()
		q.drainOff = 0
		if len(q.drain) == 0 {
			return 0
		}
	}
	end := len(q.drain)
	if outerTxDrainBudget > 0 && q.drainOff+outerTxDrainBudget < end {
		end = q.drainOff + outerTxDrainBudget
	}
	if end > len(q.drain) {
		end = len(q.drain)
	}
	dp.InjectLocalBurst(q.drain[q.drainOff:end])
	n := end - q.drainOff
	q.drainOff = end
	if q.drainOff < len(q.drain) {
		q.wake.Signal() // more of this burst to pace out; do not let the worker park
	}
	return n
}

// drainTunnels moves queued inner packets into the graph, accumulating FULL
// frames: the graph is a vector engine, so one frame per packet would throw
// away its whole advantage.
func (s *tunnelSource) drainTunnels(dp *dataplane.Dataplane) int {
	// Dispatch whatever the on-core fastpath added directly during the last
	// graph run (DirectTunnelAdd): it becomes pending frames for RunPending.
	drained := dp.FlushDirectTunnel()
	for _, e := range *s.devices.Load() {
		if !e.dev.HasInbound(s.shard) {
			// Idle device: skip the batch setup. Advisory (a packet landing
			// right after this check waits for the next wakeup, which its own
			// enqueue signals), so nothing is ever stranded.
			continue
		}
		batch := dp.BeginTunnelRx(e.ifID)
		drained += e.dev.DrainInbound(s.shard, tunnelDrainBudget-drained, batch.Add)
		batch.Flush()
		if drained >= tunnelDrainBudget {
			break
		}
	}
	return drained
}

func (s *tunnelSource) Close() error { return s.base.Close() }

// SetTunnelIngress registers (nil clears) the ingress side of a tailscale
// interface on WORKER 0 ONLY. It runs through the worker mailbox so set() (and
// the AddWaitFD it performs, which mutates the worker's poll set) executes on
// the worker's own goroutine: calling it from the engine raced the worker's
// Wait rebuilding the same pollfd slice.
//
// Pinning ingress to one worker is deliberate, and is what makes multi-queue
// safe alongside a tailscale interface:
//   - ORDER: wireguard delivers each peer's decrypted packets in sequence; a
//     single drainer forwards them in that sequence. Multiple workers pulling
//     from one queue would interleave a flow's packets across workers and
//     reorder them on the wire (TCP through the tunnel would collapse).
//   - The wake eventfd has exactly one consumer: only the drainer Clears it.
//     Any other worker polling that fd would find it readable forever (it
//     never drains, so it may never Clear) and busy-loop.
//
// The other direction needs no pinning: every worker's egress splitter feeds
// the device queue concurrently (per-flow order is preserved because a flow's
// packets arrive on one RSS queue, i.e. one worker), and inbound CIPHERTEXT is
// delivered by whichever worker's queue RSS picked, which is also per-flow
// stable.
func (r *Runner) SetTunnelIngress(ifID uint16, dev TunnelDevice) {
	if r.tunnelSource0 == nil {
		return
	}
	// Register the device on every shard worker, each on its OWN goroutine (set
	// mutates that worker's poll set via AddWaitFD, which must run on the worker).
	// Worker i drains shard i of this device.
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if i < len(r.tunnelSources) && r.tunnelSources[i] != nil {
			r.tunnelSources[i].set(ifID, dev)
			// This worker drains shard i AND flushes its dp's direct batch
			// every iteration (drainTunnels), so it may take fastpath packets
			// directly: no self-queue round trip. Workers without a tunnelSource
			// never flush, so they keep the queue fallback (nil hook).
			if dev != nil {
				dev.SetDirectDrain(i, func(pt []byte) bool {
					dp.DirectTunnelAdd(ifID, pt)
					return true
				})
			}
		}
	})
}

// TunnelShards is how many forwarding shards the tunnel ingress uses; the
// tunnel device must be created with this many inbound shards so worker i has a
// shard i to drain.
func (r *Runner) TunnelShards() int {
	if r.tunnelShardN < 1 {
		return 1
	}
	return r.tunnelShardN
}

// tunnelShardsEnv reads TERAPLANE_TUNNEL_SHARDS (default 1 = no sharding).
// tunnelShardsEnv reads TERAPLANE_TUNNEL_SHARDS. 0 (the default when unset) means
// "auto": the caller fans the tunnel-ingress forwarding across all its queues.
// Set it to 1 to force the old single-worker drainer, or to a specific count.
// inplaceEnabled gates the AF_XDP in-place (zero-copy both directions) mode:
// the worker's buffer pool is its queue's UMEM, so the graph parses and
// rewrites packets where the NIC DMA'd them and TX submits the same frame.
// DEFAULT ON for the single-physical-interface afxdp shapes (the only place
// it applies); TERAPLANE_AFXDP_INPLACE=0 restores the copy path. Measured:
// -84%/-89% worker CPU per packet at 64B/80B on 10G, -16% whole-box CPU at
// 80B and +3.4% NAT pps on 100G; validated by the full e2e sweep with the
// ownership tripwire armed. See docs/DESIGN-INUMEM.md,
// docs/RESULTS-UMEM-POOL.md.
func inplaceEnabled() bool { return envknob.Get("AFXDP_INPLACE") != "0" }

// afxdpInplace says whether the named AF_XDP port runs in-place (its pool is
// the UMEM): the knob is on AND the port's frame fits one chunk. Above that
// the socket is multi-buffer and a packet is a chain of chunks, which
// in-place mode's one-chunk-one-buffer identity cannot describe; such a port
// copies, and says so once.
func (r *Runner) afxdpInplace(cfg *config.Config, name string) bool {
	if !inplaceEnabled() {
		return false
	}
	if afxdpMultiBufferFor(portFrameFor(cfg, name)) {
		r.inplaceDeclinedOnce.Do(func() {
			slog.Info("afxdp in-place mode declined: the port's mtu needs multi-buffer chunks, which copy",
				"iface", name, "mtu", portMaxMTU(cfg, name))
		})
		return false
	}
	return true
}

func tunnelShardsEnv() int {
	if v := os.Getenv("TERAPLANE_TUNNEL_SHARDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return 0 // auto
}

// clampShards bounds the tunnel shard count to [1, 64]. It deliberately does
// NOT round down to a power of two: one shard per worker is the whole point
// (worker i drains shard i). Rounding 24 workers down to 16 shards left 8
// workers with nothing to drain -- the box sat 70% idle while dropping 3.75M
// pps at the NIC and 5.3M inside (SAO ledger, 2026-07-31). tundev has the twin.
func clampShards(n int) int {
	if n <= 1 {
		return 1
	}
	if n > 64 {
		return 64
	}
	return n
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// tunnelIOPort is a worker's I/O port with tunnel ingress drained ahead of the
// physical read. Everything except Read is the underlying port.
type tunnelIOPort struct {
	ioPort
	src *tunnelSource
}

func (p *tunnelIOPort) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return p.src.Read(dp, f, max)
}

// AddWaitFD forwards to the wrapped port. The struct embeds the ioPort
// INTERFACE, so anything outside it — AddWaitFD included — is hidden from a
// type assertion on the wrapper. newWorker asserts exactly that to hand a
// backend its control-plane wake fd, so without this a tunnel-wrapped worker
// silently keeps the old behaviour: no wake, mailbox serviced only when the
// park expires. Unlike the deliberate waitPoller hiding below, which is about
// whether the worker may idle-park at all, this is just the wait SET.
func (p *tunnelIOPort) AddWaitFD(fd int) {
	if ps, ok := p.ioPort.(pollSource); ok {
		ps.AddWaitFD(fd)
	}
}

// tunnelIOPortWait additionally passes the waitPoller capability (adaptive idle
// parking; today only vhost-user) through the wrapper instead of hiding it:
// without this, worker 0 of a vhost-user router busy-polled one core at 100%
// forever, the exact cost the wrapSource comment below was written to
// prevent. WaitFDs adds the tunnel wake descriptors so a parked worker still
// wakes the moment tunnel work is queued (the eventfds are level-triggered:
// queued-but-unread work keeps them readable, so there is no lost-wakeup
// window). It exists as a SEPARATE type so a wrapper only advertises the
// capability when its base really has it; a blanket implementation made every
// worker-0 wrapper claim waitPoller and pay idleSleep's arm/drain syscalls
// for nothing.
type tunnelIOPortWait struct {
	tunnelIOPort
	wp waitPoller // the base, asserted once at construction
}

func (p *tunnelIOPortWait) ArmWait() bool { return p.wp.ArmWait() }

func (p *tunnelIOPortWait) WaitFDs(dst []int32) []int32 {
	return p.src.wakeFDs(p.wp.WaitFDs(dst))
}

// wrapSource installs the tunnel-ingress drain around WORKER 0's port when any
// tailscale interface is configured, and records it so the engine can register
// devices later. With no tailscale interface it returns base unchanged.
//
// Only worker 0 is wrapped, ever. It alone carries the tunnel duties (the
// pinned ingress drain and the outer-transport TX queue), so it alone pays
// for the wrapper. Every other worker keeps its base port UNTOUCHED: the
// wrapper is a struct embedding the ioPort INTERFACE, so it hides every
// optional capability the worker loop discovers by type assertion — most
// costly, vhost-user's waitPoller (adaptive idle parking). Wrapping all
// workers turned the idle workers of a multi-queue router into busy-poll
// spinners that starved wireguard's crypto of cores: measured on a 4-queue
// vhost-user router, 4 threads at 100% CPU while idle and tunnel throughput
// at 2.2 Gbit/s versus 5.0 for the same router with one queue.
func (r *Runner) wrapSource(cfg *config.Config, base ioPort, idx int) ioPort {
	if len(tunnelTermIfNames(cfg)) == 0 {
		return base
	}
	// Only the first tunnelShardN workers carry a tunnel-ingress shard. Every other
	// worker keeps its base port UNTOUCHED: the wrapper hides the optional
	// capabilities the worker loop discovers by type assertion (waitPoller's
	// adaptive idle parking most of all), and wrapping a worker that has no
	// tunnel shard to drain turned idle workers into busy-poll spinners
	// (measured on a 4-queue vhost-user router: 4 cores at 100% while idle).
	// With sharding, a wrapped worker always has its own shard AND its own wake
	// eventfd, so it parks correctly on exactly that shard.
	if idx >= r.tunnelShardN {
		return base
	}
	s := newTunnelSource(base)
	s.shard = idx
	// EVERY worker owns an outer-transport TX shard, and drains its own. This
	// was worker 0 alone, which funnelled all encrypted output through one
	// mutex and one core while the receive side ran 48-way parallel.
	if w, err := eventfd.New(); err == nil {
		q := &outerTxQueue{wake: w}
		if ps, ok := base.(pollSource); ok {
			ps.AddWaitFD(w.FD())
		}
		s.outer = q
		if r.outerTx == nil {
			r.outerTx = &outerTxShards{q: make([]*outerTxQueue, r.tunnelShardN)}
			r.registerStageProfile() // /debug/stageprofile?ms=N (per-node cycles)
		}
		if idx >= 0 && idx < len(r.outerTx.q) {
			r.outerTx.q[idx] = q
		}
		r.closeAll = append(r.closeAll, func() error { w.Close(); return nil })
	}
	if r.tunnelSources == nil {
		r.tunnelSources = make([]*tunnelSource, r.tunnelShardN)
	}
	r.tunnelSources[idx] = s
	if idx == 0 {
		r.tunnelSource0 = s
	}
	tsp := tunnelIOPort{ioPort: base, src: s}
	if wp, ok := base.(waitPoller); ok {
		return &tunnelIOPortWait{tunnelIOPort: tsp, wp: wp}
	}
	return &tsp
}

// --- the tunnel's OUTER transport on the dataplane (docs/DESIGN-TAILSCALE.md) --
//
// These two methods let a tunnel terminator carry its encrypted UDP on this
// dataplane instead of a kernel socket, so the ciphertext never enters the
// kernel stack. They satisfy tsconn.Dataplane.

// SetOuterNoChecksum applies the tailscale block's no-transport-checksum
// setting to the datagrams the outer transport builds. Atomic because
// magicsock's send goroutines read it per burst while the engine sets it at
// interface start.
func (r *Runner) SetOuterNoChecksum(off bool) { r.outerNoChecksum.Store(off) }

// ClaimUDPPort routes locally-destined datagrams for port to deliver (nil
// releases the claim). Programmed through the worker mailbox, like any other
// state. Same name as the dataplane method it forwards to.
func (r *Runner) ClaimUDPPort(port uint16, deliver func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)) {
	var sink dataplane.UDPSink
	if deliver != nil {
		sink = udpDeliverFunc(deliver)
	}
	r.noteUDPClaim(port, deliver != nil)
	r.Exec(func(dp *dataplane.Dataplane) { dp.ClaimUDPPort(port, sink) })
}

type udpDeliverFunc func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)

func (f udpDeliverFunc) Deliver(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int) {
	f(payload, srcIP, srcPort, dstIP, worker)
}

// ClaimUDPPort6 is the IPv6 twin of ClaimUDPPort.
func (r *Runner) ClaimUDPPort6(port uint16, deliver func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int)) {
	var sink dataplane.UDPSink6
	if deliver != nil {
		sink = udp6DeliverFunc(deliver)
	}
	r.noteUDPClaim(port, deliver != nil)
	r.Exec(func(dp *dataplane.Dataplane) { dp.ClaimUDPPort6(port, sink) })
}

type udp6DeliverFunc func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int)

func (f udp6DeliverFunc) Deliver6(payload []byte, src dataplane.IP6, srcPort uint16, dst dataplane.IP6, worker int) {
	f(payload, src, srcPort, dst, worker)
}

// QueueUDP hands one router-originated datagram to the forwarding worker's
// outer-transport queue: build here (on the caller's goroutine), inject in
// bursts there. This is the fast path for tunnel ciphertext. IPv4 or IPv6;
// src and dst must be the same family.
func (r *Runner) QueueUDP(src, dst netip.AddrPort, payload []byte) error {
	pkt, err := r.buildUDP(src, dst, payload)
	if err != nil {
		return err
	}
	if q := r.outerTx.pick(dst); q != nil {
		return q.enqueue(pkt)
	}
	r.InjectLocalBatch([][]byte{pkt}) // no queue (tests): fall back
	return nil
}

// QueueUDPBatch builds and queues a burst of router-originated datagrams with
// one lock and one worker wakeup (the batching.Conn write path).
func (r *Runner) QueueUDPBatch(src, dst netip.AddrPort, payloads [][]byte) error {
	q := r.outerTx.pick(dst)

	// One arena for the whole batch instead of one allocation per datagram
	// (that make was 3.26% of the box at 2.5M pps, and mallocgc 7.4%). Only
	// the v4 path can use it; v6 keeps allocating, which is why the builder
	// falls back rather than requiring a big enough arena.
	arena := udpArenaFor(src, dst, payloads)

	// The slice headers are dead once enqueueBatch has copied them, so they
	// can be pooled; the datagrams they point at cannot (the queue holds them).
	pb := pktsPool.Get().(*[][]byte)
	pkts := (*pb)[:0]
	defer func() { *pb = pkts[:0]; pktsPool.Put(pb) }()

	for _, p := range payloads {
		pkt, err := r.buildUDPInto(arena, src, dst, p)
		if err != nil {
			return err
		}
		if len(arena) >= len(pkt) {
			arena = arena[len(pkt):]
		}
		pkts = append(pkts, pkt)
	}
	if q == nil {
		r.InjectLocalBatch(pkts) // no queue (tests): fall back
		return nil
	}
	return q.enqueueBatch(pkts)
}

// pktsPool recycles the per-batch slice-header arrays. Only the headers: the
// datagrams stay referenced by the outer TX queue until the drainer sends them.
var pktsPool = sync.Pool{New: func() any { s := make([][]byte, 0, 256); return &s }}

// udpArenaFor sizes one buffer for a whole v4 batch, or returns nil when the
// arena cannot be used (v6, mixed families) so the caller falls back to
// per-packet allocation.
func udpArenaFor(src, dst netip.AddrPort, payloads [][]byte) []byte {
	if !src.Addr().Is4() || !dst.Addr().Is4() {
		return nil
	}
	const hdr = 28 // IPv4 + UDP
	total := 0
	for _, p := range payloads {
		total += hdr + len(p)
	}
	if total == 0 {
		return nil
	}
	return make([]byte, total)
}

// buildUDPInto is buildUDP with an arena for the v4 case. A nil or exhausted
// arena is not an error: the builder allocates instead.
func (r *Runner) buildUDPInto(arena []byte, src, dst netip.AddrPort, payload []byte) ([]byte, error) {
	if src.Addr().Is4() && dst.Addr().Is4() {
		return buildUDPv4Into(arena, src, dst, payload, !r.outerNoChecksum.Load()), nil
	}
	return r.buildUDP(src, dst, payload)
}

// buildUDP assembles a complete datagram in the family of src/dst.
func (r *Runner) buildUDP(src, dst netip.AddrPort, payload []byte) ([]byte, error) {
	switch {
	case src.Addr().Is4() && dst.Addr().Is4():
		return buildUDPv4(src, dst, payload, !r.outerNoChecksum.Load()), nil
	case src.Addr().Is6() && dst.Addr().Is6() && !src.Addr().Is4In6() && !dst.Addr().Is4In6():
		// The v6 UDP checksum is MANDATORY (RFC 8200): receivers drop a zero
		// checksum, so no-transport-checksum deliberately does not apply here.
		return buildUDPv6(src, dst, payload), nil
	}
	return nil, errUDPFamily
}

var errUDPFamily = errors.New("runner: UDP transport src/dst must be one family (IPv4 or IPv6)")

// buildUDPv4 assembles a complete IPv4/UDP datagram with both checksums.
func buildUDPv4(src, dst netip.AddrPort, payload []byte, csum bool) []byte {
	return buildUDPv4Into(nil, src, dst, payload, csum)
}

// buildUDPv4Into writes the datagram into arena when it has room, so a batch
// can pay ONE allocation instead of one per packet. The per-packet make was
// 3.26% of the whole box at 2.5M pps (mallocgc totalled 7.4%). Passing a nil
// or short arena falls back to allocating, so callers that do not batch are
// unaffected.
//
// The arena is NOT recycled: the returned slices stay referenced by the outer
// TX queue until the drainer transmits them, and a release path would have to
// track that. Batching the allocation needs no such tracking -- the lifetime
// is unchanged, there are simply fewer and larger allocations.
func buildUDPv4Into(arena []byte, src, dst netip.AddrPort, payload []byte, csum bool) []byte {
	const ipHdr, udpHdr = 20, 8
	total := ipHdr + udpHdr + len(payload)
	var b []byte
	if len(arena) >= total {
		b = arena[:total:total] // capped: the next packet must not overwrite this one
	} else {
		b = make([]byte, total)
	}
	// The field writes below do NOT cover the whole header: TOS, the
	// identification field, the fragment offset and (when csum is off) the UDP
	// checksum are all left at zero on the assumption that make() zeroed them.
	// An arena carries the PREVIOUS packet's bytes, so the header must be
	// cleared explicitly or those fields inherit garbage. The payload needs no
	// clearing: it is fully overwritten by the copy below.
	clear(b[:ipHdr+udpHdr])
	s4, d4 := src.Addr().As4(), dst.Addr().As4()
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:], uint16(total))
	b[6] = 0x40 // don't fragment: the tunnel does its own MTU management
	b[8] = 64   // TTL
	b[9] = 17   // UDP
	copy(b[12:16], s4[:])
	copy(b[16:20], d4[:])
	binary.BigEndian.PutUint16(b[10:], ipChecksum(b[:ipHdr]))

	u := b[ipHdr:]
	binary.BigEndian.PutUint16(u[0:], src.Port())
	binary.BigEndian.PutUint16(u[2:], dst.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(udpHdr+len(payload)))
	copy(u[udpHdr:], payload)
	// The UDP checksum over the full ciphertext is the single most expensive
	// step of the outer transport (measured: 17% of the router's CPU; +13%
	// aggregate without it). The payload is AEAD-authenticated end to end, so
	// RFC 768's "no checksum" (zero field) loses nothing on a trusted L2.
	// Config: tailscale { no-transport-checksum; }.
	if !csum {
		return b // checksum field stays zero = not computed (RFC 768)
	}
	binary.BigEndian.PutUint16(u[6:], udpChecksum(s4, d4, u))
	return b
}

// buildUDPv6 assembles a complete IPv6/UDP datagram. The UDP checksum over
// the v6 pseudo-header is mandatory and always computed.
func buildUDPv6(src, dst netip.AddrPort, payload []byte) []byte {
	const ipHdr, udpHdr = 40, 8
	b := make([]byte, ipHdr+udpHdr+len(payload))
	s16, d16 := src.Addr().As16(), dst.Addr().As16()
	b[0] = 0x60 // version 6, no traffic class / flow label
	binary.BigEndian.PutUint16(b[4:], uint16(udpHdr+len(payload)))
	b[6] = 17 // next header: UDP
	b[7] = 64 // hop limit
	copy(b[8:24], s16[:])
	copy(b[24:40], d16[:])

	u := b[ipHdr:]
	binary.BigEndian.PutUint16(u[0:], src.Port())
	binary.BigEndian.PutUint16(u[2:], dst.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(udpHdr+len(payload)))
	copy(u[udpHdr:], payload)
	binary.BigEndian.PutUint16(u[6:], udp6Checksum(s16, d16, u))
	return b
}

// udp6Checksum computes the UDP checksum over the IPv6 pseudo-header and
// datagram. A computed zero is transmitted as 0xffff (RFC 8200 keeps RFC
// 768's rule; zero on the wire means "no checksum" and v6 receivers drop it).
func udp6Checksum(src, dst [16]byte, u []byte) uint16 {
	var s uint32
	for i := 0; i < 16; i += 2 {
		s += uint32(binary.BigEndian.Uint16(src[i:]))
		s += uint32(binary.BigEndian.Uint16(dst[i:]))
	}
	s += uint32(len(u)) // upper-layer packet length
	s += 17             // next header
	for i := 0; i+1 < len(u); i += 2 {
		if i == 6 {
			continue // the checksum field itself
		}
		s += uint32(binary.BigEndian.Uint16(u[i:]))
	}
	if len(u)%2 == 1 {
		s += uint32(u[len(u)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	if c := ^uint16(s); c != 0 {
		return c
	}
	return 0xffff
}

func ipChecksum(h []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(h); i += 2 {
		if i == 10 {
			continue // the checksum field itself
		}
		s += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// udpChecksum computes the UDP checksum over the pseudo-header and datagram.
// A computed zero is transmitted as 0xffff (RFC 768: zero means "not computed").
//
// The body is summed EIGHT bytes at a time through a bits.Add64 carry chain
// rather than two. The one's-complement sum is invariant to the width it is
// accumulated at, because 2^16 == 1 (mod 0xffff) and therefore so are 2^32 and
// 2^64: a 64-bit add covers four 16-bit words at once, and each overflow out of
// the accumulator is worth exactly one unit when folded back in. The 32-byte
// unrolled block exists so the loop overhead is amortised over four loads.
//
// This is the same rewrite the RX campaign applied to its frame builder, where
// it cut a 128-byte build from 37ns to 15ns. It is byte-identical to the
// two-byte version, so it needs no flag and carries no trusted-L2 caveat --
// unlike the `no-transport-checksum` gate, which skips the work entirely and
// measured null anyway.
func udpChecksum(src, dst [4]byte, u []byte) uint16 {
	var s uint64
	s += uint64(binary.BigEndian.Uint16(src[0:]))
	s += uint64(binary.BigEndian.Uint16(src[2:]))
	s += uint64(binary.BigEndian.Uint16(dst[0:]))
	s += uint64(binary.BigEndian.Uint16(dst[2:]))
	s += 17
	s += uint64(len(u))

	b := u
	if len(b) >= 8 {
		// The three header words ahead of the checksum field at u[6:8], which
		// is excluded from its own sum. Resuming at u[8] keeps every later
		// 16-bit word on the same even boundary the two-byte loop used.
		s += uint64(binary.BigEndian.Uint16(b[0:]))
		s += uint64(binary.BigEndian.Uint16(b[2:]))
		s += uint64(binary.BigEndian.Uint16(b[4:]))
		b = b[8:]
	}

	var carry uint64
	for len(b) >= 32 {
		var c uint64
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b[0:]), 0)
		carry += c
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b[8:]), 0)
		carry += c
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b[16:]), 0)
		carry += c
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b[24:]), 0)
		carry += c
		b = b[32:]
	}
	for len(b) >= 8 {
		var c uint64
		s, c = bits.Add64(s, binary.BigEndian.Uint64(b), 0)
		carry += c
		b = b[8:]
	}
	for len(b) >= 2 {
		// A datagram shorter than the 8-byte header cannot reach here with the
		// checksum field still in play, so no index needs skipping.
		s += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint64(b[0]) << 8
	}

	// Fold to 33 bits BEFORE folding the carries in, so that add cannot itself
	// overflow the accumulator it is being folded into.
	s = (s >> 32) + (s & 0xffffffff)
	s += carry
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	if c := ^uint16(s); c != 0 {
		return c
	}
	return 0xffff
}
