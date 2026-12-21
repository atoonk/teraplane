package runner

// Proves the runner's dynamic-neighbor fan-out: a neighbor learned on one worker
// replica is published (via the neighEvents channel + publishNeighbors goroutine
// + ExecEach) to EVERY replica, so all resolve consistently. This exercises the
// real plumbing (the dataplane test simulates the fan-out inline).

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// startNeighborRunner builds a W-worker runner with the neighbor publisher wired
// exactly as Start does, over idle spin workers.
func startNeighborRunner(t *testing.T, w int) *Runner {
	t.Helper()
	r := &Runner{}
	for i := 0; i < w; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		dp.SetInterfaceAddr(0, 0x0a000001) // 10.0.0.1/… so ifID 0 is valid
		r.Workers = append(r.Workers, newWorker(i, dp, &spinIO{}, -1))
	}
	r.neighEvents = make(chan dataplane.NeighborEvent, 1024)
	r.neighStop = make(chan struct{})
	for _, w := range r.Workers {
		w := w
		w.dp.NeighborPublish = func(ev dataplane.NeighborEvent) {
			select {
			case r.neighEvents <- ev:
			default:
			}
		}
	}
	r.neighWG.Add(1)
	go r.publishNeighbors()
	for _, w := range r.Workers {
		go w.run(64)
	}
	t.Cleanup(r.Stop)
	return r
}

// resolvedOn returns, per worker (via a race-free ExecEach round trip), whether
// that replica has learned neighbor (ifID,ip) with the given MAC.
func resolvedOn(r *Runner, ifID uint16, ip uint32, mac [6]byte) []bool {
	res := make([]bool, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if nb, ok := dp.LookupNeighbor(ifID, ip); ok && nb.MAC == mac {
			res[i] = true
		}
	})
	return res
}

func allTrue(b []bool) bool {
	for _, v := range b {
		if !v {
			return false
		}
	}
	return true
}

func TestNeighborPublishFanOut(t *testing.T) {
	r := startNeighborRunner(t, 4)
	const ip = 0x0a000002
	mac := [6]byte{2, 0xaa, 0, 0, 0, 7}

	// a learn happens on worker 0 only (as an RSS-delivered reply would).
	r.Workers[0].dp.NeighborPublish(dataplane.NeighborEvent{
		IfID: 0, IP4: ip, MAC: mac, State: dataplane.NeighborReachable,
		Expires: time.Now().Add(5 * time.Minute)})

	// every replica converges to the learned neighbor.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if allTrue(resolvedOn(r, 0, ip, mac)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not all replicas resolved: %v", resolvedOn(r, 0, ip, mac))
		}
		time.Sleep(5 * time.Millisecond)
	}

	// a MAC change on worker 0 also propagates to all.
	mac2 := [6]byte{2, 0xbb, 0, 0, 0, 9}
	r.Workers[0].dp.NeighborPublish(dataplane.NeighborEvent{
		IfID: 0, IP4: ip, MAC: mac2, State: dataplane.NeighborReachable,
		Expires: time.Now().Add(5 * time.Minute)})
	deadline = time.Now().Add(3 * time.Second)
	for {
		if allTrue(resolvedOn(r, 0, ip, mac2)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("MAC change did not propagate to all replicas")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A replica that has cleaned up after a loss of the link refuses what a peer
// learned before it, and one burst that holds both a create learned before
// the loss and a refresh learned after it keeps the refresh: the queues are
// drained in no order, and the create would be refused everywhere.
func TestNeighborPublishAfterALoss(t *testing.T) {
	const gw = 0x0a000002
	old, now := [6]byte{2, 0xaa, 0, 0, 0, 1}, [6]byte{2, 0xbb, 0, 0, 0, 2}
	r := &Runner{}
	for i := 0; i < 3; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		dp.SetInterfaceAddr(0, 0x0a000001)
		dp.AddRouteV4(0xc6120500, 24, gw, 0) // the next hop has an entry, unresolved
		dp.ReconcileConnected(dataplane.ConnectedPlan{LossRev: map[uint16]uint64{0: 5}})
		r.Workers = append(r.Workers, newWorker(i, dp, &spinIO{}, -1))
	}
	r.neighEvents = make(chan dataplane.NeighborEvent, 8)
	r.neighRefresh = make(chan dataplane.NeighborEvent, 8)
	r.neighStop = make(chan struct{})
	exp := time.Now().Add(5 * time.Minute)
	// Queued before the publisher runs, so it takes them as one burst.
	r.neighEvents <- dataplane.NeighborEvent{IfID: 0, IP4: gw, MAC: old, State: dataplane.NeighborReachable, Expires: exp, LossRev: 4}
	r.neighRefresh <- dataplane.NeighborEvent{IfID: 0, IP4: gw, MAC: now, Expires: exp, RefreshOnly: true, LossRev: 5}
	r.neighWG.Add(1)
	go r.publishNeighbors()
	for _, w := range r.Workers {
		go w.run(64)
	}
	t.Cleanup(r.Stop)

	deadline := time.Now().Add(3 * time.Second)
	for !allTrue(resolvedOn(r, 0, gw, now)) {
		if time.Now().After(deadline) {
			t.Fatalf("the refresh learned after the loss did not reach every replica: %v (before the loss: %v)",
				resolvedOn(r, 0, gw, now), resolvedOn(r, 0, gw, old))
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Alone, the create from before the loss changes nothing anywhere.
	r.neighEvents <- dataplane.NeighborEvent{IfID: 0, IP4: gw, MAC: old, State: dataplane.NeighborReachable, Expires: exp, LossRev: 4}
	r.neighEvents <- dataplane.NeighborEvent{IfID: 0, IP4: 0x0a000003, MAC: old, State: dataplane.NeighborReachable, Expires: exp, LossRev: 5}
	deadline = time.Now().Add(3 * time.Second)
	for !allTrue(resolvedOn(r, 0, 0x0a000003, old)) { // the event behind it is applied
		if time.Now().After(deadline) {
			t.Fatal("an event learned after the loss was not applied")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := resolvedOn(r, 0, gw, now); !allTrue(got) {
		t.Fatalf("an event learned before the loss moved the next hop back on some replica: %v", got)
	}
}

// vxlanTestRunner builds a 2-worker runner (idle spin workers) with a bridge
// domain "lan" whose members and underlay VTEP addressing already exist, so
// SetBridgeVXLAN's live reconcile can be driven directly.
func vxlanTestRunner(t *testing.T) *Runner {
	t.Helper()
	r := &Runner{
		BdIDs:        map[string]dataplane.BdID{"lan": 1},
		vxlanApplied: map[string]*appliedVXLAN{},
		vxlanStatic:  map[string]*config.VXLANConfig{},
		vxlanLearned: map[string]map[netip.Addr]bool{},
		// The Runner is hand-built here rather than by NewRunner, so every map
		// the code under test writes to has to be made explicitly -- a nil map
		// assignment panics rather than growing.
		vxlanLearnedMACs: map[string]map[[6]byte]netip.Addr{},
		vxlanAppliedMACs: map[string]map[[6]byte]netip.Addr{},
	}
	for i := 0; i < 2; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		dp.BdIndex(1) // materialize bridge domain "lan"
		r.Workers = append(r.Workers, newWorker(i, dp, &spinIO{}, -1))
	}
	for _, w := range r.Workers {
		go w.run(64)
	}
	t.Cleanup(r.Stop)
	return r
}

// tunnelsOn reports, per worker, how many VXLAN tunnels are registered for decap.
func tunnelsOn(r *Runner) []int {
	n := make([]int, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { n[i] = dp.NumVXLANTunnels() })
	return n
}

// TestSetBridgeVXLANReconcile drives the declarative live reconcile: add remotes,
// add one more (delta, keep the rest), then remove the block — across all workers.
func TestSetBridgeVXLANReconcile(t *testing.T) {
	r := vxlanTestRunner(t)
	mk := func(remotes ...string) *config.Config {
		c := config.New()
		vx := &config.VXLANConfig{VNI: 100, Local: netip.MustParseAddr("10.0.0.1")}
		for _, s := range remotes {
			vx.Remotes = append(vx.Remotes, netip.MustParseAddr(s))
		}
		c.Bridges = map[string]*config.BridgeDomain{"lan": {VXLAN: vx}}
		return c
	}
	check := func(want int) {
		t.Helper()
		for i, n := range tunnelsOn(r) {
			if n != want {
				t.Fatalf("worker %d has %d tunnels, want %d", i, n, want)
			}
		}
	}

	r.SetBridgeVXLAN(mk("10.0.0.9", "10.0.0.10"), "lan")
	check(2)
	r.SetBridgeVXLAN(mk("10.0.0.9", "10.0.0.10", "10.0.0.11"), "lan") // +1, keep 2
	check(3)
	r.SetBridgeVXLAN(mk("10.0.0.9"), "lan") // -2
	check(1)
	r.SetBridgeVXLAN(config.New(), "lan") // vxlan block removed
	check(0)
}

// greTestRunner: a 2-worker runner (idle spin workers) for driving SetGRE.
func greTestRunner(t *testing.T) *Runner {
	t.Helper()
	r := &Runner{
		IfIDs:   map[config.LogicalIf]uint16{},
		FibIDs:  map[string]dataplane.FibID{"main": 0}, // a tunnel binds to a table
		greTuns: map[string]greTunState{},
	}
	for i := 0; i < 2; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
		dp.SetInterfaceAddr(1, 0x0a000001) // 10.0.0.1 local (tunnel source)
		r.Workers = append(r.Workers, newWorker(i, dp, &spinIO{}, -1))
	}
	for _, w := range r.Workers {
		go w.run(64)
	}
	t.Cleanup(r.Stop)
	noWorkerPanics(t, r) // after Stop is registered: it runs before it
	return r
}

func greCfg(t *testing.T, tunnels bool, routes ...string) *config.Config {
	src := "interfaces {\n    eth1 { driver afpacket; address 10.0.0.1/24; }\n"
	if tunnels {
		src += "    gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; } }\n"
	}
	src += "}\nrouting { table main {\n"
	for _, r := range routes {
		src += "    route " + r + " { tunnel gre0; }\n"
	}
	src += "} }\n"
	c, err := config.Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSetGREReconcile: live add a tunnel, then remove it: it is created and
// withdrawn on every worker, and SetGRE names the tunnel it made. The routes
// into the tunnel are not SetGRE's (they are RIB routes): a config that
// differs only in them changes nothing here and installs nothing.
func TestSetGREReconcile(t *testing.T) {
	r := greTestRunner(t)
	tunnels := func() []int {
		n := make([]int, len(r.Workers))
		r.ExecEach(func(i int, dp *dataplane.Dataplane) { n[i] = dp.NumGRETunnels() })
		return n
	}
	check := func(want int) {
		t.Helper()
		for i, n := range tunnels() {
			if n != want {
				t.Fatalf("worker %d has %d GRE tunnels, want %d", i, n, want)
			}
		}
	}

	routes := func() int { // FIB entries in main, summed over the workers
		var n atomic.Int64
		r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
			dp.WalkRoutesV4(dp.V4FibIndex(0), func(dataplane.RouteInfo) { n.Add(1) })
			dp.WalkRoutesV6(dp.V6FibIndex(0), func(dataplane.RouteInfo) { n.Add(1) })
		})
		return int(n.Load())
	}
	base := routes()

	if got := r.SetGRE(greCfg(t, true, "192.168.2.0/24")); !sameStrSlice(got, []string{"gre0"}) {
		t.Fatalf("creating gre0 reported %v, want [gre0]", got)
	}
	check(1)
	if _, ok := r.greTuns["gre0"]; !ok {
		t.Fatal("gre0 not tracked after create")
	}
	id, ok := r.IfID(config.LogicalIf{Device: "gre0"})
	if !ok {
		t.Fatal("gre0 has no interface id after create")
	}
	// more routes, fewer routes: not a tunnel change
	for _, cfg := range []*config.Config{
		greCfg(t, true, "192.168.2.0/24", "192.168.3.0/24", "2001:db8:2::/64"),
		greCfg(t, true),
	} {
		if got := r.SetGRE(cfg); len(got) != 0 {
			t.Fatalf("a config with the same tunnel reported %v as created", got)
		}
		check(1)
		if now, _ := r.IfID(config.LogicalIf{Device: "gre0"}); now != id {
			t.Fatalf("gre0 moved from interface %d to %d with no tunnel change", id, now)
		}
	}
	if n := routes(); n != base {
		t.Fatalf("SetGRE left %d route(s) in the FIB; the routes into a tunnel are the RIB's", n-base)
	}
	if got := r.SetGRE(greCfg(t, false)); len(got) != 0 { // remove the tunnel entirely
		t.Fatalf("removing gre0 reported %v as created", got)
	}
	check(0)
	if len(r.greTuns) != 0 {
		t.Fatalf("stale state after removal: tuns=%d", len(r.greTuns))
	}
	if _, ok := r.IfID(config.LogicalIf{Device: "gre0"}); ok {
		t.Fatal("gre0 still has an interface id after removal")
	}
}

// TestSetGRERekey: rotating a GRE tunnel's key via a live reconcile must rebuild
// the tunnel (not duplicate it) and update the applied key, so the dataplane
// encapsulates with the new key rather than silently keeping the old one (#17).
func TestSetGRERekey(t *testing.T) {
	r := greTestRunner(t)
	keyed := func(k string) *config.Config {
		src := "interfaces {\n    eth1 { driver afpacket; address 10.0.0.1/24; }\n" +
			"    gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; " + k + " } }\n}\n" +
			"routing { table main {\n    route 192.168.2.0/24 { tunnel gre0; }\n} }\n"
		c, err := config.Parse("t", src)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	count := func() int {
		n := 0
		r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			if i == 0 {
				n = dp.NumGRETunnels()
			}
		})
		return n
	}

	r.SetGRE(keyed("key 42;"))
	if got := r.greTuns["gre0"]; !got.keyOn || got.keyVal != 42 {
		t.Fatalf("after key 42: keyOn=%v keyVal=%d", got.keyOn, got.keyVal)
	}
	// A rebuilt tunnel is reported, so the caller moves its routes onto it.
	if got := r.SetGRE(keyed("key 99;")); !sameStrSlice(got, []string{"gre0"}) { // rotate
		t.Fatalf("a rekey reported %v as recreated, want [gre0]", got)
	}
	if got := r.greTuns["gre0"]; !got.keyOn || got.keyVal != 99 {
		t.Fatalf("after rekey to 99: keyOn=%v keyVal=%d (key not reprogrammed)", got.keyOn, got.keyVal)
	}
	if c := count(); c != 1 {
		t.Fatalf("rekey should rebuild in place, got %d tunnels", c)
	}
	if got := r.SetGRE(keyed("key 99;")); len(got) != 0 {
		t.Fatalf("the same config again reported %v as recreated", got)
	}
}

// TestGRETunnelMTUApplied: a tunnel block's mtu is the inner MTU the encap check
// applies. It must reach the dataplane both when the tunnel is programmed at boot
// (programGRE) and when a live reconcile creates it (SetGRE); before this, only
// `show interfaces` believed the config and the tunnel kept 1500-24, so a jumbo
// underlay could never carry a jumbo inner packet.
// execBootSerial runs a boot-path program* function on one worker at a time,
// the way Start's newDP loop does. Those functions write the runner's shared
// control-plane maps (IfIDs, greTuns, bviAddrs) and are not safe under
// ExecEach, which runs on every worker at once.
func execBootSerial(r *Runner, fn func(dp *dataplane.Dataplane)) {
	for _, w := range r.Workers {
		dp := w.dp
		r.Exec(func(cur *dataplane.Dataplane) {
			if cur == dp {
				fn(dp)
			}
		})
	}
}

func TestGRETunnelMTUApplied(t *testing.T) {
	src := "interfaces {\n    eth1 { driver afpacket; address 10.0.0.1/24; mtu 9216; }\n" +
		"    gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; } mtu 9192; }\n}\n" +
		"routing { table main {\n    route 192.168.2.0/24 { tunnel gre0; }\n} }\n"
	cfg, err := config.Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	mtuOn := func(r *Runner) []uint16 {
		id := r.greTuns["gre0"].ifID
		out := make([]uint16, len(r.Workers))
		r.ExecEach(func(i int, dp *dataplane.Dataplane) { out[i] = dp.InterfaceMTU(id) })
		return out
	}
	live := greTestRunner(t)
	live.SetGRE(cfg)
	for i, m := range mtuOn(live) {
		if m != 9192 {
			t.Fatalf("SetGRE: worker %d tunnel mtu %d, want 9192", i, m)
		}
	}
	boot := greTestRunner(t)
	execBootSerial(boot, func(dp *dataplane.Dataplane) { boot.programGRE(dp, cfg) })
	for i, m := range mtuOn(boot) {
		if m != 9192 {
			t.Fatalf("programGRE: worker %d tunnel mtu %d, want 9192", i, m)
		}
	}
}

// TestIRBUnitMTUApplied: an irb unit's mtu is the BVI's egress MTU. It must
// reach the dataplane when the BVI is programmed at boot (programBVI) and when
// a live reconcile binds it (SetBridgeIRB); before this, only `show
// interfaces` believed the config and a jumbo routed into the bridged subnet
// drew Frag Needed 1500 from a 9000 BVI.
func TestIRBUnitMTUApplied(t *testing.T) {
	src := "interfaces {\n    lan { driver afpacket; bridge-domain bd; mtu 9216; }\n" +
		"    irb { unit 10 { address 10.10.0.1/24; mtu 9000; } }\n}\n" +
		"bridge-domains { bd { l3-interface irb.10; mac 02:00:00:00:10:01; } }\n" +
		"routing { table main { } }\n"
	cfg, err := config.Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	mk := func() *Runner {
		r := greTestRunner(t)
		r.FibIDs = map[string]dataplane.FibID{"main": 0}
		r.BdIDs = map[string]dataplane.BdID{"bd": 1}
		r.bviAddrs = map[uint16][]netip.Prefix{}
		r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(1) })
		return r
	}
	mtuOn := func(r *Runner) []uint16 {
		out := make([]uint16, len(r.Workers))
		r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			bvi, ok := dp.BVIFor(1)
			if !ok {
				t.Errorf("worker %d has no BVI", i)
				return
			}
			out[i] = dp.InterfaceMTU(bvi)
		})
		return out
	}
	boot := mk()
	execBootSerial(boot, func(dp *dataplane.Dataplane) { boot.programBVI(dp, cfg, "bd", cfg.Bridges["bd"]) })
	for i, m := range mtuOn(boot) {
		if m != 9000 {
			t.Fatalf("programBVI: worker %d BVI mtu %d, want 9000", i, m)
		}
	}
	live := mk()
	live.SetBridgeIRB(cfg, "bd")
	for i, m := range mtuOn(live) {
		if m != 9000 {
			t.Fatalf("SetBridgeIRB: worker %d BVI mtu %d, want 9000", i, m)
		}
	}
}
