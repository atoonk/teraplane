package runner

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

func featureNames(fs []dataplane.Feature, onlyOn bool) string {
	var n []string
	for _, f := range fs {
		if onlyOn && f.Off {
			continue
		}
		n = append(n, f.Name)
	}
	return strings.Join(n, ",")
}

const featureArcEverything = `interfaces {
    lan { driver afpacket; address 10.0.0.1/24; address 2001:db8:1::1/64; ingress-acl f; egress-acl f; }
    wan { driver afpacket; address 203.0.113.1/24; }
}
routing { table main { } }
acl { filter f { default-action permit; } }
nat { masquerade m { from 10.0.0.0/24; to 203.0.113.1; } }
loadbalancer {
    vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; }
    vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; backend 2001:db8:1::11; }
}
`

// The registered list and the per-config list are two statements of one arc
// order. If they disagree, a feature is registered in one place on the arc
// and expected in another: with everything configured, the features that
// are on must be the whole registered list, in the same order.
func TestRegisteredFeaturesMatchArcOrder(t *testing.T) {
	cfg, err := config.Parse("t", featureArcEverything)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Workloads = true // endpoint-policy
	for _, c := range []struct {
		arc     string
		all, on []dataplane.Feature
	}{
		{"ip4 input", allIPv4PreFeatures, ipv4PreFeatures(cfg)},
		{"ip4 output", allIPv4OutFeatures, aclOutputFeature(cfg)},
		{"ip6 input", allIPv6PreFeatures, ipv6PreFeatures(cfg)},
		{"ip6 output", allIPv6OutFeatures, aclOutput6Feature(cfg)},
	} {
		if got, want := featureNames(c.on, false), featureNames(c.all, false); got != want {
			t.Errorf("%s: a full config builds [%s], the registered list is [%s]", c.arc, got, want)
		}
	}
}

// What Start hands the dataplane: every feature on every arc, and switched
// on exactly the ones the configuration uses.
func TestForwarderFeaturesRegistersAllSwitchesConfigured(t *testing.T) {
	full, err := config.Parse("t", featureArcEverything)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		cfg  *config.Config
	}{{"nothing configured", empty}, {"everything but workloads", full}} {
		var dc dataplane.Config
		forwarderFeatures(&dc, c.cfg)
		for _, a := range []struct {
			arc      string
			got, all []dataplane.Feature
			on       []dataplane.Feature
		}{
			{"ip4 input", dc.IPv4Features, allIPv4PreFeatures, ipv4PreFeatures(c.cfg)},
			{"ip4 output", dc.IPv4OutputFeatures, allIPv4OutFeatures, aclOutputFeature(c.cfg)},
			{"ip6 input", dc.IPv6Features, allIPv6PreFeatures, ipv6PreFeatures(c.cfg)},
			{"ip6 output", dc.IPv6OutputFeatures, allIPv6OutFeatures, aclOutput6Feature(c.cfg)},
		} {
			if got, want := featureNames(a.got, false), featureNames(a.all, false); got != want {
				t.Errorf("%s, %s: registered [%s], want [%s]", c.name, a.arc, got, want)
			}
			if got, want := featureNames(a.got, true), featureNames(a.on, false); got != want {
				t.Errorf("%s, %s: switched on [%s], want [%s]", c.name, a.arc, got, want)
			}
		}
		// The shared lists must come back untouched: registered copies.
		for _, f := range allIPv4PreFeatures {
			if f.Off {
				t.Fatalf("%s: forwarderFeatures wrote Off into the shared list (%s)", c.name, f.Name)
			}
		}
	}
	var dc dataplane.Config
	forwarderFeatures(&dc, empty)
	if on := featureNames(dc.IPv4Features, true); on != "" {
		t.Fatalf("nothing configured, yet [%s] is on the ip4 input arc", on)
	}
}

// liveArcShape is one config of the live-versus-boot matrix: the same two
// ports and VLAN throughout, so the only thing a pair differs in is what is
// attached where.
type liveArcShape struct {
	name string
	sys  string // inside system { }
	lan  string // extra statements on lan0
	vlan string // extra statements on lan0 vlan 100
	wan  string // extra statements on wan0
	acl  string // the filter's terms
	nat  string // inside nat { }; the ports take their inside and outside roles with it
	lb   string // inside loadbalancer { }
}

func (s liveArcShape) parse(t *testing.T) *config.Config {
	t.Helper()
	terms := s.acl
	if terms == "" {
		terms = "term t { protocol udp; destination-port 9; action deny; } default-action permit;"
	}
	var more string
	if s.nat != "" {
		s.lan, s.wan = s.lan+" nat inside;", s.wan+" nat outside;"
		more += "nat { " + s.nat + " }\n"
	}
	if s.lb != "" {
		more += "loadbalancer { " + s.lb + " }\n"
	}
	cfg, err := config.Parse("t", `system { `+s.sys+` }
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; address 2001:db8:1::1/64; `+s.lan+` vlan 100 { address 10.0.100.1/24; `+s.vlan+` } }
    wan0 { driver afpacket; address 203.0.113.1/24; `+s.wan+` }
}
routing { table main { } }
acl { filter f { `+terms+` } }
forwarding { group g { member a { next-hop 203.0.113.9; } } policy p { term t { forward g; } } }
`+more)
	if err != nil {
		t.Fatalf("%s: %v", s.name, err)
	}
	eff := cfg.Effective()
	if err := config.Validate(eff); err != nil {
		t.Fatalf("%s: %v", s.name, err)
	}
	return eff
}

const liveArcStateful = "term t { state established; action permit; } default-action permit;"

// The NAT and load-balancer fragments of the matrix. The masquerade rule
// brings the shared session store with it, sized small: the default is a
// million sessions, and the matrix starts a runner per pair.
const (
	liveArcStatic = "static-nat pin { internal 10.0.0.5; external 198.51.100.5; }"
	liveArcMasq   = "max-sessions 1024; masquerade out { from 10.0.0.0/24; to 203.0.113.1; }"
	liveArcVIP    = "vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; backend 10.0.0.12; }"
	liveArcVIP6   = "vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; backend 2001:db8:1::11; }"
	liveArcDNAT   = "vip api { address 198.51.100.20; protocol tcp; port 443; mode dnat; backend 10.0.0.21; }"
)

var liveArcShapes = []liveArcShape{
	{name: "plain"},
	{name: "ingress", lan: "ingress-acl f;"},
	{name: "ingress on a vlan", vlan: "ingress-acl f;"},
	{name: "egress", wan: "egress-acl f;"},
	{name: "egress on a vlan", vlan: "egress-acl f;"},
	{name: "both", lan: "ingress-acl f;", wan: "egress-acl f;"},
	{name: "flows", sys: "flows { enable; }"},
	{name: "flows, ingress", sys: "flows { enable; }", lan: "ingress-acl f;"},
	{name: "flows, policy", sys: "flows { enable; }", lan: "forwarding-policy p;"},
	{name: "flows, policy, egress", sys: "flows { enable; }", lan: "forwarding-policy p;", wan: "egress-acl f;"},
	{name: "stateful filter, unattached", acl: liveArcStateful},
	{name: "stateful filter, ingress", acl: liveArcStateful, lan: "ingress-acl f;"},
	{name: "stateful filter, policy", acl: liveArcStateful, lan: "forwarding-policy p;"},
	{name: "stateful filter, policy on a vlan", acl: liveArcStateful, vlan: "forwarding-policy p;"},
	// The flow table comes up with nothing else: a policy alone, a sized
	// table (live from a config with none, a restart from one with a table),
	// and timeouts with nobody tracking.
	{name: "policy", lan: "forwarding-policy p;"},
	{name: "policy on a vlan, egress", vlan: "forwarding-policy p;", wan: "egress-acl f;"},
	{name: "flows, sized", sys: "flows { enable; max-flows 200000; }"},
	{name: "flows, sized, ingress", sys: "flows { enable; max-flows 200000; }", lan: "ingress-acl f;"},
	{name: "timeouts only", sys: "flows { udp 30; }"},
	// nat44 and the balancer nodes, alone and beside each other and the
	// filters: every one of these was a port restart from "plain".
	{name: "static nat", nat: liveArcStatic},
	{name: "static nat, ingress", nat: liveArcStatic, lan: "ingress-acl f;"},
	{name: "masquerade", nat: liveArcMasq},
	{name: "masquerade and static, flows", nat: liveArcMasq + " " + liveArcStatic, sys: "flows { enable; }"},
	{name: "vip", lb: liveArcVIP},
	{name: "vip6", lb: liveArcVIP6},
	{name: "vip and vip6", lb: liveArcVIP + " " + liveArcVIP6},
	{name: "dnat vip, egress", lb: liveArcDNAT, wan: "egress-acl f;"},
	{name: "static nat, vip", nat: liveArcStatic, lb: liveArcVIP},
	{name: "masquerade, vip6, stateful ingress", nat: liveArcMasq, lb: liveArcVIP6, acl: liveArcStateful, lan: "ingress-acl f;"},
}

// liveArcRunner starts one worker over the dataplane Start would build for
// cfg: every feature registered, the configured ones on. The worker spins, so
// a test that builds many stops each one when it is done with it.
func liveArcRunner(t *testing.T, cfg *config.Config) (*Runner, *Worker, func()) {
	t.Helper()
	c := dataplane.Config{Routes: -1, Outputs: 2, PoolSize: 256}
	forwarderFeatures(&c, cfg)
	dp := dataplane.NewForwarder(c)
	w, stop := runWorker(dp, &spinIO{})
	r := &Runner{Workers: []*Worker{w}, IfIDs: map[config.LogicalIf]uint16{
		{Device: "lan0"}: 0, {Device: "wan0"}: 1, {Device: "lan0", VLAN: 100}: 2,
	}}
	ac, err := r.aclConfigFor(cfg)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	r.fwdCfg = cfg
	fc, err := r.forwardingConfigFor()
	if err != nil {
		stop()
		t.Fatal(err)
	}
	// The flow table as Start builds and hands it over (runner.go program()).
	r.buildFlowTable(cfg)
	r.aclTrackFlows = cfg.System.Flows.Tracking()
	// NAT and the load balancer, as Start programs them: the session store
	// first, then the rules and the VIP program on the worker.
	r.buildNATStore(cfg)
	nc := r.natConfigFor(cfg)
	r.lbCfg = cfg
	lc, lc6 := r.buildLBConfig(), r.buildLBConfig6()
	r.attachLBStore(&lc)
	r.lbTables.Fill(&lc, &lc6)
	ask(w, func(dp *dataplane.Dataplane) {
		dp.SetNAT(nc)
		dp.SetACL(ac)
		dp.InitFlowsFromHandle(r.flows.Load())
		dp.SetLB(lc)
		dp.SetLB6(lc6)
		dp.SetForwarding(fc)
	})
	r.startFlowSweep()
	return r, w, func() {
		r.stopFlowSweep()
		r.stopNATLogging(true)
		r.stopNATBlockSweep()
		r.stopPCP()
		stop()
	}
}

// natLBState is what the worker runs behind nat44 and the balancer nodes: how
// many NAT rules and VIPs it has, and whether the runner holds the session
// stores they share. A node switched on over an empty program, or left on
// with nothing behind it, has the right arc and the wrong router.
func natLBState(t *testing.T, r *Runner, w *Worker) string {
	t.Helper()
	var rules, vips int
	ask(w, func(dp *dataplane.Dataplane) {
		rules, vips = len(dp.NATRuleStats()), len(dp.LBStats())
	})
	r.mapMu.Lock()
	dnat := r.lbDNATStore != nil
	r.mapMu.Unlock()
	return fmt.Sprintf("%d NAT rules, session store=%v, %d VIPs, dnat store=%v", rules, r.natCGStore != nil, vips, dnat)
}

// flowState is whether the runner holds a flow table, read three ways that
// have to agree: the handle the API reads, the pointers the worker's packet
// path reads, and the sweeper that expires it. Plus the capacity, so a table
// of the wrong size is not the same state as the right one.
func flowState(t *testing.T, r *Runner, w *Worker) string {
	t.Helper()
	h := r.Flows()
	var onWorker bool
	ask(w, func(dp *dataplane.Dataplane) { onWorker = dp.Flows() != nil })
	r.mu.Lock()
	sweeping := r.flowSweep != nil
	r.mu.Unlock()
	if onWorker != (h != nil) || sweeping != (h != nil) {
		t.Errorf("flow table: runner holds one=%v, the worker reads one=%v, a sweeper runs=%v", h != nil, onWorker, sweeping)
	}
	if h == nil {
		return "no flow table"
	}
	return fmt.Sprintf("flow table of %d, tracking=%v", h.Stats().Capacity, r.aclTrackFlows)
}

// arcState is which registered feature nodes are on their arcs, read on the
// worker's own goroutine.
func arcState(t *testing.T, w *Worker) string {
	t.Helper()
	var on []string
	ask(w, func(dp *dataplane.Dataplane) {
		for _, all := range [][]dataplane.Feature{allIPv4PreFeatures, allIPv4OutFeatures, allIPv6PreFeatures, allIPv6OutFeatures} {
			for _, f := range all {
				enabled, ok := dp.FeatureEnabled(f.Name)
				if !ok {
					t.Errorf("%s is not registered", f.Name)
				}
				if enabled {
					on = append(on, f.Name)
				}
			}
		}
	})
	return strings.Join(on, ",")
}

// TestLiveACLCommitReachesTheBootGraph is the boot-versus-live oracle. For
// every pair of configs the diff plans without a port restart, a runner
// started on the first and taken to the second by the live pushes the engine
// makes for that diff has exactly the feature nodes on its arcs that a
// runner started on the second has. A restart was the only way to change
// that set before; this is what says the live path changes it the same way.
//
// The same holds for the flow table: a live commit leaves the runner with a
// table exactly when a start on the new config would have built one, of the
// size it would have had, on the worker and with its sweeper.
//
// The pushes are chosen from the diff's own changes, as engine.applyOne
// does. So a transition the diff calls live but emits no change for that
// reaches the node or the table, which would leave either where it was,
// fails here too.
func TestLiveACLCommitReachesTheBootGraph(t *testing.T) {
	cfgs := make([]*config.Config, len(liveArcShapes))
	for i, s := range liveArcShapes {
		cfgs[i] = s.parse(t)
	}
	boot := make([]string, len(cfgs))
	bootFlows := make([]string, len(cfgs))
	bootNATLB := make([]string, len(cfgs))
	for i, cfg := range cfgs {
		r, w, stop := liveArcRunner(t, cfg)
		boot[i] = arcState(t, w)
		bootFlows[i] = flowState(t, r, w)
		bootNATLB[i] = natLBState(t, r, w)
		stop()
		if want := cfg.FlowTableNeeded(); (bootFlows[i] != "no flow table") != want {
			t.Fatalf("%s: started with %q, and FlowTableNeeded is %v", liveArcShapes[i].name, bootFlows[i], want)
		}
	}
	// The matrix must reach every state of the four ACL nodes, or the
	// comparison below is between equals.
	states := map[string]bool{}
	for _, b := range boot {
		states[b] = true
	}
	for _, want := range []string{"", "acl-input,acl6-input", "acl-output,acl6-output", "acl-input,acl-output,acl6-input,acl6-output",
		// and of nat44 and the balancer nodes, each alone and together (lb6
		// never without lb4: any VIP puts the IPv4 pair on, config.LBNodes)
		"nat44", "lb4,lb4-rev", "lb4,lb4-rev,lb6", "nat44,lb4,lb4-rev", "acl-input,nat44,lb4,lb4-rev,acl6-input,lb6"} {
		if !states[want] {
			t.Fatalf("no shape boots with [%s] on; boot states: %v", want, boot)
		}
	}

	// natLB is the part of an arc state that this step made live.
	natLB := func(arc string) string {
		var on []string
		for _, n := range strings.Split(arc, ",") {
			if n == "nat44" || strings.HasPrefix(n, "lb") {
				on = append(on, n)
			}
		}
		return strings.Join(on, ",")
	}
	live, restart, moved, tableMoved, natLBMoved := 0, 0, 0, 0, 0
	for i := range cfgs {
		for j := range cfgs {
			if i == j {
				continue
			}
			changes := config.Diff(cfgs[i], cfgs[j])
			needsRestart := false
			for _, c := range changes {
				needsRestart = needsRestart || c.PortRestart
			}
			if needsRestart {
				restart++
				continue
			}
			live++
			r, w, stop := liveArcRunner(t, cfgs[i])
			for _, c := range changes {
				var err error
				switch c.Kind {
				case config.KindACL:
					err = r.SetACL(cfgs[j])
				case config.KindForwarding:
					err = r.SetForwarding(cfgs[j])
				case config.KindFlows:
					err = r.SetFlows(cfgs[j])
				case config.KindNAT:
					r.SetNAT(cfgs[j])
				case config.KindLB:
					r.SetLB(cfgs[j])
				default:
					t.Fatalf("%s -> %s: a %s change the test does not apply (%s)",
						liveArcShapes[i].name, liveArcShapes[j].name, c.Kind, c.Path)
				}
				if err != nil {
					t.Fatalf("%s -> %s: %v", liveArcShapes[i].name, liveArcShapes[j].name, err)
				}
			}
			got, gotFlows, gotNATLB := arcState(t, w), flowState(t, r, w), natLBState(t, r, w)
			stop()
			if gotNATLB != bootNATLB[j] {
				t.Errorf("%s -> %s, live: %s; started on it: %s",
					liveArcShapes[i].name, liveArcShapes[j].name, gotNATLB, bootNATLB[j])
			}
			if natLB(boot[i]) != natLB(boot[j]) {
				natLBMoved++
			}
			if got != boot[j] {
				t.Errorf("%s -> %s, live: [%s] on the arcs; started on it: [%s]",
					liveArcShapes[i].name, liveArcShapes[j].name, got, boot[j])
			}
			if gotFlows != bootFlows[j] {
				t.Errorf("%s -> %s, live: %s; started on it: %s",
					liveArcShapes[i].name, liveArcShapes[j].name, gotFlows, bootFlows[j])
			}
			if boot[i] != boot[j] {
				moved++
			}
			if (bootFlows[i] == "no flow table") != (bootFlows[j] == "no flow table") {
				tableMoved++
			}
		}
	}
	t.Logf("%d live pairs (%d move a node, %d of them nat44 or a balancer node, %d build or retire the flow table), %d pairs restart",
		live, moved, natLBMoved, tableMoved, restart)
	if moved < 20 || tableMoved < 20 || natLBMoved < 20 {
		t.Fatalf("%d live pairs move a node (%d nat44 or a balancer node) and %d the flow table: the diff plans restarts where this test expects live commits",
			moved, natLBMoved, tableMoved)
	}
	// And the one restart a flow table still costs is planned, not applied
	// live onto a table of the wrong size.
	if restart == 0 {
		t.Fatal("no pair restarts: the sized shapes no longer reach the resize rule")
	}
}

// arcUDPFrame is one UDP packet from the lan side to a host behind wan0.
func arcUDPFrame(sport, dport uint16) []byte {
	return arcUDPFrameTo("10.0.0.5", "203.0.113.9", sport, dport)
}

func arcUDPFrameTo(src, dst string, sport, dport uint16) []byte {
	p := make([]byte, dataplane.EthHeaderLen+dataplane.IPv4HeaderLen+8+10)
	binary.BigEndian.PutUint16(p[12:14], dataplane.EtherTypeIPv4)
	h := p[dataplane.EthHeaderLen:]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(len(p)-dataplane.EthHeaderLen))
	h[8] = 64
	h[9] = 17
	binary.BigEndian.PutUint32(h[12:16], be32(netip.MustParseAddr(src)))
	binary.BigEndian.PutUint32(h[16:20], be32(netip.MustParseAddr(dst)))
	binary.BigEndian.PutUint16(h[10:12], dataplane.ChecksumIPv4(h[:dataplane.IPv4HeaderLen]))
	l4 := h[dataplane.IPv4HeaderLen:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4)))
	return p
}

// arcRig is liveArcRunner with a route out of wan0, and a send that pushes n
// UDP packets through the worker's graph, each from a new source port, and
// returns how many left on wan0.
func arcRig(t *testing.T, cfg *config.Config) (r *Runner, w *Worker, send func(dport uint16, n int) uint64, stop func()) {
	t.Helper()
	r, w, stop = liveArcRunner(t, cfg)
	ask(w, func(dp *dataplane.Dataplane) {
		dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
		dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
		dp.AddNeighborStatic(1, be32(netip.MustParseAddr("203.0.113.9")), [6]byte{2, 2, 2, 2, 2, 9})
		dp.AddRouteV4(be32(netip.MustParseAddr("203.0.113.0")), 24, be32(netip.MustParseAddr("203.0.113.9")), 1)
	})
	sport := uint16(1000)
	send = func(dport uint16, n int) (tx uint64) {
		t.Helper()
		ask(w, func(dp *dataplane.Dataplane) {
			tx0, panics := dp.TxPackets, dp.Panics
			for i := 0; i < n; i++ {
				sport++
				pkt := arcUDPFrame(sport, dport)
				id, ok := dp.Pool.Alloc()
				if !ok {
					t.Error("pool exhausted")
					return
				}
				copy(pkt[0:6], []byte{0x02, 0, 0, 0, 0, 1}) // the lan port's MAC
				copy(dp.Pool.Data(id)[dataplane.Headroom:], pkt)
				dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), 0)
				f := dp.GetFrame()
				f.Buffers[0] = id
				f.N = 1
				dp.SendFrame(dp.EthernetInput, f)
				dp.RunPending()
			}
			tx = dp.TxPackets - tx0
			if dp.Panics != panics {
				t.Errorf("the worker recovered %d panics while forwarding", dp.Panics-panics)
			}
		})
		return tx
	}
	return r, w, send, stop
}

// TestFirstFilterTakesEffectLive: the packets, not the node list. A router
// started with no filter drops what its first filter denies as soon as the
// live push returns, in both directions, and forwards it again when the
// last filter is removed, with nothing reopened in between.
func TestFirstFilterTakesEffectLive(t *testing.T) {
	shape := func(name string) *config.Config {
		for _, s := range liveArcShapes {
			if s.name == name {
				return s.parse(t)
			}
		}
		t.Fatalf("no shape %q", name)
		return nil
	}
	plain := shape("plain")
	r, _, send, stop := arcRig(t, plain)
	defer stop()
	// forwarded sends n packets to the denied port and n to another, and
	// returns how many of each left on wan0.
	const n = 50
	forwarded := func() (denied, other uint64) {
		t.Helper()
		return send(9, n), send(53, n)
	}
	expect := func(when string, wantDenied uint64) {
		t.Helper()
		denied, other := forwarded()
		if denied != wantDenied || other != n {
			t.Fatalf("%s: %d of %d forwarded to the filtered port (want %d), %d of %d to another port (want all)",
				when, denied, n, wantDenied, other, n)
		}
	}
	commit := func(to *config.Config) {
		t.Helper()
		if err := r.SetACL(to); err != nil {
			t.Fatal(err)
		}
	}

	expect("no filter", n)
	commit(shape("ingress"))
	expect("first ingress filter", 0)
	commit(plain)
	expect("last ingress filter removed", n)
	commit(shape("egress"))
	expect("first egress filter", 0)
	commit(shape("both"))
	expect("both directions", 0)
	commit(plain)
	expect("last filters removed", n)
	if _, denies := r.ACLStats(); denies != 0 {
		// The filter's own deny term took them; the implicit deny did not.
		t.Logf("implicit denies: %d", denies)
	}
}

// TestFirstStateTermTakesEffectLive: the flow table arrives with the first
// term that reads it. A router started with a stateless filter, and so with
// no flow table, is given a default-deny filter that permits by flow state.
// From the moment the live push returns, new flows to the permitted port are
// tracked and forwarded and everything else is dropped.
//
// This is the failure the port restart used to stand in for: pushed live
// without its table, a state term saw every packet as untracked, and a
// default-deny filter dropped all of it.
func TestFirstStateTermTakesEffectLive(t *testing.T) {
	const n = 40
	stateless := liveArcShape{lan: "ingress-acl f;"}.parse(t)
	stateful := liveArcShape{lan: "ingress-acl f;",
		acl: "term est { state established; action permit; } term dns { state new; protocol udp; destination-port 53; action permit; } default-action deny;"}.parse(t)
	if stateless.FlowTableNeeded() || !stateful.FlowTableNeeded() {
		t.Fatal("the fixtures no longer differ in needing a flow table")
	}
	for _, c := range config.Diff(stateless, stateful) {
		if c.PortRestart {
			t.Fatalf("the diff plans a restart (%s): this test is about the live path", c.RestartWhy)
		}
	}
	r, w, send, stop := arcRig(t, stateless)
	defer stop()
	if r.Flows() != nil {
		t.Fatal("a stateless filter started with a flow table")
	}
	if got := send(9, n); got != 0 {
		t.Fatalf("stateless filter: %d of %d forwarded to the denied port", got, n)
	}
	if got := send(53, n); got != n {
		t.Fatalf("stateless filter: %d of %d forwarded", got, n)
	}

	if err := r.SetACL(stateful); err != nil {
		t.Fatal(err)
	}
	h := r.Flows()
	if h == nil {
		t.Fatal("the first state term is live and there is no flow table behind it")
	}
	if got := send(53, n); got != n {
		t.Fatalf("first state term: %d of %d new flows to the permitted port forwarded; without its table the term matches nothing", got, n)
	}
	if got := send(9, n); got != 0 {
		t.Fatalf("first state term: %d of %d forwarded past the default deny", got, n)
	}
	if st := h.Stats(); st.Active < n || st.UDP < n {
		t.Fatalf("%d flows forwarded and the table holds %d (%d udp)", n, st.Active, st.UDP)
	}

	// The last term that needs the table takes it away again, and the packet
	// path carries on without one.
	if err := r.SetACL(stateless); err != nil {
		t.Fatal(err)
	}
	if got := flowState(t, r, w); got != "no flow table" {
		t.Fatalf("last state term removed: %s", got)
	}
	if got := send(53, n); got != n {
		t.Fatalf("back on the stateless filter: %d of %d forwarded", got, n)
	}
	// And back up: a new table, empty, not the retired one.
	if err := r.SetACL(stateful); err != nil {
		t.Fatal(err)
	}
	h2 := r.Flows()
	if h2 == nil || h2 == h {
		t.Fatalf("second time up: table %p, the retired one was %p", h2, h)
	}
	if st := h2.Stats(); st.Active != 0 {
		t.Fatalf("a new table holds %d flows", st.Active)
	}
	if got := send(53, n); got != n {
		t.Fatalf("second time up: %d of %d forwarded", got, n)
	}
}

// TestFlowTrackingTogglesLive: `system flows enable` committed on a running
// router tracks the next packet, on an interface with no filter at all, and
// switching it off again takes the table away. Neither is a port restart.
func TestFlowTrackingTogglesLive(t *testing.T) {
	const n = 40
	plain := liveArcShape{}.parse(t)
	tracked := liveArcShape{sys: "flows { enable; }"}.parse(t)
	tuned := liveArcShape{sys: "flows { enable; udp 30; }"}.parse(t)
	apply := func(r *Runner, from, to *config.Config) {
		t.Helper()
		cs := config.Diff(from, to)
		if len(cs) != 1 || cs[0].Kind != config.KindFlows || cs[0].PortRestart {
			t.Fatalf("want one live flows change, got %+v", cs)
		}
		if err := r.SetFlows(to); err != nil {
			t.Fatal(err)
		}
	}
	r, w, send, stop := arcRig(t, plain)
	defer stop()
	if got := send(53, n); got != n {
		t.Fatalf("plain: %d of %d forwarded", got, n)
	}

	apply(r, plain, tracked)
	if got := flowState(t, r, w); got == "no flow table" || !r.aclTrackFlows {
		t.Fatalf("tracking on: %s", got)
	}
	if got := arcState(t, w); !strings.Contains(got, "acl-input") {
		t.Fatalf("tracking on: [%s] on the arcs, and acl-input is the node that tracks", got)
	}
	if got := send(53, n); got != n {
		t.Fatalf("tracking on: %d of %d forwarded", got, n)
	}
	h := r.Flows()
	if st := h.Stats(); st.Active != n {
		t.Fatalf("tracking on: %d flows sent, %d tracked", n, st.Active)
	}

	// A timeout edit keeps the table and what is in it.
	apply(r, tracked, tuned)
	if r.Flows() != h || h.Stats().Active != n {
		t.Fatalf("a timeout edit replaced the table or emptied it (%d flows)", r.Flows().Stats().Active)
	}

	apply(r, tuned, plain)
	if got := flowState(t, r, w); got != "no flow table" {
		t.Fatalf("tracking off: %s", got)
	}
	if got := arcState(t, w); got != "" {
		t.Fatalf("tracking off: [%s] still on the arcs", got)
	}
	if got := send(53, n); got != n {
		t.Fatalf("tracking off: %d of %d forwarded", got, n)
	}
}

// arcSent is one frame as it left the worker.
type arcSent struct {
	outIf    uint16
	src, dst netip.Addr
	dstMAC   [6]byte
}

// arcInject pushes one frame into the worker's graph as received on inIf and
// returns what left, if anything did.
func arcInject(t *testing.T, w *Worker, inIf uint16, pkt []byte) (out []arcSent) {
	t.Helper()
	ask(w, func(dp *dataplane.Dataplane) {
		panics := dp.Panics
		dp.TxHook = func(_ dataplane.BufferID, m *dataplane.PacketBuffer, b []byte) {
			ip := b[dataplane.EthHeaderLen:]
			s := arcSent{outIf: m.OutputIf,
				src: netip.AddrFrom4([4]byte(ip[12:16])), dst: netip.AddrFrom4([4]byte(ip[16:20]))}
			copy(s.dstMAC[:], b[0:6])
			out = append(out, s)
		}
		defer func() { dp.TxHook = nil }()
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Error("pool exhausted")
			return
		}
		copy(pkt[0:6], []byte{0x02, 0, 0, 0, 0, byte(inIf) + 1}) // the MAC arcRig gave that port
		copy(dp.Pool.Data(id)[dataplane.Headroom:], pkt)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), inIf)
		f := dp.GetFrame()
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
		if dp.Panics != panics {
			t.Errorf("the worker recovered %d panics while forwarding", dp.Panics-panics)
		}
	})
	return out
}

// TestFirstNATRuleTranslatesLive: the packets, not the node list. A router
// started with no NAT rule translates by its first one as soon as the live
// push returns, in both directions, and forwards untranslated again when the
// last rule is removed. The first rule used to be a port restart, because
// nat44 was only in the graph of a router started with a rule; pushed live
// without the node on the arc, the rule is programmed and no packet meets it.
//
// A static rule first, then a masquerade rule, which brings the shared
// session store with it.
func TestFirstNATRuleTranslatesLive(t *testing.T) {
	plain := liveArcShape{}.parse(t)
	static := liveArcShape{nat: liveArcStatic}.parse(t)
	masq := liveArcShape{nat: liveArcMasq}.parse(t)
	for _, to := range []*config.Config{static, masq} {
		for _, c := range config.Diff(plain, to) {
			if c.PortRestart {
				t.Fatalf("the diff plans a restart (%s): this test is about the live path", c.RestartWhy)
			}
		}
	}
	r, w, _, stop := arcRig(t, plain)
	defer stop()
	ask(w, func(dp *dataplane.Dataplane) {
		host := be32(netip.MustParseAddr("10.0.0.5"))
		dp.AddNeighborStatic(0, host, [6]byte{2, 2, 2, 2, 2, 5})
		dp.AddRouteV4(host, 32, host, 0)
	})
	sport := uint16(2000)
	// out sends one packet from the inside host and returns the source it left
	// wan0 with; back sends one from outside to the static rule's external
	// address and returns where it was delivered.
	out := func(when string) netip.Addr {
		t.Helper()
		sport++
		sent := arcInject(t, w, 0, arcUDPFrameTo("10.0.0.5", "203.0.113.9", sport, 53))
		if len(sent) != 1 || sent[0].outIf != 1 {
			t.Fatalf("%s: outbound packet: %+v, want one frame out of wan0", when, sent)
		}
		return sent[0].src
	}
	back := func() []arcSent {
		t.Helper()
		sport++
		return arcInject(t, w, 1, arcUDPFrameTo("203.0.113.9", "198.51.100.5", 53, sport))
	}
	inside, external, wan := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("198.51.100.5"), netip.MustParseAddr("203.0.113.1")

	if got := out("no rule"); got != inside {
		t.Fatalf("no rule: left as %s, want the host's own address", got)
	}
	if sent := back(); len(sent) != 0 {
		t.Fatalf("no rule: a packet to the external address was forwarded: %+v", sent)
	}

	r.SetNAT(static)
	if got := out("first static rule"); got != external {
		t.Fatalf("first static rule: left as %s, want %s", got, external)
	}
	if sent := back(); len(sent) != 1 || sent[0].outIf != 0 || sent[0].dst != inside {
		t.Fatalf("first static rule: the return packet: %+v, want one frame to %s out of lan0", sent, inside)
	}

	r.SetNAT(plain)
	if got := out("last rule removed"); got != inside {
		t.Fatalf("last rule removed: left as %s, want the host's own address", got)
	}
	if sent := back(); len(sent) != 0 {
		t.Fatalf("last rule removed: a packet to the external address was forwarded: %+v", sent)
	}
	if r.natCGStore != nil {
		t.Fatal("a session store with no rule that uses one")
	}

	r.SetNAT(masq)
	if got := out("first masquerade rule"); got != wan {
		t.Fatalf("first masquerade rule: left as %s, want %s", got, wan)
	}
	if r.natCGStore == nil {
		t.Fatal("first masquerade rule: no session store")
	}
	// Another remote opens a session of its own from outside. It is counted as created too:
	// every session that ends is counted as expired.
	l := r.NATSessions()
	if len(l) != 1 {
		t.Fatalf("%d sessions, want one", len(l))
	}
	arcInject(t, w, 1, arcUDPFrameTo("203.0.113.77", wan.String(), 53, l[0].ExtPort))
	if n, made := len(r.NATSessions()), r.NATStats().SessCreated; n != 2 || made != 2 {
		t.Fatalf("%d sessions, and %d counted as created, want 2", n, made)
	}

	r.SetNAT(plain)
	if got := out("masquerade removed"); got != inside {
		t.Fatalf("masquerade removed: left as %s, want the host's own address", got)
	}
	if r.natCGStore != nil {
		t.Fatal("masquerade removed: the session store is still held")
	}
}

// TestNATCountersOutliveTheStore: the session store goes with the last rule that needs
// one, and is made anew with the next rule or for another external. What was created and
// expired is still counted: a counter that falls is read as a restart of the daemon. The
// sessions that ended with a store count as cleared, so that none seems to be left over.
func TestNATCountersOutliveTheStore(t *testing.T) {
	plain := liveArcShape{}.parse(t)
	masq := liveArcShape{nat: liveArcMasq}.parse(t)
	moved := liveArcShape{nat: strings.ReplaceAll(liveArcMasq, "203.0.113.1", "203.0.113.2")}.parse(t)
	r, w, _, stop := arcRig(t, plain)
	defer stop()
	sport := uint16(2000)
	open := func() {
		t.Helper()
		sport++
		if sent := arcInject(t, w, 0, arcUDPFrameTo("10.0.0.5", "203.0.113.9", sport, 53)); len(sent) != 1 {
			t.Fatalf("the packet of a new session: %+v, want one frame", sent)
		}
	}
	check := func(when string, created, expired, cleared uint64) {
		t.Helper()
		if s := r.NATStats(); s.SessCreated != created || s.SessExpired != expired || s.SessCleared != cleared {
			t.Errorf("%s: %d created, %d expired and %d cleared, want %d, %d and %d", when,
				s.SessCreated, s.SessExpired, s.SessCleared, created, expired, cleared)
		}
		if live := uint64(len(r.NATSessions())); len(r.natLeaving) == 0 && created != expired+cleared+live {
			t.Errorf("%s: %d created, but %d expired, %d cleared and %d live", when, created, expired, cleared, live)
		}
	}
	check("no rule yet", 0, 0, 0)
	r.SetNAT(masq)
	r.natCGStore.SetTimeouts(dataplane.NATTimeoutSet{UDP: 1})
	open()
	open()
	check("first store", 2, 0, 0)
	// SetNAT in two steps. Between them the worker still has the store that is being
	// replaced: it makes a session there, and those before expire there.
	old := r.natCGStore
	r.buildNATStore(moved)
	if r.natCGStore == nil || r.natCGStore == old {
		t.Fatal("setup: another external has not brought another store")
	}
	check("store being replaced", 2, 0, 0)
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		old.SweepSessions()
		if _, expired, _, _ := old.Counters(); expired == 2 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("setup: the sessions do not expire")
		}
	}
	old.SetTimeouts(dataplane.NATTimeoutSet{})
	open()
	check("store still in use", 3, 2, 0)
	r.SetNAT(moved)
	check("store replaced", 3, 2, 1)
	if len(r.natLeaving) != 0 {
		t.Error("the replaced store is still held")
	}
	r.SetNAT(plain)
	check("last rule removed", 3, 2, 1)
	r.SetNAT(plain)
	check("and nothing changed", 3, 2, 1)
	r.SetNAT(masq)
	check("a rule again", 3, 2, 1)
	open()
	check("another store", 4, 2, 1)
	// The same in one step: the worker has a packet to do before the new program.
	free := make(chan struct{})
	w.post(func(*dataplane.Dataplane) { <-free })
	queued := func(n int) {
		for end := time.Now().Add(10 * time.Second); len(w.mbox) != n; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Errorf("setup: %d commands wait for the worker, want %d", len(w.mbox), n)
				return
			}
		}
	}
	queued(0)
	sport++
	var wg sync.WaitGroup
	wg.Go(func() { arcInject(t, w, 0, arcUDPFrameTo("10.0.0.5", "203.0.113.9", sport, 53)) })
	queued(1)
	wg.Go(func() { r.SetNAT(moved) })
	queued(2)
	close(free)
	wg.Wait()
	check("a session made before the new program", 5, 2, 3)
	open()
	check("one more", 6, 2, 3)
	r.ClearNATSessions(0)
	check("cleared by hand", 6, 2, 4)
	r.SetNAT(plain)
	check("no rule at the end", 6, 2, 4)
}

// The same for what is counted on mappings: a new remote that was let in, and a packet
// that was turned back to an inside host.
func TestNATMappingCountersOutliveTheStore(t *testing.T) {
	plain := liveArcShape{}.parse(t)
	masq := liveArcShape{nat: liveArcMasq}.parse(t)
	moved := liveArcShape{nat: strings.ReplaceAll(liveArcMasq, "203.0.113.1", "203.0.113.2")}.parse(t)
	r, w, _, stop := arcRig(t, plain)
	defer stop()
	check := func(when string, mappings int, want uint64) {
		t.Helper()
		if live, accepted, hairpin := r.NATMappings(); live != mappings || accepted != want || hairpin != want {
			t.Errorf("%s: %d mappings, %d accepted and %d hairpinned, want %d, %d and %d", when,
				live, accepted, hairpin, mappings, want, want)
		}
	}
	traffic := func(ext string) {
		arcInject(t, w, 0, arcUDPFrameTo("10.0.0.5", "203.0.113.9", 2000, 53))
		arcInject(t, w, 1, arcUDPFrameTo("203.0.113.77", ext, 53, 2000))
		arcInject(t, w, 0, arcUDPFrameTo("10.0.0.6", ext, 3000, 2000))
	}
	r.SetNAT(masq)
	check("nothing yet", 0, 0)
	traffic("203.0.113.1")
	check("first store", 2, 1)
	r.SetNAT(moved)
	check("store replaced", 0, 1)
	traffic("203.0.113.2")
	check("another store", 2, 2)
	r.SetNAT(plain)
	check("no store", 0, 2)
}

// TestNATCountersWithTrafficAndChanges: new sessions all the while, and the store replaced
// or taken away again and again. Each packet that was translated has made one session that
// is counted, each that was not was refused, which is counted too, and no counter ever
// falls.
func TestNATCountersWithTrafficAndChanges(t *testing.T) {
	plain := liveArcShape{}.parse(t)
	masq := liveArcShape{nat: liveArcMasq}.parse(t)
	moved := liveArcShape{nat: strings.ReplaceAll(liveArcMasq, "203.0.113.1", "203.0.113.2")}.parse(t)
	r, w, _, stop := arcRig(t, plain)
	defer stop()
	inside := netip.MustParseAddr("10.0.0.5")
	done := make(chan struct{})
	var translated, refused uint64
	var wg sync.WaitGroup
	wg.Go(func() {
		for n := 0; ; n++ {
			select {
			case <-done:
				return
			default:
			}
			pkt := arcUDPFrameTo("10.0.0.5", "203.0.113.9", uint16(2000+n%50000), uint16(53+n/50000))
			if sent := arcInject(t, w, 0, pkt); len(sent) == 0 {
				refused++
			} else if sent[0].src != inside {
				translated++
			}
		}
	})
	wg.Go(func() {
		var last dataplane.CGTotals
		for {
			select {
			case <-done:
				return
			default:
			}
			s := r.natTotals()
			if s.Created < last.Created || s.Expired < last.Expired || s.Cleared < last.Cleared ||
				s.Refused.SessionLimit < last.Refused.SessionLimit {
				t.Errorf("a counter fell: %+v, then %+v", last, s)
			}
			last = s
		}
	})
	for range 50 {
		for _, c := range []*config.Config{masq, moved, plain} {
			r.SetNAT(c)
			if r.natCGStore != nil {
				r.natCGStore.SetLimits(20, 0)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	close(done)
	wg.Wait()
	s, limit := r.NATStats(), r.NATRefusals().SessionLimit
	if translated == 0 || s.SessCreated != translated || s.SessCreated != s.SessExpired+s.SessCleared {
		t.Errorf("%d packets translated, each with a new session: %d created, %d expired and %d cleared, and none is live",
			translated, s.SessCreated, s.SessExpired, s.SessCleared)
	}
	if refused == 0 || limit != refused {
		t.Errorf("%d packets refused, %d counted", refused, limit)
	}
}

// TestShowNATBesideACommit: what the API reads of NAT, while commits put another session
// store in place or take it away. For the race detector.
func TestShowNATBesideACommit(t *testing.T) {
	plain := liveArcShape{}.parse(t)
	masq := liveArcShape{nat: liveArcMasq}.parse(t)
	moved := liveArcShape{nat: strings.ReplaceAll(liveArcMasq, "203.0.113.1", "203.0.113.2")}.parse(t)
	r, _, _, stop := arcRig(t, masq)
	defer stop()
	var done atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for !done.Load() {
			r.NATStats()
			r.NATStoreStats()
			r.NATMappings()
			r.NATRefusals()
			r.NATTimeouts()
			r.NATSubscriberCount()
			r.NATSubscribers(10, 0)
			r.NATSessions()
			r.NATDeterministic()
			r.NATDetForward(1)
			r.NATDetReverse(1, 1)
			r.NATLookup(17, 1, 1, 1, 1, "")
			r.NATConsistency()
			r.NATLogging()
			r.RestartCost()
		}
	})
	for range 30 {
		for _, c := range []*config.Config{moved, plain, masq} {
			r.SetNAT(c)
		}
	}
	done.Store(true)
	wg.Wait()
}

// TestFirstVIPBalancesLive: a router started with no VIP balances its first
// one as soon as the live push returns, and stops when the last is removed.
// Before the VIP the address is not routed and the packet is dropped; with it
// every packet goes to a backend by MAC, on the backends' segment, with the
// VIP still its destination (DSR). The first VIP used to be a port restart.
//
// The second half is the per-family node: an IPv6 VIP alone keeps the IPv4
// pair on (config.LBNodes), and the IPv4 VIP removed with it on takes the
// balancing away without a node left behind.
func TestFirstVIPBalancesLive(t *testing.T) {
	const vip = "vip dns { address 198.51.100.10; protocol udp; port 53; backend 10.0.0.11; backend 10.0.0.12; }"
	plain := liveArcShape{}.parse(t)
	one := liveArcShape{lb: vip}.parse(t)
	both := liveArcShape{lb: vip + " " + liveArcVIP6}.parse(t)
	v6 := liveArcShape{lb: liveArcVIP6}.parse(t)
	for _, c := range config.Diff(plain, one) {
		if c.PortRestart {
			t.Fatalf("the diff plans a restart (%s): this test is about the live path", c.RestartWhy)
		}
	}
	r, w, _, stop := arcRig(t, plain)
	defer stop()
	macs := map[[6]byte]bool{{2, 2, 2, 2, 0, 11}: true, {2, 2, 2, 2, 0, 12}: true}
	ask(w, func(dp *dataplane.Dataplane) {
		dp.AddNeighborStatic(0, be32(netip.MustParseAddr("10.0.0.11")), [6]byte{2, 2, 2, 2, 0, 11})
		dp.AddNeighborStatic(0, be32(netip.MustParseAddr("10.0.0.12")), [6]byte{2, 2, 2, 2, 0, 12})
	})
	const n = 40
	sport := uint16(3000)
	// balanced sends n new flows to the VIP from the wan side and returns how
	// many reached a backend, and how many backends were used.
	balanced := func(when string) (reached, used int) {
		t.Helper()
		seen := map[[6]byte]bool{}
		for i := 0; i < n; i++ {
			sport++
			for _, s := range arcInject(t, w, 1, arcUDPFrameTo("203.0.113.9", "198.51.100.10", sport, 53)) {
				if s.outIf != 0 || !macs[s.dstMAC] || s.dst != netip.MustParseAddr("198.51.100.10") {
					t.Fatalf("%s: a packet to the VIP left as %+v, want it on lan0 to a backend's MAC", when, s)
				}
				reached++
				seen[s.dstMAC] = true
			}
		}
		return reached, len(seen)
	}
	expect := func(when string, on bool) {
		t.Helper()
		reached, used := balanced(when)
		switch {
		case on && (reached != n || used != 2):
			t.Fatalf("%s: %d of %d packets reached a backend, over %d backends; want all, over both", when, reached, n, used)
		case !on && reached != 0:
			t.Fatalf("%s: %d of %d packets were balanced with no VIP configured", when, reached, n)
		}
	}

	expect("no VIP", false)
	r.SetLB(one)
	expect("first VIP", true)
	r.SetLB(plain)
	expect("last VIP removed", false)
	r.SetLB(both)
	expect("an IPv4 and an IPv6 VIP at once", true)
	r.SetLB(v6)
	expect("the IPv4 VIP removed, the IPv6 one kept", false)
	if got := arcState(t, w); got != "lb4,lb4-rev,lb6" {
		t.Fatalf("an IPv6 VIP alone: [%s] on the arcs, want lb4,lb4-rev,lb6", got)
	}
	r.SetLB(one)
	expect("back to the IPv4 VIP", true)
	if got := arcState(t, w); got != "lb4,lb4-rev" {
		t.Fatalf("an IPv4 VIP alone: [%s] on the arcs, want lb4,lb4-rev", got)
	}
}
