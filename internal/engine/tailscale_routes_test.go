package engine

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// The routes into a tailscale interface are RIB routes of the source
// `tailscale` (tailscale_routes.go). These tests run the engine over a live
// worker, as wg_route_test.go does, with the tunnel interfaces in the
// dataplane and no tailnet behind them: a node that would talk to a control
// server is never started. Where a test needs a node to have learned
// something, it puts a bare tsNode in the engine's table and hands the set
// over the way the node's own goroutine does.

// tsIface is one tailscale interface statement. The auth key file does not
// exist, so a commit that tries to start the node fails at the first step and
// starts nothing.
func tsIface(name, attrs, opts string) string {
	return fmt.Sprintf("%s { driver tailscale; %s tailscale { hostname %s; ephemeral; "+
		"auth-key-file /nonexistent/teraplane-test.authkey; %s } }", name, attrs, name, opts)
}

func tsConf(ifaces []string, mainRoutes string, tables ...string) string {
	s := "interfaces {\n    a { driver afpacket; address 203.0.113.10/24; }\n"
	for _, i := range ifaces {
		s += "    " + i + "\n"
	}
	s += "}\nrouting {\n    table main { " + mainRoutes + " }\n"
	for _, tb := range tables {
		s += "    table " + tb + " { }\n"
	}
	return s + "}"
}

const (
	tsDefault     = "route 0.0.0.0/0 { next-hop 203.0.113.1; }"
	tsDefaultLine = "route 0.0.0.0/0 static via 203.0.113.1 if0"
	// what the tables hold for the tailnet's own ranges on ts0
	tsRange4Line = "route 100.64.0.0/10 static via 0.0.0.0 if:ts0"
	tsRange6Line = "route fd7a:115c:a1e0::/48 static via :: if:ts0"
	tsRange4Sel  = "add main 100.64.0.0/10 tunnel ts0 (tailscale)"
	tsRange6Sel  = "add main fd7a:115c:a1e0::/48 tunnel ts0 (tailscale)"
)

func tsParse(t *testing.T, text string) *config.Config {
	t.Helper()
	cfg, err := config.Parse("t", text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("the test's configuration is not one the engine accepts: %v", err)
	}
	return cfg
}

// tsBoot is an engine over a live worker whose dataplane has interface a and
// one userspace tunnel interface per tailscale interface of the config, bound
// to its table, as programTailscale makes them. No node is started.
func tsBoot(t *testing.T, text string) *acRig {
	t.Helper()
	cfg := tsParse(t, text)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	r, stop := runner.NewTestRunner(dp)
	t.Cleanup(stop)
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "a"}: 0}
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	var tables, tsNames []string
	for n := range cfg.Routing.Tables {
		if n != "main" {
			tables = append(tables, n)
		}
	}
	sort.Strings(tables)
	for _, n := range tables {
		r.CreateTable(n)
	}
	for n, ifc := range cfg.Interfaces {
		if ifc.Tailscale != nil {
			tsNames = append(tsNames, n)
		}
	}
	sort.Strings(tsNames)
	for i, n := range tsNames {
		var id uint16
		r.Exec(func(dp *dataplane.Dataplane) {
			id = dp.AddTunnelInterface([6]byte{0x02, 0x74, 0x73, 0, 0, byte(i + 1)})
		})
		r.IfIDs[config.LogicalIf{Device: n}] = id
		if tb := cfg.Interfaces[n].Table; tb != "" && tb != "main" {
			fib, ok := r.FibID(tb)
			if !ok {
				t.Fatalf("table %s of %s was not created", tb, n)
			}
			r.Exec(func(dp *dataplane.Dataplane) {
				dp.BindInterfaceV4Fib(id, fib)
				dp.BindInterfaceV6Fib(id, fib)
			})
		}
	}
	for _, a := range cfg.Interfaces["a"].Addrs {
		r.AddAddress("a", 0, a)
	}
	e := New(cfg, r, "", t.TempDir())
	t.Cleanup(e.Close)
	t.Cleanup(func() {
		var n uint64
		r.Exec(func(dp *dataplane.Dataplane) { n += dp.Panics })
		if n != 0 {
			t.Errorf("%d command(s) panicked on the worker and were contained", n)
		}
	})
	return &acRig{t: t, e: e, r: r, dp: dp}
}

// tsFake puts a node for name in the engine's table: enough of one to hand
// learned subnets over and to sit through a commit that leaves its tailscale
// block alone. It is taken out again before the engine closes, which would
// otherwise stop it as a real node.
func tsFake(t *testing.T, g *acRig, name string) *tsNode {
	t.Helper()
	n := &tsNode{name: name}
	g.e.mu.Lock()
	ifc := g.e.active.Load().Effective.Interfaces[name]
	if ifc == nil || ifc.Tailscale == nil {
		g.e.mu.Unlock()
		t.Fatalf("%s is not a tailscale interface of the running config", name)
	}
	n.cfg.Store(ifc.Tailscale)
	if g.e.tsNodes == nil {
		g.e.tsNodes = map[string]*tsNode{}
	}
	g.e.tsNodes[name] = n
	g.e.mu.Unlock()
	t.Cleanup(func() { tsDrop(g, name) })
	return n
}

// tsDrop takes a node out of the engine's table, which is the last thing
// stopTailscaleNodeLocked does.
func tsDrop(g *acRig, name string) {
	g.e.mu.Lock()
	delete(g.e.tsNodes, name)
	g.e.mu.Unlock()
}

func tsPrefixes(s ...string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// tsLearn hands the engine a learned set as the node's goroutine does, less
// the goroutine: the call returns with the routes installed.
func tsLearn(g *acRig, n *tsNode, subnets ...string) {
	g.e.tsInstallLearned(n, n.routeGen.Add(1), tsPrefixes(subnets...), nil)
}

// tsApplyConfig makes the routes follow text without a commit: what a boot,
// a port restart and a revert do with a config (syncRoutesFromConfig). The
// test runner cannot restart ports, and every change inside a `tailscale`
// block is a port restart.
func tsApplyConfig(t *testing.T, g *acRig, text string) {
	t.Helper()
	eff := tsParse(t, text).Effective()
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	g.e.forgetTailscaleLearnedLocked(eff)
	g.r.ApplyRoutes(g.e.syncRoutesFromConfig(eff))
}

func tsEventually(t *testing.T, what string, got func() []string, want []string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		g := got()
		if strings.Join(g, "\n") == strings.Join(want, "\n") {
			return
		}
		if time.Now().After(deadline) {
			acDiff(t, what, g, want)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func tsCandidate(t *testing.T, g *acRig, table, pfx, source string) rib.Entry {
	t.Helper()
	for _, c := range g.e.RIB().Candidates(table) {
		if c.Prefix == netip.MustParsePrefix(pfx) && c.Source == source {
			return c
		}
	}
	t.Fatalf("the RIB holds no %s candidate for %s in %s", source, pfx, table)
	return rib.Entry{}
}

// TestTailscaleRangesFollowTheConfig: the tailnet's own ranges are routed into
// the interface from the moment it is configured, before any node runs, and
// they are what the RIB would hand a fresh runner.
func TestTailscaleRangesFollowTheConfig(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
	g.e.mu.Lock()
	nodes := len(g.e.tsNodes)
	g.e.mu.Unlock()
	if nodes != 0 {
		t.Fatal("a node runs before StartTailscale: this test proves nothing about a router without one")
	}
	acDiff(t, "routes with no node", wrRoutes(g), []string{tsDefaultLine, tsRange4Line, tsRange6Line})
	acDiff(t, "RIB selection with no node", g.selection(),
		[]string{"add main 0.0.0.0/0 via 203.0.113.1 (static)", tsRange4Sel, tsRange6Sel})
	if got := g.e.RIB().ActiveSources("main")["100.64.0.0/10"]; got != sourceTailscale {
		t.Errorf("the tailnet range's origin reads %q, want %q", got, sourceTailscale)
	}
}

// TestTailscaleRangesStayWhenTheNodeCannotStart: a node that fails to start
// leaves the ranges in the tables. Without them a packet for a tailnet address
// follows the default route, out of a wire, in the clear.
func TestTailscaleRangesStayWhenTheNodeCannotStart(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
	if err := g.e.StartTailscale(nil); err == nil {
		t.Fatal("the node started with an auth key file that does not exist: the rest of the test proves nothing")
	}
	g.e.mu.Lock()
	nodes, failed := len(g.e.tsNodes), g.e.tsFailed["ts0"]
	g.e.mu.Unlock()
	if nodes != 0 || failed == "" {
		t.Fatalf("after a failed start: %d node(s), failure %q", nodes, failed)
	}
	acDiff(t, "routes after a failed start", wrRoutes(g), []string{tsDefaultLine, tsRange4Line, tsRange6Line})
}

// TestTailscaleLearnedSubnets: the subnets a node's peers advertise are routed
// into the interface while accept-routes is set, replaced as a set, and gone
// when the peers stop advertising them.
func TestTailscaleLearnedSubnets(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "accept-routes;")}, tsDefault))
	n := tsFake(t, g, "ts0")
	base := []string{tsDefaultLine, tsRange4Line, tsRange6Line}

	tsLearn(g, n, "10.50.0.0/16", "2001:db8:50::/48")
	acDiff(t, "routes with two learned subnets", wrRoutes(g), []string{
		tsDefaultLine,
		"route 10.50.0.0/16 static via 0.0.0.0 if:ts0",
		tsRange4Line,
		"route 2001:db8:50::/48 static via :: if:ts0",
		tsRange6Line,
	})
	acDiff(t, "RIB selection with two learned subnets", g.selection(), []string{
		"add main 0.0.0.0/0 via 203.0.113.1 (static)",
		"add main 10.50.0.0/16 tunnel ts0 (tailscale)",
		tsRange4Sel,
		"add main 2001:db8:50::/48 tunnel ts0 (tailscale)",
		tsRange6Sel,
	})

	tsLearn(g, n, "10.60.0.0/16")
	acDiff(t, "routes after the set was replaced", wrRoutes(g), []string{
		tsDefaultLine, "route 10.60.0.0/16 static via 0.0.0.0 if:ts0", tsRange4Line, tsRange6Line,
	})

	tsLearn(g, n)
	acDiff(t, "routes after the peers withdrew everything", wrRoutes(g), base)
	acDiff(t, "RIB selection after the peers withdrew everything", g.selection(),
		[]string{"add main 0.0.0.0/0 via 203.0.113.1 (static)", tsRange4Sel, tsRange6Sel})
}

// TestTailscaleNodeHandsOverItsPeersSubnets: the path from a node's peer list
// to the tables, through the node's own hand-over. What a peer advertises
// inside the tailnet ranges is covered by them and is not a route of its own;
// a subnet two peers advertise is one route; an unmasked prefix is masked.
func TestTailscaleNodeHandsOverItsPeersSubnets(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "accept-routes;")}, ""))
	n := tsFake(t, g, "ts0")
	n.mu.Lock()
	n.peers = []TailscalePeer{
		{Routes: []string{"10.50.0.0/16", "100.100.1.1/32", "fd7a:115c:a1e0::1/128"}},
		{Routes: []string{"10.50.9.9/16", "192.168.7.0/24", "not-a-prefix"}},
	}
	n.mu.Unlock()
	got := fmt.Sprint(n.peerSubnets())
	if want := "[10.50.0.0/16 192.168.7.0/24]"; got != want {
		t.Fatalf("peer subnets %s, want %s", got, want)
	}
	g.e.tsSyncRoutes(n, nil)
	want := []string{
		"route 10.50.0.0/16 static via 0.0.0.0 if:ts0",
		tsRange4Line,
		"route 192.168.7.0/24 static via 0.0.0.0 if:ts0",
		tsRange6Line,
	}
	tsEventually(t, "routes after the node handed its peers' subnets over", func() []string { return wrRoutes(g) }, want)

	// An unchanged set is not handed over again: the generation stays.
	gen := n.routeGen.Load()
	g.e.tsSyncRoutes(n, nil)
	if n.routeGen.Load() != gen {
		t.Error("an unchanged set of subnets was handed over a second time")
	}

	// The peers go away. The empty set is a set like any other.
	n.mu.Lock()
	n.peers = nil
	n.mu.Unlock()
	g.e.tsSyncRoutes(n, nil)
	tsEventually(t, "routes after the peers went away", func() []string { return wrRoutes(g) },
		[]string{tsRange4Line, tsRange6Line})
}

// TestTailscaleAcceptRoutesIsReadFromTheConfig: what a node learned is kept
// whether or not it is used, and whether it is used is the configuration's
// accept-routes at the moment the routes are built. Turning it on installs
// what was learned before; turning it off withdraws the subnets and leaves the
// tailnet ranges.
func TestTailscaleAcceptRoutesIsReadFromTheConfig(t *testing.T) {
	off := tsConf([]string{tsIface("ts0", "", "")}, tsDefault)
	on := tsConf([]string{tsIface("ts0", "", "accept-routes;")}, tsDefault)
	base := []string{tsDefaultLine, tsRange4Line, tsRange6Line}
	with := []string{tsDefaultLine, "route 10.50.0.0/16 static via 0.0.0.0 if:ts0", tsRange4Line, tsRange6Line}

	g := tsBoot(t, off)
	n := tsFake(t, g, "ts0")
	tsLearn(g, n, "10.50.0.0/16")
	acDiff(t, "routes with a learned subnet and accept-routes off", wrRoutes(g), base)

	tsApplyConfig(t, g, on)
	acDiff(t, "routes after accept-routes was turned on", wrRoutes(g), with)
	tsApplyConfig(t, g, off)
	acDiff(t, "routes after accept-routes was turned off", wrRoutes(g), base)
	tsApplyConfig(t, g, on)
	acDiff(t, "routes after accept-routes was turned on again", wrRoutes(g), with)
}

// TestTailscaleRouteDistance: a prefix a peer advertises is one candidate among
// the others for it. A static route for the prefix wins, which is the operator
// saying otherwise; a routing protocol's route loses, so it cannot take a
// tailnet subnet's traffic out of the tunnel. Each takes over when the other
// goes, in both orders.
func TestTailscaleRouteDistance(t *testing.T) {
	ifs := []string{tsIface("ts0", "", "accept-routes;")}
	const (
		static     = "route 10.50.0.0/16 { next-hop 203.0.113.1; }"
		staticLine = "route 10.50.0.0/16 static via 203.0.113.1 if0"
		tunLine    = "route 10.50.0.0/16 static via 0.0.0.0 if:ts0"
		bgpLine    = "route 10.50.0.0/16 static via 203.0.113.7 if0"
	)
	g := tsBoot(t, tsConf(ifs, static))
	n := tsFake(t, g, "ts0")

	tsLearn(g, n, "10.50.0.0/16")
	acDiff(t, "a static route and a learned subnet for one prefix", wrRoutes(g),
		[]string{staticLine, tsRange4Line, tsRange6Line})
	if c := tsCandidate(t, g, "main", "10.50.0.0/16", sourceTailscale); c.Status == rib.StatusActive {
		t.Errorf("the tailscale candidate is %s beside a static route", c.Status)
	}

	if err := g.commit(tsConf(ifs, "")); err != nil {
		t.Fatalf("commit without the static route: %v", err)
	}
	acDiff(t, "the static route removed", wrRoutes(g), []string{tunLine, tsRange4Line, tsRange6Line})
	if err := g.commit(tsConf(ifs, static)); err != nil {
		t.Fatalf("commit with the static route: %v", err)
	}
	acDiff(t, "the static route back", wrRoutes(g), []string{staticLine, tsRange4Line, tsRange6Line})
	if err := g.commit(tsConf(ifs, "")); err != nil {
		t.Fatalf("commit without the static route: %v", err)
	}

	// A protocol route for the same prefix, at eBGP's distance.
	if err := g.e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatalf("register: %v", err)
	}
	bgp := []EphemeralRoute{{Prefix: netip.MustParsePrefix("10.50.0.0/16"), NextHop: netip.MustParseAddr("203.0.113.7")}}
	if err := g.e.EphemeralApply("bgp", bgp, false); err != nil {
		t.Fatalf("protocol route: %v", err)
	}
	acDiff(t, "a protocol route beside the learned subnet", wrRoutes(g), []string{tunLine, tsRange4Line, tsRange6Line})
	tsLearn(g, n)
	acDiff(t, "the subnet withdrawn, the protocol route takes over", wrRoutes(g), []string{bgpLine, tsRange4Line, tsRange6Line})
	tsLearn(g, n, "10.50.0.0/16")
	acDiff(t, "the subnet learned again", wrRoutes(g), []string{tunLine, tsRange4Line, tsRange6Line})

	// And the tailnet range itself: a static route for it wins too.
	if err := g.commit(tsConf(ifs, "route 100.64.0.0/10 { discard; }")); err != nil {
		t.Fatalf("commit with a discard for the tailnet range: %v", err)
	}
	acDiff(t, "a static discard for the tailnet range", wrRoutes(g),
		[]string{tunLine, "route 100.64.0.0/10 discard", tsRange6Line})
	if err := g.commit(tsConf(ifs, "")); err != nil {
		t.Fatalf("commit without the discard: %v", err)
	}
	acDiff(t, "the discard removed", wrRoutes(g), []string{tunLine, tsRange4Line, tsRange6Line})
}

// TestTailscaleStaleHandOver: a set that a newer one overtook while it waited
// for the engine, and a set from a node that was stopped or replaced
// meanwhile, change nothing.
func TestTailscaleStaleHandOver(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "accept-routes;")}, ""))
	n := tsFake(t, g, "ts0")
	tsLearn(g, n, "10.50.0.0/16")
	want := []string{"route 10.50.0.0/16 static via 0.0.0.0 if:ts0", tsRange4Line, tsRange6Line}

	old := n.routeGen.Load()
	n.routeGen.Add(1) // a newer set is on its way
	g.e.tsInstallLearned(n, old, tsPrefixes("10.66.0.0/16"), nil)
	acDiff(t, "routes after an overtaken hand-over", wrRoutes(g), want)

	stranger := &tsNode{name: "ts0"}
	stranger.cfg.Store(n.conf())
	g.e.tsInstallLearned(stranger, stranger.routeGen.Add(1), tsPrefixes("10.77.0.0/16"), nil)
	acDiff(t, "routes after a hand-over from a node that is not the interface's", wrRoutes(g), want)

	tsDrop(g, "ts0")
	g.e.tsInstallLearned(n, n.routeGen.Add(1), tsPrefixes("10.88.0.0/16"), nil)
	acDiff(t, "routes after a hand-over from a stopped node", wrRoutes(g), want)
}

// TestTailscaleLearnedSurvivesNodeRestart: a node that is stopped to be
// started again (a changed port, a changed login server) leaves its subnets in
// the tables, and the node that replaces it replaces them with its first
// report, an empty one too. In between, traffic for a peer's subnet is dropped
// at the interface and does not follow the default route.
func TestTailscaleLearnedSurvivesNodeRestart(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "accept-routes;")}, tsDefault))
	n := tsFake(t, g, "ts0")
	tsLearn(g, n, "10.50.0.0/16")
	with := []string{tsDefaultLine, "route 10.50.0.0/16 static via 0.0.0.0 if:ts0", tsRange4Line, tsRange6Line}
	acDiff(t, "routes with the node running", wrRoutes(g), with)

	tsDrop(g, "ts0") // the node is stopped
	// A commit goes by with no node; it tries to start one and fails.
	if err := g.commit(tsConf([]string{tsIface("ts0", "", "accept-routes;")}, tsDefault+" route 198.51.100.0/24 { discard; }")); err != nil {
		t.Fatalf("commit: %v", err)
	}
	acDiff(t, "routes with the node stopped", wrRoutes(g),
		append(append([]string{}, with[:3]...), "route 198.51.100.0/24 discard", tsRange6Line))

	n2 := tsFake(t, g, "ts0")
	g.e.tsSyncRoutes(n2, nil) // its first report: no peers yet
	tsEventually(t, "routes after the new node's first report", func() []string { return wrRoutes(g) },
		[]string{tsDefaultLine, tsRange4Line, "route 198.51.100.0/24 discard", tsRange6Line})
}

// TestTailscaleInterfaceGoneForgets: an interface that stops being a tailscale
// interface loses its routes and what its node had learned, so that an
// interface of the same name added later does not start with another tailnet's
// subnets.
func TestTailscaleInterfaceGoneForgets(t *testing.T) {
	with := tsConf([]string{tsIface("ts0", "", "accept-routes;")}, tsDefault)
	without := tsConf(nil, tsDefault)
	g := tsBoot(t, with)
	n := tsFake(t, g, "ts0")
	tsLearn(g, n, "10.50.0.0/16")
	tsDrop(g, "ts0")

	// The commit that takes the interface out, as the engine runs it: the
	// routes follow the new config, then the reconcile stops the nodes of
	// interfaces that are gone (none is left here) and forgets their sets.
	eff := tsParse(t, without).Effective()
	g.e.mu.Lock()
	g.r.ApplyRoutes(g.e.syncRoutesFromConfig(eff))
	err := g.e.reconcileTailscaleLocked(eff)
	g.e.mu.Unlock()
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	acDiff(t, "routes without the interface", wrRoutes(g), []string{tsDefaultLine})
	acDiff(t, "RIB selection without the interface", g.selection(), []string{"add main 0.0.0.0/0 via 203.0.113.1 (static)"})
	g.e.mu.Lock()
	left := len(g.e.tsLearned)
	g.e.mu.Unlock()
	if left != 0 {
		t.Errorf("%d learned set(s) kept for an interface that is gone", left)
	}

	tsApplyConfig(t, g, with)
	acDiff(t, "routes with the interface back", wrRoutes(g), []string{tsDefaultLine, tsRange4Line, tsRange6Line})
}

// TestTailscaleTwoInterfaces: two tailscale interfaces in one table both claim
// the tailnet ranges and may learn the same subnet. The one whose name sorts
// first has the route, whichever reported last; a subnet only the other one
// learned is the other one's. In different tables each has its own.
func TestTailscaleTwoInterfaces(t *testing.T) {
	both := []string{tsIface("ts0", "", "accept-routes;"), tsIface("ts1", "", "accept-routes;")}
	g := tsBoot(t, tsConf(both, ""))
	n0, n1 := tsFake(t, g, "ts0"), tsFake(t, g, "ts1")
	tsLearn(g, n0, "10.70.0.0/16")
	tsLearn(g, n1, "10.70.0.0/16", "10.80.0.0/16") // ts1 reports last
	acDiff(t, "two interfaces in one table", wrRoutes(g), []string{
		"route 10.70.0.0/16 static via 0.0.0.0 if:ts0",
		"route 10.80.0.0/16 static via 0.0.0.0 if:ts1",
		tsRange4Line, tsRange6Line,
	})
	tsLearn(g, n0) // ts0's peers withdraw: ts1 has the subnet now
	acDiff(t, "the first interface's peers withdrew", wrRoutes(g), []string{
		"route 10.70.0.0/16 static via 0.0.0.0 if:ts1",
		"route 10.80.0.0/16 static via 0.0.0.0 if:ts1",
		tsRange4Line, tsRange6Line,
	})

	apart := []string{tsIface("ts0", "", "accept-routes;"), tsIface("ts1", "table cust;", "accept-routes;")}
	h := tsBoot(t, tsConf(apart, "", "cust"))
	m1 := tsFake(t, h, "ts1")
	tsLearn(h, m1, "10.80.0.0/16")
	acDiff(t, "two interfaces in two tables", wrRoutes(h), []string{
		tsRange4Line, tsRange6Line,
		"route[fib1] 10.80.0.0/16 static via 0.0.0.0 if:ts1",
		"route[fib1] 100.64.0.0/10 static via 0.0.0.0 if:ts1",
		"route[fib1] fd7a:115c:a1e0::/48 static via :: if:ts1",
	})
	acDiff(t, "RIB selection for two interfaces in two tables", h.selection(), []string{
		"add cust 10.80.0.0/16 tunnel ts1 (tailscale)",
		"add cust 100.64.0.0/10 tunnel ts1 (tailscale)",
		"add cust fd7a:115c:a1e0::/48 tunnel ts1 (tailscale)",
		tsRange4Sel, tsRange6Sel,
	})
}

// TestTailscaleTableMove: an interface moved to another table by commit takes
// its routes along, the tailnet ranges and the learned subnets, and what the
// tables hold afterwards is what a boot from the same configuration builds.
// The routes used to be written into the table the interface was bound to at
// the time, and nothing moved them.
func TestTailscaleTableMove(t *testing.T) {
	inMain := tsConf([]string{tsIface("ts0", "", "accept-routes;")}, tsDefault, "cust")
	inCust := tsConf([]string{tsIface("ts0", "table cust;", "accept-routes;")}, tsDefault, "cust")
	boot := func(text string) (state, sel []string) {
		b := tsBoot(t, text)
		tsLearn(b, tsFake(t, b, "ts0"), "10.50.0.0/16")
		return wrRoutes(b), b.selection()
	}
	mainState, mainSel := boot(inMain)
	custState, custSel := boot(inCust)
	if strings.Join(mainState, "\n") == strings.Join(custState, "\n") {
		t.Fatal("the two configurations boot to the same tables: this test cannot see a move")
	}

	g := tsBoot(t, inMain)
	tsLearn(g, tsFake(t, g, "ts0"), "10.50.0.0/16")
	acDiff(t, "routes before the move", wrRoutes(g), mainState)
	for i, step := range []struct {
		text       string
		state, sel []string
	}{{inCust, custState, custSel}, {inMain, mainState, mainSel}, {inCust, custState, custSel}} {
		if err := g.e.SetCandidate(step.text); err != nil {
			t.Fatalf("move %d: candidate: %v", i, err)
		}
		res, err := g.e.Commit(CommitOpts{Comment: "t"})
		if err != nil {
			t.Fatalf("move %d: %v", i, err)
		}
		if !res.Committed {
			t.Fatalf("move %d changed nothing", i)
		}
		for _, c := range res.Changes {
			if c.PortRestart {
				t.Fatalf("move %d restarted the ports (%v): the test meant a live rebind", i, c)
			}
		}
		acDiff(t, fmt.Sprintf("routes after move %d", i), wrRoutes(g), step.state)
		acDiff(t, fmt.Sprintf("RIB selection after move %d", i), g.selection(), step.sel)
	}
}

// TestTailscaleNextHopIsNotResolvedThroughTheDefaultRoute: a route whose next
// hop is a tailnet address (a BGP route learned across the tunnel) is
// unresolved, and says why. The RIB used not to know the tailnet ranges, so
// with a default route configured it resolved such a next hop through the
// default route and installed the prefix toward the default gateway, where no
// packet for a tailnet address is ever sent.
func TestTailscaleNextHopIsNotResolvedThroughTheDefaultRoute(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
	if err := g.e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatalf("register: %v", err)
	}
	rt := []EphemeralRoute{
		{Prefix: netip.MustParsePrefix("10.99.0.0/16"), NextHop: netip.MustParseAddr("100.81.117.12")},
		{Prefix: netip.MustParsePrefix("2001:db8:99::/48"), NextHop: netip.MustParseAddr("fd7a:115c:a1e0::12")},
	}
	if err := g.e.EphemeralApply("bgp", rt, false); err != nil {
		t.Fatalf("protocol routes: %v", err)
	}
	acDiff(t, "routes with two protocol routes behind tailnet next hops", wrRoutes(g),
		[]string{tsDefaultLine, tsRange4Line, tsRange6Line})
	for pfx, via := range map[string]string{
		"10.99.0.0/16":     "next hop 100.81.117.12 lies inside tunnel route 100.64.0.0/10",
		"2001:db8:99::/48": "next hop fd7a:115c:a1e0::12 lies inside tunnel route fd7a:115c:a1e0::/48",
	} {
		c := tsCandidate(t, g, "main", pfx, "bgp")
		if c.Status != rib.StatusUnresolved || !strings.Contains(c.Reason, via) {
			t.Errorf("%s is %s (%q), want unresolved with %q", pfx, c.Status, c.Reason, via)
		}
	}
}

// TestTailscaleSourceNameIsReserved: no RIB agent may register as the source
// the tailnet's routes belong to; its sync would replace them.
func TestTailscaleSourceNameIsReserved(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, ""))
	if err := g.e.RegisterEphemeral(sourceTailscale, 20, 0); err == nil {
		t.Fatal("an ephemeral source named tailscale was registered")
	}
	acDiff(t, "routes after the refused registration", wrRoutes(g), []string{tsRange4Line, tsRange6Line})
}

// TestTailscaleInactiveInterfaceHasNoRoutes: an interface marked inactive is
// not configured as far as the router is concerned, and claims no range.
func TestTailscaleInactiveInterfaceHasNoRoutes(t *testing.T) {
	g := tsBoot(t, tsConf([]string{"inactive: " + tsIface("ts0", "", "")}, tsDefault))
	if ifc := g.e.active.Load().Config.Interfaces["ts0"]; ifc == nil || !ifc.Inactive || ifc.Tailscale == nil {
		t.Fatalf("the configuration does not hold an inactive tailscale interface: %+v", ifc)
	}
	acDiff(t, "routes with the interface inactive", wrRoutes(g), []string{tsDefaultLine})
	acDiff(t, "RIB selection with the interface inactive", g.selection(),
		[]string{"add main 0.0.0.0/0 via 203.0.113.1 (static)"})
	// The same answer from the unfiltered configuration: the function does not
	// lean on its caller having removed the interface first.
	if got := tailscaleEntries(g.e.active.Load().Config, nil); len(got) != 0 {
		t.Errorf("an inactive interface claims %d route(s): %v", len(got), got)
	}
}
