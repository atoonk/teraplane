package engine

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// A route into a wireguard interface is a RIB route (rib.KindTunnel), in the
// tables for as long as it is configured. It used to be the wireguard node's:
// pushed when the node started, withdrawn when it stopped. A withdrawn route
// hands its traffic to whatever covers it, and for traffic meant for a tunnel
// that is the default route, in the clear. Now the route stays and the
// interface drops what it cannot encrypt (tunnel-down).

const (
	wrDefault = "route 0.0.0.0/0 { next-hop 203.0.113.1; }"
	wrTunnel  = "route 10.50.0.0/16 { tunnel wg0; }"
	// what the tables hold for the two routes above
	wrDefaultLine = "route 0.0.0.0/0 static via 203.0.113.1 if0"
	wrTunnelLine  = "route 10.50.0.0/16 static via 0.0.0.0 if:wg0"
)

func wrText(routes ...string) string {
	return strings.Replace(wgConfText, "table main { }",
		"table main { "+strings.Join(routes, " ")+" }", 1)
}

// wrBoot is an engine over a live worker whose dataplane has interface a and
// the userspace tunnel interface wg0, as programWireguard makes it. The
// wireguard node is not started: StartWireguard does that, as the daemon does
// after the engine is built.
func wrBoot(t *testing.T, text string) *acRig {
	t.Helper()
	cfg, err := config.Parse("t", text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	r, stop := runner.NewTestRunner(dp)
	t.Cleanup(stop)
	var wg uint16
	r.Exec(func(dp *dataplane.Dataplane) { wg = dp.AddTunnelInterface([6]byte{0x02, 0x77, 0x67, 0, 0, 1}) })
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "a"}: 0, {Device: "wg0"}: wg}
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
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

// wrRoutes is the route lines of the state, less the connected and local ones.
func wrRoutes(g *acRig) []string {
	var out []string
	for _, l := range g.state() {
		if strings.HasPrefix(l, "route") && !strings.Contains(l, " connected ") && !strings.Contains(l, " local ") {
			out = append(out, l)
		}
	}
	return out
}

func wrNode(t *testing.T, g *acRig) *wgNode {
	t.Helper()
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	return g.e.wgNodes["wg0"]
}

// TestWireguardRouteDoesNotDependOnTheNode: the route is in the tables before
// the node starts, while it runs, and after it stops.
func TestWireguardRouteDoesNotDependOnTheNode(t *testing.T) {
	g := wrBoot(t, wrText(wrDefault, wrTunnel))
	want := []string{wrDefaultLine, wrTunnelLine}
	wantSel := []string{
		"add main 0.0.0.0/0 via 203.0.113.1 (static)",
		"add main 10.50.0.0/16 tunnel wg0 (static)",
	}
	if wrNode(t, g) != nil {
		t.Fatal("the node runs before StartWireguard: this test's first step proves nothing")
	}
	acDiff(t, "routes with the node not started", wrRoutes(g), want)
	acDiff(t, "RIB selection with the node not started", g.selection(), wantSel)

	if err := g.e.StartWireguard(nil); err != nil {
		t.Fatalf("StartWireguard: %v", err)
	}
	n := wrNode(t, g)
	if n == nil {
		t.Fatal("the node did not start in this rig: the rest of the test proves nothing")
	}
	acDiff(t, "routes with the node running", wrRoutes(g), want)

	g.e.mu.Lock()
	g.e.stopWireguardNodeLocked("wg0", n)
	g.e.mu.Unlock()
	if wrNode(t, g) != nil {
		t.Fatal("the node is still there after it was stopped")
	}
	// The line this test is for. Without the route, 10.50.0.0/16 follows the
	// default route out of interface a, unencrypted.
	acDiff(t, "routes after the node stopped", wrRoutes(g), want)
	acDiff(t, "RIB selection after the node stopped", g.selection(), wantSel)
}

// TestWireguardRouteCommits: a route into a wireguard interface is added,
// removed and changed to another kind by commit, with the node running, and
// none of it restarts the node (a restart drops every session).
func TestWireguardRouteCommits(t *testing.T) {
	g := wrBoot(t, wrText(wrDefault))
	if err := g.e.StartWireguard(nil); err != nil {
		t.Fatalf("StartWireguard: %v", err)
	}
	n := wrNode(t, g)
	if n == nil {
		t.Fatal("the node did not start in this rig")
	}
	steps := []struct {
		what   string
		routes []string
		want   []string
	}{
		{"add the tunnel route", []string{wrDefault, wrTunnel}, []string{wrDefaultLine, wrTunnelLine}},
		{"remove it", []string{wrDefault}, []string{wrDefaultLine}},
		{"add it back", []string{wrDefault, wrTunnel}, []string{wrDefaultLine, wrTunnelLine}},
		{"make it a next-hop route", []string{wrDefault, "route 10.50.0.0/16 { next-hop 203.0.113.7; }"},
			[]string{wrDefaultLine, "route 10.50.0.0/16 static via 203.0.113.7 if0"}},
		{"and a tunnel route again", []string{wrDefault, wrTunnel}, []string{wrDefaultLine, wrTunnelLine}},
		{"make it a discard", []string{wrDefault, "route 10.50.0.0/16 { discard; }"},
			[]string{wrDefaultLine, "route 10.50.0.0/16 discard"}},
		{"and a tunnel route once more", []string{wrDefault, wrTunnel}, []string{wrDefaultLine, wrTunnelLine}},
		{"a second one, IPv6", []string{wrDefault, wrTunnel, "route 2001:db8:50::/48 { tunnel wg0; }"},
			[]string{wrDefaultLine, wrTunnelLine, "route 2001:db8:50::/48 static via :: if:wg0"}},
	}
	for _, s := range steps {
		if err := g.commit(wrText(s.routes...)); err != nil {
			t.Fatalf("%s: commit: %v", s.what, err)
		}
		acDiff(t, "routes after: "+s.what, wrRoutes(g), s.want)
		if now := wrNode(t, g); now != n {
			t.Fatalf("%s: the commit restarted the wireguard node, and changed only a route", s.what)
		}
	}

	// A commit that fails after its routes were applied puts them back.
	before, sel := g.state(), g.selection()
	err := g.commit(acBadGeo + wrText(wrDefault))
	if err == nil || !strings.Contains(err.Error(), "geoip") {
		t.Fatalf("the commit should have failed on the geoip database, got: %v", err)
	}
	acDiff(t, "dataplane after the failed commit, against before it", g.state(), before)
	acDiff(t, "RIB selection after the failed commit, against before it", g.selection(), sel)
}

// TestWireguardRouteSurvivesANodeRestart: a commit that restarts the node (a
// new MTU: the device is built for one) leaves the routes into its interface
// where they were. A new listen port restarts it too, but as a port restart,
// which rebuilds the runner and is not this rig's to do.
func TestWireguardRouteSurvivesANodeRestart(t *testing.T) {
	g := wrBoot(t, wrText(wrDefault, wrTunnel))
	if err := g.e.StartWireguard(nil); err != nil {
		t.Fatalf("StartWireguard: %v", err)
	}
	n := wrNode(t, g)
	if n == nil {
		t.Fatal("the node did not start in this rig")
	}
	text := strings.Replace(wrText(wrDefault, wrTunnel), "address 10.9.0.1/24;", "address 10.9.0.1/24; mtu 1380;", 1)
	if err := g.commit(text); err != nil {
		t.Fatalf("commit: %v", err)
	}
	now := wrNode(t, g)
	if now == nil {
		t.Fatal("the node is gone after the commit that changed its MTU")
	}
	if now == n {
		t.Fatal("the node was not restarted by a new MTU: this test proves nothing")
	}
	acDiff(t, "routes after the node restarted", wrRoutes(g), []string{wrDefaultLine, wrTunnelLine})
}
