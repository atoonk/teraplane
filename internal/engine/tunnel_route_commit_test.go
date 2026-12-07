package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// A route into a tunnel interface is a RIB route like the rest
// (rib.KindTunnel). What is particular to it is the interface. A GRE tunnel is
// created, recreated (other endpoints, key or table) and removed by commits,
// each time under a new interface number, and a commit applies its routes
// before its tunnels. So the routes into a tunnel are applied a second time
// when the tunnel is made, and that is the part with ways to go wrong: a route
// left on the number of a tunnel that is gone, or a route the commit accepted
// and never installed.

const (
	tkG1      = "g1 { tunnel { source 10.1.0.1; destination 10.1.0.9; } }"
	tkG1Keyed = "g1 { tunnel { source 10.1.0.1; destination 10.1.0.9; key 7; } }"
	tkG1Moved = "g1 { tunnel { source 10.2.0.1; destination 10.2.0.9; } }"
	tkG1InRed = "g1 { tunnel { source 10.1.0.1; destination 10.1.0.9; } table red; }"
	tkG2      = "g2 { tunnel { source 10.2.0.1; destination 10.2.0.19; } }"
	tkRoute   = "route 10.9.0.0/16 { tunnel g1; }"
)

// tkText is the configuration: the tunnel interfaces, and one route statement
// for main and one for red. The /24 inside 10.9.0.0/16 stays through every
// commit, so a change that disturbs a neighbouring route shows.
func tkText(tunnels, main, red string) string {
	return fmt.Sprintf(`interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    b { driver afpacket; address 10.2.0.1/24; address 2001:db8:2::1/64; }
    %s
}
routing {
    table main {
        route 10.9.1.0/24 { next-hop 10.2.0.8; }
        %s
    }
    table red {
        %s
    }
}`, tunnels, main, red)
}

type tkForm struct{ name, tunnels, main, red string }

func (f tkForm) text() string { return tkText(f.tunnels, f.main, f.red) }

const tkBoth = tkG1 + "\n    " + tkG2

var tkForms = []tkForm{
	{"absent", tkBoth, "", ""},
	{"tunnel", tkBoth, tkRoute, ""},
	{"tunnel2", tkBoth, "route 10.9.0.0/16 { tunnel g2; }", ""},
	{"tunnelV6", tkBoth, "route 2001:db8:9::/48 { tunnel g1; }", ""},
	{"nexthop", tkBoth, "route 10.9.0.0/16 { next-hop 10.1.0.7; }", ""},
	{"discard", tkBoth, "route 10.9.0.0/16 { discard; }", ""},
	{"leak", tkBoth, "route 10.9.0.0/16 { next-table red; }", ""},
	// on a connected prefix: the connected route keeps the slot
	{"connTunnel", tkBoth, "route 10.1.0.0/24 { tunnel g1; }", ""},
	// in a table the tunnel is not bound to, and one in each table
	{"redTunnel", tkBoth, "", tkRoute},
	{"twoTables", tkBoth, tkRoute, "route 10.9.0.0/16 { tunnel g2; }"},
	// The tunnel changes under an unchanged route. Each of these recreates g1
	// under a new interface number.
	{"keyed", tkG1Keyed + "\n    " + tkG2, tkRoute, ""},
	{"moved", tkG1Moved + "\n    " + tkG2, tkRoute, ""},
	{"inRed", tkG1InRed + "\n    " + tkG2, tkRoute, ""},
	{"keyedNoRoute", tkG1Keyed + "\n    " + tkG2, "", ""},
	// A tunnel that is added or removed is not here: an interface that comes
	// or goes is planned as a port restart, which rebuilds the runner from the
	// new configuration and is a boot as far as the routes go. This rig has no
	// ports to reopen; the labs commit those.
}

// tkInstalled is how many routes into a tunnel a form puts in the tables: the
// count the state must show, so that two states which agree on having none
// cannot pass for a route that was installed.
var tkInstalled = map[string]int{"tunnel": 1, "tunnel2": 1, "tunnelV6": 1, "redTunnel": 1,
	"twoTables": 2, "keyed": 1, "moved": 1, "inRed": 1}

// tkCount counts the routes into a tunnel interface in a state, and fails on
// one that names an interface the runner no longer has.
func tkCount(t *testing.T, state []string) int {
	t.Helper()
	n := 0
	for _, l := range state {
		if strings.Contains(l, "no such interface") {
			t.Errorf("a route is left on an interface that is gone: %s", l)
		}
		if strings.HasPrefix(l, "route") && (strings.HasSuffix(l, " if:g1") || strings.HasSuffix(l, " if:g2")) {
			n++
		}
	}
	return n
}

func tkPairs(t *testing.T, fn func(t *testing.T, from, to tkForm)) {
	n := 0
	for _, from := range tkForms {
		for _, to := range tkForms {
			if from.name == to.name {
				continue
			}
			if !acValid(from.text()) || !acValid(to.text()) {
				t.Fatalf("%s or %s is not a valid configuration", from.name, to.name)
			}
			n++
			t.Run(from.name+"_to_"+to.name, func(t *testing.T) { fn(t, from, to) })
		}
	}
	if want := len(tkForms) * (len(tkForms) - 1); n != want {
		t.Fatalf("ran %d pairs, want %d", n, want)
	}
}

// TestLiveTunnelRouteCommitMatchesBoot: after a live commit that changes a
// route into a tunnel, the tunnel under it, or both, the tables hold what a
// boot from the same configuration gives them, and the RIB has selected the
// same.
func TestLiveTunnelRouteCommitMatchesBoot(t *testing.T) {
	tkPairs(t, func(t *testing.T, from, to tkForm) {
		g := acBoot(t, from.text())
		if n := tkCount(t, g.state()); n != tkInstalled[from.name] {
			t.Fatalf("boot from %s: %d routes into a tunnel in the tables, want %d:\n    %s",
				from.name, n, tkInstalled[from.name], strings.Join(g.state(), "\n    "))
		}
		if err := g.commit(to.text()); err != nil {
			t.Fatalf("commit: %v", err)
		}
		state, sel := acBootState(t, to.text())
		if n := tkCount(t, state); n != tkInstalled[to.name] {
			t.Fatalf("boot from %s: %d routes into a tunnel in the tables, want %d", to.name, n, tkInstalled[to.name])
		}
		acDiff(t, "dataplane after the live commit, against a boot from the same config", g.state(), state)
		acDiff(t, "RIB selection after the live commit, against boot", g.selection(), sel)
	})
}

// TestFailedTunnelRouteCommitChangesNothing: a commit that changes a tunnel
// route or its tunnel and then fails leaves the tables and the RIB as they
// were, and the same change committed again without the failing part lands.
//
// The failing part is a geoip database that does not open. Routes and tunnels
// are applied before it, so by then the tunnel has been remade and the routes
// moved onto it, and the revert remakes it once more: the routes have to
// follow it back.
func TestFailedTunnelRouteCommitChangesNothing(t *testing.T) {
	tkPairs(t, func(t *testing.T, from, to tkForm) {
		g := acBoot(t, from.text())
		before, sel := g.state(), g.selection()
		err := g.commit(acBadGeo + to.text())
		if err == nil || !strings.Contains(err.Error(), "geoip") {
			t.Fatalf("the commit should have failed on the geoip database, got: %v", err)
		}
		after := g.state()
		if n := tkCount(t, after); n != tkInstalled[from.name] {
			t.Errorf("after the failed commit: %d routes into a tunnel in the tables, want %d", n, tkInstalled[from.name])
		}
		acDiff(t, "dataplane after the failed commit, against before it", after, before)
		acDiff(t, "RIB selection after the failed commit, against before it", g.selection(), sel)
		if err := g.commit(to.text()); err != nil {
			t.Fatalf("second commit: %v", err)
		}
		state, sel := acBootState(t, to.text())
		acDiff(t, "dataplane after the retried commit, against boot", g.state(), state)
		acDiff(t, "RIB selection after the retried commit, against boot", g.selection(), sel)
	})
}

// TestTunnelRouteStateIsWhatTheConfigSays pins the rendering the two matrices
// above compare, on one configuration read by eye: a comparison of two states
// proves they agree, not that either is right.
func TestTunnelRouteStateIsWhatTheConfigSays(t *testing.T) {
	g := acBoot(t, tkText(tkBoth,
		tkRoute+"\n        route 10.1.0.0/24 { tunnel g2; }\n        route 2001:db8:9::/48 { tunnel g2; }",
		"route 10.20.0.0/16 { tunnel g2; }"))
	var routes []string
	for _, l := range g.state() {
		if strings.HasPrefix(l, "route") {
			routes = append(routes, l)
		}
	}
	// red is fib 1. The tunnel route on a's connected /24 is not in the
	// tables: the connected route has the slot.
	want := []string{
		"route 10.1.0.0/24 connected if0",
		"route 10.1.0.1/32 local if0",
		"route 10.2.0.0/24 connected if1",
		"route 10.2.0.1/32 local if1",
		"route 10.9.0.0/16 static via 0.0.0.0 if:g1",
		"route 10.9.1.0/24 static via 10.2.0.8 if1",
		"route 2001:db8:2::/64 connected if1",
		"route 2001:db8:2::1/128 local if1",
		"route 2001:db8:9::/48 static via :: if:g2",
		// the link-local each interface derives from its MAC
		"route fe80::d:57ff:fe00:1/128 local if0",
		"route fe80::d:57ff:fe00:2/128 local if1",
		"route[fib1] 10.20.0.0/16 static via 0.0.0.0 if:g2",
	}
	acDiff(t, "routes after boot", routes, want)
	wantSel := []string{
		"add main 10.9.0.0/16 tunnel g1 (static)",
		"add main 10.9.1.0/24 via 10.2.0.8 (static)",
		"add main 2001:db8:9::/48 tunnel g2 (static)",
		"add red 10.20.0.0/16 tunnel g2 (static)",
	}
	acDiff(t, "RIB selection after boot", g.selection(), wantSel)
}

// TestTunnelRouteFollowsARecreatedTunnel is the one transition the matrices
// could pass for the wrong reason: if recreating a tunnel did not give it a new
// interface number, a route left alone would still be right. So this says the
// number changed, and that the route is on the new one.
func TestTunnelRouteFollowsARecreatedTunnel(t *testing.T) {
	g1 := config.LogicalIf{Device: "g1"}
	for _, to := range []string{tkG1Keyed, tkG1Moved, tkG1InRed} {
		t.Run(to, func(t *testing.T) {
			g := acBoot(t, tkText(tkG1, tkRoute, ""))
			was, ok := g.r.IfID(g1)
			if !ok {
				t.Fatal("g1 was not created at boot")
			}
			check := func(when string, id uint16) {
				t.Helper()
				found, on := false, uint16(0)
				g.r.Exec(func(dp *dataplane.Dataplane) {
					dp.WalkRoutesV4(dp.V4FibIndex(0), func(ri dataplane.RouteInfo) {
						if ri.Prefix4 == 0x0a090000 && ri.Plen == 16 {
							found, on = true, ri.IfID
						}
					})
				})
				if !found {
					t.Fatalf("%s: 10.9.0.0/16 is not in the table", when)
				}
				if on != id {
					t.Fatalf("%s: 10.9.0.0/16 is on interface %d, and g1 is %d", when, on, id)
				}
			}
			check("after boot", was)
			if err := g.commit(tkText(to, tkRoute, "")); err != nil {
				t.Fatalf("commit: %v", err)
			}
			now, ok := g.r.IfID(g1)
			if !ok {
				t.Fatal("g1 is gone after the commit that changed it")
			}
			if now == was {
				t.Fatalf("g1 kept interface number %d: the tunnel was not recreated, and this test proves nothing", was)
			}
			check("after the commit", now)
			// And a commit that fails after recreating it once more.
			err := g.commit(acBadGeo + tkText(tkG1, tkRoute, ""))
			if err == nil || !strings.Contains(err.Error(), "geoip") {
				t.Fatalf("the commit should have failed on the geoip database, got: %v", err)
			}
			back, ok := g.r.IfID(g1)
			if !ok {
				t.Fatal("g1 is gone after the failed commit")
			}
			if back == now {
				t.Fatalf("g1 kept interface number %d through a failed commit that changed it and a revert that changed it back", now)
			}
			check("after the failed commit", back)
		})
	}
}
