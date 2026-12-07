package engine

import (
	"fmt"
	"strings"
	"testing"
)

// A route statement changes kind in a live commit: next hop, multipath,
// discard, next-table leak, and back. All of them are RIB routes, so the
// commit is one RIB batch and one push, and what it leaves in the tables has
// to be what a boot from the new configuration puts there.
//
// The leak is the kind with the most ways to go wrong. It used to be programmed
// by a reconciler of its own beside the RIB, with the RIB told to keep out of
// its prefix; a kind change was then two writers handing one slot over.

// rkText is the configuration: main and red each take one route statement.
// The /24 inside 10.9.0.0/16 stays through every commit, so a kind change that
// disturbs a neighbouring route shows.
func rkText(main, red string) string {
	return fmt.Sprintf(`interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    b { driver afpacket; address 10.2.0.1/24; address 2001:db8:2::1/64; }
}
routing {
    table main {
        route 10.9.1.0/24 { next-hop 10.2.0.8; }
        %s
    }
    table red {
        %s
    }
    table blue { }
}`, main, red)
}

type rkForm struct{ name, main, red string }

var rkForms = []rkForm{
	{"absent", "", ""},
	{"nexthop", "route 10.9.0.0/16 { next-hop 10.1.0.7; }", ""},
	{"ecmp", "route 10.9.0.0/16 { next-hop 10.1.0.7; next-hop 10.2.0.8; }", ""},
	{"discard", "route 10.9.0.0/16 { discard; }", ""},
	{"leak", "route 10.9.0.0/16 { next-table red; }", ""},
	// the same leak, pointed at another table
	{"leak2", "route 10.9.0.0/16 { next-table blue; }", ""},
	// on a connected prefix and on an interface's own address: the address
	// keeps the slot and the leak waits behind it
	{"connLeak", "route 10.1.0.0/24 { next-table red; }", ""},
	{"hostLeak", "route 10.1.0.1/32 { next-table red; }", ""},
	{"connDiscard", "route 10.1.0.0/24 { discard; }", ""},
	// a leak in the other table, pointing back
	{"redLeak", "", "route 10.9.0.0/16 { next-table main; }"},
	// both ends at once: main leaks into red, and red has a route there
	{"leakToDiscard", "route 10.9.0.0/16 { next-table red; }", "route 10.9.0.0/16 { discard; }"},
	{"leakBothWays", "route 10.9.0.0/16 { next-table red; }", "route 10.20.0.0/16 { next-table main; }"},
}

// rkLeaks is how many next-table routes a form puts in the tables: the count
// the state must show, so that two states which agree on having none cannot
// pass for a leak that was installed.
var rkLeaks = map[string]int{"leak": 1, "leak2": 1, "redLeak": 1, "leakToDiscard": 1, "leakBothWays": 2}

func rkPairs(t *testing.T, fn func(t *testing.T, from, to rkForm)) {
	n := 0
	for _, from := range rkForms {
		for _, to := range rkForms {
			if from.name == to.name {
				continue
			}
			if !acValid(rkText(from.main, from.red)) || !acValid(rkText(to.main, to.red)) {
				t.Fatalf("%s or %s is not a valid configuration", from.name, to.name)
			}
			n++
			t.Run(from.name+"_to_"+to.name, func(t *testing.T) { fn(t, from, to) })
		}
	}
	if want := len(rkForms) * (len(rkForms) - 1); n != want {
		t.Fatalf("ran %d pairs, want %d", n, want)
	}
}

func rkCountLeaks(state []string) int {
	n := 0
	for _, l := range state {
		if strings.Contains(l, " next-table fib") {
			n++
		}
	}
	return n
}

// TestLiveRouteKindCommitMatchesBoot: after a live commit that changes what
// kind of route a prefix has, the tables hold what a boot from the same
// configuration gives them, and the RIB has selected the same.
func TestLiveRouteKindCommitMatchesBoot(t *testing.T) {
	rkPairs(t, func(t *testing.T, from, to rkForm) {
		g := acBoot(t, rkText(from.main, from.red))
		if n := rkCountLeaks(g.state()); n != rkLeaks[from.name] {
			t.Fatalf("boot from %s: %d next-table routes in the tables, want %d:\n    %s",
				from.name, n, rkLeaks[from.name], strings.Join(g.state(), "\n    "))
		}
		toText := rkText(to.main, to.red)
		if err := g.commit(toText); err != nil {
			t.Fatalf("commit: %v", err)
		}
		state, sel := acBootState(t, toText)
		if n := rkCountLeaks(state); n != rkLeaks[to.name] {
			t.Fatalf("boot from %s: %d next-table routes in the tables, want %d", to.name, n, rkLeaks[to.name])
		}
		acDiff(t, "dataplane after the live commit, against a boot from the same config", g.state(), state)
		acDiff(t, "RIB selection after the live commit, against boot", g.selection(), sel)
	})
}

// TestFailedRouteKindCommitChangesNothing: a commit that changes a route's
// kind and then fails leaves the tables and the RIB as they were, and the same
// change committed again without the failing part still lands.
//
// The failing part is a geoip database that does not open. Routes are applied
// before it, so by then the new kind is in the tables and the revert has it to
// take out again.
func TestFailedRouteKindCommitChangesNothing(t *testing.T) {
	rkPairs(t, func(t *testing.T, from, to rkForm) {
		g := acBoot(t, rkText(from.main, from.red))
		before, sel := g.state(), g.selection()
		toText := rkText(to.main, to.red)
		err := g.commit(acBadGeo + toText)
		if err == nil || !strings.Contains(err.Error(), "geoip") {
			t.Fatalf("the commit should have failed on the geoip database, got: %v", err)
		}
		acDiff(t, "dataplane after the failed commit, against before it", g.state(), before)
		acDiff(t, "RIB selection after the failed commit, against before it", g.selection(), sel)
		if err := g.commit(toText); err != nil {
			t.Fatalf("second commit: %v", err)
		}
		state, sel := acBootState(t, toText)
		acDiff(t, "dataplane after the retried commit, against boot", g.state(), state)
		acDiff(t, "RIB selection after the retried commit, against boot", g.selection(), sel)
	})
}

// TestLeakStateIsWhatTheConfigSays pins the rendering the two matrices above
// compare, on one configuration read by eye: a comparison of two states proves
// they agree, not that either is right.
func TestLeakStateIsWhatTheConfigSays(t *testing.T) {
	g := acBoot(t, rkText("route 10.9.0.0/16 { next-table red; }\n        route 10.1.0.0/24 { next-table blue; }",
		"route 10.20.0.0/16 { next-table main; }"))
	var routes []string
	for _, l := range g.state() {
		if strings.HasPrefix(l, "route") && !strings.Contains(l, ":") {
			routes = append(routes, l)
		}
	}
	// blue is fib 1 and red fib 2 (name order). The leak on a's connected /24
	// is not in the tables: the connected route has the slot.
	want := []string{
		"route 10.1.0.0/24 connected if0",
		"route 10.1.0.1/32 local if0",
		"route 10.2.0.0/24 connected if1",
		"route 10.2.0.1/32 local if1",
		"route 10.9.0.0/16 next-table fib2",
		"route 10.9.1.0/24 static via 10.2.0.8 if1",
		"route[fib2] 10.20.0.0/16 next-table fib0",
	}
	acDiff(t, "IPv4 routes after boot", routes, want)
	wantSel := []string{
		"add main 10.9.0.0/16 next-table red (static)",
		"add main 10.9.1.0/24 via 10.2.0.8 (static)",
		"add red 10.20.0.0/16 next-table main (static)",
	}
	acDiff(t, "RIB selection after boot", g.selection(), wantSel)
}

// rkNewTable is rkText with a third table, zeta, that main leaks into. Its
// name sorts last, so a boot numbers it as a live commit that adds it does.
func rkNewTable(leak string) string {
	return fmt.Sprintf(`interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    b { driver afpacket; address 10.2.0.1/24; address 2001:db8:2::1/64; }
}
routing {
    table main {
        route 10.9.1.0/24 { next-hop 10.2.0.8; }
        %s
    }
    table red { }
    table blue { }
    table zeta { route 10.9.0.0/16 { discard; } }
}`, leak)
}

// TestLeakIntoATableTheSameCommitCreates: one commit adds a table and a leak
// into it. The leak is applied with the routes, the table is created before
// them, and the route apply has to find the new table's number: a leak whose
// target it cannot map is skipped with a warning, which here would be a commit
// that succeeds and installs nothing.
func TestLeakIntoATableTheSameCommitCreates(t *testing.T) {
	const leak = "route 10.9.0.0/16 { next-table zeta; }"
	to := rkNewTable(leak)
	if !acValid(to) {
		t.Fatal("the target configuration is not valid")
	}
	state, sel := acBootState(t, to)
	if n := rkCountLeaks(state); n != 1 {
		t.Fatalf("boot: %d next-table routes in the tables, want 1:\n    %s", n, strings.Join(state, "\n    "))
	}
	t.Run("commit", func(t *testing.T) {
		g := acBoot(t, rkText("", ""))
		if err := g.commit(to); err != nil {
			t.Fatalf("commit: %v", err)
		}
		acDiff(t, "dataplane after the live commit, against a boot from the same config", g.state(), state)
		acDiff(t, "RIB selection after the live commit, against boot", g.selection(), sel)
	})
	t.Run("failed_then_retried", func(t *testing.T) {
		g := acBoot(t, rkText("", ""))
		before, selBefore := g.state(), g.selection()
		err := g.commit(acBadGeo + to)
		if err == nil || !strings.Contains(err.Error(), "geoip") {
			t.Fatalf("the commit should have failed on the geoip database, got: %v", err)
		}
		// A table is never destroyed, so the failed commit leaves an empty
		// zeta behind; it holds no route, and state() lists routes.
		acDiff(t, "dataplane after the failed commit, against before it", g.state(), before)
		acDiff(t, "RIB selection after the failed commit, against before it", g.selection(), selBefore)
		if err := g.commit(to); err != nil {
			t.Fatalf("second commit: %v", err)
		}
		acDiff(t, "dataplane after the retried commit, against boot", g.state(), state)
		acDiff(t, "RIB selection after the retried commit, against boot", g.selection(), sel)
	})
	// And the way out: the leak and the table's route leave in one commit.
	t.Run("removed", func(t *testing.T) {
		g := acBoot(t, to)
		back := rkText("", "")
		if err := g.commit(back); err != nil {
			t.Fatalf("commit: %v", err)
		}
		if n := rkCountLeaks(g.state()); n != 0 {
			t.Fatalf("%d next-table routes left after the commit that removed the leak", n)
		}
		for _, l := range g.state() {
			if strings.Contains(l, "10.9.0.0/16") {
				t.Errorf("left behind: %s", l)
			}
		}
		bootState, bootSel := acBootState(t, back)
		acDiff(t, "dataplane after the removal, against a boot without the table", g.state(), bootState)
		acDiff(t, "RIB selection after the removal, against boot", g.selection(), bootSel)
	})
}
