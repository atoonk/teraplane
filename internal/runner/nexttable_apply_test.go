package runner

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
)

// A next-table leak is a RIB route: the RIB selects it against the other
// sources for its prefix and ApplyRoutes programs what the RIB says. These
// tests drive a real RIB into the real ApplyRoutes on two workers.

// ntRoute is what one worker's default table holds at exactly p, with the next
// hop of a forwarding route: a leak and the routes it competes with all report
// the origin "static".
func ntRoute(dp *dataplane.Dataplane, p netip.Prefix) string {
	got := ""
	dp.WalkRoutesV4(0, func(ri dataplane.RouteInfo) {
		if ri.Prefix4 != be32(p.Addr()) || int(ri.Plen) != p.Bits() {
			return
		}
		switch {
		case ri.Discard:
			got = "discard"
		case ri.NextTable:
			got = fmt.Sprintf("next-table fib%d", ri.NextTableID)
		default:
			nh := netip.AddrFrom4([4]byte{byte(ri.NextHop4 >> 24), byte(ri.NextHop4 >> 16), byte(ri.NextHop4 >> 8), byte(ri.NextHop4)})
			got = fmt.Sprintf("%s via %s", ri.Origin, nh)
		}
	})
	return got
}

func (g *ayRig) wantNT(when string, p netip.Prefix, want string) {
	g.t.Helper()
	var seen atomic.Int32
	g.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if got := ntRoute(dp, p); got != want {
			g.t.Errorf("%s: worker %d holds %q at %s, want %q", when, i, got, p, want)
		}
		seen.Add(1)
	})
	if n := int(seen.Load()); n != len(g.r.Workers) || n < 2 {
		g.t.Fatalf("%s: checked %d workers of %d", when, n, len(g.r.Workers))
	}
}

// set and del are one RIB edit and its push, as the engine does them.
func (g *ayRig) set(e rib.Entry) {
	g.t.Helper()
	ops, err := g.rib.Set(e)
	if err != nil {
		g.t.Fatal(err)
	}
	g.r.ApplyRoutes(ops)
}

func (g *ayRig) del(p netip.Prefix, source string) {
	g.t.Helper()
	g.r.ApplyRoutes(g.rib.Delete("main", p, source))
}

func ntLeak(p netip.Prefix, to string) rib.Entry {
	return rib.Entry{Table: "main", Prefix: p, Kind: rib.KindNextTable, NextTable: to, Source: rib.SourceStatic}
}

// The leak's whole life on one prefix, with a learned route for the same
// prefix underneath it throughout.
func TestLeakIsProgrammedFromTheRIB(t *testing.T) {
	g := newAyRig(t)
	g.rib.RegisterSource("bgp", 20)
	g.boot(ayStay(), nil)
	p := ayP("203.0.113.0/24")
	learned := rib.Entry{Table: "main", Prefix: p, NextHop: netip.MustParseAddr("10.3.0.77"), Source: "bgp"}

	g.set(learned)
	g.wantNT("learned route alone", p, "static via 10.3.0.77")

	// the leak is a static: it beats the learned route
	g.set(ntLeak(p, "red"))
	g.wantNT("leak configured", p, "next-table fib1")

	// pointed at another table: one replacing add
	g.set(ntLeak(p, "blue"))
	g.wantNT("leak retargeted", p, "next-table fib2")

	// the learned route changing underneath does not touch the slot
	learned.NextHop = netip.MustParseAddr("10.3.0.78")
	g.set(learned)
	g.wantNT("learned route changed under the leak", p, "next-table fib2")

	// the same static as another kind, and back
	g.set(rib.Entry{Table: "main", Prefix: p, Kind: rib.KindDiscard, Source: rib.SourceStatic})
	g.wantNT("leak became a discard", p, "discard")
	g.set(ntLeak(p, "red"))
	g.wantNT("discard became a leak", p, "next-table fib1")
	g.set(rib.Entry{Table: "main", Prefix: p, NextHop: netip.MustParseAddr("10.3.0.9"), Source: rib.SourceStatic})
	g.wantNT("leak became a next-hop route", p, "static via 10.3.0.9")
	g.set(ntLeak(p, "red"))
	g.wantNT("next-hop route became a leak", p, "next-table fib1")

	// deleted: the learned route has the prefix again
	g.del(p, rib.SourceStatic)
	g.wantNT("leak deleted", p, "static via 10.3.0.78")
	g.del(p, "bgp")
	g.wantNT("learned route withdrawn", p, "")

	// and a leak with nothing under it leaves nothing
	g.set(ntLeak(p, "red"))
	g.wantNT("leak alone", p, "next-table fib1")
	g.del(p, rib.SourceStatic)
	g.wantNT("leak alone, deleted", p, "")
}

// A leak the runner cannot install is left out, and nothing else is: the
// table it names is not mapped, or the route is IPv6, which the dataplane has
// no leak for. Neither is reachable from a validated configuration.
func TestLeakThatCannotBeInstalled(t *testing.T) {
	g := newAyRig(t)
	g.boot(ayStay(), nil)
	p, other := ayP("203.0.113.0/24"), ayP("203.0.114.0/24")

	g.set(rib.Entry{Table: "main", Prefix: p, NextHop: netip.MustParseAddr("10.3.0.9"), Source: rib.SourceStatic})
	ops, err := g.rib.Apply([]rib.Change{
		{Entry: ntLeak(p, "nosuch")},
		{Entry: ntLeak(other, "red")},
	})
	for _, e := range err {
		if e != nil {
			t.Fatal(e)
		}
	}
	g.r.ApplyRoutes(ops)
	// The op for p was an add that replaces: skipping it leaves what was there.
	g.wantNT("leak to an unmapped table", p, "static via 10.3.0.9")
	g.wantNT("the leak beside it", other, "next-table fib1")

	// An IPv6 leak: the dataplane has none, and the IPv4 fields of its
	// command are zero. Written anyway it would land at 0.0.0.0/<length>, so
	// one of the two has a length an IPv4 route can have.
	for _, s := range []string{"2001:db8:77::/48", "2001:db8::/32", "2001::/16"} {
		v6 := ayP(s)
		g.set(ntLeak(v6, "red"))
		var seen atomic.Int32
		g.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			dp.WalkRoutesV6(0, func(ri dataplane.RouteInfo) {
				if ri.Prefix6 == dataplane.IP6(v6.Addr().As16()) && int(ri.Plen) == v6.Bits() {
					t.Errorf("worker %d has a route at %s: %+v", i, v6, ri)
				}
			})
			dp.WalkRoutesV4(0, func(ri dataplane.RouteInfo) {
				if ri.Prefix4 == 0 && (ri.NextTable || int(ri.Plen) == v6.Bits()) {
					t.Errorf("worker %d: the IPv6 leak %s was written into the IPv4 table: %+v", i, v6, ri)
				}
			})
			seen.Add(1)
		})
		if n := int(seen.Load()); n != len(g.r.Workers) || n < 2 {
			t.Fatalf("%s: checked %d workers of %d", s, n, len(g.r.Workers))
		}
	}
	g.wantNT("the IPv4 leak, after the IPv6 ones", other, "next-table fib1")
}

// The leak follows the lookup: a packet's destination matched by the leak is
// looked up again in the target table, which is what the route is for. One
// worker's tables are asked directly.
func TestLeakForwardsIntoTheTargetTable(t *testing.T) {
	g := newAyRig(t)
	g.boot(ayStay(), nil)
	p := ayP("203.0.113.0/24")
	g.set(ntLeak(p, "red"))
	// red has a route for half of the leaked prefix
	ops, err := g.rib.Set(rib.Entry{Table: "red", Prefix: ayP("203.0.113.0/25"),
		Kind: rib.KindDiscard, Source: rib.SourceStatic})
	if err != nil {
		t.Fatal(err)
	}
	g.r.ApplyRoutes(ops)
	var seen atomic.Int32
	g.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		seen.Add(1)
		in := dp.ExplainLookup4(0, be32(netip.MustParseAddr("203.0.113.5")))
		if !in.Leaked || in.LeakVia != 1 || !in.Matched || !in.Discard {
			t.Errorf("worker %d: lookup of 203.0.113.5 in main: %+v, want it to follow the leak into red's discard", i, in)
		}
		out := dp.ExplainLookup4(0, be32(netip.MustParseAddr("203.0.113.200")))
		if !out.Leaked || out.LeakVia != 1 || out.Matched {
			t.Errorf("worker %d: lookup of 203.0.113.200 in main: %+v, want it to follow the leak and find nothing in red", i, out)
		}
	})
	if seen.Load() != 2 {
		t.Fatalf("checked %d workers", seen.Load())
	}
}
