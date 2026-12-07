package rib

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A next-table route (a VRF leak) is a candidate like any other
// (docs/DESIGN-RIB.md, "Route kinds"): it competes for its prefix by distance,
// and it is always installable, because the RIB does not look into the table
// it points at. What sets it apart from a discard is what it means to a next
// hop that lies inside it: a next hop is resolved in its own table only, so
// the walk stops there and that next hop is unresolved. These tests state all
// of that; TestNextTableDifferential checks it against a second
// implementation.

func setLeak(t *testing.T, r *RIB, table, prefix, source, target string) []Op {
	t.Helper()
	ops, err := r.Set(Entry{Table: table, Prefix: pfx(prefix), Source: source, Kind: KindNextTable, NextTable: target})
	if err != nil {
		t.Fatal(err)
	}
	return ops
}

func TestNextTableLifecycle(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		ops := setLeak(t, r, "main", "203.0.113.0/24", SourceStatic, "red")
		wantOps(t, "set", ops, "add main 203.0.113.0/24 next-table red (static)")
		if o := ops[0]; o.Kind != KindNextTable || o.NextTable != "red" || len(o.Paths) != 0 || o.NextHop.IsValid() || o.If.Device != "" {
			t.Fatalf("a leak op: %+v", o)
		}
		e := candidate(t, r, "main", "203.0.113.0/24", SourceStatic)
		if e.Status != StatusActive || e.Drop || e.NextTable != "red" || e.ViaPrefix.IsValid() || len(e.Paths) != 0 || e.Distance != DistanceStatic {
			t.Fatalf("candidate: %+v", e)
		}
		if ops := setLeak(t, r, "main", "203.0.113.0/24", SourceStatic, "red"); len(ops) != 0 {
			t.Fatalf("the same leak again produced ops: %v", ops)
		}
		m, ok := r.Lookup("main", ip("203.0.113.9"))
		if !ok || m.Prefix != pfx("203.0.113.0/24") || m.Best.Kind != KindNextTable || m.Best.NextTable != "red" || m.Best.Drop {
			t.Fatalf("lookup: %+v, %v", m, ok)
		}
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "next-table red" {
			t.Fatalf("installed: %s", got)
		}
		wantOps(t, "reinstall", r.ReinstallOps(), "add main 203.0.113.0/24 next-table red (static)")

		// another target on the same key is one add: the FIB slot is rewritten
		wantOps(t, "retarget", setLeak(t, r, "main", "203.0.113.0/24", SourceStatic, "blue"),
			"add main 203.0.113.0/24 next-table blue (static)")
		if e := candidate(t, r, "main", "203.0.113.0/24", SourceStatic); e.NextTable != "blue" || e.Status != StatusActive {
			t.Fatalf("retargeted candidate: %+v", e)
		}
		wantOps(t, "reinstall after the retarget", r.ReinstallOps(), "add main 203.0.113.0/24 next-table blue (static)")

		wantOps(t, "delete", r.Delete("main", pfx("203.0.113.0/24"), SourceStatic), "del main 203.0.113.0/24")
		if len(r.tables["main"].installed) != 0 {
			t.Fatalf("still installed: %v", r.tables["main"].installed)
		}
	})
}

// TestNextTableTargetIsNotLookedInto: the RIB installs a leak whatever the
// target table holds, and whether or not it has ever heard of it. A leak into
// an empty table drops in the dataplane; that is the operator's statement, and
// the engine is the one that knows which tables exist.
func TestNextTableTargetIsNotLookedInto(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		wantOps(t, "a leak into a table with no routes", setLeak(t, r, "main", "203.0.113.0/24", SourceStatic, "nowhere"),
			"add main 203.0.113.0/24 next-table nowhere (static)")
		// routes arriving in, and leaving, the target do not touch the leak
		if ops := setNH(t, r, "nowhere", "203.0.113.0/24", "bgp", "192.0.2.1"); len(ops) != 0 {
			t.Fatalf("an unresolved route in the target produced ops: %v", ops)
		}
		wantOps(t, "a discard in the target", setDiscard(t, r, "nowhere", "203.0.113.0/24", SourceStatic),
			"add nowhere 203.0.113.0/24 discard (static)")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "next-table nowhere" {
			t.Fatalf("the leak after changes in its target: %s", got)
		}
		// two tables may leak the same prefix at each other: the RIB installs
		// both and follows neither
		wantOps(t, "a leak back", setLeak(t, r, "nowhere", "203.0.114.0/24", SourceStatic, "main"),
			"add nowhere 203.0.114.0/24 next-table main (static)")
		wantOps(t, "and its mirror image", setLeak(t, r, "main", "203.0.114.0/24", SourceStatic, "nowhere"),
			"add main 203.0.114.0/24 next-table nowhere (static)")
	})
}

// TestNextTableCompetesByDistance: a leak is one more candidate for its
// prefix. (It used to be written into the FIB behind the RIB's back, as the
// discard was: whichever of a leak and a learned route for the same prefix
// was programmed last held the slot, and show rib knew of only one of them.)
func TestNextTableCompetesByDistance(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		wantOps(t, "bgp first", setNH(t, r, "main", p, "bgp", "192.0.2.1"),
			"add main 203.0.113.0/24 via 192.0.2.1 (bgp)")
		wantOps(t, "static leak takes over", setLeak(t, r, "main", p, SourceStatic, "red"),
			"add main 203.0.113.0/24 next-table red (static)")
		b := candidate(t, r, "main", p, "bgp")
		if b.Status != StatusShadowed || b.ShadowedBy != SourceStatic {
			t.Fatalf("the bgp candidate under a leak: %+v", b)
		}
		if got, _ := r.ActiveSource("main", pfx(p)); got != SourceStatic {
			t.Fatalf("active source %q", got)
		}
		wantOps(t, "leak withdrawn", r.Delete("main", pfx(p), SourceStatic),
			"add main 203.0.113.0/24 via 192.0.2.1 (bgp)")

		// the other way round: a leak from a far source under a static next hop
		const q = "203.0.114.0/24"
		wantOps(t, "bgp leak", setLeak(t, r, "main", q, "bgp", "red"), "add main 203.0.114.0/24 next-table red (bgp)")
		wantOps(t, "static next hop takes over", setNH(t, r, "main", q, SourceStatic, "192.0.2.2"),
			"add main 203.0.114.0/24 via 192.0.2.2 (static)")
		if d := candidate(t, r, "main", q, "bgp"); d.Status != StatusShadowed || d.NextTable != "red" {
			t.Fatalf("the shadowed leak: %+v", d)
		}
		wantOps(t, "static withdrawn", r.Delete("main", pfx(q), SourceStatic), "add main 203.0.114.0/24 next-table red (bgp)")

		// a leak against a discard: distance, not kind
		const d = "203.0.116.0/24"
		wantOps(t, "api discard", setDiscard(t, r, "main", d, "api"), "add main 203.0.116.0/24 discard (api)")
		wantOps(t, "static leak over the discard", setLeak(t, r, "main", d, SourceStatic, "red"),
			"add main 203.0.116.0/24 next-table red (static)")
		wantOps(t, "the leak goes", r.Delete("main", pfx(d), SourceStatic), "add main 203.0.116.0/24 discard (api)")
		if ops := setLeak(t, r, "main", d, "bgp", "red"); len(ops) != 0 {
			t.Fatalf("a bgp leak under an api discard produced ops: %v", ops)
		}

		// a static whose next hop is unresolved does not hold the prefix
		const u = "203.0.115.0/24"
		setNH(t, r, "main", u, SourceStatic, "172.31.0.1")
		wantOps(t, "leak under an unresolved static", setLeak(t, r, "main", u, "bgp", "red"),
			"add main 203.0.115.0/24 next-table red (bgp)")
	})
}

// TestConnectedBeatsNextTableOnItsPrefix: a leak for a prefix an interface is
// addressed in loses to the connected route, and takes the prefix when the
// address goes. (Programmed behind the RIB, the leak overwrote the connected
// route's slot, and the subnet's own hosts were looked up in the other table.)
func TestConnectedBeatsNextTableOnItsPrefix(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		if ops := setLeak(t, r, "main", "192.0.2.0/24", SourceStatic, "red"); len(ops) != 0 {
			t.Fatalf("a leak over a connected prefix produced ops: %v", ops)
		}
		d := candidate(t, r, "main", "192.0.2.0/24", SourceStatic)
		if d.Status != StatusShadowed || d.ShadowedBy != SourceConnected {
			t.Fatalf("the leak under a connected route: %+v", d)
		}
		ops := r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}})
		wantOps(t, "address removed", ops, "add main 192.0.2.0/24 next-table red (static)")
		ops = r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
			{Table: "main", Prefix: pfx("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}})
		wantOps(t, "address back", ops, "del main 192.0.2.0/24 (yields to eth0)")
	})
}

// TestNextHopInsideNextTableIsUnresolved: a next hop is resolved in its own
// table. One that lies inside a leak has its longest match in a route that
// says "look in another table", and the RIB does not follow it there; it does
// not fall back to a shorter route either, which would send the traffic where
// the table's own lookup of that address never goes.
func TestNextHopInsideNextTableIsUnresolved(t *testing.T) {
	for _, c := range []struct {
		name, deflt, gw, leak, leakNH, victim, other string
	}{
		{"IPv4", "0.0.0.0/0", "192.0.2.1", "198.18.0.0/24", "198.18.0.1", "203.0.113.7/32", "198.18.1.2"},
		{"IPv6", "::/0", "2001:db8::1", "100::/64", "100::1", "2001:db8:ffff::7/128", "100:0:0:1::1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			eachMode(t, func(t *testing.T, r *RIB) {
				setNH(t, r, "main", c.deflt, SourceStatic, c.gw)
				setNH(t, r, "main", c.victim, "bgp", c.leakNH)
				if got := nextHopsOf(r, "main", c.victim); got != c.gw {
					t.Fatalf("before the leak: %s forwards to %s, want %s", c.victim, got, c.gw)
				}
				ops := setLeak(t, r, "main", c.leak, SourceStatic, "red")
				wantOps(t, "the leak arrives", ops,
					fmt.Sprintf("add main %s next-table red (static)", c.leak),
					fmt.Sprintf("del main %s", c.victim))
				v := candidate(t, r, "main", c.victim, "bgp")
				want := fmt.Sprintf("next hop %s lies inside next-table route %s, and a next hop is resolved in its own table only", c.leakNH, c.leak)
				if v.Status != StatusUnresolved || v.Reason != want || v.Drop || len(v.Paths) != 0 || v.ViaPrefix.IsValid() {
					t.Fatalf("the route behind the leak: %+v", v)
				}
				// a next hop beside the leak is still the default route's
				setNH(t, r, "main", c.victim, "bgp", c.other)
				if got := nextHopsOf(r, "main", c.victim); got != c.gw {
					t.Fatalf("a next hop outside the leak forwards to %s, want %s", got, c.gw)
				}
				setNH(t, r, "main", c.victim, "bgp", c.leakNH)
				if got := nextHopsOf(r, "main", c.victim); got != "absent" {
					t.Fatalf("back inside the leak: %s", got)
				}
				// a route in the leak's target does not help: other table
				setNH(t, r, "red", c.leak, SourceStatic, c.gw)
				if got := nextHopsOf(r, "main", c.victim); got != "absent" {
					t.Fatalf("with a route in the target table: %s", got)
				}
				// the leak goes: the route forwards again
				ops = r.Delete("main", pfx(c.leak), SourceStatic)
				wantOps(t, "the leak goes", ops,
					fmt.Sprintf("del main %s", c.leak),
					fmt.Sprintf("add main %s via %s (bgp)", c.victim, c.gw))
				if v := candidate(t, r, "main", c.victim, "bgp"); v.Status != StatusActive || v.ViaPrefix != pfx(c.deflt) || v.Reason != "" {
					t.Fatalf("after the leak: %+v", v)
				}
			})
		})
	}
}

// TestShadowedNextTableStopsNothing: only the installed route of a prefix
// decides what a next hop inside it meets. A leak that lost its prefix to a
// nearer source is not in the way.
func TestShadowedNextTableStopsNothing(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setNH(t, r, "main", "198.18.0.0/24", SourceStatic, "192.0.2.9")
		if ops := setLeak(t, r, "main", "198.18.0.0/24", "bgp", "red"); len(ops) != 0 {
			t.Fatalf("a shadowed leak produced ops: %v", ops)
		}
		setNH(t, r, "main", "203.0.113.0/24", "api", "198.18.0.1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.9" {
			t.Fatalf("a next hop under a shadowed leak: %s", got)
		}
		wantOps(t, "the static goes and the leak takes the prefix", r.Delete("main", pfx("198.18.0.0/24"), SourceStatic),
			"add main 198.18.0.0/24 next-table red (bgp)", "del main 203.0.113.0/24")
	})
}

// TestConnectedInsideNextTableStillResolves: a next hop on a connected subnet
// that lies inside a shorter leak is on-link. The longest match decides, both
// ways.
func TestConnectedInsideNextTableStillResolves(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setLeak(t, r, "main", "192.0.0.0/16", SourceStatic, "red")
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "192.0.2.1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1" {
			t.Fatalf("a next hop on a connected subnet inside a leak: %s", got)
		}
		// a longer leak inside the connected subnet wins over it
		setLeak(t, r, "main", "192.0.2.1/32", "api", "red")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "absent" {
			t.Fatalf("a next hop with its own leaked host route: %s", got)
		}
		// and a route longer than the leak carries a next hop inside it
		setLeak(t, r, "main", "198.18.0.0/15", SourceStatic, "red")
		setNH(t, r, "main", "198.18.7.0/24", SourceStatic, "192.0.2.7")
		setNH(t, r, "main", "203.0.114.0/24", "bgp", "198.18.7.1")
		if got := nextHopsOf(r, "main", "203.0.114.0/24"); got != "192.0.2.7" {
			t.Fatalf("a next hop on a longer route inside a leak: %s", got)
		}
	})
}

// TestECMPMemberInsideNextTableIsLeftOut: of several next hops, the ones
// inside a leak carry nothing and the others carry the route.
func TestECMPMemberInsideNextTableIsLeftOut(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setNH(t, r, "main", "0.0.0.0/0", SourceStatic, "192.0.2.254")
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "192.0.2.1", "198.18.0.1", "192.0.2.2")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1,192.0.2.2,192.0.2.254" {
			t.Fatalf("before the leak: %s", got)
		}
		ops := setLeak(t, r, "main", "198.18.0.0/15", SourceStatic, "red")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1,192.0.2.2" {
			t.Fatalf("with one member behind a leak: %s", got)
		}
		if len(ops) != 2 {
			t.Fatalf("want the leak and the narrowed route, got %v", ops)
		}
		v := candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Status != StatusActive || v.Drop || v.ViaPrefix != pfx("192.0.2.0/24") {
			t.Fatalf("the narrowed route: %+v", v)
		}
		// the member behind the leak first in the list
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.18.0.1", "192.0.2.2")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.2" || v.ViaPrefix != pfx("192.0.2.0/24") || v.Immediate != ip("192.0.2.2") {
			t.Fatalf("member behind the leak first: %s, %+v", got, v)
		}
		// every member behind the leak: the route is unresolved, and says why
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.18.0.1", "198.19.0.1")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "absent" || v.Status != StatusUnresolved ||
			v.Reason != "none of 2 next hops is resolvable in this table: next-table route 198.18.0.0/15 covers one of them" {
			t.Fatalf("every member behind the leak: %s, %+v", got, v)
		}
		// each member behind a leak of its own: the reason names the first
		// member's, the way it names the first route for the other reasons
		setLeak(t, r, "main", "198.19.0.0/16", SourceStatic, "blue")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Status != StatusUnresolved ||
			v.Reason != "none of 2 next hops is resolvable in this table: next-table route 198.18.0.0/15 covers one of them" {
			t.Fatalf("each member behind its own leak: %+v", v)
		}
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.19.0.1", "198.18.0.1")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Status != StatusUnresolved ||
			v.Reason != "none of 2 next hops is resolvable in this table: next-table route 198.19.0.0/16 covers one of them" {
			t.Fatalf("each member behind its own leak, the other way round: %+v", v)
		}
		r.Delete("main", pfx("198.19.0.0/16"), SourceStatic)
		// one behind the leak, one unresolvable: unresolved for the leak
		r.Delete("main", pfx("0.0.0.0/0"), SourceStatic)
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "172.31.0.1", "198.18.0.1")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Status != StatusUnresolved || !strings.Contains(v.Reason, "next-table route 198.18.0.0/15") {
			t.Fatalf("one member behind the leak and one unresolved: %+v", v)
		}
		// one behind the leak, one inside a discard: the operator said what
		// happens to the second, so the route discards
		setDiscard(t, r, "main", "172.31.0.0/16", SourceStatic)
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "discard" || !v.Drop || v.ViaPrefix != pfx("172.31.0.0/16") {
			t.Fatalf("one member behind the leak and one discarded: %s, %+v", got, v)
		}
	})
}

// TestNextTableStopsAChain: a route that resolves through a route that a leak
// has made unresolved is unresolved too, and follows it back.
func TestNextTableStopsAChain(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setNH(t, r, "main", "198.18.0.0/16", SourceStatic, "192.0.2.254")
		setNH(t, r, "main", "10.1.0.0/16", "bgp", "198.18.0.1") // through 198.18/16
		setNH(t, r, "main", "10.2.0.0/16", "bgp", "10.1.0.5")   // through 10.1/16
		setNH(t, r, "main", "10.3.0.0/16", "bgp", "10.2.0.5")   // through 10.2/16
		for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"} {
			if got := nextHopsOf(r, "main", p); got != "192.0.2.254" {
				t.Fatalf("%s forwards to %s before the leak", p, got)
			}
		}
		ops := setLeak(t, r, "main", "198.18.0.1/32", "api", "red")
		wantOps(t, "the leak arrives", ops, "add main 198.18.0.1/32 next-table red (api)",
			"del main 10.1.0.0/16", "del main 10.2.0.0/16", "del main 10.3.0.0/16")
		if v := candidate(t, r, "main", "10.1.0.0/16", "bgp"); v.Status != StatusUnresolved || !strings.Contains(v.Reason, "next-table route 198.18.0.1/32") {
			t.Fatalf("the route behind the leak: %+v", v)
		}
		// the routes further up have nothing under their next hop at all
		for _, p := range []string{"10.2.0.0/16", "10.3.0.0/16"} {
			if v := candidate(t, r, "main", p, "bgp"); v.Status != StatusUnresolved || strings.Contains(v.Reason, "next-table") {
				t.Fatalf("%s up the chain: %+v", p, v)
			}
		}
		ops = r.Delete("main", pfx("198.18.0.1/32"), "api")
		if len(ops) != 4 {
			t.Fatalf("want the leak gone and three routes back, got %v", ops)
		}
		for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"} {
			if got := nextHopsOf(r, "main", p); got != "192.0.2.254" {
				t.Fatalf("%s forwards to %s after the leak", p, got)
			}
		}
	})
}

// TestNextTableIsPerTable: a leak in one table is nothing to another, the
// table it points at included.
func TestNextTableIsPerTable(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
			{Table: "red", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth5"}}})
		for _, tb := range []string{"main", "red"} {
			setNH(t, r, tb, "0.0.0.0/0", SourceStatic, "192.0.2.254")
			setNH(t, r, tb, "203.0.113.0/24", "bgp", "198.18.0.1")
		}
		wantOps(t, "a leak in red", setLeak(t, r, "red", "198.18.0.0/15", SourceStatic, "main"),
			"add red 198.18.0.0/15 next-table main (static)", "del red 203.0.113.0/24")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.254" {
			t.Fatalf("main's route after a leak in red: %s", got)
		}
		if m, ok := r.Lookup("main", ip("198.18.0.1")); !ok || m.Best.Kind != KindNextHop {
			t.Fatalf("main's lookup of an address red leaks: %+v, %v", m, ok)
		}
	})
}

// TestKindChangeToAndFromNextTable: the same table, prefix and source, moving
// between all three kinds.
func TestKindChangeToAndFromNextTable(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		setNH(t, r, "main", p, SourceStatic, "192.0.2.1")
		wantOps(t, "next hop to leak", setLeak(t, r, "main", p, SourceStatic, "red"), "add main 203.0.113.0/24 next-table red (static)")
		if n := len(r.tables["main"].nh); n != 0 {
			t.Fatalf("the next-hop index still holds %d addresses of a route that is now a leak", n)
		}
		wantOps(t, "leak to discard", setDiscard(t, r, "main", p, SourceStatic), "add main 203.0.113.0/24 discard (static)")
		if d := candidate(t, r, "main", p, SourceStatic); !d.Drop || d.NextTable != "" || d.Kind != KindDiscard {
			t.Fatalf("leak to discard: %+v", d)
		}
		wantOps(t, "discard to leak", setLeak(t, r, "main", p, SourceStatic, "red"), "add main 203.0.113.0/24 next-table red (static)")
		if d := candidate(t, r, "main", p, SourceStatic); d.Drop || d.NextTable != "red" {
			t.Fatalf("discard to leak: %+v", d)
		}
		wantOps(t, "leak to next hop", setNH(t, r, "main", p, SourceStatic, "192.0.2.1"),
			"add main 203.0.113.0/24 via 192.0.2.1 (static)")
		if d := candidate(t, r, "main", p, SourceStatic); d.Kind != KindNextHop || d.NextTable != "" {
			t.Fatalf("back to a next hop: %+v", d)
		}
		if n := len(r.tables["main"].nh); n != 1 {
			t.Fatalf("the next-hop index holds %d addresses, want the one next hop", n)
		}

		// a leak to an entry with no next hop at all: unresolved, and gone
		const q = "203.0.114.0/24"
		wantOps(t, "leak", setLeak(t, r, "main", q, "api", "red"), "add main 203.0.114.0/24 next-table red (api)")
		ops, err := r.Set(Entry{Table: "main", Prefix: pfx(q), Source: "api"})
		if err != nil {
			t.Fatal(err)
		}
		wantOps(t, "leak to no next hop", ops, "del main 203.0.114.0/24")
		if e := candidate(t, r, "main", q, "api"); e.Status != StatusUnresolved || e.NextTable != "" {
			t.Fatalf("back to no next hop: %+v", e)
		}

		// a route under which another resolves becomes a leak, and back
		setNH(t, r, "main", "10.1.0.0/16", "bgp", "192.0.2.1")
		setNH(t, r, "main", "10.2.0.0/16", "bgp", "10.1.0.5")
		wantOps(t, "a resolving route becomes a leak", setLeak(t, r, "main", "10.1.0.0/16", "bgp", "red"),
			"add main 10.1.0.0/16 next-table red (bgp)", "del main 10.2.0.0/16")
		wantOps(t, "and a next-hop route again", setNH(t, r, "main", "10.1.0.0/16", "bgp", "192.0.2.1"),
			"add main 10.1.0.0/16 via 192.0.2.1 (bgp)", "add main 10.2.0.0/16 via 192.0.2.1 (bgp)")
	})
}

// TestNextTableRefused: a leak that names no table, its own table, or a next
// hop is refused, as is a table on a route of another kind; and the refusal
// leaves the route that was there alone.
func TestNextTableRefused(t *testing.T) {
	leak := func(e Entry) Entry { e.Kind, e.NextTable = KindNextTable, "red"; return e }
	bad := []struct {
		e    Entry
		want string
	}{
		{leak(Entry{NextHop: ip("192.0.2.1")}), "takes no next hop"},
		{leak(Entry{NextHops: []netip.Addr{ip("192.0.2.1"), ip("192.0.2.2")}}), "takes no next hop"},
		{leak(Entry{Weights: []uint16{1}}), "takes no next hop"},
		{leak(Entry{Labels: [][]uint32{{100}}}), "takes no next hop"},
		{leak(Entry{NextHopIf: config.LogicalIf{Device: "eth0"}}), "takes no next hop"},
		{Entry{Kind: KindNextTable}, "names no table"},
		{Entry{Kind: KindNextTable, NextTable: "main"}, "cannot point at its own table main"},
		{Entry{Kind: KindDiscard, NextTable: "red"}, "a discard route takes no next-table"},
		{Entry{NextHop: ip("192.0.2.1"), NextTable: "red"}, "a next-hop route takes no next-table"},
		{Entry{NextTable: "red"}, "a next-hop route takes no next-table"},
	}
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		setNH(t, r, "main", p, SourceStatic, "192.0.2.1")
		setLeak(t, r, "main", "203.0.114.0/24", SourceStatic, "red")
		before, settles := renderCandidates(r), r.settles
		for i, c := range bad {
			for _, on := range []string{p, "203.0.114.0/24"} { // over a next-hop route, and over a leak
				e := c.e
				e.Table, e.Prefix, e.Source = "main", pfx(on), SourceStatic
				ops, err := r.Set(e)
				if err == nil || len(ops) != 0 || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("case %d on %s: Set = %v, %v; want an error with %q", i, on, ops, err, c.want)
				}
				if _, errs := r.Apply([]Change{{Entry: e}}); len(errs) != 1 || errs[0] == nil {
					t.Fatalf("case %d on %s: Apply errors %v", i, on, errs)
				}
				if _, err := r.SyncSource(SourceStatic, []Entry{e}); err == nil {
					t.Fatalf("case %d on %s: SyncSource took it", i, on)
				}
			}
		}
		for _, src := range []string{SourceConnected, SourceLocal} {
			_, err := r.Set(Entry{Table: "main", Prefix: pfx("192.0.9.0/24"), Source: src, Kind: KindNextTable, NextTable: "red",
				If: config.LogicalIf{Device: "eth0"}})
			if err == nil || !strings.Contains(err.Error(), "cannot be a next-table route") {
				t.Fatalf("a %s leak: %v", src, err)
			}
		}
		if after := renderCandidates(r); after != before {
			t.Fatalf("refused entries changed the candidates.\nbefore:\n%safter:\n%s", before, after)
		}
		if r.settles != settles || r.ntouched != 0 || r.dirty {
			t.Fatalf("refused entries left work behind: settles %d->%d, touched %d, dirty %v", settles, r.settles, r.ntouched, r.dirty)
		}
		if got := nextHopsOf(r, "main", p); got != "192.0.2.1" {
			t.Fatalf("the route under the refused leaks: %s", got)
		}
		if got := nextHopsOf(r, "main", "203.0.114.0/24"); got != "next-table red" {
			t.Fatalf("the leak under the refused entries: %s", got)
		}
	})
}

// TestNextTableSettlePath: which leak changes may skip the full settle. A leak
// has no next hop, so it adds nothing to the index; the prefix it sits on is
// judged as any other prefix is, and a leak that lands over a next hop takes
// the full settle because that next hop's route changes with it.
func TestNextTableSettlePath(t *testing.T) {
	r := leafRig(t)
	mustSet(t, r, "main", "10.1.0.0/16", "bgp", "192.0.2.1")
	mustSet(t, r, "main", "10.2.0.0/16", "bgp", "198.18.0.1") // unresolved
	mustSet(t, r, "main", "198.19.0.0/16", SourceStatic, "192.0.2.9")
	mustSet(t, r, "main", "10.4.0.0/16", "bgp", "198.19.0.1") // through 198.19/16
	step := func(what string, wantFast bool, f func()) {
		t.Helper()
		before := r.Stats()
		f()
		after := r.Stats()
		if fast := after.Fast == before.Fast+1; fast != wantFast || after.Fast+after.Full != before.Fast+before.Full+1 {
			t.Errorf("%s: fast %d->%d, full %d->%d (%s)", what, before.Fast, after.Fast, before.Full, after.Full, after.LastFullCause)
		}
	}
	step("a leak that covers no next hop", true, func() { setLeak(t, r, "main", "203.0.113.0/24", SourceStatic, "red") })
	step("its retarget", true, func() { setLeak(t, r, "main", "203.0.113.0/24", SourceStatic, "blue") })
	step("its removal", true, func() { r.Delete("main", pfx("203.0.113.0/24"), SourceStatic) })
	step("a leak over a next hop on a connected subnet at least as long", true,
		func() { setLeak(t, r, "main", "192.0.0.0/16", SourceStatic, "red") })
	step("a leak over a next hop inside its connected subnet", false,
		func() { setLeak(t, r, "main", "192.0.2.1/32", SourceStatic, "red") })
	if got := nextHopsOf(r, "main", "10.1.0.0/16"); got != "absent" {
		t.Fatalf("10.1.0.0/16 is %s", got)
	}
	step("its removal", false, func() { r.Delete("main", pfx("192.0.2.1/32"), SourceStatic) })
	if got := nextHopsOf(r, "main", "10.1.0.0/16"); got != "192.0.2.1" {
		t.Fatalf("10.1.0.0/16 is %s", got)
	}
	step("a leak over a next hop nothing reaches", false,
		func() { setLeak(t, r, "main", "198.18.0.0/16", SourceStatic, "red") })
	if got := nextHopsOf(r, "main", "10.2.0.0/16"); got != "absent" {
		t.Fatalf("10.2.0.0/16 is %s", got)
	}
	if v := candidate(t, r, "main", "10.2.0.0/16", "bgp"); !strings.Contains(v.Reason, "next-table route 198.18.0.0/16") {
		t.Fatalf("10.2.0.0/16: %+v", v)
	}
	step("its removal", false, func() { r.Delete("main", pfx("198.18.0.0/16"), SourceStatic) })
	if v := candidate(t, r, "main", "10.2.0.0/16", "bgp"); strings.Contains(v.Reason, "next-table") {
		t.Fatalf("10.2.0.0/16 after the leak: %+v", v)
	}
	// a route another resolves through changes from next hop to leak
	step("a resolving route becomes a leak", false, func() { setLeak(t, r, "main", "198.19.0.0/16", SourceStatic, "red") })
	if got := nextHopsOf(r, "main", "10.4.0.0/16"); got != "absent" {
		t.Fatalf("10.4.0.0/16 is %s", got)
	}
	step("the leak is retargeted under a blocked route", false, func() { setLeak(t, r, "main", "198.19.0.0/16", SourceStatic, "blue") })
	step("and becomes a next-hop route again", false, func() { mustSet(t, r, "main", "198.19.0.0/16", SourceStatic, "192.0.2.9") })
	if got := nextHopsOf(r, "main", "10.4.0.0/16"); got != "192.0.2.9" {
		t.Fatalf("10.4.0.0/16 is %s", got)
	}
}

// TestNextTableDifferential is TestDiscardDifferential with leaks among the
// routes: see routeKindDifferential.
func TestNextTableDifferential(t *testing.T) { routeKindDifferential(t, true, false) }

// TestCrossCheckComparesTheNextTable: verify mode compares what the fast path
// and the full settle would each hand the dataplane, and two leaks of one
// prefix into different tables are different routes.
func TestCrossCheckComparesTheNextTable(t *testing.T) {
	op := func(target string) []Op {
		return []Op{{Add: true, Table: "main", Prefix: pfx("203.0.113.0/24"), Source: SourceStatic, Kind: KindNextTable, NextTable: target}}
	}
	if d := diffOps(op("red"), op("red")); d != "" {
		t.Fatalf("equal ops differ: %s", d)
	}
	if diffOps(op("red"), op("blue")) == "" {
		t.Fatal("diffOps does not compare NextTable")
	}
	in := func(target string) map[netip.Prefix]installed {
		return map[netip.Prefix]installed{pfx("203.0.113.0/24"): {Source: SourceStatic, Kind: KindNextTable, NextTable: target}}
	}
	if d := diffInstalled(in("red"), in("red")); d != "" {
		t.Fatalf("equal installed sets differ: %s", d)
	}
	if diffInstalled(in("red"), in("blue")) == "" {
		t.Fatal("diffInstalled does not compare NextTable")
	}
}
