package rib

import (
	"fmt"
	"math/rand"
	"net/netip"
	"sort"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A discard route is a candidate like any other (docs/DESIGN-RIB.md, "Route
// kinds"). These tests state what that means; the last one checks all of it
// against a second implementation written from the definition.

// eachMode runs f against a RIB as shipped, one forced to the full settle, and
// one with the cross-check on, each starting from leafRig.
func eachMode(t *testing.T, f func(t *testing.T, r *RIB)) {
	t.Helper()
	for _, mode := range []string{"fast", "full", "verified"} {
		t.Run(mode, func(t *testing.T) {
			r := leafRig(t)
			switch mode {
			case "full":
				r.noFast = true
			case "verified":
				r.SetVerify(func(n int, mm string) {
					if mm != "" {
						t.Errorf("the cross-check reported: %s", mm)
					}
				})
			}
			f(t, r)
		})
	}
}

func setNH(t *testing.T, r *RIB, table, prefix, source string, nhs ...string) []Op {
	t.Helper()
	e := Entry{Table: table, Prefix: pfx(prefix), Source: source}
	if len(nhs) == 1 {
		e.NextHop = ip(nhs[0])
	} else {
		for _, nh := range nhs {
			e.NextHops = append(e.NextHops, ip(nh))
		}
	}
	ops, err := r.Set(e)
	if err != nil {
		t.Fatal(err)
	}
	return ops
}

func setDiscard(t *testing.T, r *RIB, table, prefix, source string) []Op {
	t.Helper()
	ops, err := r.Set(Entry{Table: table, Prefix: pfx(prefix), Source: source, Kind: KindDiscard})
	if err != nil {
		t.Fatal(err)
	}
	return ops
}

// wantOps compares ops, rendered by Op.String, with want (order-free).
func wantOps(t *testing.T, what string, ops []Op, want ...string) {
	t.Helper()
	got := make([]string, len(ops))
	for i, o := range ops {
		got[i] = o.String()
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s:\n  got  %q\n  want %q", what, got, want)
	}
}

func candidate(t *testing.T, r *RIB, table, prefix, source string) Entry {
	t.Helper()
	for _, e := range r.Candidates(table) {
		if e.Prefix == pfx(prefix) && e.Source == source {
			return e
		}
	}
	t.Fatalf("no %s candidate for %s in %s", source, prefix, table)
	return Entry{}
}

// nextHopsOf lists the next hops an installed route forwards to.
func nextHopsOf(r *RIB, table, prefix string) string {
	inst, ok := r.tables[table].installed[pfx(prefix)]
	if !ok {
		return "absent"
	}
	switch inst.Kind {
	case KindDiscard:
		return "discard"
	case KindNextTable:
		return "next-table " + inst.NextTable
	case KindTunnel:
		return "tunnel " + inst.Tunnel
	}
	var out []string
	for _, p := range inst.Paths {
		out = append(out, p.NextHop.String())
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestDiscardLifecycle(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		ops := setDiscard(t, r, "main", "203.0.113.0/24", SourceStatic)
		wantOps(t, "set", ops, "add main 203.0.113.0/24 discard (static)")
		if o := ops[0]; o.Kind != KindDiscard || len(o.Paths) != 0 || o.NextHop.IsValid() || o.If.Device != "" {
			t.Fatalf("a discard op carries a next hop: %+v", o)
		}
		e := candidate(t, r, "main", "203.0.113.0/24", SourceStatic)
		if e.Status != StatusActive || !e.Drop || e.ViaPrefix.IsValid() || e.Distance != DistanceStatic {
			t.Fatalf("candidate: %+v", e)
		}
		if ops := setDiscard(t, r, "main", "203.0.113.0/24", SourceStatic); len(ops) != 0 {
			t.Fatalf("the same discard again produced ops: %v", ops)
		}
		m, ok := r.Lookup("main", ip("203.0.113.9"))
		if !ok || m.Prefix != pfx("203.0.113.0/24") || !m.Best.Drop {
			t.Fatalf("lookup: %+v, %v", m, ok)
		}
		wantOps(t, "reinstall", r.ReinstallOps(), "add main 203.0.113.0/24 discard (static)")
		wantOps(t, "delete", r.Delete("main", pfx("203.0.113.0/24"), SourceStatic), "del main 203.0.113.0/24")
		if len(r.tables["main"].installed) != 0 {
			t.Fatalf("still installed: %v", r.tables["main"].installed)
		}
	})
}

// TestDiscardCompetesByDistance: a discard is one more candidate for its
// prefix. The lower distance wins whichever kind it is, and the loser takes
// over when the winner goes. (The discard used to be written into the FIB
// behind the RIB's back: a learned route for the same prefix was "active" in
// show rib and absent from the FIB, or the reverse, by order of arrival.)
func TestDiscardCompetesByDistance(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		wantOps(t, "bgp first", setNH(t, r, "main", p, "bgp", "192.0.2.1"),
			"add main 203.0.113.0/24 via 192.0.2.1 (bgp)")
		wantOps(t, "static discard takes over", setDiscard(t, r, "main", p, SourceStatic),
			"add main 203.0.113.0/24 discard (static)")
		b := candidate(t, r, "main", p, "bgp")
		if b.Status != StatusShadowed || b.ShadowedBy != SourceStatic || b.Drop {
			t.Fatalf("the bgp candidate under a discard: %+v", b)
		}
		if got, _ := r.ActiveSource("main", pfx(p)); got != SourceStatic {
			t.Fatalf("active source %q", got)
		}
		wantOps(t, "discard withdrawn", r.Delete("main", pfx(p), SourceStatic),
			"add main 203.0.113.0/24 via 192.0.2.1 (bgp)")

		// and the other way round: a learned discard under a static next hop
		const q = "203.0.114.0/24"
		wantOps(t, "bgp discard", setDiscard(t, r, "main", q, "bgp"), "add main 203.0.114.0/24 discard (bgp)")
		wantOps(t, "static next hop takes over", setNH(t, r, "main", q, SourceStatic, "192.0.2.2"),
			"add main 203.0.114.0/24 via 192.0.2.2 (static)")
		if d := candidate(t, r, "main", q, "bgp"); d.Status != StatusShadowed || !d.Drop {
			t.Fatalf("the shadowed discard: %+v", d)
		}
		wantOps(t, "static withdrawn", r.Delete("main", pfx(q), SourceStatic), "add main 203.0.114.0/24 discard (bgp)")

		// a static whose next hop is unresolved does not hold the prefix
		const u = "203.0.115.0/24"
		setNH(t, r, "main", u, SourceStatic, "172.31.0.1")
		wantOps(t, "discard under an unresolved static", setDiscard(t, r, "main", u, "bgp"),
			"add main 203.0.115.0/24 discard (bgp)")
	})
}

// TestConnectedBeatsDiscardOnItsPrefix: a discard for a prefix an interface is
// addressed in loses to the connected route, as a next-hop static does, and
// takes the prefix when the address goes.
func TestConnectedBeatsDiscardOnItsPrefix(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		if ops := setDiscard(t, r, "main", "192.0.2.0/24", SourceStatic); len(ops) != 0 {
			t.Fatalf("a discard over a connected prefix produced ops: %v", ops)
		}
		d := candidate(t, r, "main", "192.0.2.0/24", SourceStatic)
		if d.Status != StatusShadowed || d.ShadowedBy != SourceConnected {
			t.Fatalf("the discard under a connected route: %+v", d)
		}
		ops := r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}})
		wantOps(t, "address removed", ops, "add main 192.0.2.0/24 discard (static)")
		ops = r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
			{Table: "main", Prefix: pfx("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}})
		wantOps(t, "address back", ops, "del main 192.0.2.0/24 (yields to eth0)")
	})
}

// TestNextHopInsideDiscardIsDiscarded is remotely triggered black-holing: the
// operator discards one address, and a peer points the prefixes to drop at it.
// The route must drop. Resolving its next hop through the default route
// instead forwards the traffic the operator asked to have dropped.
func TestNextHopInsideDiscardIsDiscarded(t *testing.T) {
	for _, c := range []struct {
		name, deflt, gw, hole, holeNH, victim, other string
	}{
		{"IPv4", "0.0.0.0/0", "192.0.2.1", "198.18.0.1/32", "198.18.0.1", "203.0.113.7/32", "198.18.0.2"},
		{"IPv6", "::/0", "2001:db8::1", "100::/64", "100::1", "2001:db8:ffff::7/128", "100:0:0:1::1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			eachMode(t, func(t *testing.T, r *RIB) {
				setNH(t, r, "main", c.deflt, SourceStatic, c.gw)
				// with no discard, the next hop is reached by the default route
				setNH(t, r, "main", c.victim, "bgp", c.holeNH)
				if got := nextHopsOf(r, "main", c.victim); got != c.gw {
					t.Fatalf("before the discard: %s forwards to %s, want %s", c.victim, got, c.gw)
				}
				ops := setDiscard(t, r, "main", c.hole, SourceStatic)
				wantOps(t, "the discard arrives", ops,
					fmt.Sprintf("add main %s discard (static)", c.hole),
					fmt.Sprintf("add main %s discard (bgp)", c.victim))
				v := candidate(t, r, "main", c.victim, "bgp")
				if v.Status != StatusActive || !v.Drop || v.ViaPrefix != pfx(c.hole) || len(v.Paths) != 0 || v.Kind != KindNextHop {
					t.Fatalf("the black-holed route: %+v", v)
				}
				if got, _ := r.ActiveSource("main", pfx(c.victim)); got != "bgp" {
					t.Fatalf("the black-holed route's source is %q", got)
				}
				// a next hop beside the discard is still the default route's
				setNH(t, r, "main", c.victim, "bgp", c.other)
				if got := nextHopsOf(r, "main", c.victim); got != c.gw {
					t.Fatalf("a next hop outside the discard forwards to %s, want %s", got, c.gw)
				}
				setNH(t, r, "main", c.victim, "bgp", c.holeNH)
				if got := nextHopsOf(r, "main", c.victim); got != "discard" {
					t.Fatalf("back inside the discard: %s", got)
				}
				// the discard goes: the route forwards again
				ops = r.Delete("main", pfx(c.hole), SourceStatic)
				wantOps(t, "the discard goes", ops,
					fmt.Sprintf("del main %s", c.hole),
					fmt.Sprintf("add main %s via %s (bgp)", c.victim, c.gw))
				if v := candidate(t, r, "main", c.victim, "bgp"); v.Drop || v.ViaPrefix != pfx(c.deflt) {
					t.Fatalf("after the discard: %+v", v)
				}
			})
		})
	}
}

// TestNextHopInsideDiscardWithNoOtherRoute: the same with no default route.
// The next hop has nothing but the discard under it, and the route is a
// discard, not unresolved: the operator said what happens to that address.
func TestNextHopInsideDiscardWithNoOtherRoute(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		if ops := setNH(t, r, "main", "203.0.113.7/32", "bgp", "198.18.0.1"); len(ops) != 0 {
			t.Fatalf("an unresolved route produced ops: %v", ops)
		}
		wantOps(t, "the discard arrives", setDiscard(t, r, "main", "198.18.0.0/24", SourceStatic),
			"add main 198.18.0.0/24 discard (static)", "add main 203.0.113.7/32 discard (bgp)")
		ops := r.Delete("main", pfx("198.18.0.0/24"), SourceStatic)
		wantOps(t, "the discard goes", ops, "del main 198.18.0.0/24", "del main 203.0.113.7/32")
		if v := candidate(t, r, "main", "203.0.113.7/32", "bgp"); v.Status != StatusUnresolved || v.Drop {
			t.Fatalf("with the discard gone: %+v", v)
		}
	})
}

// TestConnectedInsideDiscardStillResolves: a next hop on a connected subnet
// that lies inside a shorter discard is on-link. The longest match decides.
func TestConnectedInsideDiscardStillResolves(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setDiscard(t, r, "main", "192.0.0.0/16", SourceStatic)
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "192.0.2.1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1" {
			t.Fatalf("a next hop on a connected subnet inside a discard: %s", got)
		}
		// and a longer discard inside the connected subnet wins over it
		setDiscard(t, r, "main", "192.0.2.1/32", "api")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "discard" {
			t.Fatalf("a next hop with its own discard host route: %s", got)
		}
	})
}

// TestECMPMemberInsideDiscardIsLeftOut: of several next hops, the ones inside
// a discard carry nothing and the others carry the route.
func TestECMPMemberInsideDiscardIsLeftOut(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setNH(t, r, "main", "0.0.0.0/0", SourceStatic, "192.0.2.254")
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "192.0.2.1", "198.18.0.1", "192.0.2.2")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1,192.0.2.2,192.0.2.254" {
			t.Fatalf("before the discard: %s", got)
		}
		ops := setDiscard(t, r, "main", "198.18.0.0/15", SourceStatic)
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1,192.0.2.2" {
			t.Fatalf("with one member discarded: %s", got)
		}
		if len(ops) != 2 {
			t.Fatalf("want the discard and the narrowed route, got %v", ops)
		}
		v := candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Drop || v.ViaPrefix != pfx("192.0.2.0/24") {
			t.Fatalf("the narrowed route: %+v", v)
		}
		// the discarded member first in the list: the route still names the
		// prefix its first live path resolved through
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.18.0.1", "192.0.2.2")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.2" || v.Drop || v.ViaPrefix != pfx("192.0.2.0/24") || v.Immediate != ip("192.0.2.2") {
			t.Fatalf("discarded member first: %s, %+v", got, v)
		}
		// every member discarded: the route discards
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.18.0.1", "198.19.0.1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "discard" {
			t.Fatalf("every member discarded: %s", got)
		}
		// one discarded, one unresolvable: still a discard
		r.Delete("main", pfx("0.0.0.0/0"), SourceStatic)
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.18.0.1", "172.31.0.1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "discard" {
			t.Fatalf("one member discarded and one unresolved: %s", got)
		}
	})
}

// TestDiscardIsInheritedThroughAChain: a route that resolves through a route
// that discards, discards; and follows it back.
func TestDiscardIsInheritedThroughAChain(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setNH(t, r, "main", "0.0.0.0/0", SourceStatic, "192.0.2.254")
		setNH(t, r, "main", "10.1.0.0/16", "bgp", "198.18.0.1") // through the default
		setNH(t, r, "main", "10.2.0.0/16", "bgp", "10.1.0.5")   // through 10.1/16
		setNH(t, r, "main", "10.3.0.0/16", "bgp", "10.2.0.5")   // through 10.2/16
		for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"} {
			if got := nextHopsOf(r, "main", p); got != "192.0.2.254" {
				t.Fatalf("%s forwards to %s before the discard", p, got)
			}
		}
		ops := setDiscard(t, r, "main", "198.18.0.0/15", SourceStatic)
		if len(ops) != 4 {
			t.Fatalf("want the discard and three routes changed, got %v", ops)
		}
		for p, via := range map[string]string{"10.1.0.0/16": "198.18.0.0/15", "10.2.0.0/16": "10.1.0.0/16", "10.3.0.0/16": "10.2.0.0/16"} {
			v := candidate(t, r, "main", p, "bgp")
			if nextHopsOf(r, "main", p) != "discard" || !v.Drop || v.ViaPrefix != pfx(via) {
				t.Fatalf("%s under the discard: %+v", p, v)
			}
		}
		ops = r.Delete("main", pfx("198.18.0.0/15"), SourceStatic)
		if len(ops) != 4 {
			t.Fatalf("want the discard gone and three routes changed, got %v", ops)
		}
		for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"} {
			if got := nextHopsOf(r, "main", p); got != "192.0.2.254" {
				t.Fatalf("%s forwards to %s after the discard", p, got)
			}
		}
	})
}

// TestDiscardIsPerTable: a discard in one table is nothing to another.
func TestDiscardIsPerTable(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
			{Table: "red", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth5"}}})
		for _, tb := range []string{"main", "red"} {
			setNH(t, r, tb, "0.0.0.0/0", SourceStatic, "192.0.2.254")
			setNH(t, r, tb, "203.0.113.0/24", "bgp", "198.18.0.1")
		}
		wantOps(t, "a discard in red", setDiscard(t, r, "red", "198.18.0.0/15", SourceStatic),
			"add red 198.18.0.0/15 discard (static)", "add red 203.0.113.0/24 discard (bgp)")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.254" {
			t.Fatalf("main's route after a discard in red: %s", got)
		}
		if _, ok := r.Lookup("main", ip("198.18.0.1")); !ok {
			t.Fatal("main lost its default route")
		}
	})
}

// TestKindChangeOnOneKey: the same table, prefix and source, another kind.
func TestKindChangeOnOneKey(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		setNH(t, r, "main", p, SourceStatic, "192.0.2.1")
		wantOps(t, "next hop to discard", setDiscard(t, r, "main", p, SourceStatic), "add main 203.0.113.0/24 discard (static)")
		if n := len(r.tables["main"].nh); n != 0 {
			t.Fatalf("the next-hop index still holds %d addresses of a route that is now a discard", n)
		}
		wantOps(t, "discard to next hop", setNH(t, r, "main", p, SourceStatic, "192.0.2.1"),
			"add main 203.0.113.0/24 via 192.0.2.1 (static)")
		if d := candidate(t, r, "main", p, SourceStatic); d.Drop || d.Kind != KindNextHop {
			t.Fatalf("back to a next hop: %+v", d)
		}

		// An entry with no next hop at all differs from a discard in its kind
		// and nothing else. It is unresolved; the discard is not.
		const q = "203.0.114.0/24"
		if ops, err := r.Set(Entry{Table: "main", Prefix: pfx(q), Source: "api"}); err != nil || len(ops) != 0 {
			t.Fatalf("an entry with no next hop: %v, %v", ops, err)
		}
		if e := candidate(t, r, "main", q, "api"); e.Status != StatusUnresolved {
			t.Fatalf("an entry with no next hop is %s", e.Status)
		}
		wantOps(t, "no next hop to discard", setDiscard(t, r, "main", q, "api"), "add main 203.0.114.0/24 discard (api)")
		ops, err := r.Set(Entry{Table: "main", Prefix: pfx(q), Source: "api"})
		if err != nil {
			t.Fatal(err)
		}
		wantOps(t, "discard to no next hop", ops, "del main 203.0.114.0/24")
		if e := candidate(t, r, "main", q, "api"); e.Status != StatusUnresolved || e.Drop {
			t.Fatalf("back to no next hop: %+v", e)
		}
	})
}

// TestDiscardRefused: a discard that names a next hop is refused, and the
// refusal leaves the route that was there alone.
func TestDiscardRefused(t *testing.T) {
	bad := []Entry{
		{NextHop: ip("192.0.2.1")},
		{NextHops: []netip.Addr{ip("192.0.2.1"), ip("192.0.2.2")}},
		{Weights: []uint16{1}},
		{Labels: [][]uint32{{100}}},
		{NextHopIf: config.LogicalIf{Device: "eth0"}},
		{NextHopIf: config.LogicalIf{Device: "eth0", VLAN: 7}},
	}
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		setNH(t, r, "main", p, SourceStatic, "192.0.2.1")
		before, settles := renderCandidates(r), r.settles
		for i, e := range bad {
			e.Table, e.Prefix, e.Source, e.Kind = "main", pfx(p), SourceStatic, KindDiscard
			ops, err := r.Set(e)
			if err == nil || len(ops) != 0 || !strings.Contains(err.Error(), "takes no next hop") {
				t.Fatalf("case %d: Set = %v, %v", i, ops, err)
			}
			if _, errs := r.Apply([]Change{{Entry: e}}); len(errs) != 1 || errs[0] == nil {
				t.Fatalf("case %d: Apply errors %v", i, errs)
			}
			if _, err := r.SyncSource(SourceStatic, []Entry{e}); err == nil {
				t.Fatalf("case %d: SyncSource took it", i)
			}
		}
		for _, src := range []string{SourceConnected, SourceLocal} {
			_, err := r.Set(Entry{Table: "main", Prefix: pfx("192.0.9.0/24"), Source: src, Kind: KindDiscard,
				If: config.LogicalIf{Device: "eth0"}})
			if err == nil || !strings.Contains(err.Error(), "cannot be a discard route") {
				t.Fatalf("a %s discard: %v", src, err)
			}
		}
		if after := renderCandidates(r); after != before {
			t.Fatalf("refused entries changed the candidates.\nbefore:\n%safter:\n%s", before, after)
		}
		if r.settles != settles || r.ntouched != 0 || r.dirty {
			t.Fatalf("refused entries left work behind: settles %d->%d, touched %d, dirty %v", settles, r.settles, r.ntouched, r.dirty)
		}
		if got := nextHopsOf(r, "main", p); got != "192.0.2.1" {
			t.Fatalf("the route under the refused discards: %s", got)
		}
	})
}

// TestDiscardSettlePath: which discard changes may skip the full settle. A
// discard has no next hop, so it adds nothing to the index; the prefix it sits
// on is judged as any other prefix is.
func TestDiscardSettlePath(t *testing.T) {
	r := leafRig(t)
	mustSet(t, r, "main", "10.1.0.0/16", "bgp", "192.0.2.1")
	mustSet(t, r, "main", "10.2.0.0/16", "bgp", "198.18.0.1") // unresolved
	step := func(what string, wantFast bool, f func()) {
		t.Helper()
		before := r.Stats()
		f()
		after := r.Stats()
		if fast := after.Fast == before.Fast+1; fast != wantFast || after.Fast+after.Full != before.Fast+before.Full+1 {
			t.Errorf("%s: fast %d->%d, full %d->%d (%s)", what, before.Fast, after.Fast, before.Full, after.Full, after.LastFullCause)
		}
	}
	step("a discard that covers no next hop", true, func() { setDiscard(t, r, "main", "203.0.113.0/24", SourceStatic) })
	step("its removal", true, func() { r.Delete("main", pfx("203.0.113.0/24"), SourceStatic) })
	step("a discard over a next hop on a connected subnet at least as long", true,
		func() { setDiscard(t, r, "main", "192.0.0.0/16", SourceStatic) })
	step("a discard over a next hop inside its connected subnet", false,
		func() { setDiscard(t, r, "main", "192.0.2.1/32", SourceStatic) })
	step("a discard over a next hop nothing reaches", false,
		func() { setDiscard(t, r, "main", "198.18.0.0/15", SourceStatic) })
	if got := nextHopsOf(r, "main", "10.2.0.0/16"); got != "discard" {
		t.Fatalf("10.2.0.0/16 is %s", got)
	}
	step("its removal", false, func() { r.Delete("main", pfx("198.18.0.0/15"), SourceStatic) })
	if got := nextHopsOf(r, "main", "10.2.0.0/16"); got != "absent" {
		t.Fatalf("10.2.0.0/16 is %s", got)
	}
	// a route that changes from next hop to discard under a route that
	// resolves through it
	mustSet(t, r, "main", "10.3.0.0/16", "bgp", "10.1.0.5")
	step("a resolving route becomes a discard", false, func() { setDiscard(t, r, "main", "10.1.0.0/16", "bgp") })
	if got := nextHopsOf(r, "main", "10.3.0.0/16"); got != "discard" {
		t.Fatalf("10.3.0.0/16 is %s", got)
	}
}

// --- against a second implementation -------------------------------------------

// The reference below is written from the definition, on a route set built so
// the definition can be evaluated in one pass: routes come in levels, and a
// route's next hops lie only on connected subnets, nowhere, or inside the
// address space of a lower level. Nothing in it is shared with rib.go.

type refRoute struct {
	discard bool
	leak    string // the table a next-table route points at
	tunnel  string // the interface a tunnel route sends into
	nhs     []netip.Addr
}

type refResult struct {
	source string
	drop   bool
	leak   string
	tunnel string
	paths  map[string]bool // "nexthop dev" of every path
}

func (a refResult) String() string {
	if a.leak != "" {
		return a.source + " next-table " + a.leak
	}
	if a.tunnel != "" {
		return a.source + " tunnel " + a.tunnel
	}
	if a.drop {
		return a.source + " discard"
	}
	ps := make([]string, 0, len(a.paths))
	for p := range a.paths {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	return a.source + " " + strings.Join(ps, ",")
}

func TestDiscardDifferential(t *testing.T) { routeKindDifferential(t, false, false) }

// routeKindDifferential drives the RIB and the reference with the same random
// operations and compares the FIB the RIB's ops build with what the definition
// gives, after every one. With leaks, some of the routes are next-table routes:
// always installable, and the end of the walk for a next hop inside one. With
// tunnels, half of those are tunnel routes instead, which are the same two
// things. (Each flag draws from the random stream only when it is set, so a run
// without it is the run it was before the flag existed.)
func routeKindDifferential(t *testing.T, leaks, tunnels bool) {
	sources := []string{SourceStatic, "a", "b", "c"} // by distance: no ties
	dists := []uint8{1, 5, 10, 20}
	levels := [][]netip.Prefix{
		mustPrefixes("0.0.0.0/0"),
		mustPrefixes("10.0.0.0/8", "10.1.0.0/16", "10.1.1.0/24", "10.1.1.9/32", "10.2.0.0/16"),
		mustPrefixes("20.0.0.0/8", "20.1.0.0/16", "20.1.1.0/24", "20.2.0.0/16"),
		mustPrefixes("30.0.0.0/8", "30.1.0.0/16"),
	}
	// next hops a route of each level may name: its own row and every row above
	hops := [][]netip.Addr{
		mustAddrs("192.0.2.1", "192.0.2.2", "198.51.100.1", "8.8.8.8"),
		mustAddrs("192.0.2.1", "192.0.2.2", "198.51.100.1", "8.8.8.8", "8.8.4.4"),
		mustAddrs("10.1.0.5", "10.1.1.9", "10.1.1.77", "10.2.0.7", "10.9.9.9"),
		mustAddrs("20.1.0.5", "20.1.1.9", "20.2.0.7", "20.9.9.9"),
	}
	connectedSets := [][]Entry{
		{{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: lifA}},
		{{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: lifA},
			{Table: "main", Prefix: pfx("198.51.100.0/24"), Source: SourceConnected, If: lifB}},
		{{Table: "main", Prefix: pfx("198.51.100.0/24"), Source: SourceConnected, If: lifB}},
		{{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: lifA},
			{Table: "main", Prefix: pfx("10.1.1.0/24"), Source: SourceConnected, If: lifC}},
		{{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: lifA},
			{Table: "main", Prefix: pfx("20.1.0.0/16"), Source: SourceConnected, If: lifC}},
	}

	for _, mode := range []string{"fast", "full"} {
		t.Run(mode, func(t *testing.T) {
			rng := rand.New(rand.NewSource(97))
			r := New()
			r.noFast = mode == "full"
			for i, s := range sources[1:] {
				r.RegisterSource(s, dists[i+1])
			}
			connected := connectedSets[0]
			r.SyncConnected(connected)

			type key struct {
				p netip.Prefix
				s string
			}
			cands := map[key]refRoute{}
			fib := map[netip.Prefix]Op{}
			apply := func(ops []Op) {
				for _, o := range ops {
					if o.Add {
						fib[o.Prefix] = o
					} else {
						if _, had := fib[o.Prefix]; !had {
							t.Fatalf("delete of %s, which the FIB does not hold", o.Prefix)
						}
						delete(fib, o.Prefix)
					}
				}
			}

			blocked := 0    // candidates, over the run, that a leak alone keeps out
			tunBlocked := 0 // ... and that a tunnel route keeps out
			reference := func() map[netip.Prefix]refResult {
				conn := map[netip.Prefix]config.LogicalIf{}
				for _, c := range connected {
					conn[c.Prefix] = c.If
				}
				inst := map[netip.Prefix]refResult{}
				for _, level := range levels {
					// longest first is not needed: no route of a level covers a
					// next hop a route of the same level may name
					for _, p := range level {
						if _, isConn := conn[p]; isConn {
							continue // the connected route holds the prefix
						}
						for _, s := range sources { // ascending distance
							c, ok := cands[key{p, s}]
							if !ok {
								continue
							}
							res := refResult{source: s, drop: true, leak: c.leak, tunnel: c.tunnel, paths: map[string]bool{}}
							active := c.discard || c.leak != "" || c.tunnel != ""
							stopped, stoppedTun := false, false
							for _, nh := range c.nhs {
								// the longest connected subnet or installed route over nh
								for l := 32; l >= 0; l-- {
									q, _ := nh.Prefix(l)
									if q == p {
										continue
									}
									if lif, ok := conn[q]; ok {
										res.paths[nh.String()+" "+lif.Device] = true
										active = true
										break
									}
									if under, ok := inst[q]; ok {
										if under.leak != "" {
											stopped = true // resolved in this table only
											break
										}
										if under.tunnel != "" {
											stoppedTun = true // not resolved through a tunnel
											break
										}
										for pth := range under.paths {
											res.paths[pth] = true
										}
										active = true
										break
									}
								}
							}
							if !active {
								if stopped {
									blocked++
								}
								if stoppedTun {
									tunBlocked++
								}
								continue
							}
							res.drop = len(res.paths) == 0 && c.leak == "" && c.tunnel == ""
							inst[p] = res
							break
						}
					}
				}
				return inst
			}

			var history []string
			drops, inherited, leaked, tunneled := 0, 0, 0, 0
			for step := 0; step < 6000; step++ {
				lv := rng.Intn(len(levels))
				p := levels[lv][rng.Intn(len(levels[lv]))]
				s := sources[rng.Intn(len(sources))]
				switch k := rng.Intn(20); {
				case k < 10: // a next-hop route, sometimes with several
					pool := hops[rng.Intn(lv+1)]
					if lv > 0 && rng.Intn(3) > 0 {
						pool = hops[lv]
					}
					rt := refRoute{nhs: []netip.Addr{pool[rng.Intn(len(pool))]}}
					e := Entry{Table: "main", Prefix: p, Source: s, NextHop: rt.nhs[0]}
					if rng.Intn(3) == 0 {
						pool2 := hops[rng.Intn(lv+1)]
						rt.nhs = append(rt.nhs, pool2[rng.Intn(len(pool2))])
						e.NextHop, e.NextHops = netip.Addr{}, rt.nhs
					}
					history = append(history, fmt.Sprintf("set %s %s via %v", p, s, rt.nhs))
					apply(setOK(t, r, e))
					cands[key{p, s}] = rt
				case k < 13 && leaks && rng.Intn(2) == 0: // a leak, or a tunnel route
					if tunnels && rng.Intn(2) == 0 {
						tun := []string{"gre1", "wg0"}[rng.Intn(2)]
						history = append(history, fmt.Sprintf("set %s %s tunnel %s", p, s, tun))
						apply(setOK(t, r, Entry{Table: "main", Prefix: p, Source: s, Kind: KindTunnel, Tunnel: tun}))
						cands[key{p, s}] = refRoute{tunnel: tun}
						break
					}
					to := []string{"red", "blue"}[rng.Intn(2)]
					history = append(history, fmt.Sprintf("set %s %s next-table %s", p, s, to))
					apply(setOK(t, r, Entry{Table: "main", Prefix: p, Source: s, Kind: KindNextTable, NextTable: to}))
					cands[key{p, s}] = refRoute{leak: to}
				case k < 13: // a discard
					history = append(history, fmt.Sprintf("set %s %s discard", p, s))
					apply(setOK(t, r, Entry{Table: "main", Prefix: p, Source: s, Kind: KindDiscard}))
					cands[key{p, s}] = refRoute{discard: true}
				case k < 17:
					history = append(history, fmt.Sprintf("delete %s %s", p, s))
					apply(r.Delete("main", p, s))
					delete(cands, key{p, s})
				case k < 19:
					i := rng.Intn(len(connectedSets))
					connected = connectedSets[i]
					history = append(history, fmt.Sprintf("connected set %d", i))
					apply(r.SyncConnected(connected))
				default:
					s := sources[1+rng.Intn(len(sources)-1)]
					history = append(history, "flush "+s)
					apply(r.FlushSource(s))
					for k := range cands {
						if k.s == s {
							delete(cands, k)
						}
					}
				}

				want := reference()
				bad := ""
				got := map[netip.Prefix]refResult{}
				for p, o := range fib {
					res := refResult{source: o.Source, drop: o.Kind == KindDiscard, leak: o.NextTable, tunnel: o.Tunnel, paths: map[string]bool{}}
					if (o.Kind == KindNextTable) != (o.NextTable != "") {
						bad = fmt.Sprintf("%s: op %+v names a table and is no leak, or the reverse", p, o)
					}
					if (o.Kind == KindTunnel) != (o.Tunnel != "") {
						bad = fmt.Sprintf("%s: op %+v names a tunnel and is no tunnel route, or the reverse", p, o)
					}
					for _, pth := range o.Paths {
						res.paths[pth.NextHop.String()+" "+pth.If.Device] = true
					}
					got[p] = res
				}
				for p, w := range want {
					if g, ok := got[p]; !ok {
						bad = fmt.Sprintf("%s is missing from the FIB; the definition gives %s", p, w)
					} else if g.String() != w.String() {
						bad = fmt.Sprintf("%s is %q in the FIB; the definition gives %q", p, g, w)
					}
					if w.drop {
						drops++
						if c := cands[key{p, w.source}]; !c.discard {
							inherited++
						}
					}
					if w.leak != "" {
						leaked++
					}
					if w.tunnel != "" {
						tunneled++
					}
				}
				for p, g := range got {
					if _, ok := want[p]; !ok {
						bad = fmt.Sprintf("%s is %q in the FIB; the definition installs nothing", p, g)
					}
				}
				if bad != "" {
					from := 0
					if len(history) > 15 {
						from = len(history) - 15
					}
					t.Fatalf("step %d: %s\nlast operations:\n  %s", step, bad, strings.Join(history[from:], "\n  "))
				}
			}
			t.Logf("%d discards checked over the run, %d of them inherited from a next hop", drops, inherited)
			if drops < 3000 || inherited < 1000 {
				t.Fatalf("the run built too few discards to mean anything: %d, %d inherited", drops, inherited)
			}
			if !leaks {
				if leaked != 0 || blocked != 0 {
					t.Fatalf("leaks in a run that draws none: %d installed, %d blocking", leaked, blocked)
				}
				return
			}
			t.Logf("%d leaks checked over the run, and %d candidates kept out by a leak under a next hop", leaked, blocked)
			if !tunnels {
				if tunneled != 0 || tunBlocked != 0 {
					t.Fatalf("tunnel routes in a run that draws none: %d installed, %d blocking", tunneled, tunBlocked)
				}
				if leaked < 3000 || blocked < 1500 {
					t.Fatalf("the run built too few leaks to mean anything: %d installed, %d blocking", leaked, blocked)
				}
				return
			}
			t.Logf("%d tunnel routes checked over the run, and %d candidates kept out by a tunnel route under a next hop", tunneled, tunBlocked)
			if leaked < 1500 || blocked < 1000 || tunneled < 2000 || tunBlocked < 1500 {
				t.Fatalf("the run built too few leaks and tunnel routes to mean anything: %d and %d installed, %d and %d blocking",
					leaked, tunneled, blocked, tunBlocked)
			}
		})
	}
}
