package engine

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// A route whose next-hops have two distances or more is held as groups, one
// per distance, lowest first, each with its next-hops' weights and labels;
// with bfd, a next-hop whose session is not usable is left out, and a group
// with it. It stays a grouped route when bfd leaves one group.
func TestStaticsGroupedByDistance(t *testing.T) {
	h1, h2, h3 := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.6")
	rt := config.Route{NextHop: h1, NextHops: []netip.Addr{h1, h2, h3}, Weights: []uint16{3, 1, 1},
		Labels: [][]uint32{{100}, {200}, {300}}, Distances: []uint16{1, 1, 10}, BFD: &config.BFDConfig{}}
	only := func(ok ...netip.Addr) func(string, netip.Addr) bool {
		return func(_ string, nh netip.Addr) bool { return slices.Contains(ok, nh) }
	}
	groups := func(rt config.Route, usable func(string, netip.Addr) bool) []rib.StaticGroup {
		t.Helper()
		e, ok := staticEntry("main", bfDest, rt, usable)
		if !ok {
			t.Fatalf("no entry for %+v", rt)
		}
		if e.Static == nil || e.NextHop.IsValid() || e.NextHops != nil {
			t.Fatalf("not held as groups: %+v", e)
		}
		return e.Static.Groups
	}

	want := []rib.StaticGroup{
		{Distance: 1, NextHops: []netip.Addr{h1, h2}, Weights: []uint16{3, 1}, Labels: [][]uint32{{100}, {200}}},
		{Distance: 10, NextHops: []netip.Addr{h3}, Weights: []uint16{1}, Labels: [][]uint32{{300}}},
	}
	if g := groups(rt, only(h1, h2, h3)); !reflect.DeepEqual(g, want) {
		t.Fatalf("all usable:\n got %+v\nwant %+v", g, want)
	}
	if g := groups(rt, only(h2, h3)); len(g) != 2 || !slices.Equal(g[0].NextHops, []netip.Addr{h2}) {
		t.Fatalf("one of the first group usable: %+v", g)
	}
	if g := groups(rt, only(h3)); len(g) != 1 || g[0].Distance != 10 || !slices.Equal(g[0].NextHops, []netip.Addr{h3}) {
		t.Fatalf("only the backup usable: %+v", g)
	}
	if e, ok := staticEntry("main", bfDest, rt, only()); ok {
		t.Fatalf("none usable: %+v", e)
	}

	// Without bfd nothing is asked: every group is there.
	plain := rt
	plain.BFD = nil
	if g := groups(plain, nil); len(g) != 2 {
		t.Fatalf("no bfd: %+v", g)
	}
	// Next-hops of one distance are a route at that distance, as before: one
	// candidate, no groups.
	e, _ := staticEntry("main", bfDest, config.Route{NextHop: h1, Distances: []uint16{250}}, nil)
	if e.Static != nil || e.NextHop != h1 || e.Distance != 250 {
		t.Fatalf("single next-hop: %+v", e)
	}
	e, _ = staticEntry("main", bfDest, config.Route{NextHops: []netip.Addr{h1, h2}, Distances: []uint16{5, 5}}, nil)
	if e.Static != nil || !slices.Equal(e.NextHops, []netip.Addr{h1, h2}) || e.Distance != 5 {
		t.Fatalf("two next-hops of one distance: %+v", e)
	}
}

// In the RIB the backup takes over at its distance and the primary takes the
// prefix back; a route from a source between the two distances wins over the
// backup only.
func TestStaticDistanceFailover(t *testing.T) {
	h1, h3 := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.130")
	c := &config.Config{Routing: config.Routing{Tables: map[string]*config.RouteTable{"main": {Routes: map[netip.Prefix]config.Route{
		bfDest: {NextHop: h1, NextHops: []netip.Addr{h1, h3}, Distances: []uint16{1, 30}, BFD: &config.BFDConfig{}},
	}}}}}
	r := rib.New()
	r.RegisterSource("bgp", 20)
	r.SyncConnected([]rib.Entry{
		{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.0/25"), Source: rib.SourceConnected, If: config.LogicalIf{Device: "a"}},
		{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.128/25"), Source: rib.SourceConnected, If: config.LogicalIf{Device: "b"}},
	})
	up := map[netip.Addr]bool{h1: true, h3: true}
	sync := func() []rib.Op {
		ops, err := r.SyncSource(rib.SourceStatic, staticsOf(c, func(_ string, nh netip.Addr) bool { return up[nh] }))
		if err != nil {
			t.Fatal(err)
		}
		return ops
	}
	via := func(what string, ops []rib.Op, nh netip.Addr, src string) {
		t.Helper()
		if len(ops) != 1 || !ops[0].Add || ops[0].Prefix != bfDest || ops[0].NextHop != nh || ops[0].Source != src {
			t.Fatalf("%s: ops %v, want one add via %s (%s)", what, ops, nh, src)
		}
	}
	via("boot", sync(), h1, rib.SourceStatic)
	// the backup's distance alone: the static candidate is unchanged, nothing to program
	set := func(d ...uint16) {
		rt := c.Routing.Tables["main"].Routes[bfDest]
		rt.Distances = d
		c.Routing.Tables["main"].Routes[bfDest] = rt
	}
	set(1, 40)
	if ops := sync(); len(ops) != 0 {
		t.Fatalf("the unused next-hop's distance reprogrammed: %v", ops)
	}
	// the distance of the next-hop in use: the same path, at another distance
	set(5, 40)
	for _, op := range sync() {
		if op.Prefix == bfDest && op.NextHop != h1 {
			t.Fatalf("the path in use moved: %v", op)
		}
	}
	set(1, 30)
	sync()
	up[h1] = false
	via("primary down", sync(), h3, rib.SourceStatic)
	if ops := sync(); len(ops) != 0 {
		t.Fatalf("a resync with nothing changed: %v", ops)
	}
	up[h1] = true
	via("primary back", sync(), h1, rib.SourceStatic)

	// bgp (20) sits between the primary (1) and the backup (30)
	if ops, err := r.Set(rib.Entry{Table: "main", Prefix: bfDest, Source: "bgp", NextHop: h3}); err != nil || len(ops) != 0 {
		t.Fatalf("bgp under the primary: %v %v", ops, err)
	}
	up[h1] = false
	via("primary down, bgp present", sync(), h3, "bgp")
	up[h1] = true
	via("primary back over bgp", sync(), h1, rib.SourceStatic)
}
