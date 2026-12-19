package engine

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// A route's next-hops of the lowest distance are the ones held, at that
// distance, with their weights and labels; among the usable ones when the
// route has bfd, so a worse next-hop takes over and gives back.
func TestStaticsLowestDistance(t *testing.T) {
	h1, h2, h3 := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.6")
	rt := config.Route{NextHop: h1, NextHops: []netip.Addr{h1, h2, h3}, Weights: []uint16{3, 1, 1},
		Labels: [][]uint32{{100}, {200}, {300}}, Distances: []uint16{1, 1, 10}, BFD: &config.BFDConfig{}}
	only := func(ok ...netip.Addr) func(string, netip.Addr) bool {
		return func(_ string, nh netip.Addr) bool { return slices.Contains(ok, nh) }
	}
	got := func(rt config.Route, usable func(string, netip.Addr) bool) rib.Entry {
		t.Helper()
		e, ok := staticEntry("main", bfDest, rt, usable)
		if !ok {
			t.Fatalf("no entry for %+v", rt)
		}
		return e
	}

	e := got(rt, only(h1, h2, h3))
	if !slices.Equal(e.NextHops, []netip.Addr{h1, h2}) || e.NextHop != h1 || e.Distance != 1 ||
		!slices.Equal(e.Weights, []uint16{3, 1}) || !reflect.DeepEqual(e.Labels, [][]uint32{{100}, {200}}) {
		t.Fatalf("all usable: %+v", e)
	}
	if e := got(rt, only(h2, h3)); e.NextHop != h2 || len(e.NextHops) > 1 || e.Distance != 1 {
		t.Fatalf("one of the best group usable: %+v", e)
	}
	e = got(rt, only(h3))
	if e.NextHop != h3 || len(e.NextHops) > 1 || e.Distance != 10 || e.Weights != nil || !reflect.DeepEqual(e.Labels, [][]uint32{{300}}) {
		t.Fatalf("only the backup usable: %+v", e)
	}
	if e, ok := staticEntry("main", bfDest, rt, only()); ok {
		t.Fatalf("none usable: %+v", e)
	}

	// Without bfd nothing is asked: the best group is the route.
	plain := rt
	plain.BFD = nil
	if e := got(plain, nil); !slices.Equal(e.NextHops, []netip.Addr{h1, h2}) || e.Distance != 1 {
		t.Fatalf("no bfd: %+v", e)
	}
	// One next-hop with a distance is a static route at that distance.
	if e := got(config.Route{NextHop: h1, Distances: []uint16{250}}, nil); e.NextHop != h1 || e.Distance != 250 {
		t.Fatalf("single next-hop: %+v", e)
	}
	// A distance on a next-hop that is not in use changes nothing in the RIB.
	other := rt
	other.Distances = []uint16{1, 1, 20}
	if a, b := got(rt, only(h1, h2, h3)), got(other, only(h1, h2, h3)); !reflect.DeepEqual(a, b) {
		t.Fatalf("the backup's distance changed the entry:\n%+v\n%+v", a, b)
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
