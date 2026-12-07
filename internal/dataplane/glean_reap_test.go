package dataplane

import (
	"testing"
	"time"
)

// A destination on a connected subnet that never answers must give its host
// route back. It did not: the routes are capped per table, so one sweep of
// 16,384 unused addresses filled the table for the life of the process, and
// after it no host the router had not already resolved could be reached --
// including one that had just announced itself.
func TestUnansweredGleanRoutesGiveTheirSlotsBack(t *testing.T) {
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 16, 0)
	fib := dp.ifFib(0)

	for i := 0; i < fib.maxHostRoutes+100; i++ {
		dp.gleanHostRouteIdx(uint32(0x0a011000+i), 0) // the sweep
	}
	if fib.hostRoutes() != fib.maxHostRoutes {
		t.Fatalf("sweep installed %d host routes, want the cap %d", fib.hostRoutes(), fib.maxHostRoutes)
	}

	// Table full. A host that ARPs for the router is known, and must forward.
	const host = 0x0a010042
	mac := [6]byte{2, 0, 0, 0, 0, 0x42}
	if !dp.neighborUpdate(0, host, mac, NeighborReachable, now.Add(neighborTTL)) {
		t.Fatal("learn refused")
	}
	if ai := dp.gleanHostRouteIdx(host, 0); ai == 0 || dp.Adj[ai].L2Len == 0 {
		t.Errorf("a resolved neighbor got no route while the table was full of unanswered ones (ai=%d)", ai)
	}
	// One more address nobody has heard from is still refused: the cap holds.
	if ai := dp.gleanHostRouteIdx(0x0a01ff01, 0); ai != 0 {
		t.Errorf("the cap let an unresolved destination in (ai=%d)", ai)
	}

	dp.NeighborTick(now) // first sight: the wait starts here
	now = now.Add(gleanReapAfter + time.Second)
	dp.NeighborTick(now)

	if fib.hostRoutes() != 1 {
		t.Errorf("%d host routes left after the unanswered ones timed out, want 1 (the resolved host)", fib.hostRoutes())
	}
	if n := len(dp.neighbors); n != 1 {
		t.Errorf("%d neighbor entries left, want 1", n)
	}
	if adj := fib.Lookup(0x0a011005); adj == 0 || dp.Adj[adj].Kind != AdjGlean {
		t.Errorf("a swept address still has its host route")
	}
	if adj := fib.Lookup(host); adj == 0 || dp.Adj[adj].Kind != AdjNexthop || dp.Adj[adj].L2Len == 0 {
		t.Errorf("the resolved host lost its route")
	}
	if ai := dp.gleanHostRouteIdx(0x0a01ff01, 0); ai == 0 {
		t.Errorf("a new destination is still refused after the table drained")
	}
}

// The IPv6 twin: same cap, same leak, its own tick.
func TestUnansweredGlean6RoutesGiveTheirSlotsBack(t *testing.T) {
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)
	fib := dp.ifFib6(0)

	addr := func(i int) IP6 {
		a := ourV6
		a[12], a[13], a[14], a[15] = 0x10, byte(i>>16), byte(i>>8), byte(i)
		return a
	}
	for i := 0; i < fib.maxHostRoutes+100; i++ {
		dp.glean6HostRouteIdx(addr(i), 0)
	}
	if fib.hostRoutes() != fib.maxHostRoutes {
		t.Fatalf("sweep installed %d host routes, want the cap %d", fib.hostRoutes(), fib.maxHostRoutes)
	}
	host := ourV6
	host[15] = 0x42
	if !dp.neighbor6Update(0, host, [6]byte{2, 0, 0, 0, 0, 0x42}, NeighborReachable, now.Add(neighborTTL)) {
		t.Fatal("learn refused")
	}
	if ai := dp.glean6HostRouteIdx(host, 0); ai == 0 || dp.Adj[ai].L2Len == 0 {
		t.Errorf("a resolved neighbor got no route while the table was full of unanswered ones (ai=%d)", ai)
	}

	dp.NeighborTick6(now)
	now = now.Add(gleanReapAfter + time.Second)
	dp.NeighborTick6(now)

	if fib.hostRoutes() != 1 {
		t.Errorf("%d host routes left after the unanswered ones timed out, want 1", fib.hostRoutes())
	}
	if n := len(dp.neighbors6); n != 1 {
		t.Errorf("%d neighbor entries left, want 1", n)
	}
	fresh := addr(1 << 20)
	if ai := dp.glean6HostRouteIdx(fresh, 0); ai == 0 {
		t.Errorf("a new destination is still refused after the table drained")
	}
}

// The reaper takes the glean's route and nothing else. A next hop a route
// points at keeps its adjacency and its neighbor entry however long it stays
// silent (deleting either blackholes the route for good; see withdrawNeighbor),
// and a neighbor that answered and then aged out is reaped like one that never
// answered.
func TestGleanReapLeavesRoutedNextHopsAlone(t *testing.T) {
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 24, 0)
	fib := dp.ifFib(0)

	const nh, aged = 0x0a010002, 0x0a010003
	dp.AddRouteV4(0xc0a80000, 16, nh, 0) // 192.168/16 via a next hop that is silent
	routeAdj := fib.Lookup(0xc0a80001)
	if ai := dp.gleanHostRouteIdx(nh, 0); ai != routeAdj {
		t.Fatalf("the glean route for the next hop has its own adjacency (%d, route %d)", ai, routeAdj)
	}
	dp.gleanHostRouteIdx(aged, 0)
	dp.neighborUpdate(0, aged, [6]byte{2, 0, 0, 0, 0, 3}, NeighborReachable, now.Add(time.Second))
	if fib.hostRoutes() != 2 {
		t.Fatalf("hostRoutes = %d, want 2", fib.hostRoutes())
	}

	for i := 0; i < 3; i++ { // expiry of `aged`, first sight, timeout
		now = now.Add(gleanReapAfter + time.Second)
		dp.NeighborTick(now)
	}

	if fib.hostRoutes() != 0 {
		t.Errorf("hostRoutes = %d after both timed out, want 0", fib.hostRoutes())
	}
	if adj := fib.Lookup(aged); dp.Adj[adj].Kind != AdjGlean {
		t.Errorf("the aged-out neighbor kept its host route")
	}
	if _, ok := dp.neighbors[neighborKey{0, aged}]; ok {
		t.Errorf("the aged-out neighbor kept its entry")
	}
	if got := fib.Lookup(0xc0a80001); got != routeAdj || dp.Adj[got].Kind != AdjNexthop || dp.Adj[got].NextHopIP != nh {
		t.Fatalf("the route via the silent next hop changed: adj %d (was %d)", got, routeAdj)
	}
	nb := dp.neighbors[neighborKey{0, nh}]
	if nb == nil || len(nb.adjs) != 1 {
		t.Fatalf("the routed next hop lost its neighbor entry or its link to the adjacency: %+v", nb)
	}
	// And it still resolves when the next hop finally speaks.
	dp.neighborUpdate(0, nh, [6]byte{2, 0, 0, 0, 0, 2}, NeighborReachable, now.Add(neighborTTL))
	if dp.Adj[routeAdj].L2Len == 0 {
		t.Errorf("the route did not resolve after its next hop answered")
	}
}
