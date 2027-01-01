package dataplane

import (
	"slices"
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
	reapTurns(t, dp, fib.hostRoutes, &now)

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

// reapTurns waits until the routes are due and then runs the worker's turns
// until one route is left. Each turn has to take out 16, and so has each tick.
// There is one every 300 turns, more often than in a worker, so that ticks find
// a list that is not done.
func reapTurns(t *testing.T, dp *Dataplane, routes func() int, now *time.Time) {
	t.Helper()
	tick := func(after time.Duration) {
		*now = now.Add(after)
		dp.NeighborTick(*now)
		dp.NeighborTick6(*now)
	}
	was := routes()
	tick(gleanReapAfter)
	dp.ReapGleans()
	if routes() != was {
		t.Fatalf("%d host routes went too early", was-routes())
	}
	for turn := 0; routes() > 1; turn++ {
		if turn%300 == 0 {
			was = routes()
			if tick(100 * time.Millisecond); routes() != max(1, was-16) {
				t.Fatalf("a tick took out %d host routes, want 16", was-routes())
			}
			if n := len(dp.gleansDue) + len(dp.gleansDue6); n > routes() {
				t.Fatalf("%d are due, and there are %d host routes", n, routes())
			}
		}
		want := max(1, routes()-16)
		if dp.ReapGleans(); routes() != want {
			t.Fatalf("%d host routes are left after a turn, want %d", routes(), want)
		}
	}
	tick(100 * time.Millisecond)
	dp.ReapGleans()
}

// A neighbor that answers between the tick and its turn, or that is asked for
// anew because its route went and came back, keeps its route. So does one that
// somebody else has a route to by then.
func TestGleanReapLooksAgain(t *testing.T) {
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 16, 0)
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)
	v4 := func(i int) uint32 { return uint32(0x0a011000 + i) }
	v6 := func(i int) IP6 { a := ourV6; a[12], a[15] = 0x10, byte(i); return a }
	for i := range 30 {
		dp.gleanHostRouteIdx(v4(i), 0)
		dp.glean6HostRouteIdx(v6(i), 0)
	}
	dp.NeighborTick(now)
	dp.NeighborTick6(now)
	now = now.Add(gleanReapAfter + time.Second)
	dp.NeighborTick(now)
	dp.NeighborTick6(now)
	if len(dp.gleansDue) != 14 || len(dp.gleansDue6) != 14 {
		t.Fatalf("%d and %d are due, want 14 and 14", len(dp.gleansDue), len(dp.gleansDue6))
	}
	mac := [6]byte{2, 0, 0, 0, 0, 1}
	due, due6 := slices.Clone(dp.gleansDue), slices.Clone(dp.gleansDue6)
	dp.neighborUpdate(0, due[0].ip, mac, NeighborReachable, now.Add(neighborTTL))
	dp.neighbor6Update(0, due6[0].ip, mac, NeighborReachable, now.Add(neighborTTL))
	dp.fibDelete4(dp.ifFib(0), due[1].ip, 32)
	dp.fibDelete6(dp.ifFib6(0), due6[1].ip, 128)
	dp.gleanHostRouteIdx(due[1].ip, 0)
	dp.glean6HostRouteIdx(due6[1].ip, 0)
	dp.AddRouteV4(due[2].ip, 32, due[2].ip, 0)
	dp.AddRoute6(due6[2].ip, 128, due6[2].ip, 0)
	// The fourth is a next hop now. What asks for it is that route.
	dp.AddRouteV4(0x0b000000, 8, due[3].ip, 0)
	other := ourV6
	other[0]++
	dp.AddRoute6(mask6(other, 64), 64, due6[3].ip, 0)
	dp.arpPendingOne(&dp.Adj[dp.ifFib(0).Lookup(0x0b000001)])
	dp.ndPendingOne(&dp.Adj[dp.ifFib6(0).Lookup(&other)])
	// The fifth was asked for itself before it became a next hop.
	dp.arpPendingOne(&dp.Adj[dp.ifFib(0).Lookup(due[4].ip)])
	dp.ndPendingOne(&dp.Adj[dp.ifFib6(0).Lookup(&due6[4].ip)])
	dp.AddRouteV4(0x0c000000, 8, due[4].ip, 0)
	other[0]++
	dp.AddRoute6(mask6(other, 64), 64, due6[4].ip, 0)
	dp.ReapGleans()
	if n, n6 := dp.neighbors[due[1]], dp.neighbors6[due6[1]]; n.incompleteSince != 0 || n6.incompleteSince != 0 {
		t.Error("the wait of a new neighbor began before a tick saw it")
	}
	for i := range due {
		kept := dp.Adj[dp.ifFib(0).Lookup(due[i].ip)].Kind == AdjNexthop
		kept6 := dp.Adj[dp.ifFib6(0).Lookup(&due6[i].ip)].Kind == AdjNexthop
		if want := i < 3 || i == 4; kept != want || kept6 != want {
			t.Errorf("address %d has a host route: %v and %v, want %v", i, kept, kept6, want)
		}
	}
}

// An address that comes while a list is not done waits from its first tick on,
// and not from the first tick that makes a new list. A next hop that does not
// answer has no glean route, and is not in the list.
func TestGleanReapWaitStartsDuringAList(t *testing.T) {
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 16, 0)
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)
	v6 := func(i int) IP6 { a := ourV6; a[12], a[15] = 0x10, byte(i); return a }
	add := func(i int) {
		dp.gleanHostRouteIdx(uint32(0x0a011000+i), 0)
		dp.glean6HostRouteIdx(v6(i), 0)
	}
	tick := func(after time.Duration) {
		now = now.Add(after)
		dp.NeighborTick(now)
		dp.NeighborTick6(now)
	}
	dp.adjacencyForNexthop(0x0a012000, 0)
	dp.adjacency6ForNexthop(v6(200), 0)
	for i := range 40 {
		add(i)
	}
	tick(0)
	tick(gleanReapAfter + time.Second)
	if len(dp.gleansDue) != 24 || len(dp.gleansDue6) != 24 {
		t.Fatalf("%d and %d are due, want 24 and 24", len(dp.gleansDue), len(dp.gleansDue6))
	}
	add(40)
	tick(time.Second) // its first
	dp.ReapGleans()
	if n, n6 := dp.ifFib(0).hostRoutes(), dp.ifFib6(0).hostRoutes(); n != 1 || n6 != 1 {
		t.Fatalf("%d and %d host routes, want the new one of each", n, n6)
	}
	tick(gleanReapAfter + time.Second)
	if n, n6 := dp.ifFib(0).hostRoutes(), dp.ifFib6(0).hostRoutes(); n != 0 || n6 != 0 {
		t.Errorf("%d and %d host routes, want none: they waited since the list was done", n, n6)
	}
}

// The tick that lists a route frees the packets that wait for its address, so
// that others find room, and not those that wait for a next hop of another route
// or for an address that is not due.
func TestGleanReapFreesWaitingPackets(t *testing.T) {
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 16, 0)
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)
	v6 := func(i int) IP6 { a := ourV6; a[12], a[15] = 0x10, byte(i); return a }
	glean := func(i int) [2]uint32 {
		return [2]uint32{dp.gleanHostRouteIdx(uint32(0x0a011000+i), 0), dp.glean6HostRouteIdx(v6(i), 0)}
	}
	park := func(i int) {
		t.Helper()
		for _, ai := range glean(i) {
			id, ok := dp.Pool.Alloc()
			if !ok || !dp.parkPending(ai, id) {
				t.Fatal("no room for a packet")
			}
		}
	}
	for i := range 100 {
		glean(i)
	}
	dp.AddRouteV4(0x0b000000, 8, 0x0a011000, 0)
	other := v6(0)
	other[0]++
	dp.AddRoute6(mask6(other, 64), 64, v6(0), 0)
	if ai := glean(0); dp.adjRefs[ai[0]] != 2 || dp.adjRefs[ai[1]] != 2 {
		t.Fatal("rig: the routes share no adjacency")
	}
	dp.NeighborTick(now)
	dp.NeighborTick6(now)
	now = now.Add(gleanReapAfter + time.Second)
	for i := range 101 { // the last one is new
		park(i)
	}
	dp.NeighborTick(now)
	dp.NeighborTick6(now)
	if held := dp.Pool.Cap() - dp.Pool.NumFree(); dp.parked != 4 || held != 4 {
		t.Errorf("%d packets wait and %d buffers are held, want those to the next hop and the new address", dp.parked, held)
	}
	if len(dp.gleansDue) != 83 || len(dp.gleansDue6) != 83 {
		t.Errorf("%d and %d are due, want 83 and 83", len(dp.gleansDue), len(dp.gleansDue6))
	}
	// The next hop's own routes went in the tick, so that without the others
	// nothing holds it, and no packet can go there any more.
	dp.fibDelete4(dp.ifFib(0), 0x0b000000, 8)
	dp.fibDelete6(dp.ifFib6(0), mask6(other, 64), 64)
	if dp.parked != 2 {
		t.Errorf("%d packets wait after the next hop's routes are gone, want the 2 to the new address", dp.parked)
	}
}

// From the tick on that lets it go an address is like one that has no route yet,
// also while an earlier list is not done: its packets wait no more, the next one
// asks for it at once and waits, and its route then stays for as long as a new one.
func TestGleanReapAskedAnew(t *testing.T) {
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 16, 0)
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)
	v4 := func(i int) uint32 { return uint32(0x0a011000 + i) }
	v6 := func(i int) IP6 { a := ourV6; a[12], a[15] = 0x10, byte(i); return a }
	ask := func(from, to int) {
		t.Helper()
		for i := from; i < to; i++ {
			for _, ai := range []uint32{dp.gleanHostRouteIdx(v4(i), 0), dp.glean6HostRouteIdx(v6(i), 0)} {
				id, ok := dp.Pool.Alloc()
				if !ok || !dp.parkPending(ai, id) {
					t.Fatal("no room for a packet")
				}
				if adj := &dp.Adj[ai]; adj.V6 {
					dp.ndPendingOne(adj)
				} else {
					dp.arpPendingOne(adj)
				}
			}
		}
	}
	tick := func(after time.Duration) {
		now = now.Add(after)
		dp.NeighborTick(now)
		dp.NeighborTick6(now)
	}
	check := func(when string, routes, waiting int, requests uint64) {
		t.Helper()
		n, n6 := dp.ifFib(0).hostRoutes(), dp.ifFib6(0).hostRoutes()
		if n != routes || n6 != routes || dp.parked != 2*waiting {
			t.Errorf("%s: %d and %d routes and %d packets, want %d of each and %d", when, n, n6, dp.parked, routes, 2*waiting)
		}
		if dp.Arp.RequestsSent != requests || dp.Nd.SolSent != requests {
			t.Errorf("%s: %d and %d were asked for, want %d", when, dp.Arp.RequestsSent, dp.Nd.SolSent, requests)
		}
	}
	ask(0, 60)
	tick(0)
	tick(time.Second)
	ask(60, 100)
	tick(0)
	tick(pendSweepAfter + time.Second) // their first packets have waited for too long
	now = now.Add(gleanReapAfter - pendSweepAfter - 1100*time.Millisecond)
	ask(0, 100)
	check("before", 100, 100, 200)
	tick(0) // the first 60 are due, 16 of them go
	check("the first are due", 84, 40, 200)
	tick(200 * time.Millisecond) // the others, and the list is not done
	check("the others are due", 68, 0, 200)
	ask(60, 100)
	check("asked anew", 68, 40, 240)
	for range 10 {
		tick(100 * time.Millisecond)
		dp.ReapGleans()
	}
	check("after the list", 40, 40, 240)
	// The first of those ticks began the wait.
	tick(gleanReapAfter - 900*time.Millisecond)
	check("before their time", 40, 0, 240)
	tick(time.Millisecond)
	check("in time", 24, 0, 240)
	for range 2 {
		dp.ReapGleans()
	}
	check("after their time", 0, 0, 240)
}

// A neighbor that an MPLS route uses outlives its glean route. If it gets a new
// one, that stays, and so does the packet that waits there.
func TestGleanReapMPLSNextHop(t *testing.T) {
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 16, 0)
	const hop = 0x0a011000
	dp.adjRetain(dp.adjacencyForNexthopMpls(hop, 0))
	dp.arpPendingOne(&dp.Adj[dp.gleanHostRouteIdx(hop, 0)])
	dp.NeighborTick(now)
	now = now.Add(gleanReapAfter + time.Second)
	dp.NeighborTick(now)
	nb := dp.neighbors[neighborKey{0, hop}]
	if n := dp.ifFib(0).hostRoutes(); n != 0 || nb == nil {
		t.Fatalf("%d host routes, neighbor %v, want only the neighbor", n, nb)
	}
	ai := dp.gleanHostRouteIdx(hop, 0)
	id, ok := dp.Pool.Alloc()
	if !ok || !dp.parkPending(ai, id) {
		t.Fatal("no room for a packet")
	}
	dp.arpPendingOne(&dp.Adj[ai])
	now = now.Add(100 * time.Millisecond)
	dp.NeighborTick(now)
	dp.ReapGleans()
	if n := dp.ifFib(0).hostRoutes(); n != 1 || dp.parked != 1 {
		t.Errorf("%d host routes and %d packets, want the new route and its packet", n, dp.parked)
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
	reapTurns(t, dp, fib.hostRoutes, &now)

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
