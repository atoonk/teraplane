package dataplane

import (
	"testing"
	"time"
)

// hroRig is a forwarder with 10.1.0.1/24 and 2001:db8::1/64 on interface 0
// and a bare interface 1 that has only a gateway address, the way a pod's
// port is wired (no connected prefix).
func hroRig(t *testing.T) (*Dataplane, *time.Time) {
	t.Helper()
	now := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 24, 0)
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)
	dp.SetInterfaceAddr(1, 0xa9fe0101) // 169.254.1.1, local only
	return dp, &now
}

// hroTicks runs the neighbor ticks of both families over a span long enough
// for an unanswered entry to be reaped twice over.
func hroTicks(dp *Dataplane, now *time.Time) {
	for i := 0; i < 3; i++ {
		dp.NeighborTick(*now)
		dp.NeighborTick6(*now)
		*now = now.Add(gleanReapAfter + time.Second)
	}
	dp.NeighborTick(*now)
	dp.NeighborTick6(*now)
}

// A pod's /32 is installed when its port is attached, with the pod as its own
// next hop, on an interface that has no connected prefix. That is the shape
// the reaper took for a glean's host route. A pod that sent nothing for ten
// seconds after its port came up (a server waiting for its first connection)
// lost the only route to it, and nothing put it back.
func TestReaperLeavesAPodRouteAlone(t *testing.T) {
	const pod = 0x0a2c000a // 10.44.0.10
	check := func(t *testing.T, dp *Dataplane, when string) {
		t.Helper()
		fib := dp.ifFib(1)
		adj := fib.Lookup(pod)
		if adj == 0 || dp.Adj[adj].Kind != AdjNexthop || dp.Adj[adj].IfID != 1 || dp.Adj[adj].NextHopIP != pod {
			t.Fatalf("%s: the pod's route is gone (lookup gives adjacency %d)", when, adj)
		}
		if fib.hostRoutes() != 0 {
			t.Errorf("%s: host-route count %d, want 0: no glean installed anything", when, fib.hostRoutes())
		}
	}

	t.Run("never spoke", func(t *testing.T) {
		dp, now := hroRig(t)
		dp.AddRouteV4(pod, 32, pod, 1)
		check(t, dp, "after attach")
		hroTicks(dp, now)
		check(t, dp, "after 30 s of silence")
		// And it resolves when the pod finally sends something.
		dp.neighborUpdate(1, pod, [6]byte{2, 0, 0, 0, 0, 0x0a}, NeighborReachable, now.Add(neighborTTL))
		if adj := dp.ifFib(1).Lookup(pod); dp.Adj[adj].L2Len == 0 {
			t.Error("the pod's route did not resolve once the pod spoke")
		}
	})
	t.Run("spoke, then aged out", func(t *testing.T) {
		dp, now := hroRig(t)
		dp.AddRouteV4(pod, 32, pod, 1)
		dp.neighborUpdate(1, pod, [6]byte{2, 0, 0, 0, 0, 0x0a}, NeighborReachable, now.Add(time.Second))
		hroTicks(dp, now)
		check(t, dp, "after the neighbor entry expired")
	})
}

// The same shape on a connected subnet: a route to a host through the host
// itself. The reaper deleted it and counted a glean route down that had never
// been counted up.
func TestReaperLeavesAHostRouteViaItselfAlone(t *testing.T) {
	dp, now := hroRig(t)
	fib := dp.ifFib(0)
	const host, swept = 0x0a010005, 0x0a010063
	dp.AddRouteV4(host, 32, host, 0)
	if dp.gleanHostRouteIdx(swept, 0) == 0 {
		t.Fatal("control: glean host route refused")
	}
	if fib.hostRoutes() != 1 {
		t.Fatalf("control: host-route count %d, want 1", fib.hostRoutes())
	}
	hroTicks(dp, now)
	if _, ok := fib.routes[v4key{host, 32}]; !ok {
		t.Error("the configured host route was reaped")
	}
	if _, ok := fib.routes[v4key{swept, 32}]; ok {
		t.Error("control: the unanswered glean route was not reaped")
	}
	if fib.hostRoutes() != 0 {
		t.Errorf("host-route count %d, want 0", fib.hostRoutes())
	}

	// IPv6.
	fib6 := dp.ifFib6(0)
	h6, s6 := ourV6, ourV6
	h6[15], s6[15] = 5, 0x63
	dp.AddRoute6(h6, 128, h6, 0)
	if dp.glean6HostRouteIdx(s6, 0) == 0 {
		t.Fatal("control: IPv6 glean host route refused")
	}
	hroTicks(dp, now)
	if _, ok := fib6.routes[v6key{h6, 128}]; !ok {
		t.Error("the configured IPv6 host route was reaped")
	}
	if _, ok := fib6.routes[v6key{s6, 128}]; ok {
		t.Error("control: the unanswered IPv6 glean route was not reaped")
	}
	if fib6.hostRoutes() != 0 {
		t.Errorf("IPv6 host-route count %d, want 0", fib6.hostRoutes())
	}
}

// Removing a connected prefix takes the glean host routes under it, and only
// those. A route somebody else put at a /32 in that range, through the host
// itself, went with them.
func TestConnectedRemovalLeavesAHostRouteViaItselfAlone(t *testing.T) {
	dp, _ := hroRig(t)
	fib := dp.ifFib(0)
	const host, gleaned = 0x0a010005, 0x0a010063
	dp.AddRouteV4(host, 32, host, 0)
	dp.gleanHostRouteIdx(gleaned, 0)
	dp.RemoveConnected4(0, 0x0a010000, 24, nil)
	if _, ok := fib.routes[v4key{host, 32}]; !ok {
		t.Error("the configured host route went with the connected prefix")
	}
	if _, ok := fib.routes[v4key{gleaned, 32}]; ok {
		t.Error("control: the glean host route stayed")
	}
	if fib.hostRoutes() != 0 {
		t.Errorf("host-route count %d, want 0", fib.hostRoutes())
	}

	fib6 := dp.ifFib6(0)
	h6, g6 := ourV6, ourV6
	h6[15], g6[15] = 5, 0x63
	dp.AddRoute6(h6, 128, h6, 0)
	dp.glean6HostRouteIdx(g6, 0)
	dp.RemoveConnected6(0, mask6(ourV6, 64), 64, nil)
	if _, ok := fib6.routes[v6key{h6, 128}]; !ok {
		t.Error("the configured IPv6 host route went with the connected prefix")
	}
	if _, ok := fib6.routes[v6key{g6, 128}]; ok {
		t.Error("control: the IPv6 glean host route stayed")
	}
	if fib6.hostRoutes() != 0 {
		t.Errorf("IPv6 host-route count %d, want 0", fib6.hostRoutes())
	}
}

// A glean host route that a routed /32 replaces stops being a glean host
// route. The count did not follow: each time a host route to an address
// arrived over a glean's and left again, one slot of the table's budget was
// gone for the life of the process. Once the budget is used up, no host the
// router has not already resolved can be reached.
func TestHostRouteBudgetFollowsTheSlot(t *testing.T) {
	dp, _ := hroRig(t)
	fib := dp.ifFib(0)
	const host, nh = 0x0a010005, 0x0a010002
	for i := 0; i < fib.maxHostRoutes; i++ {
		if dp.gleanHostRouteIdx(host, 0) == 0 {
			t.Fatalf("round %d: the glean was refused with %d host routes counted and none in the table",
				i, fib.hostRoutes())
		}
		dp.AddRouteV4(host, 32, nh, 0)     // a routed /32 takes the slot
		dp.DeleteRouteV4ByFib(0, host, 32) // and is withdrawn
	}
	if fib.hostRoutes() != 0 {
		t.Errorf("host-route count %d with no host route in the table", fib.hostRoutes())
	}
	if dp.gleanHostRouteIdx(0x0a010063, 0) == 0 {
		t.Error("a new destination is refused: the budget is used up by routes that no longer exist")
	}

	fib6 := dp.ifFib6(0)
	h6, nh6 := ourV6, ourV6
	h6[15], nh6[15] = 5, 2
	for i := 0; i < 5; i++ {
		dp.glean6HostRouteIdx(h6, 0)
		dp.AddRoute6(h6, 128, nh6, 0)
		dp.DeleteRoute6ByFib(0, h6, 128)
	}
	if fib6.hostRoutes() != 0 {
		t.Errorf("IPv6 host-route count %d with no host route in the table", fib6.hostRoutes())
	}

	// The slot changing hands without changing its adjacency: a route to the
	// host through the host is the same adjacency the glean used.
	before := fib.hostRoutes()
	dp.gleanHostRouteIdx(host, 0)
	if fib.hostRoutes() != before+1 {
		t.Fatalf("control: host-route count %d after a glean, want %d", fib.hostRoutes(), before+1)
	}
	dp.AddRouteV4(host, 32, host, 0)
	if fib.hostRoutes() != before {
		t.Errorf("host-route count %d after a routed /32 took the glean's slot with the same adjacency, want %d",
			fib.hostRoutes(), before)
	}
}

// A routed /32 that replaces a glean's host route is the router's route from
// then on, whatever it points at: the reaper and the removal of the connected
// prefix leave it, and it is not counted against the glean budget.
func TestARouteThatReplacedAGleanIsNotAGleans(t *testing.T) {
	dp, now := hroRig(t)
	fib, fib6 := dp.ifFib(0), dp.ifFib6(0)
	const host, nh = 0x0a010005, 0x0a010002
	h6, nh6 := ourV6, ourV6
	h6[15], nh6[15] = 5, 2

	dp.gleanHostRouteIdx(host, 0)
	dp.glean6HostRouteIdx(h6, 0)
	if fib.hostRoutes() != 1 || fib6.hostRoutes() != 1 {
		t.Fatalf("control: host-route counts %d and %d, want 1 and 1", fib.hostRoutes(), fib6.hostRoutes())
	}
	dp.AddRouteV4(host, 32, nh, 0)
	dp.AddRoute6(h6, 128, nh6, 0)
	if fib.hostRoutes() != 0 || fib6.hostRoutes() != 0 {
		t.Errorf("host-route counts %d and %d while routed /32s hold the slots, want 0 and 0",
			fib.hostRoutes(), fib6.hostRoutes())
	}
	// Both next hops resolve, so nothing here is an unanswered entry of its
	// own; the hosts themselves never answer.
	dp.neighborUpdate(0, nh, [6]byte{2, 0, 0, 0, 0, 2}, NeighborReachable, now.Add(time.Hour))
	hroTicks(dp, now)
	if r, ok := fib.routes[v4key{host, 32}]; !ok || dp.Adj[r.adj].NextHopIP != nh {
		t.Error("the routed /32 that replaced a glean's was reaped")
	}
	if adj, ok := fib6.routes[v6key{h6, 128}]; !ok || dp.Adj[adj].NextHop6 != nh6 {
		t.Error("the routed /128 that replaced a glean's was reaped")
	}

	// Same-adjacency hand-over in IPv6, then the connected prefix goes.
	g6 := ourV6
	g6[15] = 0x63
	dp.glean6HostRouteIdx(g6, 0)
	dp.AddRoute6(g6, 128, g6, 0)
	if fib6.hostRoutes() != 0 {
		t.Errorf("IPv6 host-route count %d after a routed /128 took the glean's slot with the same adjacency", fib6.hostRoutes())
	}
	dp.RemoveConnected4(0, 0x0a010000, 24, nil)
	dp.RemoveConnected6(0, mask6(ourV6, 64), 64, nil)
	if _, ok := fib.routes[v4key{host, 32}]; !ok {
		t.Error("the routed /32 that replaced a glean's went with the connected prefix")
	}
	for _, k := range []IP6{h6, g6} {
		if _, ok := fib6.routes[v6key{k, 128}]; !ok {
			t.Errorf("the routed /128 %x that replaced a glean's went with the connected prefix", k[15])
		}
	}
}

// The mark is per table; a neighbor entry and a connected prefix are per
// interface. Two interfaces of one table can both know an address, and one
// interface can have two prefixes. The reaper and the removal act on the glean
// route that is theirs.
func TestGleanRouteCleanupKeepsToItsInterfaceAndPrefix(t *testing.T) {
	dp, now := hroRig(t)
	fib, fib6 := dp.ifFib(0), dp.ifFib6(0)
	const host = 0x0a010005
	h6 := ourV6
	h6[15] = 5
	mac := [6]byte{2, 0, 0, 0, 0, 5}

	// A resolved host on interface 0, and an entry for the same address on
	// interface 1 that never answers (a route through it there).
	dp.gleanHostRouteIdx(host, 0)
	dp.glean6HostRouteIdx(h6, 0)
	dp.neighborUpdate(0, host, mac, NeighborReachable, now.Add(time.Hour))
	dp.neighbor6Update(0, h6, mac, NeighborReachable, now.Add(time.Hour))
	dp.AddRouteV4(0xc6336400, 24, host, 1)
	far := ip6(0x20, 0x01, 0x0d, 0xb8, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	dp.AddRoute6(far, 48, h6, 1)
	hroTicks(dp, now)
	if r, ok := fib.routes[v4key{host, 32}]; !ok || dp.Adj[r.adj].IfID != 0 {
		t.Error("the unanswered entry on interface 1 reaped interface 0's glean route")
	}
	if adj, ok := fib6.routes[v6key{h6, 128}]; !ok || dp.Adj[adj].IfID != 0 {
		t.Error("the unanswered IPv6 entry on interface 1 reaped interface 0's glean route")
	}
	if fib.hostRoutes() != 1 || fib6.hostRoutes() != 1 {
		t.Errorf("host-route counts %d and %d, want 1 and 1", fib.hostRoutes(), fib6.hostRoutes())
	}

	// A second prefix on interface 0, with a glean route of its own. Taking
	// it away leaves the first prefix's.
	second6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	g6 := second6
	g6[15] = 9
	dp.AddConnectedV4(0x0a020000, 24, 0)
	dp.AddConnected6(second6, 64, 0)
	dp.gleanHostRouteIdx(0x0a020009, 0)
	dp.glean6HostRouteIdx(g6, 0)
	if fib.hostRoutes() != 2 || fib6.hostRoutes() != 2 {
		t.Fatalf("control: host-route counts %d and %d, want 2 and 2", fib.hostRoutes(), fib6.hostRoutes())
	}
	dp.RemoveConnected4(0, 0x0a020000, 24, nil)
	dp.RemoveConnected6(0, second6, 64, nil)
	if _, ok := fib.routes[v4key{0x0a020009, 32}]; ok {
		t.Error("control: the removed prefix's glean route stayed")
	}
	if _, ok := fib6.routes[v6key{g6, 128}]; ok {
		t.Error("control: the removed IPv6 prefix's glean route stayed")
	}
	if _, ok := fib.routes[v4key{host, 32}]; !ok {
		t.Error("removing one prefix took the glean route under the interface's other prefix")
	}
	if _, ok := fib6.routes[v6key{h6, 128}]; !ok {
		t.Error("removing one IPv6 prefix took the glean route under the interface's other prefix")
	}
}

// A detached pod port withdraws the pod's /32. It used to delete whatever the
// slot held. When the address had moved to a second port before the first was
// detached, the detach removed the route to the new port.
func TestPodPortWithdrawsOnlyItsOwnHostRoute(t *testing.T) {
	const pod = 0x0a2c000a
	dp, _ := hroRig(t)
	two := dp.AddInterface(1, 0) // a second pod port, interface 2
	dp.AddRouteV4(pod, 32, pod, 1)
	dp.AddRouteV4(pod, 32, pod, two) // the address moves
	dp.DeleteHostRouteV4(pod, 1)     // the old port is detached
	fib := dp.ifFib(two)
	if adj := fib.Lookup(pod); adj == 0 || dp.Adj[adj].IfID != two {
		t.Errorf("detaching the old port removed the route to the new one (lookup gives adjacency %d)", adj)
	}
	dp.DeleteHostRouteV4(pod, two)
	if adj := fib.Lookup(pod); adj != 0 {
		t.Errorf("control: the owner's delete left the route (adjacency %d)", adj)
	}

	// A routed /32 that took the slot is not the port's either.
	dp.AddRouteV4(pod, 32, pod, 1)
	dp.AddRouteV4(pod, 32, 0x0a010002, 0)
	dp.DeleteHostRouteV4(pod, 1)
	if adj := fib.Lookup(pod); adj == 0 || dp.Adj[adj].NextHopIP != 0x0a010002 {
		t.Errorf("detaching the port removed a route through another interface (lookup gives adjacency %d)", adj)
	}

	// Nor is a route to the same host through the same interface that is not
	// a route through the host itself, nor a less specific one.
	dp.AddRouteV4(pod, 32, 0x0a2c0001, 1)
	dp.DeleteHostRouteV4(pod, 1)
	if adj := fib.Lookup(pod); adj == 0 || dp.Adj[adj].NextHopIP != 0x0a2c0001 {
		t.Errorf("the port's withdrawal removed a /32 through another next hop (adjacency %d)", adj)
	}
	dp.DeleteRouteV4(pod, 32, 1)
	dp.AddRouteV4(pod&0xffffff00, 24, 0x0a010002, 0)
	dp.DeleteHostRouteV4(pod, 1)
	if adj := fib.Lookup(pod); adj == 0 {
		t.Error("the port's withdrawal removed a covering /24")
	}

	// The adjacency reference goes with the route: no leak across attach and
	// detach.
	base, _ := dp.AdjInUse()
	for i := 0; i < 100; i++ {
		dp.AddRouteV4(pod, 32, pod, 1)
		dp.DeleteHostRouteV4(pod, 1)
	}
	if got, _ := dp.AdjInUse(); got != base {
		t.Errorf("adjacencies in use %d after 100 attach/detach rounds, want %d", got, base)
	}
}
