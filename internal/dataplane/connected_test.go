package dataplane

import "testing"

func slotPlan(up bool) ConnectedPlan {
	return ConnectedPlan{
		Slots: map[ConnectedKey]ConnectedOwner{
			connected4(0, soNet, 24):   {0, up},
			connected6(0, soAddr6, 64): {0, up},
		}, Down: map[uint16]bool{0: !up},
	}
}

func TestConnectedLinkChange(t *testing.T) {
	dp := soRig6(t)
	net6 := mask6(soAddr6, 64)
	check := func(base, host string) {
		t.Helper()
		if v4, v6 := soSlot4(dp, soNet, 24), soSlot6(dp, net6, 64); v4 != base || v6 != base {
			t.Fatalf("connected %s/%s want %s", v4, v6, base)
		}
		if v4, v6 := soSlot4(dp, soHost, 32), soSlot6(dp, soHost6, 128); v4 != host || v6 != host {
			t.Fatalf("host %s/%s want %s", v4, v6, host)
		}
		if soSlot4(dp, soAddr, 32) != "local" || soSlot6(dp, soAddr6, 128) != "local" {
			t.Fatal("lost a local route")
		}
	}
	base, _ := dp.AdjInUse()
	for i := 0; i < 4; i++ {
		dp.gleanHostRouteIdx(soHost, 0)
		dp.glean6HostRouteIdx(soHost6, 0)
		check("connected", "next-hop")
		dp.ReconcileConnected(slotPlan(false))
		check("nothing", "nothing")
		dp.RestoreAddrRoute4(0, soNet, 24, 0)
		dp.RestoreAddrRoute6(0, net6, 64, 0)
		dp.AddConnectedV4(soNet, 24, 0)
		dp.AddConnected6(net6, 64, 0)
		check("nothing", "nothing")
		dp.AddRouteV4Discard(0, soNet, 24)
		dp.AddRoute6Discard(0, net6, 64)
		dp.ReconcileConnected(slotPlan(false))
		check("discard", "nothing")
		dp.ReconcileConnected(slotPlan(true))
		dp.DeleteRouteV4ByFib(0, soNet, 24)
		dp.DeleteRoute6ByFib(0, net6, 64)
		dp.ReconcileConnected(slotPlan(true))
		check("connected", "nothing")
		if n, _ := dp.AdjInUse(); n != base {
			t.Fatalf("adjacencies %d, began with %d", n, base)
		}
	}
}

func TestConnectedExactClaims(t *testing.T) {
	dp := soRig6(t)
	dp.ReconcileConnected(slotPlan(false))
	// Retire the prefix without removing the IP (a prefix-length change).
	dp.RemoveConnected4(0, soNet, 24, nil)
	dp.RemoveConnected6(0, soAddr6, 64, nil)
	dp.AddConnectedV4(soNet, 16, 0)
	dp.AddConnected6(soAddr6, 48, 0)
	dp.ReconcileConnected(slotPlan(true)) // stale instruction for the old lengths
	dp.RestoreAddrRoute4(0, soNet, 24, 0)
	dp.RestoreAddrRoute6(0, soAddr6, 64, 0)
	if soSlot4(dp, soNet, 24) != "nothing" || soSlot6(dp, soAddr6, 64) != "nothing" {
		t.Fatal("resurrected a removed subnet")
	}
	wide := ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{
		connected4(0, soNet, 16): {0, true}, connected6(0, soAddr6, 48): {0, true},
	}}
	dp.ReconcileConnected(wide)
	if soSlot4(dp, soNet, 16) != "connected" || soSlot6(dp, soAddr6, 48) != "connected" {
		t.Fatal("lost the new claims")
	}
}

func TestConnectedLinkVRRP(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.ReconcileConnected(ConnectedPlan{Down: map[uint16]bool{0: true}})
	dp.SetVRRP(0, []VRRPGroup{
		{VRID: 1, Active: true, Addrs4: []uint32{soAddr}, Bits4: []uint8{24}},
		{VRID: 1, V6: true, Active: true, Addrs6: []IP6{soAddr6}, Bits6: []uint8{64}},
	})
	dp.VRRPSettle(0, nil, nil)
	check := func(want string) {
		t.Helper()
		if got4, got6 := soSlot4(dp, soNet, 24), soSlot6(dp, soAddr6, 64); got4 != want || got6 != want {
			t.Fatalf("VRRP slots %s/%s want %s", got4, got6, want)
		}
	}
	check("nothing")
	dp.ReconcileConnected(slotPlan(true))
	check("connected")
	dp.ReconcileConnected(slotPlan(false))
	dp.VRRPSettle(0, nil, nil)
	check("nothing")
	dp.SetVRRP(0, nil)
	dp.ReconcileConnected(slotPlan(true))
	check("nothing")
}

func TestConnectedTransfer(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	for id := range uint16(2) {
		dp.SetPortMAC(id, [6]byte{2, 0, 0, 0, 0, byte(id + 1)})
		dp.SetInterfaceAddr(id, soAddr+uint32(id))
		dp.AddConnectedV4(soNet, 24, id)
	}
	slot := connected4(0, soNet, 24)
	for _, id := range []uint16{0, 1, 0} {
		dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {id, true}}})
		dp.AddConnectedV4(soNet, 24, 1-id) // other interface reasserts its claim
		if h := dp.ifFib(id).Lookup(soHost); !dp.ownsConnected(h, id) {
			t.Fatalf("wrong owner, want %d", id)
		}
		dp.gleanHostRouteIdx(soHost, id)
	}
}

// A plan carries every slot, and nearly all of them are unchanged from the
// plan before. Such a slot is left alone: taking its route out and putting it
// back would flush the host routes of every neighbor resolved under it.
func TestConnectedUnchangedSlotKeepsNeighbors(t *testing.T) {
	dp := soRig6(t)
	plan := slotPlan(true)
	dp.ReconcileConnected(plan)
	dp.gleanHostRouteIdx(soHost, 0)
	dp.glean6HostRouteIdx(soHost6, 0)
	other := slotPlan(true) // another plan: an interface elsewhere went down
	other.Down[7] = true
	for _, p := range []ConnectedPlan{plan, other, plan} {
		dp.ReconcileConnected(p)
		if v4, v6 := soSlot4(dp, soHost, 32), soSlot6(dp, soHost6, 128); v4 != "next-hop" || v6 != "next-hop" {
			t.Fatalf("a plan that keeps the owner flushed its neighbors' host routes: v4 %s, v6 %s", v4, v6)
		}
	}
}

// A stamped plan is walked once. The engine sends the plan again on every
// sync, and the walk costs every slot on every worker.
func TestConnectedPlanWalkedOnce(t *testing.T) {
	dp := soRig6(t)
	plan := slotPlan(true)
	plan.Rev = 7
	dp.ReconcileConnected(plan)
	// Take the route out behind the plan's back: a walk puts it back, so
	// the slot says whether one ran.
	empty := func() { dp.fibDelete4(dp.ifFib(0), soNet, 24) }
	empty()
	dp.ReconcileConnected(plan)
	if got := soSlot4(dp, soNet, 24); got != "nothing" {
		t.Fatalf("the same revision was walked again: slot holds %s", got)
	}
	next := slotPlan(true)
	next.Rev = 8
	dp.ReconcileConnected(next)
	if got := soSlot4(dp, soNet, 24); got != "connected" {
		t.Fatalf("a new revision was not walked: slot holds %s", got)
	}
	empty()
	dp.ReconcileConnected(slotPlan(true)) // unstamped: always walked
	if got := soSlot4(dp, soNet, 24); got != "connected" {
		t.Fatalf("an unstamped plan was not walked: slot holds %s", got)
	}
	// A worker that has applied nothing takes any revision.
	fresh := soRig6(t)
	fresh.fibDelete4(fresh.ifFib(0), soNet, 24)
	fresh.ReconcileConnected(next)
	if got := soSlot4(fresh, soNet, 24); got != "connected" {
		t.Fatalf("a new worker did not walk its first plan: slot holds %s", got)
	}
}

func twoPortRig(t *testing.T) (*Dataplane, ConnectedKey) {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	for id := range uint16(2) {
		dp.SetPortMAC(id, [6]byte{2, 0, 0, 0, 0, byte(id + 1)})
		dp.SetInterfaceAddr(id, soAddr+uint32(id))
	}
	return dp, connected4(0, soNet, 24)
}

// slotIf names the interface whose connected route holds 10.2.0.0/24 in the
// default table, or -1.
func slotIf(dp *Dataplane) int {
	r, ok := dp.v4Fibs[dp.V4FibIndex(0)].routes[v4key{soNet, 24}]
	if a, lc := dp.lifecycleRoute(r.adj); ok && lc && a.Kind != AdjLocal {
		return int(a.IfID)
	}
	return -1
}

// The plan can name an owner before the commit has given it the address. The
// interface that holds the route keeps it, with its neighbors, until then.
func TestConnectedOwnerWithoutItsAddressYet(t *testing.T) {
	dp, slot := twoPortRig(t)
	dp.AddConnectedV4(soNet, 24, 0)
	dp.gleanHostRouteIdx(soHost, 0)
	dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {1, true}}})
	if got := slotIf(dp); got != 0 {
		t.Fatalf("the route left interface 0 for an owner with no address: owner %d", got)
	}
	if got := soSlot4(dp, soHost, 32); got != "next-hop" {
		t.Fatalf("the neighbors of the interface that still holds the route were flushed: %s", got)
	}
	dp.AddConnectedV4(soNet, 24, 1) // the commit reaches the owner's address
	if got := slotIf(dp); got != 1 {
		t.Fatalf("the owner added its address and the route is on %d", got)
	}
	if got := soSlot4(dp, soHost, 32); got != "nothing" {
		t.Fatalf("a host route of the former holder survived the transfer: %s", got)
	}
}

// A claim is for one table. An interface that has moved to another table
// still holds its old claim until the move re-adds its addresses, and the
// plan must not put a route for it back into the table it left.
func TestConnectedOwnerBoundToAnotherTable(t *testing.T) {
	dp := soRig6(t)
	net6 := mask6(soAddr6, 64)
	dp.ReconcileConnected(slotPlan(false))
	dp.BindInterfaceV4Fib(0, 5)
	dp.BindInterfaceV6Fib(0, 5)
	dp.ReconcileConnected(slotPlan(true))
	main4, main6 := dp.v4Fibs[dp.V4FibIndex(0)], dp.v6Fibs[dp.V6FibIndex(0)]
	if _, ok := main4.routes[v4key{soNet, 24}]; ok {
		t.Error("the default IPv4 table got a connected route for an interface bound to table 5")
	}
	if _, ok := main6.routes[v6key{net6, 64}]; ok {
		t.Error("the default IPv6 table got a connected route for an interface bound to table 5")
	}
	// The control: back in its table, the same plan installs it.
	dp.BindInterfaceV4Fib(0, 0)
	dp.BindInterfaceV6Fib(0, 0)
	dp.ReconcileConnected(slotPlan(true))
	if soSlot4(dp, soNet, 24) != "connected" || soSlot6(dp, net6, 64) != "connected" {
		t.Fatal("control: the plan did not install the route in the interface's own table")
	}
}

// An address on a hot-plugged port has no mirror in the RIB, so the engine
// does not know it claims the subnet. When it shares the subnet with a
// configured port, the plan names the configured port, and says only that the
// subnet is unavailable when that port loses its link. The hot-plugged port
// is up and its hosts are on it: it keeps (or takes) the route.
func TestConnectedUnmirroredClaimStandsIn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		order []uint16 // who claims last holds the route before the plan
	}{{"the unmirrored port held the route", []uint16{0, 1}}, {"the configured port held the route", []uint16{1, 0}}} {
		t.Run(tc.name, func(t *testing.T) {
			dp, slot := twoPortRig(t)
			for _, id := range tc.order {
				dp.AddConnectedV4(soNet, 24, id)
			}
			if got := slotIf(dp); got != int(tc.order[1]) {
				t.Fatalf("rig: owner %d", got)
			}
			held := tc.order[1]
			dp.gleanHostRouteIdx(soHost, held)

			// Interface 0 (configured, the RIB's owner) loses its link.
			dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {}}, Down: map[uint16]bool{0: true}})
			if got := slotIf(dp); got != 1 {
				t.Fatalf("interface 0 went down and the healthy interface 1 claims the subnet: the route is on %d", got)
			}
			if got, want := soSlot4(dp, soHost, 32), map[uint16]string{1: "next-hop", 0: "nothing"}[held]; got != want {
				t.Fatalf("host route of a neighbor on interface %d: %s, want %s", held, got, want)
			}
			// A second address in the subnet on the port that is down
			// changes nothing.
			dp.AddConnectedV4(soNet, 24, 0)
			if got := slotIf(dp); got != 1 {
				t.Fatalf("a claim on the interface that is down took the route: owner %d", got)
			}

			// It returns: the engine's owner takes the route back.
			dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {0, true}}})
			if got := slotIf(dp); got != 0 {
				t.Fatalf("interface 0 returned as the selected owner: the route is on %d", got)
			}

			// Both down: nobody can hold it.
			dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {}}, Down: map[uint16]bool{0: true, 1: true}})
			if got := slotIf(dp); got != -1 {
				t.Fatalf("every claimant is down and the route is on %d", got)
			}
		})
	}
}

// A stand-in takes an empty slot or a connected one. A route the RIB
// installed while the subnet was unavailable is what the RIB believes is
// forwarding, and stays.
func TestConnectedStandInLeavesTheRibsRoute(t *testing.T) {
	dp, slot := twoPortRig(t)
	dp.AddConnectedV4(soNet, 24, 0)
	dp.AddConnectedV4(soNet, 24, 1)
	down := ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {}}, Down: map[uint16]bool{0: true}}
	dp.ReconcileConnected(down)
	dp.AddRouteV4Discard(0, soNet, 24) // the RIB's route for the prefix, after the plan
	again := ConnectedPlan{Slots: down.Slots, Down: map[uint16]bool{0: true, 9: true}}
	dp.ReconcileConnected(again)
	if got := soSlot4(dp, soNet, 24); got != "discard" {
		t.Fatalf("a stand-in replaced the RIB's route: slot holds %s", got)
	}
}

// The lowest interface stands in, whichever claimed first, so every worker
// picks the same one.
func TestConnectedStandInIsTheLowestInterface(t *testing.T) {
	for _, order := range [][]uint16{{1, 2, 0}, {2, 1, 0}, {0, 2, 1}} {
		dp := NewForwarder(Config{Routes: -1, Outputs: 3})
		for id := range uint16(3) {
			dp.SetPortMAC(id, [6]byte{2, 0, 0, 0, 0, byte(id + 1)})
			dp.SetInterfaceAddr(id, soAddr+uint32(id))
		}
		for _, id := range order {
			dp.AddConnectedV4(soNet, 24, id)
		}
		slot := connected4(0, soNet, 24)
		dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {}}, Down: map[uint16]bool{0: true}})
		if got := slotIf(dp); got != 1 {
			t.Fatalf("claims in order %v, interface 0 down: the route is on %d, want 1", order, got)
		}
	}
}

// Retiring a claim whose route was the one installed leaves the slot to
// another claimant, with or without a plan for the prefix.
func TestConnectedRetiredClaimHandsTheSlotOn(t *testing.T) {
	slot := connected4(0, soNet, 24)
	for _, tc := range []struct {
		name string
		plan *ConnectedPlan
		then int // who holds the route once interface 1 has given it up
	}{
		{"no plan for the prefix", nil, 0},
		{"the plan's owner is down", &ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {}}, Down: map[uint16]bool{0: true}}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 3})
			for id := range uint16(3) {
				dp.SetPortMAC(id, [6]byte{2, 0, 0, 0, 0, byte(id + 1)})
				dp.SetInterfaceAddr(id, soAddr+uint32(id))
			}
			if tc.plan != nil {
				dp.ReconcileConnected(*tc.plan)
			}
			for _, id := range []uint16{0, 2, 1} { // last writer, and the lowest that is up
				dp.AddConnectedV4(soNet, 24, id)
			}
			if got := slotIf(dp); got != 1 {
				t.Fatalf("rig: the route is on %d", got)
			}
			dp.gleanHostRouteIdx(soHost, 1)
			dp.RemoveConnected4(1, soNet, 24, nil)
			if got := slotIf(dp); got != tc.then {
				t.Fatalf("interface 1 gave up the subnet: the route is on %d, want %d", got, tc.then)
			}
			if got := soSlot4(dp, soHost, 32); got != "nothing" {
				t.Fatalf("a host route through interface 1 survived: %s", got)
			}
			dp.RemoveConnected4(0, soNet, 24, nil)
			dp.RemoveConnected4(2, soNet, 24, nil)
			if got := slotIf(dp); got != -1 || len(dp.connectedClaims) != 0 {
				t.Fatalf("the last claim left: the route is on %d, %d claims", got, len(dp.connectedClaims))
			}
		})
	}
}

// The IPv6 twin of the two rules above: a stand-in while the owner is down,
// and a retired claim that hands the slot on.
func TestConnectedSharedSubnetIPv6(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	net6 := mask6(soAddr6, 64)
	slot := connected6(0, net6, 64)
	holder := func() int {
		h, ok := dp.v6Fibs[dp.V6FibIndex(0)].routes[v6key{net6, 64}]
		if a, lc := dp.lifecycleRoute(h); ok && lc && a.Kind != AdjLocal {
			return int(a.IfID)
		}
		return -1
	}
	for id := range uint16(2) {
		dp.SetPortMAC(id, [6]byte{2, 0, 0, 0, 0, byte(id + 1)})
		addr := soAddr6
		addr[15] += byte(id)
		dp.SetInterfaceAddr6(id, addr)
		dp.AddConnected6(net6, 64, id)
	}
	if got := holder(); got != 1 {
		t.Fatalf("rig: the route is on %d", got)
	}
	dp.glean6HostRouteIdx(soHost6, 1)
	dp.RemoveConnected6(1, net6, 64, nil)
	if got := holder(); got != 0 {
		t.Fatalf("interface 1 gave up the subnet and interface 0 still claims it: the route is on %d", got)
	}
	if got := soSlot6(dp, soHost6, 128); got != "nothing" {
		t.Fatalf("a host route through interface 1 survived: %s", got)
	}
	dp.AddConnected6(net6, 64, 1)
	dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {0, true}}})
	dp.glean6HostRouteIdx(soHost6, 0)
	dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {}}, Down: map[uint16]bool{0: true}})
	if got := holder(); got != 1 {
		t.Fatalf("interface 0 went down and interface 1 claims the subnet: the route is on %d", got)
	}
	if got := soSlot6(dp, soHost6, 128); got != "nothing" {
		t.Fatalf("a host route through the interface that went down survived: %s", got)
	}
	dp.ReconcileConnected(ConnectedPlan{Slots: map[ConnectedKey]ConnectedOwner{slot: {}}, Down: map[uint16]bool{0: true, 1: true}})
	if got := holder(); got != -1 {
		t.Fatalf("every claimant is down and the route is on %d", got)
	}
}

// Retiring a claim that did not hold the route leaves the route, and the
// neighbors under it, where they are.
func TestConnectedRetiredClaimOfABystander(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	for _, id := range []uint16{2, 0, 1} { // no plan: the last to claim holds the route
		dp.SetPortMAC(id, [6]byte{2, 0, 0, 0, 0, byte(id + 1)})
		dp.SetInterfaceAddr(id, soAddr+uint32(id))
		dp.AddConnectedV4(soNet, 24, id)
	}
	dp.gleanHostRouteIdx(soHost, 1)
	dp.RemoveConnected4(2, soNet, 24, nil)
	if got := slotIf(dp); got != 1 {
		t.Fatalf("a bystander gave up its claim and the route moved to %d", got)
	}
	if got := soSlot4(dp, soHost, 32); got != "next-hop" {
		t.Fatalf("a bystander gave up its claim and the holder's neighbors were flushed: %s", got)
	}
}

// Tearing an interface down removes its addresses as host addresses, which
// name no connected prefix. Its claims, its connected routes and the host
// routes under them go all the same: a hot-plugged port's interface id is
// reused, and what was left pointed at the next port to get it.
func TestConnectedTeardownDropsClaims(t *testing.T) {
	net6 := mask6(soAddr6, 64)
	for _, tc := range []struct {
		name     string
		add      func(dp *Dataplane) uint16
		teardown func(dp *Dataplane, id uint16)
	}{
		{"a hot-plugged port", func(dp *Dataplane) uint16 { return dp.AddEphemeralInterface(1) },
			func(dp *Dataplane, id uint16) { dp.RemoveEphemeralInterface(id) }},
		{"a VLAN subinterface", func(dp *Dataplane) uint16 { return dp.AddInterface(0, 100) },
			func(dp *Dataplane, id uint16) { dp.RemoveInterface(id) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2})
			dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
			dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
			used, _ := dp.AdjInUse()
			id := tc.add(dp)
			dp.SetInterfaceAddr(id, soAddr)
			dp.AddConnectedV4(soNet, 24, id)
			dp.SetInterfaceAddr6(id, soAddr6)
			dp.AddConnected6(net6, 64, id)
			if dp.gleanHostRouteIdx(soHost, id) == 0 || dp.glean6HostRouteIdx(soHost6, id) == 0 {
				t.Fatal("rig: no host routes")
			}
			tc.teardown(dp, id)
			if n := len(dp.connectedClaims); n != 0 {
				t.Errorf("%d claims left for an interface that is gone: %v", n, dp.connectedClaims)
			}
			if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "nothing/nothing" {
				t.Errorf("connected routes of the interface that is gone: %s", got)
			}
			if got := soSlot4(dp, soHost, 32) + "/" + soSlot6(dp, soHost6, 128); got != "nothing/nothing" {
				t.Errorf("host routes under them: %s", got)
			}
			if u, _ := dp.AdjInUse(); u != used {
				t.Errorf("adjacencies in use %d, began with %d", u, used)
			}
		})
	}
}

// A torn-down interface that shared its subnet leaves the route to the
// interface that still claims it.
func TestConnectedTeardownHandsTheSlotOn(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(0, soAddr)
	dp.AddConnectedV4(soNet, 24, 0)
	id := dp.AddEphemeralInterface(1)
	dp.SetInterfaceAddr(id, soAddr+1)
	dp.AddConnectedV4(soNet, 24, id) // last writer: the hot-plugged port holds the route
	if got := slotIf(dp); got != int(id) {
		t.Fatalf("rig: owner %d", got)
	}
	dp.RemoveEphemeralInterface(id)
	if got := slotIf(dp); got != 0 {
		t.Fatalf("the port left and interface 0 still claims the subnet: the route is on %d", got)
	}
}
