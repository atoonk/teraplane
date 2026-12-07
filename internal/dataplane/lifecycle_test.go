package dataplane

import (
	"testing"
	"time"
)

func lcRig(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	dp.SetInterfaceAddr(0, 0x0a020001) // 10.2.0.1
	dp.AddConnectedV4(0x0a020000, 24, 0)
	return dp
}

// TestAdjacencyGC: route delete retires the adjacency, the slot is reused,
// and the auto-created incomplete neighbor is garbage-collected.
func TestAdjacencyGC(t *testing.T) {
	dp := lcRig(t)
	used0, _ := dp.AdjInUse()

	dp.AddRouteV4(0x01000000, 16, 0x0a020002, 0)
	used1, _ := dp.AdjInUse()
	if used1 != used0+1 {
		t.Fatalf("adj not allocated: %d -> %d", used0, used1)
	}
	if _, ok := dp.LookupNeighbor(0, 0x0a020002); !ok {
		t.Fatal("auto neighbor missing")
	}

	dp.DeleteRouteV4(0x01000000, 16, 0)
	used2, free2 := dp.AdjInUse()
	if used2 != used0 || free2 == 0 {
		t.Fatalf("adj not retired: used %d free %d (want used %d)", used2, free2, used0)
	}
	if _, ok := dp.LookupNeighbor(0, 0x0a020002); ok {
		t.Fatal("incomplete neighbor not GCed with its last adjacency")
	}

	// the freed slot is reused by the next allocation
	dp.AddRouteV4(0x02000000, 16, 0x0a020003, 0)
	used3, free3 := dp.AdjInUse()
	if used3 != used0+1 || free3 != free2-1 {
		t.Fatalf("free slot not reused: used %d free %d", used3, free3)
	}
}

// TestSharedAdjacencyRefcount: two routes via one next hop share one
// adjacency; it survives the first delete and retires on the second.
func TestSharedAdjacencyRefcount(t *testing.T) {
	dp := lcRig(t)
	dp.AddRouteV4(0x01000000, 16, 0x0a020002, 0)
	used1, _ := dp.AdjInUse()
	dp.AddRouteV4(0x02000000, 16, 0x0a020002, 0) // same next hop
	if used2, _ := dp.AdjInUse(); used2 != used1 {
		t.Fatalf("second route via same NH allocated a new adjacency")
	}
	dp.DeleteRouteV4(0x01000000, 16, 0)
	if _, ok := dp.LookupNeighbor(0, 0x0a020002); !ok {
		t.Fatal("shared adjacency retired too early")
	}
	dp.DeleteRouteV4(0x02000000, 16, 0)
	if _, ok := dp.LookupNeighbor(0, 0x0a020002); ok {
		t.Fatal("neighbor survived last route delete")
	}
}

// TestRouteReplaceRefcount: replacing a route's next hop retires the old
// adjacency; replacing with the same next hop is a no-op.
func TestRouteReplaceRefcount(t *testing.T) {
	dp := lcRig(t)
	dp.AddRouteV4(0x01000000, 16, 0x0a020002, 0)
	used1, _ := dp.AdjInUse()
	dp.AddRouteV4(0x01000000, 16, 0x0a020002, 0) // idempotent
	if u, _ := dp.AdjInUse(); u != used1 {
		t.Fatalf("idempotent replace changed pool: %d -> %d", used1, u)
	}
	dp.AddRouteV4(0x01000000, 16, 0x0a020003, 0) // new next hop
	if _, ok := dp.LookupNeighbor(0, 0x0a020002); ok {
		t.Fatal("old next hop's neighbor not GCed on replace")
	}
	dp.DeleteRouteV4(0x01000000, 16, 0)
	if u, _ := dp.AdjInUse(); u != used1-1 {
		t.Fatalf("pool did not return to baseline: %d vs %d", u, used1-1)
	}
}

// TestAddressRemovalPurgesHostRoutes: glean host routes under a connected
// prefix retire with the address, and the FIB stops matching.
func TestAddressRemovalPurgesHostRoutes(t *testing.T) {
	dp := lcRig(t)
	fib := dp.ifFib(0)
	baseRoutes := fib.Routes()
	used0, _ := dp.AdjInUse()

	// datapath installs a glean host route (as ip4-arp would)
	if dp.gleanHostRouteIdx(0x0a020042, 0) == 0 {
		t.Fatal("glean host route refused")
	}
	if fib.Routes() != baseRoutes+1 || fib.hostRoutes() != 1 {
		t.Fatalf("host route not installed: %d routes, %d host", fib.Routes(), fib.hostRoutes())
	}

	dp.RemoveInterfaceAddr(0, 0x0a020001, 24)
	if fib.hostRoutes() != 0 {
		t.Fatalf("hostRoutes not decremented: %d", fib.hostRoutes())
	}
	if got := fib.Lookup(0x0a020042); got != 0 {
		t.Fatalf("host route still matches after address removal: adj %d", got)
	}
	if got := fib.Lookup(0x0a020001); got != 0 {
		t.Fatalf("local route still matches: adj %d", got)
	}
	if used, _ := dp.AdjInUse(); used != used0-2 { // local + glean retired
		t.Fatalf("adjacencies leaked: used %d want %d", used, used0-2)
	}
	if len(dp.ifs.entries[0].addrs) != 0 {
		t.Fatal("address still on interface")
	}
}

// TestSharedSubnetAddressRemoval: two addresses on the same subnet share one
// connected route; removing one must NOT retire the connected route the other
// still needs. Regression for the synthetic-e2e scenario 55 finding (a deleted
// secondary address dropped the whole subnet: RIB kept it, FIB went no-route).
func TestSharedSubnetAddressRemoval(t *testing.T) {
	dp := lcRig(t) // 10.2.0.1/24 on if0, connected 10.2.0.0/24
	// add a second address on the SAME subnet
	dp.SetInterfaceAddr(0, 0x0a020002) // 10.2.0.2
	dp.AddConnectedV4(0x0a020000, 24, 0)
	fib := dp.ifFib(0)

	// remove the secondary — the connected subnet must survive
	dp.RemoveInterfaceAddr(0, 0x0a020002, 24)
	if got := fib.Lookup(0x0a020042); got == 0 {
		t.Fatal("connected route 10.2.0.0/24 lost after removing a shared-subnet secondary address")
	}
	if got := fib.Lookup(0x0a020001); got == 0 {
		t.Fatal("the primary address's local route was lost")
	}
	// (10.2.0.2 itself still resolves — via the surviving /24 connected route by
	// LPM — even though its /32 local route is gone; that is correct.)

	// removing the LAST address on the subnet does retire the connected route
	dp.RemoveInterfaceAddr(0, 0x0a020001, 24)
	if got := fib.Lookup(0x0a020042); got != 0 {
		t.Fatalf("connected route survived after the last address was removed: adj %d", got)
	}
}

// TestRemoveInterface: a VLAN subinterface retires cleanly — demux stops,
// neighbors purge, tombstone set.
func TestRemoveInterface(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	sub := dp.AddInterface(0, 100)
	dp.SetInterfaceAddr(sub, 0x0a640001)
	dp.AddConnectedV4(0x0a640000, 24, sub)
	dp.AddNeighborStatic(sub, 0x0a640002, [6]byte{2, 2, 2, 2, 2, 2})
	dp.AddRouteV4(0x30000000, 8, 0x0a640002, sub)

	// reconciler order: routes, then addresses, then the interface
	dp.DeleteRouteV4(0x30000000, 8, sub)
	dp.DeleteNeighborStatic(sub, 0x0a640002)
	dp.RemoveInterfaceAddr(sub, 0x0a640001, 24)
	dp.RemoveInterface(sub)

	if dp.ifs.vlans[0][100] != 0 {
		t.Fatal("VLAN demux entry not cleared")
	}
	if e := dp.ifs.entries[sub]; e.port != 0xffff {
		t.Fatalf("tombstone missing: %+v", e)
	}
	for k := range dp.neighbors {
		if k.ifID == sub {
			t.Fatal("neighbor survived interface removal")
		}
	}
	// tagged frame for the dead subinterface drops as no-interface
	drops := dp.Drops[ErrNoInterface]
	out, _ := inject(t, dp, 0, mkVlanPacket(100, 0x0a640002))
	if out != nil || dp.Drops[ErrNoInterface] != drops+1 {
		t.Fatal("traffic still classified to removed subinterface")
	}
}

// TestAdjacencyGCv6 mirrors the v4 GC for the IPv6 path.
func TestAdjacencyGCv6(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	our := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	nh := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	dp.SetInterfaceAddr6(0, our)
	dp.AddConnected6(mask6(our, 64), 64, 0)
	used0, _ := dp.AdjInUse()

	dst := IP6{0x30}
	dp.AddRoute6(dst, 16, nh, 0)
	dp.DeleteRoute6(dst, 16, 0)
	if used, _ := dp.AdjInUse(); used != used0 {
		t.Fatalf("v6 adjacency leaked: %d -> %d", used0, used)
	}
	if _, ok := dp.LookupNeighbor6(0, nh); ok {
		t.Fatal("v6 incomplete neighbor not GCed")
	}
	dp.RemoveInterfaceAddr6(0, our, 64)
	if got := dp.ifFib6(0).Lookup(&our); got != 0 {
		t.Fatal("v6 local route survived address removal")
	}
}
