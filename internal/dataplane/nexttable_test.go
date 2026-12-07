package dataplane

import (
	"encoding/binary"
	"testing"
)

// TestNextTableLeak: a route whose action is `next-table` re-resolves the
// destination in the target VRF. The source table has no route to the
// destination except the leak, so forwarding succeeds only if the re-lookup
// happens. One extra FIB lookup, no recirculation, no extra hop.
func TestNextTableLeak(t *testing.T) {
	const (
		src  = 0xac1f000a // 172.31.0.10 (in vpc-a)
		dst  = 0x08080808 // 8.8.8.8 (only routable in the wan table)
		gw   = 0xcb007101 // 203.0.113.1
		fibA = FibID(1)   // vpc-a
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1}) // vpc-a interface
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2}) // wan interface (default table)
	dp.BindInterfaceV4Fib(0, fibA)
	dp.AddNeighborStatic(1, gw, [6]byte{2, 2, 2, 2, 2, 1})
	// the real route to 8.8.8.8 lives ONLY in the wan table (fib 0), via port1
	dp.AddRouteV4(0x08080800, 24, gw, 1)
	// leak: in vpc-a, the default route continues the lookup in the wan table
	dp.AddRouteV4NextTable(fibA, 0, 0, 0)

	out, meta := inject(t, dp, 0, mkTCP(src, dst, 40000, 443))
	if out == nil {
		t.Fatalf("packet dropped: next-table re-lookup did not resolve in the wan table: %v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress %d, want 1 (resolved via the wan table's route)", meta.OutputIf)
	}
	// destination unchanged (a leak is a lookup indirection, not a rewrite)
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[16:20]) != dst {
		t.Fatalf("destination changed: %08x", binary.BigEndian.Uint32(ip[16:20]))
	}
}

// TestExplainFollowsNextTable: `show route` (ExplainLookup4) must follow a
// next-table leak into the target VRF, exactly like the datapath, so the
// explained egress interface / neighbor describe the REAL forwarding path. The
// leak entry is a FIB-target sentinel, not an adjacency index; before the fix the
// explain read a bogus adjacency and printed the wrong egress interface.
func TestExplainFollowsNextTable(t *testing.T) {
	const (
		dst  = 0x08080808 // 8.8.8.8, routable only in the wan table
		gw   = 0xcb007101 // 203.0.113.1
		fibA = FibID(1)   // vpc-a
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.BindInterfaceV4Fib(0, fibA)
	dp.AddNeighborStatic(1, gw, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddRouteV4(0x08080800, 24, gw, 1)  // real route in the wan table (fib 0), port 1
	dp.AddRouteV4NextTable(fibA, 0, 0, 0) // vpc-a default leaks into the wan table

	// explain the lookup in vpc-a: it must resolve THROUGH the leak to port 1.
	ex := dp.ExplainLookup4(dp.V4FibIndex(fibA), dst)
	if !ex.Matched {
		t.Fatalf("explain did not match through the next-table leak")
	}
	if !ex.Leaked || ex.LeakVia != 0 {
		t.Fatalf("explain did not record the leak (Leaked=%v LeakVia=%d, want true/0)", ex.Leaked, ex.LeakVia)
	}
	if ex.IfID != 1 || ex.Port != 1 {
		t.Fatalf("explain egress IfID=%d Port=%d, want 1/1 (the wan table's resolved path)", ex.IfID, ex.Port)
	}
	if ex.NextHop4 != gw {
		t.Fatalf("explain next-hop %08x, want the wan gateway %08x", ex.NextHop4, gw)
	}
	if !ex.HasNeighbor {
		t.Fatalf("explain lost the resolved neighbor across the leak")
	}
}

// TestNextTableMissStillMisses: a leak to a table that also lacks the route
// drops (no route), and does not loop.
func TestNextTableMissStillMisses(t *testing.T) {
	const fibA = FibID(1)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.BindInterfaceV4Fib(0, fibA)
	dp.AddRouteV4NextTable(fibA, 0, 0, 0) // leak to an empty wan table

	out, _ := inject(t, dp, 0, mkTCP(0xac1f000a, 0x08080808, 40000, 443))
	if out != nil {
		t.Fatal("expected a drop (no route in either table), got a forwarded frame")
	}
}

// TestNextTableCycleTerminates: a two-table cycle (A->B->A) terminates in a
// miss instead of looping forever.
func TestNextTableCycleTerminates(t *testing.T) {
	const (
		fibA = FibID(1)
		fibB = FibID(2)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.BindInterfaceV4Fib(0, fibA)
	dp.AddRouteV4NextTable(fibA, fibB, 0, 0) // A -> B
	dp.AddRouteV4NextTable(fibB, fibA, 0, 0) // B -> A (cycle)

	out, _ := inject(t, dp, 0, mkTCP(0xac1f000a, 0x08080808, 40000, 443))
	if out != nil {
		t.Fatal("cycle should terminate in a miss/drop, not forward")
	}
}
