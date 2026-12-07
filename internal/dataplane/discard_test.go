package dataplane

import "testing"

// TestDiscardRouteDrops: a discard (blackhole) route drops matching packets at
// the FIB lookup, counted as discard-route (not no-route), with no egress.
func TestDiscardRouteDrops(t *testing.T) {
	const (
		src = 0x0a000005 // 10.0.0.5
		dst = 0xc0000205 // 192.0.2.5 (inside the discarded 192.0.2.0/24)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.AddRouteV4Discard(0, 0xc0000200, 24) // 192.0.2.0/24 { discard; }

	out, _ := inject(t, dp, 0, mkTCP(src, dst, 40000, 443))
	if out != nil {
		t.Fatal("packet inside a discarded prefix must not forward")
	}
	if dp.Drops[ErrDiscardRoute] != 1 {
		t.Fatalf("discard-route drop counter = %d, want 1 (drops: %v)", dp.Drops[ErrDiscardRoute], dp.Drops)
	}
	if dp.Drops[ErrNoRoute] != 0 {
		t.Fatalf("no-route counter = %d, want 0 (a discard is intentional, not a miss)", dp.Drops[ErrNoRoute])
	}
}

// TestDiscardRouteLPM: a more-specific next-hop route inside a covering
// discard still forwards (longest-prefix match), while the rest of the
// covered range drops.
func TestDiscardRouteLPM(t *testing.T) {
	const (
		src    = 0x0a000005 // 10.0.0.5
		inside = 0x0a420105 // 10.66.1.5 (in the specific 10.66.1.0/24)
		outer  = 0x0a420205 // 10.66.2.5 (only the covering discard matches)
		nh     = 0x0a010001 // 10.1.0.1, next hop out port 1
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, nh, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddRouteV4Discard(0, 0x0a420000, 16) // 10.66.0.0/16 { discard; }
	dp.AddRouteV4(0x0a420100, 24, nh, 1)    // 10.66.1.0/24 via 10.1.0.1

	out, meta := inject(t, dp, 0, mkTCP(src, inside, 40000, 443))
	if out == nil {
		t.Fatalf("more-specific route inside a discarded range must still forward: %v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress %d, want 1", meta.OutputIf)
	}
	if out2, _ := inject(t, dp, 0, mkTCP(src, outer, 40000, 443)); out2 != nil {
		t.Fatal("destination covered only by the discard must drop")
	}
	if dp.Drops[ErrDiscardRoute] != 1 {
		t.Fatalf("discard-route drop counter = %d, want 1", dp.Drops[ErrDiscardRoute])
	}
}

// TestDiscardRouteV6: the IPv6 twin drops at ip6-lookup, counted as
// discard-route.
func TestDiscardRouteV6(t *testing.T) {
	srcV6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}
	dstV6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0x66, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.AddRoute6Discard(0, IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0x66}, 48) // 2001:db8:66::/48 { discard; }

	body := make([]byte, 8)
	out, _ := inject(t, dp, 0, mkV6(0, srcV6, dstV6, protoTCP, body, 64))
	if out != nil {
		t.Fatal("v6 packet inside a discarded prefix must not forward")
	}
	if dp.Drops[ErrDiscardRoute] != 1 {
		t.Fatalf("discard-route drop counter = %d, want 1 (drops: %v)", dp.Drops[ErrDiscardRoute], dp.Drops)
	}
	if dp.Drops[ErrNoRoute] != 0 {
		t.Fatalf("no-route counter = %d, want 0", dp.Drops[ErrNoRoute])
	}
}

// TestExplainDiscard: ExplainLookup4 reports a discard match as Discard=true
// with the matched prefix, so "show route" can say why packets die.
func TestExplainDiscard(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.AddRouteV4Discard(0, 0xc0000200, 24) // 192.0.2.0/24 { discard; }

	ex := dp.ExplainLookup4(dp.V4FibIndex(0), 0xc0000205)
	if !ex.Matched || !ex.Discard {
		t.Fatalf("explain Matched=%v Discard=%v, want true/true", ex.Matched, ex.Discard)
	}
	if ex.Prefix4 != 0xc0000200 || ex.Plen != 24 {
		t.Fatalf("explain prefix %08x/%d, want c0000200/24", ex.Prefix4, ex.Plen)
	}

	dp.AddRoute6Discard(0, IP6{0x20, 0x01, 0x0d, 0xb8}, 32) // 2001:db8::/32 { discard; }
	ex6 := dp.ExplainLookup6(dp.V6FibIndex(0), IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	if !ex6.Matched || !ex6.Discard {
		t.Fatalf("v6 explain Matched=%v Discard=%v, want true/true", ex6.Matched, ex6.Discard)
	}
	if ex6.Plen != 32 {
		t.Fatalf("v6 explain plen %d, want 32", ex6.Plen)
	}
}
