package dataplane

import "testing"

// TestRouteAddGoesToItsTable: a RIB op names its table, and the install must
// land there even while the egress interface is bound elsewhere (a commit
// applies re-resolved routes before it rebinds the interface). The
// interface-addressed installer put it in the interface's current table: a
// hole in one VRF and a leaked route in the other.
func TestRouteAddGoesToItsTable(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.BindInterfaceV4Fib(1, 10) // if 1 still in VRF 10, about to move back to main
	has := func(id FibID, pfx uint32) bool {
		found := false
		dp.WalkRoutesV4(dp.V4FibIndex(id), func(r RouteInfo) {
			if r.Prefix4 == pfx && r.Plen == 24 && !r.V6 {
				found = true
			}
		})
		return found
	}
	const pfx = 0xc6120700 // 198.18.7.0/24
	dp.UpdateRouteV4MultiWIn(0, pfx, 24, []uint32{0x0a00020a}, []uint16{1}, nil)
	if !has(0, pfx) || has(10, pfx) {
		t.Fatalf("route in main=%v vrf10=%v, want main only", has(0, pfx), has(10, pfx))
	}
	dp.AddRouteV4MultiLabelsIn(0, pfx+0x100, 24, []uint32{0x0a00020a}, []uint16{1}, [][]uint32{{100}}, nil)
	if !has(0, pfx+0x100) || has(10, pfx+0x100) {
		t.Fatal("labelled route not in its own table")
	}
	var nh IP6
	nh[0], nh[15] = 0x20, 1
	var p6 IP6
	p6[0], p6[1] = 0x20, 0x01
	dp.BindInterfaceV6Fib(1, 10)
	dp.UpdateRoute6MultiWIn(0, p6, 32, []IP6{nh}, []uint16{1}, nil)
	n0, n10 := 0, 0
	dp.WalkRoutesV6(dp.V6FibIndex(0), func(r RouteInfo) {
		if r.Prefix6 == p6 && r.Plen == 32 {
			n0++
		}
	})
	dp.WalkRoutesV6(dp.V6FibIndex(10), func(r RouteInfo) {
		if r.Prefix6 == p6 && r.Plen == 32 {
			n10++
		}
	})
	if n0 != 1 || n10 != 0 {
		t.Fatalf("v6 route in main=%d vrf10=%d, want 1/0", n0, n10)
	}
}

// TestBridgeLeaveForgetsStations: a port taken out of a bridge domain takes
// the MACs learned behind it along. They stayed in the domain's table,
// pointing at a non-member, until they aged out.
func TestBridgeLeaveForgetsStations(t *testing.T) {
	dp := threePortBridge(t)
	pay := []byte{1, 2, 3, 4}
	injectAll(t, dp, 0, mkEthFrame(hostB, hostA, 0, 0x0800, pay)) // A learned on 0
	injectAll(t, dp, 1, mkEthFrame(hostA, hostB, 0, 0x0800, pay)) // B learned on 1
	behindA, ok := dp.LookupL2Fib(1, hostA)
	if !ok {
		t.Fatal("A not learned")
	}
	dp.SetInterfaceL3(behindA)
	if ifID, ok := dp.LookupL2Fib(1, hostA); ok {
		t.Fatalf("A still in the domain, behind if %d which left it", ifID)
	}
	if _, ok := dp.LookupL2Fib(1, hostB); !ok {
		t.Fatal("B (behind a port that stayed) was purged too")
	}
}

// TestL2FibPurgeByInterfaceOnePass: the single-walk purge removes every entry
// for the interface and nothing else, across heavy collisions and wraps.
func TestL2FibPurgeByInterfaceOnePass(t *testing.T) {
	f := newL2Fib()
	want := map[uint64]uint16{}
	for i := 0; i < 3000; i++ {
		k := l2Key(uint16(i%3), uint64(i+1))
		ifID := uint16(i % 4)
		f.learn(k, ifID)
		want[k] = ifID
	}
	f.purgeByInterface(2)
	for k, ifID := range want {
		got, ok := f.lookup(k)
		if ifID == 2 && ok {
			t.Fatalf("key %x on if 2 survived", k)
		}
		if ifID != 2 && (!ok || got != ifID) {
			t.Fatalf("key %x on if %d lost or moved (%d %v)", k, ifID, got, ok)
		}
	}
}
