package dataplane

import "testing"

// BenchmarkNATTranslate measures the per-packet NAT44 translate cost (the
// fragment-safety header parse + the session/rule lookups). The packet misses
// every rule (a common case), so it's stable across iterations and exercises
// the frag check + lookup path that the robustness work touched.
func BenchmarkNATTranslate(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
	dp.SetNAT(NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})
	pkt := mkTCP(0x0a000099, wanHost, 1234, 80) // src not in any rule → stable miss
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	m.L3Off = EthHeaderLen
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = dp.natTranslate(id, m, natInside, dp.nat, 0, 0)
	}
}
