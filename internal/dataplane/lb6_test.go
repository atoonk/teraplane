package dataplane

import (
	"testing"
)

var (
	vip6      = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01} // 2001:db8:ff::1
	lbB1v6    = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11}    // 2001:db8:1::11
	lbB2v6    = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12}    // 2001:db8:1::12
	lbClient6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07}    // 2001:db8:2::7
	lbB1v6MAC = [6]byte{2, 2, 2, 2, 6, 0x11}
	lbB2v6MAC = [6]byte{2, 2, 2, 2, 6, 0x12}
)

func lbRig6(t *testing.T, vipPort uint16, backends ...IP6) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, IPv6Features: []Feature{LBFeature6()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighbor6Static(0, lbB1v6, lbB1v6MAC)
	dp.AddNeighbor6Static(0, lbB2v6, lbB2v6MAC)
	bes := make([]LBBackendConfig6, len(backends))
	for i, b := range backends {
		bes[i] = LBBackendConfig6{Addr: b, Weight: 1, IfID: 0}
	}
	dp.SetLB6(LBConfig6{VIPs: []LBVIPConfig6{{
		Addr: vip6, Proto: protoTCP, Port: vipPort, Mode: LBModeDSRL2, Backends: bes}}})
	return dp
}

// TestLB6DSRL2: a v6 packet to the VIP:service is DSR-L2 forwarded to a backend
// (dst MAC = backend), the destination IPv6 stays the VIP, and the hop limit is
// decremented.
func TestLB6DSRL2(t *testing.T) {
	dp := lbRig6(t, 80, lbB1v6, lbB2v6)
	out, meta := inject(t, dp, 0, mkV6L4(lbClient6, vip6, protoTCP, 40000, 80))
	if out == nil {
		t.Fatalf("dropped: %v", dp.Drops)
	}
	if m := dstMAC(out); m != lbB1v6MAC && m != lbB2v6MAC {
		t.Fatalf("dst MAC %v is not a backend", m)
	}
	if dst := IP6(out[EthHeaderLen+24 : EthHeaderLen+40]); dst != vip6 {
		t.Fatalf("dst IPv6 rewritten (DSR must keep the VIP): %x", dst)
	}
	if out[EthHeaderLen+7] != 63 {
		t.Fatalf("hop limit not decremented (64 -> 63): %d", out[EthHeaderLen+7])
	}
	if meta.OutputIf != 0 {
		t.Fatalf("egress %d, want 0", meta.OutputIf)
	}
}

// TestLB6ConsistentAndSpread: a v6 flow is consistent; many spread across both
// backends, and the pin holds across a SetLB6 (the shared cache mechanism).
func TestLB6ConsistentAndSpread(t *testing.T) {
	dp := lbRig6(t, 80, lbB1v6, lbB2v6)
	a, _ := inject(t, dp, 0, mkV6L4(lbClient6, vip6, protoTCP, 12345, 80))
	b, _ := inject(t, dp, 0, mkV6L4(lbClient6, vip6, protoTCP, 12345, 80))
	if dstMAC(a) != dstMAC(b) {
		t.Fatal("same v6 flow hit two backends (not consistent)")
	}
	hits := map[[6]byte]int{}
	for sp := 20000; sp < 20200; sp++ {
		out, _ := inject(t, dp, 0, mkV6L4(lbClient6, vip6, protoTCP, uint16(sp), 80))
		if out == nil {
			t.Fatalf("flow sport %d dropped", sp)
		}
		hits[dstMAC(out)]++
	}
	if hits[lbB1v6MAC] == 0 || hits[lbB2v6MAC] == 0 {
		t.Fatalf("v6 flows did not spread across both backends: %v", hits)
	}
	// the first flow stays pinned after a backend add
	dp.AddNeighbor6Static(0, lbB2v6, lbB2v6MAC)
	dp.SetLB6(LBConfig6{VIPs: []LBVIPConfig6{{Addr: vip6, Proto: protoTCP, Port: 80, Mode: LBModeDSRL2,
		Backends: []LBBackendConfig6{{Addr: lbB1v6, Weight: 1, IfID: 0}, {Addr: lbB2v6, Weight: 1, IfID: 0}}}}})
	c, _ := inject(t, dp, 0, mkV6L4(lbClient6, vip6, protoTCP, 12345, 80))
	if dstMAC(c) != dstMAC(a) {
		t.Fatal("v6 flow moved after a SetLB6 (flow cache pin lost)")
	}
}
