package dataplane

import (
	"encoding/binary"
	"testing"
)

// The tests in this file compose two NAT rules that share one port space. Each
// rule alone is covered elsewhere; what is checked here is that one rule does
// not change what the other does.

const (
	cgSubA  = uint32(0x64400000) // 100.64.0.0/10, the cgnat subscriber space
	cgPoolA = uint32(0xc6336420) // 198.51.100.32, the cgnat pool's one address
	pfExt   = uint32(0xc6336463) // 198.51.100.99, a port-forward's own address
)

// srcOf returns the IPv4 source address of a transmitted frame.
func srcOf(frame []byte) uint32 {
	return binary.BigEndian.Uint32(frame[EthHeaderLen+12 : EthHeaderLen+16])
}

// TestPortForwardKeepsMasqueradeOffBlocks: a port-forward on the masquerade
// address is the ordinary home-router shape (publish a service on the address
// everything else hides behind). The reservation it makes on that address must
// not turn the address into a block-managed one, which caps every inside host
// at cgMaxSubBlocks blocks the moment a cgnat rule elsewhere turns blocks on.
func TestPortForwardKeepsMasqueradeOffBlocks(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP,
			ExtAddr: natExt, ExtPort: 8080, IntAddr: 0x0a000002, IntPort: 80}},
	})
	h := cgHandleOf(dp)
	st := h.st
	st.limits.maxPorts.Store(4096)
	h.SetPortBlocks(128, cgDefaultBlockIdle, 4096, nil)

	const want = 2000
	got := 0
	for i := 0; i < want; i++ {
		if out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, uint16(1024+i), 80)); out != nil {
			got++
		}
	}
	if got != want {
		t.Fatalf("masquerade host got %d of %d conversations once its external "+
			"also carried a port-forward", got, want)
	}
	if n := blocksHeld(st); n != 0 {
		t.Errorf("%d blocks were taken on a masquerade external", n)
	}
	if s := st.ports.used()[natExt]; s.BlocksCap != 0 {
		t.Errorf("a masquerade external reports a block grid (%d/%d)", s.BlocksUsed, s.BlocksCap)
	}
}

// TestPortForwardAddressIsNotAPoolAddress: a port-forward whose external is in
// no pool reserves nothing, because nothing allocates there. It must not add
// its address to the set pooled subscribers are spread over.
func TestPortForwardAddressIsNotAPoolAddress(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "subs",
			Prefix: cgSubA, Mask: 0xffc00000, Pool: []NATExtRange{{Lo: cgPoolA, Hi: cgPoolA}}}},
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP,
			ExtAddr: pfExt, ExtPort: 80, IntAddr: 0x0a000002, IntPort: 80}},
	})
	seen := map[uint32]int{}
	for i := 0; i < 200; i++ {
		out, _ := natInject(t, dp, 0, mkTCP(cgSubA+1+uint32(i), wanHost, 4000, 80))
		if out == nil {
			t.Fatalf("subscriber %d dropped: %v", i, dp.Drops)
		}
		seen[srcOf(out)]++
	}
	if n := seen[pfExt]; n != 0 {
		t.Fatalf("%d of 200 subscribers were translated behind the port-forward's "+
			"address, which is in no pool (distribution %v)", n, seen)
	}
	if seen[cgPoolA] != 200 {
		t.Fatalf("subscribers left the pool: %v", seen)
	}
}

// TestPooledSubscribersStayOffMasqueradeAddress: a masquerade external belongs
// to the rule that names it. A cgnat rule in the same config draws from its
// pool and nowhere else.
func TestPooledSubscribersStayOffMasqueradeAddress(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{
			{Name: "lan-out", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt},
			{Name: "subs", Prefix: cgSubA, Mask: 0xffc00000,
				Pool: []NATExtRange{{Lo: cgPoolA, Hi: cgPoolA}}},
		},
	})
	seen := map[uint32]int{}
	for i := 0; i < 200; i++ {
		out, _ := natInject(t, dp, 0, mkTCP(cgSubA+1+uint32(i), wanHost, 4000, 80))
		if out == nil {
			t.Fatalf("subscriber %d dropped: %v", i, dp.Drops)
		}
		seen[srcOf(out)]++
	}
	if n := seen[natExt]; n != 0 {
		t.Fatalf("%d of 200 cgnat subscribers were translated behind the "+
			"masquerade rule's address (distribution %v)", n, seen)
	}
	// The masquerade rule itself is unaffected.
	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if out == nil || srcOf(out) != natExt {
		t.Fatalf("the masquerade rule stopped translating behind its own address")
	}
}

// TestTwoPoolsStayApart: each cgnat rule draws from the pool it names.
func TestTwoPoolsStayApart(t *testing.T) {
	const subB, poolB = uint32(0x0a640000), uint32(0xc6336440) // 10.100.0.0/16 -> 198.51.100.64
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{
			{Name: "subs-a", Prefix: cgSubA, Mask: 0xffc00000,
				Pool: []NATExtRange{{Lo: cgPoolA, Hi: cgPoolA}}},
			{Name: "subs-b", Prefix: subB, Mask: 0xffff0000,
				Pool: []NATExtRange{{Lo: poolB, Hi: poolB}}},
		},
	})
	seen := map[uint32]int{}
	for i := 0; i < 200; i++ {
		out, _ := natInject(t, dp, 0, mkTCP(cgSubA+1+uint32(i), wanHost, 4000, 80))
		if out == nil {
			t.Fatalf("subscriber %d dropped: %v", i, dp.Drops)
		}
		seen[srcOf(out)]++
	}
	if n := seen[poolB]; n != 0 {
		t.Fatalf("%d of 200 subscribers of rule subs-a were translated behind "+
			"rule subs-b's pool (distribution %v)", n, seen)
	}
}
