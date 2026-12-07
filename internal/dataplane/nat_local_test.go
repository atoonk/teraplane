package dataplane

import (
	"encoding/binary"
	"testing"
)

// TestNATMasqueradeSkipsLocalDst: masquerade must NOT translate traffic whose
// destination is one of the router's own addresses (e.g. an inside host pinging
// its gateway). NAT runs pre-routing at the inside interface, so without this
// guard it SNATs everything from the `from` subnet, breaking local delivery.
func TestNATMasqueradeSkipsLocalDst(t *testing.T) {
	const gw = 0x0a000001 // 10.0.0.1 — the router's own inside address (gateway)
	dp := natRig(t, NATConfig{
		Roles:      map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	})
	dp.SetInterfaceAddr(0, gw) // the router owns the gateway -> AdjLocal /32

	// inside host -> the gateway itself: must NOT be masqueraded, no session.
	out, _ := natInject(t, dp, 0, mkTCP(lanHost, gw, 1234, 80))
	if out != nil { // if it forwards at all, the source must be untouched
		ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
		if binary.BigEndian.Uint32(ip[12:16]) != lanHost {
			t.Fatalf("traffic to the gateway was masqueraded: src=%08x", binary.BigEndian.Uint32(ip[12:16]))
		}
	}
	if dp.Nat.SessCreated != 0 || dp.Nat.SNAT != 0 {
		t.Fatalf("NAT applied to local-destined traffic: sessions=%d snat=%d", dp.Nat.SessCreated, dp.Nat.SNAT)
	}

	// control: inside host -> outside IS masqueraded and creates a session.
	out2, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1235, 80))
	if out2 == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	ip2 := out2[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip2[12:16]) != natExt {
		t.Fatalf("outbound not masqueraded: %08x", binary.BigEndian.Uint32(ip2[12:16]))
	}
	if dp.Nat.SessCreated != 1 {
		t.Fatalf("outbound session not created: %d", dp.Nat.SessCreated)
	}
}

// TestNATStaticSkipsLocalDst: the 1:1 static SNAT flavour must also leave
// traffic destined to the router's own addresses untranslated. Otherwise an
// inside host with a 1:1 mapping cannot reach its gateway: its source is
// rewritten to the external before local delivery, so the router's reply goes
// to the external (nobody on the LAN) instead of back to the host. Same class
// of bug as the masquerade case above, but the static branch missed the guard.
func TestNATStaticSkipsLocalDst(t *testing.T) {
	const gw = 0x0a000001 // 10.0.0.1 — the router's own inside address (gateway)
	dp := natRig(t, NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})
	dp.SetInterfaceAddr(0, gw) // the router owns the gateway -> AdjLocal /32

	// 1:1-mapped inside host -> the gateway itself: source must be untouched.
	out, _ := natInject(t, dp, 0, mkTCP(lanHost, gw, 1234, 80))
	if out != nil {
		ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
		if binary.BigEndian.Uint32(ip[12:16]) != lanHost {
			t.Fatalf("traffic to the gateway was statically SNATed: src=%08x", binary.BigEndian.Uint32(ip[12:16]))
		}
	}
	if dp.Nat.SNAT != 0 {
		t.Fatalf("static SNAT applied to local-destined traffic: snat=%d", dp.Nat.SNAT)
	}

	// control: same host -> outside IS statically SNATed to its external.
	out2, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1235, 80))
	if out2 == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	ip2 := out2[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip2[12:16]) != natExt {
		t.Fatalf("outbound not statically SNATed: %08x", binary.BigEndian.Uint32(ip2[12:16]))
	}
	if dp.Nat.SNAT != 1 {
		t.Fatalf("outbound static SNAT not counted: %d", dp.Nat.SNAT)
	}
}
