package dataplane

import (
	"encoding/binary"
	"testing"
)

// IPv6 ACL addresses (2001:db8:1::/64 = LAN, 2001:db8:2::/64 = WAN).
var (
	lanGw6  = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	lanSrc6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}
	nh6     = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	wanDst6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}
	off6    = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5} // off-LAN source
	mask64  = IP6{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	lanNet6 = ip6And(lanSrc6, mask64) // 2001:db8:1::/64
)

// mkV6L4 builds an IPv6 TCP/UDP packet with the given ports (to wanDst6).
func mkV6L4(src, dst IP6, nextHdr byte, sport, dport uint16) []byte {
	body := make([]byte, 8)
	binary.BigEndian.PutUint16(body[0:2], sport)
	binary.BigEndian.PutUint16(body[2:4], dport)
	return mkV6(0, src, dst, nextHdr, body, 64)
}

// aclRig6 forwards IPv6: if0 (2001:db8:1::/64) and a route to 2001:db8:2::/64
// via if1, with acl6-input/acl6-output attached.
func aclRig6(t *testing.T, c ACLConfig) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv6Features:       []Feature{{Name: "acl6-input", Fn: AclInput6Fn}},
		IPv6OutputFeatures: []Feature{{Name: "acl6-output", Fn: AclOutput6Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr6(0, lanGw6) // gives if0 a v6 address to source rejects
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1) // 2001:db8:2::/64 via if1
	dp.SetACL(c)
	return dp
}

// v6dportDeny builds an ingress filter: deny <proto> to dport from a v6 source,
// default permit.
func v6ssh(src IP6, mask IP6) ACLConfig {
	return ACLConfig{MaxIf: 1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "no-ssh", Family: 6,
				Src6: ip6And(src, mask), SrcMask6: mask,
				Proto: protoTCP, DPLo: 22, DPHi: 22, MatchDP: true, Disp: ACLDeny}}}}}
}

// TestACLv6Match: a v6 term matches on source prefix + protocol + port.
func TestACLv6Match(t *testing.T) {
	dp := aclRig6(t, v6ssh(lanSrc6, mask64))

	// SSH from the LAN prefix → denied
	if out, _ := inject(t, dp, 0, mkV6L4(lanSrc6, wanDst6, protoTCP, 40000, 22)); out != nil {
		t.Fatal("v6 SSH from the LAN should be denied")
	}
	// HTTPS from the LAN prefix → permitted (port miss → default permit)
	if out, _ := inject(t, dp, 0, mkV6L4(lanSrc6, wanDst6, protoTCP, 40000, 443)); out == nil {
		t.Fatalf("v6 HTTPS should be permitted (drops %v)", dp.Drops)
	}
	// SSH from an off-LAN source → permitted (source miss)
	if out, _ := inject(t, dp, 0, mkV6L4(off6, wanDst6, protoTCP, 40000, 22)); out == nil {
		t.Fatal("v6 SSH from off-LAN should be permitted (source miss)")
	}
}

// TestACLv6Reject: an ingress v6 reject drops the packet and sends an ICMPv6
// Destination Unreachable (type 1, code 1) back, rate-limited to 1/s.
func TestACLv6Reject(t *testing.T) {
	dp := aclRig6(t, ACLConfig{MaxIf: 1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "no-ssh", Family: 6, Src6: lanNet6, SrcMask6: mask64,
				Proto: protoTCP, DPLo: 22, DPHi: 22, MatchDP: true, Disp: ACLReject}}}}})

	out, _ := inject(t, dp, 0, mkV6L4(lanSrc6, wanDst6, protoTCP, 40000, 22))
	if out == nil {
		t.Fatal("v6 reject should emit an ICMPv6 unreachable")
	}
	if binary.BigEndian.Uint16(out[12:14]) != EtherTypeIPv6 {
		t.Fatalf("reject reply ethertype = %04x, want IPv6", binary.BigEndian.Uint16(out[12:14]))
	}
	ip := out[EthHeaderLen:]
	if ip[6] != protoICMPv6 {
		t.Fatalf("reply next-header = %d, want ICMPv6", ip[6])
	}
	var src, dst IP6
	copy(src[:], ip[8:24])
	copy(dst[:], ip[24:40])
	if src != lanGw6 || dst != lanSrc6 {
		t.Fatalf("reply src/dst = %x / %x, want gw / sender", src, dst)
	}
	icmp := ip[IPv6HeaderLen:]
	if icmp[0] != 1 || icmp[1] != 1 {
		t.Fatalf("ICMPv6 type/code = %d/%d, want 1/1 (admin prohibited)", icmp[0], icmp[1])
	}

	// second reject within a second: dropped, no new ICMP
	if out2, _ := inject(t, dp, 0, mkV6L4(lanSrc6, wanDst6, protoTCP, 40000, 22)); out2 != nil {
		t.Fatal("second v6 reject within 1s should be rate-limited")
	}
	if _, rejects := dp.ACLNamedCounters(); rejects != 1 {
		t.Fatalf("v6 rejects sent = %d, want 1", rejects)
	}
}

// TestACLMixedFamily: one filter with a v4 term and a v6 term, attached to
// both arcs — each family hits only its own term.
func TestACLMixedFamily(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}},
		IPv6Features: []Feature{{Name: "acl6-input", Fn: AclInput6Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	// v4 forwarding
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
	// v6 forwarding
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)

	dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true, Rules: []ACLRuleSpec{
			{Name: "v4-deny", Family: 4, SrcNet: 0x0a000000, SrcMask: 0xff000000, Proto: aclAnyProto, Disp: ACLDeny},
			{Name: "v6-deny", Family: 6, Src6: lanNet6, SrcMask6: mask64, Proto: aclAnyProto, Disp: ACLDeny},
		}}}})

	// v4 from 10.x → hits the v4 term (deny)
	if out, _ := inject(t, dp, 0, mkL4(0x0a000005, 0xcb007109, protoTCP, 1, 80)); out != nil {
		t.Fatal("v4 from 10.0.0.0/8 should be denied by the v4 term")
	}
	// v4 from another source → permitted (v6 term never applies to v4)
	if out, _ := inject(t, dp, 0, mkL4(0xc0a80005, 0xcb007109, protoTCP, 1, 80)); out == nil {
		t.Fatal("v4 from 192.168.x should be permitted")
	}
	// v6 from the LAN prefix → hits the v6 term (deny)
	if out, _ := inject(t, dp, 0, mkV6L4(lanSrc6, wanDst6, protoTCP, 1, 80)); out != nil {
		t.Fatal("v6 from 2001:db8:1::/64 should be denied by the v6 term")
	}
	// v6 from off-LAN → permitted
	if out, _ := inject(t, dp, 0, mkV6L4(off6, wanDst6, protoTCP, 1, 80)); out == nil {
		t.Fatal("v6 from off-LAN should be permitted")
	}
}

// aclRigDual forwards BOTH families (v4: 10.0.0.0/24 via if0, 203.0.113.0/24
// via if1; v6: 2001:db8:1::/64 via if0, 2001:db8:2::/64 via if1) with the ACL
// nodes on both arcs — so a family-scoped term can be checked against each.
func aclRigDual(t *testing.T, c ACLConfig) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features:       []Feature{{Name: "acl-input", Fn: AclInputFn}},
		IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn}},
		IPv6Features:       []Feature{{Name: "acl6-input", Fn: AclInput6Fn}},
		IPv6OutputFeatures: []Feature{{Name: "acl6-output", Fn: AclOutput6Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(0, 0x0a000005, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0a000000, 24, 0x0a000005, 0)
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	dp.SetACL(c)
	return dp
}

// TestACLFamilyScoping: an ADDRESS-LESS term pinned with Family matches only
// that family — the exact win of the `family inet|inet6` qualifier. The v4 hot
// loop skips a Family:6 term via the compile-time impossible-v4 match; aclEval6
// skips a Family:4 term. Same filter, opposite families, opposite verdicts.
func TestACLFamilyScoping(t *testing.T) {
	// address-less "deny udp/4242", once pinned to v6, once to v4.
	mk := func(fam uint8) ACLConfig {
		return ACLConfig{MaxIf: 1, HasIn: true,
			Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
			Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
				Rules: []ACLRuleSpec{{Name: "no-4242", Family: fam,
					Proto: protoUDP, DPLo: 4242, DPHi: 4242, MatchDP: true, Disp: ACLDeny}}}}}
	}
	v4pkt := mkL4(0x0a000005, 0xcb007109, protoUDP, 1000, 4242)
	v6pkt := mkV6L4(lanSrc6, wanDst6, protoUDP, 1000, 4242)

	// Family:6 — v6 UDP/4242 denied, identical v4 packet permitted (skipped).
	dp := aclRigDual(t, mk(6))
	if out, _ := inject(t, dp, 0, v6pkt); out != nil {
		t.Fatal("family inet6: v6 UDP/4242 should be denied")
	}
	if out, _ := inject(t, dp, 0, v4pkt); out == nil {
		t.Fatal("family inet6: v4 UDP/4242 must be permitted (v6 term skipped on v4)")
	}
	// Family:4 — the mirror.
	dp = aclRigDual(t, mk(4))
	if out, _ := inject(t, dp, 0, v4pkt); out != nil {
		t.Fatal("family inet: v4 UDP/4242 should be denied")
	}
	if out, _ := inject(t, dp, 0, v6pkt); out == nil {
		t.Fatal("family inet: v6 UDP/4242 must be permitted (v4 term skipped on v6)")
	}
}

// TestACLv6AllocFree: the v6 matcher allocates nothing per packet.
func TestACLv6AllocFree(t *testing.T) {
	dp := aclRig6(t, v6ssh(lanSrc6, mask64))
	pkt := mkV6L4(lanSrc6, wanDst6, protoTCP, 40000, 22)
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	m.L3Off = EthHeaderLen
	chain := dp.acl.ingress[0]
	data := dp.Pool.Bytes(id, m)
	if n := testing.AllocsPerRun(1000, func() { dp.aclEval6(chain, nil, m, data, aclIngress) }); n != 0 {
		t.Fatalf("aclEval6 allocated %.0f per call", n)
	}
}

// mkV6Frag builds an IPv6 packet carrying a Fragment header (next-header 44).
// fragOff is the 13-bit fragment offset (in 8-octet units); more sets the M flag.
// A first fragment (fragOff 0, more true) still carries the L4 header, so sport/
// dport are placed after the fragment header; later fragments (fragOff > 0) carry
// opaque payload instead.
func mkV6Frag(src, dst IP6, l4proto byte, fragOff uint16, more bool, sport, dport uint16) []byte {
	fh := make([]byte, 8)
	fh[0] = l4proto // next header
	field := fragOff << 3
	if more {
		field |= 0x0001
	}
	binary.BigEndian.PutUint16(fh[2:4], field)
	binary.BigEndian.PutUint32(fh[4:8], 0xdeadbeef) // identification
	body := fh
	if fragOff == 0 { // first fragment carries the L4 header
		l4 := make([]byte, 8)
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		body = append(body, l4...)
	} else {
		body = append(body, make([]byte, 16)...) // opaque non-first payload
	}
	return mkV6(0, src, dst, 44, body, 64)
}

// v6fragDeny builds an ingress filter: deny fragments (fragment yes), default permit.
func v6fragDeny() ACLConfig {
	return ACLConfig{MaxIf: 1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "no-frag", Family: 6, Proto: aclAnyProto,
				MatchFrag: true, WantFrag: true, Disp: ACLDeny}}}}}
}

// TestACLv6FragmentMatchesFirstAndLater: `fragment yes` must match a fragmented
// datagram's FIRST fragment (More set, offset 0) as well as its later fragments
// (offset > 0), mirroring IPv4's "MF set or offset != 0" — a whole (unfragmented)
// packet must still pass. Regression for the v4/v6 `fragment` inconsistency where
// v6 matched only non-first fragments and let the initial fragment through.
func TestACLv6FragmentMatchesFirstAndLater(t *testing.T) {
	dp := aclRig6(t, v6fragDeny())

	// a whole (unfragmented) packet is not a fragment → permitted.
	if out, _ := inject(t, dp, 0, mkV6L4(lanSrc6, wanDst6, protoTCP, 40000, 22)); out == nil {
		t.Fatal("an unfragmented v6 packet must NOT match `fragment yes`")
	}
	// the FIRST fragment (More set, offset 0) → must be denied (the fix).
	if out, _ := inject(t, dp, 0, mkV6Frag(lanSrc6, wanDst6, protoTCP, 0, true, 40000, 22)); out != nil {
		t.Fatal("the initial v6 fragment must match `fragment yes` (was the v4/v6 inconsistency)")
	}
	// a LATER fragment (offset > 0) → must be denied (already worked).
	if out, _ := inject(t, dp, 0, mkV6Frag(lanSrc6, wanDst6, protoTCP, 185, false, 0, 0)); out != nil {
		t.Fatal("a non-first v6 fragment must match `fragment yes`")
	}
}

// TestACLv6FirstFragmentStillPortClassifiable: the initial fragment carries the
// L4 header, so a PORT-based term must still see its ports (it is both a fragment
// AND classifiable), exactly as on IPv4.
func TestACLv6FirstFragmentStillPortClassifiable(t *testing.T) {
	dp := aclRig6(t, v6ssh(lanSrc6, mask64)) // deny TCP/22 by port
	if out, _ := inject(t, dp, 0, mkV6Frag(lanSrc6, wanDst6, protoTCP, 0, true, 40000, 22)); out != nil {
		t.Fatal("the initial fragment's TCP/22 must still be port-classified and denied")
	}
	// a non-first fragment has no L4 header → the port term cannot match it (it is
	// permitted here, since this filter only denies by port).
	if out, _ := inject(t, dp, 0, mkV6Frag(lanSrc6, wanDst6, protoTCP, 185, false, 0, 0)); out == nil {
		t.Fatal("a non-first fragment carries no ports, so the port deny must not match it")
	}
}

// mkV6DeepChain builds an IPv6 packet that buries an L4 header under nExt
// Destination-Options extension headers (each a minimal 8 bytes), to model the
// RFC 7112 extension-header evasion.
func mkV6DeepChain(src, dst IP6, nExt int, l4proto byte, sport, dport uint16) []byte {
	var body []byte
	for i := 0; i < nExt; i++ {
		next := byte(60) // another Destination-Options header
		if i == nExt-1 {
			next = l4proto // last header points to the L4 protocol
		}
		body = append(body, next, 0, 0, 0, 0, 0, 0, 0) // hdr-ext-len 0 => 8 bytes
	}
	l4 := make([]byte, 8)
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	body = append(body, l4...)
	return mkV6(0, src, dst, 60, body, 64) // base next-header = 60 (Dest-Options)
}

// TestACLv6DeepChainFailsClosed: a header chain longer than the parser bound
// cannot be L4-classified, so with a port-based deny + default permit it must be
// DROPPED (fail closed, ErrIPv6HdrChain) rather than forwarded past the filter —
// closing the extension-header evasion. A chain within the bound is still
// classified and its blocked port is denied normally.
func TestACLv6DeepChainFailsClosed(t *testing.T) {
	dp := aclRig6(t, v6ssh(lanSrc6, mask64)) // deny TCP/22 by port, default permit

	// within the bound: TCP/22 under 7 ext headers is classified → denied.
	if out, _ := inject(t, dp, 0, mkV6DeepChain(lanSrc6, wanDst6, 7, protoTCP, 40000, 22)); out != nil {
		t.Fatal("TCP/22 under 7 extension headers must still be classified and denied")
	}
	// beyond the bound: 9 ext headers → chain unwalkable → fail closed (dropped),
	// NOT forwarded on default-permit, and counted under ipv6-hdr-chain.
	before := dp.Drops[ErrIPv6HdrChain]
	if out, _ := inject(t, dp, 0, mkV6DeepChain(lanSrc6, wanDst6, 9, protoTCP, 40000, 22)); out != nil {
		t.Fatal("a >8-header chain must be dropped (fail closed), not forwarded past the port filter")
	}
	if dp.Drops[ErrIPv6HdrChain] != before+1 {
		t.Fatalf("deep-chain drop not counted under ipv6-hdr-chain (%d -> %d)", before, dp.Drops[ErrIPv6HdrChain])
	}
	// even a chain to a NON-blocked port (23) must fail closed, since it cannot be
	// classified at all — the evasion doesn't care which port hides under the chain.
	if out, _ := inject(t, dp, 0, mkV6DeepChain(lanSrc6, wanDst6, 9, protoTCP, 40000, 23)); out != nil {
		t.Fatal("an unclassifiable deep chain must fail closed regardless of the buried port")
	}
}

// TestACLv6ESPNotFailedClosed: ESP terminates the chain in a well-formed way (we
// just can't read the encrypted payload), so it must NOT be swept up by the
// fail-closed drop — a port-only deny permits it (only address/protocol terms can
// filter ESP), exactly as before the fix.
func TestACLv6ESPNotFailedClosed(t *testing.T) {
	dp := aclRig6(t, v6ssh(lanSrc6, mask64)) // deny TCP/22 by port, default permit
	esp := mkV6(0, lanSrc6, wanDst6, 50, make([]byte, 16), 64)
	if out, _ := inject(t, dp, 0, esp); out == nil {
		t.Fatal("ESP is well-formed (opaque terminal), it must not be dropped as a malformed chain")
	}
}
