package dataplane

// Phase-1 robustness fix: a non-first IPv4 fragment carries payload where the
// L4 header would be. Its "ports" must never be read for ACL classification
// (evasion) nor rewritten by NAT (corruption). See docs/DESIGN-ROBUSTNESS.md.

import (
	"encoding/binary"
	"testing"
)

// setFragOffset marks an eth+IPv4 frame with the given flags+fragment field and
// fixes the IP header checksum.
func setFragOffset(frame []byte, fragField uint16) {
	h := frame[EthHeaderLen:]
	binary.BigEndian.PutUint16(h[6:8], fragField)
	binary.BigEndian.PutUint16(h[10:12], 0)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h[:IPv4HeaderLen]))
}

// A non-first fragment must not be classified by the port bytes in its payload:
// the first fragment carries the real ports (and is filtered), but a non-first
// fragment is L3-only.
func TestACLFragmentNotPortClassified(t *testing.T) {
	dp := aclRig(t, ingress1([]ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
		Rules: []ACLRuleSpec{dport("deny-ssh", protoTCP, 22, false)}}}))

	// first fragment (offset 0) to port 22 → real L4 header → denied.
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 5000, 22)); out != nil {
		t.Fatal("first fragment to port 22 must be denied")
	}
	// same bytes as a NON-first fragment → the payload happens to read as
	// dport 22, but must not match the port term. Forwarded (L3-only), counted.
	nonFirst := mkL4(aLan, aWan, protoTCP, 5000, 22)
	setFragOffset(nonFirst, 0x0100) // fragment offset != 0
	if out, _ := inject(t, dp, 0, nonFirst); out == nil {
		t.Fatalf("non-first fragment must not match the port-22 deny (drops %v)", dp.Drops)
	}
	if dp.FragNoL4 != 1 {
		t.Fatalf("FragNoL4 = %d, want 1", dp.FragNoL4)
	}
}

// NAT must translate a non-first fragment's ADDRESS (so it stays consistent
// with its first fragment) without touching the bytes where an L4 header would
// be — rewriting a "checksum" there would corrupt the fragment.
func TestNATFragmentPayloadNotCorrupted(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})

	pkt := mkTCP(lanHost, wanHost, 1234, 80)
	setFragOffset(pkt, 0x0100) // non-first fragment of the same flow
	// stamp a recognizable pattern where natRewrite would otherwise clobber the
	// "TCP checksum" (l4 offset 16-17) and the "ports" (l4 offset 0-3).
	l4 := pkt[EthHeaderLen+IPv4HeaderLen:]
	want := append([]byte(nil), l4...)

	out, _ := natInject(t, dp, 0, pkt)
	if out == nil {
		t.Fatalf("fragment dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[12:16]) != natExt {
		t.Fatalf("source address not translated on the fragment: %08x", binary.BigEndian.Uint32(ip[12:16]))
	}
	if !ChecksumValid(ip) {
		t.Fatal("IP checksum invalid after fragment SNAT")
	}
	gotL4 := out[EthHeaderLen+IPv4HeaderLen:]
	for i := range want {
		if gotL4[i] != want[i] {
			t.Fatalf("NAT corrupted fragment payload at byte %d: %02x != %02x (whole: % x vs % x)",
				i, gotL4[i], want[i], gotL4, want)
		}
	}
	if dp.FragNoL4 != 1 {
		t.Fatalf("FragNoL4 = %d, want 1", dp.FragNoL4)
	}
}
