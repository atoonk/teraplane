package dataplane

import (
	"encoding/binary"
	"testing"
)

// TestICMPErrorSuppressed4 pins RFC 1812 §4.3.2.7: teraplane must not generate an
// ICMPv4 error in reply to another ICMP error, for a non-first fragment (whose
// quote would lack an L4 header), or toward a non-unicast source - but must
// still reply to ordinary traffic (so traceroute via ICMP echo keeps working).
func TestICMPErrorSuppressed4(t *testing.T) {
	mk := func(proto byte, fragField uint16, src uint32, icmpType byte) []byte {
		b := make([]byte, IPv4HeaderLen+8)
		b[0] = 0x45
		b[9] = proto
		binary.BigEndian.PutUint16(b[6:8], fragField)
		binary.BigEndian.PutUint32(b[12:16], src)
		if proto == protoICMP {
			b[IPv4HeaderLen] = icmpType
		}
		return b
	}
	const uni = uint32(0x0a000005) // 10.0.0.5, a real unicast host

	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"normal TCP is answerable", mk(protoTCP, 0, uni, 0), false},
		{"ICMP echo request is answerable (traceroute)", mk(protoICMP, 0, uni, 8), false},
		{"non-first fragment is suppressed", mk(protoTCP, 0x0020, uni, 0), true},
		{"reply to ICMP Time Exceeded is suppressed", mk(protoICMP, 0, uni, 11), true},
		{"reply to ICMP Unreachable is suppressed", mk(protoICMP, 0, uni, 3), true},
		{"multicast source is suppressed", mk(protoTCP, 0, 0xe0000001, 0), true},
		{"unspecified source is suppressed", mk(protoTCP, 0, 0, 0), true},
	}
	for _, c := range cases {
		if got := icmpErrorSuppressed4(c.pkt, 0); got != c.want {
			t.Errorf("%s: icmpErrorSuppressed4 = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestICMPErrorSuppressed6 is the IPv6 twin (RFC 4443 §2.4).
func TestICMPErrorSuppressed6(t *testing.T) {
	mkV6 := func(nh byte, src [16]byte, l4 []byte) []byte {
		b := make([]byte, IPv6HeaderLen+len(l4))
		b[0] = 0x60
		b[6] = nh
		b[7] = 64
		copy(b[8:24], src[:])
		copy(b[IPv6HeaderLen:], l4)
		return b
	}
	var uni [16]byte
	uni[0], uni[15] = 0x20, 1 // 2000::1 unicast
	var mc [16]byte
	mc[0], mc[15] = 0xff, 1 // ff00::1 multicast
	// a fragment header (next=TCP) whose offset is non-zero → non-first fragment
	nonFirstFrag := []byte{protoTCP, 0, 0x00, 0x08, 0, 0, 0, 1}

	cases := []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"normal TCP is answerable", mkV6(protoTCP, uni, []byte{0, 80, 0, 0}), false},
		{"ICMPv6 echo request is answerable", mkV6(protoICMPv6, uni, []byte{128, 0, 0, 0}), false},
		{"multicast source is suppressed", mkV6(protoTCP, mc, []byte{0, 80, 0, 0}), true},
		{"reply to ICMPv6 error is suppressed", mkV6(protoICMPv6, uni, []byte{1, 0, 0, 0}), true},
		{"non-first fragment is suppressed", mkV6(44, uni, nonFirstFrag), true},
	}
	for _, c := range cases {
		if got := icmpErrorSuppressed6(c.pkt, 0); got != c.want {
			t.Errorf("%s: icmpErrorSuppressed6 = %v, want %v", c.name, got, c.want)
		}
	}
}
