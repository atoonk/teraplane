package dataplane

import (
	"encoding/binary"
	"testing"
)

// mkV4Frag builds a non-first IPv4 fragment: 16 opaque payload bytes at the
// given fragment offset (8-octet units), with or without More-Fragments.
func mkV4Frag(src, dst uint32, proto byte, fragOff uint16, more bool) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+16)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+16))
	ff := fragOff & 0x1fff
	if more {
		ff |= 0x2000
	}
	binary.BigEndian.PutUint16(h[6:8], ff)
	h[8], h[9] = 64, proto
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	return p
}

// TestACLTCPFragmentOffsetOneFailsClosed: RFC 1858 section 3.2 and RFC 3128. A TCP
// fragment at offset 1 starts eight bytes into the TCP header, so on reassembly
// it overwrites the flags a filter read from the first fragment: a permitted
// ACK first fragment plus an offset-1 fragment carrying SYN delivers the SYN
// the filter denies. No sender produces one (it would mean an 8-byte first
// fragment, which is already dropped), so a filter drops it. Later fragments
// and other protocols are untouched.
func TestACLTCPFragmentOffsetOneFailsClosed(t *testing.T) {
	dp := aclRig(t, aclDenySynByFlags())
	const s, d = 0x0a000005, 0xcb007109

	for _, more := range []bool{true, false} {
		before := dp.Drops[ErrTinyFragment]
		if out, _ := inject(t, dp, 0, mkV4Frag(s, d, protoTCP, 1, more)); out != nil {
			t.Fatalf("a TCP fragment at offset 1 (more=%v) was forwarded through a filter", more)
		}
		if got := dp.Drops[ErrTinyFragment]; got != before+1 {
			t.Fatalf("offset-1 TCP fragment (more=%v): tiny-fragment drops %d -> %d, want +1", more, before, got)
		}
	}
	before := dp.Drops[ErrTinyFragment]
	if out, _ := inject(t, dp, 0, mkV4Frag(s, d, protoTCP, 2, false)); out == nil {
		t.Fatal("a TCP fragment at offset 2 (past the flags) must be forwarded by a default-permit filter")
	}
	if out, _ := inject(t, dp, 0, mkV4Frag(s, d, protoTCP, 185, true)); out == nil {
		t.Fatal("an ordinary later TCP fragment must be forwarded by a default-permit filter")
	}
	if out, _ := inject(t, dp, 0, mkV4Frag(s, d, protoUDP, 1, false)); out == nil {
		t.Fatal("a UDP fragment at offset 1 is legal (the UDP header is 8 bytes) and must be forwarded")
	}
	if got := dp.Drops[ErrTinyFragment]; got != before {
		t.Fatalf("the controls were counted as tiny fragments (%d -> %d)", before, got)
	}
}

// TestACLv6TCPFragmentOffsetOneFailsClosed is the IPv6 twin.
func TestACLv6TCPFragmentOffsetOneFailsClosed(t *testing.T) {
	dp := aclRig6(t, v6fragOffsetFilter())

	for _, more := range []bool{true, false} {
		before := dp.Drops[ErrTinyFragment]
		if out, _ := inject(t, dp, 0, mkV6Frag(lanSrc6, wanDst6, protoTCP, 1, more, 0, 0)); out != nil {
			t.Fatalf("an IPv6 TCP fragment at offset 1 (more=%v) was forwarded through a filter", more)
		}
		if got := dp.Drops[ErrTinyFragment]; got != before+1 {
			t.Fatalf("offset-1 IPv6 TCP fragment (more=%v): tiny-fragment drops %d -> %d, want +1", more, before, got)
		}
	}
	before := dp.Drops[ErrTinyFragment]
	if out, _ := inject(t, dp, 0, mkV6Frag(lanSrc6, wanDst6, protoTCP, 2, false, 0, 0)); out == nil {
		t.Fatal("an IPv6 TCP fragment at offset 2 must be forwarded by a default-permit filter")
	}
	if out, _ := inject(t, dp, 0, mkV6Frag(lanSrc6, wanDst6, protoTCP, 185, true, 0, 0)); out == nil {
		t.Fatal("an ordinary later IPv6 TCP fragment must be forwarded by a default-permit filter")
	}
	if out, _ := inject(t, dp, 0, mkV6Frag(lanSrc6, wanDst6, protoUDP, 1, false, 0, 0)); out == nil {
		t.Fatal("an IPv6 UDP fragment at offset 1 is legal and must be forwarded")
	}
	if got := dp.Drops[ErrTinyFragment]; got != before {
		t.Fatalf("the controls were counted as tiny fragments (%d -> %d)", before, got)
	}
}

// v6fragOffsetFilter: deny TCP SYN to :22 by flags, default permit.
func v6fragOffsetFilter() ACLConfig {
	return ACLConfig{MaxIf: 1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "no-syn", Family: 6, Proto: protoTCP,
				DPLo: 22, DPHi: 22, MatchDP: true,
				MatchFlags: true, TCPFlagsMask: 0x02, TCPFlagsVal: 0x02, Disp: ACLDeny}}}}}
}
