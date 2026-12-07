package dataplane

// Adversarial frame builders for the Phase-1 robustness corpus (fuzz_test.go).
// Frames are addressed to fuzzRig's local/routed addresses so they actually
// reach the parsers under test.

import (
	"encoding/binary"
	"strconv"
)

var (
	srcV6       = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	dstRoutedV6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}
)

func itoa(n int) string { return strconv.Itoa(n) }

func ethV4Prefix() []byte {
	p := make([]byte, EthHeaderLen)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1}) // fuzzRig port-0 MAC
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 9})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	return p
}

func ethV6Prefix() []byte {
	p := make([]byte, EthHeaderLen)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 9})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv6)
	return p
}

// ipv4Raw builds eth+IPv4+4 bytes with caller-chosen version/IHL, total-length,
// and protocol, destined to a routed address (203.0.0.9).
func ipv4Raw(vhl byte, totlen uint16, proto byte, sport, dport uint16) []byte {
	p := append(ethV4Prefix(), make([]byte, IPv4HeaderLen+4)...)
	h := p[EthHeaderLen:]
	h[0] = vhl
	binary.BigEndian.PutUint16(h[2:4], totlen)
	h[8] = 64 // TTL
	h[9] = proto
	binary.BigEndian.PutUint32(h[12:16], 0x0a000009) // src
	binary.BigEndian.PutUint32(h[16:20], 0xcb000009) // dst (routed via if1)
	binary.BigEndian.PutUint16(h[20:22], sport)
	binary.BigEndian.PutUint16(h[22:24], dport)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h[:IPv4HeaderLen]))
	return p
}

// ipv4FragTCP builds a routed IPv4/TCP packet with the given flags+fragment
// field (e.g. 0x0100 = a non-first fragment; 0x2000 = MF set, offset 0). The
// four bytes after the header look like ports — a non-first fragment must not
// be classified by them.
func ipv4FragTCP(fragField uint16) []byte {
	p := ipv4Raw(0x45, IPv4HeaderLen+4, protoTCP, 1234, 22)
	h := p[EthHeaderLen:]
	binary.BigEndian.PutUint16(h[6:8], fragField)
	binary.BigEndian.PutUint16(h[10:12], 0)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h[:IPv4HeaderLen]))
	return p
}

// icmp6ToLocal builds an ICMPv6 echo request to the router's own v6 address,
// then overwrites the IPv6 payload-length field to plen. plen < 8 is the
// icmpLocal6 crasher (the ICMP slice becomes shorter than icmp[0]).
func icmp6ToLocal(plen uint16) []byte {
	body := []byte{icmp6EchoReq, 0, 0, 0, 0, 1, 0, 1} // 8-byte echo
	p := mkV6(0, srcV6, lanGw6, protoICMPv6, body, 64)
	binary.BigEndian.PutUint16(p[EthHeaderLen+4:EthHeaderLen+6], plen)
	return p
}

// ndShortOption builds a Neighbor Solicitation carrying a link-layer-address
// option — exercises processND's option walk.
func ndShortOption() []byte {
	body := make([]byte, 24+8)
	body[0] = icmp6NeighSol
	copy(body[8:24], lanGw6[:]) // target
	body[24] = ndOptSourceLLA
	body[25] = 1 // length in 8-byte units
	copy(body[26:32], []byte{0x02, 0, 0, 0, 0, 0x77})
	return mkV6(0, srcV6, lanGw6, protoICMPv6, body, 255)
}

// ipv6HopByHopTCP builds a routed IPv6 packet with a Hop-by-Hop extension
// header in front of a TCP header — the L4 ports are not at the fixed offset.
func ipv6HopByHopTCP() []byte {
	body := make([]byte, 8+4)
	body[0] = protoTCP // hop-by-hop's next-header = TCP
	body[1] = 0        // ext-header length (0 → 8 bytes)
	binary.BigEndian.PutUint16(body[8:10], 1234)
	binary.BigEndian.PutUint16(body[10:12], 22)
	return mkV6(0, srcV6, dstRoutedV6, 0 /*hop-by-hop*/, body, 64)
}
