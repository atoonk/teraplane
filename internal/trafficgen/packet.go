// Package trafficgen is a standalone load generator and sink used by
// `teractl traffic gen|sink`. It builds self-validating UDP frames, paces them
// to a target packet- or bit-rate, and (on the sink) counts loss, duplication,
// and reordering. It talks to the wire through a small TxBackend/RxBackend seam
// so the same generator/sink drive AF_PACKET (veth/any netdev), memif, or (later)
// AF_XDP without change.
package trafficgen

import (
	"encoding/binary"
	"fmt"
)

// Wire format — Eth | IPv4 | UDP | payload. The payload is self-validating so a
// sink detects loss/dup/reorder from any generator that speaks the same format
// (this is the same layout cmd/fwdbench uses):
//
//	payload @ offset 42: magic u32 | flow u16 | seq u32 | ts u64 | fill…
const (
	ethLen    = 14
	ipLen     = 20
	udpLen    = 8
	payOff    = ethLen + ipLen + udpLen // 42 (untagged)
	minSize   = payOff + 18             // 60: magic4 + flow2 + seq4 + ts8
	benchMag  = 0xB0FF1E5A
	etherv4   = 0x0800
	etherv6   = 0x86dd
	ip6Len    = 40 // fixed IPv6 header
	tpid8021Q = 0x8100
	vlanLen   = 4

	// L4 header lengths for the protocols the generator can emit. The payload
	// offset is l2 + l3 + one of these, which is why both stamp and parse have
	// to agree on the protocol rather than assuming UDP.
	tcpLen  = 20
	icmpLen = 8

	protoICMP = 1
	protoTCP  = 6
	protoUDP  = 17

	// TCP flag bits, for the SYN -> data -> FIN cadence the generator walks each
	// tuple through. A NAT under UDP-only load never leaves its UDP path; these
	// are what exercise the state machine and the fast close-timeout reclaim.
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpACK = 0x10
)

// l4Len is the header length for an IP protocol number, and reports false for
// anything this package does not speak.
func l4Len(proto byte) (int, bool) {
	switch proto {
	case protoUDP:
		return udpLen, true
	case protoTCP:
		return tcpLen, true
	case protoICMP:
		return icmpLen, true
	}
	return 0, false
}

// l2len returns the L2 header length of a frame (18 with an 802.1Q tag, else 14).
// Frames are tagged on TX when a VLAN is requested; a receiving NIC with VLAN
// offload usually strips the tag again, so both stamp and parse detect it.
func l2len(p []byte) int {
	if len(p) >= 14 && binary.BigEndian.Uint16(p[12:14]) == tpid8021Q {
		return ethLen + vlanLen
	}
	return ethLen
}

// buildTemplate builds the constant Eth[+802.1Q]+IPv4+UDP header once; per-packet
// fields (src IP, flow, seq, ts, checksum) are written by stampPacket. vlan != 0
// inserts an 802.1Q tag so frames cross a VLAN trunk; size is the on-wire L2
// frame length (tag included).
func buildTemplate(size int, dstMAC, srcMAC [6]byte, dstIP uint32, ttl byte, sport, dport, vlan uint16) []byte {
	return buildTemplateProto(protoUDP, size, dstMAC, srcMAC, dstIP, ttl, sport, dport, vlan)
}

// buildTemplateProto is buildTemplate for a chosen IP protocol. UDP produces a
// byte-identical frame to the original, so every existing benchmark is unmoved.
//
// TCP carries a real 20-byte header whose flags the generator rewrites per
// packet; ICMP carries an 8-byte echo header whose identifier plays the role the
// source port plays elsewhere — a NAT keys ICMP sessions on it, so varying it is
// what makes ICMP churn.
func buildTemplateProto(proto byte, size int, dstMAC, srcMAC [6]byte, dstIP uint32, ttl byte, sport, dport, vlan uint16) []byte {
	hlen, ok := l4Len(proto)
	if !ok {
		hlen = udpLen
		proto = protoUDP
	}
	l2 := ethLen
	if vlan != 0 {
		l2 = ethLen + vlanLen
	}
	if size < l2+ipLen+hlen+18 {
		size = l2 + ipLen + hlen + 18
	}
	p := make([]byte, size)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	if vlan != 0 {
		binary.BigEndian.PutUint16(p[12:14], tpid8021Q)
		binary.BigEndian.PutUint16(p[14:16], vlan&0x0fff) // PCP/DEI 0
		binary.BigEndian.PutUint16(p[16:18], etherv4)
	} else {
		binary.BigEndian.PutUint16(p[12:14], etherv4)
	}
	ip := p[l2:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(size-l2))
	ip[8] = ttl
	ip[9] = proto
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	l4 := ip[ipLen:]
	switch proto {
	case protoTCP:
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		l4[12] = 5 << 4 // data offset: 5 words, no options
		l4[13] = tcpSYN // the opening flag; setTCPFlags rewrites it per packet
		binary.BigEndian.PutUint16(l4[14:16], 65535)
	case protoICMP:
		l4[0] = 8 // echo request
		binary.BigEndian.PutUint16(l4[4:6], sport)
		// The ICMP checksum is left at zero, like the UDP one. Nothing on the
		// path validates it, and a NAT that rewrites the identifier has to fix
		// it up itself anyway.
	default:
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
		binary.BigEndian.PutUint16(l4[4:6], uint16(size-l2-ipLen))
	}
	binary.BigEndian.PutUint32(p[l2+ipLen+hlen:l2+ipLen+hlen+4], benchMag)
	return p
}

// setL4Ident rewrites the per-tuple identity field of an already-stamped frame:
// the source port for UDP and TCP, the echo identifier for ICMP. This is the
// field the churn epoch walks, and it is what a stateful device keys on.
//
// No checksum work is needed: the IPv4 header checksum does not cover L4, and
// the generator leaves the L4 checksums at zero.
func setL4Ident(buf []byte, ident uint16) {
	l2 := l2len(buf)
	switch buf[l2+9] {
	case protoICMP:
		binary.BigEndian.PutUint16(buf[l2+ipLen+4:l2+ipLen+6], ident)
	default:
		binary.BigEndian.PutUint16(buf[l2+ipLen:l2+ipLen+2], ident)
	}
}

// setTCPFlags rewrites the TCP flag byte, for the SYN -> data -> FIN walk.
func setTCPFlags(buf []byte, flags byte) {
	l2 := l2len(buf)
	if buf[l2+9] != protoTCP {
		return
	}
	buf[l2+ipLen+13] = flags
}

// stampPacket copies tmpl into buf and writes the per-packet fields, recomputing
// the IPv4 header checksum (src varies per flow). Returns the frame length.
func stampPacket(buf, tmpl []byte, flow uint16, seq uint32, srcIP, dstIP uint32, ts uint64) int {
	n := copy(buf, tmpl)
	l2 := l2len(buf)
	// The payload sits after the L4 header, and that is 8 bytes for UDP and
	// ICMP but 20 for TCP. Hardcoding udpLen here stamped every TCP frame 12
	// bytes early, so the magic landed inside the TCP header and the sink
	// counted every one of them as corrupt. parsePacket derives the same offset
	// the same way; the two must agree or the wire format is not self-validating
	// at all.
	l4, ok := l4Len(buf[l2+9])
	if !ok {
		l4 = udpLen
	}
	po := l2 + ipLen + l4
	ip := buf[l2:]
	binary.BigEndian.PutUint32(ip[12:16], srcIP)
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip[:ipLen]))
	binary.BigEndian.PutUint16(buf[po+4:po+6], flow)
	binary.BigEndian.PutUint32(buf[po+6:po+10], seq)
	binary.BigEndian.PutUint64(buf[po+10:po+18], ts)
	return n
}

// buildTemplate6 is the IPv6 analog of buildTemplate: Eth[+802.1Q]|IPv6|UDP with
// the self-validating payload. IPv6 has no header checksum and we leave the UDP
// checksum 0 (not validated on the forwarding/sink path). size is the on-wire L2
// frame length.
func buildTemplate6(size int, dstMAC, srcMAC [6]byte, dstIP [16]byte, hop byte, sport, dport, vlan uint16) []byte {
	l2 := ethLen
	if vlan != 0 {
		l2 = ethLen + vlanLen
	}
	if size < l2+ip6Len+udpLen+18 {
		size = l2 + ip6Len + udpLen + 18
	}
	p := make([]byte, size)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	if vlan != 0 {
		binary.BigEndian.PutUint16(p[12:14], tpid8021Q)
		binary.BigEndian.PutUint16(p[14:16], vlan&0x0fff)
		binary.BigEndian.PutUint16(p[16:18], etherv6)
	} else {
		binary.BigEndian.PutUint16(p[12:14], etherv6)
	}
	ip := p[l2:]
	ip[0] = 0x60                                                // version 6, traffic class/flow label 0
	binary.BigEndian.PutUint16(ip[4:6], uint16(size-l2-ip6Len)) // payload length (UDP + data)
	ip[6] = 17                                                  // next header: UDP
	ip[7] = hop
	copy(ip[24:40], dstIP[:])
	udp := ip[ip6Len:]
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(size-l2-ip6Len))
	binary.BigEndian.PutUint32(p[l2+ip6Len+udpLen:], benchMag)
	return p
}

// stampPacket6 writes the per-packet IPv6 fields (src address varies per flow;
// no checksum to recompute) plus the payload flow/seq/ts.
func stampPacket6(buf, tmpl []byte, flow uint16, seq uint32, srcIP [16]byte, ts uint64) int {
	n := copy(buf, tmpl)
	l2 := l2len(buf)
	po := l2 + ip6Len + udpLen
	copy(buf[l2+8:l2+24], srcIP[:]) // IPv6 source address
	binary.BigEndian.PutUint16(buf[po+4:po+6], flow)
	binary.BigEndian.PutUint32(buf[po+6:po+10], seq)
	binary.BigEndian.PutUint64(buf[po+10:po+18], ts)
	return n
}

// setSrcPort rewrites the UDP source port of an already-stamped IPv4 frame.
// The UDP checksum is left at zero (the generator never computes one) and the
// IPv4 header checksum does not cover L4, so nothing else has to change.
func setSrcPort(buf []byte, sport uint16) {
	l2 := l2len(buf)
	binary.BigEndian.PutUint16(buf[l2+ipLen:l2+ipLen+2], sport)
}

// parsePacket extracts (magic, flow, seq, ttl, ts) from a received IPv4 or IPv6
// UDP frame, tolerating an 802.1Q tag (in case the NIC didn't strip it). ttl is
// the IPv4 TTL or the IPv6 hop limit; ts is the generator's send timestamp in
// unix nanoseconds, or 0 when it was not asked to stamp one. ok is false for
// anything too short or neither family (the sink counts those as corrupt).
//
// The return order matches cmd/fwdbench's copy of this parser deliberately: the
// two speak the same wire format and are meant to stay readable side by side.
func parsePacket(p []byte) (magic uint32, flow uint16, seq uint32, ttl byte, ts uint64, ok bool) {
	l2 := l2len(p)
	if len(p) < l2 {
		return 0, 0, 0, 0, 0, false
	}
	var l3, ttlOff int
	switch binary.BigEndian.Uint16(p[l2-2 : l2]) {
	case etherv4:
		l3, ttlOff = ipLen, l2+8
	case etherv6:
		l3, ttlOff = ip6Len, l2+7 // hop limit
	default:
		return 0, 0, 0, 0, 0, false
	}
	// The payload sits after the L4 header, whose size depends on the protocol:
	// 8 for UDP and ICMP, 20 for TCP. Assuming UDP here (which this did) makes
	// every TCP frame parse 12 bytes short — the magic check then fails and the
	// sink counts perfectly good packets as corrupt.
	//
	// IPv6 keeps the old assumption deliberately: the generator only ever emits
	// UDP over v6, and the next-header byte is at a different offset.
	l4 := udpLen
	if l3 == ipLen {
		var ok bool
		if l4, ok = l4Len(p[l2+9]); !ok {
			return 0, 0, 0, 0, 0, false
		}
	}
	po := l2 + l3 + l4
	if len(p) < po+18 {
		return 0, 0, 0, 0, 0, false
	}
	ttl = p[ttlOff]
	// TLS payload mode (payload_tls.go) parks the bench header inside the
	// TLS-opaque bytes: the ClientHello random (offset 11) or right after an
	// application-data record header (offset 5). Dispatch on the record type
	// byte, gated on the magic actually being there so ordinary payloads that
	// happen to start with 0x16/0x17 still fail cleanly as corrupt.
	if p[po] == tlsRecHandshake || p[po] == tlsRecAppData {
		off := po + tlsAppDataOff
		if p[po] == tlsRecHandshake {
			off = po + tlsCHRandomOff
		}
		if len(p) >= off+18 && binary.BigEndian.Uint32(p[off:off+4]) == benchMag {
			po = off
		}
	}
	magic = binary.BigEndian.Uint32(p[po : po+4])
	flow = binary.BigEndian.Uint16(p[po+4 : po+6])
	seq = binary.BigEndian.Uint32(p[po+6 : po+10])
	ts = binary.BigEndian.Uint64(p[po+10 : po+18])
	return magic, flow, seq, ttl, ts, true
}

// isTCPCtrl reports whether the frame is an IPv4 TCP packet with an empty
// payload — TLS payload mode's SYN/FIN control frames, which are deliberately
// bench-header-free (any SYN payload poisons DPI stream parsing).
func isTCPCtrl(p []byte) bool {
	l2 := l2len(p)
	if len(p) < l2+ipLen+tcpLen || binary.BigEndian.Uint16(p[l2-2:l2]) != etherv4 {
		return false
	}
	return p[l2+9] == protoTCP &&
		binary.BigEndian.Uint16(p[l2+2:l2+4]) == uint16(ipLen+tcpLen)
}

// ipChecksum is the RFC-1071 one's-complement sum over the IPv4 header.
func ipChecksum(h []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(h); i += 2 {
		s += uint32(h[i])<<8 | uint32(h[i+1])
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

// Exported protocol numbers and a name parser, so the CLI can validate a
// -proto flag without duplicating the mapping.
const (
	ProtoUDP  = protoUDP
	ProtoTCP  = protoTCP
	ProtoICMP = protoICMP
)

// ProtoNumber maps a protocol name to its IP protocol number.
func ProtoNumber(name string) (byte, error) {
	switch name {
	case "udp", "UDP", "":
		return protoUDP, nil
	case "tcp", "TCP":
		return protoTCP, nil
	case "icmp", "ICMP":
		return protoICMP, nil
	}
	return 0, fmt.Errorf("unknown protocol %q: want udp, tcp, or icmp", name)
}
