package main

import "encoding/binary"

// The benchmark packet: Eth | IPv4 | UDP | bench-payload. The payload is
// self-validating so the sink detects loss, duplication, reordering, corruption,
// and (via TTL) that the packet made exactly N forwarding hops. Identical for
// teraplane and VPP — the harness never changes between engines.
//
//	payload @ offset 42: magic u32 | flow u16 | seq u32 | txns u64 | fill...
const (
	ethLen   = 14
	ipLen    = 20
	ip6Len   = 40
	udpLen   = 8
	payOff   = ethLen + ipLen + udpLen  // 42 (IPv4)
	payOff6  = ethLen + ip6Len + udpLen // 62 (IPv6)
	minSize  = payOff + 18              // 60 (magic4+flow2+seq4+ts8)
	minSize6 = payOff6 + 18             // 80
	benchMag = 0xB0FF1E5A
	etherV6  = 0x86DD
)

// buildTemplate makes a header template (Eth+IPv4+UDP) with everything constant
// filled; per-packet fields (src IP, payload) are stamped by stampPacket.
func buildTemplate(size int, dstMAC, srcMAC [6]byte, dstIP uint32, ttl byte) []byte {
	if size < minSize {
		size = minSize
	}
	p := make([]byte, size)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(p[12:14], 0x0800)
	ip := p[ethLen:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(size-ethLen))
	ip[8] = ttl
	ip[9] = 17 // UDP
	binary.BigEndian.PutUint32(ip[16:20], dstIP)
	// src IP stamped per flow; checksum recomputed per packet (src varies).
	udp := ip[ipLen:]
	binary.BigEndian.PutUint16(udp[0:2], 49152)
	binary.BigEndian.PutUint16(udp[2:4], 49152)
	binary.BigEndian.PutUint16(udp[4:6], uint16(size-ethLen-ipLen))
	binary.BigEndian.PutUint32(p[payOff:payOff+4], benchMag)
	return p
}

// stampPacket writes template + per-packet fields (flow, seq, src IP, dst IP,
// sampled ts, IP checksum) into buf, returns the packet length. dstIP lets the
// generator spread traffic across the FIB (0 = keep the template's dst).
func stampPacket(buf, tmpl []byte, flow uint16, seq uint32, srcIP, dstIP uint32, ts uint64) int {
	n := copy(buf, tmpl)
	ip := buf[ethLen:]
	binary.BigEndian.PutUint32(ip[12:16], srcIP)
	if dstIP != 0 {
		binary.BigEndian.PutUint32(ip[16:20], dstIP)
	}
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip[:ipLen]))
	binary.BigEndian.PutUint16(buf[payOff+4:payOff+6], flow)
	binary.BigEndian.PutUint32(buf[payOff+6:payOff+10], seq)
	binary.BigEndian.PutUint64(buf[payOff+10:payOff+18], ts)
	return n
}

// parsePacket extracts (magic, flow, seq, ttl, ts) from a received frame. It is
// family-aware via the EtherType, and also decapsulates a GRE-over-IPv6 egress
// frame [outer-IPv6 | GRE(4) | inner IPv4/IPv6 | ...] so the sink reads the INNER
// packet's ttl/hop-limit (decremented once by the tunnel) and payload. Every
// packet self-describes; the sink needs no flag.
func parsePacket(p []byte) (magic uint32, flow uint16, seq uint32, ttl byte, ts uint64, ok bool) {
	if len(p) < minSize {
		return 0, 0, 0, 0, 0, false
	}
	off := payOff
	if binary.BigEndian.Uint16(p[12:14]) == etherV6 {
		if len(p) < minSize6 {
			return 0, 0, 0, 0, 0, false
		}
		if p[ethLen+6] == 47 { // GRE over IPv6: read the inner packet, base GRE (4B)
			in := ethLen + ip6Len + 4 // inner IP header
			if binary.BigEndian.Uint16(p[ethLen+ip6Len+2:ethLen+ip6Len+4]) == etherV6 {
				ttl = p[in+7] // inner IPv6 hop limit
				off = in + ip6Len + udpLen
			} else {
				ttl = p[in+8] // inner IPv4 TTL
				off = in + ipLen + udpLen
			}
			if len(p) < off+18 {
				return 0, 0, 0, 0, 0, false
			}
			magic = binary.BigEndian.Uint32(p[off : off+4])
			flow = binary.BigEndian.Uint16(p[off+4 : off+6])
			seq = binary.BigEndian.Uint32(p[off+6 : off+10])
			ts = binary.BigEndian.Uint64(p[off+10 : off+18])
			return magic, flow, seq, ttl, ts, true
		}
		ttl = p[ethLen+7] // IPv6 Hop Limit
		off = payOff6
	} else {
		ttl = p[ethLen+8] // IPv4 TTL
	}
	magic = binary.BigEndian.Uint32(p[off : off+4])
	flow = binary.BigEndian.Uint16(p[off+4 : off+6])
	seq = binary.BigEndian.Uint32(p[off+6 : off+10])
	ts = binary.BigEndian.Uint64(p[off+10 : off+18])
	return magic, flow, seq, ttl, ts, true
}

// buildTemplate6 makes an IPv6 header template (Eth+IPv6+UDP). IPv6 has no header
// checksum, so stampPacket6 only rewrites the addresses and payload.
func buildTemplate6(size int, dstMAC, srcMAC [6]byte, dstIP6 [16]byte, hoplimit byte) []byte {
	if size < minSize6 {
		size = minSize6
	}
	p := make([]byte, size)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(p[12:14], etherV6)
	ip := p[ethLen:]
	binary.BigEndian.PutUint32(ip[0:4], 0x60000000) // version 6, TC 0, flow label 0
	binary.BigEndian.PutUint16(ip[4:6], uint16(size-ethLen-ip6Len))
	ip[6] = 17 // next header: UDP
	ip[7] = hoplimit
	copy(ip[24:40], dstIP6[:]) // src stamped per flow @ ip[8:24]
	udp := ip[ip6Len:]
	binary.BigEndian.PutUint16(udp[0:2], 49152)
	binary.BigEndian.PutUint16(udp[2:4], 49152)
	binary.BigEndian.PutUint16(udp[4:6], uint16(size-ethLen-ip6Len-udpLen))
	binary.BigEndian.PutUint32(p[payOff6:payOff6+4], benchMag)
	return p
}

// stampPacket6 writes template + per-packet fields for IPv6 (src/dst addr, flow,
// seq, ts). No checksum. dstIP6 lets the generator spread across the FIB.
func stampPacket6(buf, tmpl []byte, flow uint16, seq uint32, srcIP6, dstIP6 [16]byte, ts uint64) int {
	n := copy(buf, tmpl)
	ip := buf[ethLen:]
	copy(ip[8:24], srcIP6[:])
	copy(ip[24:40], dstIP6[:])
	binary.BigEndian.PutUint16(buf[payOff6+4:payOff6+6], flow)
	binary.BigEndian.PutUint32(buf[payOff6+6:payOff6+10], seq)
	binary.BigEndian.PutUint64(buf[payOff6+10:payOff6+18], ts)
	return n
}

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
