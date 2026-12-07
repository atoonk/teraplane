// Package xdpudp implements the tsconn.Dataplane seam over a single AF_XDP
// fleet, so a tsnet client's OUTER WireGuard/UDP transport rides AF_XDP instead
// of a kernel UDP socket. It is used by cmd/tsswarm to build a load generator
// whose "sent" count is honest (the kernel path drops silently after counting a
// datagram as sent) and a sink that is not capped by the kernel UDP stack.
//
// The clients stay real tailscale nodes doing real handshakes and real
// ChaCha20; only the outer socket changes. See docs and the plan for the honest
// scope: this makes the generator faster AND truthful, but it stays crypto-bound.
package xdpudp

import (
	"encoding/binary"
	"net/netip"
)

// Outer transport wire format: Eth [+802.1Q] | IPv4 | UDP | payload.
//
// The UDP checksum is written as 0, which is legal for IPv4 (RFC 768) and is
// exactly what the router does in its no-transport-checksum mode
// (internal/runner/tailscale.go): the WireGuard payload is AEAD-authenticated,
// so the outer UDP checksum buys nothing and costs 85-95% of frame-build time.
const (
	ethHdrLen = 14
	vlanTag   = 4
	ipHdrLen  = 20 // no options; IHL is always 5
	udpHdrLen = 8
	tpid8021Q = 0x8100
	etherIPv4 = 0x0800

	// FrameOverhead is the L2+L3+L4 header cost of a tagged frame; a caller sizes
	// its UMEM payload budget as frameCap - FrameOverhead.
	FrameOverhead = ethHdrLen + vlanTag + ipHdrLen + udpHdrLen
)

// buildUDPFrame writes Eth[+802.1Q]+IPv4+UDP+payload into frame (a UMEM slice)
// and returns the total frame length, or 0 if frame is too small to hold it.
//
// vlan==0 emits an untagged frame; otherwise an 802.1Q tag with the given VID
// (PCP/DEI 0). The IPv4 header checksum is computed; the UDP checksum is left 0.
func buildUDPFrame(frame []byte, srcMAC, dstMAC [6]byte, vlan uint16, src, dst netip.AddrPort, payload []byte) int {
	l2 := ethHdrLen
	if vlan != 0 {
		l2 = ethHdrLen + vlanTag
	}
	total := l2 + ipHdrLen + udpHdrLen + len(payload)
	if len(frame) < total {
		return 0
	}
	// Ethernet
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	if vlan != 0 {
		binary.BigEndian.PutUint16(frame[12:14], tpid8021Q)
		binary.BigEndian.PutUint16(frame[14:16], vlan&0x0fff)
		binary.BigEndian.PutUint16(frame[16:18], etherIPv4)
	} else {
		binary.BigEndian.PutUint16(frame[12:14], etherIPv4)
	}
	// IPv4
	ip := frame[l2:]
	ip[0] = 0x45
	ip[1] = 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipHdrLen+udpHdrLen+len(payload)))
	binary.BigEndian.PutUint16(ip[4:6], 0)      // identification
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF bit (14), fragment offset 0
	ip[8] = 64                                  // TTL
	ip[9] = 17                                  // UDP
	ip[10], ip[11] = 0, 0                       // checksum, computed below
	s4 := src.Addr().As4()
	d4 := dst.Addr().As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip[:ipHdrLen]))
	// UDP (checksum 0)
	udp := ip[ipHdrLen:]
	binary.BigEndian.PutUint16(udp[0:2], src.Port())
	binary.BigEndian.PutUint16(udp[2:4], dst.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpHdrLen+len(payload)))
	binary.BigEndian.PutUint16(udp[6:8], 0)
	copy(udp[udpHdrLen:], payload)
	return total
}

// ParseUDPFrame extracts the IPv4/UDP addressing and payload from a received
// frame. It accepts both untagged and single-802.1Q-tagged frames: the ixgbe
// NIC strips the tag before XDP when rxvlan is on, so neither can be assumed.
//
// ok is false for anything that is not a whole, unfragmented IPv4/UDP frame:
// non-IPv4 ethertype, IP options (IHL != 5), non-UDP protocol, a fragment (MF
// set or non-zero fragment offset), or a truncated frame. The returned payload
// aliases frame; the caller must copy it before recycling the descriptor (the
// tsconn deliver callback copies synchronously, which satisfies this).
func ParseUDPFrame(frame []byte) (dstIP uint32, dstPort uint16, srcIP uint32, srcPort uint16, payload []byte, ok bool) {
	if len(frame) < ethHdrLen {
		return
	}
	l2 := ethHdrLen
	et := binary.BigEndian.Uint16(frame[12:14])
	if et == tpid8021Q {
		if len(frame) < ethHdrLen+vlanTag {
			return
		}
		l2 = ethHdrLen + vlanTag
		et = binary.BigEndian.Uint16(frame[16:18])
	}
	if et != etherIPv4 {
		return
	}
	if len(frame) < l2+ipHdrLen {
		return
	}
	ip := frame[l2:]
	if ip[0] != 0x45 { // IPv4, IHL 5 (no options)
		return
	}
	if ip[9] != 17 { // UDP
		return
	}
	// Reject fragments: MF bit (0x2000) set OR fragment offset (low 13 bits) != 0.
	if binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
		return
	}
	totalLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if totalLen < ipHdrLen+udpHdrLen || l2+totalLen > len(frame) {
		return
	}
	udp := ip[ipHdrLen:]
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if udpLen < udpHdrLen || ipHdrLen+udpLen > totalLen {
		return
	}
	srcIP = binary.BigEndian.Uint32(ip[12:16])
	dstIP = binary.BigEndian.Uint32(ip[16:20])
	srcPort = binary.BigEndian.Uint16(udp[0:2])
	dstPort = binary.BigEndian.Uint16(udp[2:4])
	payload = udp[udpHdrLen:udpLen]
	ok = true
	return
}

// ipChecksum is the standard RFC 1071 one's-complement header checksum.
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
