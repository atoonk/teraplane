package dataplane

import "encoding/binary"

// Path MTU into a VXLAN segment.
//
// A packet the gateway routes into a VXLAN-backed bridge domain is checked
// against the gateway's own MTU, then gains 50 bytes of encapsulation (36 of
// outer IPv4, UDP and VXLAN, 14 of inner Ethernet) and is checked again as the
// outer packet against the underlay port. The outer packet has DF clear and
// this router does not fragment, so a routed packet between the two limits was
// dropped as frag-not-implemented and its sender was told nothing: a TCP
// session through the gateway stalled at the first full-size segment.
//
// vxlanTooBig is asked at the place where an oversize packet with DF clear is
// about to be dropped. If the packet is this router's own VXLAN encapsulation
// of a packet its gateway routed, the sender of the inner packet gets the
// answer a router owes it: Fragmentation Needed for IPv4 with DF set, Packet
// Too Big for IPv6, carrying the largest inner packet the underlay can take.
//
// What stays as it was, silent and counted frag-not-implemented:
//   - a bridged frame. A bridge does not send ICMP, and the frame's sender is
//     a host on the segment whose MTU is the operator's to set;
//   - an inner IPv4 packet with DF clear, which wants fragmenting.
//
// It reports whether the drop is now accounted for (m.Error is set).
func (dp *Dataplane) vxlanTooBig(id BufferID, m *PacketBuffer, mtu uint16) bool {
	if int(m.InputIf) >= len(dp.ifs.entries) {
		return false
	}
	// encapVXLAN4 hands the outer packet to the lookup as an arrival on the
	// tunnel interface. Nothing else reaches a routing node that way: a frame
	// decapsulated from the tunnel is bridged, and enters L3 as the gateway's.
	tun := dp.ifs.entries[m.InputIf].vxlanTun
	if tun == nil {
		return false
	}
	data := dp.Pool.Bytes(id, m)
	outer := int(m.L3Off)
	frame := outer + vxlanOverIP // the inner Ethernet frame
	if len(data) < frame+EthHeaderLen || data[outer] != 0x45 || data[outer+9] != 17 {
		return false
	}
	if int(tun.ifID) >= len(dp.ifL2Bd) || dp.ifL2Bd[tun.ifID] == 0 {
		return false
	}
	bvi := dp.bds[dp.ifL2Bd[tun.ifID]-1].bvi
	if bvi == 0 {
		return false // a domain with no gateway only bridges
	}
	bvi--
	gw := &dp.ifs.entries[bvi]
	if [6]byte(data[frame+6:frame+12]) != gw.mac {
		return false // bridged: the gateway did not send this frame
	}
	l3, et := innerL3Off(data, frame, len(data)-frame)
	if int(mtu) <= l3-outer {
		return false
	}
	innerMTU := mtu - uint16(l3-outer)
	switch et {
	case EtherTypeIPv4:
		if len(data) < l3+IPv4HeaderLen || data[l3+6]&ipv4FlagDF == 0 {
			return false
		}
		m.Error = ErrMTUExceeded
		if dp.ptbAllowed() && dp.vxlanFragNeeded4(data, frame, l3, bvi, innerMTU) {
			dp.PacketTooBig++
		}
		return true
	case EtherTypeIPv6:
		if len(data) < l3+IPv6HeaderLen {
			return false
		}
		m.Error = ErrMTUExceeded
		if dp.ptbAllowed() && dp.vxlanPacketTooBig6(data, frame, l3, bvi, innerMTU) {
			dp.PacketTooBig++
		}
		return true
	}
	return false
}

// vxlanErrorFrame starts the frame that carries the error: as if the host the
// packet was going to had sent it to the gateway. It enters ip4-input or
// ip6-input as an arrival on the gateway and is routed back to the sender from
// there, so the gateway's routing table, NAT and filters treat it as they
// would the same error from a router one hop further on. A packet that was
// destination-translated on its way in has the quoted header translated back.
func (dp *Dataplane) vxlanErrorFrame(data []byte, frame int, bvi uint16, etherType uint16, l3Len int) (BufferID, []byte, bool) {
	nid, ok := dp.Pool.Alloc()
	if !ok {
		return 0, nil, false
	}
	buf := dp.Pool.Data(nid)
	off := Headroom
	copy(buf[off:off+6], data[frame+6:frame+12]) // to the gateway
	copy(buf[off+6:off+12], data[frame:frame+6]) // from the inner destination
	binary.BigEndian.PutUint16(buf[off+12:off+14], etherType)
	nm := dp.Pool.Meta(nid)
	nm.Reset(uint16(off), uint16(EthHeaderLen+l3Len), bvi)
	nm.L3Off = EthHeaderLen
	return nid, buf[off+EthHeaderLen : off+EthHeaderLen+l3Len], true
}

// vxlanFragNeeded4 builds ICMP Destination Unreachable / Fragmentation Needed
// (RFC 1191) for the inner IPv4 packet at l3, from the gateway's address.
func (dp *Dataplane) vxlanFragNeeded4(data []byte, frame, l3 int, bvi uint16, mtu uint16) bool {
	if icmpErrorSuppressed4(data, l3) {
		return false
	}
	origSrc := binary.BigEndian.Uint32(data[l3+12 : l3+16])
	ourIP := dp.ifs.entries[bvi].srcAddrFor(origSrc)
	if ourIP == 0 {
		return false
	}
	quote := int(data[l3]&0x0f)*4 + 8 // the header with its options, and 8 bytes
	if quote > len(data)-l3 {
		quote = len(data) - l3
	}
	total := IPv4HeaderLen + 8 + quote
	nid, pkt, ok := dp.vxlanErrorFrame(data, frame, bvi, EtherTypeIPv4, total)
	if !ok {
		return false
	}
	ip := pkt[:IPv4HeaderLen]
	ip[0], ip[1] = 0x45, 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	ip[4], ip[5], ip[6], ip[7] = 0, 0, 0, 0
	ip[8], ip[9] = 64, protoICMP
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint32(ip[12:16], ourIP)
	binary.BigEndian.PutUint32(ip[16:20], origSrc)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
	icmp := pkt[IPv4HeaderLen:]
	icmp[0], icmp[1], icmp[2], icmp[3] = 3, 4, 0, 0
	binary.BigEndian.PutUint32(icmp[4:8], uint32(mtu))
	copy(icmp[8:], data[l3:l3+quote])
	binary.BigEndian.PutUint16(icmp[2:4], inetChecksum(icmp))
	dp.injectTo(dp.ip4InputNode, nid)
	return true
}

// vxlanPacketTooBig6 builds ICMPv6 Packet Too Big (RFC 4443) for the inner
// IPv6 packet at l3, from a global address of the gateway.
func (dp *Dataplane) vxlanPacketTooBig6(data []byte, frame, l3 int, bvi uint16, mtu uint16) bool {
	if icmpErrorSuppressed6(data, l3) {
		return false
	}
	var origSrc IP6
	copy(origSrc[:], data[l3+8:l3+24])
	ourIP := dp.ifs.entries[bvi].srcAddr6For(origSrc)
	if ourIP == (IP6{}) {
		return false
	}
	if isLinkLocal6(ourIP[:]) && !isLinkLocal6(origSrc[:]) {
		if ourIP = dp.borrowGlobal6(bvi); ourIP == (IP6{}) {
			return false
		}
	}
	quote := len(data) - l3
	if max := 1280 - IPv6HeaderLen - 8; quote > max {
		quote = max
	}
	icmpLen := 8 + quote
	nid, pkt, ok := dp.vxlanErrorFrame(data, frame, bvi, EtherTypeIPv6, IPv6HeaderLen+icmpLen)
	if !ok {
		return false
	}
	ip := pkt[:IPv6HeaderLen]
	ip[0], ip[1], ip[2], ip[3] = 0x60, 0, 0, 0
	binary.BigEndian.PutUint16(ip[4:6], uint16(icmpLen))
	ip[6], ip[7] = protoICMPv6, 64
	copy(ip[8:24], ourIP[:])
	copy(ip[24:40], origSrc[:])
	icmp := pkt[IPv6HeaderLen:]
	icmp[0], icmp[1], icmp[2], icmp[3] = 2, 0, 0, 0
	binary.BigEndian.PutUint32(icmp[4:8], uint32(mtu))
	copy(icmp[8:], data[l3:l3+quote])
	putICMP6Checksum(ip, icmp)
	dp.injectTo(dp.ip6InputNode, nid)
	return true
}
