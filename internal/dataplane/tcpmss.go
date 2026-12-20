package dataplane

import (
	"encoding/binary"
	"math/bits"
)

// clampTCPMSS lowers the MSS option of a TCP SYN or SYN-ACK to limit, fixing
// the TCP checksum incrementally (RFC 1624). tcp starts at the TCP header and
// ends at the end of the IP payload. An MSS at or under limit, a segment that
// is not a SYN, a missing MSS option and malformed options all leave the
// packet as it is; the MSS is never raised and no option is inserted.
// It reports whether it rewrote the option.
func clampTCPMSS(tcp []byte, limit uint16) bool {
	if len(tcp) < 20 || tcp[13]&0x02 == 0 {
		return false
	}
	doff := int(tcp[12]>>4) * 4
	if doff < 20 || doff > len(tcp) {
		return false
	}
	// Every MSS option, not the first alone: a receiver may take the last of
	// two, and a sender could put a small one in front of a large one.
	changed := false
	for i := 20; i < doff; {
		switch kind := tcp[i]; kind {
		case 0: // end of option list
			return changed
		case 1: // no-op
			i++
		default:
			l := 0
			if i+1 < doff {
				l = int(tcp[i+1])
			}
			if l < 2 || i+l > doff {
				return changed
			}
			if kind != 2 {
				i += l
				continue
			}
			if l != 4 { // not an MSS a receiver takes; one after it may be
				i += l
				continue
			}
			old := binary.BigEndian.Uint16(tcp[i+2:])
			if old <= limit {
				i += l
				continue
			}
			binary.BigEndian.PutUint16(tcp[i+2:], limit)
			o, n := old, limit
			if (i+2)&1 == 1 {
				// The value straddles two checksum words; a one's-complement sum
				// is byte-order symmetric, so the swapped words give its delta.
				o, n = bits.ReverseBytes16(o), bits.ReverseBytes16(n)
			}
			c := binary.BigEndian.Uint16(tcp[16:])
			binary.BigEndian.PutUint16(tcp[16:], ChecksumUpdate16(c, o, n))
			changed = true
			i += l
		}
	}
	return changed
}

// TCPMSSFromMTU, given to SetInterfaceTCPMSS, derives the limit from the
// interface's MTU at packet time: MTU minus the IP and TCP headers (40 for
// IPv4, 60 for IPv6), so a live MTU change moves it too.
const TCPMSSFromMTU uint16 = 0xffff

// SetInterfaceTCPMSS makes forwarded TCP SYNs that enter or leave the logical
// interface carry an MSS of at most mss (0 = off, TCPMSSFromMTU = from the MTU).
func (dp *Dataplane) SetInterfaceTCPMSS(ifID, mss uint16) {
	if int(ifID) >= len(dp.ifs.entries) {
		return
	}
	e := &dp.ifs.entries[ifID]
	// hasTCPMSS, the gate of the per-packet call, is whether any interface
	// clamps: a count of them, moved on each change between off and on, so the
	// last tcp-mss taken away takes the cost away (and a boot with thousands
	// of units does not scan them all for each).
	switch {
	case e.tcpMSS == 0 && mss != 0:
		dp.tcpMSSIfs++
	case e.tcpMSS != 0 && mss == 0:
		dp.tcpMSSIfs--
	}
	e.tcpMSS = mss
	dp.hasTCPMSS = dp.tcpMSSIfs > 0
}

// The interface a packet entered by is Pool.rxIf, not m.InputIf: a NAT return
// to an inside host in another table has its lookup steered there, and
// InputIf then names that table's interface, not the WAN the packet came in
// by (whose tcp-mss the SYN-ACK would lose).
//
// tcpMSSAsks reports whether either interface of a routed packet clamps. It is
// asked of every routed packet once some interface does, ahead of anything
// read from the packet, and reads two interface entries.
func (dp *Dataplane) tcpMSSAsks(in, out uint16) bool {
	e := dp.ifs.entries
	return (int(in) < len(e) && e[in].tcpMSS != 0) || (int(out) < len(e) && e[out].tcpMSS != 0)
}

// tcpMSSLimit is the smallest limit the two interfaces ask for, 0 if neither
// does. hdrs is what the MTU-derived form takes off the MTU: the IP and TCP
// headers (40 for IPv4, 60 for IPv6). An MTU that leaves no room for a
// segment gives no limit, never a wrapped one.
func (dp *Dataplane) tcpMSSLimit(in, out uint16, hdrs int) uint16 {
	var limit uint16
	for _, id := range [2]uint16{in, out} {
		if int(id) >= len(dp.ifs.entries) {
			continue
		}
		v := dp.ifs.entries[id].tcpMSS
		if v == TCPMSSFromMTU {
			if mtu := int(dp.ifMTU(id)); mtu > hdrs {
				v = uint16(mtu - hdrs)
			} else {
				v = 0
			}
		}
		if v != 0 && (limit == 0 || v < limit) {
			limit = v
		}
	}
	return limit
}

// clampTCPMSS4 clamps a routed IPv4 packet whose L3 header sits at buf[l3:],
// leaving the packet as it is when it is not the first fragment of a TCP SYN,
// or when the router itself sent it (only forwarded traffic is clamped). Only
// called from the rewrite nodes, when one of the packet's two interfaces
// clamps (tcpMSSAsks); out is the egress logical interface.
//
// Full checksums only: a packet with a partial (pseudo-header) checksum is a
// GSO super-frame here, and the ingress adapters complete every other one.
func (dp *Dataplane) clampTCPMSS4(id BufferID, m *PacketBuffer, buf []byte, l3 int, out uint16) {
	// Not a super-frame (it carries a pseudo-header partial, and is never a
	// SYN) and not a later fragment. The caller has seen that the TTL does
	// not end here: such a packet is dropped, and quoted as it came.
	if m.GSOType != 0 || buf[l3+9] != protoTCP || !ipv4FirstFragment(buf, l3) {
		return
	}
	end := l3 + int(binary.BigEndian.Uint16(buf[l3+2:l3+4]))
	if live := int(m.DataOff) + int(m.Length); end > live {
		end = live
	}
	start := l3 + int(buf[l3]&0x0f)*4
	if start+20 > end || buf[start+13]&0x02 == 0 || dp.Pool.IsLocal(id) {
		return
	}
	if limit := dp.tcpMSSLimit(dp.Pool.rxIf(id, m), out, 40); limit != 0 && clampTCPMSS(buf[start:end], limit) {
		dp.TCPMSSClamped4++
	}
}

// clampTCPMSS6 is clampTCPMSS4 for IPv6, walking the extension headers to the
// TCP header. A packet with an authentication header is left alone: the MSS
// is inside what AH signs. (ESP hides the TCP header altogether.)
func (dp *Dataplane) clampTCPMSS6(id BufferID, m *PacketBuffer, buf []byte, l3 int, out uint16) {
	nh := buf[l3+6]
	if m.GSOType != 0 || (nh != protoTCP && !ipv6ExtHdr(nh) && nh != 44) {
		return // 44 is a fragment header, which ipv6ExtHdr leaves out
	}
	// TCP right after the IPv6 header, which is nearly every packet: the SYN
	// bit, before the walk of the chain below.
	if nh == protoTCP && int(m.Length) >= int(m.L3Off)+IPv6HeaderLen+14 && buf[l3+IPv6HeaderLen+13]&0x02 == 0 {
		return
	}
	end := l3 + IPv6HeaderLen + int(binary.BigEndian.Uint16(buf[l3+4:l3+6]))
	if live := int(m.DataOff) + int(m.Length); end > live {
		end = live
	}
	proto, start, first, ok, _, malformed := ipv6L4(buf[:end], l3)
	if proto != protoTCP || !first || !ok || malformed || start+20 > end || buf[start+13]&0x02 == 0 ||
		dp.Pool.IsLocal(id) || ipv6ChainHasAH(buf[:end], l3, start) {
		return
	}
	if limit := dp.tcpMSSLimit(dp.Pool.rxIf(id, m), out, 60); limit != 0 && clampTCPMSS(buf[start:end], limit) {
		dp.TCPMSSClamped6++
	}
}

// ipv6ChainHasAH reports whether an authentication header (51) sits anywhere
// between the IPv6 header at l3 and the upper-layer header at l4. ipv6L4 walks
// through AH to the TCP header behind it; the clamp must not write there.
func ipv6ChainHasAH(data []byte, l3, l4 int) bool {
	nh := data[l3+6]
	for off := l3 + IPv6HeaderLen; off < l4 && off+2 <= len(data); {
		switch nh {
		case 51:
			return true
		case 44: // fragment: fixed 8 bytes
			nh, off = data[off], off+8
		default:
			if !ipv6ExtHdr(nh) {
				return false
			}
			nh, off = data[off], off+(int(data[off+1])+1)*8
		}
	}
	return nh == 51
}

// tcpMSSOut is the egress interface a packet's tcp-mss is asked of. A bare
// IP-in-IP adjacency (a load balancer's encapsulating backend) has no tunnel
// interface, and its IfID of 0 is not interface 0. There is no egress to ask
// then: the ingress interface, in, is given back, so that it alone is asked
// (no "none" number, which an interface could come to hold).
func (a *Adjacency) tcpMSSOut(in uint16) uint16 {
	if a.Midchain && a.IfID == 0 {
		return in
	}
	return a.IfID
}
