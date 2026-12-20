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
	for i := 20; i < doff; {
		switch kind := tcp[i]; kind {
		case 0: // end of option list
			return false
		case 1: // no-op
			i++
		default:
			l := 0
			if i+1 < doff {
				l = int(tcp[i+1])
			}
			if l < 2 || i+l > doff {
				return false
			}
			if kind != 2 {
				i += l
				continue
			}
			if l != 4 {
				return false
			}
			old := binary.BigEndian.Uint16(tcp[i+2:])
			if old <= limit {
				return false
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
			return true
		}
	}
	return false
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
	dp.ifs.entries[ifID].tcpMSS = mss
	if mss != 0 {
		dp.hasTCPMSS = true // sticky, like hasBond: only gates the per-packet call
	}
}

// tcpMSSLimit is the smallest limit the two interfaces ask for, 0 if neither
// does. ipHdr is the IP header size the MTU-derived form subtracts from the
// MTU after the TCP header's 20 bytes.
func (dp *Dataplane) tcpMSSLimit(in, out uint16, ipHdr int) uint16 {
	var limit uint16
	for _, id := range [2]uint16{in, out} {
		if int(id) >= len(dp.ifs.entries) {
			continue
		}
		v := dp.ifs.entries[id].tcpMSS
		if v == TCPMSSFromMTU {
			v = dp.ifMTU(id) - uint16(ipHdr)
		}
		if v != 0 && (limit == 0 || v < limit) {
			limit = v
		}
	}
	return limit
}

// clampTCPMSS4 clamps a routed IPv4 packet whose L3 header sits at buf[l3:],
// leaving the packet as it is when it is not the first fragment of a TCP SYN.
// Only called from the rewrite nodes, with dp.hasTCPMSS set; out is the egress
// logical interface.
func (dp *Dataplane) clampTCPMSS4(m *PacketBuffer, buf []byte, l3 int, out uint16) {
	if m.GSOType != 0 || buf[l3+9] != protoTCP || !ipv4FirstFragment(buf, l3) {
		return // a super-frame carries a pseudo-header partial, and is never a SYN
	}
	end := l3 + int(binary.BigEndian.Uint16(buf[l3+2:l3+4]))
	if live := int(m.DataOff) + int(m.Length); end > live {
		end = live
	}
	start := l3 + int(buf[l3]&0x0f)*4
	if start+20 > end || buf[start+13]&0x02 == 0 {
		return
	}
	if limit := dp.tcpMSSLimit(m.InputIf, out, 40); limit != 0 {
		clampTCPMSS(buf[start:end], limit)
	}
}

// clampTCPMSS6 is clampTCPMSS4 for IPv6, walking the extension headers to the
// TCP header.
func (dp *Dataplane) clampTCPMSS6(m *PacketBuffer, buf []byte, l3 int, out uint16) {
	if nh := buf[l3+6]; m.GSOType != 0 || (nh != protoTCP && !ipv6ExtHdr(nh) && nh != 44) {
		return
	}
	end := l3 + IPv6HeaderLen + int(binary.BigEndian.Uint16(buf[l3+4:l3+6]))
	if live := int(m.DataOff) + int(m.Length); end > live {
		end = live
	}
	proto, start, first, ok, _, malformed := ipv6L4(buf[:end], l3)
	if proto != protoTCP || !first || !ok || malformed || start+20 > end || buf[start+13]&0x02 == 0 {
		return
	}
	if limit := dp.tcpMSSLimit(m.InputIf, out, 60); limit != 0 {
		clampTCPMSS(buf[start:end], limit)
	}
}
