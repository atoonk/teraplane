package bfd

import (
	"encoding/binary"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// ttlMax is the TTL / hop limit BFD sends and requires (RFC 5881 5: the GTSM
// check proves the packet did not cross a router).
const ttlMax = 255

func tcpAddr(a netip.Addr) tcpip.Address { return tcpip.AddrFromSlice(a.AsSlice()) }

// Frame wraps payload in IPv4 or IPv6 plus UDP, TTL/hop limit 255, with the IP
// header and UDP checksums filled. src and dst must be of the same family:
// a mixed pair is a programming error and panics.
func Frame(src, dst netip.AddrPort, payload []byte) []byte {
	sa, da := src.Addr().Unmap(), dst.Addr().Unmap()
	if sa.Is4() != da.Is4() {
		panic("bfd.Frame: mixed address families")
	}
	ipLen := header.IPv6MinimumSize
	if sa.Is4() {
		ipLen = header.IPv4MinimumSize
	}
	udpLen := header.UDPMinimumSize + len(payload)
	b := make([]byte, ipLen+udpLen)
	if sa.Is4() {
		ip := header.IPv4(b)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(b)), TTL: ttlMax, Protocol: uint8(header.UDPProtocolNumber),
			SrcAddr: tcpAddr(sa), DstAddr: tcpAddr(da),
		})
		ip.SetChecksum(^ip.CalculateChecksum())
	} else {
		header.IPv6(b).Encode(&header.IPv6Fields{
			PayloadLength: uint16(udpLen), TransportProtocol: header.UDPProtocolNumber, HopLimit: ttlMax,
			SrcAddr: tcpAddr(sa), DstAddr: tcpAddr(da),
		})
	}
	u := header.UDP(b[ipLen:])
	u.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(udpLen)})
	copy(u[header.UDPMinimumSize:], payload)
	sum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, tcpAddr(sa), tcpAddr(da), uint16(udpLen))
	sum = checksum.Checksum(payload, sum)
	c := ^u.CalculateChecksum(sum)
	if c == 0 { // RFC 768: a computed 0 is sent as all ones; 0 means none
		c = 0xffff
	}
	u.SetChecksum(c)
	return b
}

// Unframe parses an L3 packet carrying UDP. ok is false for anything that is
// not an unfragmented IPv4 or IPv6-with-UDP-next-header packet with a
// consistent length. IPv4 options are skipped through IHL. The UDP checksum is
// not verified, as the dataplane receive path does not either.
func Unframe(l3 []byte) (src, dst netip.AddrPort, ttl uint8, payload []byte, ok bool) {
	if len(l3) < 1 {
		return
	}
	var udp []byte
	var sa, da netip.Addr
	switch l3[0] >> 4 {
	case 4:
		if len(l3) < header.IPv4MinimumSize {
			return
		}
		ip := header.IPv4(l3)
		ihl := int(ip.HeaderLength())
		tl := int(ip.TotalLength())
		if ihl < header.IPv4MinimumSize || tl < ihl || tl > len(l3) ||
			ip.Protocol() != uint8(header.UDPProtocolNumber) ||
			ip.Flags()&header.IPv4FlagMoreFragments != 0 || ip.FragmentOffset() != 0 {
			return
		}
		udp, ttl = l3[ihl:tl], ip.TTL()
		sa, da = netip.AddrFrom4(ip.SourceAddress().As4()), netip.AddrFrom4(ip.DestinationAddress().As4())
	case 6:
		if len(l3) < header.IPv6MinimumSize {
			return
		}
		ip := header.IPv6(l3)
		end := header.IPv6MinimumSize + int(ip.PayloadLength())
		if ip.TransportProtocol() != header.UDPProtocolNumber || end > len(l3) {
			return
		}
		udp, ttl = l3[header.IPv6MinimumSize:end], ip.HopLimit()
		sa, da = netip.AddrFrom16(ip.SourceAddress().As16()), netip.AddrFrom16(ip.DestinationAddress().As16())
	default:
		return
	}
	if len(udp) < header.UDPMinimumSize || int(binary.BigEndian.Uint16(udp[4:])) != len(udp) {
		return
	}
	u := header.UDP(udp)
	return netip.AddrPortFrom(sa, u.SourcePort()), netip.AddrPortFrom(da, u.DestinationPort()), ttl,
		udp[header.UDPMinimumSize:], true
}
