// Package vrrp is the Virtual Router Redundancy Protocol for one virtual
// router on one interface: version 3 (RFC 9568) for IPv4 and IPv6, and
// version 2 (RFC 3768) without authentication for IPv4. It holds the
// advertisement codec, the frames a router sends when it takes an address
// over, and the Initialize / Backup / Active state machine.
//
// The package is protocol only. It owns no socket, no goroutine and no clock:
// the caller hands it received advertisements, start and shutdown events and
// the time, and collects what to send. One Instance is not safe for
// concurrent use.
package vrrp

import (
	"encoding/binary"
	"errors"
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"
	"time"
)

const (
	// Protocol is the IP protocol number (IPv6 next header) of VRRP.
	Protocol = 112

	hdrLen    = 8 // the fixed part of an advertisement
	v2AuthLen = 8 // version 2 ends with eight bytes of authentication data
	typeAdv   = 1 // the only message type

	ipTTL   = 255  // sent with it, and anything else is not from this link
	ipClass = 0xc0 // internetwork control

	etherIP4 = 0x0800
	etherARP = 0x0806
	etherIP6 = 0x86dd
)

// The groups every advertisement is sent to, and their Ethernet addresses.
var (
	Group4    = netip.AddrFrom4([4]byte{224, 0, 0, 18})
	Group6    = netip.MustParseAddr("ff02::12")
	GroupMAC4 = [6]byte{0x01, 0x00, 0x5e, 0x00, 0x00, 0x12}
	GroupMAC6 = [6]byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x12}

	allNodes6   = netip.MustParseAddr("ff02::1")
	allNodesMAC = [6]byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}
	broadcast   = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

// VMAC is the virtual router MAC address: 00:00:5e:00:01:VRID for IPv4,
// 00:00:5e:00:02:VRID for IPv6. The Active router answers ARP and neighbor
// solicitations with it and sends its advertisements from it, so hosts and
// switches follow the address when another router takes over.
func VMAC(v6 bool, vrid uint8) [6]byte {
	m := [6]byte{0x00, 0x00, 0x5e, 0x00, 0x01, vrid}
	if v6 {
		m[4] = 0x02
	}
	return m
}

// IsVMAC reports whether mac is a virtual router MAC, and whose.
func IsVMAC(mac []byte) (v6 bool, vrid uint8, ok bool) {
	if len(mac) < 6 || mac[0] != 0 || mac[1] != 0 || mac[2] != 0x5e || mac[3] != 0 || (mac[4] != 1 && mac[4] != 2) {
		return false, 0, false
	}
	return mac[4] == 2, mac[5], true
}

// LinkLocal is the link-local address derived from the IPv6 virtual router
// MAC of a VRID. An IPv6 virtual router with no link-local address of its
// own is given this one: the first address in an IPv6 advertisement must be
// link-local (RFC 9568 section 5.2.9).
func LinkLocal(vrid uint8) netip.Addr {
	return netip.AddrFrom16([16]byte{0xfe, 0x80, 8: 0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x02, vrid})
}

// Advert is one advertisement.
type Advert struct {
	Version  uint8 // 2 or 3
	VRID     uint8
	Priority uint8 // 255 the address owner, 0 "I am stopping"
	// Interval is the sender's advertisement interval: centiseconds on the
	// wire in version 3 (up to 40.95 s), whole seconds in version 2.
	Interval time.Duration
	Addrs    []netip.Addr
	// Pseudo says the checksum of a version 3 IPv4 advertisement covers an
	// IPv4 pseudo-header. RFC 9568 says it does not; keepalived and FRR
	// compute it that way all the same (RFC 5798 could be read so). Parse
	// accepts both and reports which it saw. It means nothing for version 2
	// (never) or IPv6 (always).
	Pseudo bool
}

// Reasons Parse and ParsePacket reject a packet.
var (
	ErrShort    = errors.New("vrrp: packet too short")
	ErrIP       = errors.New("vrrp: bad IP header")
	ErrTTL      = errors.New("vrrp: TTL or hop limit is not 255")
	ErrDest     = errors.New("vrrp: not sent to the VRRP group")
	ErrVersion  = errors.New("vrrp: unsupported version")
	ErrType     = errors.New("vrrp: unknown message type")
	ErrChecksum = errors.New("vrrp: bad checksum")
	ErrAuth     = errors.New("vrrp: authentication is not supported")
)

// sum adds b to a one's complement sum.
func sum(s uint32, b []byte) uint32 {
	for len(b) >= 2 {
		s += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// pseudoSum is the sum of the pseudo-header of an upper-layer message of n
// bytes from src to dst: the IPv4 one (as TCP uses) or the IPv6 one
// (RFC 8200 section 8.1), by the family of src.
func pseudoSum(src, dst netip.Addr, n int) uint32 {
	var s uint32
	if src.Is4() {
		a, b := src.As4(), dst.As4()
		s = sum(sum(0, a[:]), b[:])
	} else {
		a, b := src.As16(), dst.As16()
		s = sum(sum(0, a[:]), b[:])
	}
	return s + uint32(n>>16) + uint32(n&0xffff) + Protocol
}

func addrLen(v6 bool) int {
	if v6 {
		return 16
	}
	return 4
}

// Marshal builds the advertisement as sent from src to dst (the checksum of
// an IPv6 advertisement covers both). The family is that of src; addresses of
// the other family are left out.
func (a Advert) Marshal(src, dst netip.Addr) []byte {
	v6 := src.Is6()
	alen := addrLen(v6)
	var addrs []netip.Addr
	for _, ip := range a.Addrs {
		if ip.Is6() == v6 && len(addrs) < 255 {
			addrs = append(addrs, ip)
		}
	}
	n := hdrLen + len(addrs)*alen
	if a.Version == 2 {
		n += v2AuthLen
	}
	b := make([]byte, n)
	b[0] = a.Version<<4 | typeAdv
	b[1] = a.VRID
	b[2] = a.Priority
	b[3] = uint8(len(addrs))
	if a.Version == 2 {
		// b[4] is the authentication type: 0, none.
		b[5] = uint8(clampInterval(a.Interval, time.Second, 255))
	} else {
		binary.BigEndian.PutUint16(b[4:], uint16(clampInterval(a.Interval, 10*time.Millisecond, 0xfff)))
	}
	o := hdrLen
	for _, ip := range addrs {
		o += copy(b[o:], ip.AsSlice())
	}
	var s uint32
	if a.Version != 2 && (v6 || a.Pseudo) {
		s = pseudoSum(src, dst, n)
	}
	binary.BigEndian.PutUint16(b[6:], fold(sum(s, b)))
	return b
}

// clampInterval is d in units, at least 1 and at most max.
func clampInterval(d, unit time.Duration, max int) int {
	n := int((d + unit/2) / unit)
	if n < 1 {
		n = 1
	}
	if n > max {
		n = max
	}
	return n
}

// Parse reads an advertisement that came from src to dst. It checks
// everything that can be checked without knowing the virtual router: the
// version, the type, the length and the checksum.
func Parse(msg []byte, src, dst netip.Addr) (Advert, error) {
	var a Advert
	if len(msg) < hdrLen {
		return a, ErrShort
	}
	v6 := src.Is6()
	a.Version = msg[0] >> 4
	if a.Version != 3 && (a.Version != 2 || v6) {
		return a, ErrVersion
	}
	if msg[0]&0x0f != typeAdv {
		return a, ErrType
	}
	a.VRID, a.Priority = msg[1], msg[2]
	count, alen := int(msg[3]), addrLen(v6)
	need := hdrLen + count*alen
	if a.Version == 2 {
		need += v2AuthLen
	}
	if len(msg) < need {
		return a, ErrShort
	}
	plain := fold(sum(0, msg)) == 0
	switch {
	case a.Version == 2:
		if !plain {
			return a, ErrChecksum
		}
		if msg[4] != 0 {
			return a, ErrAuth
		}
		a.Interval = time.Duration(msg[5]) * time.Second
	default:
		pseudo := fold(sum(pseudoSum(src, dst, len(msg)), msg)) == 0
		switch {
		case v6 && !pseudo, !v6 && !plain && !pseudo:
			return a, ErrChecksum
		case !v6:
			// A message can satisfy both only if the pseudo-header sums to
			// zero; it is then the RFC's form.
			a.Pseudo = !plain
		}
		a.Interval = time.Duration(binary.BigEndian.Uint16(msg[4:])&0xfff) * 10 * time.Millisecond
	}
	a.Addrs = make([]netip.Addr, 0, count)
	for o := hdrLen; count > 0; count, o = count-1, o+alen {
		ip, _ := netip.AddrFromSlice(msg[o : o+alen])
		a.Addrs = append(a.Addrs, ip)
	}
	return a, nil
}

// ParsePacket reads an advertisement from an IP packet (the frame from its
// network header on; trailing padding is ignored). On top of Parse it holds
// the packet to what RFC 9568 section 7.1 asks of the IP layer: a TTL or hop
// limit of 255, which no packet that crossed a router can have, and the VRRP
// group as destination.
func ParsePacket(l3 []byte) (a Advert, src netip.Addr, err error) {
	if len(l3) < 1 {
		return a, src, ErrShort
	}
	var dst netip.Addr
	var msg []byte
	switch l3[0] >> 4 {
	case 4:
		ihl := int(l3[0]&0x0f) * 4
		if len(l3) < 20 || ihl < 20 || len(l3) < ihl {
			return a, src, ErrShort
		}
		total := int(binary.BigEndian.Uint16(l3[2:]))
		if total < ihl || total > len(l3) {
			return a, src, ErrShort
		}
		// A fragment is not a whole advertisement, and nothing sends one.
		if l3[9] != Protocol || binary.BigEndian.Uint16(l3[6:])&0x3fff != 0 || fold(sum(0, l3[:ihl])) != 0 {
			return a, src, ErrIP
		}
		src = netip.AddrFrom4([4]byte(l3[12:16]))
		dst = netip.AddrFrom4([4]byte(l3[16:20]))
		if l3[8] != ipTTL {
			return a, src, ErrTTL
		}
		if dst != Group4 {
			return a, src, ErrDest
		}
		msg = l3[ihl:total]
	case 6:
		if len(l3) < 40 {
			return a, src, ErrShort
		}
		plen := int(binary.BigEndian.Uint16(l3[4:]))
		if 40+plen > len(l3) {
			return a, src, ErrShort
		}
		// Next header 112 directly: an advertisement behind extension
		// headers is not one any router sends.
		if l3[6] != Protocol {
			return a, src, ErrIP
		}
		src = netip.AddrFrom16([16]byte(l3[8:24]))
		dst = netip.AddrFrom16([16]byte(l3[24:40]))
		if l3[7] != ipTTL {
			return a, src, ErrTTL
		}
		if dst != Group6 {
			return a, src, ErrDest
		}
		msg = l3[40 : 40+plen]
	default:
		return a, src, ErrIP
	}
	a, err = Parse(msg, src, dst)
	return a, src, err
}

// Packet builds the IP packet that carries the advertisement from src to the
// VRRP group. src is the interface's primary IPv4 address, or its link-local
// address for IPv6.
func (a Advert) Packet(src netip.Addr) []byte {
	if src.Is4() {
		msg := a.Marshal(src, Group4)
		return ip4Packet(src, Group4, Protocol, msg)
	}
	msg := a.Marshal(src, Group6)
	return ip6Packet(src, Group6, Protocol, msg)
}

func ip4Packet(src, dst netip.Addr, proto uint8, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	b[0] = 0x45
	b[1] = ipClass
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	b[8] = ipTTL
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[10:], fold(sum(0, b[:20])))
	copy(b[20:], payload)
	return b
}

func ip6Packet(src, dst netip.Addr, next uint8, payload []byte) []byte {
	b := make([]byte, 40+len(payload))
	b[0] = 0x60 | ipClass>>4
	b[1] = ipClass << 4 & 0xf0
	binary.BigEndian.PutUint16(b[4:], uint16(len(payload)))
	b[6] = next
	b[7] = ipTTL
	s, d := src.As16(), dst.As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	copy(b[40:], payload)
	return b
}

// Frame puts an Ethernet header, and the VLAN's tags (one 802.1Q tag, or an
// 802.1ad tag then an 802.1Q one for a pair) when vlan is not 0, in front of
// payload and pads the frame to the 60-byte minimum.
func Frame(dst, src [6]byte, vlan wire.VLAN, ethertype uint16, payload []byte) []byte {
	f := make([]byte, 0, 14+vlan.TagLen()+len(payload))
	f = append(append(f, dst[:]...), src[:]...)
	f = vlan.AppendTags(f)
	f = binary.BigEndian.AppendUint16(f, ethertype)
	f = append(f, payload...)
	if len(f) < 60 {
		f = append(f, make([]byte, 60-len(f))...)
	}
	return f
}

// Frame is the advertisement on the wire: from the virtual router MAC, so
// every switch on the segment learns where that MAC now is, to the VRRP
// group.
func (a Advert) Frame(src netip.Addr, vlan wire.VLAN) []byte {
	if src.Is4() {
		return Frame(GroupMAC4, VMAC(false, a.VRID), vlan, etherIP4, a.Packet(src))
	}
	return Frame(GroupMAC6, VMAC(true, a.VRID), vlan, etherIP6, a.Packet(src))
}

// AnnounceFrame is what the router that just became Active sends for one of
// the virtual router's addresses, so hosts and switches move the address to
// it at once: a gratuitous ARP for an IPv4 address, an unsolicited neighbor
// advertisement for an IPv6 one. Both name the virtual router MAC and come
// from it.
func AnnounceFrame(vrid uint8, addr netip.Addr, vlan wire.VLAN) []byte {
	if addr.Is4() {
		mac := VMAC(false, vrid)
		return Frame(broadcast, mac, vlan, etherARP, gratuitousARP(mac, addr))
	}
	mac := VMAC(true, vrid)
	return Frame(allNodesMAC, mac, vlan, etherIP6, unsolicitedNA(mac, addr))
}

// gratuitousARP is an ARP request for ip from ip, with the sender and the
// target hardware address both mac (RFC 9568 section 6.4.1).
func gratuitousARP(mac [6]byte, ip netip.Addr) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[0:], 1) // Ethernet
	binary.BigEndian.PutUint16(b[2:], etherIP4)
	b[4], b[5] = 6, 4
	binary.BigEndian.PutUint16(b[6:], 1) // request
	a := ip.As4()
	copy(b[8:], mac[:])
	copy(b[14:], a[:])
	copy(b[18:], mac[:])
	copy(b[24:], a[:])
	return b
}

// Neighbor advertisement flags.
const (
	naRouter   = 0x80
	naOverride = 0x20
)

// unsolicitedNA is a neighbor advertisement for ip to all nodes: Router and
// Override set, Solicited clear, the target link-layer address mac.
func unsolicitedNA(mac [6]byte, ip netip.Addr) []byte {
	m := make([]byte, 32)
	m[0] = 136 // neighbor advertisement
	m[4] = naRouter | naOverride
	a := ip.As16()
	copy(m[8:], a[:])
	m[24], m[25] = 2, 1 // target link-layer address, one unit of 8 bytes
	copy(m[26:], mac[:])
	s := sum(sum(0, a[:]), allNodes6.AsSlice()) + uint32(len(m)) + 58
	binary.BigEndian.PutUint16(m[2:], fold(sum(s, m)))
	p := ip6Packet(ip, allNodes6, 58, m)
	p[0], p[1] = 0x60, 0 // no traffic class: this is neighbor discovery
	return p
}
