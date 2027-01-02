package hoststack

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync/atomic"
)

// What protects the TCP connections of BGP from everyone but the peer: TTL
// security (RFC 5082) and the TCP-MD5 signature (RFC 2385). netstack has
// neither, so both are done on the packets on their way in and out of it. Only
// BGP's (port 179 at one end) of the peers that have one of the two are looked
// at.

// PeerSecurity is what the connections with one peer have.
type PeerSecurity struct {
	// MinTTL drops what arrives with a lower TTL, and sends with 255; 0 = off.
	MinTTL uint8
	// MD5Key signs every segment and drops the ones not signed with it; ""=off.
	MD5Key string
}

func (p PeerSecurity) off() bool { return p == PeerSecurity{} }

// PeerDrops is what was dropped of a peer's segments, or of a range's.
type PeerDrops struct{ TTL, MD5 uint64 }

type peerSec struct {
	PeerSecurity
	ttlDrops, md5Drops atomic.Uint64
}

type rangeSec struct {
	prefix netip.Prefix
	sec    *peerSec
}

type secTable struct {
	peers  map[netip.Addr]*peerSec
	ranges []rangeSec // the most specific first
}

// lookup is what a's connections have, nil for nothing. A peer that is there by
// address has nothing from a range it is in.
func (t *secTable) lookup(a netip.Addr) *peerSec {
	if t == nil {
		return nil
	}
	if p, ok := t.peers[a]; ok {
		return p
	}
	for _, r := range t.ranges {
		if r.prefix.Contains(a) {
			return r.sec
		}
	}
	return nil
}

// SetPeerSecurity replaces what every peer's connections have, those that are
// open included. The peers are to include the ones that have nothing, which
// keeps them out of the ranges.
func (s *Stack) SetPeerSecurity(peers map[netip.Addr]PeerSecurity, ranges map[netip.Prefix]PeerSecurity) {
	old := s.sec.Load()
	any := false
	keep := func(sec PeerSecurity, was *peerSec) *peerSec {
		any = any || !sec.off()
		n := &peerSec{PeerSecurity: sec}
		if was != nil {
			n.ttlDrops.Store(was.ttlDrops.Load())
			n.md5Drops.Store(was.md5Drops.Load())
		}
		return n
	}
	t := &secTable{peers: make(map[netip.Addr]*peerSec, len(peers))}
	for a, sec := range peers {
		var was *peerSec
		if old != nil {
			was = old.peers[a]
		}
		t.peers[a] = keep(sec, was)
	}
	for p, sec := range ranges {
		var was *peerSec
		if old != nil {
			if i := slices.IndexFunc(old.ranges, func(r rangeSec) bool { return r.prefix == p }); i >= 0 {
				was = old.ranges[i].sec
			}
		}
		t.ranges = append(t.ranges, rangeSec{p, keep(sec, was)})
	}
	slices.SortFunc(t.ranges, func(a, b rangeSec) int { return b.prefix.Bits() - a.prefix.Bits() })
	if !any {
		t = nil // nothing to look for: the packets are not parsed
	}
	s.sec.Store(t)
}

// PeerDrops is what was dropped of a's segments.
func (s *Stack) PeerDrops(a netip.Addr) PeerDrops {
	p := s.sec.Load().lookup(a)
	if p == nil {
		return PeerDrops{}
	}
	return PeerDrops{TTL: p.ttlDrops.Load(), MD5: p.md5Drops.Load()}
}

const (
	protoTCP = 6
	portBGP  = 179

	tcpFIN, tcpSYN, tcpPSH = 0x01, 0x02, 0x08

	optEnd, optNOP, optMSS, optSACKPermitted, optMD5 = 0, 1, 2, 4, 19

	md5OptLen = 20 // the option and the two NOPs before it
)

// segment is where things are in an IP packet that carries TCP.
type segment struct {
	pkt      []byte // the packet, without what the link padded it with
	src, dst netip.Addr
	tcp      int // where the TCP header starts
	data     int // where its payload starts
}

func (g *segment) v4() bool     { return g.pkt[0]>>4 == 4 }
func (g *segment) flags() byte  { return g.pkt[g.tcp+13] }
func (g *segment) opts() []byte { return g.pkt[g.tcp+20 : g.data] }
func (g *segment) isBGP() bool {
	return binary.BigEndian.Uint16(g.pkt[g.tcp:]) == portBGP || binary.BigEndian.Uint16(g.pkt[g.tcp+2:]) == portBGP
}

func (g *segment) ttl() *byte {
	if g.v4() {
		return &g.pkt[8]
	}
	return &g.pkt[7]
}

// addrsOf is the packet's two ends.
func addrsOf(ip []byte) (src, dst netip.Addr, ok bool) {
	switch {
	case len(ip) >= 20 && ip[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20])), true
	case len(ip) >= 40 && ip[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40])), true
	}
	return netip.Addr{}, netip.Addr{}, false
}

// parseTCP finds the TCP header in ip. isTCP is false for a packet that has
// none. ok is false for one that has, or may have, and in which it cannot be
// read: a fragment, or one that is cut short.
func parseTCP(ip []byte) (g segment, isTCP, ok bool) {
	src, dst, is := addrsOf(ip)
	if !is {
		return g, false, false
	}
	g.src, g.dst = src, dst
	if ip[0]>>4 == 4 {
		if ip[9] != protoTCP {
			return g, false, true
		}
		total := int(binary.BigEndian.Uint16(ip[2:]))
		g.tcp = int(ip[0]&0x0f) * 4
		if g.tcp < 20 || total > len(ip) || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 {
			return g, true, false
		}
		g.pkt = ip[:total]
	} else {
		total := 40 + int(binary.BigEndian.Uint16(ip[4:]))
		if total > len(ip) {
			return g, true, false
		}
		g.pkt = ip[:total]
		next := ip[6]
		for g.tcp = 40; next != protoTCP; {
			if next != 0 && next != 43 && next != 44 && next != 60 {
				return g, false, true
			}
			if g.tcp+8 > total {
				return g, true, false
			}
			if next == 44 {
				// What is behind it is another protocol's only when it says so.
				inner := ip[g.tcp]
				return g, inner == protoTCP || inner == 0 || inner == 43 || inner == 44 || inner == 60, false
			}
			next, g.tcp = ip[g.tcp], g.tcp+(int(ip[g.tcp+1])+1)*8
		}
	}
	if g.tcp+20 > len(g.pkt) {
		return g, true, false
	}
	g.data = g.tcp + int(g.pkt[g.tcp+12]>>4)*4
	return g, true, g.data >= g.tcp+20 && g.data <= len(g.pkt)
}

// secureIn is a packet as the stack is to get it, or false to drop it.
func (s *Stack) secureIn(ip []byte) ([]byte, bool) {
	t := s.sec.Load()
	if t == nil {
		return ip, true
	}
	src, _, ok := addrsOf(ip)
	if !ok {
		return ip, true // the stack drops it
	}
	p := t.lookup(src)
	if p == nil || p.off() {
		return ip, true
	}
	g, isTCP, ok := parseTCP(ip)
	if !isTCP {
		return ip, true
	}
	if ok && !g.isBGP() {
		return ip, true
	}
	if !ok || *g.ttl() < p.MinTTL {
		if p.MinTTL > 0 {
			p.ttlDrops.Add(1)
		} else {
			p.md5Drops.Add(1)
		}
		return nil, false
	}
	if p.MD5Key == "" {
		return ip, true
	}
	sig := findOpt(g.opts(), optMD5, 18)
	want := g.md5(p.MD5Key)
	if sig == nil || !hmac.Equal(sig[2:], want[:]) {
		p.md5Drops.Add(1)
		return nil, false
	}
	if g.flags()&tcpSYN == 0 {
		return ip, true
	}
	// The stack knows nothing of the option it is to leave room for: it is
	// told of a segment size that much smaller, and not to use SACK, whose
	// blocks do not fit beside the signature and the timestamps.
	g.pkt = slices.Clone(g.pkt)
	g.dropSACK()
	if mss := findOpt(g.opts(), optMSS, 4); mss != nil {
		most := s.mtu - g.tcp - 20
		if v := min(int(binary.BigEndian.Uint16(mss[2:])), most) - md5OptLen; v > 0 {
			binary.BigEndian.PutUint16(mss[2:], uint16(v))
		}
	}
	g.checksum()
	return g.pkt, true
}

// secureOut calls send with each packet that is to leave for one of the stack.
func (s *Stack) secureOut(ip []byte, info GSOInfo, send func([]byte, GSOInfo)) {
	t := s.sec.Load()
	if t == nil {
		send(ip, info)
		return
	}
	_, dst, ok := addrsOf(ip)
	p := t.lookup(dst)
	if !ok || p == nil || p.off() {
		send(ip, info)
		return
	}
	g, isTCP, ok := parseTCP(ip)
	if !isTCP || !ok || !g.isBGP() {
		send(ip, info)
		return
	}
	if p.MinTTL > 0 {
		*g.ttl() = 255
		g.ipChecksum()
	}
	if p.MD5Key == "" {
		send(ip, info)
		return
	}
	for _, one := range g.split(int(info.MSS)) {
		if signed, ok := one.sign(p.MD5Key); ok {
			send(signed, GSOInfo{})
		}
	}
}

// split cuts a segment left for the network card to cut (mss, 0 = it is not
// one): every piece needs a signature of its own.
func (g *segment) split(mss int) []segment {
	payload := g.pkt[g.data:]
	if mss <= 0 || len(payload) <= mss {
		return []segment{*g}
	}
	var out []segment
	seq, id := binary.BigEndian.Uint32(g.pkt[g.tcp+4:]), uint16(0)
	if g.v4() {
		id = binary.BigEndian.Uint16(g.pkt[4:])
	}
	for off := 0; off < len(payload); off += mss {
		part := payload[off:min(off+mss, len(payload))]
		c := *g
		c.pkt = append(slices.Clone(g.pkt[:g.data]), part...)
		binary.BigEndian.PutUint32(c.pkt[c.tcp+4:], seq+uint32(off))
		if off+mss < len(payload) {
			c.pkt[c.tcp+13] &^= tcpFIN | tcpPSH
		}
		if c.v4() {
			binary.BigEndian.PutUint16(c.pkt[4:], id+uint16(off/mss))
		}
		c.setLen()
		out = append(out, c)
	}
	return out
}

// sign is the segment with its signature, or false when its options leave no
// room for one.
func (g segment) sign(key string) ([]byte, bool) {
	if g.data-g.tcp+md5OptLen > 60 {
		return nil, false
	}
	pkt := make([]byte, 0, len(g.pkt)+md5OptLen)
	pkt = append(pkt, g.pkt[:g.data]...)
	pkt = append(pkt, optNOP, optNOP, optMD5, 18)
	pkt = append(pkt, make([]byte, md5.Size)...)
	pkt = append(pkt, g.pkt[g.data:]...)
	g.pkt, g.data = pkt, g.data+md5OptLen
	g.pkt[g.tcp+12] = byte((g.data-g.tcp)/4)<<4 | g.pkt[g.tcp+12]&0x0f
	if g.flags()&tcpSYN != 0 {
		g.dropSACK()
	}
	g.setLen()
	sig := g.md5(key)
	copy(g.pkt[g.data-md5.Size:], sig[:])
	g.checksum()
	return g.pkt, true
}

// setLen writes the packet's length into its IP header.
func (g *segment) setLen() {
	if g.v4() {
		binary.BigEndian.PutUint16(g.pkt[2:], uint16(len(g.pkt)))
		g.ipChecksum()
	} else {
		binary.BigEndian.PutUint16(g.pkt[4:], uint16(len(g.pkt)-40))
	}
}

// dropSACK overwrites the SACK-permitted option.
func (g *segment) dropSACK() {
	if o := findOpt(g.opts(), optSACKPermitted, 2); o != nil {
		o[0], o[1] = optNOP, optNOP
	}
}

// findOpt is the option of that kind and length in opts, nil if it has none.
func findOpt(opts []byte, kind, size byte) []byte {
	for len(opts) > 0 {
		switch opts[0] {
		case optEnd:
			return nil
		case optNOP:
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || opts[1] < 2 || int(opts[1]) > len(opts) {
			return nil
		}
		if opts[0] == kind {
			if opts[1] != size {
				return nil
			}
			return opts[:size:size]
		}
		opts = opts[opts[1]:]
	}
	return nil
}

// pseudo is the pseudo-header of the segment. RFC 2385 has IPv4's; the one of
// IPv6 is the checksum's (RFC 8200), as every implementation has it.
func (g *segment) pseudo() []byte {
	n := len(g.pkt) - g.tcp
	b := append(g.src.AsSlice(), g.dst.AsSlice()...)
	if g.v4() {
		return append(b, 0, protoTCP, byte(n>>8), byte(n))
	}
	return append(b, byte(n>>24), byte(n>>16), byte(n>>8), byte(n), 0, 0, 0, protoTCP)
}

// md5 is the segment's signature: over the pseudo-header, the TCP header without
// options and with a checksum of zero, the payload, and the key.
func (g *segment) md5(key string) (sum [md5.Size]byte) {
	h := md5.New()
	h.Write(g.pseudo())
	hdr := [20]byte(g.pkt[g.tcp:])
	hdr[16], hdr[17] = 0, 0
	h.Write(hdr[:])
	h.Write(g.pkt[g.data:])
	h.Write([]byte(key))
	h.Sum(sum[:0])
	return sum
}

// checksum writes the TCP checksum.
func (g *segment) checksum() {
	b := g.pkt[g.tcp:]
	b[16], b[17] = 0, 0
	binary.BigEndian.PutUint16(b[16:], ^onesSum(onesSum(0, g.pseudo()), b))
}

// ipChecksum writes the IPv4 header's checksum; IPv6 has none.
func (g *segment) ipChecksum() {
	if !g.v4() {
		return
	}
	h := g.pkt[:int(g.pkt[0]&0x0f)*4]
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:], ^onesSum(0, h))
}

func onesSum(start uint16, b []byte) uint16 {
	sum := uint32(start)
	for ; len(b) >= 2; b = b[2:] {
		sum += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}
