package dataplane

import (
	"encoding/binary"
	"sync/atomic"
)

// Midchain encapsulation engine — Foundation B2 of docs/DESIGN-FORWARDING-OBJECTS.md.
//
// A MIDCHAIN adjacency carries a variable-length encap rewrite (B1's spill: an
// outer IP header + optional tunnel header, e.g. IP-in-IP or GRE) rather than an
// L2 header. When a packet is forwarded to it, ip4-rewrite does NOT send it to
// tx: it prepends the encap, rewrites the outer IP's per-packet fields (total
// length + checksum), decrements the INNER TTL (the routing hop that chose the
// tunnel), and re-injects the packet into ip4-lookup on the OUTER destination.
// The underlay lookup then resolves the outer dst normally — its adjacency adds
// the L2 header and sends it out. This is why tunnels compose with ECMP and
// recursion for free: the outer packet just re-enters the ordinary FIB.
//
//   inner: ip4-lookup(D) -> midchain adj -> encap+relookup
//   outer: ip4-lookup(U) -> underlay adj -> L2 -> tx
//   wire:  [ underlay-L2 | outer-IP | inner-IP | payload ]
//
// LOOP / DEPTH BOUND: every encap consumes headroom (an outer header is
// prepended), and headroom is finite (64B), so a mis-configured tunnel loop —
// underlay routing back through a tunnel — prepends a few headers and then hits
// the headroom guard and drops (ErrEncapNoRoom). No per-packet depth counter is
// needed; the packet metadata stays 16 bytes. The guard reserves room for the
// underlay L2 the re-lookup will add, so that prepend never underflows either.

// encapReserve is the headroom the encap guard keeps free for the underlay L2
// header that the re-lookup's normal rewrite prepends on top of the encap.
// It covers an Ethernet header with one tag. An underlay on a double-tagged
// unit needs 22, which a tunnel carrying locally originated traffic may not
// have left (GRE over IPv6 leaves 20): slideForUnderlayPair makes up the 4
// bytes before the encap, and the rewrites check their own headroom and drop
// (ErrEncapNoRoom) what is still short, rather than raise this for every tunnel.
const encapReserve = EthHeaderLen + VlanTagLen // 18

// encapReserveStacked is the header of an underlay on a double-tagged unit.
// Only the outer-IPv6 encap leaves less than it (44 bytes of a locally
// originated packet's 64): slideForUnderlayPair moves such a packet to make them.
const encapReserveStacked = EthHeaderLen + 2*VlanTagLen // 22

// encapMidchain4 prepends the midchain adjacency's IPv4 encap and prepares the
// packet for underlay re-lookup. Returns false (with m.Error set) on TTL expiry
// or exhausted headroom. buf is the FULL buffer.
func (dp *Dataplane) encapMidchain4(m *PacketBuffer, buf []byte) bool {
	l3 := int(m.DataOff) + int(m.L3Off) // inner IP header

	if dp.capturing { // capture the inner packet about to be encapsulated (TX on the tunnel)
		if total := l3 + int(binary.BigEndian.Uint16(buf[l3+2:l3+4])); total <= len(buf) {
			dp.captureTunOut(dp.Adj[m.NextHop].IfID, buf[l3:total])
		}
	}

	// decrement the inner TTL: the tunnel is a routing hop for the inner packet.
	ttl := buf[l3+8]
	if ttl <= 1 {
		m.Error = ErrTTLExpired
		return false
	}
	buf[l3+8] = ttl - 1
	c := uint32(binary.BigEndian.Uint16(buf[l3+10:l3+12])) + 0x0100 // RFC 1624 fixup
	if c >= 0xffff {
		c++
	}
	binary.BigEndian.PutUint16(buf[l3+10:l3+12], uint16(c))

	adj := &dp.Adj[m.NextHop]
	enc := adj.rw() // encap template: [outer IP | optional tunnel hdr]
	encLen := len(enc)
	newOff := l3 - encLen
	if newOff < encapReserve { // no room for the encap + the underlay L2 to come
		m.Error = ErrEncapNoRoom
		return false
	}
	copy(buf[newOff:l3], enc)

	// patch the outer IPv4 header (at newOff): total length + checksum. Other
	// fields (version/IHL/TTL/proto/src/dst) come from the template.
	innerTotal := int(binary.BigEndian.Uint16(buf[l3+2 : l3+4]))
	binary.BigEndian.PutUint16(buf[newOff+2:newOff+4], uint16(innerTotal+encLen))
	buf[newOff+10], buf[newOff+11] = 0, 0
	binary.BigEndian.PutUint16(buf[newOff+10:newOff+12], ChecksumIPv4(buf[newOff:newOff+IPv4HeaderLen]))

	// GRE sequence number (RFC 2890): a per-packet monotonic value written into
	// the encap. seqCtr is shared across worker replicas so the sequence stays
	// monotonic per tunnel. Does not affect the outer IP checksum (it is inside
	// the GRE header, after the IP header).
	if adj.seqOff != 0 {
		o := newOff + int(adj.seqOff)
		binary.BigEndian.PutUint32(buf[o:o+4], atomic.AddUint32(adj.seqCtr, 1)-1)
	}

	// the outer IP is the new L3; re-lookup reads its dst. Same length math as a
	// normal rewrite (replace the L3Off-worth prefix with encLen-worth of encap).
	m.Length = m.Length - m.L3Off + uint16(encLen)
	m.DataOff = uint16(newOff)
	m.L3Off = 0         // outer IP sits at DataOff
	m.NextHop = 0       // re-resolved by the underlay lookup
	m.OutputIf = 0xffff // no egress yet; the underlay adjacency sets it
	dp.encapRelookupIf(m, adj)
	return true
}

// encapRelookupIf makes the underlay re-lookup of an encapsulated packet happen
// in the TUNNEL's table: the re-lookup node selects its FIB by m.InputIf, and
// the tunnel interface is bound to the table its endpoints live in. Leaving the
// inner packet's ingress interface there would resolve the outer destination
// in whatever VRF the inner packet happened to arrive from, so the same tunnel
// would pick a different underlay per ingress interface. A bare midchain
// adjacency (no tunnel interface, IfID 0) keeps the ingress binding.
func (dp *Dataplane) encapRelookupIf(m *PacketBuffer, adj *Adjacency) {
	if adj.IfID != 0 {
		m.InputIf = adj.IfID
		dp.unsteerOuter(m)
	}
}

// unsteerOuter drops NAT's record of where the inner packet arrived
// (steerLookup): the outer packet is the tunnel's own. Left in place, an output
// filter on the underlay would look the outer packet up as something that came
// from the subscriber's interface.
func (dp *Dataplane) unsteerOuter(m *PacketBuffer) {
	if dp.Pool.steeredLive != 0 {
		dp.Pool.unsteer(dp.Pool.idOf(m))
	}
}

// AddTunnelRouteIPIP installs a route (prefix/plen in ifID's table) whose
// adjacency IP-in-IP-encapsulates toward outer dst tunDst (from tunSrc), then
// routes the outer packet through the underlay FIB. The underlay must already
// have a resolved route to tunDst. For B2 validation (no config wiring yet).
func (dp *Dataplane) AddTunnelRouteIPIP(prefix uint32, plen uint8, ifID uint16, tunSrc, tunDst uint32) {
	dp.fibInsert4(dp.ifFib(ifID), prefix, plen, dp.allocAdj(ipipAdj(tunSrc, tunDst)))
}

// ipipAdj builds a midchain adjacency whose encap is a 20-byte IPv4 outer header
// (protocol 4, IP-in-IP). Per-packet total length + checksum are patched at
// forward time; the rest is the constant template.
func ipipAdj(tunSrc, tunDst uint32) Adjacency {
	var tmpl [IPv4HeaderLen]byte
	tmpl[0] = 0x45 // version 4, IHL 5
	tmpl[8] = 64   // outer TTL
	tmpl[9] = 4    // IPPROTO_IPIP
	binary.BigEndian.PutUint32(tmpl[12:16], tunSrc)
	binary.BigEndian.PutUint32(tmpl[16:20], tunDst)
	a := Adjacency{Midchain: true}
	a.SetRewrite(tmpl[:])
	return a
}
