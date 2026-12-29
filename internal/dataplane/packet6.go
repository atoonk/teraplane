package dataplane

// IPv6 forwarding stages, mirroring the IPv4 chain:
//
//	ethernet-input (0x86DD arc) -> ip6-input -> ip6-lookup -> ip6-rewrite -> tx
//	                                   └-> nd-input (ICMPv6 NS/NA)   └-> ip6-nd (unresolved)
//
// The stages share the adjacency pool and neighbor machinery with IPv4;
// only the header math differs (128-bit addresses, hop limit instead of
// TTL, and — pleasantly — no header checksum to maintain).

import "encoding/binary"

// ipv6ExtHdr reports whether n is an IPv6 extension header carrying a length in
// 8-octet units ([next-header, hdr-ext-len, ...]): hop-by-hop (0), routing (43),
// destination options (60), mobility (135).
func ipv6ExtHdr(n uint8) bool {
	return n == 0 || n == 43 || n == 60 || n == 135
}

// ipv6L4 walks the IPv6 extension-header chain from the fixed header to find the
// upper-layer protocol and the byte offset of its header. It parses
// attacker-controlled bytes, so every step is bounds-checked and the chain is
// capped — it never reads past the packet or loops.
//
// Returns proto (the upper-layer protocol number), l4off (offset of the L4
// header), firstFrag (false for a NON-first fragment, whose L4 header isn't
// present), ok, fragmented, and malformed. ok is false when there is no L4 port
// pair to read (a non-first fragment, or a terminal we cannot look inside such
// as ESP); the caller treats !ok (and !firstFrag) as "no L4 port classification
// available", exactly like an IPv4 non-first fragment. fragmented reports whether
// the datagram carries a fragment header marking it as part of a fragmented
// datagram (More-fragments set or a non-zero offset) — true for BOTH the first
// and later fragments, so the `fragment` ACL match is consistent with IPv4's "MF
// set or offset != 0". malformed reports that the header chain could NOT be walked
// to a terminal upper-layer header — it was truncated, or it exceeded the header
// bound (an attacker chaining extension headers to bury the transport header past
// the parser, RFC 7112). A security filter MUST fail closed on a malformed chain
// rather than let it pass unclassified. Reaching a terminal we simply can't read
// into (ESP) is NOT malformed — the chain was well-formed, just opaque.
func ipv6L4(data []byte, l3 int) (proto uint8, l4off int, firstFrag, ok, fragmented, malformed bool) {
	if len(data) < l3+IPv6HeaderLen {
		return 0, 0, false, false, false, true
	}
	nh := data[l3+6]
	off := l3 + IPv6HeaderLen
	firstFrag = true
	for i := 0; i < 8; i++ { // bound the chain; 8 extension headers is already absurd
		switch {
		case ipv6ExtHdr(nh):
			if off+2 > len(data) {
				return 0, 0, firstFrag, false, fragmented, true
			}
			hlen := (int(data[off+1]) + 1) * 8
			if hlen > len(data)-off {
				return 0, 0, firstFrag, false, fragmented, true
			}
			nh, off = data[off], off+hlen
		case nh == 44: // fragment header (fixed 8 bytes)
			if off+8 > len(data) {
				return 0, 0, firstFrag, false, fragmented, true
			}
			field := binary.BigEndian.Uint16(data[off+2 : off+4])
			fragOff := field >> 3
			moreFrags := field&0x0001 != 0
			// Part of a fragmented datagram whenever there is more to come or we
			// are past the start — matches IPv4 (MF set OR offset != 0). An atomic
			// fragment (offset 0, M 0, RFC 6946) is a complete datagram, not a
			// fragment, so it stays false — again like IPv4's MF=0/offset=0.
			if fragOff != 0 || moreFrags {
				fragmented = true
			}
			next := data[off]
			off += 8
			if fragOff != 0 { // non-first fragment: no L4 header in this packet
				return next, off, false, true, fragmented, false
			}
			nh = next
		case nh == 51: // authentication header (length in 4-octet units, +2)
			if off+2 > len(data) {
				return 0, 0, firstFrag, false, fragmented, true
			}
			hlen := (int(data[off+1]) + 2) * 4
			if hlen > len(data)-off {
				return 0, 0, firstFrag, false, fragmented, true
			}
			nh, off = data[off], off+hlen
		case nh == 50: // ESP: payload is encrypted, cannot classify further (well-formed, just opaque)
			return nh, off, firstFrag, false, fragmented, false
		default:
			return nh, off, firstFrag, true, fragmented, false // terminal upper-layer header
		}
	}
	return 0, 0, firstFrag, false, fragmented, true // too many extension headers: chain not walkable
}

// ipv6FragOffset returns the fragment offset, in 8-octet units, of a non-first
// fragment. l4off is what ipv6L4 returned for it: the byte after its fragment
// header, so the offset field sits six bytes back.
func ipv6FragOffset(data []byte, l4off int) uint16 {
	return binary.BigEndian.Uint16(data[l4off-6:l4off-4]) >> 3
}

const (
	EtherTypeIPv6 = 0x86dd
	IPv6HeaderLen = 40
	protoICMPv6   = 58
	icmp6NeighSol = 135
	icmp6NeighAdv = 136
)

// ip6-input arcs.
const (
	Ip6NextLookup uint8 = iota
	Ip6NextDrop
	Ip6NextNd
)

// validateIPv6 checks version, header presence, payload length, hop limit.
func validateIPv6(m *PacketBuffer, data []byte) bool {
	l3 := int(m.L3Off)
	if len(data) < l3+IPv6HeaderLen {
		m.Error = ErrBadLength
		return false
	}
	h := data[l3 : l3+IPv6HeaderLen : l3+IPv6HeaderLen]
	if h[0]>>4 != 6 {
		m.Error = ErrBadVersion
		return false
	}
	// A GSO super-frame's payload spans the chain tails (kernel-validated); only
	// its headers live in this head buffer, so skip the upper bound for it.
	if m.GSOType == 0 && int(binary.BigEndian.Uint16(h[4:6])) > len(data)-l3-IPv6HeaderLen {
		m.Error = ErrBadLength
		return false
	}
	if h[7] == 0 { // hop limit exhausted
		m.Error = ErrTTLExpired
		return false
	}
	// Addresses that are never valid here: a multicast source, or one of the
	// special addresses under ::/64 (martianIPv6).
	if h[8] == 0xff || binary.LittleEndian.Uint64(h[8:16]) == 0 || binary.LittleEndian.Uint64(h[24:32]) == 0 {
		if e := martianIPv6(h); e != ErrNone {
			m.Error = e
			return false
		}
	}
	return true
}

// martianIPv6 names the reason a packet with these addresses is dropped at
// input, or ErrNone. h is the 40-byte header.
//
//   - Source ff00::/8, ::1 or ::ffff:0:0/96 (RFC 4291 2.7, 2.5.3, 2.5.5.2):
//     what the Linux receive path drops too.
//   - Source :: to anything but a multicast group. Duplicate address detection
//     and MLD send from :: to a group, and those go on to nd-input or the
//     control-plane tap; the lookup never forwards a group. To a unicast
//     address it has no use, and RFC 4291 2.5.2 forbids forwarding it.
//   - Destination ::, ::1 or ::ffff:0:0/96: with a default route these left
//     toward the upstream.
func martianIPv6(h []byte) ErrorCode {
	if h[8] == 0xff {
		return ErrMartianSrc
	}
	if binary.BigEndian.Uint64(h[8:16]) == 0 {
		switch lo := binary.BigEndian.Uint64(h[16:24]); {
		case lo == 1, lo>>32 == 0xffff:
			return ErrMartianSrc
		case lo == 0 && h[24] != 0xff:
			return ErrMartianSrc
		}
	}
	if binary.BigEndian.Uint64(h[24:32]) == 0 {
		if lo := binary.BigEndian.Uint64(h[32:40]); lo <= 1 || lo>>32 == 0xffff {
			return ErrMartianDst
		}
	}
	return ErrNone
}

// ip6InputFn: validation + ND classification. ICMPv6 neighbor messages
// divert to nd-input before any FIB lookup (their destinations are
// multicast groups the FIB knows nothing about).
func ip6InputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		if !validateIPv6(m, data) {
			nexts[i] = Ip6NextDrop
			continue
		}
		l3 := int(m.L3Off)
		// Linux Control Plane: punt link-scoped traffic to the interface's TAP so the
		// daemon hears it. Two ranges, neither of which the dataplane routes:
		//   - ff02::/16 link-local multicast (ND NS, router advertisements, OSPFv3
		//     hellos to ff02::5, BFD) -- the v6 twin of the ip4-input 224.0.0.0/24 hook.
		//   - fe80::/10 link-local unicast -- OSPFv3 DBD/LSU/LSAck and unicast ND are
		//     sent to the neighbor's link-local address, which for us lives on the TAP
		//     (Linux picked it, the dataplane has no route for it). Without this the
		//     adjacency wedges in ExStart. Link-local is never forwarded, so punting
		//     the whole range on an lcp interface is always correct.
		// (Global-unicast for-us traffic, incl. global ND NA, is punted at ip6-local.)
		//
		// What a VRRP virtual router answers itself is kept back (vrrp.go).
		if dp.ifs.entries[m.InputIf].lcp && l3+40 <= len(data) && !(dp.hasVRRP && dp.vrrpNDOurs(m.InputIf, data, l3)) {
			if d0, d1 := data[l3+24], data[l3+25]; (d0 == 0xff && d1 == 0x02) || (d0 == 0xfe && d1&0xc0 == 0x80) {
				// An NS/NA among them is gleaned first, as nd-input does: an
				// answer to the dataplane's own solicitation from its
				// link-local address comes back link-scoped, and lands here.
				if dp.puntSink != nil && isND(data, l3) {
					dp.ndGlean(id, m)
				}
				if dp.puntToTap(m.InputIf, data) {
					m.Error = ErrLocal
					nexts[i] = Ip6NextDrop
					continue
				}
			}
		}
		if data[l3+6] == protoICMPv6 && len(data) >= l3+IPv6HeaderLen+1 {
			if t := data[l3+IPv6HeaderLen]; t == icmp6NeighSol || t == icmp6NeighAdv {
				nexts[i] = Ip6NextNd
				continue
			}
		}
		nexts[i] = Ip6NextLookup
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// ip6LookupFn: FIB lookup through the interface's IPv6 table binding.
func ip6LookupFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	fibs, binding := dp.v6Fibs, dp.ifV6Fib
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		dst := (*IP6)(data[l3+24 : l3+40])
		adj := fibs[binding[m.InputIf]].Lookup(dst)
		// Scope before the FIB's answer. Link-local (fe80::/10) is scoped to
		// the link it arrived on (RFC 4291 §2.5.6): a packet with a link-local
		// source or destination never leaves through another interface.
		// Delivery to one of our own addresses (an AdjLocal leaf) stays
		// allowed, which is how a neighbor's link-local-sourced packet reaches
		// the host stack. Our own link-local addresses are per link too: the
		// table is shared by every interface in it, so a link-local
		// destination must belong to the interface the packet arrived on, not
		// merely be one of ours somewhere. A multicast destination (ff00::/8) has no unicast
		// forwarding at all: there is no multicast routing here, so it is
		// dropped rather than sent toward whatever unicast route covers it.
		// Without both, a default route carried fe80:: and ff02::1 traffic out
		// the far port. ND was diverted by ip6-input, so this never sees NS/NA.
		if dst[0] == 0xff {
			m.Error = ErrMulticast
			nexts[i] = NextDrop
			continue
		}
		if isLinkLocal6(data[l3+8:l3+10]) || isLinkLocal6(dst[:2]) {
			if dp.linkLocalDenied(m.InputIf, dst, adj) {
				m.Error = ErrLinkLocal
				nexts[i] = NextDrop
				continue
			}
		}
		// Scope is decided on the FIB's own answer, above, so a forwarding
		// policy is never asked to steer a packet the scope rules drop (and
		// its member is not charged for one).
		if m.NextHop >= fwdMemberSelMin {
			adj = dp.fwdOverride(m, adj, true) // Intent-Based Forwarding (forwarding.go)
		}
		if fwdKind(adj) == fwdDrop { // discard (blackhole) route: intentional drop
			m.Error = ErrDiscardRoute
			nexts[i] = NextDrop
			continue
		}
		if fwdIsObj(adj) { // rare: ECMP/other object — flat single-path skips this
			adj = dp.resolveFwd(adj, flowHash6(data, l3))
			if fwdKind(adj) == fwdMplsLabel { // labelled route: impose the stack
				m.NextHop = adj
				nexts[i] = lookupNextMpls
				continue
			}
		}
		if adj != 0 {
			m.NextHop = adj
			nexts[i] = NextForward
		} else {
			m.Error = ErrNoRoute
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// linkLocalDenied decides a link-local-scoped packet, once the cheap two-byte
// test at the call site has found one. Delivery to one of OUR addresses is
// allowed (an AdjLocal leaf, so the host stack still sees a neighbor's
// link-local-sourced packet), and a link-local destination must be an address
// of the arrival interface -- the table is shared, so "one of ours somewhere"
// is not the same link. Everything else is a forward, which link-local scope
// forbids. The per-packet test stays inline at each call site; only this rare
// decision is shared, so ip6-lookup and MPLS disposition cannot drift apart.
func (dp *Dataplane) linkLocalDenied(inIf uint16, dst *IP6, adj uint32) bool {
	return adj == 0 || fwdIsObj(adj) || dp.Adj[adj].Kind != AdjLocal ||
		(isLinkLocal6(dst[:2]) && !dp.ifs.entries[inIf].hasAddr6(*dst))
}

// isLinkLocal6 reports whether the leading two bytes of an IPv6 address are
// in fe80::/10.
func isLinkLocal6(b []byte) bool { return b[0] == 0xfe && b[1]&0xc0 == 0x80 }

// rewriteIPv6 decrements the hop limit and writes the adjacency's
// pre-formed L2 header backwards (no checksum in the IPv6 header).
func (dp *Dataplane) rewriteIPv6(id BufferID, m *PacketBuffer, buf []byte) bool {
	l3 := int(m.DataOff) + int(m.L3Off)
	hop := buf[l3+7]
	if hop <= 1 {
		m.Error = ErrTTLExpired
		return false
	}
	if !dp.Pool.IsLocal(id) { // router-originated: keeps its hop limit
		buf[l3+7] = hop - 1
	}

	adj := &dp.Adj[m.NextHop]
	if dp.hasTCPMSS && dp.tcpMSSAsks(dp.Pool.rxIf(id, m), adj.IfID) {
		dp.clampTCPMSS6(id, m, buf, l3, adj.IfID)
	}
	rw := adj.rw()
	l2len := len(rw)
	newOff := l3 - l2len
	if newOff < 0 { // a 22-byte header (two tags) can outgrow what a tunnel encap left
		m.Error = ErrEncapNoRoom
		return false
	}
	copy(buf[newOff:l3], rw)
	dp.shiftGSOForL2(id, m, int(m.L3Off), l2len)
	m.Length = m.Length - m.L3Off + uint16(l2len)
	m.DataOff = uint16(newOff)
	m.L3Off = uint16(l2len)
	m.OutputIf = adj.Port
	if int(adj.IfID) < len(dp.TxPerIfLog) { // per-subif egress attribution
		dp.TxPerIfLog[adj.IfID]++
		dp.TxBytesPerIfLog[adj.IfID] += dp.Pool.LiveLen(id, m)
	}
	return true
}

// ip6RewriteFn mirrors ip4RewriteFn, diverting unresolved adjacencies to
// the ip6-nd node.
func ip6RewriteFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		adj := &dp.Adj[m.NextHop]
		if adj.L2Len == 0 {
			if adj.Kind == AdjLocal {
				nexts[i] = RewriteNextLocal // arc 3 -> ip6-local
			} else if b := p.Data(id); b[int(m.DataOff)+int(m.L3Off)+7] <= 1 {
				// hop-limit expiry precedes resolution (see the v4 twin)
				m.Error = ErrTTLExpired
				dp.icmpTimeExceeded6(id, m)
				nexts[i] = RewriteNextDrop
			} else {
				nexts[i] = RewriteNextArp // arc 2 -> ip6-nd
			}
			continue
		}
		// tcp-mss: as in ip4RewriteFn, and not for a hop limit that ends here.
		if dp.hasTCPMSS && dp.tcpMSSAsks(dp.Pool.rxIf(id, m), adj.IfID) {
			if b, l3 := p.Data(id), int(m.DataOff)+int(m.L3Off); b[l3+7] > 1 {
				dp.clampTCPMSS6(id, m, b, l3, adj.tcpMSSOut(dp.Pool.rxIf(id, m)))
			}
		}
		if adj.Midchain { // GRE v6 inner: encap in outer IPv4, re-lookup the outer dst
			// IfID==0 (bare ipip) still takes the gate for a super-frame; see the
			// v4 twin in ip4RewriteFn.
			if (adj.IfID != 0 || m.GSOType != 0) && dp.egressMTUConsumed6(id, m, adj.IfID, p.Bytes(id, m)) {
				nexts[i] = RewriteNextDrop // inner too big for the tunnel MTU (ICMPv6 PTB sent)
				continue
			}
			// As in ip4RewriteFn: the inner packet leaves here.
			if adj.OuterV6 {
				dp.slideForUnderlayPair(m, p.Data(id), adj)
			}
			l3, inIf := int(m.DataOff)+int(m.L3Off), m.InputIf
			if adj.OuterV6 { // GRE over IPv6: v6 inner in an outer IPv6, re-lookup in ip6
				if dp.encapMidchainOuter6(m, p.Data(id), true) {
					if dp.flowAsks(id) {
						dp.flowPassed(id, p.Data(id), l3, inIf)
					}
					if adj.stackedAdj != 0 { // stacked: skip the underlay lookup
						m.NextHop = adj.stackedAdj
						nexts[i] = Rewrite6NextEncap6Stacked
					} else {
						nexts[i] = Rewrite6NextEncap6
					}
				} else {
					// tunnel-ingress hop-limit expiry -> ICMPv6 Time Exceeded, not a
					// silent drop (inner packet intact; see the IPv4 twin in nodes.go)
					if m.Error == ErrTTLExpired {
						dp.icmpTimeExceeded6(id, m)
					}
					nexts[i] = RewriteNextDrop
				}
				continue
			}
			if dp.encapMidchain6(m, p.Data(id)) {
				if dp.flowAsks(id) {
					dp.flowPassed(id, p.Data(id), l3, inIf)
				}
				nexts[i] = Rewrite6NextEncap
			} else {
				if m.Error == ErrTTLExpired {
					dp.icmpTimeExceeded6(id, m)
				}
				nexts[i] = RewriteNextDrop
			}
			continue
		}
		// Fused common path (see ip4RewriteFn): derive the buffer once, read the
		// hop limit once, use the precomputed egress arc (rwArc) instead of a
		// per-packet isLoopback lookup. The inlined hop-limit/L2 rewrite must stay
		// equivalent to rewriteIPv6 (still used by the scalar path). IPv6 has no
		// header checksum, so the decrement needs no csum fixup.
		buf := p.Data(id)
		l3 := int(m.DataOff) + int(m.L3Off)
		hop := buf[l3+7]
		if hop <= 1 { // hop-limit expiry takes precedence over MTU: ICMPv6 Time Exceeded
			m.Error = ErrTTLExpired
			dp.icmpTimeExceeded6(id, m)
			nexts[i] = RewriteNextDrop
			continue
		}
		// A GSO super-frame headed for a GSO-capable port passes intact; any
		// other egress gets software segmentation, regardless of size (its L4
		// checksum is still the pseudo-header partial). See the v4 twin in
		// ip4RewriteFn for the full rationale; no ICMPv6 PTB is sent (the
		// sender's MSS already fits, PMTUD cannot stop its TSO).
		if m.GSOType != 0 && !dp.gsoPassFits(id, m, adj.IfID) {
			if dp.gsoSegmentTo(id, m, dp.ifMTU(adj.IfID), dp.ip6RewriteNode) {
				m.Error = ErrGSOSegmented
			}
			nexts[i] = RewriteNextDrop
			continue
		}
		// egress MTU: too big -> drop + ICMPv6 Packet Too Big (IPv6 never fragments).
		if mtu := dp.ifMTU(adj.IfID); m.GSOType == 0 && IPv6HeaderLen+int(binary.BigEndian.Uint16(buf[l3+4:l3+6])) > int(mtu) {
			m.Error = ErrMTUExceeded
			dp.icmpPacketTooBig6(id, m, mtu)
			nexts[i] = RewriteNextDrop
			continue
		}
		if !p.IsLocal(id) { // router-originated: keeps its hop limit
			buf[l3+7] = hop - 1
		}
		rw := adj.rw()
		l2len := len(rw)
		newOff := l3 - l2len
		if newOff < 0 {
			m.Error = ErrEncapNoRoom
			nexts[i] = RewriteNextDrop
			continue
		}
		copy(buf[newOff:l3], rw)
		dp.shiftGSOForL2(id, m, int(m.L3Off), l2len)
		m.Length = m.Length - m.L3Off + uint16(l2len)
		m.DataOff = uint16(newOff)
		m.L3Off = uint16(l2len)
		m.OutputIf = adj.Port
		if nexts[i] = adj.rwArc; adj.rwArc == Rewrite6NextBvi {
			m.OutputIf = adj.IfID // egress into a bridge domain, not a port
		} else if dp.hasBond {
			if bs := dp.ifs.entries[adj.IfID].bond; bs != nil {
				if len(bs.buckets) == 0 { // all members down: the bond is down
					m.Error = bs.downErr()
					nexts[i] = RewriteNextDrop
				} else {
					m.OutputIf = adj.IfID // egress a bond: the tx node hashes to a member port
				}
			}
		}
		if int(adj.IfID) < len(dp.TxPerIfLog) { // per-subif egress attribution
			dp.TxPerIfLog[adj.IfID]++
			dp.TxBytesPerIfLog[adj.IfID] += p.LiveLen(id, m)
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// ip6NdFn: the unresolved-adjacency node for IPv6 — neighbor solicitation
// instead of ARP, otherwise the ip4-arp logic exactly.
func ip6NdFn(dp *Dataplane, n *Node, in *Frame) {
	pool := dp.Pool
	var out *Frame
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &pool.meta[id]
		buf := pool.Data(id)
		l3 := int(m.DataOff) + int(m.L3Off)
		var dst IP6
		copy(dst[:], buf[l3+24:l3+40])
		ai, ec := dp.resolvePending6(&dp.Adj[m.NextHop], m.NextHop, dst)
		if ai != 0 && ec == ErrNone { // born-complete host adjacency: forward (see ip4ArpFn)
			m.NextHop = ai
			if out == nil {
				out = dp.GetFrame()
			}
			out.Buffers[out.N] = id
			out.N++
			if out.N == MaxFrame {
				dp.SendFrame(dp.ip6RewriteNode, out)
				out = nil
			}
			continue
		}
		if ai != 0 { // still resolving: park (see ip4ArpFn)
			m.NextHop = ai
			if dp.parkPending(ai, id) {
				continue
			}
		}
		dp.Drops[ec]++
		pool.FreeChain(id)
	}
	if out != nil && out.N > 0 {
		dp.SendFrame(dp.ip6RewriteNode, out)
	}
}

// forwardOne6 is the scalar-mode IPv6 pipeline (mirrors forwardOne's v4
// body). Returns true if the buffer is ready to transmit (forwarded packet
// or ND advertisement); false means it was dropped/consumed.
func (dp *Dataplane) forwardOne6(id BufferID, m *PacketBuffer, data []byte) bool {
	// Ownership: on false the buffer is NO LONGER the caller's — forwardOne6
	// freed it (drop) or parked it on an incomplete adjacency. On true the
	// caller transmits it. (The caller used to free on false; parking made
	// that unsound.)
	p := dp.Pool
	if !validateIPv6(m, data) {
		dp.Drops[m.Error]++
		p.FreeChain(id)
		return false
	}
	l3 := int(m.L3Off)
	if data[l3+6] == protoICMPv6 && len(data) >= l3+IPv6HeaderLen+1 {
		if t := data[l3+IPv6HeaderLen]; t == icmp6NeighSol || t == icmp6NeighAdv {
			if !dp.processND(id, m) {
				dp.Drops[ErrArpConsumed]++
				p.FreeChain(id)
				return false
			}
			return true // buffer now holds an advertisement
		}
	}
	dst := (*IP6)(data[l3+24 : l3+40])
	adj := dp.v6Fibs[dp.ifV6Fib[m.InputIf]].Lookup(dst)
	if fwdKind(adj) == fwdDrop { // discard (blackhole) route: intentional drop
		m.Error = ErrDiscardRoute
		dp.Drops[ErrDiscardRoute]++
		p.FreeChain(id)
		return false
	}
	if adj == 0 {
		m.Error = ErrNoRoute
		dp.Drops[ErrNoRoute]++
		p.FreeChain(id)
		return false
	}
	m.NextHop = adj
	if a := &dp.Adj[adj]; a.L2Len == 0 {
		if a.Kind == AdjLocal {
			if dp.hasVRRP { // parity with ip6-local
				if virtual, reply := dp.vrrpDeliver(id, m); virtual {
					if reply {
						return true
					}
					dp.Drops[m.Error]++
					p.FreeChain(id)
					return false
				}
			}
			if e := dp.bfdRxIf(m, data, true); e != 0 { // parity with ip6-local (bfd.go)
				dp.Drops[e]++
				p.FreeChain(id)
				return false
			}
			if dp.icmpLocal6(id, m) {
				return true // buffer now holds an echo reply
			}
			dp.Drops[ErrLocal]++
			p.FreeChain(id)
			return false
		}
		if data[l3+7] <= 1 { // hop-limit expiry precedes resolution (parity with ip6-rewrite)
			m.Error = ErrTTLExpired
			dp.icmpTimeExceeded6(id, m)
			dp.Drops[ErrTTLExpired]++
			p.FreeChain(id)
			return false
		}
		ai, ec := dp.resolvePending6(a, m.NextHop, *dst)
		if ai == 0 {
			dp.Drops[ec]++
			p.FreeChain(id)
			return false
		}
		m.NextHop = ai
		if ec != ErrNone { // still resolving: park (parity with ip6-nd)
			if !dp.parkPending(ai, id) {
				dp.Drops[ec]++
				p.FreeChain(id)
			}
			return false
		}
		// born-complete host adjacency: fall through and forward
	}
	if !dp.rewriteIPv6(id, m, dp.Pool.Data(id)) {
		dp.Drops[m.Error]++
		p.FreeChain(id)
		return false
	}
	return true
}

// resolvePending6 mirrors resolvePending: (ai, ErrNone) = forward through the
// complete adjacency; (ai, ErrArpPending) = park on it; (0, reason) = drop.
func (dp *Dataplane) resolvePending6(adj *Adjacency, adjIdx uint32, dst IP6) (ai uint32, ec ErrorCode) {
	switch adj.Kind {
	case AdjLocal:
		return 0, ErrLocal
	case AdjGlean:
		if ai := dp.glean6HostRouteIdx(dst, adj.IfID); ai != 0 {
			if dp.Adj[ai].L2Len != 0 { // neighbor already learned: forward
				return ai, ErrNone
			}
			dp.ndPendingOne(&dp.Adj[ai])
			return ai, ErrArpPending
		}
		return 0, ErrArpPending
	default:
		dp.ndPendingOne(adj)
		return adjIdx, ErrArpPending
	}
}
