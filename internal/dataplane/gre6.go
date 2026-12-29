package dataplane

import (
	"encoding/binary"
	"sync/atomic"
)

// GRE over an IPv6 underlay (docs/DESIGN-GRE.md). Same tunnel model as the IPv4
// underlay (gre.go) but the OUTER header is IPv6: the encap prepends an outer IPv6
// header (proto/next-header 47) + the GRE header, then re-looks-up the outer dst
// in the v6 FIB (ip6-lookup, via the OuterV6 adjacency flag). Decap mirrors the v4
// path on the v6 side: a next-header-47 arrival addressed to a local tunnel source
// is diverted at ip6-local to gre6-input. Inner may be IPv4 or IPv6 (GRE
// proto-type), so this gives v4-in-v6 and v6-in-v6.
//
// wire: [ underlay-L2 | outer-IPv6 (nh 47) | GRE(4[+key][+seq]) | inner IPv4/IPv6 ]

const greOverIP6 = IPv6HeaderLen + greHdrLen // 44: outer IPv6 (40) + base GRE (4)

// greKey6 identifies an arriving GRE-over-IPv6 packet by its outer (src,dst).
type greKey6 struct{ src, dst IP6 }

// greAdj6 builds a midchain adjacency whose encap is [outer IPv6 (nh 47) | GRE].
// Per-packet outer payload length (IPv6 has no header checksum) is patched at
// forward time by encapMidchainOuter6.
func greAdj6(localSrc6, remoteDst6 IP6, protoType uint16, opt GREOptions) Adjacency {
	var flags uint16
	hdr := greHdrLen
	if opt.HasKey {
		flags |= greFlagKey
		hdr += 4
	}
	if opt.Seq != nil {
		flags |= greFlagSeq
		hdr += 4
	}
	t := make([]byte, IPv6HeaderLen+hdr)
	binary.BigEndian.PutUint32(t[0:4], 0x60000000) // version 6, TC 0, flow 0
	t[6] = greProto                                // next header: GRE (47)
	t[7] = 64                                      // outer hop limit
	copy(t[8:24], localSrc6[:])
	copy(t[24:40], remoteDst6[:])
	binary.BigEndian.PutUint16(t[40:42], flags)
	binary.BigEndian.PutUint16(t[42:44], protoType)
	off := IPv6HeaderLen + greHdrLen // 44: first optional field
	if opt.HasKey {
		binary.BigEndian.PutUint32(t[off:off+4], opt.Key)
		off += 4
	}
	a := Adjacency{Midchain: true, OuterV6: true}
	if opt.Seq != nil {
		a.seqOff = uint8(off)
		a.seqCtr = opt.Seq
	}
	a.SetRewrite(t)
	return a
}

// slideForUnderlayPair makes room for the 22-byte header of an underlay pair in
// front of a bare packet the router originates or a userspace tunnel delivers,
// which sits Headroom bytes in with no L2 in front: the encap of GRE over IPv6
// takes 44 of them and leaves 20, room for an Ethernet header and one tag but
// not for two. The shortfall is at most 4 bytes, so the packet moves that far
// toward the tail when the buffer has it (it does for anything below the MTU)
// instead of being dropped, and DataOff goes with it. It is called before
// anything notes where the inner header is, as the packet is not where it was.
func (dp *Dataplane) slideForUnderlayPair(m *PacketBuffer, buf []byte, adj *Adjacency) {
	if dp.ifs.hasStacked { // no unit behind two tags: nothing to make room for
		dp.slideStacked(m, buf, adj) // apart so that this one inlines into the per-packet path
	}
}

// slideStacked is the cold half of slideForUnderlayPair, kept out of line so
// that the flag test in front of it is all that a dataplane without a pair pays.
//
//go:noinline
func (dp *Dataplane) slideStacked(m *PacketBuffer, buf []byte, adj *Adjacency) {
	l3 := int(m.DataOff) + int(m.L3Off)
	newOff := l3 - len(adj.rw())
	if newOff < encapReserve || newOff >= encapReserveStacked || m.L3Off != 0 {
		return
	}
	shift := encapReserveStacked - newOff
	if end := int(m.DataOff) + int(m.Length); end+shift <= len(buf) {
		copy(buf[l3+shift:end+shift], buf[l3:end])
		m.DataOff += uint16(shift)
	}
}

// encapMidchainOuter6 decrements the inner TTL/hop-limit, prepends the adjacency's
// outer-IPv6 encap, patches the outer IPv6 payload length (no checksum), and
// prepares the packet for underlay re-lookup on the outer dst (ip6-lookup). The
// inner family is given by innerV6. Returns false (m.Error set) on inner
// TTL/hop-limit expiry or exhausted headroom.
func (dp *Dataplane) encapMidchainOuter6(m *PacketBuffer, buf []byte, innerV6 bool) bool {
	l3 := int(m.DataOff) + int(m.L3Off) // inner IP header
	var innerTotal int
	if innerV6 {
		hl := buf[l3+7]
		if hl <= 1 {
			m.Error = ErrTTLExpired
			return false
		}
		buf[l3+7] = hl - 1
		innerTotal = IPv6HeaderLen + int(binary.BigEndian.Uint16(buf[l3+4:l3+6]))
	} else {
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
		innerTotal = int(binary.BigEndian.Uint16(buf[l3+2 : l3+4]))
	}

	adj := &dp.Adj[m.NextHop]
	enc := adj.rw()
	encLen := len(enc)
	newOff := l3 - encLen
	if newOff < encapReserve {
		m.Error = ErrEncapNoRoom
		return false
	}
	copy(buf[newOff:l3], enc)

	// outer IPv6 payload length = everything after the 40-byte outer header =
	// (GRE header) + inner packet = (encLen - IPv6HeaderLen) + innerTotal.
	binary.BigEndian.PutUint16(buf[newOff+4:newOff+6], uint16(encLen-IPv6HeaderLen+innerTotal))

	if adj.seqOff != 0 { // GRE sequence number (RFC 2890), shared monotonic counter
		o := newOff + int(adj.seqOff)
		binary.BigEndian.PutUint32(buf[o:o+4], atomic.AddUint32(adj.seqCtr, 1)-1)
	}

	m.Length = m.Length - m.L3Off + uint16(encLen)
	m.DataOff = uint16(newOff)
	m.L3Off = 0         // outer IPv6 sits at DataOff
	m.NextHop = 0       // re-resolved by the underlay lookup
	m.OutputIf = 0xffff // set by the underlay adjacency
	dp.encapRelookupIf(m, adj)
	return true
}

// AddGRETunnel6 allocates a GRE tunnel over an IPv6 underlay (localSrc6 ->
// remoteDst6), its v4 + v6 inner midchain adjacencies (both outer-IPv6), and its
// decap registration; returns the interface id. localSrc6 must be a local address.
func (dp *Dataplane) AddGRETunnel6(localSrc6, remoteDst6 IP6, opt GREOptions) uint16 {
	it := &dp.ifs
	ifID := uint16(len(it.entries))
	tun := &greTunnel{ifID: ifID, outerV6: true, localSrc6: localSrc6, remoteDst6: remoteDst6,
		key: opt.Key, hasKey: opt.HasKey}
	tun.adjV4 = dp.allocAdj(greAdj6(localSrc6, remoteDst6, greProtoIPv4, opt))
	tun.adjV6 = dp.allocAdj(greAdj6(localSrc6, remoteDst6, greProtoIPv6, opt))
	dp.Adj[tun.adjV4].IfID = ifID
	dp.Adj[tun.adjV6].IfID = ifID
	dp.handleRetain(tun.adjV4)
	dp.handleRetain(tun.adjV6)
	it.entries = append(it.entries, ifEntry{port: 0xffff, greTun: tun, mtu: DefaultMTU - uint16(dp.Adj[tun.adjV4].L2Len), // whole encap, options included
		mtuDefault: DefaultMTU - uint16(dp.Adj[tun.adjV4].L2Len)})
	dp.V4FibIndex(0)
	dp.V6FibIndex(0)
	for int(ifID) >= len(dp.ifV4Fib) {
		dp.ifV4Fib = append(dp.ifV4Fib, 0)
	}
	for int(ifID) >= len(dp.ifV6Fib) {
		dp.ifV6Fib = append(dp.ifV6Fib, 0)
	}
	for int(ifID) >= len(dp.ifL2Bd) {
		dp.ifL2Bd = append(dp.ifL2Bd, 0)
	}
	dp.ensurePerIf(ifID)
	if dp.greDecap6 == nil {
		dp.greDecap6 = map[greKey6]*greTunnel{}
	}
	dp.greDecap6[greKey6{remoteDst6, localSrc6}] = tun
	dp.restackGRE6(tun) // stack on the underlay adj if it already resolves (else re-lookup)
	return ifID
}

// restackGRE6 resolves the tunnel's outer destination in the underlay v6 FIB and
// caches the resulting adjacency in the tunnel's midchain adjacencies (adjacency
// stacking), so encap skips the underlay re-lookup. Only stacks on a
// COMPLETE single-path underlay adjacency; otherwise leaves stackedAdj at 0 (the
// re-lookup path stays correct). Must be re-called if the underlay route to the
// remote endpoint changes — that is control-plane rate. The underlay is resolved
// in the tunnel interface's own v6 table (BindInterfaceV6Fib; the default table
// until bound), the same table the unstacked re-lookup uses.
func (dp *Dataplane) restackGRE6(tun *greTunnel) {
	adj := dp.ifFib6(tun.ifID).Lookup(&tun.remoteDst6)
	stack := uint32(0)
	if adj != 0 && !fwdIsObj(adj) && int(adj) < len(dp.Adj) && dp.Adj[adj].L2Len != 0 {
		stack = adj // complete, single-path underlay adjacency
	}
	dp.Adj[tun.adjV4].stackedAdj = stack
	dp.Adj[tun.adjV6].stackedAdj = stack
}

// RestackGRE6Tunnels re-resolves the stacked underlay adjacency for every
// GRE-over-IPv6 tunnel. A cheap belt-and-suspenders after a config reconcile; the
// event hooks (restackGRE6Prefix on FIB changes, and neighbor6Update on resolution)
// keep stacking correct between reconciles.
func (dp *Dataplane) RestackGRE6Tunnels() {
	for _, tun := range dp.greDecap6 {
		dp.restackGRE6(tun)
	}
}

// restackGRE6Prefix re-stacks every GRE-over-IPv6 tunnel whose underlay table is
// fib and whose outer destination is covered by prefix/plen — the tunnels whose
// underlay LPM may have changed. Called from fibInsert6/fibDelete6, so an
// underlay route add/delete/replace (or a covering-route change) never leaves a
// stacked tunnel on a stale or retired adjacency. Zero cost when no v6 GRE
// tunnels exist (greDecap6 nil).
func (dp *Dataplane) restackGRE6Prefix(fib *V6Fib, prefix IP6, plen uint8) {
	for _, tun := range dp.greDecap6 {
		if dp.ifFib6(tun.ifID) == fib && mask6(tun.remoteDst6, plen) == prefix {
			dp.restackGRE6(tun)
		}
	}
}

// RemoveGRETunnel6 unregisters decap and releases the tunnel's adjacency refs.
func (dp *Dataplane) RemoveGRETunnel6(localSrc6, remoteDst6 IP6) {
	k := greKey6{remoteDst6, localSrc6}
	tun := dp.greDecap6[k]
	if tun == nil {
		return
	}
	delete(dp.greDecap6, k)
	dp.handleRelease(tun.adjV4)
	dp.handleRelease(tun.adjV6)
	dp.SetInterfaceTCPMSS(tun.ifID, 0)               // through the setter: it counts the interfaces that clamp
	dp.ifs.entries[tun.ifID] = ifEntry{port: 0xffff} // tombstone
}

// isGRE6Arrival reports whether a locally-addressed IPv6 packet is a GRE arrival
// for a registered tunnel (next-header 47, outer (src,dst) = (remote,local)).
// Checked only for local-delivered v6 packets (ip6-local), off the fast path.
func (dp *Dataplane) isGRE6Arrival(m *PacketBuffer, data []byte) bool {
	if dp.greDecap6 == nil {
		return false
	}
	if m.isSuperFrame() {
		return false
	}
	l3 := int(m.L3Off)
	if len(data) < l3+greOverIP6 {
		return false
	}
	if data[l3+6] != greProto { // outer IPv6 next-header (simple header, no ext hdrs)
		return false
	}
	var src, dst IP6
	copy(src[:], data[l3+8:l3+24])
	copy(dst[:], data[l3+24:l3+40])
	_, ok := dp.greDecap6[greKey6{src, dst}]
	return ok
}

// gre6InputFn decapsulates a GRE-over-IPv6 arrival and re-injects the inner IP
// packet into ip4-input / ip6-input (by GRE proto-type) with InputIf = the tunnel.
// Reached from ip6-local. Mirrors greInputFn but with a 40-byte outer IPv6 header.
func gre6InputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		if len(data) < l3+greOverIP6 {
			m.Error = ErrBadLength
			nexts[i] = greInNextDrop
			continue
		}
		var src, dst IP6
		copy(src[:], data[l3+8:l3+24])
		copy(dst[:], data[l3+24:l3+40])
		tun := dp.greDecap6[greKey6{src, dst}]
		if tun == nil {
			m.Error = ErrNoInterface
			nexts[i] = greInNextDrop
			continue
		}
		gre := l3 + IPv6HeaderLen
		flags := binary.BigEndian.Uint16(data[gre : gre+2])
		if flags&greFlagUnsup != 0 {
			m.Error = ErrGREUnsupported
			nexts[i] = greInNextDrop
			continue
		}
		hdr := greHdrLen
		off := gre + greHdrLen
		keyPresent := flags&greFlagKey != 0
		if keyPresent != tun.hasKey {
			dp.Gre.KeyMismatch++
			m.Error = ErrGREKeyMismatch
			nexts[i] = greInNextDrop
			continue
		}
		if keyPresent {
			if len(data) < off+4 {
				m.Error = ErrBadLength
				nexts[i] = greInNextDrop
				continue
			}
			if binary.BigEndian.Uint32(data[off:off+4]) != tun.key {
				dp.Gre.KeyMismatch++
				m.Error = ErrGREKeyMismatch
				nexts[i] = greInNextDrop
				continue
			}
			hdr += 4
			off += 4
		}
		if flags&greFlagSeq != 0 {
			hdr += 4
		}
		greType := binary.BigEndian.Uint16(data[gre+2 : gre+4])
		strip := uint16(l3 + IPv6HeaderLen + hdr)
		if len(data) < int(strip) {
			m.Error = ErrBadLength
			nexts[i] = greInNextDrop
			continue
		}
		m.DataOff += strip
		m.Length -= strip
		m.L3Off = 0 // bare inner IP at DataOff
		m.InputIf = tun.ifID
		switch greType {
		case greProtoIPv4:
			nexts[i] = greInNextIP4
		case greProtoIPv6:
			nexts[i] = greInNextIP6
		default:
			m.Error = ErrGREUnsupported
			nexts[i] = greInNextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}
