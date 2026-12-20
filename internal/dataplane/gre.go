package dataplane

import (
	"encoding/binary"
	"sync/atomic"
)

// GRE — a routed L3-over-L3 tunnel (RFC 2784 + RFC 2890 key/sequence; no
// checksum), docs/DESIGN-GRE.md. GRE is the B2 midchain engine with a proto-47 outer IPv4
// header + a 4-byte GRE header. IPv4-inner egress reuses encapMidchain4 verbatim
// (it is generic over encap length); encapMidchain6 adds IPv6 inner. A tunnel is
// a logical interface that owns a v4 and a v6 midchain adjacency; routes egress
// it by name. Decap mirrors VXLAN: a proto-47 arrival addressed to a local tunnel
// source is diverted at ip4-local to gre-input, which strips the outer headers
// and re-injects the inner packet into ip4-input / ip6-input by GRE proto-type.
//
// wire: [ underlay-L2 | outer-IPv4 (proto 47) | GRE(4) | inner-IPv4/IPv6 packet ]

const (
	greProto     = 47
	greHdrLen    = 4
	greOverIP    = IPv4HeaderLen + greHdrLen // 24 (base header, no options)
	greProtoIPv4 = 0x0800
	greProtoIPv6 = 0x86dd

	// GRE flag bits (RFC 2890), in the first 2 bytes of the GRE header.
	greFlagKey = 0x2000 // K: a 4-byte key follows the base header
	greFlagSeq = 0x1000 // S: a 4-byte sequence number follows (after the key)
	// Bits we do NOT support: checksum (0x8000), the routing/reserved bit
	// (0x4000), reserved bits (0x0700..0x0078), and any non-zero version.
	greFlagUnsup = ^uint16(greFlagKey | greFlagSeq)
)

// GREOptions configures the optional RFC 2890 extensions on a GRE tunnel.
type GREOptions struct {
	Key    uint32  // GRE key, written when HasKey; verified on decap
	HasKey bool    // K bit present
	Seq    *uint32 // shared per-tunnel sequence counter (nil = no sequence numbers)
}

// greTunnel is one point-to-point GRE endpoint (a logical interface). It owns a
// v4 and a v6 midchain adjacency (shared across all routes that egress it).
type greTunnel struct {
	ifID      uint16
	localSrc  uint32 // outer IPv4 source (a local address); !outerV6
	remoteDst uint32 // outer IPv4 destination (the remote endpoint); !outerV6
	adjV4     uint32 // midchain adjacency for IPv4 inner (GRE proto-type 0x0800)
	adjV6     uint32 // midchain adjacency for IPv6 inner (GRE proto-type 0x86dd)
	key       uint32 // GRE key (RFC 2890); verified on decap when hasKey
	hasKey    bool

	outerV6    bool // IPv6 underlay (gre6.go): outer header is IPv6
	localSrc6  IP6  // outer IPv6 source (outerV6)
	remoteDst6 IP6  // outer IPv6 destination (outerV6)
}

// greDecapKey identifies an arriving GRE packet: outer (src, dst) = (remote, local).
func greDecapKey(outerSrc, outerDst uint32) uint64 {
	return uint64(outerSrc)<<32 | uint64(outerDst)
}

// greAdj builds a midchain adjacency whose encap is [outer IPv4 (proto 47) |
// GRE header] with the given protocol type and RFC 2890 options. The GRE header
// is variable: base 4 bytes, + 4 for a key (constant), + 4 for a sequence number
// (written per packet by the encap). Per-packet outer length + checksum are
// patched at forward time by encapMidchain4 (v4 inner) / encapMidchain6 (v6).
func greAdj(localSrc, remoteDst uint32, protoType uint16, opt GREOptions) Adjacency {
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
	t := make([]byte, IPv4HeaderLen+hdr)
	t[0] = 0x45 // version 4, IHL 5
	t[8] = 64   // outer TTL
	t[9] = greProto
	binary.BigEndian.PutUint32(t[12:16], localSrc)
	binary.BigEndian.PutUint32(t[16:20], remoteDst)
	binary.BigEndian.PutUint16(t[20:22], flags) // GRE flags/version
	binary.BigEndian.PutUint16(t[22:24], protoType)
	off := IPv4HeaderLen + greHdrLen // 24: first optional field
	if opt.HasKey {
		binary.BigEndian.PutUint32(t[off:off+4], opt.Key)
		off += 4
	}
	a := Adjacency{Midchain: true}
	if opt.Seq != nil {
		a.seqOff = uint8(off) // per-packet sequence number goes here
		a.seqCtr = opt.Seq
	}
	a.SetRewrite(t)
	return a
}

// AddGRETunnel allocates a GRE tunnel logical interface (localSrc -> remoteDst),
// its v4 + v6 midchain adjacencies, and its decap registration, and returns the
// interface id. opt carries the RFC 2890 key/sequence options (opt.Seq must be a
// pointer shared across worker replicas so the sequence stays monotonic).
// localSrc must be a local address; the underlay route to remoteDst is separate.
func (dp *Dataplane) AddGRETunnel(localSrc, remoteDst uint32, opt GREOptions) uint16 {
	it := &dp.ifs
	ifID := uint16(len(it.entries))
	tun := &greTunnel{ifID: ifID, localSrc: localSrc, remoteDst: remoteDst,
		key: opt.Key, hasKey: opt.HasKey}
	tun.adjV4 = dp.allocAdj(greAdj(localSrc, remoteDst, greProtoIPv4, opt))
	tun.adjV6 = dp.allocAdj(greAdj(localSrc, remoteDst, greProtoIPv6, opt))
	dp.Adj[tun.adjV4].IfID = ifID // name the tunnel: enables the inner-MTU check
	dp.Adj[tun.adjV6].IfID = ifID
	dp.handleRetain(tun.adjV4) // the tunnel owns a reference to each adjacency,
	dp.handleRetain(tun.adjV6) // independent of how many routes point at it
	// the tunnel's effective inner MTU is the underlay MTU minus the whole
	// encap (outer IP + GRE base + key + sequence): an inner packet larger than
	// this cannot be encapsulated, and the Frag Needed it draws must quote the
	// size that WILL fit -- a 1476 with a key on drew Frag Needed at 1477 and
	// then died at the egress MTU at 1476.
	it.entries = append(it.entries, ifEntry{port: 0xffff, greTun: tun, mtu: DefaultMTU - uint16(dp.Adj[tun.adjV4].L2Len),
		mtuDefault: DefaultMTU - uint16(dp.Adj[tun.adjV4].L2Len)})
	// grow the per-interface arrays (mirrors AddInterface, minus the port maps).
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
	if dp.greDecap == nil {
		dp.greDecap = map[uint64]*greTunnel{}
	}
	dp.greDecap[greDecapKey(remoteDst, localSrc)] = tun
	return ifID
}

// AddRouteViaGRE4 installs an IPv4 route in table fib whose packets are
// encapsulated into the tunnel. The tunnel's midchain adjacency is shared
// (refcounted by fibInsert4), so many routes cost one adjacency. The route's
// table is the CONFIG table it was written in, which need not be the tunnel's
// own table (BindInterfaceV4Fib): that one is where decapsulated packets and
// the tunnel's own underlay endpoint are looked up.
func (dp *Dataplane) AddRouteViaGRE4(fib FibID, prefix uint32, plen uint8, tunIfID uint16) {
	tun := dp.ifs.entries[tunIfID].greTun
	dp.fibInsert4(dp.v4Fibs[dp.V4FibIndex(fib)], prefix, plen, tun.adjV4)
}

// AddRouteViaGRE6 installs an IPv6 route egressing the tunnel (v6 midchain adj).
func (dp *Dataplane) AddRouteViaGRE6(fib FibID, prefix IP6, plen uint8, tunIfID uint16) {
	tun := dp.ifs.entries[tunIfID].greTun
	dp.fibInsert6(dp.v6Fibs[dp.V6FibIndex(fib)], prefix, plen, tun.adjV6)
}

// RemoveRouteViaGRE4/6 withdraw a route egressing tunnel tunIfID (releases the
// shared adj ref). They remove the prefix only while it still egresses THAT
// tunnel (see fibDeleteOwned4): a route moved to another tunnel, or turned into
// a next-hop or discard route, has been overwritten by its new owner already.
func (dp *Dataplane) RemoveRouteViaGRE4(fib FibID, prefix uint32, plen uint8, tunIfID uint16) {
	tun := dp.ifs.entries[tunIfID].greTun
	if tun == nil {
		return
	}
	dp.fibDeleteOwned4(dp.v4Fibs[dp.V4FibIndex(fib)], prefix, plen,
		func(adj uint32) bool { return adj == tun.adjV4 })
}

func (dp *Dataplane) RemoveRouteViaGRE6(fib FibID, prefix IP6, plen uint8, tunIfID uint16) {
	tun := dp.ifs.entries[tunIfID].greTun
	if tun == nil {
		return
	}
	dp.fibDeleteOwned6(dp.v6Fibs[dp.V6FibIndex(fib)], prefix, plen,
		func(adj uint32) bool { return adj == tun.adjV6 })
}

// RemoveGRETunnel unregisters decap and releases the tunnel's own adjacency
// references (routes that still point at the adjacencies keep them alive until
// withdrawn). The ifID is tombstoned; ids are never reused. No-op if absent.
func (dp *Dataplane) RemoveGRETunnel(localSrc, remoteDst uint32) {
	tun := dp.greDecap[greDecapKey(remoteDst, localSrc)]
	if tun == nil {
		return
	}
	delete(dp.greDecap, greDecapKey(remoteDst, localSrc))
	dp.handleRelease(tun.adjV4)
	dp.handleRelease(tun.adjV6)
	dp.SetInterfaceTCPMSS(tun.ifID, 0)               // through the setter: it counts the interfaces that clamp
	dp.ifs.entries[tun.ifID] = ifEntry{port: 0xffff} // tombstone
}

// encapMidchain6 is encapMidchain4 for an IPv6 inner packet (a v6-in-v4 tunnel:
// GRE here, a future IPv6-in-IPv4 too). It decrements the inner hop limit, derives
// the outer IPv4 total length from the v6 payload length (IPv6 has no header
// checksum), prepends the adjacency's outer-IPv4 encap, and prepares the packet
// for underlay re-lookup on the outer dst. Returns false (m.Error set) on hop
// limit expiry or exhausted headroom.
func (dp *Dataplane) encapMidchain6(m *PacketBuffer, buf []byte) bool {
	l3 := int(m.DataOff) + int(m.L3Off) // inner IPv6 header

	if dp.capturing { // capture the inner IPv6 packet about to be encapsulated (TX on the tunnel)
		if total := l3 + IPv6HeaderLen + int(binary.BigEndian.Uint16(buf[l3+4:l3+6])); total <= len(buf) {
			dp.captureTunOut(dp.Adj[m.NextHop].IfID, buf[l3:total])
		}
	}

	hl := buf[l3+7] // hop limit
	if hl <= 1 {
		m.Error = ErrTTLExpired
		return false
	}
	buf[l3+7] = hl - 1

	adj := &dp.Adj[m.NextHop]
	enc := adj.rw()
	encLen := len(enc)
	newOff := l3 - encLen
	if newOff < encapReserve {
		m.Error = ErrEncapNoRoom
		return false
	}
	copy(buf[newOff:l3], enc)

	// outer IPv4 total length = encLen + inner (40 + IPv6 payload length).
	innerTotal := IPv6HeaderLen + int(binary.BigEndian.Uint16(buf[l3+4:l3+6]))
	binary.BigEndian.PutUint16(buf[newOff+2:newOff+4], uint16(innerTotal+encLen))
	buf[newOff+10], buf[newOff+11] = 0, 0
	binary.BigEndian.PutUint16(buf[newOff+10:newOff+12], ChecksumIPv4(buf[newOff:newOff+IPv4HeaderLen]))

	if adj.seqOff != 0 { // GRE sequence number (RFC 2890), shared monotonic counter
		o := newOff + int(adj.seqOff)
		binary.BigEndian.PutUint32(buf[o:o+4], atomic.AddUint32(adj.seqCtr, 1)-1)
	}

	m.Length = m.Length - m.L3Off + uint16(encLen)
	m.DataOff = uint16(newOff)
	m.L3Off = 0         // outer IPv4 sits at DataOff
	m.NextHop = 0       // re-resolved by the underlay lookup
	m.OutputIf = 0xffff // set by the underlay adjacency
	dp.encapRelookupIf(m, adj)
	return true
}

// isGREArrival reports whether a packet addressed to us is a GRE packet for a
// registered tunnel (proto 47, outer (src,dst) matching a tunnel's remote/local).
// Checked only for local-delivered packets (ip4-local), off the fast path.
func (dp *Dataplane) isGREArrival(m *PacketBuffer, data []byte) bool {
	if dp.greDecap == nil {
		return false
	}
	if m.isSuperFrame() {
		return false
	}
	l3 := int(m.L3Off)
	if len(data) < l3+greOverIP {
		return false
	}
	if data[l3+9] != greProto || data[l3] != 0x45 { // gre-input finds the GRE header 20 bytes in
		return false
	}
	src := binary.BigEndian.Uint32(data[l3+12 : l3+16])
	dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
	_, ok := dp.greDecap[greDecapKey(src, dst)]
	return ok
}

// gre-input arcs.
const (
	greInNextIP4  uint8 = iota // decapsulated IPv4 inner -> ip4-input
	greInNextDrop              // malformed / unsupported / unknown tunnel
	greInNextIP6               // decapsulated IPv6 inner -> ip6-input
)

// greInputFn decapsulates a GRE arrival and re-injects the inner IP packet into
// ip4-input / ip6-input (per the GRE protocol type) with InputIf = the tunnel.
// Reached from ip4-local. Parses the RFC 2890 variable header: an optional key
// (verified against the tunnel's) and sequence number are skipped; checksum,
// routing, and non-zero version are unsupported (dropped). A key present/value
// mismatch is dropped and counted (GreKeyMismatch).
func greInputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		if len(data) < l3+greOverIP {
			m.Error = ErrBadLength
			nexts[i] = greInNextDrop
			continue
		}
		src := binary.BigEndian.Uint32(data[l3+12 : l3+16])
		dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
		tun := dp.greDecap[greDecapKey(src, dst)]
		if tun == nil {
			m.Error = ErrNoInterface
			nexts[i] = greInNextDrop
			continue
		}
		gre := l3 + IPv4HeaderLen
		flags := binary.BigEndian.Uint16(data[gre : gre+2])
		if flags&greFlagUnsup != 0 { // checksum / routing / reserved / version != 0
			m.Error = ErrGREUnsupported
			nexts[i] = greInNextDrop
			continue
		}
		hdr := greHdrLen
		off := gre + greHdrLen // first optional field
		keyPresent := flags&greFlagKey != 0
		if keyPresent != tun.hasKey { // key must be present iff the tunnel expects one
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
		if flags&greFlagSeq != 0 { // sequence number present: skipped (RFC 2890: MAY use)
			hdr += 4
		}
		greType := binary.BigEndian.Uint16(data[gre+2 : gre+4])
		strip := uint16(l3 + IPv4HeaderLen + hdr)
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
			if dp.capturing { // capture the decapsulated inner packet (RX on the tunnel)
				dp.captureTunIn(tun.ifID, p.Bytes(id, m))
			}
			nexts[i] = greInNextIP4
		case greProtoIPv6:
			if dp.capturing {
				dp.captureTunIn(tun.ifID, p.Bytes(id, m))
			}
			nexts[i] = greInNextIP6
		default:
			m.Error = ErrGREUnsupported
			nexts[i] = greInNextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// NumGRETunnels returns the count of registered GRE tunnels (diagnostic).
func (dp *Dataplane) NumGRETunnels() int { return len(dp.greDecap) }

// GreStats are GRE decap counters (per worker).
type GreStats struct {
	KeyMismatch uint64 // arrivals dropped for a key present/absent/value mismatch
}
