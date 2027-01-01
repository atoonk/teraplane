package dataplane

import (
	"encoding/binary"
	"fmt"

	"github.com/atoonk/teraplane/internal/envknob"
)

// Arc constants. Each multi-output node names its own arcs; the same
// constants appear in the classifier (nexts[i] = EthNextIP4) and in the
// graph wiring (Arc(EthNextIP4, "ip4-input")), so the compiler ties them
// together and AddNode verifies the set is dense.
//
// ethernet-input arcs. Future protocol outputs (IPv6, MPLS, ...) are
// added by appending a constant here, an Arc(...) in NewForwarder, and a
// case in the classifier — no positional bookkeeping.
const (
	EthNextIP4 uint8 = iota
	EthNextDrop
	EthNextArp
	EthNextIP6
	EthNextL2
	EthNextMpls // 0x8847 on an MPLS-enabled interface -> mpls-input (mpls.go)
)

// ip4-rewrite arcs: the third arc diverts packets whose adjacency has no
// resolved next-hop MAC to the ip4-arp resolution node; the fourth takes
// packets addressed to the router itself to the local node (ICMP echo).
// An arc that takes a packet out of the router has to admit its
// conversation: see flow_admit.go.
const (
	RewriteNextTx uint8 = iota
	RewriteNextDrop
	RewriteNextArp
	RewriteNextLocal
	RewriteNextBvi           // egress interface is a BVI: bridge into its domain
	RewriteNextEncap         // MIDCHAIN (B2): encapsulated in an outer IPv4; re-lookup in ip4-lookup
	RewriteNextLoop          // egress interface is a loopback: re-inject on its peer (DESIGN-LOOPBACK)
	RewriteNextEncap6        // MIDCHAIN with an outer IPv6 (GRE over IPv6): re-lookup in ip6-lookup
	RewriteNextEncap6Stacked // MIDCHAIN v6 outer, adjacency stacked: skip the underlay lookup -> ip6-rewrite
)

// localNextBvi is the third arc on the ARP and ICMP-local responder nodes:
// when the responding interface is a BVI, its reply is bridged into the
// domain (bvi-output) instead of sent straight out a port. NextForward(0) ->
// tx / NextDrop(1) are the ordinary arcs.
const localNextBvi uint8 = 2

// localNextVXLAN is the fourth arc on ip4-local: a UDP:4789 arrival for a
// registered tunnel is a VXLAN packet, decapsulated by vxlan-input (B3).
const localNextVXLAN uint8 = 3

// localNextGRE is the fifth arc on ip4-local: a proto-47 arrival for a registered
// tunnel is a GRE packet, decapsulated by gre-input (docs/DESIGN-GRE.md).
const localNextGRE uint8 = 4

// localNext6GRE is the third arc on ip6-local: a next-header-47 arrival for a
// registered GRE-over-IPv6 tunnel, decapsulated by gre6-input (gre6.go).
const localNext6GRE uint8 = 2

// localNext6Bvi is ip6-local's fourth arc: an ICMPv6 echo reply addressed to a
// BVI's own address must be bridged back into its domain (bvi-output), not sent
// out the port-less BVI. The IPv4 twin uses localNextBvi on ip4-local.
const localNext6Bvi uint8 = 3

// localNextGREReply (ip4-local's sixth arc) and localNext6GREReply (ip6-local's
// fifth) return an echo reply through the GRE tunnel its request arrived on.
// A tunnel interface has no port, so the reply cannot go straight to tx: it
// goes to ip4-rewrite / ip6-rewrite carrying the tunnel's own midchain
// adjacency, which encapsulates it and looks the outer destination up like
// any packet routed into the tunnel.
const localNextGREReply uint8 = 5
const localNext6GREReply uint8 = 4

// The arcs of ip6-rewrite follow. An arc that takes a packet out of the router
// has to admit its conversation: see flow_admit.go.

// Rewrite6NextEncap is ip6-rewrite's midchain arc: an IPv6 inner packet
// encapsulated in an outer IPv4 header (GRE) re-enters ip4-lookup (outer is v4).
const Rewrite6NextEncap uint8 = 4

// Rewrite6NextEncap6 is ip6-rewrite's midchain arc for a v6 inner encapsulated in
// an outer IPv6 (GRE over IPv6): re-enter ip6-lookup (outer is v6).
const Rewrite6NextEncap6 uint8 = 6

// Rewrite6NextEncap6Stacked: v6 inner, v6 outer, adjacency stacked — skip the
// underlay lookup and re-enter ip6-rewrite with the pre-resolved underlay adj.
const Rewrite6NextEncap6Stacked uint8 = 7

// Rewrite6NextLoop is ip6-rewrite's loopback arc (arc 5).
const Rewrite6NextLoop uint8 = 5

// Rewrite6NextBvi is ip6-rewrite's BVI arc (arc 8): a routed IPv6 packet whose
// egress interface is a BVI must bridge into its domain (bvi-output), not egress a
// raw port. The IPv4 twin is RewriteNextBvi; without this, routed IPv6 into a
// bridge domain leaked out a port (broke inter-VLAN/BVI routing for the general
// multi-domain case).
const Rewrite6NextBvi uint8 = 8

// Arcs shared by every node in the linear IPv4 chain (ip4-input, feature
// nodes, ip4-lookup, ip4-rewrite): these nodes genuinely have exactly two
// outcomes — continue to the next pipeline stage, or drop. A node that
// outgrows that shape should define its own constants like ethernet-input.
const (
	NextForward uint8 = iota // the node's next pipeline stage
	NextDrop
)

// EthNextIP4 and NextForward must stay 0. A node starts with all its nexts at 0,
// and the loops over ordinary packets (ethAlike, ip4SkipPlain, ip4LookupRun)
// write no arc for them. TestOrdinaryArcIsZero checks this.

// lbNextRewrite is the load balancer's third arc (a feature node with more than
// the usual two arcs, declared via Feature.ExtraArcs). The `lb4` node uses it to
// send a load-balanced packet straight to ip4-rewrite with m.NextHop already set
// to the chosen backend adjacency, bypassing ip4-lookup (which would overwrite
// NextHop with a FIB result for the VIP address). See lb.go.
const lbNextRewrite uint8 = 2

// ethInputFn: L2 parse + logical-interface classification (VLAN demux).
// IPv4 on a known interface -> ip4-input; anything else -> drop.
func ethInputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	rx := dp.RxPerIf
	rxb := dp.RxBytesPerIf
	hasBond := dp.hasBond
	hasVRRP := dp.hasVRRP
	hasDHCP := dp.hasDHCP
	rxp := dp.RxPerPort
	rxpb := dp.RxBytesPerPort
	// The frames behind an IPv4 frame are usually like it. ethAlike goes over
	// those, and they never reach the loop body below. So whatever is added to
	// that body, and has to see every frame, must also make alike false.
	alike := !(dp.capturing || hasBond || hasVRRP || hasDHCP)
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		d := p.Bytes(id, m)
		if dp.capturing { // m.InputIf is still the physical ingress port here
			dp.captureRx(m.InputIf, d)
		}
		port := m.InputIf // the ingress port, before classify rewrites it
		if hasBond {
			if dp.lacpBlocked(port, d) { // an LACP member outside the bundle
				m.Error = ErrLACPNotCollecting
				nexts[i] = EthNextDrop
				if int(port) < len(rxp) { // still counted on the member
					rxp[port]++
					rxpb[port] += p.LiveLen(id, m)
				}
				continue
			}
		}
		if dp.classifyEthFast(m, d) {
			nexts[i] = EthNextIP4
		} else {
			nexts[i] = dp.classifyEthSlow(m, d)
		}
		if nexts[i] != EthNextDrop && nexts[i] != EthNextL2 && !dp.rxMACHit(m, d) && !dp.rxMACOurs(m, d) {
			// For somebody else's MAC (rxmac.go). Counted on the interface
			// like any other frame that arrived.
			m.Error = ErrNotOurMAC
			nexts[i] = EthNextDrop
		}
		if hasVRRP && nexts[i] != EthNextDrop && nexts[i] != EthNextL2 {
			// An advertisement, or a frame to a virtual router MAC this
			// router is not Active for (vrrp.go). Counted on the interface
			// like any other frame that arrived.
			if e := dp.vrrpRx(m, d, nexts[i]); e != ErrNone {
				m.Error = e
				nexts[i] = EthNextDrop
			}
		}
		if hasDHCP && nexts[i] == EthNextIP4 { // a reply for the DHCP client (dhcp.go)
			if e := dp.dhcpRx(m, d, nexts[i]); e != ErrNone {
				m.Error = e
				nexts[i] = EthNextDrop
			}
		}
		if int(m.InputIf) < len(rx) { // post-classification logical if
			ln := p.LiveLen(id, m)
			rx[m.InputIf]++
			rxb[m.InputIf] += ln
			dp.RxBytes += ln // RX byte accounting (per drain)
		}
		if hasBond && int(port) < len(rxp) { // per-member bond RX; no cost without bonds
			rxp[port]++
			rxpb[port] += p.LiveLen(id, m)
		}
		if alike && nexts[i] == EthNextIP4 {
			i += dp.ethAlike(in, i, port)
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// ethAlike goes on behind packet i of a vector, an IPv4 frame that arrived by
// port and that ethernet-input has just let through. As long as the frames
// have the same port, tag, EtherType and destination MAC the answer is the same:
// it writes it and counts them, and returns how many there were. If
// ethernet-input ever decides by anything else in a frame, that has to be
// compared here too.
func (dp *Dataplane) ethAlike(in *Frame, i int, port uint16) (n int) {
	p := dp.Pool
	first := &p.meta[in.Buffers[i]]
	ifID, l3 := first.InputIf, first.L3Off
	d := p.Bytes(in.Buffers[i], first)
	if len(d) < ethKeyLen || int(ifID) >= len(dp.RxPerIf) {
		return 0
	}
	mac, tag := macKey(d), ethTagKey(d)
	bytes := uint64(0)
	meta, data, stride := p.meta, p.data, p.stride
	rest := in.Buffers[i+1 : in.N]
	for _, id := range rest {
		m := &meta[id]
		off := int(id)*stride + int(m.DataOff)
		if m.InputIf != port || m.Length < ethKeyLen || m.GSOType != 0 {
			break // another port, too short to compare, or a chain, whose bytes LiveLen counts
		}
		if d := data[off : off+ethKeyLen : off+ethKeyLen]; macKey(d) != mac || ethTagKey(d) != tag {
			break
		}
		m.InputIf = ifID
		m.L3Off = l3
		bytes += uint64(m.Length)
		n++
	}
	dp.RxPerIf[ifID] += uint64(n)
	dp.RxBytesPerIf[ifID] += bytes
	dp.RxBytes += bytes
	return n
}

// ethTagKey reads, as one integer, what classifies a frame besides its port
// and MAC: the EtherType and, in a tagged frame, the tag and the EtherType
// behind it. In an untagged frame the four bytes behind the EtherType say
// nothing about it and are left out.
func ethTagKey(d []byte) uint64 {
	et := uint64(binary.BigEndian.Uint16(d[12:14]))
	if et != EtherTypeVlan {
		return et
	}
	return et<<32 | uint64(binary.BigEndian.Uint32(d[14:18]))
}

const ethKeyLen = EthHeaderLen + VlanTagLen

// ip4InputFn: header validation. Valid -> ip4-lookup; invalid -> drop.
//
// Nearly all packets are plain: ip4SkipPlain goes over them, and they never
// reach the loop body. A check that every packet needs therefore belongs in
// ipv4Plain (packet.go), not only here.
func ip4InputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := dp.ip4SkipPlain(in, 0); i < in.N; i = dp.ip4SkipPlain(in, i+1) {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		// Linux Control Plane: punt link-local control multicast (224.0.0.0/24 -
		// OSPF/RIP/etc.) to the interface's TAP so the routing daemon hears it. The
		// daemon's own multicast egress is injected back raw (TxRaw).
		if dp.ifs.entries[m.InputIf].lcp {
			l3 := int(m.L3Off)
			if l3+20 <= len(data) {
				if dst := binary.BigEndian.Uint32(data[l3+16 : l3+20]); dst >= 0xe0000000 && dst <= 0xe00000ff {
					if dp.puntToTap(m.InputIf, data) {
						m.Error = ErrLocal
						nexts[i] = NextDrop
						continue
					}
				}
			}
		}
		if judgeIPv4(m, data) { // not validateIPv4: ip4SkipPlain has asked its first half
			nexts[i] = NextForward
		} else {
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// ip4SkipPlain goes over the packets from i on that are plain and have a valid
// checksum: they go to ip4-lookup, and ip4-input has nothing to do for them. It
// returns the index of the first packet that is not like that, or in.N.
func (dp *Dataplane) ip4SkipPlain(in *Frame, i int) int {
	p := dp.Pool
	meta, data, stride := p.meta, p.data, p.stride
	for ; i < in.N; i++ {
		id := in.Buffers[i]
		m := &meta[id]
		room := int(m.Length) - int(m.L3Off)
		if room < IPv4HeaderLen {
			break
		}
		off := int(id)*stride + int(m.DataOff) + int(m.L3Off)
		h := (*[IPv4HeaderLen]byte)(data[off : off+IPv4HeaderLen : off+IPv4HeaderLen])
		if !ipv4Plain(h, room) || !checksumValid20(h) {
			break
		}
	}
	return i
}

// ip4LookupFn: FIB lookup. Hit -> ip4-rewrite (adjacency recorded in
// metadata); miss -> drop. ip4LookupRun looks packets up, and ip4LookupObj
// finishes those that end at anything but an adjacency. Together they must
// behave exactly like lookupIPv4 of the scalar path; the scalar/vector
// equivalence test enforces it.
func ip4LookupFn(dp *Dataplane, n *Node, in *Frame) {
	// Adaptive: a large table (DRAM-resident trie) forwards measurably faster
	// through the staged whole-frame walk — one predictable branch per frame
	// selects it (fib_staged.go; docs/RESULTS-SIMD-BATCH.md for the data).
	if dp.lookupUseStaged() {
		ip4LookupStagedFn(dp, n, in)
		return
	}
	var nexts [MaxFrame]uint8
	for i, adj := dp.ip4LookupRun(in, 0); i < in.N; i, adj = dp.ip4LookupRun(in, i+1) {
		id := in.Buffers[i]
		m := &dp.Pool.meta[id]
		if adj, nexts[i] = dp.ip4LookupObj(id, m, adj); nexts[i] != NextDrop {
			m.NextHop = adj
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// ip4LookupRun looks up packets from i on, up to one whose next hop is not
// simply an adjacency. It returns the index of that packet, or in.N, and what
// its lookup gave. As in ip4RewriteRun, everything the loop calls is inlined.
func (dp *Dataplane) ip4LookupRun(in *Frame, i int) (int, uint32) {
	p := dp.Pool
	fibs, binding := dp.v4Fibs, dp.ifV4Fib
	ifID, fib := -1, (*V4Fib)(nil) // of the last packet: consecutive packets usually share them
	for ; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		if int(m.InputIf) != ifID {
			ifID = int(m.InputIf)
			fib = fibs[binding[ifID]]
		}
		adj := fib.Lookup(binary.BigEndian.Uint32(p.ip4Header(id, m)[16:20]))
		if adj == 0 || fwdIsObj(adj) || m.NextHop >= fwdMemberSelMin {
			return i, adj
		}
		m.NextHop = adj
	}
	return i, 0
}

// ip4LookupObj finishes a lookup that did not end at a plain adjacency: no
// route, a forwarding object, or a packet for which the ingress policy has
// chosen a member. It returns the packet's next hop and arc; on NextDrop the
// reason is in m.Error and m.NextHop stays as it was.
func (dp *Dataplane) ip4LookupObj(id BufferID, m *PacketBuffer, adj uint32) (uint32, uint8) {
	dst := binary.BigEndian.Uint32(dp.Pool.ip4Header(id, m)[16:20])
	// next-table leak: re-resolve the destination in the target VRF (bounded
	// against cycles). One extra FIB lookup per hop, no recirculation.
	for d := 0; fwdKind(adj) == fwdNextTable && d < nextTableMaxDepth; d++ {
		adj = dp.v4Fibs[fwdNextTableTarget(adj)].Lookup(dst)
	}
	// Intent-Based Forwarding: a member chosen by the ingress policy
	// (forwarding.go) replaces a non-local lookup result.
	if m.NextHop >= fwdMemberSelMin {
		adj = dp.fwdOverride(m, adj, false)
	}
	if fwdKind(adj) == fwdDrop { // discard (blackhole) route: intentional drop
		m.Error = ErrDiscardRoute
		return adj, NextDrop
	}
	if fwdIsObj(adj) { // ECMP or another object
		adj = dp.resolveFwd(adj, flowHash4(dp.Pool.Bytes(id, m), int(m.L3Off)))
		if fwdKind(adj) == fwdMplsLabel { // labelled route: impose the stack
			return adj, lookupNextMpls
		}
	}
	if adj == 0 {
		m.Error = ErrNoRoute
		return 0, NextDrop
	}
	return adj, NextForward
}

// ip4RewriteFn: TTL/checksum update + MAC rewrite. Success -> tx; TTL
// expiry -> drop.
//
// The rewrite is written out in ip4RewriteRun rather than calling
// egressMTUConsumed4 + rewriteIPv4, so per packet it derives the buffer ONCE,
// reads the TTL ONCE and uses the adjacency's precomputed egress arc (rwArc)
// instead of an isBVI/isLoopback interface-table lookup. It MUST stay
// byte-for-byte equivalent to rewriteIPv4 (still used by the scalar path);
// equivalence_test.go enforces it. What a packet may need besides is decided
// in ip4RewriteSpecial.
func ip4RewriteFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	// The loop for the plain case is tried once, at the start: through a tunnel
	// no packet is plain, and a try costs about as much as half a packet.
	for i, readyToRewrite := dp.ip4RewritePlain(in, 0), false; ; {
		i = dp.ip4RewriteRun(in, i, readyToRewrite, &nexts)
		if i == in.N {
			break
		}
		id := in.Buffers[i]
		m := &dp.Pool.meta[id]
		var arc uint8
		if arc, readyToRewrite = dp.ip4RewriteSpecial(id, m, &dp.Adj[m.NextHop]); !readyToRewrite {
			nexts[i] = arc
			i++
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// The arc of a packet that ip4RewritePlain rewrites is the zero that nexts starts with.
var _ = [1]struct{}{}[RewriteNextTx]

// ip4RewritePlain rewrites packets from i on as long as each is a common case:
// it gets an Ethernet header, with a VLAN tag or without, and leaves by a port
// of its own. It returns the index of the first that is not, or in.N, and
// ip4RewriteRun goes on from there. It does for a packet exactly what that does,
// with so little at hand that all of it stays in registers.
func (dp *Dataplane) ip4RewritePlain(in *Frame, i int) int {
	p := dp.Pool
	pkts, bytes := dp.TxPerIfLog, dp.TxBytesPerIfLog
	if dp.hasTCPMSS || dp.hasBond || p.localLive != 0 || len(bytes) < len(pkts) {
		return i
	}
	bytes = bytes[:len(pkts)]
	adjs, meta, data, stride, ifs := dp.Adj, p.meta, p.data, p.stride, dp.ifs.entries
	for ; i < in.N; i++ {
		id := in.Buffers[i]
		m := &meta[id]
		adj := &adjs[m.NextHop]
		k := int(adj.IfID)
		l2 := uint16(adj.L2Len)
		if l2 != EthHeaderLen && l2 != EthHeaderLen+VlanTagLen || adj.spill != nil || adj.Midchain ||
			adj.rwArc != RewriteNextTx || m.GSOType != 0 || k >= len(ifs) || k >= len(pkts) || m.DataOff+m.L3Off < l2 {
			break
		}
		off := int(id)*stride + int(m.DataOff) + int(m.L3Off)
		b := (*[IPv4HeaderLen]byte)(data[off : off+IPv4HeaderLen])
		mtu := ifs[k].mtu
		if mtu == 0 {
			mtu = DefaultMTU
		}
		if b[8] <= 1 || binary.BigEndian.Uint16(b[2:4]) > mtu {
			break
		}
		b[8]--
		c := uint32(binary.BigEndian.Uint16(b[10:12])) + 0x0100
		if c >= 0xffff {
			c++
		}
		binary.BigEndian.PutUint16(b[10:12], uint16(c))
		if l2 == EthHeaderLen {
			*(*[EthHeaderLen]byte)(data[off-EthHeaderLen : off]) = [EthHeaderLen]byte(adj.L2[:EthHeaderLen])
		} else {
			hdr := adj.L2 // by way of a local, or the compiler calls memmove
			*(*[EthHeaderLen + VlanTagLen]byte)(data[off-EthHeaderLen-VlanTagLen : off]) = hdr
		}
		if l2 != m.L3Off {
			m.Length += l2 - m.L3Off
			m.DataOff -= l2 - m.L3Off
			m.L3Off = l2
		}
		m.OutputIf = adj.Port
		pkts[k]++
		bytes[k] += uint64(m.Length)
	}
	return i
}

// ip4RewriteRun rewrites packets from i on, up to one that ip4RewriteSpecial
// has to look at first. It returns the index of that packet, or in.N.
// readyToRewrite says that it has looked at packet i, which is to be rewritten.
//
// Nearly all the time of the node is spent here, and what the loop works with
// stays in registers only as long as the compiled loop contains no call. The
// helpers it uses must therefore be small enough for the compiler to inline. The
// same goes for ethAlike, ip4SkipPlain and ip4LookupRun, and some helpers are
// close to the limit; TestShortLoopsMakeNoCalls looks at the machine code.
func (dp *Dataplane) ip4RewriteRun(in *Frame, i int, readyToRewrite bool, nexts *[MaxFrame]uint8) int {
	p := dp.Pool
	adjs, meta, data, stride := dp.Adj, p.meta, p.data, p.stride
	allSpecial := dp.hasTCPMSS
	hasBond, hasLocal := dp.hasBond, p.localLive != 0
	pkts, bytes := dp.TxPerIfLog, dp.TxBytesPerIfLog
	for ; i < in.N; i++ {
		id := in.Buffers[i]
		m := &meta[id]
		adj := &adjs[m.NextHop]
		l3 := int(m.DataOff) + int(m.L3Off)
		off := int(id)*stride + l3
		h := (*[IPv4HeaderLen]byte)(data[off : off+IPv4HeaderLen : off+IPv4HeaderLen])
		if !readyToRewrite && (allSpecial || adj.L2Len == 0 || adj.Midchain || h[8] <= 1 || m.GSOType != 0 ||
			binary.BigEndian.Uint16(h[2:4]) > dp.ifMTU(adj.IfID)) {
			break
		}
		readyToRewrite = false
		// TTL-- with the RFC 1624 incremental checksum update (the TTL word
		// dropped by 0x0100, so the one's-complement sum rises by 0x0100).
		// A router-originated packet keeps the TTL it was given (BFD: 255).
		if !hasLocal || !p.local[id] {
			h[8]--
			c := uint32(binary.BigEndian.Uint16(h[10:12])) + 0x0100
			if c >= 0xffff {
				c++ // end-around carry; uint16 truncation completes the fold
			}
			binary.BigEndian.PutUint16(h[10:12], uint16(c))
		}
		if adj.L2Len == EthHeaderLen && m.L3Off == EthHeaderLen && adj.spill == nil {
			// One Ethernet header in the place of another: nothing moves.
			*(*[EthHeaderLen]byte)(data[off-EthHeaderLen : off : off]) = [EthHeaderLen]byte(adj.L2[:EthHeaderLen])
		} else {
			// prepend the pre-formed egress L2 header (into headroom). The two
			// lengths without a tunnel are copied as constants, which takes no call.
			rw := adj.rw()
			l2len := len(rw)
			if l2len > l3 {
				panic("dataplane: no headroom for the L2 header")
			}
			switch l2len {
			case EthHeaderLen:
				*(*[EthHeaderLen]byte)(data[off-EthHeaderLen : off : off]) = [EthHeaderLen]byte(rw)
			case EthHeaderLen + VlanTagLen:
				hdr := [EthHeaderLen + VlanTagLen]byte(rw) // by way of a local, or the compiler calls memmove
				*(*[EthHeaderLen + VlanTagLen]byte)(data[off-EthHeaderLen-VlanTagLen : off : off]) = hdr
			default:
				for k, b := range rw { // not copy, which is a call
					data[off-l2len+k] = b
				}
			}
			m.Length += uint16(l2len) - m.L3Off
			m.DataOff = uint16(l3 - l2len)
			m.L3Off = uint16(l2len)
		}
		m.OutputIf = adj.Port
		if nexts[i] = adj.rwArc; adj.rwArc == RewriteNextBvi {
			m.OutputIf = adj.IfID // egress into a bridge domain, not a port
		} else if hasBond {
			if bs := dp.ifs.entries[adj.IfID].bond; bs != nil {
				if len(bs.buckets) == 0 { // all members down: the bond is down
					m.Error = bs.downErr()
					nexts[i] = RewriteNextDrop
				} else {
					m.OutputIf = adj.IfID // egress a bond: the tx node hashes to a member port
				}
			}
		}
		// Counted for each packet, not for each run of them: whether the next one
		// leaves by the same interface is what the processor cannot foresee.
		if k := int(adj.IfID); k < len(pkts) && k < len(bytes) {
			pkts[k]++
			bytes[k] += p.LiveLen(id, m)
		}
	}
	return i
}

// ip4RewriteSpecial decides about a packet that may not simply get a new TTL
// and a new L2 header: its adjacency has none to give or is a tunnel, tcp-mss
// is on, the TTL ends here, it is a super-frame, or it is longer than the
// egress MTU. It returns the arc the packet takes, or rewrite = true for one
// that is to be rewritten like any other after all.
func (dp *Dataplane) ip4RewriteSpecial(id BufferID, m *PacketBuffer, adj *Adjacency) (arc uint8, rewrite bool) {
	if adj.L2Len == 0 {
		return dp.ip4RewriteIncomplete(id, m, adj), false
	}
	b, l3 := dp.Pool.Data(id), int(m.DataOff)+int(m.L3Off)
	expired := b[l3+8] <= 1
	// tcp-mss: before the tunnel arm, so a GRE egress is clamped too, and
	// not for a TTL that ends here (the arms below drop that one, and it
	// is quoted as it came; rewriteIPv4 clamps after its own TTL test).
	if !expired && dp.hasTCPMSS && dp.tcpMSSAsks(dp.Pool.rxIf(id, m), adj.IfID) {
		dp.clampTCPMSS4(id, m, b, l3, adj.tcpMSSOut(dp.Pool.rxIf(id, m)))
	}
	if adj.Midchain { // MIDCHAIN (B2/GRE): encapsulate, then re-lookup the outer dst
		return dp.ip4RewriteTunnel(id, m, adj), false
	}
	if expired { // TTL expiry takes precedence over MTU (RFC 1812): Time Exceeded
		m.Error = ErrTTLExpired
		dp.icmpTimeExceeded4(id, m)
		return RewriteNextDrop, false
	}
	// A GSO super-frame headed for a GSO-capable port passes intact: that
	// egress segments (or offloads) it to gso_size, so each emitted segment
	// fits the MTU even though the aggregate does not. Any other egress gets
	// SOFTWARE segmentation here, regardless of size: a GSO frame's L4
	// checksum is still the pseudo-header partial, so passing even a small
	// one through unsegmented would emit a bad-checksum packet. The segments
	// re-enter this node (NextHop preserved: no re-lookup) and take the full
	// egress tail (TTL decrement, L2 rewrite, BVI/bond/loopback arcs, output
	// features) per segment; the consumed head goes to drop under the
	// non-loss gso-segmented counter. ICMP Frag Needed is deliberately NOT
	// sent: the sender's MSS already fits, so PMTUD cannot stop its TSO from
	// producing super-frames (see gso.go). A capable egress whose MTU is
	// smaller than the head's segments (a jumbo-ingress GRO train into a
	// 1500-byte port) is segmented here too: it would cut to gso_size, not
	// to its MTU.
	if m.GSOType != 0 {
		if dp.gsoPassFits(id, m, adj.IfID) {
			dp.shiftGSOForL2(id, m, int(m.L3Off), len(adj.rw())) // for the L2 header it is about to get
			return 0, true
		}
		if dp.gsoSegmentTo(id, m, dp.ifMTU(adj.IfID), dp.ip4RewriteNode) {
			m.Error = ErrGSOSegmented
		}
		return RewriteNextDrop, false
	}
	// egress MTU (read live: MTU changes at runtime). Too big -> drop + ICMP
	// Frag Needed (DF set) or silent ErrFragNotImpl (DF clear), before the
	// rewrite so the ICMP return path still sees the arrival L2 source.
	if mtu := dp.ifMTU(adj.IfID); binary.BigEndian.Uint16(b[l3+2:l3+4]) > mtu {
		if b[l3+6]&ipv4FlagDF != 0 {
			m.Error = ErrMTUExceeded
			dp.icmpFragNeeded4(id, m, mtu)
		} else if !dp.vxlanTooBig(id, m, mtu) {
			m.Error = ErrFragNotImpl
		}
		return RewriteNextDrop, false
	}
	return 0, true
}

// ip4RewriteIncomplete picks the arc of a packet whose adjacency has no
// rewrite: it is for the router itself, or its next hop is not resolved.
func (dp *Dataplane) ip4RewriteIncomplete(id BufferID, m *PacketBuffer, adj *Adjacency) uint8 {
	if adj.Kind == AdjLocal { // addressed to us: ICMP echo / punt seat
		return RewriteNextLocal
	}
	if b := dp.Pool.Data(id); b[int(m.DataOff)+int(m.L3Off)+8] <= 1 {
		// TTL expiry precedes resolution (RFC 1812): an expiring packet
		// draws Time Exceeded even when the next hop is unresolved:
		// traceroute must see this hop whether or not ARP has settled.
		m.Error = ErrTTLExpired
		dp.icmpTimeExceeded4(id, m)
		return RewriteNextDrop
	}
	return RewriteNextArp // incomplete: resolve via ARP
}

// ip4RewriteTunnel encapsulates a packet for a tunnel and returns the arc it
// takes from there: the outer packet is routed next.
func (dp *Dataplane) ip4RewriteTunnel(id BufferID, m *PacketBuffer, adj *Adjacency) uint8 {
	p := dp.Pool
	// Tunnel MTU: an inner packet larger than the tunnel's effective MTU
	// (underlay - encap overhead) can't be encapsulated -> drop + ICMP Frag
	// Needed to the INNER sender. Guarded on IfID != 0 so a bare B2 ipip
	// adjacency (no tunnel interface) keeps its outer-only MTU behavior,
	// except for a super-frame, which must take the gate either way: encap
	// would otherwise rewrite the head in place and leave the chain's GSO
	// descriptor pointing at the wrong bytes.
	if (adj.IfID != 0 || m.GSOType != 0) && dp.egressMTUConsumed4(id, m, adj.IfID, p.Bytes(id, m)) {
		return RewriteNextDrop
	}
	// A tunnel's inner packet leaves here: from the next node on, only
	// the outer packet is looked at. The encapsulation writes in front
	// of the inner header, so that is still there afterwards.
	l3, inIf := int(m.DataOff)+int(m.L3Off), m.InputIf
	if adj.OuterV6 { // GRE over IPv6: encap in an outer IPv6, re-lookup in ip6
		if dp.encapMidchainOuter6(m, p.Data(id), false) {
			if dp.flowAsks(id) {
				dp.flowPassed(id, p.Data(id), l3, inIf)
			}
			if adj.stackedAdj != 0 { // stacked: skip the underlay lookup
				m.NextHop = adj.stackedAdj
				return RewriteNextEncap6Stacked
			}
			return RewriteNextEncap6
		}
	} else if dp.encapMidchain4(m, p.Data(id)) {
		if dp.flowAsks(id) {
			dp.flowPassed(id, p.Data(id), l3, inIf)
		}
		return RewriteNextEncap
	}
	// Not encapsulated. The tunnel is a routing hop for the inner packet; an
	// expired inner TTL must return Time Exceeded like any other hop (RFC 1812),
	// not drop silently. The encap checks TTL before touching the buffer, so the
	// inner packet is still intact to quote.
	if m.Error == ErrTTLExpired {
		dp.icmpTimeExceeded4(id, m)
	}
	return RewriteNextDrop
}

// txFn: terminal node. Counts, then either hands the frame (and buffer
// ownership) to the custom Sink or frees in place.
func txFn(dp *Dataplane, n *Node, in *Frame) {
	if len(dp.lacpTx) != 0 { // some bond runs LACP (lacp.go)
		dp.lacpTxFilter(in)
	}
	var runs portRuns
	plain := false // each packet is a single buffer
	watched := dp.hasBond || dp.capturing || dp.TxHook != nil
	if watched { // each packet by itself
		for i, id := range in.Buffers[:in.N] {
			m := &dp.Pool.meta[id]
			dp.txWatched(id, m) // may choose the port
			if i == 0 || m.OutputIf != runs.last {
				runs.add(m.OutputIf, i)
			}
		}
	} else {
		plain = dp.txRuns(in, &runs)
	}
	var groups []*txGroup
	if runs.back {
		groups = dp.portGroups(in)
		if !watched {
			plain = true
			for _, t := range groups {
				dp.countTxPort(t.port, uint64(t.n), t.bytes)
				plain = plain && !t.super
			}
		}
	}
	if dp.tracing {
		dp.traceForget(in)
	}
	if dp.Sink == nil {
		dp.Pool.FreeChainN(in.Buffers[:in.N]) // tests and benchmarks: chains free their tails
		return
	}
	if s, ok := dp.Sink.(PlainSink); ok && plain {
		for _, t := range groups {
			s.WritePlain(dp, t.port, t.ids[:t.n])
		}
		for i := 0; i < runs.n && !runs.back; i++ {
			s.WritePlain(dp, runs.ports[i], in.Buffers[runs.start[i]:runs.end(i, in.N)])
		}
		return
	}
	putBack(in, groups)
	dp.Sink.Write(dp, in)
}

// txRuns finds the runs of packets for the same port and counts them. It
// reports whether each packet is a single buffer. If a port comes back after
// another one it stops, and leaves the counting to portGroups: asking for each
// packet whether the port is another one is what costs most then, since the
// processor cannot foresee the answer.
func (dp *Dataplane) txRuns(in *Frame, runs *portRuns) (plain bool) {
	p := dp.Pool
	port, super, bytes := uint16(0), uint8(0), uint64(0)
	for i, id := range in.Buffers[:in.N] {
		m := &p.meta[id]
		if m.OutputIf != port || i == 0 {
			if i != 0 {
				runs.bytes[runs.n-1] = bytes
			}
			port, bytes = m.OutputIf, 0
			if runs.add(port, i); runs.back {
				return false
			}
		}
		super |= m.GSOType
		bytes += p.LiveLen(id, m)
	}
	if runs.n != 0 {
		runs.bytes[runs.n-1] = bytes
	}
	for i := range runs.n {
		dp.countTxPort(runs.ports[i], uint64(runs.end(i, in.N)-int(runs.start[i])), runs.bytes[i])
	}
	return super == 0
}

// portRuns are the runs of packets for the same port in a frame.
type portRuns struct {
	n    int
	last uint16 // the port of the last run
	// back: some port has more than one run, or there are too many to tell. Then
	// portGroups is worth its time. A router of which each port has its traffic
	// from another one gives a run for each, however many.
	back  bool
	ports [16]uint16
	start [16]uint16 // where they start in the frame
	bytes [16]uint64
}

func (r *portRuns) add(port uint16, start int) {
	r.last = port
	if r.back || r.n == len(r.ports) {
		r.back = true
		return
	}
	for _, other := range r.ports[:r.n] {
		if other == port {
			r.back = true
			return
		}
	}
	r.ports[r.n], r.start[r.n] = port, uint16(start)
	r.n++
}

// end is where run i ends in a frame of n packets.
func (r *portRuns) end(i, n int) int {
	if i+1 < r.n {
		return int(r.start[i+1])
	}
	return n
}

// txGroups is what portGroups works with.
type txGroups struct {
	of     []uint16 // by port: its place in groups plus one; all zero between two frames
	groups []*txGroup
}

type txGroup struct {
	port  uint16
	super bool // some packet is a super-frame
	n     int
	bytes uint64
	ids   [MaxFrame]BufferID
}

// writeSink hands the sink a frame that has not been through the tx node.
func (dp *Dataplane) writeSink(in *Frame) {
	var runs portRuns
	for i, id := range in.Buffers[:in.N] {
		if port := dp.Pool.meta[id].OutputIf; i == 0 || port != runs.last {
			runs.add(port, i)
		}
	}
	if runs.back {
		putBack(in, dp.portGroups(in))
	}
	dp.Sink.Write(dp, in)
}

// portGroups returns the packets of a frame for each port, the ports in the
// order in which they first appear. They are good until the next call. A sink
// sends the packets that follow each other for one port together, and for
// packets that alternate between ports that would be a send for each: a call of
// the driver, a lock, or a system call, which costs several times what the rest
// of the graph does. The order of the packets for one port stays, so a flow is
// not reordered.
func (dp *Dataplane) portGroups(in *Frame) []*txGroup {
	if dp.txGroups == nil {
		dp.txGroups = new(txGroups)
	}
	g, ids, p := dp.txGroups, in.Buffers[:in.N], dp.Pool
	used := 0
	for _, id := range ids {
		m := &p.meta[id]
		port := m.OutputIf
		for int(port) >= len(g.of) {
			g.of = append(g.of, 0)
		}
		at := g.of[port]
		if at == 0 {
			if used == len(g.groups) {
				g.groups = append(g.groups, new(txGroup))
			}
			t := g.groups[used]
			t.port, t.super, t.n, t.bytes = port, false, 0, 0
			used++
			at = uint16(used)
			g.of[port] = at
		}
		t := g.groups[at-1]
		t.ids[t.n] = id
		t.n++
		t.bytes += p.LiveLen(id, m)
		t.super = t.super || m.GSOType != 0
	}
	for _, t := range g.groups[:used] {
		g.of[t.port] = 0
	}
	return g.groups[:used]
}

// putBack puts the packets back into their frame, group by group.
func putBack(in *Frame, groups []*txGroup) {
	n := 0
	for _, t := range groups {
		n += copy(in.Buffers[n:], t.ids[:t.n])
	}
}

// countTxPort adds packets to a port's transmit counters and to the totals.
func (dp *Dataplane) countTxPort(port uint16, pkts, bytes uint64) {
	if pkts != 0 {
		dp.TxPerIf[port] += pkts
		dp.TxBytesPerIf[port] += bytes
		dp.TxPackets += pkts
		dp.TxBytes += bytes
	}
}

// txWatched counts a packet and does what else tx may have to do for one. The
// packet is in the counters when a capture or the hook sees it.
func (dp *Dataplane) txWatched(id BufferID, m *PacketBuffer) {
	p := dp.Pool
	// bond egress: OutputIf still names the bond (set by ip4/ip6-rewrite for
	// routed traffic, or by a reply-same-interface path). Hash the 5-tuple to
	// one member port so TxPerIf attributes to the real member.
	if dp.hasBond && int(m.OutputIf) < len(dp.ifs.entries) {
		if bs := dp.ifs.entries[m.OutputIf].bond; bs != nil && len(bs.buckets) != 0 {
			data := p.Data(id)
			l3 := int(m.DataOff) + int(m.L3Off)
			h := uint32(0)
			if l3 < len(data) && data[l3]>>4 == 6 {
				h = flowHash6(data, l3)
			} else {
				h = flowHash4(data, l3)
			}
			m.OutputIf = bs.buckets[h%uint32(len(bs.buckets))]
		}
	}
	dp.countTxPort(m.OutputIf, 1, p.LiveLen(id, m))
	if dp.capturing { // m.OutputIf is the final egress port (post bond-select)
		dp.captureTx(m.OutputIf, p.Bytes(id, m))
	}
	if dp.TxHook != nil {
		dp.TxHook(id, m, p.Bytes(id, m))
	}
}

// dropFn: terminal node. Count per reason, free. Chain-aware: a dropped packet
// may be a GSO super-frame chain (hairpin/MTU/rewrite failure of a passed-through
// frame), so it frees the whole chain. This is the error path, not the measured
// forwarding fast path, so the extra per-buffer link read costs nothing there.
func dropFn(dp *Dataplane, n *Node, in *Frame) {
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		dp.Drops[p.meta[in.Buffers[i]].Error]++
	}
	if dp.tracing {
		dp.traceForget(in)
	}
	p.FreeChainN(in.Buffers[:in.N])
}

// Feature is a node spliced into the IPv4 input feature arc, where features
// (ACLs, NAT, policers) insert themselves between ip4-input and ip4-lookup
// without the core knowing about them. A feature's Fn classifies each packet to
// NextForward (continue along the arc) or NextDrop.
type Feature struct {
	Name string
	Fn   NodeFn
	// ExtraArcs are additional outgoing arcs beyond the standard
	// NextForward(0)/NextDrop(1) that every feature node has. Almost all
	// features leave this nil; the load balancer's `lb4` node uses it to add a
	// third arc (lbNextRewrite -> ip4-rewrite). Indexes must stay dense: the two
	// standard arcs occupy 0 and 1, so extras begin at 2.
	ExtraArcs []ArcDef
	// Off registers the node without putting it on the arc: packets pass it
	// by until SetFeature switches it on (feature_arc.go). A forwarder whose
	// features can be configured later lists all of them, the unconfigured
	// ones Off, so that configuring one never changes the graph's shape.
	Off bool
}

// MinBufSize is the least that a buffer of a graph holds. Whatever the router makes
// itself fits in it behind the headroom: ARP, neighbor discovery, and errors that quote
// a packet up to IPv6's minimum MTU, with room for the tunnel headers that such an error
// may still get. The nodes that make them rely on it and do not look.
const MinBufSize = 2048

// Config sizes a forwarder.
type Config struct {
	PoolSize int // packet buffers; default 8192
	BufSize  int // bytes per buffer; default and least MinBufSize
	Routes   int // /16 routes to install; default 64
	Outputs  int // output interfaces / adjacencies; default 4

	// Pool, when non-nil, is used instead of allocating a new pool —
	// e.g. an I/O backend's UMEM-backed external pool (zero-copy RX).
	// PoolSize/BufSize are ignored in that case.
	Pool *BufferPool

	// IPv4Features are spliced, in order, between ip4-input and ip4-lookup:
	// ip4-input -> feat[0] -> ... -> feat[n-1] -> ip4-lookup.
	IPv4Features []Feature

	// IPv4OutputFeatures are spliced, in order, on the ip4-rewrite -> tx arc
	// (post-routing, post-rewrite): ip4-rewrite -> out[0] -> ... -> tx. This
	// is where egress-direction features (egress ACLs) live, since the egress
	// interface is only known after the FIB lookup. ARP/glean/local paths out
	// of ip4-rewrite bypass these.
	IPv4OutputFeatures []Feature

	// IPv6Features / IPv6OutputFeatures are the v6 twins, spliced between
	// ip6-input and ip6-lookup, and on the ip6-rewrite -> tx arc.
	IPv6Features       []Feature
	IPv6OutputFeatures []Feature
}

// Routes: 0 means the synthetic default (64); pass -1 for an empty FIB when
// the caller installs real routes and adjacencies itself (examples/router).

func (c *Config) defaults() {
	if c.PoolSize == 0 {
		c.PoolSize = 8192
	}
	if c.BufSize < MinBufSize {
		c.BufSize = MinBufSize
	}
	if c.Routes == 0 {
		c.Routes = 64
	}
	if c.Routes < 0 {
		c.Routes = 0
	}
	if c.Outputs == 0 {
		c.Outputs = 4
	}
	if c.Routes > maxSyntheticRoutes {
		c.Routes = maxSyntheticRoutes
	}
}

// routePrefixBase places the synthetic route prefixes at 1.0.0.0/16 upward.
// They step over 127.0.0.0/8 and stop short of 223.0.0.0/8, so every one is an
// address ip4-input forwards and 223.0.0.0/16 is left unrouted for tests that
// want a guaranteed FIB miss.
const (
	routePrefixBase    = 0x0100
	maxSyntheticRoutes = 56000
	noRoutePrefix      = 0xdf00 // 223.0.0.0/16
)

// routePrefix16 is the /16 of synthetic route r.
func routePrefix16(r int) uint32 {
	p := uint32(routePrefixBase + r)
	if p >= 0x7f00 { // 127.0.0.0/8 is never forwarded
		p += 0x0100
	}
	return p
}

// RouteDst builds a destination address that hits route r (host selects the
// low bits). Shared with traffic generators so they stay in sync with
// NewForwarder's FIB layout.
func RouteDst(r int, host uint16) uint32 {
	return routePrefix16(r)<<16 | uint32(host)
}

// NoRouteDst builds a destination guaranteed to miss the FIB.
func NoRouteDst(host uint16) uint32 { return noRoutePrefix<<16 | uint32(host) }

// NewForwarder builds the complete IPv4 forwarding graph:
//
//	ethernet-input ─┬─ ip4-input ─┬─ ip4-lookup ─┬─ ip4-rewrite ─┬─ tx
//	                └─ drop       └─ drop        └─ drop         └─ drop
//
// with Routes /16 prefixes striped round-robin over Outputs adjacencies.
func NewForwarder(cfg Config) *Dataplane {
	cfg.defaults()
	pool := cfg.Pool
	if pool == nil {
		pool = NewBufferPool(cfg.PoolSize, cfg.BufSize)
	}
	if pool.Capacity() < MinBufSize {
		panic(fmt.Sprintf("NewForwarder: a pool with buffers of %d bytes; the graph needs %d", pool.Capacity(), MinBufSize))
	}
	dp := &Dataplane{
		Pool:           pool,
		TxPerIf:        make([]uint64, cfg.Outputs),
		TxBytesPerIf:   make([]uint64, cfg.Outputs),
		RxPerPort:      make([]uint64, cfg.Outputs),
		RxBytesPerPort: make([]uint64, cfg.Outputs),
	}
	if cfg.Pool == nil && envknob.Get("POOL_DEBUG") == "1" {
		// Ownership checks + poison-on-free (see poolDebug). Debug/test rigs
		// only: it makes a double-free panic at the bug instead of corrupting
		// an unrelated packet later. Never auto-enabled on a caller-supplied
		// (external/UMEM) pool: there, frames legitimately enter the graph
		// without Alloc, which the checker would misread as foreign ids.
		dp.Pool.EnableDebug()
	}
	dp.V4FibIndex(0) // default IPv4 table

	// Default logical interfaces: one untagged main interface per physical
	// port, id == port (callers add VLAN subinterfaces via AddInterface).
	for i := 0; i < cfg.Outputs; i++ {
		dp.AddInterface(uint16(i), 0)
	}

	// Adjacency 0 is reserved: FIB lookup result 0 means "no route".
	dp.Adj = make([]Adjacency, 1+cfg.Outputs)
	for i := 0; i < cfg.Outputs; i++ {
		dp.Adj[1+i] = NewAdjacency(
			[6]byte{0x02, 0x0d, 0x57, 0x00, byte(i >> 8), byte(i)},
			[6]byte{0x02, 0x05, 0xec, 0x00, byte(i >> 8), byte(i)},
			0, uint16(i))
	}
	fib := dp.v4Fibs[0]
	for r := 0; r < cfg.Routes; r++ {
		fib.Insert(routePrefix16(r)<<16, 16, uint32(1+r%cfg.Outputs))
	}

	// The ip4 input feature arc: ip4-input feeds the first feature (if any),
	// each feature feeds the next, the last feeds ip4-lookup.
	arc := make([]string, 0, len(cfg.IPv4Features)+1)
	for _, f := range cfg.IPv4Features {
		arc = append(arc, f.Name)
	}
	arc = append(arc, "ip4-lookup")

	dp.V6FibIndex(0) // default IPv6 table

	// The ip4 output feature arc: ip4-rewrite's tx path feeds the first output
	// feature (if any), each feeds the next, the last feeds tx.
	outArc := make([]string, 0, len(cfg.IPv4OutputFeatures)+1)
	for _, f := range cfg.IPv4OutputFeatures {
		outArc = append(outArc, f.Name)
	}
	outArc = append(outArc, "tx")

	// the v6 pre-lookup arc: ip6-input -> feat6[0] -> ... -> ip6-lookup
	arc6 := make([]string, 0, len(cfg.IPv6Features)+1)
	for _, f := range cfg.IPv6Features {
		arc6 = append(arc6, f.Name)
	}
	arc6 = append(arc6, "ip6-lookup")
	// the v6 output arc: ip6-rewrite -> out6[0] -> ... -> tx
	outArc6 := make([]string, 0, len(cfg.IPv6OutputFeatures)+1)
	for _, f := range cfg.IPv6OutputFeatures {
		outArc6 = append(outArc6, f.Name)
	}
	outArc6 = append(outArc6, "tx")

	dp.hasFeatures = len(cfg.IPv4Features) > 0 || len(cfg.IPv4OutputFeatures) > 0 ||
		len(cfg.IPv6Features) > 0 || len(cfg.IPv6OutputFeatures) > 0
	dp.l2fib = newL2Fib()
	dp.EthernetInput = dp.AddNode("ethernet-input", ethInputFn,
		Arc(EthNextIP4, "ip4-input"), Arc(EthNextDrop, "drop"),
		Arc(EthNextArp, "arp-input"), Arc(EthNextIP6, "ip6-input"),
		Arc(EthNextL2, "l2-input"), Arc(EthNextMpls, "mpls-input"))
	dp.ip4InputNode = dp.AddNode("ip4-input", ip4InputFn,
		Arc(NextForward, arc[0]), Arc(NextDrop, "drop"))
	for i, f := range cfg.IPv4Features {
		dp.AddNode(f.Name, f.Fn,
			append([]ArcDef{Arc(NextForward, arc[i+1]), Arc(NextDrop, "drop")}, f.ExtraArcs...)...)
	}
	dp.ip4LookupNode = dp.AddNode("ip4-lookup", ip4LookupFn,
		Arc(NextForward, "ip4-rewrite"), Arc(NextDrop, "drop"),
		Arc(lookupNextMpls, "mpls-imposition")) // labelled route: push the stack
	dp.ip4RewriteNode = dp.AddNode("ip4-rewrite", ip4RewriteFn,
		Arc(RewriteNextTx, outArc[0]), Arc(RewriteNextDrop, "drop"),
		Arc(RewriteNextArp, "ip4-arp"), Arc(RewriteNextLocal, "ip4-local"),
		Arc(RewriteNextBvi, "bvi-output"),
		Arc(RewriteNextEncap, "ip4-lookup"),          // MIDCHAIN (B2): re-lookup the outer dst
		Arc(RewriteNextLoop, "loopback-output"),      // re-inject on the peer (DESIGN-LOOPBACK)
		Arc(RewriteNextEncap6, "ip6-lookup"),         // MIDCHAIN: GRE-over-IPv6 outer re-lookup
		Arc(RewriteNextEncap6Stacked, "ip6-rewrite")) // MIDCHAIN v6, stacked: skip the underlay lookup
	for i, f := range cfg.IPv4OutputFeatures {
		dp.AddNode(f.Name, f.Fn,
			append([]ArcDef{Arc(NextForward, outArc[i+1]), Arc(NextDrop, "drop")}, f.ExtraArcs...)...)
	}
	dp.arpInputNode = dp.AddNode("arp-input", arpInputFn,
		Arc(NextForward, "tx"), Arc(NextDrop, "drop"),
		Arc(localNextBvi, "bvi-local-output"))
	dp.AddNode("ip4-arp", ip4ArpFn)
	dp.AddNode("ip4-local", ip4LocalFn,
		Arc(NextForward, "tx"), Arc(NextDrop, "drop"),
		Arc(localNextBvi, "bvi-local-output"),
		Arc(localNextVXLAN, "vxlan-input"),    // UDP:4789 arrivals decapsulate (B3)
		Arc(localNextGRE, "gre-input"),        // proto-47 arrivals decapsulate (GRE)
		Arc(localNextGREReply, "ip4-rewrite")) // echo reply to a ping that came through a GRE tunnel
	dp.AddNode("ip6-local", ip6LocalFn,
		Arc(NextForward, "tx"), Arc(NextDrop, "drop"),
		Arc(localNext6GRE, "gre6-input"),       // proto-47 (GRE over IPv6) arrivals decapsulate
		Arc(localNext6Bvi, "bvi-local-output"), // ICMPv6 echo reply from a BVI bridges into its domain
		Arc(localNext6GREReply, "ip6-rewrite")) // echo reply to a ping that came through a GRE tunnel

	// IPv6 chain, same shape as IPv4.
	dp.ip6InputNode = dp.AddNode("ip6-input", ip6InputFn,
		Arc(Ip6NextLookup, arc6[0]), Arc(Ip6NextDrop, "drop"),
		Arc(Ip6NextNd, "nd-input"))
	for i, f := range cfg.IPv6Features {
		dp.AddNode(f.Name, f.Fn,
			append([]ArcDef{Arc(NextForward, arc6[i+1]), Arc(NextDrop, "drop")}, f.ExtraArcs...)...)
	}
	dp.ip6LookupNode = dp.AddNode("ip6-lookup", ip6LookupFn,
		Arc(NextForward, "ip6-rewrite"), Arc(NextDrop, "drop"),
		Arc(lookupNextMpls, "mpls-imposition")) // labelled route: push the stack
	dp.ip6RewriteNode = dp.AddNode("ip6-rewrite", ip6RewriteFn,
		Arc(RewriteNextTx, outArc6[0]), Arc(RewriteNextDrop, "drop"),
		Arc(RewriteNextArp, "ip6-nd"), Arc(RewriteNextLocal, "ip6-local"),
		Arc(Rewrite6NextEncap, "ip4-lookup"),          // MIDCHAIN: v6-in-v4 GRE re-lookup
		Arc(Rewrite6NextLoop, "loopback-output"),      // loopback egress (DESIGN-LOOPBACK)
		Arc(Rewrite6NextEncap6, "ip6-lookup"),         // MIDCHAIN: v6-in-v6 GRE re-lookup
		Arc(Rewrite6NextEncap6Stacked, "ip6-rewrite"), // MIDCHAIN v6 stacked: skip the underlay lookup
		Arc(Rewrite6NextBvi, "bvi-output"))            // egress is a BVI: bridge into its domain
	for i, f := range cfg.IPv6OutputFeatures {
		dp.AddNode(f.Name, f.Fn,
			append([]ArcDef{Arc(NextForward, outArc6[i+1]), Arc(NextDrop, "drop")}, f.ExtraArcs...)...)
	}
	dp.AddNode("nd-input", ndInputFn,
		Arc(NextForward, "tx"), Arc(NextDrop, "drop"),
		Arc(localNextBvi, "bvi-local-output"))
	dp.AddNode("ip6-nd", ip6NdFn)

	// L2 bridging chain (l2.go). The IP4/IP6/Arp arcs are the BVI diversion
	// (bvi.go): l2-input reclassifies a frame addressed to the domain's BVI
	// onto the L3 side.
	dp.AddNode("l2-input", l2InputFn,
		Arc(L2NextOutput, "l2-output"), Arc(L2NextFlood, "l2-flood"),
		Arc(L2NextDrop, "drop"), Arc(L2NextIP4, "ip4-input"),
		Arc(L2NextIP6, "ip6-input"), Arc(L2NextArp, "arp-input"))
	dp.l2FloodNode = dp.AddNode("l2-flood", l2FloodFn,
		Arc(NextForward, "l2-output"), Arc(NextDrop, "drop"))
	dp.l2OutputNode = dp.AddNode("l2-output", l2OutputFn,
		Arc(NextForward, "tx"), Arc(NextDrop, "drop"),
		Arc(L2OutNextEncap, "ip4-lookup")) // VXLAN egress: re-lookup the remote VTEP
	dp.AddNode("vxlan-input", vxlanInputFn, Arc(NextForward, "l2-input"), Arc(NextDrop, "drop"))
	dp.AddNode("gre-input", greInputFn,
		Arc(greInNextIP4, "ip4-input"), Arc(greInNextDrop, "drop"), Arc(greInNextIP6, "ip6-input"))
	dp.AddNode("gre6-input", gre6InputFn, // GRE over IPv6 decap (gre6.go)
		Arc(greInNextIP4, "ip4-input"), Arc(greInNextDrop, "drop"), Arc(greInNextIP6, "ip6-input"))
	dp.AddNode("loopback-output", loopbackOutputFn) // terminal: re-injects at ethernet-input

	// MPLS chain (mpls.go). Always registered (the per-interface classifier
	// gate keeps traffic out until configured), so live-enabling MPLS never
	// needs a graph rebuild. mpls-input's self-arc is the non-BoS
	// explicit-null pop (look up the next label of the same packet).
	dp.mplsInputNode = dp.AddNode("mpls-input", mplsInputFn,
		Arc(MplsNextDrop, "drop"), Arc(MplsNextRewrite, "mpls-rewrite"),
		Arc(MplsNextIP4, "ip4-rewrite"), Arc(MplsNextIP6, "ip6-rewrite"),
		Arc(MplsNextLookup, "mpls-input"),
		Arc(MplsNextImpose, "mpls-imposition"))
	dp.mplsRewriteNode = dp.AddNode("mpls-rewrite", mplsRewriteFn,
		Arc(MplsRwNextOutput, "mpls-output"), Arc(MplsRwNextDrop, "drop"),
		Arc(MplsRwNextIP4, "ip4-rewrite"), Arc(MplsRwNextIP6, "ip6-rewrite"),
		Arc(MplsRwNextTx, "tx"))
	dp.mplsImposeNode = dp.AddNode("mpls-imposition", mplsImposeFn,
		Arc(NextForward, "mpls-output"), Arc(NextDrop, "drop"),
		Arc(mplsImposeNextTx, "tx"))
	dp.mplsOutputNode = dp.AddNode("mpls-output", mplsOutputFn)
	// bvi-output (bvi.go): bridge a BVI-sourced frame into its domain.
	dp.bviOutputNode = dp.AddNode("bvi-output", bviOutputFn,
		Arc(L2NextOutput, "l2-output"), Arc(L2NextFlood, "l2-flood"),
		Arc(L2NextDrop, "drop"))
	// bvi-local-output: the same for what the router itself sends from a BVI
	// (ARP, neighbor discovery, ICMP), which no egress filter is applied to,
	// as on a routed port, where such a packet goes straight to tx.
	dp.bviLocalNode = dp.AddNode("bvi-local-output", bviLocalOutputFn,
		Arc(L2NextOutput, "l2-output"), Arc(L2NextFlood, "l2-flood"),
		Arc(L2NextDrop, "drop"))

	dp.txNode = dp.AddNode("tx", txFn)
	dp.dropNode = dp.AddNode("drop", dropFn)
	// ip4-local-lookup / ip6-local-lookup (localtable.go): the lookup of a
	// packet the router originated for a table it names. Their arcs are the
	// ordinary lookup's. Nothing depends on a node's id (arcs and entry
	// points are resolved by name); it only orders the per-node statistics,
	// where these two come after the nodes that were there before them.
	dp.ip4LocalLookupNode = dp.AddNode("ip4-local-lookup", ip4LocalLookupFn,
		Arc(NextForward, "ip4-rewrite"), Arc(NextDrop, "drop"),
		Arc(lookupNextMpls, "mpls-imposition"))
	dp.ip6LocalLookupNode = dp.AddNode("ip6-local-lookup", ip6LocalLookupFn,
		Arc(NextForward, "ip6-rewrite"), Arc(NextDrop, "drop"),
		Arc(lookupNextMpls, "mpls-imposition"))
	dp.Build()
	// Build linked every registered feature into its arc by name; this takes
	// the ones that start Off back out (feature_arc.go).
	dp.initFeatureArc(arcIP4Input, dp.ip4InputNode, NextForward, "ip4-lookup", cfg.IPv4Features)
	dp.initFeatureArc(arcIP4Output, dp.ip4RewriteNode, RewriteNextTx, "tx", cfg.IPv4OutputFeatures)
	dp.initFeatureArc(arcIP6Input, dp.ip6InputNode, Ip6NextLookup, "ip6-lookup", cfg.IPv6Features)
	dp.initFeatureArc(arcIP6Output, dp.ip6RewriteNode, RewriteNextTx, "tx", cfg.IPv6OutputFeatures)
	return dp
}
