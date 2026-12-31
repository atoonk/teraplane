package dataplane

import (
	"encoding/binary"
	"slices"
)

// The IPv4 forwarding nodes as they were at f860b95, before their loops were
// made shorter: the reference TestNodesMatchReference compares the nodes with.
// They are copies on purpose. A change to what a node does (not to how fast it
// does it) has to be made here as well, which is the moment to ask whether it
// was meant. The helpers they call are the current ones, but for validateIPv4.

// useReferenceNodes puts the reference in the graph's place.
func (dp *Dataplane) useReferenceNodes() {
	dp.Nodes[dp.EthernetInput].Fn = refEthInputFn
	dp.Nodes[dp.ip4InputNode].Fn = refIP4InputFn
	dp.Nodes[dp.ip4LookupNode].Fn = refIP4LookupFn
	dp.Nodes[dp.ip4RewriteNode].Fn = refIP4RewriteFn
	dp.Nodes[dp.txNode].Fn = refTxFn
}

func refEthInputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	rx := dp.RxPerIf
	rxb := dp.RxBytesPerIf
	hasBond := dp.hasBond
	hasVRRP := dp.hasVRRP
	hasDHCP := dp.hasDHCP
	rxp := dp.RxPerPort
	rxpb := dp.RxBytesPerPort
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		d := p.Bytes(id, m)
		if dp.capturing { // m.InputIf is still the physical ingress port here
			dp.captureRx(m.InputIf, d)
		}
		var port uint16
		if hasBond { // capture the ingress port before classify rewrites it (bonds only)
			port = m.InputIf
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
	}
	dp.refEnqueueByNext(n, in, &nexts)
}

func refIP4InputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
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
		if refValidateIPv4(m, data) {
			nexts[i] = NextForward
		} else {
			nexts[i] = NextDrop
		}
	}
	dp.refEnqueueByNext(n, in, &nexts)
}

func refIP4LookupFn(dp *Dataplane, n *Node, in *Frame) {
	// Adaptive: a large table (DRAM-resident trie) forwards measurably faster
	// through the staged whole-frame walk — one predictable branch per frame
	// selects it (fib_staged.go; docs/RESULTS-SIMD-BATCH.md for the data).
	if dp.lookupUseStaged() {
		ip4LookupStagedFn(dp, n, in)
		return
	}
	var nexts [MaxFrame]uint8
	p := dp.Pool
	fibs, binding := dp.v4Fibs, dp.ifV4Fib
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
		adj := fibs[binding[m.InputIf]].Lookup(dst)
		// next-table leak: re-resolve the destination in the target VRF (bounded
		// against cycles). One extra FIB lookup per hop, no recirculation.
		for d := 0; fwdKind(adj) == fwdNextTable && d < nextTableMaxDepth; d++ {
			adj = fibs[fwdNextTableTarget(adj)].Lookup(dst)
		}
		// Intent-Based Forwarding: a member chosen by the ingress policy
		// (forwarding.go) replaces a non-local lookup result. One predictable
		// compare when the feature is not configured.
		if m.NextHop >= fwdMemberSelMin {
			adj = dp.fwdOverride(m, adj, false)
		}
		if fwdKind(adj) == fwdDrop { // discard (blackhole) route: intentional drop
			m.Error = ErrDiscardRoute
			nexts[i] = NextDrop
			continue
		}
		if fwdIsObj(adj) { // rare: ECMP/other object — flat single-path skips this
			adj = dp.resolveFwd(adj, flowHash4(data, l3))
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
	dp.refEnqueueByNext(n, in, &nexts)
}

func refIP4RewriteFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	adjs := dp.Adj
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		adj := &adjs[m.NextHop]
		if adj.L2Len == 0 {
			if adj.Kind == AdjLocal { // addressed to us: ICMP echo / punt seat
				nexts[i] = RewriteNextLocal
			} else if b := p.Data(id); b[int(m.DataOff)+int(m.L3Off)+8] <= 1 {
				// TTL expiry precedes resolution (RFC 1812): an expiring packet
				// draws Time Exceeded even when the next hop is unresolved —
				// traceroute must see this hop whether or not ARP has settled.
				m.Error = ErrTTLExpired
				dp.icmpTimeExceeded4(id, m)
				nexts[i] = RewriteNextDrop
			} else { // incomplete: resolve via ARP
				nexts[i] = RewriteNextArp
			}
			continue
		}
		// tcp-mss: before the tunnel arm, so a GRE egress is clamped too, and
		// not for a TTL that ends here (the arms below drop that one, and it
		// is quoted as it came; rewriteIPv4 clamps after its own TTL test).
		if dp.hasTCPMSS && dp.tcpMSSAsks(dp.Pool.rxIf(id, m), adj.IfID) {
			if b, l3 := p.Data(id), int(m.DataOff)+int(m.L3Off); b[l3+8] > 1 {
				dp.clampTCPMSS4(id, m, b, l3, adj.tcpMSSOut(dp.Pool.rxIf(id, m)))
			}
		}
		if adj.Midchain { // MIDCHAIN (B2/GRE): encapsulate, then re-lookup the outer dst
			// Tunnel MTU: an inner packet larger than the tunnel's effective MTU
			// (underlay - encap overhead) can't be encapsulated -> drop + ICMP Frag
			// Needed to the INNER sender. Guarded on IfID != 0 so a bare B2 ipip
			// adjacency (no tunnel interface) keeps its outer-only MTU behavior —
			// except for a super-frame, which must take the gate either way: encap
			// would otherwise rewrite the head in place and leave the chain's GSO
			// descriptor pointing at the wrong bytes.
			if (adj.IfID != 0 || m.GSOType != 0) && dp.egressMTUConsumed4(id, m, adj.IfID, p.Bytes(id, m)) {
				nexts[i] = RewriteNextDrop
				continue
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
						nexts[i] = RewriteNextEncap6Stacked
					} else {
						nexts[i] = RewriteNextEncap6
					}
				} else {
					// The tunnel is a routing hop for the inner packet; an expired
					// inner TTL must return Time Exceeded like any other hop (RFC 1812),
					// not drop silently. The encap checks TTL before touching the buffer,
					// so the inner packet is still intact to quote.
					if m.Error == ErrTTLExpired {
						dp.icmpTimeExceeded4(id, m)
					}
					nexts[i] = RewriteNextDrop
				}
				continue
			}
			if dp.encapMidchain4(m, p.Data(id)) {
				if dp.flowAsks(id) {
					dp.flowPassed(id, p.Data(id), l3, inIf)
				}
				nexts[i] = RewriteNextEncap
			} else {
				if m.Error == ErrTTLExpired {
					dp.icmpTimeExceeded4(id, m)
				}
				nexts[i] = RewriteNextDrop
			}
			continue
		}
		// Full backing buffer (not the trimmed view): the L2 rewrite is written
		// backwards from the IP header into headroom, and it is the only buffer
		// slice this packet needs — the MTU check reads its total-length field
		// from the same slice.
		buf := p.Data(id)
		l3 := int(m.DataOff) + int(m.L3Off)
		ttl := buf[l3+8]
		if ttl <= 1 { // TTL expiry takes precedence over MTU (RFC 1812): Time Exceeded
			m.Error = ErrTTLExpired
			dp.icmpTimeExceeded4(id, m)
			nexts[i] = RewriteNextDrop
			continue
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
		if m.GSOType != 0 && !dp.gsoPassFits(id, m, adj.IfID) {
			if dp.gsoSegmentTo(id, m, dp.ifMTU(adj.IfID), dp.ip4RewriteNode) {
				m.Error = ErrGSOSegmented
			}
			nexts[i] = RewriteNextDrop
			continue
		}
		// egress MTU (read live: MTU changes at runtime). Too big -> drop + ICMP
		// Frag Needed (DF set) or silent ErrFragNotImpl (DF clear), before the
		// rewrite so the ICMP return path still sees the arrival L2 source.
		if mtu := dp.ifMTU(adj.IfID); m.GSOType == 0 && int(binary.BigEndian.Uint16(buf[l3+2:l3+4])) > int(mtu) {
			if buf[l3+6]&ipv4FlagDF != 0 {
				m.Error = ErrMTUExceeded
				dp.icmpFragNeeded4(id, m, mtu)
			} else if !dp.vxlanTooBig(id, m, mtu) {
				m.Error = ErrFragNotImpl
			}
			nexts[i] = RewriteNextDrop
			continue
		}
		// TTL-- with the RFC 1624 incremental checksum update (the TTL word
		// dropped by 0x0100, so the one's-complement sum rises by 0x0100).
		// A router-originated packet keeps the TTL it was given (BFD: 255).
		if !p.IsLocal(id) {
			buf[l3+8] = ttl - 1
			c := uint32(binary.BigEndian.Uint16(buf[l3+10:l3+12])) + 0x0100
			if c >= 0xffff {
				c++ // end-around carry; uint16 truncation completes the fold
			}
			binary.BigEndian.PutUint16(buf[l3+10:l3+12], uint16(c))
		}
		// prepend the pre-formed egress L2 header (into headroom).
		rw := adj.rw()
		l2len := len(rw)
		newOff := l3 - l2len
		copy(buf[newOff:l3], rw)
		dp.shiftGSOForL2(id, m, int(m.L3Off), l2len)
		m.Length = m.Length - m.L3Off + uint16(l2len)
		m.DataOff = uint16(newOff)
		m.L3Off = uint16(l2len)
		m.OutputIf = adj.Port
		if nexts[i] = adj.rwArc; adj.rwArc == RewriteNextBvi {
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
	dp.refEnqueueByNext(n, in, &nexts)
}

func refTxFn(dp *Dataplane, n *Node, in *Frame) {
	p := dp.Pool
	bytes := uint64(0)
	if len(dp.lacpTx) != 0 { // some bond runs LACP (lacp.go)
		dp.lacpTxFilter(in)
	}
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		// bond egress: OutputIf still names the bond (set by ip4/ip6-rewrite for
		// routed traffic, or by a reply-same-interface path). Hash the 5-tuple to
		// one member port so TxPerIf attributes to the real member. hasBond-gated,
		// so a topology with no bonds pays nothing.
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
		ln := p.LiveLen(id, m)
		bytes += ln
		dp.TxPerIf[m.OutputIf]++
		dp.TxBytesPerIf[m.OutputIf] += ln
		if dp.capturing { // m.OutputIf is the final egress port (post bond-select)
			dp.captureTx(m.OutputIf, p.Bytes(id, m))
		}
		if dp.TxHook != nil {
			dp.TxHook(id, m, p.Bytes(id, m))
		}
	}
	dp.TxPackets += uint64(in.N)
	dp.TxBytes += bytes
	if dp.tracing {
		dp.traceForget(in)
	}
	if dp.Sink != nil {
		// The packets for a port together, the port of the first packet first.
		first := map[uint16]int{}
		for i, id := range in.Buffers[:in.N] {
			if _, ok := first[p.meta[id].OutputIf]; !ok {
				first[p.meta[id].OutputIf] = i
			}
		}
		slices.SortStableFunc(in.Buffers[:in.N], func(a, b BufferID) int {
			return first[p.meta[a].OutputIf] - first[p.meta[b].OutputIf]
		})
		dp.Sink.Write(dp, in)
		return
	}
	p.FreeChainN(in.Buffers[:in.N]) // Sink-less (tests/benchmarks): chains free their tails
}

func refValidateIPv4(m *PacketBuffer, data []byte) bool {
	l3 := int(m.L3Off)
	if len(data) < l3+IPv4HeaderLen {
		m.Error = ErrBadLength
		return false
	}
	h := data[l3 : l3+IPv4HeaderLen : l3+IPv4HeaderLen]
	if h[0] != 0x45 { // not the plain 20-byte header: options, or not IPv4 at all
		return validateIPv4Options(m, data)
	}
	totalLen := int(binary.BigEndian.Uint16(h[2:4]))
	// A GSO super-frame's payload spans the chain tails, so its IP total length
	// legitimately exceeds this head buffer; the kernel already validated it and
	// the graph only ever touches headers, which live in the head. Keep the lower
	// bound (a header shorter than IPv4HeaderLen is always malformed).
	if totalLen < IPv4HeaderLen || (m.GSOType == 0 && totalLen > len(data)-l3) {
		m.Error = ErrBadLength
		return false
	}
	if h[8] == 0 { // TTL already expired
		m.Error = ErrTTLExpired
		return false
	}
	if !ChecksumValid(h) {
		m.Error = ErrBadChecksum
		return false
	}
	// Addresses that are never forwarded. One compare per address covers the
	// first octets 0 and 224-255 (o-1 wraps 0 to 255); 127 is the other.
	if s, d := h[12], h[16]; s-1 >= 223 || d-1 >= 223 || s == 127 || d == 127 {
		if e := martianIPv4(h); e != ErrNone {
			m.Error = e
			return false
		}
	}
	return true
}

// refEnqueueByNext makes a list for each arc, one packet at a time. The segments of
// a super-frame go through the node by themselves, and what comes of them into the
// lists right behind it.
func (dp *Dataplane) refEnqueueByNext(n *Node, in *Frame, nexts *[MaxFrame]uint8) {
	lists := refLists[dp]
	outermost := lists == nil
	if outermost {
		lists = &refArcs{of: map[uint8][]BufferID{}}
	}
	cut := map[BufferID]gsoSplit{}
	for _, s := range dp.splits {
		cut[s.head] = s
	}
	dp.splits = nil
	for i, id := range in.Buffers[:in.N] {
		arc := nexts[i]
		if lists.of[arc] == nil {
			lists.order = append(lists.order, arc)
		}
		lists.of[arc] = append(lists.of[arc], id)
		if s, ok := cut[id]; ok {
			refLists[dp] = lists
			dp.countNode(n, s.segs)
			n.Fn(dp, n, s.segs)
			if outermost {
				delete(refLists, dp)
			}
		}
	}
	if !outermost {
		return
	}
	var full, last []pendingFrame
	for _, arc := range lists.order {
		for ids := range slices.Chunk(lists.of[arc], MaxFrame) {
			f := dp.GetFrame()
			f.N = copy(f.Buffers[:], ids)
			if len(ids) == MaxFrame && &ids[len(ids)-1] != &lists.of[arc][len(lists.of[arc])-1] {
				full = append(full, pendingFrame{n.next[arc], f})
			} else {
				last = append(last, pendingFrame{n.next[arc], f})
			}
		}
	}
	for _, p := range append(full, last...) {
		dp.SendFrame(p.node, p.frame)
	}
}

type refArcs struct {
	of    map[uint8][]BufferID
	order []uint8
}

var refLists = map[*Dataplane]*refArcs{} // of the node that runs inside itself
