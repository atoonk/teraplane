package dataplane

import "encoding/binary"

// A packet the router originates is looked up in the table of the interface
// that owns its source address (InjectLocal). That is the wrong table for one
// kind of packet: a BGP neighbor configured in one table and addressed from a
// `local-address` of another. The neighbor is reachable in ITS table only, and
// the source address's table would send the packet to its own default gateway.
//
// InjectLocalInTable names the table for such a packet, and two nodes of
// their own look it up there: ip4-local-lookup and ip6-local-lookup. The
// transit lookup nodes are not involved and know nothing of this.
//
// Only the table crosses from the sender to the graph, as its FibID in
// PacketBuffer.NextHop: an identity a runner never gives to another table.
// Nothing that a route or interface command can retire travels with the
// packet -- no adjacency index, no interface, no FIB index or pointer --
// because the worker runs the commands queued in its mailbox between the
// injection and the dispatch of the frame, and whatever was resolved at
// injection could be another route's by then. The node translates the FibID
// and looks the destination up in the same pass that rewrites the packet,
// then hands it to the next node the ordinary lookup would: rewrite, MPLS
// imposition, drop.
//
// The field means a table only between the injection and this node, which is
// the first to see the packet: the node clears it before it resolves
// anything, and leaves in it what ip4-lookup leaves (the adjacency, or the
// label object), or zero with m.Error set. Table 0 is main, a valid table,
// so there is no "none" value: the node the packet is sent to is what says
// the field holds a table.
//
// The packet's input interface stays the owner of its source address, as for
// every other injected packet: that is what a flow record, an output ACL and
// NAT see.
//
// What these nodes leave out of ip4-lookup / ip6-lookup: the staged
// whole-frame walk (a handful of packets per second come this way), and the
// forwarding-policy member pre-selection, which is an ingress decision and
// reads the same field.

// InjectLocalInTable is InjectLocal for a packet whose routing table the
// caller names. It reports whether the packet entered the graph; false is a
// drop before lookup, counted under Drops. A table that does not exist when
// the packet is dispatched is a no-route drop there.
func (dp *Dataplane) InjectLocalInTable(ip []byte, table FibID) bool {
	return dp.injectLocal(ip, localInTable, 0, table)
}

// ip4LocalLookupFn is ip4-lookup for packets that name their table.
func ip4LocalLookupFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		table := FibID(m.NextHop)
		m.NextHop = 0
		// Translated here, not at injection, and never created: a table that
		// is not there has no routes.
		idx, ok := dp.v4FibByID[table]
		if !ok {
			m.Error = ErrNoRoute
			nexts[i] = NextDrop
			continue
		}
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
		adj := dp.v4Fibs[idx].Lookup(dst)
		for d := 0; fwdKind(adj) == fwdNextTable && d < nextTableMaxDepth; d++ {
			adj = dp.v4Fibs[fwdNextTableTarget(adj)].Lookup(dst)
		}
		nexts[i] = dp.localLookupVerdict(m, adj, data, l3, false)
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// ip6LocalLookupFn is ip6-lookup for packets that name their table, with its
// scope rules: no multicast destination is routed, and a link-local source
// or destination is delivered to the router itself or not at all, judged
// against the packet's input interface (the owner of its source address).
// IPv6 has no next-table routes, so there is no leak to follow here as the
// IPv4 node does.
func ip6LocalLookupFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		table := FibID(m.NextHop)
		m.NextHop = 0
		idx, ok := dp.v6FibByID[table]
		if !ok {
			m.Error = ErrNoRoute
			nexts[i] = NextDrop
			continue
		}
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		dst := (*IP6)(data[l3+24 : l3+40])
		adj := dp.v6Fibs[idx].Lookup(dst)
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
		nexts[i] = dp.localLookupVerdict(m, adj, data, l3, true)
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// localLookupVerdict turns a table's answer into the packet's next node, as
// the tail of ip4-lookup / ip6-lookup does: a discard route and a miss are
// drops, a load-balance picks its member by the packet's flow hash, a
// labelled route goes to MPLS imposition, and every adjacency (resolved or
// not, local, tunnel, BVI, loopback) goes to the rewrite node.
func (dp *Dataplane) localLookupVerdict(m *PacketBuffer, adj uint32, data []byte, l3 int, v6 bool) uint8 {
	if fwdKind(adj) == fwdDrop {
		m.Error = ErrDiscardRoute
		return NextDrop
	}
	if fwdIsObj(adj) {
		var h uint32
		if v6 {
			h = flowHash6(data, l3)
		} else {
			h = flowHash4(data, l3)
		}
		adj = dp.resolveFwd(adj, h)
		if fwdKind(adj) == fwdMplsLabel {
			m.NextHop = adj
			return lookupNextMpls
		}
	}
	if adj == 0 {
		m.Error = ErrNoRoute
		return NextDrop
	}
	m.NextHop = adj
	return NextForward
}
