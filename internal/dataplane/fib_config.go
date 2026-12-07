package dataplane

// Table registry and route configuration. External FibIDs resolve to dense
// internal indexes here, once, at configuration time; the hot path only
// ever sees indexes (dp.ifV4Fib[m.InputIf] -> dp.v4Fibs[idx]).

// V4FibIndex returns the internal index for a table ID, creating the
// instance on first use. Index 0 is always the default table (FibID 0).
func (dp *Dataplane) V4FibIndex(id FibID) uint16 {
	if dp.v4FibByID == nil {
		dp.v4FibByID = map[FibID]uint16{}
	}
	if len(dp.v4Fibs) == 0 { // default table always exists at index 0
		dp.v4Fibs = append(dp.v4Fibs, newV4Fib(0))
		dp.v4FibByID[0] = 0
	}
	if idx, ok := dp.v4FibByID[id]; ok {
		return idx
	}
	idx := uint16(len(dp.v4Fibs))
	dp.v4Fibs = append(dp.v4Fibs, newV4Fib(id))
	dp.v4FibByID[id] = idx
	return idx
}

// BindInterfaceV4Fib attaches a logical interface to an IPv4 table.
// Interfaces are in the default table unless bound explicitly.
func (dp *Dataplane) BindInterfaceV4Fib(ifID uint16, id FibID) {
	idx := dp.V4FibIndex(id)
	for int(ifID) >= len(dp.ifV4Fib) {
		dp.ifV4Fib = append(dp.ifV4Fib, 0)
	}
	dp.ifV4Fib[ifID] = idx
	dp.rebindVXLANUnderlays()
}

// v4FibForIf is the hot-path binding: dense array, one load.
func (dp *Dataplane) v4FibForIf(ifID uint16) *V4Fib {
	if int(ifID) < len(dp.ifV4Fib) {
		return dp.v4Fibs[dp.ifV4Fib[ifID]]
	}
	return dp.v4Fibs[0]
}

// v4FibIdx returns an interface's dense IPv4 table index (0 = default). Used to
// compare two interfaces' tables cheaply (e.g. NAT return-VRF steering).
func (dp *Dataplane) v4FibIdx(ifID uint16) uint16 {
	return dp.V4FibOfIf(ifID)
}

// ifFib returns the table an interface is bound to (config-side helper).
func (dp *Dataplane) ifFib(ifID uint16) *V4Fib {
	dp.V4FibIndex(0) // ensure default exists
	return dp.v4FibForIf(ifID)
}

// AddRouteV4 installs prefix/plen -> next-hop IP reached through ifID, in
// the table the interface is bound to. The next hop resolves via the
// neighbor subsystem (ARP); the route shares an adjacency with other
// routes via the same next hop. Replaces any existing route for the exact
// prefix.
func (dp *Dataplane) AddRouteV4(prefix uint32, plen uint8, nexthop uint32, ifID uint16) {
	adj := dp.adjacencyForNexthop(nexthop, ifID)
	dp.fibInsert4(dp.ifFib(ifID), prefix, plen, adj)
}

// AddConnectedV4 installs a connected route: prefix/plen is on-link at
// ifID. Destinations inside it resolve host-by-host via a GLEAN adjacency
// (ip4-arp ARPs for the destination itself and installs a /32 host route).
//
// A host address (/32) has no connected prefix: the prefix would be the address
// itself, whose slot holds the local route. A glean installed there replaced
// it, and the router then sent ARP requests for its own address in place of
// answering.
func (dp *Dataplane) AddConnectedV4(prefix uint32, plen uint8, ifID uint16) {
	if plen >= 32 {
		return
	}
	e := dp.ifs.entries[ifID]
	adj := Adjacency{Kind: AdjGlean, Port: e.port, IfID: ifID} // incomplete forever
	dp.fibInsert4(dp.ifFib(ifID), prefix, plen, dp.allocAdj(adj))
}

// DeleteHostRouteV4 withdraws the /32 that AddRouteV4(ip, 32, ip, ifID)
// installed: the route to a host through the host itself on ifID, which is how
// a pod's port reaches its pod. It deletes that route and no other. When the
// slot has changed hands since (the address moved to another port, or a routed
// /32 for it arrived), the route there belongs to somebody else and stays.
//
// There is no delete by prefix alone on this type. The one the pod port used
// removed whatever the slot held.
func (dp *Dataplane) DeleteHostRouteV4(ip uint32, ifID uint16) {
	dp.fibDeleteOwned4(dp.ifFib(ifID), ip, 32, func(adj uint32) bool {
		if fwdIsObj(adj) || int(adj) >= len(dp.Adj) {
			return false
		}
		a := &dp.Adj[adj]
		return a.Kind == AdjNexthop && !a.Mpls && a.IfID == ifID && a.NextHopIP == ip
	})
}

// AddRouteV4NextTable installs a route-leak in srcFib: destinations matching
// prefix/plen are re-resolved in targetFib (a VRF route leak, like Junos
// next-table). No adjacency, no recirculation, no extra hop.
func (dp *Dataplane) AddRouteV4NextTable(srcFib, targetFib FibID, prefix uint32, plen uint8) {
	tgtIdx := dp.V4FibIndex(targetFib)
	src := dp.v4Fibs[dp.V4FibIndex(srcFib)]
	dp.fibInsert4(src, prefix, plen, fwdMake(fwdNextTable, uint32(tgtIdx)))
}

// A leak has no remover of its own: it is a RIB route, and the RIB withdraws
// it like any other (DeleteRouteV4ByFib).

// AddRouteViaTunnelIn4 installs prefix/plen in table fib so that what it
// matches is sent into the tunnel interface ifID: a GRE tunnel (its midchain
// adjacency, which prepends the outer header) or a userspace tunnel (WireGuard;
// the adjacency only names the interface, the terminator picks the peer). It
// is the install of a rib.KindTunnel route. The table is the one the route was
// written in, which need not be the table the tunnel interface is bound to.
// The adjacency is shared by every route into the tunnel and counted per
// route (fibInsert4).
//
// It reports false, and installs nothing, when ifID is not a tunnel on this
// dataplane: an interface that was removed (the id is a tombstone) or never
// was one. The caller decides what that means; indexing the tunnel's state
// regardless is how AddRouteViaGRE4 crashes a worker on a stale id.
//
// There is no remover: the route is the RIB's, and the RIB withdraws it like
// any other (DeleteRouteV4ByFib).
func (dp *Dataplane) AddRouteViaTunnelIn4(fib FibID, prefix uint32, plen uint8, ifID uint16) bool {
	adj, _ := dp.fwdTunnelAdjs(ifID)
	if adj == 0 {
		return false
	}
	dp.fibInsert4(dp.v4Fibs[dp.V4FibIndex(fib)], prefix, plen, adj)
	return true
}

// AddRouteViaTunnelIn6 is the IPv6 twin.
func (dp *Dataplane) AddRouteViaTunnelIn6(fib FibID, prefix IP6, plen uint8, ifID uint16) bool {
	_, adj := dp.fwdTunnelAdjs(ifID)
	if adj == 0 {
		return false
	}
	dp.fibInsert6(dp.v6Fibs[dp.V6FibIndex(fib)], prefix, plen, adj)
	return true
}

// AddRouteV4Discard installs a discard (blackhole) route: destinations
// matching prefix/plen are dropped at lookup and counted as discard-route
// (Cisco Null0 / Junos discard). No adjacency, no next hop, no refcount.
func (dp *Dataplane) AddRouteV4Discard(id FibID, prefix uint32, plen uint8) {
	dp.fibInsert4(dp.v4Fibs[dp.V4FibIndex(id)], prefix, plen, fwdMake(fwdDrop, 0))
}

// A discard has no remover of its own: it is a RIB route, and the RIB withdraws
// it like any other (DeleteRouteV4ByFib, DeleteRoute6ByFib).

// AddRoute6Discard is the IPv6 twin of AddRouteV4Discard.
func (dp *Dataplane) AddRoute6Discard(id FibID, prefix IP6, plen uint8) {
	dp.fibInsert6(dp.v6Fibs[dp.V6FibIndex(id)], prefix, plen, fwdMake(fwdDrop, 0))
}

// adjacencyForNexthop finds or creates the (shared) adjacency for a next
// hop on an interface, registering it with the neighbor entry so
// resolution completes it. Born complete if the neighbor is already known.
func (dp *Dataplane) adjacencyForNexthop(nexthop uint32, ifID uint16) uint32 {
	// A next hop "via a userspace tunnel" needs no resolution: the tunnel has
	// no L2 and no ARP, and the terminator picks the peer from the packet's
	// own destination (WireGuard allowed-ips). Any route whose next hop sits
	// on the tunnel — a static via the far end of the link, a BGP path
	// learned across it — collapses to the interface's one shared tunnel
	// adjacency. Without this the next hop got an INCOMPLETE adjacency
	// waiting on an ARP reply that can never come, and every BGP-learned
	// route over a wireguard link blackholed.
	if int(ifID) < len(dp.ifs.entries) && dp.ifs.entries[ifID].userTun {
		return dp.tunnelAdj(ifID, false)
	}
	if dp.neighbors == nil {
		dp.neighbors = make(map[neighborKey]*Neighbor)
	}
	k := neighborKey{ifID, nexthop}
	nb := dp.neighbors[k]
	if nb == nil {
		nb = &Neighbor{State: NeighborIncomplete}
		dp.putNeighbor(k, nb)
	}
	for _, ai := range nb.adjs {
		if dp.Adj[ai].IfID == ifID && dp.Adj[ai].NextHopIP == nexthop &&
			dp.Adj[ai].Kind == AdjNexthop && !dp.Adj[ai].Mpls {
			return ai // the IP adjacency; the MPLS sibling has its own EtherType
		}
	}
	e := dp.ifs.entries[ifID]
	adj := Adjacency{Kind: AdjNexthop, Port: e.port, IfID: ifID, NextHopIP: nexthop}
	if nb.MAC != ([6]byte{}) {
		adj = NewAdjacency(nb.MAC, dp.ifMAC(ifID), e.vlan, e.port)
		adj.Kind = AdjNexthop
		adj.IfID = ifID
		adj.NextHopIP = nexthop
	}
	ai := dp.allocAdj(adj)
	nb.adjs = append(nb.adjs, ai)
	return ai
}

// gleanHostRouteIdx is called for traffic hitting a glean adjacency: it
// materializes a /32 host route with its own adjacency so resolution proceeds
// exactly like a static next hop, and returns that adjacency's index for the
// ARP request or a park (0 = table full). Capped per table.
func (dp *Dataplane) gleanHostRouteIdx(dst uint32, ifID uint16) uint32 {
	fib := dp.ifFib(ifID)
	if existing := fib.Lookup(dst); existing != 0 && !fwdIsObj(existing) && dp.Adj[existing].Kind != AdjGlean {
		return existing // raced with an earlier packet in this frame
	}
	if fib.hostRoutes() >= fib.maxHostRoutes {
		// Table protection: no route, and so no ARP request, for one more
		// address nobody has heard from. A neighbor that HAS been heard from
		// (it asked for the router, or answered another worker) is not what
		// the cap is there to stop, and is bounded by the learn budget: it
		// gets its route. Without this a full table made every such host
		// unreachable too.
		if nb := dp.neighbors[neighborKey{ifID, dst}]; nb == nil || nb.State == NeighborIncomplete {
			return 0
		}
	}
	ai := dp.adjacencyForNexthop(dst, ifID) // next hop IS the destination
	dp.fibInsert4(fib, dst, 32, ai)
	fib.gleaned[dst] = struct{}{} // after the insert, which clears the mark of whatever it replaces
	return ai
}
