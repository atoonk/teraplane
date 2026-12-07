package dataplane

// Management-plane support: the pieces the reconciler and state endpoints
// need. Everything here follows the ownership rule from docs/DESIGN-MGMT.md
// §7 — these methods mutate or read Dataplane state and therefore MUST run
// on the worker goroutine that owns it (delivered via its command mailbox),
// never from a control-plane goroutine directly.

import "time"

// DeleteNeighborStatic removes a static (or learned) IPv4 neighbor and
// flips its adjacencies back to incomplete, so traffic re-resolves via ARP.
// A next hop a route still points at keeps its (incomplete) entry -- see
// withdrawNeighbor for why unpinning must not orphan the adjacency.
func (dp *Dataplane) DeleteNeighborStatic(ifID uint16, ip uint32) {
	k := neighborKey{ifID, ip}
	if nb := dp.neighbors[k]; nb != nil {
		dp.withdrawNeighbor(k, nb)
	}
}

// DeleteNeighbor6Static is the IPv6 twin.
func (dp *Dataplane) DeleteNeighbor6Static(ifID uint16, ip IP6) {
	k := neighbor6Key{ifID, ip}
	if nb := dp.neighbors6[k]; nb != nil {
		dp.withdrawNeighbor6(k, nb)
	}
}

// DeleteRouteV4ByFib is the RIB's delete: it removes a route addressed by
// table id rather than by a bound interface (the management plane knows
// tables, not bindings).
//
// It leaves a slot that holds an interface's connected or local route. The RIB
// never installs those, so finding one means the slot changed hands after the
// RIB's route went in: an address was configured for the prefix, and the
// lifecycle's route replaced the RIB's. That is the order a commit produces
// when it adds the address or reverts its removal (the address goes in first,
// then the RIB withdraws its route), and deleting there took the connected
// route of an interface that was up and addressed. See lifecycleRoute, and
// RestoreAddrRoute4 for the order where the address never left.
func (dp *Dataplane) DeleteRouteV4ByFib(id FibID, prefix uint32, plen uint8) {
	fib := dp.v4Fibs[dp.V4FibIndex(id)]
	if r, had := fib.routes[v4key{prefix & plenMask(plen), plen}]; had {
		if _, lifecycle := dp.lifecycleRoute(r.adj); !lifecycle {
			dp.fibDelete4(fib, prefix, plen)
		}
	}
}

// DeleteRoute6ByFib is the IPv6 twin.
func (dp *Dataplane) DeleteRoute6ByFib(id FibID, prefix IP6, plen uint8) {
	fib := dp.v6Fibs[dp.V6FibIndex(id)]
	if h, had := fib.routes[v6key{mask6(prefix, plen), plen}]; had {
		if _, lifecycle := dp.lifecycleRoute(h); !lifecycle {
			dp.fibDelete6(fib, prefix, plen)
		}
	}
}

// RestoreAddrRoute4 puts back the route an interface address owns at
// prefix/plen in table id: the local host route for a /32 the interface holds,
// the connected route for a prefix one of its addresses lies in (through the
// tunnel when the interface is a userspace tunnel, which has no L2 to glean
// on). It is what a RIB delete that yields to an address (rib.Op.Yield) runs
// after the delete itself.
//
// The address's routes are installed once, when the address is added. So when
// the RIB installs a route of its own over one of them and later withdraws it
// while the address is still there, nothing would put the address's route
// back. A commit that removes an address and then fails does exactly that: the
// RIB is told first, the commit fails before the address is removed, and the
// resync to the old config withdraws the RIB's route.
//
// It does nothing when the slot is occupied (the address's route is already
// there), when the interface does not hold such an address (the commit has not
// added it yet, and will install the route when it does), or when the interface
// is bound to another table (it is mid-move, and the move re-adds its
// addresses).
func (dp *Dataplane) RestoreAddrRoute4(id FibID, prefix uint32, plen uint8, ifID uint16, tunnel bool) {
	if int(ifID) >= len(dp.ifs.entries) {
		return
	}
	fib := dp.v4Fibs[dp.V4FibIndex(id)]
	prefix &= plenMask(plen)
	if _, held := fib.routes[v4key{prefix, plen}]; held || dp.ifFib(ifID) != fib {
		return
	}
	e := &dp.ifs.entries[ifID]
	if plen == 32 {
		if e.hasAddr(prefix) {
			dp.fibInsert4(fib, prefix, 32, dp.allocAdj(Adjacency{Kind: AdjLocal, Port: e.port, IfID: ifID}))
		}
		return
	}
	for _, a := range e.addrs {
		if a&plenMask(plen) != prefix {
			continue
		}
		if tunnel {
			dp.fibInsert4(fib, prefix, plen, dp.tunnelConnAdj(ifID, false))
		} else {
			dp.fibInsert4(fib, prefix, plen, dp.allocAdj(Adjacency{Kind: AdjGlean, Port: e.port, IfID: ifID}))
		}
		return
	}
}

// RestoreAddrRoute6 is the IPv6 twin. A link-local address has no connected
// prefix and no entry in the RIB, so it never arrives here.
func (dp *Dataplane) RestoreAddrRoute6(id FibID, prefix IP6, plen uint8, ifID uint16, tunnel bool) {
	if int(ifID) >= len(dp.ifs.entries) {
		return
	}
	fib := dp.v6Fibs[dp.V6FibIndex(id)]
	prefix = mask6(prefix, plen)
	if _, held := fib.routes[v6key{prefix, plen}]; held || dp.ifFib6(ifID) != fib {
		return
	}
	e := &dp.ifs.entries[ifID]
	for _, a := range e.addrs6 {
		switch {
		case mask6(a, plen) != prefix:
			continue
		case plen == 128:
			dp.fibInsert6(fib, prefix, 128, dp.allocAdj(Adjacency{Kind: AdjLocal, V6: true, Port: e.port, IfID: ifID}))
		case tunnel:
			dp.fibInsert6(fib, prefix, plen, dp.tunnelConnAdj(ifID, true))
		default:
			dp.fibInsert6(fib, prefix, plen, dp.allocAdj(Adjacency{Kind: AdjGlean, V6: true, Port: e.port, IfID: ifID}))
		}
		return
	}
}

// RouteInfo is one FIB entry for the state API. Origin distinguishes what
// installed it (docs/DESIGN-MGMT.md §8: origin tags from day one).
type RouteInfo struct {
	Prefix4  uint32 // valid when V6 == false
	Prefix6  IP6
	Plen     uint8
	V6       bool
	Origin   string // static | connected | local
	NextHop4 uint32
	NextHop6 IP6
	IfID     uint16
	Resolved bool        // adjacency has a MAC
	Paths    []RoutePath // ECMP members (len > 1); empty for a single-path route
	// NextTable marks a route leak: the destination is re-resolved in the table
	// with FibID NextTableID (no next-hop/adjacency of its own).
	NextTable   bool
	NextTableID FibID
	// Discard marks a discard (blackhole) route: matching packets are dropped
	// at lookup, counted as discard-route (no next-hop/adjacency of its own).
	Discard bool
}

// RoutePath is one member of a multipath (ECMP) route for observability.
type RoutePath struct {
	NextHop4 uint32
	NextHop6 IP6
	IfID     uint16
	Weight   uint16 // 0/1 = equal-cost; >1 = weighted
	Resolved bool
}

// routePaths expands a load-balance handle into its distinct member paths (with
// weights), and returns a representative member for the flat NextHop/IfID fields.
func (dp *Dataplane) routePaths(h uint32, v6 bool) (paths []RoutePath, rep *Adjacency) {
	lb := &dp.lb[fwdIndex(h)]
	for i, ai := range lb.paths {
		// A labelled member is a label object, not an adjacency: chase it.
		a := &dp.Adj[dp.adjRepresentative(ai)]
		var w uint16
		if lb.weights != nil {
			w = lb.weights[i]
		}
		paths = append(paths, RoutePath{NextHop4: a.NextHopIP, NextHop6: a.NextHop6,
			IfID: a.IfID, Weight: w, Resolved: a.L2Len != 0})
	}
	return paths, &dp.Adj[dp.adjRepresentative(h)]
}

// originNeighbor labels the host route the glean path installs for a
// neighbor on a connected subnet. Nobody configured it, so "static" (what the
// shape of its adjacency says) sent an operator looking for a route statement
// that does not exist. It goes by the mark on the slot, as the reaper does.
const originNeighbor = "neighbor"

func (dp *Dataplane) routeOrigin(adj uint32) string {
	switch a := &dp.Adj[adj]; {
	case a.Kind == AdjGlean, a.connected:
		// connected: a userspace tunnel's connected route has no glean
		// adjacency (there is no L2 to resolve on) and carries the mark
		// instead. It used to read as "static".
		return "connected"
	case a.Kind == AdjLocal:
		return "local"
	default:
		return "static"
	}
}

// WalkRoutesV4 visits every route in an IPv4 table (control-plane store,
// not the trie — includes datapath-installed glean host routes).
func (dp *Dataplane) WalkRoutesV4(fibIdx uint16, fn func(RouteInfo)) {
	if int(fibIdx) >= len(dp.v4Fibs) {
		return
	}
	for k, r := range dp.v4Fibs[fibIdx].routes {
		if fwdKind(r.adj) == fwdNextTable { // route leak: no adjacency of its own
			fn(RouteInfo{Prefix4: k.prefix, Plen: k.plen, Origin: "static",
				NextTable: true, NextTableID: dp.fibIDAt(fwdNextTableTarget(r.adj))})
			continue
		}
		if fwdKind(r.adj) == fwdDrop { // discard route: no adjacency of its own
			fn(RouteInfo{Prefix4: k.prefix, Plen: k.plen, Origin: "static", Discard: true})
			continue
		}
		if fwdIsLB(r.adj) { // multipath: r.adj is a load-balance handle, not an adjacency
			paths, rep := dp.routePaths(r.adj, false)
			fn(RouteInfo{Prefix4: k.prefix, Plen: k.plen, Origin: "static",
				NextHop4: rep.NextHopIP, IfID: rep.IfID, Resolved: rep.L2Len != 0, Paths: paths})
			continue
		}
		// A single labelled path (an LDP imposition route) is a label-object
		// handle, not an adjacency index: indexing Adj with it panicked, so a
		// table dump with one of these in it never returned.
		ai := dp.adjRepresentative(r.adj)
		a := &dp.Adj[ai]
		origin := dp.routeOrigin(ai)
		if _, glean := dp.v4Fibs[fibIdx].gleaned[k.prefix]; glean && k.plen == 32 {
			origin = originNeighbor
		}
		fn(RouteInfo{Prefix4: k.prefix, Plen: k.plen, Origin: origin,
			NextHop4: a.NextHopIP, IfID: a.IfID, Resolved: a.L2Len != 0})
	}
}

// fibIDAt returns the operator-facing FibID of the IPv4 table at dense index i.
func (dp *Dataplane) fibIDAt(i uint32) FibID {
	if int(i) < len(dp.v4Fibs) {
		return dp.v4Fibs[i].ID
	}
	return 0
}

// WalkRoutesV6 is the IPv6 twin.
func (dp *Dataplane) WalkRoutesV6(fibIdx uint16, fn func(RouteInfo)) {
	if int(fibIdx) >= len(dp.v6Fibs) {
		return
	}
	for k, adj := range dp.v6Fibs[fibIdx].routes {
		if fwdKind(adj) == fwdDrop { // discard route: no adjacency of its own
			fn(RouteInfo{Prefix6: k.prefix, Plen: k.plen, V6: true, Origin: "static", Discard: true})
			continue
		}
		if fwdIsLB(adj) { // multipath: LB handle
			paths, rep := dp.routePaths(adj, true)
			fn(RouteInfo{Prefix6: k.prefix, Plen: k.plen, V6: true, Origin: "static",
				NextHop6: rep.NextHop6, IfID: rep.IfID, Resolved: rep.L2Len != 0, Paths: paths})
			continue
		}
		ai := dp.adjRepresentative(adj) // a labelled path: see WalkRoutesV4
		a := &dp.Adj[ai]
		origin := dp.routeOrigin(ai)
		if _, glean := dp.v6Fibs[fibIdx].gleaned[k.prefix]; glean && k.plen == 128 {
			origin = originNeighbor
		}
		fn(RouteInfo{Prefix6: k.prefix, Plen: k.plen, V6: true, Origin: origin,
			NextHop6: a.NextHop6, IfID: a.IfID, Resolved: a.L2Len != 0})
	}
}

// LookupExplain is the dataplane's answer to "show route lookup": the
// actual trie result on this replica, followed through the adjacency —
// including datapath-installed glean host routes the RIB never sees.
type LookupExplain struct {
	Matched  bool
	Prefix4  uint32
	Prefix6  IP6
	Plen     uint8
	V6       bool
	Origin   string
	NextHop4 uint32
	NextHop6 IP6
	IfID     uint16
	Port     uint16
	Resolved bool
	// Multipath is true when the route is ECMP (a load-balance object); the other
	// fields then describe one representative path (forwarding objects are
	// internal, so this diagnostic shows a path, not the object).
	Multipath bool
	// Leaked is true when the lookup traversed a next-table route leak; LeakVia is
	// the FibID of the table the destination was re-resolved in. The remaining
	// fields then describe the path AS RESOLVED in that target table.
	Leaked  bool
	LeakVia FibID
	// Discard is true when the matched route is a discard (blackhole) route:
	// packets are dropped at lookup, counted as discard-route. There is no
	// next-hop, adjacency, or egress interface to report.
	Discard bool
	// Neighbor entry for the next hop (or destination, when connected).
	NeighborMAC   [6]byte
	NeighborState uint8
	HasNeighbor   bool
}

// ExplainLookup4 resolves ip through one table like a packet would, then
// reports the matched prefix (control-plane LPM over the route store) and
// the adjacency/neighbor chain.
func (dp *Dataplane) ExplainLookup4(fibIdx uint16, ip uint32) LookupExplain {
	if int(fibIdx) >= len(dp.v4Fibs) {
		return LookupExplain{}
	}
	fib := dp.v4Fibs[fibIdx]
	adj := fib.Lookup(ip)
	out := LookupExplain{}
	// next-table leak: follow into the target VRF exactly as the datapath does
	// (bounded), so the explained prefix/egress/neighbor describe the REAL
	// forwarding path. The leak entry encodes a target FIB, not an adjacency, so
	// without this the explain would read a bogus adjacency and print the wrong
	// egress interface.
	for d := 0; fwdKind(adj) == fwdNextTable && d < nextTableMaxDepth; d++ {
		tgt := fwdNextTableTarget(adj)
		out.Leaked, out.LeakVia = true, dp.fibIDAt(tgt)
		fib = dp.v4Fibs[tgt]
		adj = fib.Lookup(ip)
	}
	if fwdKind(adj) == fwdDrop { // discard route: matched, but dropped by design
		out.Matched, out.Discard, out.Origin = true, true, "static"
		bestPlen := -1
		for k, r := range fib.routes {
			if r.adj == adj && int(k.plen) > bestPlen && ip&plenMask(k.plen) == k.prefix {
				out.Prefix4, out.Plen, bestPlen = k.prefix, k.plen, int(k.plen)
			}
		}
		return out
	}
	if adj == 0 {
		return out // no route (or leaked into a table with no matching route)
	}
	out.Matched = true
	// matched prefix: longest containing entry in the route store (the
	// trie itself has no back-pointer; control-plane rate, so scan)
	bestPlen := -1
	for k, r := range fib.routes {
		if r.adj == adj && int(k.plen) > bestPlen && ip&plenMask(k.plen) == k.prefix {
			out.Prefix4, out.Plen, bestPlen = k.prefix, k.plen, int(k.plen)
		}
	}
	rep := dp.adjRepresentative(adj) // ECMP: describe one representative path
	if rep == 0 {
		return out
	}
	a := &dp.Adj[rep]
	out.Multipath = fwdIsObj(adj)
	out.Origin = dp.routeOrigin(rep)
	if _, glean := fib.gleaned[out.Prefix4]; glean && out.Plen == 32 {
		out.Origin = originNeighbor
	}
	out.NextHop4 = a.NextHopIP
	out.IfID, out.Port, out.Resolved = a.IfID, a.Port, a.L2Len != 0
	if a.Kind == AdjNexthop {
		if nb, ok := dp.LookupNeighbor(a.IfID, a.NextHopIP); ok {
			out.NeighborMAC, out.NeighborState, out.HasNeighbor = nb.MAC, nb.State, true
		}
	}
	return out
}

// ExplainLookup6 is the IPv6 twin.
func (dp *Dataplane) ExplainLookup6(fibIdx uint16, ip IP6) LookupExplain {
	if int(fibIdx) >= len(dp.v6Fibs) {
		return LookupExplain{}
	}
	fib := dp.v6Fibs[fibIdx]
	adj := fib.Lookup(&ip)
	if fwdKind(adj) == fwdDrop { // discard route: matched, but dropped by design
		out := LookupExplain{Matched: true, V6: true, Discard: true, Origin: "static"}
		bestPlen := -1
		for k, radj := range fib.routes {
			if radj == adj && int(k.plen) > bestPlen && mask6(ip, k.plen) == k.prefix {
				out.Prefix6, out.Plen, bestPlen = k.prefix, k.plen, int(k.plen)
			}
		}
		return out
	}
	if adj == 0 {
		return LookupExplain{}
	}
	out := LookupExplain{Matched: true, V6: true}
	bestPlen := -1
	for k, radj := range fib.routes {
		if radj == adj && int(k.plen) > bestPlen && mask6(ip, k.plen) == k.prefix {
			out.Prefix6, out.Plen, bestPlen = k.prefix, k.plen, int(k.plen)
		}
	}
	rep := dp.adjRepresentative(adj)
	if rep == 0 {
		return out
	}
	a := &dp.Adj[rep]
	out.Multipath = fwdIsObj(adj)
	out.Origin = dp.routeOrigin(rep)
	if _, glean := fib.gleaned[out.Prefix6]; glean && out.Plen == 128 {
		out.Origin = originNeighbor
	}
	out.NextHop6 = a.NextHop6
	out.IfID, out.Port, out.Resolved = a.IfID, a.Port, a.L2Len != 0
	if a.Kind == AdjNexthop {
		if nb, ok := dp.LookupNeighbor6(a.IfID, a.NextHop6); ok {
			out.NeighborMAC, out.NeighborState, out.HasNeighbor = nb.MAC, nb.State, true
		}
	}
	return out
}

// Neighbor6Info mirrors NeighborInfo for IPv6.
type Neighbor6Info struct {
	IfID    uint16
	IP      IP6
	MAC     [6]byte
	State   uint8
	Expires time.Time
}

// Neighbors6 returns a snapshot of the IPv6 neighbor table with addresses.
func (dp *Dataplane) Neighbors6() []Neighbor6Info {
	out := make([]Neighbor6Info, 0, len(dp.neighbors6))
	for k, nb := range dp.neighbors6 {
		out = append(out, Neighbor6Info{IfID: k.ifID, IP: k.ip, MAC: nb.MAC,
			State: nb.State, Expires: nb.Expires})
	}
	return out
}

// NodeStats is one graph node's counters for the state API.
type NodeStats struct {
	Name    string
	Calls   uint64
	Vectors uint64
	// Off marks a feature node that is off its arc now and is listed only
	// for the counters it gathered while it was on. No packet reaches it.
	Off bool
}

// GraphStats snapshots per-node counters. A feature node that is off its arc
// and has never run is left out: it is registered so that switching it on
// needs no rebuild, but no packet can reach it, and listing it would show an
// operator a path that does not exist. One that ran and was then switched
// off by a commit keeps its line, marked Off, so its counters are not lost
// and are not read as a node still in the path.
func (dp *Dataplane) GraphStats() []NodeStats {
	out := make([]NodeStats, 0, len(dp.Nodes))
	for i := range dp.Nodes {
		n := &dp.Nodes[i]
		off := dp.featureOff(NodeID(i))
		if n.Calls == 0 && off {
			continue
		}
		out = append(out, NodeStats{Name: n.Name, Calls: n.Calls, Vectors: n.Vectors, Off: off})
	}
	return out
}

// FlowEgress is what flow export asks the FIB about a destination: the
// interface a packet to it leaves by and the next hop it is handed to. Zero
// when there is no route, the route discards, or the path is an unresolved
// object (a group with no live member).
type FlowEgress struct {
	IfID     uint16
	NextHop4 uint32
	NextHop6 IP6
}

// ResolveEgress4 answers FlowEgress for an IPv4 destination in a table, the
// way the datapath would forward it: longest match, next-table leaks
// followed, ECMP described by its representative member. A few dependent
// loads — no route-store scan — so a batch of thousands is affordable on a
// worker between packets, which is the only place the FIB may be read.
func (dp *Dataplane) ResolveEgress4(id FibID, dst uint32) FlowEgress {
	fibIdx, ok := dp.v4FibByID[id]
	if !ok || int(fibIdx) >= len(dp.v4Fibs) {
		return FlowEgress{}
	}
	adj := dp.v4Fibs[fibIdx].Lookup(dst)
	for d := 0; fwdKind(adj) == fwdNextTable && d < nextTableMaxDepth; d++ {
		tgt := fwdNextTableTarget(adj)
		if int(tgt) >= len(dp.v4Fibs) {
			return FlowEgress{}
		}
		adj = dp.v4Fibs[tgt].Lookup(dst)
	}
	if adj == 0 || fwdKind(adj) == fwdDrop {
		return FlowEgress{}
	}
	rep := dp.adjRepresentative(adj)
	if rep == 0 || int(rep) >= len(dp.Adj) {
		return FlowEgress{}
	}
	a := &dp.Adj[rep]
	if a.Kind == AdjGlean {
		// A connected subnet: the packet is handed to the destination itself.
		return FlowEgress{IfID: a.IfID, NextHop4: dst}
	}
	return FlowEgress{IfID: a.IfID, NextHop4: a.NextHopIP}
}

// ResolveEgress6 is the IPv6 twin.
func (dp *Dataplane) ResolveEgress6(id FibID, dst IP6) FlowEgress {
	fibIdx, ok := dp.v6FibByID[id]
	if !ok || int(fibIdx) >= len(dp.v6Fibs) {
		return FlowEgress{}
	}
	adj := dp.v6Fibs[fibIdx].Lookup(&dst)
	if adj == 0 || fwdKind(adj) == fwdDrop {
		return FlowEgress{}
	}
	rep := dp.adjRepresentative(adj)
	if rep == 0 || int(rep) >= len(dp.Adj) {
		return FlowEgress{}
	}
	a := &dp.Adj[rep]
	if a.Kind == AdjGlean {
		return FlowEgress{IfID: a.IfID, NextHop6: dst}
	}
	return FlowEgress{IfID: a.IfID, NextHop6: a.NextHop6}
}
