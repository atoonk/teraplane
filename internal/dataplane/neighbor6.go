package dataplane

// IPv6 neighbor table — the v6 twin of neighbor.go. Same lifecycle
// (control-plane state, push resolution into adjacencies), keyed by
// (logical interface, 128-bit address).

import "time"

type neighbor6Key struct {
	ifID uint16
	ip   IP6
}

// neighbors6 maps (ifID, IP6) -> *Neighbor (reusing the Neighbor struct;
// MAC/State/Expires/adjs are family-agnostic).
//
// Reports whether the update was applied -- see the IPv4 twin for what a
// false means to the caller.
func (dp *Dataplane) neighbor6Update(ifID uint16, ip IP6, mac [6]byte, state uint8, expires time.Time) bool {
	if dp.neighbors6 == nil {
		dp.neighbors6 = make(map[neighbor6Key]*Neighbor)
	}
	k := neighbor6Key{ifID, ip}
	nb := dp.neighbors6[k]
	if nb == nil {
		// The same per-interface learn budget as IPv4, drawn from the same
		// counter (maxLearnedPerIf). It was IPv4-only for one release, which
		// left the larger of the two address spaces unbounded: a /64 has more
		// addresses than the table has rows, and the wire learn is reachable
		// at line rate.
		if state == NeighborReachable && dp.learnedPerIf[ifID] >= maxLearnedPerIf {
			dp.Nd.LearnRefused++
			return false
		}
		nb = &Neighbor{}
		dp.putNeighbor6(k, nb)
	} else if dp.primeOverBudget(ifID, nb, state) {
		dp.Nd.LearnRefused++
		return false
	}
	if nb.State == NeighborStatic && state != NeighborStatic {
		// A static neighbor is immune to dynamically-learned changes (an
		// unsolicited/spoofed NA must not move a pinned entry). Only an explicit
		// config change may update it. See the IPv4 twin in neighborUpdate.
		dp.Nd.PinOverruled++
		return false
	}
	if nb.State == NeighborLCP && state == NeighborReachable {
		// The kernel is AUTHORITATIVE for an imported next hop: a wire-learned
		// NA does not get to move it. See the IPv4 twin for why -- an entry
		// imported from the kernel has no expiry, so a spoof that overwrote it
		// would never age out.
		dp.Nd.PinOverruled++
		return false
	}
	nb.MAC = mac
	dp.setNeighborState(ifID, nb, state)
	nb.Expires = expires
	for _, ai := range nb.adjs {
		if !dp.answerLater(ai) {
			dp.resolveAdjacency6(ai, mac)
		}
	}
	if dp.greDecap6 != nil { // a resolved underlay neighbor may complete a tunnel's stack
		dp.RestackGRE6Tunnels()
	}
	return true
}

// What neighbor6Advert did with an advertisement.
const (
	advertApplied = iota // the entry took it
	advertNoEntry        // this replica holds no entry for the target
	advertKept           // the entry exists and was left as it was
)

// neighbor6Advert applies a neighbor advertisement, which may only UPDATE an
// existing entry and never create one -- RFC 4861 §7.2.5, for an
// advertisement whose target we are not already tracking: "the advertisement
// SHOULD be silently discarded".
//
// This is what bounds the unsolicited-NA vector. An NA is unsolicited and
// unauthenticated, so treating it as a create let any host on the segment
// mint a table row per address it named; the learn cap turns that from
// unbounded into merely noisy, and this refusal stops it creating anything at
// all -- on this replica AND on every other, because the only thing ndLearn
// does with an advertisement for an unknown target is hand it on as
// refresh-only, which lands right back here on the peers.
//
// What it does NOT stop is the work of handing it on, so ndLearn gates that
// on the Solicited flag and a per-second ceiling. See ndRefreshDue.
//
// The Override flag is the second rule from the same section. An
// advertisement with Override clear that names a different link-layer address
// than a REACHABLE entry holds does not replace it -- it is a second answer
// (a proxy, an anycast member, or a forgery), not news that the neighbor
// moved. The RFC then marks the entry stale; this table has no such state, so
// the entry simply keeps its address and its lifetime. An incomplete entry
// takes any advertisement: that is the answer it is waiting for.
//
// A pinned entry (static, kernel import) that refuses the update also reports
// advertKept: the target is known, and the refusal is already counted.
func (dp *Dataplane) neighbor6Advert(ifID uint16, ip IP6, mac [6]byte, expires time.Time, override bool) int {
	nb := dp.neighbors6[neighbor6Key{ifID, ip}]
	if nb == nil {
		return advertNoEntry
	}
	if !override && nb.State == NeighborReachable && nb.MAC != mac {
		return advertKept
	}
	if !dp.neighbor6Update(ifID, ip, mac, NeighborReachable, expires) {
		return advertKept
	}
	return advertApplied
}

// putNeighbor6 / dropNeighbor6 are the only doors into and out of
// dp.neighbors6, so the shared learn budget stays exact (see putNeighbor).
func (dp *Dataplane) putNeighbor6(k neighbor6Key, nb *Neighbor) {
	dp.neighbors6[k] = nb
	if dp.neighbors6On == nil {
		dp.neighbors6On = make(map[uint16]map[IP6]struct{})
	}
	on := dp.neighbors6On[k.ifID]
	if on == nil {
		on = make(map[IP6]struct{})
		dp.neighbors6On[k.ifID] = on
	}
	on[k.ip] = struct{}{}
}

func (dp *Dataplane) dropNeighbor6(k neighbor6Key) {
	nb, ok := dp.neighbors6[k]
	if !ok {
		return
	}
	if nb.State == NeighborReachable {
		dp.learnedDec(k.ifID)
	}
	dp.primeForget(k.ifID, nb)
	delete(dp.neighbors6, k)
	if on := dp.neighbors6On[k.ifID]; on != nil {
		if delete(on, k.ip); len(on) == 0 {
			delete(dp.neighbors6On, k.ifID)
		}
	}
}

// withdrawNeighbor6 is the IPv6 twin of withdrawNeighbor: unresolve, then keep
// a route-backed entry (reverted to incomplete) and drop a pure cache entry.
// See withdrawNeighbor for why deleting a route-backed one is never right.
func (dp *Dataplane) withdrawNeighbor6(k neighbor6Key, nb *Neighbor) {
	for _, ai := range nb.adjs {
		dp.unresolveAdjacency(ai)
	}
	if len(nb.adjs) == 0 {
		dp.dropNeighbor6(k)
		return
	}
	dp.setNeighborState(k.ifID, nb, NeighborIncomplete)
	nb.Expires = time.Time{}
	nb.MAC = [6]byte{}
}

// resolveAdjacency6 completes an IPv6 adjacency with the neighbor MAC,
// preserving IfID/NextHop6 and stamping the IPv6 EtherType — and releases any
// packets parked on it (the v6 twin of resolveAdjacency's release).
func (dp *Dataplane) resolveAdjacency6(ai uint32, mac [6]byte) {
	ifID, nh := dp.Adj[ai].IfID, dp.Adj[ai].NextHop6
	wasMpls := dp.Adj[ai].Mpls
	pending := dp.Adj[ai].pending
	e := dp.ifs.entries[ifID]
	// source from the LOGICAL interface's MAC (ifMAC), not the physical port's:
	// a BVI has its own MAC and no real port, so portMAC(e.port) would stamp the
	// wrong (or zero) source. Matches the v4 resolveAdjacency.
	adj := NewAdjacency(mac, dp.ifMAC(ifID), e.vlan, e.port)
	adj.setL2EtherType(EtherTypeIPv6)
	adj.V6 = true
	adj.Kind = AdjNexthop
	adj.IfID, adj.NextHop6 = ifID, nh
	// preserve the link type: an MPLS adjacency (v6 next hop, 0x8847 on the
	// wire) must not come back stamped IPv6. See resolveAdjacency.
	if wasMpls {
		adj.Mpls = true
		adj.setL2EtherType(EtherTypeMPLS)
	}
	adj.rwArc = dp.rewriteArc(&adj) // preserve the egress class (loopback arc); see resolveAdjacency
	dp.Adj[ai] = adj
	to := dp.ip6RewriteNode
	if wasMpls {
		to = dp.mplsOutputNode // parked MPLS packets are post-mutation; finish the L2 only
	}
	dp.releasePending(pending, to)
}

// AddNeighbor6Static installs a permanent IPv6 neighbor.
func (dp *Dataplane) AddNeighbor6Static(ifID uint16, ip IP6, mac [6]byte) {
	dp.neighbor6Update(ifID, ip, mac, NeighborStatic, time.Time{})
}

// AddNeighbor6LCP installs a kernel neighbor imported by the Linux Control
// Plane. The IPv6 twin of AddNeighborLCP -- and it exists for the same reason:
// imports and operator statics sharing one state meant a kernel neighbor blip
// deleted a config pin and unresolved its adjacencies permanently.
func (dp *Dataplane) AddNeighbor6LCP(ifID uint16, ip IP6, mac [6]byte) {
	dp.neighbor6Update(ifID, ip, mac, NeighborLCP, time.Time{})
}

// DeleteNeighbor6LCP withdraws a kernel-imported IPv6 neighbor, and ONLY that:
// a config static stays pinned and a wire-learned entry keeps its own TTL.
func (dp *Dataplane) DeleteNeighbor6LCP(ifID uint16, ip IP6) {
	k := neighbor6Key{ifID, ip}
	nb := dp.neighbors6[k]
	if nb == nil || nb.State != NeighborLCP {
		return
	}
	dp.withdrawNeighbor6(k, nb)
}

// LookupNeighbor6 returns the entry for (ifID, ip).
func (dp *Dataplane) LookupNeighbor6(ifID uint16, ip IP6) (Neighbor, bool) {
	nb, ok := dp.neighbors6[neighbor6Key{ifID, ip}]
	if !ok {
		return Neighbor{}, false
	}
	return *nb, true
}

// Neighbors6Debug returns a snapshot of the IPv6 neighbor table (v6 twin
// of Neighbors, for CLI/tests).
func (dp *Dataplane) Neighbors6Debug() []NeighborInfo {
	out := make([]NeighborInfo, 0, len(dp.neighbors6))
	for k, nb := range dp.neighbors6 {
		out = append(out, NeighborInfo{IfID: k.ifID, MAC: nb.MAC, State: nb.State, Expires: nb.Expires})
	}
	return out
}

// NeighborTick6 expires dynamic IPv6 neighbors (called alongside the v4
// NeighborTick from the runner).
func (dp *Dataplane) NeighborTick6(now time.Time) {
	look := len(dp.gleansDue6) == 0
	for k, nb := range dp.neighbors6 {
		// sweep parked packets whose resolution never came (see NeighborTick)
		for _, ai := range nb.adjs {
			a := &dp.Adj[ai]
			if len(a.pending) > 0 && now.UnixNano()-a.pendingSince > int64(pendSweepAfter) {
				dp.dropPending(a)
			}
		}
		if nb.State != NeighborStatic && !nb.Expires.IsZero() && now.After(nb.Expires) {
			dp.withdrawNeighbor6(k, nb) // keeps route-backed entries; see there
		}
		if nb.State == NeighborIncomplete && nb.unansweredFor(now) > gleanReapAfter && dp.hasGlean6(k) {
			ai := dp.ifFib6(k.ifID).routes[v6key{k.ip, 128}]
			if dp.adjRefs[ai] != 1 {
				dp.reapGleanHostRoute6(k) // others use the adjacency, and packets wait there for them
			} else if dp.letGleanGo(nb, ai, now.UnixNano()) && look {
				dp.gleansDue6 = append(dp.gleansDue6, k)
			}
		}
		if dp.primeExpired(k.ifID, nb, now) {
			dp.dropNeighbor6(k)
		}
	}
	dp.reapGleans6()
}

// reapGleanHostRoute6 is the IPv6 twin of reapGleanHostRoute.
func (dp *Dataplane) reapGleanHostRoute6(k neighbor6Key) {
	if dp.hasGlean6(k) {
		dp.fibDelete6(dp.ifFib6(k.ifID), k.ip, 128)
	}
}

// hasGlean6 is the IPv6 twin of hasGlean.
func (dp *Dataplane) hasGlean6(k neighbor6Key) bool {
	fib := dp.ifFib6(k.ifID)
	if _, glean := fib.gleaned[k.ip]; !glean {
		return false
	}
	adj := fib.routes[v6key{k.ip, 128}]
	return int(adj) < len(dp.Adj) && dp.Adj[adj].IfID == k.ifID
}

// --- interface addressing & routes ---

// SetInterfaceAddr6 adds an IPv6 address to a logical interface: the router
// answers neighbor solicitations for it and installs a /128 LOCAL route.
func (dp *Dataplane) SetInterfaceAddr6(ifID uint16, ip IP6) {
	e := &dp.ifs.entries[ifID]
	for _, a := range e.addrs6 {
		if a == ip {
			return
		}
	}
	e.addrs6 = append(e.addrs6, ip)
	fib := dp.ifFib6(ifID)
	// Interfaces in one table can hold the same address (a port and its VLAN
	// units share a link-local), and the /128 has room for one name. It is
	// the first holder in addr6Rank order, whatever order they took the
	// address in: a config applied live shows the route a boot of it shows.
	if h, ok := fib.routes[v6key{ip, 128}]; ok {
		if a, ok := dp.lifecycleRoute(h); ok && a.Kind == AdjLocal && a.IfID != ifID &&
			dp.ifs.entries[a.IfID].hasAddr6(ip) && dp.addr6Rank(a.IfID) < dp.addr6Rank(ifID) {
			return
		}
	}
	adj := Adjacency{Kind: AdjLocal, V6: true, Port: e.port, IfID: ifID}
	dp.fibInsert6(fib, ip, 128, dp.allocAdj(adj))
}

// addr6Rank orders the holders of one shared address: the untagged interface
// before any VLAN unit, units by VLAN id, then by interface id. VLAN before id
// because ids follow creation order, which a live commit and a boot do not
// share.
func (dp *Dataplane) addr6Rank(ifID uint16) uint32 {
	return uint32(dp.ifs.entries[ifID].vlan)<<16 | uint32(ifID)
}

// SetInterfaceLinkLocal6 gives a routed interface its link-local address,
// fe80:: + the EUI-64 of its MAC (RFC 4291 2.8: every IPv6 interface has
// one), as a /128 LOCAL route only. There is deliberately no connected
// fe80::/64: link-local is per link, several interfaces share one table,
// and ip6-lookup already refuses to forward the scope. VLAN units share
// their port's MAC and therefore its link-local, as Linux VLAN devices do.
// Idempotent; re-derives when the MAC changed since the last call.
//
// Returns false for anything that is not a routed link of its own, and this
// is the ONLY place that decides: a GRE tunnel or a VXLAN interface (port
// 0xffff, no port MAC to derive from -- asking for one used to panic here),
// a userspace tunnel (WireGuard, Tailscale: not a link, and Linux gives them
// none either), a bridge member (switched, not routed), a bond member (the
// bond owns the bundle's L3), a port whose untagged traffic is classified or
// bridged as another interface, and an interface with no MAC at all.
func (dp *Dataplane) SetInterfaceLinkLocal6(ifID uint16) (IP6, bool) {
	if int(ifID) >= len(dp.ifs.entries) {
		return IP6{}, false
	}
	e := &dp.ifs.entries[ifID]
	if e.greTun != nil || e.userTun || e.port == 0xffff && e.mac == ([6]byte{}) {
		return IP6{}, false
	}
	if int(ifID) < len(dp.ifL2Bd) {
		// A bridge member is switched, not routed. The BVI is marked in the
		// same table (l2-flood finds its domain through it) but is the
		// domain's router port, and gets one.
		if bd := dp.ifL2Bd[ifID]; bd != 0 && dp.bds[bd-1].bvi != ifID+1 {
			return IP6{}, false
		}
	}
	// A bond member carries the link but not the L3: its untagged ingress
	// classifies as the bond, so an address of its own could never be
	// answered. The bond and its subinterfaces have e.bond set and keep
	// theirs. Untagged interfaces only -- a VLAN unit's port slot names the
	// parent, not the unit.
	// (A BVI has no port of its own -- its zero port field names port 0 by
	// accident, not by ownership -- so it is exempt along with the bond.)
	if e.bond == nil && e.bviBd == 0 && e.vlan == 0 && int(e.port) < len(dp.ifs.untaggedIf) {
		if u := dp.ifs.untaggedIf[e.port]; u != 0 && u != ifID+1 {
			return IP6{}, false
		}
		// And a port whose untagged traffic is BRIDGED as something else --
		// a member of an L2 bond, which keeps bridging as the bond even
		// after it leaves the bundle. classifyEthSlow reads this table
		// before untaggedIf, so an address here could never be answered.
		if int(e.port) < len(dp.ifs.l2Untagged) && dp.ifs.l2Untagged[e.port] != 0 {
			return IP6{}, false
		}
	}
	mac := dp.ifMAC(ifID)
	if mac == ([6]byte{}) {
		return IP6{}, false
	}
	ll := eui64LinkLocal(mac)
	if e.ll6 == ll {
		return ll, true
	}
	if e.ll6 != (IP6{}) {
		dp.ClearInterfaceLinkLocal6(ifID)
	}
	dp.SetInterfaceAddr6(ifID, ll)
	// Re-take the entry: nothing in the two calls above appends to
	// ifs.entries today, but half the sibling constructors do, and a stale
	// pointer here would write the address into an abandoned backing array.
	dp.ifs.entries[ifID].ll6 = ll
	return ll, true
}

// LinkLocal6 reports the derived link-local of a logical interface, if any.
func (dp *Dataplane) LinkLocal6(ifID uint16) (IP6, bool) {
	if int(ifID) >= len(dp.ifs.entries) {
		return IP6{}, false
	}
	ll := dp.ifs.entries[ifID].ll6
	return ll, ll != (IP6{})
}

// ClearInterfaceLinkLocal6 removes the derived link-local (interface moves
// to L2, changes table, or goes away).
func (dp *Dataplane) ClearInterfaceLinkLocal6(ifID uint16) {
	if int(ifID) >= len(dp.ifs.entries) {
		return
	}
	e := &dp.ifs.entries[ifID]
	if e.ll6 == (IP6{}) {
		return
	}
	dp.RemoveInterfaceAddr6(ifID, e.ll6, 128) // zeroes e.ll6
}

// AddConnected6 installs a connected route (on-link subnet); on-link hosts
// resolve via a glean adjacency (ND for the destination itself).
// A /128 has no connected prefix, for the reason given on AddConnectedV4.
func (dp *Dataplane) AddConnected6(prefix IP6, plen uint8, ifID uint16) {
	if plen >= 128 {
		return
	}
	dp.addConnected(connected6(dp.ifFib6(ifID).ID, prefix, plen), ifID, false)
}

// AddRoute6 installs prefix/plen -> next-hop IPv6 through ifID.
func (dp *Dataplane) AddRoute6(prefix IP6, plen uint8, nexthop IP6, ifID uint16) {
	adj := dp.adjacency6ForNexthop(nexthop, ifID)
	dp.fibInsert6(dp.ifFib6(ifID), prefix, plen, adj)
}

func (dp *Dataplane) adjacency6ForNexthop(nexthop IP6, ifID uint16) uint32 {
	// Next hop via a userspace tunnel: no L2, no ND — the terminator picks
	// the peer from the packet's destination, so the route collapses to the
	// tunnel's shared adjacency (see the IPv4 twin for the full rationale).
	if int(ifID) < len(dp.ifs.entries) && dp.ifs.entries[ifID].userTun {
		return dp.tunnelAdj(ifID, true)
	}
	if dp.neighbors6 == nil {
		dp.neighbors6 = make(map[neighbor6Key]*Neighbor)
	}
	k := neighbor6Key{ifID, nexthop}
	dp.reapLetGo6(k) // before another route uses its adjacency
	nb := dp.neighbors6[k]
	if nb == nil {
		nb = &Neighbor{State: NeighborIncomplete}
		dp.putNeighbor6(k, nb)
	}
	for _, ai := range nb.adjs {
		if dp.Adj[ai].IfID == ifID && dp.Adj[ai].NextHop6 == nexthop &&
			dp.Adj[ai].Kind == AdjNexthop && !dp.Adj[ai].Mpls {
			return ai // the IP adjacency; the MPLS sibling has its own EtherType
		}
	}
	e := dp.ifs.entries[ifID]
	adj := Adjacency{Kind: AdjNexthop, V6: true, Port: e.port, IfID: ifID, NextHop6: nexthop}
	if nb.MAC != ([6]byte{}) {
		adj = NewAdjacency(nb.MAC, dp.ifMAC(ifID), e.vlan, e.port)
		adj.setL2EtherType(EtherTypeIPv6)
		adj.V6 = true
		adj.Kind = AdjNexthop
		adj.IfID, adj.NextHop6 = ifID, nexthop
	}
	ai := dp.allocAdj(adj)
	nb.adjs = append(nb.adjs, ai)
	return ai
}

// glean6HostRouteIdx is the v6 twin of gleanHostRouteIdx: /128 host route +
// adjacency index for the destination itself (0 = table full).
func (dp *Dataplane) glean6HostRouteIdx(dst IP6, ifID uint16) uint32 {
	fib := dp.ifFib6(ifID)
	if existing := fib.Lookup(&dst); existing != 0 && !fwdIsObj(existing) && dp.Adj[existing].Kind != AdjGlean {
		return existing
	}
	if fib.hostRoutes() >= fib.maxHostRoutes {
		if nb := dp.neighbors6[neighbor6Key{ifID, dst}]; nb == nil || nb.State == NeighborIncomplete {
			return 0
		}
	}
	ai := dp.adjacency6ForNexthop(dst, ifID)
	dp.fibInsert6(fib, dst, 128, ai)
	fib.markGlean(dst)
	return ai
}

// --- table registry / binding (mirrors fib_config.go) ---

// V6FibIndex returns the internal index for an IPv6 table id, creating the
// instance on first use. Index 0 is always the default table.
func (dp *Dataplane) V6FibIndex(id FibID) uint16 {
	if dp.v6FibByID == nil {
		dp.v6FibByID = map[FibID]uint16{}
	}
	if len(dp.v6Fibs) == 0 {
		dp.v6Fibs = append(dp.v6Fibs, newV6Fib(0))
		dp.v6FibByID[0] = 0
	}
	if idx, ok := dp.v6FibByID[id]; ok {
		return idx
	}
	idx := uint16(len(dp.v6Fibs))
	dp.v6Fibs = append(dp.v6Fibs, newV6Fib(id))
	dp.v6FibByID[id] = idx
	return idx
}

// BindInterfaceV6Fib attaches a logical interface to an IPv6 table. For a
// GRE-over-IPv6 tunnel the table is also where its underlay endpoint resolves,
// so the stacked underlay adjacency is recomputed there.
func (dp *Dataplane) BindInterfaceV6Fib(ifID uint16, id FibID) {
	idx := dp.V6FibIndex(id)
	for int(ifID) >= len(dp.ifV6Fib) {
		dp.ifV6Fib = append(dp.ifV6Fib, 0)
	}
	dp.ifV6Fib[ifID] = idx
	if int(ifID) < len(dp.ifs.entries) {
		if tun := dp.ifs.entries[ifID].greTun; tun != nil && tun.outerV6 {
			dp.restackGRE6(tun)
		}
	}
}

// ifOtherWithAddr6 reports another interface bound to the same IPv6 table
// that still holds ip, so a shared local /128 outlives the first owner to
// let go of it (see RemoveInterfaceAddr6). Of several, the first in addr6Rank
// order, the one SetInterfaceAddr6 would have left in the slot.
func (dp *Dataplane) ifOtherWithAddr6(exclude uint16, ip IP6) (other uint16, ok bool) {
	want := dp.ifV6FibIdx(exclude)
	for id := range dp.ifs.entries {
		if uint16(id) == exclude {
			continue
		}
		if dp.ifV6FibIdx(uint16(id)) == want && dp.ifs.entries[id].hasAddr6(ip) {
			if !ok || dp.addr6Rank(uint16(id)) < dp.addr6Rank(other) {
				other, ok = uint16(id), true
			}
		}
	}
	return other, ok
}

// ifV6FibIdx is the index of the IPv6 table an interface is bound to.
func (dp *Dataplane) ifV6FibIdx(ifID uint16) uint16 {
	if int(ifID) < len(dp.ifV6Fib) {
		return dp.ifV6Fib[ifID]
	}
	return 0
}

func (dp *Dataplane) ifFib6(ifID uint16) *V6Fib {
	dp.V6FibIndex(0)
	if int(ifID) < len(dp.ifV6Fib) {
		return dp.v6Fibs[dp.ifV6Fib[ifID]]
	}
	return dp.v6Fibs[0]
}
