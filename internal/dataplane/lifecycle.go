package dataplane

// Object lifecycle for runtime reconfiguration (Phase 2 of
// docs/DESIGN-MGMT.md §11): the adjacency pool stops being append-only.
//
// Ownership rule: an adjacency is kept alive by the FIB entries that point
// at it. Every FIB mutation goes through the fibInsert*/fibDelete* wrappers
// below, which maintain a per-index refcount; at zero the index is
// unlinked from its neighbor, cleared, and pushed to a free list for
// reuse. Neighbor entries that were auto-created for next-hop resolution
// (state Incomplete) are garbage-collected when their last adjacency goes.
//
// No grace period is needed WITHIN a worker: these functions run on the
// worker goroutine between vector batches (via its command mailbox), when
// no packet holds an adjacency index. Retirement is therefore immediate.

// rewriteArc returns the precomputed rewrite egress arc for a complete,
// non-midchain adjacency: a loopback egress goes to the family's loopback arc
// (RewriteNextLoop / Rewrite6NextLoop), an IPv4 BVI egress to RewriteNextBvi
// (IRB is IPv4-only, and ip6-rewrite has no BVI arc — a v6 BVI adjacency reads
// as plain tx, matching the prior per-packet behavior), else RewriteNextTx (the
// common routed case, == 0 in both node arc maps). Midchain adjacencies ignore
// this (they are classified by the Midchain flag first). The rewrite node reads
// the cached result instead of calling isBVI/isLoopback per packet.
func (dp *Dataplane) rewriteArc(a *Adjacency) uint8 {
	switch {
	case dp.isLoopback(a.IfID):
		if a.V6 {
			return Rewrite6NextLoop
		}
		return RewriteNextLoop
	case dp.isBVI(a.IfID):
		if a.V6 {
			return Rewrite6NextBvi
		}
		return RewriteNextBvi
	default:
		return RewriteNextTx
	}
}

// rwArc needs no runtime refresh: an interface's egress class (routed / BVI /
// loopback) is fixed at creation. bviBd is set only in AddBVI and loopPeer only
// in AddLoopbackPair — both on a freshly created ifID, before any adjacency can
// egress it — and RemoveInterface tombstones ifIDs rather than reusing them, so
// the class never changes under a live adjacency. MTU, which DOES change at
// runtime, is deliberately not cached (the rewrite check reads it live).

// allocAdj takes an index from the free list or grows the pool.
func (dp *Dataplane) allocAdj(a Adjacency) uint32 {
	a.rwArc = dp.rewriteArc(&a)
	if n := len(dp.adjFree); n > 0 {
		ai := dp.adjFree[n-1]
		dp.adjFree = dp.adjFree[:n-1]
		dp.Adj[ai] = a
		return ai
	}
	dp.Adj = append(dp.Adj, a)
	ai := uint32(len(dp.Adj) - 1)
	for int(ai) >= len(dp.adjRefs) {
		dp.adjRefs = append(dp.adjRefs, 0)
	}
	return ai
}

func (dp *Dataplane) adjRetain(ai uint32) {
	if ai == 0 {
		return
	}
	for int(ai) >= len(dp.adjRefs) {
		dp.adjRefs = append(dp.adjRefs, 0)
	}
	dp.adjRefs[ai]++
}

// adjRelease drops one reference; at zero the adjacency retires.
func (dp *Dataplane) adjRelease(ai uint32) {
	if ai == 0 || int(ai) >= len(dp.adjRefs) || dp.adjRefs[ai] == 0 {
		return // untracked (benchmark stripes, pre-Phase-2 objects): leave alone
	}
	if dp.adjRefs[ai]--; dp.adjRefs[ai] > 0 {
		return
	}
	a := &dp.Adj[ai]
	if a.Kind == AdjNexthop {
		if a.V6 {
			dp.unlinkNeighborAdj6(neighbor6Key{a.IfID, a.NextHop6}, ai)
		} else {
			dp.unlinkNeighborAdj(neighborKey{a.IfID, a.NextHopIP}, ai)
		}
	}
	dp.dropPending(a) // a retired adjacency's parked packets can never resolve
	dp.Adj[ai] = Adjacency{}
	dp.adjFree = append(dp.adjFree, ai)
}

func (dp *Dataplane) unlinkNeighborAdj(k neighborKey, ai uint32) {
	nb := dp.neighbors[k]
	if nb == nil {
		return
	}
	for i, a := range nb.adjs {
		if a == ai {
			nb.adjs = append(nb.adjs[:i], nb.adjs[i+1:]...)
			break
		}
	}
	// auto-created resolution entries GC with their last adjacency;
	// learned (Reachable) entries stay until NeighborTick ages them
	if len(nb.adjs) == 0 && nb.State == NeighborIncomplete {
		dp.dropNeighbor(k)
	}
}

func (dp *Dataplane) unlinkNeighborAdj6(k neighbor6Key, ai uint32) {
	nb := dp.neighbors6[k]
	if nb == nil {
		return
	}
	for i, a := range nb.adjs {
		if a == ai {
			nb.adjs = append(nb.adjs[:i], nb.adjs[i+1:]...)
			break
		}
	}
	if len(nb.adjs) == 0 && nb.State == NeighborIncomplete {
		dp.dropNeighbor6(k)
	}
}

// --- refcounting FIB wrappers ----------------------------------------------

// fibInsert4 installs a route, retaining the new adjacency and releasing
// whatever an exact-prefix replace displaced.
func (dp *Dataplane) fibInsert4(fib *V4Fib, prefix uint32, plen uint8, adj uint32) {
	prefix &= plenMask(plen)
	old, had := fib.routes[v4key{prefix, plen}]
	if had && old.adj == adj {
		// no-op replace: same adjacency, one reference stays. The slot may
		// still have changed hands: a route to a host through the host itself
		// is the adjacency a glean's host route uses, and from here on the
		// route is the caller's.
		if plen == 32 {
			fib.unmarkGlean(prefix)
		}
		return
	}
	dp.handleRetain(adj)
	fib.Insert(prefix, plen, adj)
	if had {
		dp.handleRelease(old.adj)
	}
	if plen < 32 && fib.noteInsert(prefix, plen) {
		dp.gleanReview4 = append(dp.gleanReview4, fib)
	}
}

// ReviewGleans ends a batch of route changes: it removes the glean host
// routes the batch's inserts left disagreeing with the routes under them. A
// glean's /32 sends to the host on the interface it was gleaned on. While a
// more specific prefix was away (its interface lost its link, its static was
// withdrawn), a covering connected route of another interface took its hosts
// and gleaned them there. When the prefix comes back the RIB is right, but
// each such /32 is the longest match and keeps the host on the covering
// interface.
//
// A glean stays only while its longest cover below the host route is a
// connected route of the glean's own interface; the next packet to a removed
// one gleans again under whatever covers it now. Only marked routes are
// touched: a host route the RIB, a configured neighbor or the kernel
// installed is its writer's, and a more specific route is never one.
//
// The worker calls this after every command (runner's safeCommand), so a
// batch of a thousand inserts costs one pass over the gleans, not one per
// insert. Only an insert in a /16 (/48) that holds a glean asks for the pass,
// and only the gleans inside a prefix the batch inserted are looked at.
// ReconcileConnected calls it too, for callers that are not on a worker.
// Nothing forwards between the inserts and the review: both run on the
// worker, in one command.
func (dp *Dataplane) ReviewGleans() {
	for _, fib := range dp.gleanReview4 {
		dp.reviewGleans4(fib)
	}
	clear(dp.gleanReview4)
	dp.gleanReview4 = dp.gleanReview4[:0]
	for _, fib := range dp.gleanReview6 {
		dp.reviewGleans6(fib)
	}
	clear(dp.gleanReview6)
	dp.gleanReview6 = dp.gleanReview6[:0]
}

func (dp *Dataplane) reviewGleans4(fib *V4Fib) {
	var stale []uint32
	fib.reviews++
	for ip := range fib.gleaned {
		if !fib.owesReview(ip) {
			continue
		}
		fib.coverLookups++
		host := fib.routes[v4key{ip, 32}].adj
		cover, ok := fib.coverBelow(ip, 32)
		if a, lc := dp.lifecycleRoute(cover); ok && lc && a.Kind != AdjLocal &&
			!fwdIsObj(host) && int(host) < len(dp.Adj) && dp.Adj[host].IfID == a.IfID {
			continue
		}
		stale = append(stale, ip)
	}
	fib.endReview()
	for _, ip := range stale {
		dp.fibDelete4(fib, ip, 32) // clears the mark
	}
}

func (dp *Dataplane) fibDelete4(fib *V4Fib, prefix uint32, plen uint8) {
	prefix &= plenMask(plen)
	old, had := fib.routes[v4key{prefix, plen}]
	if !had {
		return
	}
	fib.Delete(prefix, plen)
	dp.handleRelease(old.adj)
}

// fibDeleteOwned4 deletes prefix/plen only while the slot still holds what the
// caller put there (owns reports whether the installed forwarding word is the
// caller's). A FIB slot has one occupant but several writers: the RIB, the
// interface lifecycle (connected and local routes), and the routes the config
// programs directly (tunnel egress; next-table leaks too, until they became
// RIB routes). When a prefix changes hands in one commit the new owner
// overwrites the slot, and the old owner's withdrawal then arrives for a route
// that is no longer its own. Deleting unconditionally removed the new owner's
// route: a route moved from one tunnel to another vanished, and a leak that
// became a next-hop route was never installed.
func (dp *Dataplane) fibDeleteOwned4(fib *V4Fib, prefix uint32, plen uint8, owns func(adj uint32) bool) {
	if old, had := fib.routes[v4key{prefix & plenMask(plen), plen}]; had && owns(old.adj) {
		dp.fibDelete4(fib, prefix, plen)
	}
}

// lifecycleRoute returns the adjacency behind a forwarding word when the word
// is a route the interface lifecycle installed for an address: its connected
// route (a glean adjacency, or through a userspace tunnel the interface's
// connected adjacency) or its local host route. Everything else in a table was
// put there by the RIB or by a route the config programs directly.
//
// The two writers meet on one slot whenever a route is configured for a prefix
// that is also connected. The RIB keeps its route out of the table while the
// connected candidate exists and installs it when that candidate goes, and a
// commit tells the RIB first. So the route arrives over the connected one
// before the address is removed. Coming back there are two orders. A commit
// that adds the address (or reverts its removal) installs the address's route
// over the RIB's, and the RIB's withdrawal follows. A commit that failed before
// it removed the address re-adds nothing: the RIB withdraws its route from
// under an address that never left. Each side therefore deletes only what the
// slot says is its own (RemoveInterfaceAddr, DeleteRouteV4ByFib), and a RIB
// withdrawal in favour of an address puts the address's route back when it is
// missing (RestoreAddrRoute4).
func (dp *Dataplane) lifecycleRoute(h uint32) (*Adjacency, bool) {
	if h == 0 || fwdIsObj(h) || int(h) >= len(dp.Adj) {
		return nil, false
	}
	a := &dp.Adj[h]
	return a, a.Kind == AdjGlean || a.Kind == AdjLocal || a.connected
}

// ownsLocal reports whether h is the local host route of an address on ifID.
func (dp *Dataplane) ownsLocal(h uint32, ifID uint16) bool {
	a, ok := dp.lifecycleRoute(h)
	return ok && a.Kind == AdjLocal && a.IfID == ifID
}

// ownsConnected reports whether h is the connected route of an address on ifID.
func (dp *Dataplane) ownsConnected(h uint32, ifID uint16) bool {
	a, ok := dp.lifecycleRoute(h)
	return ok && a.Kind != AdjLocal && a.IfID == ifID
}

// fibDeleteOwned6 is the IPv6 twin of fibDeleteOwned4.
func (dp *Dataplane) fibDeleteOwned6(fib *V6Fib, prefix IP6, plen uint8, owns func(adj uint32) bool) {
	if old, had := fib.routes[v6key{mask6(prefix, plen), plen}]; had && owns(old) {
		dp.fibDelete6(fib, prefix, plen)
	}
}

func (dp *Dataplane) fibInsert6(fib *V6Fib, prefix IP6, plen uint8, adj uint32) {
	prefix = mask6(prefix, plen)
	old, had := fib.routes[v6key{prefix, plen}]
	if had && old == adj {
		if plen == 128 {
			fib.unmarkGlean(prefix) // see fibInsert4
		}
		return
	}
	dp.handleRetain(adj)
	fib.Insert(prefix, plen, adj)
	if had {
		dp.handleRelease(old)
	}
	if plen < 128 && fib.noteInsert(prefix, plen) {
		dp.gleanReview6 = append(dp.gleanReview6, fib)
	}
	if dp.greDecap6 != nil {
		dp.restackGRE6Prefix(fib, prefix, plen) // underlay LPM may have changed
	}
}

// reviewGleans6 is the IPv6 twin of reviewGleans4.
func (dp *Dataplane) reviewGleans6(fib *V6Fib) {
	var stale []IP6
	fib.reviews++
	for ip := range fib.gleaned {
		if !fib.owesReview(ip) {
			continue
		}
		fib.coverLookups++
		host := fib.routes[v6key{ip, 128}]
		cover, ok := fib.coverBelow(ip, 128)
		if a, lc := dp.lifecycleRoute(cover); ok && lc && a.Kind != AdjLocal &&
			!fwdIsObj(host) && int(host) < len(dp.Adj) && dp.Adj[host].IfID == a.IfID {
			continue
		}
		stale = append(stale, ip)
	}
	fib.endReview()
	for _, ip := range stale {
		dp.fibDelete6(fib, ip, 128)
	}
}

func (dp *Dataplane) fibDelete6(fib *V6Fib, prefix IP6, plen uint8) {
	prefix = mask6(prefix, plen)
	old, had := fib.routes[v6key{prefix, plen}]
	if !had {
		return
	}
	fib.Delete(prefix, plen)
	dp.handleRelease(old)
	if dp.greDecap6 != nil {
		dp.restackGRE6Prefix(fib, prefix, plen) // underlay LPM may have changed
	}
}

// --- address lifecycle -------------------------------------------------------

// RemoveInterfaceAddr removes an IPv4 interface address: the /32 local
// route, the connected route, and every glean host route the connected
// subnet accumulated (their next-hop adjacencies and auto-created
// neighbors release with them).
//
// The two routes are deleted only while their slots still hold them. By the
// time a commit removes an address the RIB has already been told, and a route
// configured for the same prefix (a static, a discard) is installed over the
// connected one. Deleting the slot unconditionally removed that route: the RIB
// held it as installed and the table had nothing, until the next restart.
func (dp *Dataplane) RemoveInterfaceAddr(ifID uint16, ip uint32, plen uint8) {
	e := &dp.ifs.entries[ifID]
	for i, a := range e.addrs {
		if a == ip {
			e.addrs = append(e.addrs[:i], e.addrs[i+1:]...)
			break
		}
	}
	fib := dp.ifFib(ifID)
	local := func(h uint32) bool { return dp.ownsLocal(h, ifID) }
	dp.fibDeleteOwned4(fib, ip, 32, local) // local route (specific to this address)
	pfx := ip & plenMask(plen)
	// Keep the connected route (and its neighbors) if another remaining address
	// on this interface still occupies the same subnet — several addresses can
	// share one connected prefix, and removing one must not orphan the others.
	for _, a := range e.addrs {
		if a&plenMask(plen) == pfx {
			return
		}
	}
	dp.RemoveConnected4(ifID, pfx, plen, nil)
}

// RemoveInterfaceAddr6 is the IPv6 twin.
func (dp *Dataplane) RemoveInterfaceAddr6(ifID uint16, ip IP6, plen uint8) {
	e := &dp.ifs.entries[ifID]
	for i, a := range e.addrs6 {
		if a == ip {
			e.addrs6 = append(e.addrs6[:i], e.addrs6[i+1:]...)
			break
		}
	}
	if ip == e.ll6 { // the derived link-local; RemoveInterface's drain lands here too
		e.ll6 = IP6{}
	}
	fib := dp.ifFib6(ifID)
	// Owned deletes, for the reason given on the IPv4 twin.
	local := func(h uint32) bool { return dp.ownsLocal(h, ifID) }
	dp.fibDeleteOwned6(fib, ip, 128, local)
	// A /128 address (a link-local, or a loopback host address) installed no
	// connected prefix, so there is none to clean up -- and its "subnet" is
	// itself, already deleted above. Skipping saves purgeHostRoutes6 a full
	// walk of the table on every link-local removal.
	if plen < 128 {
		pfx := mask6(ip, plen)
		// Keep the connected route if another remaining address shares this
		// subnet (see the IPv4 twin).
		shared := false
		for _, a := range e.addrs6 {
			if mask6(a, plen) == pfx {
				shared = true
				break
			}
		}
		if !shared {
			dp.RemoveConnected6(ifID, pfx, plen, nil)
		}
	}
	// Several interfaces in one table can hold the SAME address: every VLAN
	// unit of a port shares its MAC and therefore its derived link-local, and
	// two interfaces may be configured with the same fe80::1. The local /128
	// is keyed by prefix alone, so the slot holds the route of whichever
	// interface set the address last: the delete above took it from all of
	// them if that was this one -- re-install it for whichever owner is left.
	// Last, so nothing above can remove it again. Without this, deleting a VLAN unit silently
	// stopped the parent port answering its own link-local while ND and
	// `show interfaces` still advertised it.
	if other, ok := dp.ifOtherWithAddr6(ifID, ip); ok {
		dp.fibInsert6(fib, ip, 128, dp.allocAdj(Adjacency{
			Kind: AdjLocal, V6: true, Port: dp.ifs.entries[other].port, IfID: other}))
	}
}

// RemoveConnected4 removes the connected route for pfx/plen from ifID's table,
// with the glean host routes under it, and leaves the interface's addresses
// and their local routes alone.
//
// It is what a change of prefix length needs. 10.0.0.1/24 becoming 10.0.0.1/16
// reaches the dataplane as "add 10.0.0.1/16" followed by "remove 10.0.0.1/24",
// and RemoveInterfaceAddr identifies an address by its IP alone: the second
// step took the address and its local route with it, so the interface stopped
// answering for an address the configuration still gave it.
//
// covered reports a host that another connected prefix of the interface still
// reaches: its host route (and the neighbor behind it) stays, so narrowing or
// widening a subnet does not send every resolved neighbor back through ARP.
// nil covers nothing.
//
// A host that stays was right under the removed prefix, and may not be under
// what covers it now: another interface's connected route between the two
// (one that came back while the removed prefix was still more specific) is
// the longest cover from here on. So the removal owes the gleans inside it
// the batch's review (ReviewGleans), as an insert there would. Without it the
// host route kept the neighbor on this interface for good.
func (dp *Dataplane) RemoveConnected4(ifID uint16, pfx uint32, plen uint8, covered func(h uint32) bool) {
	if int(ifID) >= len(dp.ifs.entries) || plen >= 32 {
		return // a host address has no connected route (AddConnectedV4 refuses one)
	}
	fib := dp.ifFib(ifID)
	pfx &= plenMask(plen)
	k := connected4(fib.ID, pfx, plen)
	dp.dropConnectedClaim(k, ifID)
	dp.purgeHostRoutes4(fib, pfx, plen, ifID, covered)
	dp.fibDeleteOwned4(fib, pfx, plen, func(h uint32) bool { return dp.ownsConnected(h, ifID) })
	if covered != nil && fib.noteInsert(pfx, plen) { // the hosts that stayed are reviewed
		dp.gleanReview4 = append(dp.gleanReview4, fib)
	}
	dp.refillConnected(k) // another interface may still claim the prefix
}

// RemoveConnected6 is the IPv6 twin.
func (dp *Dataplane) RemoveConnected6(ifID uint16, pfx IP6, plen uint8, covered func(h IP6) bool) {
	if int(ifID) >= len(dp.ifs.entries) || plen >= 128 {
		return
	}
	fib := dp.ifFib6(ifID)
	pfx = mask6(pfx, plen)
	k := connected6(fib.ID, pfx, plen)
	dp.dropConnectedClaim(k, ifID)
	dp.purgeHostRoutes6(fib, pfx, plen, ifID, covered)
	dp.fibDeleteOwned6(fib, pfx, plen, func(h uint32) bool { return dp.ownsConnected(h, ifID) })
	if covered != nil && fib.noteInsert(pfx, plen) {
		dp.gleanReview6 = append(dp.gleanReview6, fib)
	}
	dp.refillConnected(k)
}

// purgeHostRoutes4 removes the glean host routes under a connected prefix of
// ifID, except those keep reports (nil keeps none).
//
// It goes by the mark (V4Fib.gleaned), not by what the route looks like. A
// glean's host route is a route to a host through the host itself, and so is
// the /32 of a pod behind its own port, and so is a route configured that way.
// Selecting by that shape took those with the connected prefix. Walking the
// marks also keeps this off the whole table, which matters at a million routes.
func (dp *Dataplane) purgeHostRoutes4(fib *V4Fib, pfx uint32, plen uint8, ifID uint16, keep func(h uint32) bool) {
	var victims []uint32
	for ip := range fib.gleaned {
		if ip&plenMask(plen) != pfx || (keep != nil && keep(ip)) {
			continue
		}
		if r := fib.routes[v4key{ip, 32}]; int(r.adj) < len(dp.Adj) && dp.Adj[r.adj].IfID == ifID {
			victims = append(victims, ip)
		}
	}
	for _, ip := range victims {
		dp.fibDelete4(fib, ip, 32) // clears the mark
	}
}

func (dp *Dataplane) purgeHostRoutes6(fib *V6Fib, pfx IP6, plen uint8, ifID uint16, keep func(h IP6) bool) {
	var victims []IP6
	for ip := range fib.gleaned {
		if mask6(ip, plen) != pfx || (keep != nil && keep(ip)) {
			continue
		}
		if adj := fib.routes[v6key{ip, 128}]; int(adj) < len(dp.Adj) && dp.Adj[adj].IfID == ifID {
			victims = append(victims, ip)
		}
	}
	for _, ip := range victims {
		dp.fibDelete6(fib, ip, 128)
	}
}

// --- interface lifecycle -----------------------------------------------------

// RemoveInterface retires a VLAN subinterface, of a port or of a bond:
// addresses must already be removed (the reconciler's rank ordering
// guarantees routes → addresses → interface). Remaining neighbors on the
// interface are purged. The dense ifID is tombstoned, not reused (Phase 2
// accepted cost).
func (dp *Dataplane) RemoveInterface(ifID uint16) {
	e := &dp.ifs.entries[ifID]
	if e.vlan == 0 {
		return // main interfaces are port-lifetime (replace = port restart)
	}
	if dp.ifL2Bd[ifID] != 0 {
		dp.SetInterfaceL3(ifID)
	}
	for len(e.addrs) > 0 { // defensive: reconciler removes these first
		dp.RemoveInterfaceAddr(ifID, e.addrs[0], 32)
	}
	for len(e.addrs6) > 0 {
		dp.RemoveInterfaceAddr6(ifID, e.addrs6[0], 128)
	}
	dp.dropConnectedClaims(ifID) // the drain above names no connected prefix
	for k, nb := range dp.neighbors {
		if k.ifID == ifID {
			for _, ai := range nb.adjs {
				dp.Adj[ai] = Adjacency{} // defensive; routes are gone
				dp.adjFree = append(dp.adjFree, ai)
			}
			dp.dropNeighbor(k)
		}
	}
	for k, nb := range dp.neighbors6 {
		if k.ifID == ifID {
			for _, ai := range nb.adjs {
				dp.Adj[ai] = Adjacency{}
				dp.adjFree = append(dp.adjFree, ai)
			}
			dp.dropNeighbor6(k)
		}
	}
	// Demux stops immediately, on every port that classifies to this
	// interface: its own, and for a bond's subinterface every member of the
	// bundle. The bundle also forgets it, or the next membership change
	// (SetBondMembers) would classify the vid to this tombstone again.
	ports := []uint16{e.port}
	if bs := e.bond; bs != nil {
		ports = append(ports, bs.members...)
		kept := bs.subs[:0]
		for _, sub := range bs.subs {
			if sub.ifID != ifID {
				kept = append(kept, sub)
			}
		}
		bs.subs = kept
	}
	for _, p := range ports {
		if int(p) < len(dp.ifs.vlans) && dp.ifs.vlans[p] != nil && dp.ifs.vlans[p][e.vlan&0xfff] == ifID+1 {
			dp.ifs.vlans[p][e.vlan&0xfff] = 0
		}
	}
	if int(ifID) < len(dp.ifMpls) {
		dp.ifMpls[ifID] = false // a retired interface stops accepting labels
	}
	dp.SetInterfaceTCPMSS(ifID, 0) // through the setter: it counts the interfaces that clamp
	*e = ifEntry{port: 0xffff}     // tombstone
}

// AdjInUse reports pool occupancy (tests/observability).
func (dp *Dataplane) AdjInUse() (used, free int) {
	return len(dp.Adj) - len(dp.adjFree), len(dp.adjFree)
}
