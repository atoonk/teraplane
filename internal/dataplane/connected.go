package dataplane

import (
	"net/netip"
	"slices"
)

// ConnectedKey names one base connected route, never a local host route.
type ConnectedKey struct {
	Table  FibID
	Prefix netip.Prefix
}

type ConnectedOwner struct {
	IfID   uint16
	Active bool
}

// ConnectedPlan is immutable after publication and shared by all workers.
// Down includes interfaces without addresses: a lease or a VRRP takeover
// can add a new prefix on one before the next engine sync.
//
// Rev is the publisher's stamp: two plans with the same non-zero Rev have
// the same content, so a worker that applied one skips the other. Zero is
// an unstamped plan, which is always applied.
//
// LossRev is the stamp of the last loss of each interface's link, for every
// interface that has one, up again or not (runner.OperLink.LossRev). Stamps
// only grow, so one greater than the worker last applied for an interface is
// a loss it has not cleaned up after, though the plans it was given may never
// have had the interface Down: a loss and its recovery can reach the engine
// as one view.
type ConnectedPlan struct {
	Rev     uint64
	Slots   map[ConnectedKey]ConnectedOwner
	Down    map[uint16]bool
	LossRev map[uint16]uint64
}

// connectedClaim is one interface's claim to a connected prefix: it holds an
// address in it. tunnel says the subnet is reached through a userspace tunnel.
type connectedClaim struct {
	ifID   uint16
	tunnel bool
}

func connected4(id FibID, ip uint32, plen uint8) ConnectedKey {
	a := netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)})
	return ConnectedKey{id, netip.PrefixFrom(a, int(plen)).Masked()}
}

func connected6(id FibID, ip IP6, plen uint8) ConnectedKey {
	return ConnectedKey{id, netip.PrefixFrom(netip.AddrFrom16(ip), int(plen)).Masked()}
}

// The lifecycle owns the exact claims. Remember a claim even when its
// interface is down or another owner wins. Several addresses in a subnet
// share it; the lifecycle retires it when the last one leaves. An IP alone
// is insufficient evidence (a /16 can survive removal of a /24).
//
// A key's claims are kept in interface order, so the claim that stands in
// for an unavailable owner (standIn) is the same one on every worker.
func (dp *Dataplane) addConnected(k ConnectedKey, ifID uint16, tunnel bool) {
	if dp.connectedClaims == nil {
		dp.connectedClaims = make(map[ConnectedKey][]connectedClaim)
	}
	claims := dp.connectedClaims[k]
	at, found := slices.BinarySearchFunc(claims, ifID, func(c connectedClaim, id uint16) int { return int(c.ifID) - int(id) })
	if found {
		claims[at].tunnel = tunnel
	} else {
		dp.connectedClaims[k] = slices.Insert(claims, at, connectedClaim{ifID, tunnel})
	}
	dp.restoreConnected(k, ifID)
}

// dropConnectedClaim forgets one claim and reports whether it existed.
func (dp *Dataplane) dropConnectedClaim(k ConnectedKey, ifID uint16) bool {
	claims := dp.connectedClaims[k]
	for i, c := range claims {
		if c.ifID != ifID {
			continue
		}
		if len(claims) == 1 {
			delete(dp.connectedClaims, k)
		} else {
			dp.connectedClaims[k] = slices.Delete(claims, i, i+1)
		}
		return true
	}
	return false
}

// connectedClaimed reports whether ifID claims k and may hold its route now:
// the interface exists, is not down in the plan, and is bound to k's table (a
// claim can outlive a table move until the move re-adds the address).
func (dp *Dataplane) connectedClaimed(k ConnectedKey, ifID uint16) (tunnel, ok bool) {
	for _, c := range dp.connectedClaims[k] {
		if c.ifID == ifID {
			return c.tunnel, dp.connectedUsable(k, ifID)
		}
	}
	return false, false
}

func (dp *Dataplane) connectedUsable(k ConnectedKey, ifID uint16) bool {
	if dp.connectedPlan.Down[ifID] || int(ifID) >= len(dp.ifs.entries) {
		return false
	}
	if k.Prefix.Addr().Is6() {
		return dp.ifFib6(ifID) == dp.v6Fibs[dp.V6FibIndex(k.Table)]
	}
	return dp.ifFib(ifID) == dp.v4Fibs[dp.V4FibIndex(k.Table)]
}

// standIn is the claim that holds a slot whose selected owner cannot: the
// lowest interface with a usable claim. The engine selects among the
// interfaces it mirrors into the RIB. A hot-plugged port's address has no
// mirror, so when it shares a subnet with a configured port the plan names
// the configured one, and says only that the subnet is unavailable when that
// port loses its link.
func (dp *Dataplane) standIn(k ConnectedKey) (c connectedClaim, ok bool) {
	for _, c := range dp.connectedClaims[k] {
		if dp.connectedUsable(k, c.ifID) {
			return c, true
		}
	}
	return connectedClaim{}, false
}

// A brand-new subnet may arrive before its mirror. Until the engine
// selects an owner, let the lifecycle install it on an eligible interface.
// Where the engine has selected, its owner holds the slot, or a stand-in.
// Whether ifID is down is decided where the route is installed
// (connectedUsable), for whichever interface that turns out to be.
func (dp *Dataplane) restoreConnected(k ConnectedKey, ifID uint16) {
	owner, managed := dp.connectedPlan.Slots[k]
	if !managed {
		owner = ConnectedOwner{IfID: ifID, Active: true}
	}
	dp.reconcileConnected(k, owner)
}

// refillConnected hands a slot the lifecycle has just emptied to whoever
// should hold it now: a claim was retired while its route was the one
// installed, and another interface still claims the prefix.
func (dp *Dataplane) refillConnected(k ConnectedKey) {
	if _, held := dp.connectedSlot(k); !held {
		dp.reconcileConnected(k, dp.connectedPlan.Slots[k])
	}
}

// connectedSlot returns what k's FIB slot holds.
func (dp *Dataplane) connectedSlot(k ConnectedKey) (h uint32, held bool) {
	plen := uint8(k.Prefix.Bits())
	if k.Prefix.Addr().Is6() {
		h, held = dp.v6Fibs[dp.V6FibIndex(k.Table)].routes[v6key{IP6(k.Prefix.Addr().As16()), plen}]
		return h, held
	}
	r, held := dp.v4Fibs[dp.V4FibIndex(k.Table)].routes[v4key{be32Addr(k.Prefix.Addr()), plen}]
	return r.adj, held
}

// ReconcileConnected is called on the worker before applying ordinary RIB
// deltas. A mirror-only change (including a transfer between owners) has no
// such delta. Absent prefixes are still retired by the address lifecycle.
//
// An interface that this plan takes down, and the plan before did not, also
// loses what it learned of its neighbors (forgetLearnedNeighbors). So does
// one whose loss stamp is greater than the one this worker last applied
// (lossApplied), Down or not: a later Up never cancels the cleanup of a loss.
// A fresh worker has applied nothing and learned nothing, so the first plan
// it applies forgets nothing that matters.
//
// A plan this worker has applied is not walked again: every other change to
// a slot (a claim added or retired, a RIB route that yields) settles that
// slot where it happens. The stamp is recorded after the walk, so a walk
// that did not finish is repeated.
func (dp *Dataplane) ReconcileConnected(plan ConnectedPlan) {
	if plan.Rev != 0 && plan.Rev == dp.connectedWalked.Rev {
		return
	}
	var lost map[uint16]bool // interfaces this plan takes down, or that were lost since
	for id, down := range plan.Down {
		if down && !dp.connectedWalked.Down[id] {
			if lost == nil {
				lost = make(map[uint16]bool)
			}
			lost[id] = true
		}
	}
	for id, rev := range plan.LossRev {
		if rev > dp.lossApplied(id) {
			if lost == nil {
				lost = make(map[uint16]bool)
			}
			lost[id] = true
		}
	}
	dp.connectedPlan = plan
	for k, owner := range plan.Slots {
		dp.reconcileConnected(k, owner)
	}
	if lost != nil {
		dp.forgetLearnedNeighbors(lost)
	}
	for id, rev := range plan.LossRev {
		if rev > dp.lossApplied(id) {
			if int(id) >= len(dp.lossRevs) {
				dp.lossRevs = append(dp.lossRevs, make([]uint64, int(id)+1-len(dp.lossRevs))...)
			}
			dp.lossRevs[id] = rev
		}
	}
	dp.connectedWalked = plan
	dp.ReviewGleans()
}

// lossApplied is the loss stamp of an interface this worker last forgot its
// neighbors for (ConnectedPlan.LossRev), zero for none.
func (dp *Dataplane) lossApplied(ifID uint16) uint64 {
	if int(ifID) < len(dp.lossRevs) {
		return dp.lossRevs[ifID]
	}
	return 0
}

// LossApplied is lossApplied, for tests in other packages that run on the
// worker (Exec): what a neighbor learned there now is stamped with.
func (dp *Dataplane) LossApplied(ifID uint16) uint64 { return dp.lossApplied(ifID) }

// Reconcile only connected slots. In particular a Down cannot remove a
// static installed in the same slot. An Up can take it back only if the
// exact address claim is still here, in this table. A later RIB delete
// leaves that lifecycle route alone (DeleteRouteV4ByFib and its v6 twin).
//
// When the owner cannot hold the slot (none selected, or it is down), a
// stand-in does, but only in a slot that is empty or already connected: a
// route the RIB installed there while the prefix was unavailable is what
// the RIB believes is forwarding.
func (dp *Dataplane) reconcileConnected(k ConnectedKey, owner ConnectedOwner) {
	plen := uint8(k.Prefix.Bits())
	v6 := k.Prefix.Addr().Is6()
	var f4 *V4Fib
	var f6 *V6Fib
	var p4 uint32
	var p6 IP6
	if v6 {
		p6 = IP6(k.Prefix.Addr().As16())
		f6 = dp.v6Fibs[dp.V6FibIndex(k.Table)]
	} else {
		p4 = be32Addr(k.Prefix.Addr())
		f4 = dp.v4Fibs[dp.V4FibIndex(k.Table)]
	}
	old, occupied := dp.connectedSlot(k)
	a, held := dp.lifecycleRoute(old) // held: a connected route is installed
	held = held && a.Kind != AdjLocal

	id := owner.IfID
	tunnel, install := false, false
	if owner.Active {
		tunnel, install = dp.connectedClaimed(k, id)
	}
	if !install && (held || !occupied) {
		// Also when the owner has not added its address yet: the interface
		// that holds the route claims it still, and keeps it until then.
		if c, ok := dp.standIn(k); ok {
			id, tunnel, install = c.ifID, c.tunnel, true
		}
	}
	if held {
		if install && a.IfID == id {
			return
		}
		if v6 {
			dp.purgeHostRoutes6(f6, p6, plen, a.IfID, nil)
			if !install {
				dp.fibDelete6(f6, p6, plen)
			}
		} else {
			dp.purgeHostRoutes4(f4, p4, plen, a.IfID, nil)
			if !install {
				dp.fibDelete4(f4, p4, plen)
			}
		}
	}
	if !install {
		return
	}
	var adj uint32
	if tunnel {
		adj = dp.tunnelConnAdj(id, v6)
	} else {
		adj = dp.allocAdj(Adjacency{Kind: AdjGlean, V6: v6, Port: dp.ifs.entries[id].port, IfID: id})
	}
	if v6 {
		dp.fibInsert6(f6, p6, plen, adj)
	} else {
		dp.fibInsert4(f4, p4, plen, adj)
	}
}

// dropConnectedClaims retires every claim of an interface that is going
// away, with its connected routes and the host routes under them, and lets
// another claim take each slot. The address drain of a teardown cannot do
// it: it removes addresses as host addresses, which name no connected
// prefix.
func (dp *Dataplane) dropConnectedClaims(ifID uint16) {
	var keys []ConnectedKey
	for k, claims := range dp.connectedClaims {
		for _, c := range claims {
			if c.ifID == ifID {
				keys = append(keys, k)
				break
			}
		}
	}
	for _, k := range keys {
		dp.dropConnectedClaim(k, ifID)
		plen := uint8(k.Prefix.Bits())
		owns := func(h uint32) bool { return dp.ownsConnected(h, ifID) }
		if k.Prefix.Addr().Is6() {
			fib, p := dp.v6Fibs[dp.V6FibIndex(k.Table)], IP6(k.Prefix.Addr().As16())
			dp.purgeHostRoutes6(fib, p, plen, ifID, nil)
			dp.fibDeleteOwned6(fib, p, plen, owns)
		} else {
			fib, p := dp.v4Fibs[dp.V4FibIndex(k.Table)], be32Addr(k.Prefix.Addr())
			dp.purgeHostRoutes4(fib, p, plen, ifID, nil)
			dp.fibDeleteOwned4(fib, p, plen, owns)
		}
		dp.refillConnected(k)
	}
}

// forgetLearnedNeighbors drops what ARP and ND learned on interfaces that
// have just lost their link. Whoever answers there when the link returns
// may be another station, so the next packet must ask again: the entries
// would otherwise keep forwarding to the old address until they age out
// (neighborTTL). The adjacencies of a route that is still installed go back
// to incomplete (withdrawNeighbor), IP and MPLS alike.
//
// Packets parked for an answer on such an interface are freed and counted:
// an answer that arrives after the link returned was not meant for them.
//
// An entry asked for while the link waited out its up hold (PrimeNeighbors)
// and not answered is dropped, or left to its route when one has claimed it:
// the asking was for the link that is gone.
//
// A configured neighbor stays, as it does when it ages. So does one imported
// from the kernel (NeighborLCP): the kernel owns its lifetime and withdraws
// it by netlink.
//
// Only the lost interfaces' entries are walked (neighborsOn): a loss on an
// interface with nothing learned costs nothing, however many neighbors the
// others have. An entry dropped in the walk leaves the index as it goes,
// which a range over a Go map allows.
func (dp *Dataplane) forgetLearnedNeighbors(lost map[uint16]bool) {
	for id := range lost {
		for ip := range dp.neighborsOn[id] {
			k := neighborKey{id, ip}
			nb := dp.neighbors[k]
			if nb == nil {
				continue
			}
			switch dp.freeParked(nb) {
			case NeighborReachable:
				dp.withdrawNeighbor(k, nb)
			case NeighborIncomplete:
				if dp.primeCancelled(k.ifID, nb) {
					dp.dropNeighbor(k)
				}
			}
		}
		for ip := range dp.neighbors6On[id] {
			k := neighbor6Key{id, ip}
			nb := dp.neighbors6[k]
			if nb == nil {
				continue
			}
			switch dp.freeParked(nb) {
			case NeighborReachable:
				dp.withdrawNeighbor6(k, nb)
			case NeighborIncomplete:
				if dp.primeCancelled(k.ifID, nb) {
					dp.dropNeighbor6(k)
				}
			}
		}
	}
}

// freeParked frees the packets parked on a neighbor's adjacencies and
// returns the neighbor's state. Only an unresolved neighbor has any.
func (dp *Dataplane) freeParked(nb *Neighbor) uint8 {
	for _, ai := range nb.adjs {
		dp.dropPending(&dp.Adj[ai])
	}
	return nb.State
}
