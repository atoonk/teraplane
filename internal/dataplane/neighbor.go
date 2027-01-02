package dataplane

// IPv4 neighbor subsystem: the neighbor table is control-plane
// state, consulted at ARP rate — never per packet. Resolution flows one
// way: a neighbor event (ARP reply/request/gratuitous, or static config)
// updates the neighbor entry and *pushes* the result into every adjacency
// waiting on it. The per-packet path only ever reads adjacencies.
//
// Lifecycle of a routed packet with an unresolved next hop:
//
//	ip4-lookup -> adjacency (L2Len == 0: incomplete)
//	ip4-rewrite -> arc to ip4-arp instead of tx
//	ip4-arp: emit ARP request (rate-limited per adjacency), DROP the
//	         packet (counted arp-pending; resolution is
//	         expected within one retry, and queueing is a later add)
//	... arp-input learns the reply -> neighbor Reachable ->
//	    adjacency L2 filled in -> subsequent packets forward normally.
//
// Expiry: dynamic entries age out (NeighborTick, which the runner
// calls once a second, and up to ten times for a worker that polls); expiry flips the adjacencies back to incomplete so the
// next packet re-triggers resolution. Static entries never expire.

import (
	"slices"
	"time"
)

// Neighbor states.
const (
	NeighborIncomplete uint8 = iota // next hop referenced by a route; no MAC yet
	NeighborReachable               // learned from ARP; expires
	NeighborStatic                  // configured; never expires
	// NeighborLCP is a kernel neighbor imported by the Linux Control Plane.
	// It never expires on its own (the kernel's netlink events are its
	// lifecycle) and it is DISTINCT from NeighborStatic on purpose: the two
	// used to share a state, so a kernel neighbor going FAILED deleted a
	// neighbor the OPERATOR had pinned in the config -- and unresolved its
	// adjacencies with it, permanently, because on an lcp interface the
	// dataplane cannot re-resolve on its own.
	NeighborLCP
)

// NeighborStateNames for display.
// Indexed by state, so it must stay in step with the constants above --
// examples/router indexes it directly and a short array panics there.
var NeighborStateNames = [...]string{"incomplete", "reachable", "static", "lcp"}

// neighborKey identifies a neighbor: logical interface + IPv4 address.
type neighborKey struct {
	ifID uint16
	ip   uint32
}

// Neighbor is one entry in the neighbor table.
type Neighbor struct {
	MAC     [6]byte
	State   uint8
	Expires time.Time // zero for static
	adjs    []uint32  // adjacencies to update on change (resolution list)
	// incompleteSince is when NeighborTick first saw the entry unresolved
	// (unix nanos; 0 = not seen yet). It times out the glean host route of a
	// destination that never answers; see reapGleanHostRoute and letGo.
	incompleteSince int64
	// primedUntil is when an entry PrimeNeighbors made gives up waiting for
	// an answer (unix nanos; 0 = not such an entry, or answered or claimed
	// since). probedAt is when it was last asked for. neighborprime.go.
	primedUntil int64
	probedAt    int64
}

// NeighborInfo is the observable view of a neighbor (dumps/CLI).
type NeighborInfo struct {
	IfID    uint16
	IP      uint32
	MAC     [6]byte
	State   uint8
	Expires time.Time
}

// ArpStats counts control-plane events (observability; not hot-path).
type ArpStats struct {
	RequestsSent    uint64
	RepliesSent     uint64
	RepliesLearned  uint64
	RequestsLearned uint64 // learned from the sender fields of requests
	Gratuitous      uint64
	Malformed       uint64
	NotForUs        uint64
	// PinOverruled counts dynamic updates a pinned entry refused: a config
	// static or a kernel import already owns that address, so the wire does
	// not get to move it. A sustained rate on an address the operator pinned
	// is what an ARP-spoofing attempt looks like from here -- the defence is
	// working, and this is the only place it says so.
	PinOverruled uint64
	// LearnRefused counts wire learns dropped by the per-interface cache cap
	// (maxLearnedPerIf) -- someone is spraying addresses at us. Surfaced as
	// "arp learn-refused" in show counters; the ND twin is Nd.LearnRefused,
	// and both draw down the same per-interface budget.
	LearnRefused uint64
	// AddrConflict counts ARP frames whose sender address is one of OUR
	// addresses on the interface they arrived on, from a MAC that is not
	// ours: another station is using the router's address. Such a frame is
	// never learned. Surfaced as "arp address-conflict"; a frame that carries
	// our own MAC (our announcement reflected back, an anycast gateway twin)
	// is ignored without being counted.
	AddrConflict uint64
	// RepliesHandedOn counts replies this replica could not keep because the
	// interface is at its learn cap, and passed to its peers as refresh-only:
	// one of them may be the worker that asked. RefreshApplied counts, on the
	// receiving side, the ones that completed an entry. The ARP twins of
	// Nd.AdvHandedOn and Nd.RefreshApplied.
	RepliesHandedOn uint64
	RefreshApplied  uint64
}

const (
	neighborTTL   = 5 * time.Minute // dynamic entry lifetime
	arpRetryEvery = time.Second     // per-adjacency request rate limit
	// maxLearnedPerIf bounds how many neighbors one interface may hold before
	// the dataplane stops accepting NEW ones learned from the wire.
	//
	// Who fills this is not us: ARP requests are broadcast, and on a
	// linux-cp interface the dataplane now learns from every one of them
	// (arpGlean) so its own adjacencies can resolve. A host spraying spoofed
	// sender addresses therefore creates an entry per address. They expire
	// after neighborTTL, so the table is bounded by rate x TTL rather than
	// unbounded -- but at line rate that is a large working set, and the
	// kernel's own gc_thresh used to cap it before the dataplane learned here
	// at all.
	//
	// Only a wire learn is ever refused, and only a wire learn is ever
	// COUNTED. The first cut counted every entry on the interface, which
	// handed the budget to things that are not the attack: 4096 kernel
	// imports, operator statics, or glean host routes (an unresolved /32 per
	// destination, installed by ordinary forwarding and never aged) each
	// exhausted it and silently switched learning off on that interface --
	// spraying DESTINATIONS disabled ARP as effectively as spraying senders,
	// while the counter that was supposed to show it never moved. The budget
	// now tracks exactly what it refuses: entries in NeighborReachable.
	//
	// The budget is per interface and SHARED by IPv4 and IPv6, because an
	// attacker on that segment can spray in either family; two independent
	// 4096s would just be an 8192 that is harder to reason about.
	//
	// A static or an LCP import is the operator or the kernel talking and is
	// always accepted, and nothing is ever EVICTED to make room -- dropping a
	// neighbor a route depends on, to admit a stranger, is the failure this is
	// meant to prevent.
	maxLearnedPerIf = 4096
)

// AddNeighborStatic installs or overwrites a neighbor that never expires
// and immediately resolves any adjacencies waiting on it. This preserves
// the fully static operation mode for tests and benchmarks.
func (dp *Dataplane) AddNeighborStatic(ifID uint16, ip uint32, mac [6]byte) {
	dp.neighborUpdate(ifID, ip, mac, NeighborStatic, time.Time{})
}

// AddNeighborLCP installs a kernel neighbor imported by the Linux Control
// Plane: no expiry (netlink deletion is its lifecycle), but NOT a config
// static -- see NeighborLCP.
func (dp *Dataplane) AddNeighborLCP(ifID uint16, ip uint32, mac [6]byte) {
	dp.neighborUpdate(ifID, ip, mac, NeighborLCP, time.Time{})
}

// DeleteNeighborLCP withdraws a kernel-imported neighbor. It touches ONLY an
// entry in the NeighborLCP state: a config static stays pinned (the kernel
// does not get to unpin the operator), and a wire-learned entry keeps its own
// TTL (a kernel cache eviction is not evidence the neighbor is gone).
//
// "Withdraws" is not always "deletes" -- see withdrawNeighbor.
func (dp *Dataplane) DeleteNeighborLCP(ifID uint16, ip uint32) {
	k := neighborKey{ifID, ip}
	nb := dp.neighbors[k]
	if nb == nil || nb.State != NeighborLCP {
		return
	}
	dp.withdrawNeighbor(k, nb)
}

// withdrawNeighbor drops a neighbor's MAC mapping: the adjacencies waiting on
// it go back to incomplete so traffic re-resolves.
//
// It does NOT necessarily delete the entry, and that distinction is the whole
// point. An entry a route's adjacency points at KEEPS its row (reverted to
// incomplete) so the linkage survives; deleting it orphans that adjacency
// permanently -- nothing re-links it, and the neighbor coming straight back
// creates a fresh entry with an empty resolution list, so the route blackholes
// for as long as the process lives. Only a pure cache entry (no adjacency: a
// gratuitous learn with no route) is actually removed.
//
// NeighborTick reached that conclusion first and wrote it down; the delete
// paths were then written as if it did not apply to them. It applies to every
// withdrawal, whatever the reason -- expiry, a kernel RTM_DELNEIGH, or an
// operator removing a static -- so all of them come through here.
func (dp *Dataplane) withdrawNeighbor(k neighborKey, nb *Neighbor) {
	for _, ai := range nb.adjs {
		dp.unresolveAdjacency(ai)
	}
	if len(nb.adjs) == 0 {
		dp.dropNeighbor(k)
		return
	}
	dp.setNeighborState(k.ifID, nb, NeighborIncomplete)
	nb.Expires = time.Time{}
	nb.MAC = [6]byte{}
}

// setNeighborState moves an entry between states and keeps the per-interface
// learn budget exact. EVERY write to Neighbor.State goes through here (both
// families), so the count cannot drift from the table it describes.
func (dp *Dataplane) setNeighborState(ifID uint16, nb *Neighbor, state uint8) {
	if nb.State == state {
		return
	}
	if nb.State == NeighborReachable {
		dp.learnedDec(ifID)
	}
	if state == NeighborReachable {
		if dp.learnedPerIf == nil {
			dp.learnedPerIf = map[uint16]int{}
		}
		dp.learnedPerIf[ifID]++
	}
	if state != NeighborIncomplete {
		dp.primeAnswered(ifID, nb)
	}
	nb.State = state
	nb.incompleteSince = 0 // a fresh wait starts at the next tick
}

func (dp *Dataplane) learnedDec(ifID uint16) {
	if n := dp.learnedPerIf[ifID]; n <= 1 {
		delete(dp.learnedPerIf, ifID)
	} else {
		dp.learnedPerIf[ifID] = n - 1
	}
}

// neighborUpdate is the single write path into the table: create or
// refresh the entry, then resolve its adjacency list.
// It reports whether the update was APPLIED. A false means the table is
// unchanged -- refused by the cap, or overruled by a static pin or a kernel
// import -- and the caller must not count it as a learn or fan it out to the
// other workers, which would only re-derive the same refusal N times.
func (dp *Dataplane) neighborUpdate(ifID uint16, ip uint32, mac [6]byte, state uint8, expires time.Time) bool {
	if dp.neighbors == nil {
		dp.neighbors = make(map[neighborKey]*Neighbor)
	}
	k := neighborKey{ifID, ip}
	nb := dp.neighbors[k]
	if nb == nil {
		// A NEW learn, and only a learn, is subject to the per-interface cap:
		// it cannot crowd out the neighbors the configuration and the FIB
		// depend on. Static and LCP writes are the operator and the kernel
		// talking, so they are always accepted. Refreshing an entry that
		// already exists is free -- it consumes no new budget.
		if state == NeighborReachable && dp.learnedPerIf[ifID] >= maxLearnedPerIf {
			dp.Arp.LearnRefused++
			return false
		}
		nb = &Neighbor{}
		dp.putNeighbor(k, nb)
	} else if dp.primeOverBudget(ifID, nb, state) {
		dp.Arp.LearnRefused++
		return false
	}
	if nb.State == NeighborStatic && state != NeighborStatic {
		// A statically-configured neighbor is IMMUNE to dynamically-learned
		// changes — that pinning is the whole point. Ignore the dynamic update
		// (do not touch the MAC or adjacencies): otherwise one spoofed gratuitous
		// ARP would redirect the pinned next-hop to an attacker, defeating
		// static-ARP anti-spoofing (only an explicit config change may move it).
		dp.Arp.PinOverruled++
		return false
	}
	if nb.State == NeighborLCP && state == NeighborReachable {
		// The kernel is AUTHORITATIVE for an imported next hop: a wire-learned
		// mapping does not get to move it.
		//
		// This used to take the MAC and keep the LCP state ("the wire is
		// fresher than the kernel cache"), which made ARP spoofing STICKY: an
		// LCP entry never expires, so one forged gratuitous ARP repointed
		// every adjacency at an attacker permanently, while the kernel -- which
		// applies its own gratuitous-ARP defenses -- kept the right MAC and
		// silently disagreed. On a plain interface the same spoof self-heals
		// in neighborTTL. Ignore it; a real change reaches us as a netlink
		// update from the kernel that owns this entry.
		dp.Arp.PinOverruled++
		return false
	}
	nb.MAC = mac
	dp.setNeighborState(ifID, nb, state)
	nb.Expires = expires
	for _, ai := range nb.adjs {
		if !dp.answerLater(ai) {
			dp.resolveAdjacency(ai, mac)
		}
	}
	return true
}

// adjPendCap bounds the packets parked on one incomplete adjacency (the
// kernel's unres_qlen idea, sized small: one RTT of a new flow).
// pendSweepAfter is how long a parked packet may wait for resolution before
// the NeighborTick sweep frees it (comfortably above an ARP round trip).
const (
	adjPendCap     = 8
	pendSweepAfter = 3 * time.Second
)

// parkedShare is the part of a worker's buffers, one in so many, that packets waiting for neighbors may have together.
// adjPendCap alone is no limit: a large subnet has thousands of addresses that nobody answers for, and packets to them
// would take the buffers of all other traffic. With the default pool this is room for 1024 packets. Once half of it is
// taken a neighbor may have one packet only, so that a few that do not answer leave room for the first packet to others.
const parkedShare = 8

// parkPending parks a packet on an incomplete adjacency awaiting neighbor
// resolution instead of dropping it. The caller must have pointed m.NextHop
// at ai already (release re-injects into the family's rewrite node with the
// metadata as-is). Returns false when the queue is full, too many packets wait
// already or the cards need the buffer — the caller drops.
func (dp *Dataplane) parkPending(ai uint32, id BufferID) bool {
	adj := &dp.Adj[ai]
	bufs, room := dp.Pool.chainLen(id), dp.Pool.Cap()/parkedShare
	wait := dp.parked - dp.parkedLate
	if slices.Contains(dp.answered, ai) {
		dp.parkedLate += bufs // it is sent at the end of this run: no more wait than the vector holds
	} else if len(adj.pending) >= adjPendCap || wait+bufs > room || (wait >= room/2 && len(adj.pending) > 0) || dp.Pool.short() {
		return false
	}
	dp.parked += bufs
	if len(adj.pending) == 0 {
		adj.pendingSince = dp.now().UnixNano()
	}
	adj.pending = append(adj.pending, id)
	return true
}

// dropPending frees an adjacency's parked packets (resolution never came:
// expiry sweep, retire, or an explicit unresolve) and counts them.
func (dp *Dataplane) dropPending(adj *Adjacency) {
	for _, id := range adj.pending {
		dp.Drops[ErrArpPending]++
		dp.parked -= dp.Pool.chainLen(id)
		dp.Pool.FreeChain(id)
	}
	adj.pending = nil
}

// releasePending re-injects an adjacency's parked packets into `to` (the
// family's rewrite node), called by resolveAdjacency/resolveAdjacency6 when
// the L2 is known. Within a run of the graph that is not at once: packets of
// the same flow may still be on their way to the adjacency, and would come out
// after the parked ones' successors. A neighbor's answer in a run goes through
// answerLater, and whoever else completes an adjacency while the graph runs
// has to do the same.
func (dp *Dataplane) releasePending(pending []BufferID, to NodeID) {
	if len(pending) == 0 {
		return
	}
	for _, id := range pending {
		dp.parked -= dp.Pool.chainLen(id)
	}
	for len(pending) > 0 {
		f := dp.GetFrame()
		f.N = copy(f.Buffers[:], pending)
		pending = pending[f.N:]
		dp.SendFrame(to, f)
	}
}

// answerLater notes an adjacency whose neighbor has answered while packets are on
// their way through the graph, and reports whether it did. Some of them may be
// past the node that would have them wait. If the ones that wait were sent now
// they would come out behind those, which may be later packets of the same flow.
// So the adjacency stays incomplete, and later packets join the queue.
func (dp *Dataplane) answerLater(ai uint32) bool {
	if !dp.inNode || dp.Adj[ai].L2Len != 0 {
		return false
	}
	if !slices.Contains(dp.answered, ai) {
		dp.answered = append(dp.answered, ai)
		dp.Adj[ai].lastArpReq = dp.now().UnixNano() // the packets that still join the queue need not ask
		for _, id := range dp.Adj[ai].pending {
			dp.parkedLate += dp.Pool.chainLen(id)
		}
	}
	return true
}

// completeAnswered completes the noted adjacencies whose neighbor is still known,
// and reports whether that gave the graph something to run.
func (dp *Dataplane) completeAnswered() bool {
	if len(dp.answered) == 0 {
		return false
	}
	before, v6 := len(dp.pending), false
	// Each leaves the list before it is completed: if that panics, the next run
	// must not come to the same one again, and again. The others stay for it.
	all := dp.answered
	for len(dp.answered) > 0 {
		ai := dp.answered[0]
		dp.answered = dp.answered[1:]
		adj := &dp.Adj[ai]
		nb := dp.neighbors[neighborKey{adj.IfID, adj.NextHopIP}]
		resolve := dp.resolveAdjacency
		if adj.V6 {
			nb = dp.neighbors6[neighbor6Key{adj.IfID, adj.NextHop6}]
			resolve, v6 = dp.resolveAdjacency6, true
		}
		// It may have been taken down or completed since.
		if nb != nil && nb.State != NeighborIncomplete && adj.L2Len == 0 && slices.Contains(nb.adjs, ai) {
			resolve(ai, nb.MAC)
		}
	}
	dp.answered, dp.parkedLate = all[:0], 0
	if v6 && dp.greDecap6 != nil {
		dp.RestackGRE6Tunnels()
	}
	return len(dp.pending) > before
}

// resolveAdjacency completes (or re-completes) an adjacency's L2 header
// with the neighbor MAC, and releases any packets parked on it.
func (dp *Dataplane) resolveAdjacency(ai uint32, mac [6]byte) {
	ifID, nh := dp.Adj[ai].IfID, dp.Adj[ai].NextHopIP
	wasMpls := dp.Adj[ai].Mpls
	pending := dp.Adj[ai].pending
	e := dp.ifs.entries[ifID]
	adj := NewAdjacency(mac, dp.ifMAC(ifID), e.vlan, e.port)
	adj.IfID, adj.NextHopIP = ifID, nh
	// preserve the link type: an MPLS adjacency must come back with EtherType
	// 0x8847 (NewAdjacency stamps IPv4) — read from the OLD adjacency before
	// the overwrite, exactly like IfID/NextHopIP above.
	if wasMpls {
		adj.Mpls = true
		adj.setL2EtherType(EtherTypeMPLS)
	}
	// preserve the egress class: a BVI adjacency must keep its RewriteNextBvi
	// arc (routed traffic bridges into the domain), a loopback its loop arc.
	// NewAdjacency zeroes rwArc, so recompute it exactly as allocAdj does.
	// Otherwise an ARP/ND-resolved BVI/loopback adjacency degrades to plain tx.
	adj.rwArc = dp.rewriteArc(&adj)
	dp.Adj[ai] = adj
	// parked MPLS packets are post-mutation (labels already pushed): they
	// re-enter mpls-output for the L2 finish, never the IPv4 rewrite.
	to := dp.ip4RewriteNode
	if wasMpls {
		to = dp.mplsOutputNode
	}
	dp.releasePending(pending, to)
}

// unresolveAdjacency flips an adjacency back to incomplete (L2Len 0) so
// ip4-rewrite diverts its packets to ip4-arp again. Any parked packets are
// freed (belt-and-braces: parking only happens while incomplete, so the
// queue is normally already empty here).
func (dp *Dataplane) unresolveAdjacency(ai uint32) {
	dp.Adj[ai].L2Len = 0
	dp.Adj[ai].spill = nil // drop any encap rewrite; rw() falls back to inline
	dp.dropPending(&dp.Adj[ai])
}

// LookupNeighbor returns the entry for (ifID, ip), if any.
func (dp *Dataplane) LookupNeighbor(ifID uint16, ip uint32) (Neighbor, bool) {
	nb, ok := dp.neighbors[neighborKey{ifID, ip}]
	if !ok {
		return Neighbor{}, false
	}
	return *nb, true
}

// Neighbors returns a snapshot of the table for display.
func (dp *Dataplane) Neighbors() []NeighborInfo {
	out := make([]NeighborInfo, 0, len(dp.neighbors))
	for k, nb := range dp.neighbors {
		out = append(out, NeighborInfo{IfID: k.ifID, IP: k.ip, MAC: nb.MAC,
			State: nb.State, Expires: nb.Expires})
	}
	return out
}

// NeighborTick looks at every neighbor: it drops packets parked for too long,
// expires dynamic neighbors and lists the glean routes that are due. Call it
// from the runner loop once a second or more often, and ReapGleans in every turn.
func (dp *Dataplane) NeighborTick(now time.Time) {
	look := len(dp.gleansDue) == 0
	for k, nb := range dp.neighbors {
		// Sweep parked packets whose resolution never came (host down, no ARP
		// reply): free them after pendSweepAfter so an unanswered solicit can't
		// hold pool buffers forever. A resolved adjacency has already drained.
		for _, ai := range nb.adjs {
			a := &dp.Adj[ai]
			if len(a.pending) > 0 && now.UnixNano()-a.pendingSince > int64(pendSweepAfter) {
				dp.dropPending(a)
			}
		}
		if nb.State != NeighborStatic && !nb.Expires.IsZero() && now.After(nb.Expires) {
			dp.withdrawNeighbor(k, nb) // keeps route-backed entries; see there
		}
		if nb.State == NeighborIncomplete && nb.unansweredFor(now) > gleanReapAfter && dp.hasGlean(k) {
			ai := dp.ifFib(k.ifID).routes[v4key{k.ip, 32}].adj
			if dp.adjRefs[ai] != 1 {
				dp.reapGleanHostRoute(k) // others use the adjacency, and packets wait there for them
			} else if dp.letGleanGo(nb, ai, now.UnixNano()) && look {
				dp.gleansDue = append(dp.gleansDue, k)
			}
		}
		if dp.primeExpired(k.ifID, nb, now) {
			dp.dropNeighbor(k)
		}
	}
	dp.reapGleans4()
}

// gleanReapAfter is how long a destination on a connected subnet may stay
// unresolved before its glean host route is taken back out of the FIB.
//
// A packet for an address nobody has resolved yet installs a /32 (or /128)
// host route and an incomplete adjacency, so the ARP request has somewhere to
// park the packet. Nothing ever removed that route when no reply came, nor
// when a neighbor that had answered aged out again. The routes are capped per
// table (maxHostRoutes), so 16,384 destinations that do not exist -- one sweep
// of a /18 by anybody who can route a packet through the box -- filled the
// table for as long as the process lived, and from then on every host the
// router had not already resolved was unreachable, on every interface of that
// table, in both directions.
//
// Past this age the parked packets are long gone (pendSweepAfter) and the
// route does nothing but hold a slot. Taking it out costs the next packet for
// that address one more trip through the glean path, which is where it would
// have gone anyway.
const gleanReapAfter = 10 * time.Second

// unansweredFor reports how long an incomplete entry has been waiting, counted
// from the first tick that saw it (so creation sites need no clock).
func (nb *Neighbor) unansweredFor(now time.Time) time.Duration {
	if nb.incompleteSince == 0 {
		nb.incompleteSince = now.UnixNano()
		return 0
	}
	return time.Duration(now.UnixNano() - nb.incompleteSince)
}

// reapGleanHostRoute removes the glean-installed /32 of an unresolved
// destination. The route holds one reference on the adjacency: if it was the
// last, the adjacency retires and takes the auto-created neighbor entry with
// it (adjRelease). A next hop that a configured or learned route also points
// at keeps its adjacency and its entry, and only gives the host-route slot
// back.
//
// Only a route the glean path marked is a glean's (V4Fib.gleaned). This used
// to go by the adjacency instead: a next-hop adjacency on this interface whose
// next hop is the destination. A pod's /32 behind its own port is exactly
// that, with no glean anywhere near it, and a pod that sent nothing for
// gleanReapAfter lost the only route to it, for as long as it stayed attached.
func (dp *Dataplane) reapGleanHostRoute(k neighborKey) {
	if dp.hasGlean(k) {
		dp.fibDelete4(dp.ifFib(k.ifID), k.ip, 32) // clears the mark
	}
}

// hasGlean says whether the host route to this neighbor is a glean's.
func (dp *Dataplane) hasGlean(k neighborKey) bool {
	fib := dp.ifFib(k.ifID)
	if _, glean := fib.gleaned[k.ip]; !glean {
		return false // no route, or somebody's route to that address
	}
	// Or it is a glean's through another interface of this table.
	r := fib.routes[v4key{k.ip, 32}]
	return int(r.adj) < len(dp.Adj) && dp.Adj[r.adj].IfID == k.ifID
}

// letGo is the incompleteSince of a neighbor whose glean route is due: it has
// waited since 1970. A neighbor that is also the next hop of an MPLS route
// outlives its glean route and keeps this. If it gets a new one, the packet that
// made the route has asked for it, and that one stays.
const letGo = 1

// letGleanGo makes a neighbor whose glean route is due look as if the route were
// gone already, because its turn may come much later. The packets that wait for
// it are dropped, and the next one asks for it at once. It returns false if one
// has asked since the neighbor was let go. Then it is like a new neighbor with a
// new route, and both stay: it waits since the given time, or since the next
// tick if that is 0. ai is the route's adjacency, which nothing else uses.
func (dp *Dataplane) letGleanGo(nb *Neighbor, ai uint32, since int64) bool {
	adj := &dp.Adj[ai]
	if nb.incompleteSince != letGo {
		nb.incompleteSince = letGo
		dp.dropPending(adj)
		adj.lastArpReq = 0
		return true
	}
	if adj.lastArpReq != 0 {
		nb.incompleteSince = since
		return false
	}
	return true
}

// reapsPerTurn is how many glean routes of each family ReapGleans takes out.
const reapsPerTurn = 16

// ReapGleans takes out some of the glean routes that the neighbor ticks have let
// go. Call it in every turn of the loop that runs the vectors. Addresses that
// one sweep asked for time out together, and taking a route out takes 1 to 3
// microseconds in a table with thousands: when the tick took out all, with 4,000
// of them, the worker did nothing else for 10 milliseconds, and the card's
// receive ring overflowed.
//
// The lists say only where to look, and a route goes only if its neighbor is
// still let go. They are taken from the end, so a tick adds nothing to a list
// that is not done yet: the first ones would wait for ever, and some would be in
// it twice. A full table (maxHostRoutes) takes 1,024 turns.
func (dp *Dataplane) ReapGleans() {
	dp.reapGleans4()
	dp.reapGleans6()
}

func (dp *Dataplane) reapGleans4() {
	for n := 0; n < reapsPerTurn && len(dp.gleansDue) > 0; n++ {
		last := len(dp.gleansDue) - 1
		k := dp.gleansDue[last]
		dp.gleansDue = dp.gleansDue[:last]
		dp.reapLetGo(k)
	}
}

// reapLetGo takes out the glean route of a neighbor that was let go, unless it
// was asked for since. Its turn comes early if another route gets this neighbor
// as its next hop: once both use the adjacency, nobody can tell which of them
// asked, or for which a packet waits.
func (dp *Dataplane) reapLetGo(k neighborKey) {
	if nb := dp.neighbors[k]; nb != nil && nb.incompleteSince == letGo && dp.hasGlean(k) &&
		dp.letGleanGo(nb, dp.ifFib(k.ifID).routes[v4key{k.ip, 32}].adj, 0) {
		dp.reapGleanHostRoute(k)
	}
}

func (dp *Dataplane) reapLetGo6(k neighbor6Key) {
	if nb := dp.neighbors6[k]; nb != nil && nb.incompleteSince == letGo && dp.hasGlean6(k) &&
		dp.letGleanGo(nb, dp.ifFib6(k.ifID).routes[v6key{k.ip, 128}], 0) {
		dp.reapGleanHostRoute6(k)
	}
}

func (dp *Dataplane) reapGleans6() {
	for n := 0; n < reapsPerTurn && len(dp.gleansDue6) > 0; n++ {
		last := len(dp.gleansDue6) - 1
		k := dp.gleansDue6[last]
		dp.gleansDue6 = dp.gleansDue6[:last]
		dp.reapLetGo6(k)
	}
}

// AddRouteVia installs prefix/16 -> next-hop IP on a logical interface —
// a compatibility shim over AddRouteV4 kept for the older tests and
// harnesses that think in /16s. New code should call AddRouteV4 with an
// explicit prefix length.
func (dp *Dataplane) AddRouteVia(prefix uint16, nexthop uint32, ifID uint16) {
	dp.AddRouteV4(uint32(prefix)<<16, 16, nexthop, ifID)
}

// --- cross-worker neighbor publication (multi-queue dynamic ARP/ND) ----------
//
// Each worker owns an independent Dataplane replica, so a dynamically-learned
// neighbor (an ARP/ND reply, which under RSS reaches only one queue) resolves
// adjacencies on that worker alone. The runner sets NeighborPublish so the
// learner fans the result to every replica; ApplyNeighborEvent is the peer-side
// apply, which updates local state WITHOUT re-emitting (so it can never loop).

// NeighborEvent is one dynamically-learned neighbor update to fan to peers.
type NeighborEvent struct {
	IfID    uint16
	V6      bool
	IP4     uint32
	IP6     IP6
	MAC     [6]byte
	State   uint8
	Expires time.Time
	// RefreshOnly says this update may update an entry that already exists but
	// must never create one.
	//
	// It exists for IPv6 neighbor advertisements, and for an ARP reply that
	// the learn cap refused on the replica it reached (see arpLearn). RFC 4861 7.2.5 forbids an
	// advertisement from creating an entry, and processND enforces that -- but
	// per REPLICA, and a replica is not a node. The solicitation is sent by
	// whichever worker gleaned the next hop (for a host-stack next hop, always
	// worker 0), while the answer comes back on whatever queue the NIC hashed
	// it to. Refusing it there and staying silent leaves the soliciting worker
	// waiting for ever, which on a 12-queue NIC is the overwhelmingly likely
	// outcome. Publishing it as refresh-only keeps the RFC's rule intact for
	// the node -- no replica creates anything -- while letting the one replica
	// that DID solicit hear the answer.
	RefreshOnly bool
	// NoOverride travels with a refresh-only event: the advertisement it came
	// from had its Override flag clear, so the replica applying it must not
	// let it move a reachable entry to a different MAC. See neighbor6Advert.
	NoOverride bool
	// LossRev is the loss stamp of the interface that the learner had cleaned
	// up after when it learned this (lossApplied). An event that is still
	// queued when the link is lost was learned before the loss, and a replica
	// that has cleaned up after that loss refuses it (ApplyNeighborEvent),
	// whether it arrives while the link is down or after it is back.
	LossRev uint64
}

// emitNeighbor4 publishes a learned IPv4 neighbor (no-op when standalone).
func (dp *Dataplane) emitNeighbor4(ifID uint16, ip uint32, mac [6]byte, state uint8, exp time.Time) {
	if dp.NeighborPublish != nil {
		dp.NeighborPublish(NeighborEvent{IfID: ifID, IP4: ip, MAC: mac, State: state, Expires: exp, LossRev: dp.lossApplied(ifID)})
	}
}

// emitNeighbor6 publishes a learned IPv6 neighbor (no-op when standalone).
func (dp *Dataplane) emitNeighbor6(ifID uint16, ip IP6, mac [6]byte, state uint8, exp time.Time) {
	if dp.NeighborPublish != nil {
		dp.NeighborPublish(NeighborEvent{IfID: ifID, V6: true, IP6: ip, MAC: mac, State: state, Expires: exp, LossRev: dp.lossApplied(ifID)})
	}
}

// emitNeighbor4Refresh publishes an ARP reply this replica could not keep (the
// learn cap) for the peer that is waiting on it. See arpLearn.
func (dp *Dataplane) emitNeighbor4Refresh(ifID uint16, ip uint32, mac [6]byte, exp time.Time) {
	if dp.NeighborPublish != nil {
		dp.NeighborPublish(NeighborEvent{IfID: ifID, IP4: ip, MAC: mac, Expires: exp, RefreshOnly: true, LossRev: dp.lossApplied(ifID)})
	}
}

// emitNeighbor6Refresh publishes an advertisement this replica could not use
// because it holds no entry for the target. See NeighborEvent.RefreshOnly.
func (dp *Dataplane) emitNeighbor6Refresh(ifID uint16, ip IP6, mac [6]byte, exp time.Time, override bool) {
	if dp.NeighborPublish != nil {
		// No State: the refresh branch of ApplyNeighborEvent does not read one
		// (neighbor6Advert always resolves to Reachable), and a field written
		// but never read is a trap for whoever edits this next.
		dp.NeighborPublish(NeighborEvent{IfID: ifID, V6: true, IP6: ip, MAC: mac,
			Expires: exp, RefreshOnly: true, NoOverride: !override, LossRev: dp.lossApplied(ifID)})
	}
}

// ApplyNeighborEvent applies a peer's published neighbor learning to this replica
// (resolving its own waiting adjacencies). It never re-publishes — the same
// update reaches every replica exactly once, from the runner's fan-out.
//
// An event learned before a loss of its interface's link that this replica
// has cleaned up after (ev.LossRev older than lossApplied) is refused: the
// station it names may not be the one there now. The learner had cleaned up
// after that loss, or will, before it learns again: the plan reaches every
// replica in one fan-out, and the fan-out of the events is another, after it
// (Runner.ExecEach), so a replica is never behind the learner it hears from.
// A configured neighbor and one imported from the kernel are not events.
func (dp *Dataplane) ApplyNeighborEvent(ev NeighborEvent) {
	if ev.LossRev < dp.lossApplied(ev.IfID) {
		return
	}
	switch {
	case ev.V6 && ev.RefreshOnly:
		if dp.neighbor6Advert(ev.IfID, ev.IP6, ev.MAC, ev.Expires, !ev.NoOverride) == advertApplied {
			dp.Nd.RefreshApplied++
		}
	case ev.V6:
		dp.neighbor6Update(ev.IfID, ev.IP6, ev.MAC, ev.State, ev.Expires)
	case ev.RefreshOnly:
		if dp.neighbors[neighborKey{ev.IfID, ev.IP4}] != nil &&
			dp.neighborUpdate(ev.IfID, ev.IP4, ev.MAC, NeighborReachable, ev.Expires) {
			dp.Arp.RefreshApplied++
		}
	default:
		dp.neighborUpdate(ev.IfID, ev.IP4, ev.MAC, ev.State, ev.Expires)
	}
}

// ProbeNeighbor4 emits an ARP request for one next-hop on one interface,
// driven by the control plane rather than by a packet.
//
// The packet path only ever resolves a next-hop it is ALREADY forwarding to:
// ip4-rewrite diverts to ip4-arp when the adjacency is incomplete. For a
// forwarding-group member (docs/DESIGN-IBF.md) that is a closed loop. A member
// whose next-hop has not resolved is judged unhealthy, an unhealthy member is
// excluded from every bucket table, and an excluded member receives no packets
// to divert — so nothing ever asks. Without a push from outside, a configured
// member stays down for ever on a cold boot with no BGP session and no static
// neighbour, and goes down again five minutes after the last traffic when the
// dynamic entry ages out.
//
// Caller-rate-limited: this sends a packet every time it is called.
func (dp *Dataplane) ProbeNeighbor4(ifID uint16, ip uint32) {
	if int(ifID) >= len(dp.ifs.entries) || ip == 0 {
		return
	}
	dp.sendArpRequest(ifID, ip)
}

// ProbeNeighbor6 is the IPv6 twin: a neighbor solicitation for one next-hop.
func (dp *Dataplane) ProbeNeighbor6(ifID uint16, ip IP6) {
	if int(ifID) >= len(dp.ifs.entries) {
		return
	}
	dp.sendNS(ifID, ip)
}

// putNeighbor inserts a neighbor. Insertion itself consumes no budget -- an
// entry is born NeighborIncomplete and only setNeighborState charges it.
func (dp *Dataplane) putNeighbor(k neighborKey, nb *Neighbor) {
	dp.neighbors[k] = nb
	if dp.neighborsOn == nil {
		dp.neighborsOn = make(map[uint16]map[uint32]struct{})
	}
	on := dp.neighborsOn[k.ifID]
	if on == nil {
		on = make(map[uint32]struct{})
		dp.neighborsOn[k.ifID] = on
	}
	on[k.ip] = struct{}{}
}

// dropNeighbor removes a neighbor and returns its budget if it held any.
// Every deletion from dp.neighbors goes through here so the count cannot
// drift from the table.
func (dp *Dataplane) dropNeighbor(k neighborKey) {
	nb, ok := dp.neighbors[k]
	if !ok {
		return
	}
	if nb.State == NeighborReachable {
		dp.learnedDec(k.ifID)
	}
	dp.primeForget(k.ifID, nb)
	delete(dp.neighbors, k)
	if on := dp.neighborsOn[k.ifID]; on != nil {
		if delete(on, k.ip); len(on) == 0 {
			delete(dp.neighborsOn, k.ifID)
		}
	}
}
