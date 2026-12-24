package dataplane

// Forwarding tables.
//
// Families (L2 bridge tables, IPv4 FIBs, IPv6 FIBs) are separate concrete
// types: their keys, lookup algorithms, and results differ too much for a
// useful generic abstraction. What they share is convention, not code:
//
//   - every family has multiple instances (VRFs / bridge domains)
//   - an instance has an external TABLE ID (sparse, operator-facing, e.g.
//     "VRF 10") resolved once at configuration time, and an internal
//     INDEX (dense, hot-path) — packets only ever see the index
//   - logical interfaces bind to an instance through a dense
//     ifID -> index array (one load per packet)
//   - L3 lookups resolve to indexes into the shared adjacency pool
//
// Only the IPv4 family is implemented here. IPv6 would follow the same
// shape with a 128-bit key walk; an L2 table is keyed (MAC, bridge domain)
// and returns a port/interface rather than an adjacency — see
// docs/DESIGN-FIB.md.
//
// The IPv4 FIB is a 16-8-8 multibit trie: a 65536-slot root ply indexed by the
// top 16 destination bits, then up to two 256-slot plies for bits 16..23 and
// 24..31. Routes with plen <= 16 therefore cost exactly ONE array load —
// identical to the old /16-only table — /17..24 two, /25..32 three. Each
// instance costs ~256 KB idle. Inserts expand ("leaf push") the prefix over the
// slots it covers, never overwriting a more-specific entry; deletes re-cover
// the range from the next-best route in the control-plane store. If lookup ever
// dominates a profile, DIR-24-8 (one load to /24, but tens of MB per instance)
// is the drop-in alternative behind the same methods.

import (
	"github.com/atoonk/teraplane/internal/wire"
	"slices"
)

// FibID is the external, operator-facing table id (VRF number).
type FibID uint32

// trie leaf encoding: 0 = empty; even = adjacency index << 1; odd = child
// ply index << 1 | 1.
const (
	leafEmpty = uint32(0)
)

func leafAdj(adj uint32) uint32  { return adj << 1 }
func leafPly(ply uint32) uint32  { return ply<<1 | 1 }
func leafIsPly(l uint32) bool    { return l&1 == 1 }
func leafGetAdj(l uint32) uint32 { return l >> 1 }
func leafGetPly(l uint32) uint32 { return l >> 1 }

type ply struct {
	leaves [256]uint32
	plens  [256]uint8 // prefix length that wrote each leaf (cover priority)
}

// inherited reports whether the ply holds nothing of its own: every slot is the
// same leaf, none is a child ply, and the prefix that wrote them is no longer
// than parentMax, the longest prefix the PARENT level resolves. Such a ply is
// 256 pushed-down copies of one covering route (or 256 empty slots) and says
// nothing its parent slot could not say alone.
//
// The plen test keeps routes of this level where they are: two /17s with one
// next hop fill a ply with identical slots too. Folding them would still look
// up correctly, but it would leave a /17 in a root slot, which no insert ever
// produces, and withdrawing one of them would unfold what the last delete
// folded.
func (p *ply) inherited(parentMax uint8) (leaf uint32, plen uint8, ok bool) {
	leaf, plen = p.leaves[0], p.plens[0]
	if leafIsPly(leaf) || plen > parentMax {
		return 0, 0, false
	}
	// All 256 alike means every slot equals its neighbour: slots 1..255 against
	// slots 0..254, as two block compares. This runs on every delete of a
	// route longer than /16, and a slot-by-slot loop cost more than the delete.
	if *(*[255]uint32)(p.leaves[1:]) != *(*[255]uint32)(p.leaves[:255]) ||
		*(*[255]uint8)(p.plens[1:]) != *(*[255]uint8)(p.plens[:255]) {
		return 0, 0, false
	}
	return leaf, plen, true
}

// plyPool owns a trie's child plies. Leaves name a ply by its index in plies;
// a freed index holds nil and waits in freePlies for reuse.
//
// Plies used to be allocated and never given back: deleting a route emptied its
// slots and left the plies standing. A table that had held a million IPv6 /48s
// kept 1.35 GB per worker after the last one was withdrawn, and host routes
// that came and went (ARP and ND entries, /32s from a peer) each left their
// plies behind for good: 6.5 GB after a million churned IPv6 hosts with a
// thousand live.
type plyPool struct {
	plies     []*ply
	freePlies []uint32
	spare     []*ply // a few freed plies kept back, so churn does not allocate
}

const plySpareMax = 64

func (pp *plyPool) allocPly() (uint32, *ply) {
	var p *ply
	if n := len(pp.spare); n > 0 {
		p = pp.spare[n-1]
		pp.spare[n-1] = nil
		pp.spare = pp.spare[:n-1]
		*p = ply{}
	} else {
		p = &ply{}
	}
	if n := len(pp.freePlies); n > 0 {
		idx := pp.freePlies[n-1]
		pp.freePlies = pp.freePlies[:n-1]
		pp.plies[idx] = p
		return idx, p
	}
	pp.plies = append(pp.plies, p)
	return uint32(len(pp.plies) - 1), p
}

// freePly releases a ply no leaf points at any more. The FIB is read and
// written by one worker, between packets, so nothing can be mid-lookup in it.
func (pp *plyPool) freePly(idx uint32) {
	p := pp.plies[idx]
	pp.plies[idx] = nil
	if len(pp.spare) < plySpareMax {
		pp.spare = append(pp.spare, p)
	}
	pp.freePlies = append(pp.freePlies, idx)
	if len(pp.freePlies) == len(pp.plies) { // none in use: give the index space back too
		pp.plies, pp.freePlies = nil, nil
	}
}

// livePlies is the number of plies in use.
func (pp *plyPool) livePlies() int { return len(pp.plies) - len(pp.freePlies) }

// v4route is the control-plane record of one installed route.
type v4route struct {
	adj uint32
}

type v4key struct {
	prefix uint32 // masked
	plen   uint8
}

// V4Fib is one IPv4 forwarding table instance.
type V4Fib struct {
	ID FibID

	rootLeaves []uint32 // 65536 slots, indexed by dst >> 16
	rootPlens  []uint8
	plyPool

	routes map[v4key]v4route // control-plane store (never on the hot path)

	// gleaned holds the /32s the glean path installed (gleanHostRouteIdx):
	// the routes the reaper and a connected prefix's removal may take away,
	// and the ones the cap counts. It is a mark on the slot. Whatever else
	// writes or deletes that /32 clears it (Insert and Delete below, and the
	// no-op replace in fibInsert4), so a route somebody else put there is
	// never mistaken for a glean's, whatever its adjacency looks like.
	//
	// A route installed later between a glean's /32 and the connected route
	// it was made under may forward the host another way, and the /32 would
	// still win over it. A batch of route changes reviews the gleans once at
	// its end (Dataplane.ReviewGleans). gleanBuckets counts the marks per
	// /16, so an insert in a /16 that holds no glean asks for no review.
	gleaned      map[uint32]struct{}
	gleanBuckets map[uint16]int32
	// The review the current batch owes: the gleans inside reviewKeys, the
	// prefixes it inserted in a /16 that holds one (reviewLens lists their
	// lengths), or every glean (reviewAll) once more than reviewKeysMax were
	// inserted. reviewQueued: the fib is on the dataplane's list
	// (Dataplane.gleanReview4).
	reviewAll     bool
	reviewKeys    map[v4key]struct{}
	reviewLens    []uint8
	reviewList    []v4key // reviewKeys, while there are few
	reviewQueued  bool
	reviews       int // review passes over the marks, for the tests
	coverLookups  int // gleans whose cover a review looked up, for the tests
	maxHostRoutes int
}

// markGlean marks the /32 of ip as a glean's.
func (f *V4Fib) markGlean(ip uint32) {
	if _, ok := f.gleaned[ip]; ok {
		return
	}
	f.gleaned[ip] = struct{}{}
	f.gleanBuckets[uint16(ip>>16)]++
}

// unmarkGlean clears the mark of ip's /32, if it has one.
func (f *V4Fib) unmarkGlean(ip uint32) {
	if _, ok := f.gleaned[ip]; !ok {
		return
	}
	delete(f.gleaned, ip)
	b := uint16(ip >> 16)
	if f.gleanBuckets[b]--; f.gleanBuckets[b] <= 0 {
		delete(f.gleanBuckets, b)
	}
}

// reviewKeysMax bounds the inserted prefixes a batch's review keeps; past
// it the review looks at every glean, which is one pass over them however
// large the batch.
const reviewKeysMax = 4096

// reviewListMax is how many inserted prefixes a review compares each glean
// with directly, before it looks them up by length instead.
const reviewListMax = 8

// noteInsert records that prefix/plen (shorter than a host route) was
// installed, and reports whether that leaves a review owed that was not
// before: whether the fib must join the batch's list. A connected prefix
// removed with hosts kept under it owes the same review
// (Dataplane.RemoveConnected4).
func (f *V4Fib) noteInsert(prefix uint32, plen uint8) bool {
	if len(f.gleaned) == 0 || (plen >= 16 && f.gleanBuckets[uint16(prefix>>16)] == 0) {
		return false
	}
	switch {
	case f.reviewAll:
	case len(f.reviewKeys) >= reviewKeysMax:
		f.reviewAll = true
		clear(f.reviewKeys)
		f.reviewLens = f.reviewLens[:0]
	default:
		if f.reviewKeys == nil {
			f.reviewKeys = make(map[v4key]struct{})
		}
		k := v4key{prefix, plen}
		if _, ok := f.reviewKeys[k]; !ok {
			f.reviewKeys[k] = struct{}{}
			if len(f.reviewKeys) <= reviewListMax {
				f.reviewList = append(f.reviewList, k)
			}
		}
		if !slices.Contains(f.reviewLens, plen) {
			f.reviewLens = append(f.reviewLens, plen)
		}
	}
	queue := !f.reviewQueued
	f.reviewQueued = true
	return queue
}

// owesReview reports whether the batch's review must look at the glean of
// ip: whether the batch inserted a prefix that contains it.
func (f *V4Fib) owesReview(ip uint32) bool {
	if f.reviewAll {
		return true
	}
	if len(f.reviewKeys) <= reviewListMax {
		for _, k := range f.reviewList {
			if ip&plenMask(k.plen) == k.prefix {
				return true
			}
		}
		return false
	}
	for _, l := range f.reviewLens {
		if _, ok := f.reviewKeys[v4key{ip & plenMask(l), l}]; ok {
			return true
		}
	}
	return false
}

// endReview forgets the review the batch owed.
func (f *V4Fib) endReview() {
	f.reviewAll, f.reviewQueued = false, false
	clear(f.reviewKeys)
	f.reviewLens, f.reviewList = f.reviewLens[:0], f.reviewList[:0]
}

// coverBelow returns the longest route covering ip that is shorter than
// plen, from the control-plane store.
func (f *V4Fib) coverBelow(ip uint32, plen uint8) (adj uint32, ok bool) {
	for l := int(plen) - 1; l >= 0; l-- {
		if r, ok := f.routes[v4key{ip & plenMask(uint8(l)), uint8(l)}]; ok {
			return r.adj, true
		}
	}
	return 0, false
}

// hostRoutes is the number of glean host routes in the table.
func (f *V4Fib) hostRoutes() int { return len(f.gleaned) }

func newV4Fib(id FibID) *V4Fib {
	return &V4Fib{
		ID:            id,
		rootLeaves:    make([]uint32, 1<<16),
		rootPlens:     make([]uint8, 1<<16),
		routes:        make(map[v4key]v4route),
		gleaned:       make(map[uint32]struct{}),
		gleanBuckets:  make(map[uint16]int32),
		maxHostRoutes: 16384,
	}
}

// Lookup is the hot path: longest-prefix match, 1-3 dependent loads. The
// root level (every route <= /16 terminates here) is kept small enough to
// inline into the node loop; deeper prefixes take the outlined ply walk.
func (f *V4Fib) Lookup(dst uint32) uint32 {
	l := f.rootLeaves[dst>>16]
	if l&1 == 0 {
		return l >> 1
	}
	return f.lookupPlies(dst, l)
}

// LookupPlen is Lookup plus the length of the prefix that matched. Not for
// the hot path: it is what a control-plane sender asks when it needs to
// know whether a destination is covered by a real route or only by the
// default one. plen is meaningless when adj is 0.
func (f *V4Fib) LookupPlen(dst uint32) (adj uint32, plen uint8) {
	i := dst >> 16
	l := f.rootLeaves[i]
	if l&1 == 0 {
		return l >> 1, f.rootPlens[i]
	}
	p := f.plies[l>>1]
	i = (dst >> 8) & 0xff
	l = p.leaves[i]
	if l&1 == 0 {
		return l >> 1, p.plens[i]
	}
	p = f.plies[l>>1]
	i = dst & 0xff
	return p.leaves[i] >> 1, p.plens[i]
}

// lookupPlies walks levels two and three (/17../32 routes).
func (f *V4Fib) lookupPlies(dst uint32, l uint32) uint32 {
	p := f.plies[l>>1]
	l = p.leaves[(dst>>8)&0xff]
	if l&1 == 0 {
		return l >> 1
	}
	p = f.plies[l>>1]
	return p.leaves[dst&0xff] >> 1
}

// Insert installs prefix/plen -> adjacency index (replacing any previous
// route for the exact prefix). adj 0 is invalid (0 = no route).
func (f *V4Fib) Insert(prefix uint32, plen uint8, adj uint32) {
	prefix &= plenMask(plen)
	if plen == 32 {
		f.unmarkGlean(prefix) // the slot has a new owner; the glean path marks its own after the insert
	}
	f.routes[v4key{prefix, plen}] = v4route{adj}
	f.set(prefix, plen, adj)
}

// Delete removes prefix/plen. The covered range falls back to the
// next-best covering route (or empty).
func (f *V4Fib) Delete(prefix uint32, plen uint8) {
	prefix &= plenMask(plen)
	k := v4key{prefix, plen}
	if _, ok := f.routes[k]; !ok {
		return
	}
	delete(f.routes, k)
	if plen == 32 {
		f.unmarkGlean(prefix)
	}
	if len(f.routes) == 0 {
		// a Go map keeps its buckets when it empties: 28 MB after a million
		// routes, on every worker
		f.routes = make(map[v4key]v4route)
	}
	// find the longest remaining route covering this prefix
	coverAdj, coverPlen := uint32(0), uint8(0)
	for l := int(plen) - 1; l >= 0; l-- {
		if r, ok := f.routes[v4key{prefix & plenMask(uint8(l)), uint8(l)}]; ok {
			coverAdj, coverPlen = r.adj, uint8(l)
			break
		}
	}
	// Empty the slots this prefix owns, then hand them to the cover. Both
	// passes leave a more-specific route's slots alone (they carry a longer
	// plen than either), so nothing under the deleted range needs re-pushing.
	// It used to be re-pushed anyway, by scanning every installed route:
	// O(table) per delete, minutes to withdraw a transit table.
	f.clear(prefix, plen)
	if coverAdj != 0 {
		f.pushRange(prefix, plen, coverAdj, coverPlen)
	}
	if plen > 16 {
		f.reclaim(prefix, plen)
	}
}

// reclaim folds the plies on the deleted prefix's path back into their parent
// slots, deepest first, for as long as each holds nothing of its own (see
// ply.inherited). Only those plies can have lost their last route: a delete
// rewrites inherited slots elsewhere but removes a route from nowhere else.
func (f *V4Fib) reclaim(prefix uint32, plen uint8) {
	r := prefix >> 16
	l1 := f.rootLeaves[r]
	if !leafIsPly(l1) {
		return
	}
	p1 := f.plies[leafGetPly(l1)]
	if plen > 24 {
		i := (prefix >> 8) & 0xff
		if l2 := p1.leaves[i]; leafIsPly(l2) {
			leaf, pl, ok := f.plies[leafGetPly(l2)].inherited(24)
			if !ok {
				return
			}
			p1.leaves[i], p1.plens[i] = leaf, pl
			f.freePly(leafGetPly(l2))
		}
	}
	if leaf, pl, ok := p1.inherited(16); ok {
		f.rootLeaves[r], f.rootPlens[r] = leaf, pl
		f.freePly(leafGetPly(l1))
	}
}

func plenMask(plen uint8) uint32 {
	if plen == 0 {
		return 0
	}
	return ^uint32(0) << (32 - plen)
}

// set leaf-pushes a route into the trie, never overwriting slots owned by
// a more-specific prefix.
func (f *V4Fib) set(prefix uint32, plen uint8, adj uint32) {
	f.walk(prefix, plen, func(leaves []uint32, plens []uint8, i int) {
		if plens[i] <= plen || leaves[i] == leafEmpty {
			if leafIsPly(leaves[i]) {
				// keep the ply; update its covered slots recursively
				f.coverPly(leafGetPly(leaves[i]), adj, plen)
			} else {
				leaves[i] = leafAdj(adj)
				plens[i] = plen
			}
		}
	})
}

// clear resets slots owned by exactly this prefix (pre-delete): direct
// leaves at the route's level, plus pushed-down copies inside child plies
// (which carry the same plen from expansion).
func (f *V4Fib) clear(prefix uint32, plen uint8) {
	f.walk(prefix, plen, func(leaves []uint32, plens []uint8, i int) {
		if leafIsPly(leaves[i]) {
			f.clearPlyExact(leafGetPly(leaves[i]), plen)
		} else if plens[i] == plen {
			leaves[i] = leafEmpty
			plens[i] = 0
		}
	})
}

// clearPlyExact recursively empties ply slots whose owner is exactly plen.
func (f *V4Fib) clearPlyExact(plyIdx uint32, plen uint8) {
	p := f.plies[plyIdx]
	for i := 0; i < 256; i++ {
		if leafIsPly(p.leaves[i]) {
			f.clearPlyExact(leafGetPly(p.leaves[i]), plen)
		} else if p.plens[i] == plen {
			p.leaves[i] = leafEmpty
			p.plens[i] = 0
		}
	}
}

// pushRange writes cover (from a shorter prefix) over the range of the
// deleted prefix, respecting more-specific slots.
func (f *V4Fib) pushRange(prefix uint32, plen uint8, adj uint32, coverPlen uint8) {
	f.walk(prefix, plen, func(leaves []uint32, plens []uint8, i int) {
		if plens[i] <= coverPlen || leaves[i] == leafEmpty {
			if leafIsPly(leaves[i]) {
				f.coverPly(leafGetPly(leaves[i]), adj, coverPlen)
			} else {
				leaves[i] = leafAdj(adj)
				plens[i] = coverPlen
			}
		}
	})
}

// coverPly rewrites a child ply's slots that are owned by a plen <= the
// new cover (i.e. inherited/less-specific), recursively.
func (f *V4Fib) coverPly(plyIdx uint32, adj uint32, plen uint8) {
	p := f.plies[plyIdx]
	for i := 0; i < 256; i++ {
		if p.plens[i] <= plen || p.leaves[i] == leafEmpty {
			if leafIsPly(p.leaves[i]) {
				f.coverPly(leafGetPly(p.leaves[i]), adj, plen)
			} else {
				if adj == 0 {
					p.leaves[i] = leafEmpty
					p.plens[i] = 0
				} else {
					p.leaves[i] = leafAdj(adj)
					p.plens[i] = plen
				}
			}
		}
	}
}

// walk visits every slot the prefix covers at its natural trie level,
// materializing child plies as needed for plen > 16 / > 24.
func (f *V4Fib) walk(prefix uint32, plen uint8, fn func(leaves []uint32, plens []uint8, i int)) {
	switch {
	case plen <= 16:
		base := prefix >> 16
		n := 1 << (16 - plen)
		for i := 0; i < n; i++ {
			fn(f.rootLeaves, f.rootPlens, int(base)+i)
		}
	case plen <= 24:
		p := f.childPly(f.rootLeaves, f.rootPlens, int(prefix>>16))
		base := (prefix >> 8) & 0xff
		n := 1 << (24 - plen)
		for i := 0; i < n; i++ {
			fn(p.leaves[:], p.plens[:], int(base)+i)
		}
	default:
		p1 := f.childPly(f.rootLeaves, f.rootPlens, int(prefix>>16))
		p2 := f.childPly(p1.leaves[:], p1.plens[:], int((prefix>>8)&0xff))
		base := prefix & 0xff
		n := 1 << (32 - plen)
		for i := 0; i < n; i++ {
			fn(p2.leaves[:], p2.plens[:], int(base)+i)
		}
	}
}

// childPly returns the ply behind slot i, creating it if the slot holds a
// leaf: the existing leaf's value is pushed down into all 256 child slots
// (classic multibit-trie expansion).
func (f *V4Fib) childPly(leaves []uint32, plens []uint8, i int) *ply {
	if leafIsPly(leaves[i]) {
		return f.plies[leafGetPly(leaves[i])]
	}
	idx, p := f.allocPly()
	if leaves[i] != leafEmpty { // push the covering leaf down
		for j := 0; j < 256; j++ {
			p.leaves[j] = leaves[i]
			p.plens[j] = plens[i]
		}
	}
	leaves[i] = leafPly(idx)
	plens[i] = 0 // ply slots carry their own plens now
	return p
}

// Routes returns the number of installed routes (control-plane view).
func (f *V4Fib) Routes() int { return len(f.routes) }

// Adjacency kinds. A complete adjacency has L2Len != 0; the kinds below
// describe what an INCOMPLETE result means to the ip4-arp node.
const (
	AdjNexthop uint8 = iota // resolve NextHopIP (static route via IP)
	AdjGlean                // connected subnet: resolve the packet's own dst
	AdjLocal                // one of our addresses: no forwarding (punt later)
)

// L2Len == 0 marks an INCOMPLETE adjacency: the next-hop MAC is unknown
// and ip4-rewrite diverts its packets to the ip4-arp node, which acts on
// Kind. IfID/NextHopIP identify what to resolve.
//
// REWRITE representation (Foundation B1): the pre-formed egress header prepended
// to each forwarded packet. The common case — Ethernet, optionally one 802.1Q
// tag or an 802.1ad + 802.1Q pair — fits INLINE in L2 (≤22 bytes) and is what
// the fast path reads with no indirection. Longer encapsulation (GRE/VXLAN/MPLS, added in B2) SPILLS to a
// control-plane-allocated slice; the dataplane never allocates. Read via rw();
// L2Len is always the total rewrite length (== len(spill) when spilled). The
// spill pointer sits in the first cache line with L2/L2Len/Port so the fast
// path's rw() nil-check costs no extra line.
type Adjacency struct {
	L2       [EthHeaderLen + 2*VlanTagLen]byte // inline rewrite (Eth + up to two VLAN tags)
	L2Len    uint8                             // total rewrite length; 0 = incomplete
	Kind     uint8                             // AdjNexthop / AdjGlean / AdjLocal
	V6       bool                              // IPv6 adjacency (EtherType 0x86DD; NextHop6 valid)
	Midchain bool                              // MIDCHAIN (B2): rewrite is an encap header; after prepend,
	//                                           re-lookup the outer dst (underlay) instead of tx. Sits in
	//                                           the struct's existing pad byte, so no growth.
	OuterV6 bool // MIDCHAIN with an IPv6 outer/underlay (GRE over IPv6): after encap,
	//              re-lookup in the v6 FIB (ip6-lookup) instead of ip4-lookup.
	// Mpls marks an MPLS-link-type adjacency (EtherType 0x8847): used only by
	// MPLS forwarding paths, never shared with IP routes through the same next
	// hop (they hold a sibling adjacency on the same neighbor). The flag is
	// what survives ARP/ND re-resolution — resolveAdjacency re-stamps the
	// EtherType from it and releases parked packets into mpls-output.
	Mpls bool
	// stackedAdj is the pre-resolved underlay adjacency for a MIDCHAIN whose
	// outer destination is fixed (a point-to-point tunnel): the encap sets
	// NextHop to it and skips the underlay re-lookup (adjacency stacking). 0 =
	// not stacked (fall back to the re-lookup). Set/refreshed by restackGRE at
	// control-plane rate.
	stackedAdj uint32
	// rwArc is the precomputed rewrite egress arc for a COMPLETE, non-midchain
	// adjacency, in its own family's node arc numbering — RewriteNextTx (0, the
	// common case), RewriteNextBvi, RewriteNextLoop (v4) or Rewrite6NextLoop
	// (v6). It is a static property of the egress interface (routed vs BVI vs
	// loopback), so the rewrite node reads it from the adjacency it already
	// loaded instead of doing a per-packet interface-table lookup
	// (isBVI/isLoopback). Set in allocAdj (rewriteArc); the egress class is
	// fixed at interface creation so no runtime refresh is needed. The zero
	// value is RewriteNextTx, so adjacencies built outside allocAdj (the static
	// forwarder stripes) forward correctly with no explicit set.
	rwArc uint8
	// connected marks the adjacency of a connected route that is not a glean:
	// the subnet of a userspace tunnel's address, reached through the tunnel
	// (tunnelConnAdj). It forwards exactly as the tunnel's shared adjacency
	// does; the mark only says who owns the route (lifecycleRoute). It sits in
	// the pad byte after rwArc, so the struct does not grow.
	connected bool
	Port      uint16 // physical egress port (I/O backends group TX on this)
	IfID      uint16 // logical egress interface
	spill     []byte // non-nil = the rewrite lives here (B2 encap); nil = inline
	NextHop6  IP6    // next-hop IPv6 (AdjNexthop, V6)

	lastArpReq int64 // unix nanos of last resolution request (rate limit)

	// GRE sequence numbers (RFC 2890): seqOff != 0 marks a midchain encap with a
	// per-packet sequence field at that byte offset within the rewrite; seqCtr is
	// the shared (across worker replicas) monotonic counter. Set only for GRE
	// tunnels with sequencing enabled; nil/0 otherwise (the common path).
	// Kept ahead of the parking fields: these are read per packet on sequenced
	// tunnels, the parking fields only on the resolution slow path.
	seqCtr *uint32
	seqOff uint8
	// NextHopIP is the next-hop IPv4 (AdjNexthop, !V6). It sits here, in the
	// padding after seqOff, so that the inline rewrite can hold two tags
	// without the struct growing or spill leaving the first cache line
	// (TestAdjacencyLayout, TestAdjacencyDidNotGrow). Only the resolution
	// slow path reads it.
	NextHopIP uint32

	// pending parks packets that arrived while this adjacency was incomplete —
	// the kernel's neighbour-queue behavior (unres_qlen): without it every
	// new flow loses its first packets to the ARP/ND round trip. Released
	// into the family's rewrite node (the family is the adjacency's; see
	// resolveAdjacency / resolveAdjacency6) the moment resolution completes;
	// freed and counted arp-pending on overflow or if resolution never comes
	// (NeighborTick sweep). Bounded by adjPendCap.
	pending      []BufferID
	pendingSince int64 // unix nanos when the oldest parked packet arrived
}

// rw returns the active rewrite bytes: the spill slice when set (long encap),
// otherwise the inline L2 header. Called once per forwarded packet; the nil
// check is the only difference from the old fixed-slice read, and for the common
// case it returns the same inline bytes.
func (a *Adjacency) rw() []byte {
	if a.spill != nil {
		return a.spill
	}
	return a.L2[:a.L2Len]
}

// SetRewrite installs a variable-length rewrite (control-plane only; used by B2
// encapsulation). A rewrite that fits inline stays inline (no allocation, no
// spill); a longer one is copied to the spill slice. L2Len is set to the total.
func (a *Adjacency) SetRewrite(b []byte) {
	a.L2Len = uint8(len(b))
	if len(b) <= len(a.L2) {
		a.spill = nil
		copy(a.L2[:], b)
		return
	}
	a.spill = append(a.spill[:0], b...) // control-plane alloc; reuses any existing cap
}

// NewAdjacency pre-forms a complete egress L2 header: dst/src MACs, the tags of
// vlan (none, one 802.1Q tag, or an 802.1ad + 802.1Q pair), and the IPv4
// EtherType.
func NewAdjacency(dst, src [6]byte, vlan wire.VLAN, port uint16) Adjacency {
	a := Adjacency{Port: port}
	copy(a.L2[0:6], dst[:])
	copy(a.L2[6:12], src[:])
	n := len(vlan.AppendTags(a.L2[:12])) // AppendTags writes in place: a.L2 has the room
	a.L2[n] = byte(EtherTypeIPv4 >> 8)
	a.L2[n+1] = byte(EtherTypeIPv4 & 0xff)
	a.L2Len = uint8(n + 2)
	return a
}

// setL2EtherType patches a complete adjacency's L2 EtherType (used to turn
// the IPv4-default NewAdjacency header into an IPv6 one).
func (a *Adjacency) setL2EtherType(et uint16) {
	n := int(a.L2Len) - 2
	a.L2[n] = byte(et >> 8)
	a.L2[n+1] = byte(et & 0xff)
}
