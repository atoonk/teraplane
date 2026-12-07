package dataplane

import "encoding/binary"

// Forwarding objects — Foundation A of docs/DESIGN-FORWARDING-OBJECTS.md.
//
// A FIB lookup returns a FORWARDING HANDLE, not a bare adjacency index. The
// handle is a tagged value: a small kind field plus an index into that kind's
// pool. Reserving the full kind field from day one (not a single is-object bit)
// means new object kinds never force a leaf-format migration.
//
//   handle = (kind << fwdIndexBits) | index
//   kind 0 = adjacency   (index == the handle; the fast path is UNCHANGED —
//                         existing adjacency indices keep their numeric value)
//   kind 1 = load-balance (ECMP)
//   handle 0 = miss       (unchanged)
//
// The trie stores handles opaquely, so it needs no change: Insert/Lookup already
// carry an opaque uint32. Only the leaf CONSUMERS learn the kind — and because
// kind 0 = adjacency, the single-path hot path is one `fwdIsObj` compare that is
// almost always false, then the identical `dp.Adj[handle]` dereference as before.
//
// The handle occupies 31 bits: teraplane's trie steals the low bit of a stored leaf
// for its internal ply/leaf tag, so 4 kind bits + 27 index bits is the layout
// (16 kinds x 128 M entries each — far more than the roadmap needs).

const (
	fwdIndexBits = 27
	fwdIndexMask = (1 << fwdIndexBits) - 1
)

// Forwarding-object kinds. Grow this set feature-by-feature; the field is
// already wide enough (midchain lives on the adjacency, so it is not a kind).
const (
	fwdAdj       uint32 = iota // 0: adjacency — the fast path
	fwdLB                      // 1: load-balance — ECMP
	fwdNextTable               // 2: route leak — re-resolve the destination in another VRF
	fwdMaglev                  // 3: RESERVED — future FIB fast-path for a single-service Maglev VIP
	//                   //    (the L4 load balancer is a pre-lookup feature node `lb4`, not a
	//                   //    FIB handle, because a FIB leaf can't demux proto/port; see lb.go)
	fwdDrop // 4: discard (blackhole) route: drop at lookup, counted as discard-route
	// 5: MPLS label imposition (mpls.go) — a pre-built label stack pushed on
	// the packet, then forwarding continues through the object's next handle
	// (an MPLS-link-type adjacency or a load-balance). The reserved kind from
	// DESIGN-FORWARDING-OBJECTS §"mpls-label".
	fwdMplsLabel
	// 6: forwarding group (docs/DESIGN-IBF.md) — a set of egress members with
	// weights and runtime state, selected per flow. Reserved here so a group
	// can become a FIB leaf later (`route 0/0 { forwarding-group G; }`); v1
	// reaches groups through a forwarding policy, not through the trie.
	fwdGroup
	// 7: a member PRE-SELECTION carried in PacketBuffer.NextHop from the
	// ingress classify node to the lookup node. Its index is a member id, not
	// a pool index, and it never appears in a FIB leaf. It is a distinct kind
	// rather than a "NextHop is non-zero" flag on purpose: a GRE/VXLAN/BVI
	// decapsulated packet re-enters ip4-input with the OUTER adjacency index
	// still in that field, and a bare non-zero test would forward it as if a
	// policy had chosen it.
	fwdMemberSel
)

// fwdMemberSelMin is the lowest value a member pre-selection tag can take.
// Kind 7 is the highest kind in use, so "is this a pre-selection" is one
// unsigned compare on the value already loaded, rather than a shift and a
// compare on every packet through a lookup node.
const fwdMemberSelMin = uint32(fwdMemberSel) << fwdIndexBits

// nextTableMaxDepth bounds the re-lookup chain so a next-table cycle
// (table A -> B -> A) terminates in a miss instead of looping forever.
const nextTableMaxDepth = 8

// fwdNextTableTarget extracts the target IPv4 FIB index a next-table handle
// points at (the target index is stored directly in the handle's index field).
func fwdNextTableTarget(h uint32) uint32 { return fwdIndex(h) }

func fwdMake(kind, index uint32) uint32 { return kind<<fwdIndexBits | index }
func fwdKind(h uint32) uint32           { return h >> fwdIndexBits }
func fwdIndex(h uint32) uint32          { return h & fwdIndexMask }

// fwdIsObj reports whether a handle is a forwarding object (kind != 0) rather
// than a plain adjacency index. This is the single hot-path branch: for
// single-path routes it is false and forwarding proceeds exactly as before.
func fwdIsObj(h uint32) bool { return h >= (1 << fwdIndexBits) }

// fwdIsLB reports whether a handle is specifically a load-balance object. Code
// that indexes dp.lb must use this, not fwdIsObj: a next-table handle is also an
// object but its index is a FIB index, not an LB index.
func fwdIsLB(h uint32) bool { return fwdKind(h) == fwdLB }

// loadBalance is the ECMP object. Selection is `buckets[flowHash % len]` over a
// fixed-size bucket table, so per-flow selection is stable as long as the table is
// unchanged. For equal-cost paths the table is round-robin (exact even split).
// Weighted / unequal-cost ECMP falls out by replicating a path across buckets in
// proportion to its weight (largest-remainder apportionment, min one bucket per
// path) — the same modulo selection unchanged. `paths`/`weights` are the distinct
// members kept for observability and in-place updates; `weights` is nil for the
// equal-cost case.
type loadBalance struct {
	buckets []uint32 // expanded handle selection table (kind 0, or MPLS label objects)
	paths   []uint32 // distinct member handles (for update/display)
	weights []uint16 // parallel to paths; nil => equal-cost
}

// allocLB creates a load-balance object owning one reference on each bucket
// handle (released when the LB retires). Buckets are HANDLES, not bare
// adjacency indexes: kind 0 (the common case) refcounts the adjacency
// exactly as before, and an MPLS label-object bucket (per-path label stacks
// under ECMP) refcounts through handleRetain the same way.
func (dp *Dataplane) allocLB(buckets, paths []uint32, weights []uint16) uint32 {
	for _, b := range buckets {
		dp.handleRetain(b)
	}
	lb := loadBalance{buckets: buckets, paths: paths, weights: weights}
	if n := len(dp.lbFree); n > 0 {
		idx := dp.lbFree[n-1]
		dp.lbFree = dp.lbFree[:n-1]
		dp.lb[idx] = lb
		return idx
	}
	idx := uint32(len(dp.lb))
	dp.lb = append(dp.lb, lb)
	for int(idx) >= len(dp.lbRefs) {
		dp.lbRefs = append(dp.lbRefs, 0)
	}
	return idx
}

func (dp *Dataplane) lbRetain(idx uint32) {
	for int(idx) >= len(dp.lbRefs) {
		dp.lbRefs = append(dp.lbRefs, 0)
	}
	dp.lbRefs[idx]++
}

// lbRelease drops one FIB-entry reference; at zero the LB retires and releases
// its buckets' adjacency references.
func (dp *Dataplane) lbRelease(idx uint32) {
	if int(idx) >= len(dp.lbRefs) || dp.lbRefs[idx] == 0 {
		return
	}
	if dp.lbRefs[idx]--; dp.lbRefs[idx] > 0 {
		return
	}
	for _, b := range dp.lb[idx].buckets {
		dp.handleRelease(b)
	}
	dp.lb[idx] = loadBalance{}
	dp.lbFree = append(dp.lbFree, idx)
}

// handleRetain / handleRelease refcount a FIB leaf whatever its kind. The FIB
// insert/delete wrappers (lifecycle.go) call these instead of adjRetain/Release
// directly, so an adjacency handle and a load-balance handle are managed
// uniformly. Adjacencies keep their own refcount; an LB is refcounted as a whole
// and owns its buckets' references internally.
func (dp *Dataplane) handleRetain(h uint32) {
	if !fwdIsObj(h) {
		dp.adjRetain(h)
		return
	}
	switch fwdKind(h) {
	case fwdNextTable: // a route leak owns nothing; the target table is independent
		return
	case fwdDrop: // a discard route owns nothing: no adjacency, no refcount
		return
	case fwdMplsLabel:
		dp.mplsLblRetain(fwdIndex(h))
		return
	}
	dp.lbRetain(fwdIndex(h))
}

func (dp *Dataplane) handleRelease(h uint32) {
	if !fwdIsObj(h) {
		dp.adjRelease(h)
		return
	}
	switch fwdKind(h) {
	case fwdNextTable, fwdDrop:
		return
	case fwdMplsLabel:
		dp.mplsLblRelease(fwdIndex(h))
		return
	}
	dp.lbRelease(fwdIndex(h))
}

// resolveFwd turns a FORWARDING-OBJECT handle into a concrete adjacency index by
// applying the object's selection with a flow hash. Plain adjacency handles never
// reach here (the caller checks fwdIsObj first). Returns 0 (miss) for an empty or
// unknown object.
func (dp *Dataplane) resolveFwd(h, flow uint32) uint32 {
	switch fwdKind(h) {
	case fwdLB:
		if lb := &dp.lb[fwdIndex(h)]; len(lb.buckets) != 0 {
			return lb.buckets[flow%uint32(len(lb.buckets))]
		}
	case fwdMplsLabel:
		// A labelled path passes through unresolved: the lookup nodes divert
		// kind-5 handles to mpls-imposition, which consumes the object.
		return h
	}
	return 0
}

// adjRepresentative returns one adjacency index for a handle WITHOUT a flow hash
// — the first bucket of a load-balance. Used off the forwarding path (ICMP error
// origination, "show route lookup") where any one path is an acceptable
// representative and there is no flow to hash.
func (dp *Dataplane) adjRepresentative(h uint32) uint32 {
	if !fwdIsObj(h) {
		return h
	}
	switch fwdKind(h) {
	case fwdLB:
		if lb := &dp.lb[fwdIndex(h)]; len(lb.buckets) != 0 {
			return dp.adjRepresentative(lb.buckets[0]) // a bucket may be a label object
		}
	case fwdMplsLabel: // chase through the label object to its adjacency
		return dp.adjRepresentative(dp.mplsLbl[fwdIndex(h)].next)
	}
	return 0
}

// --- flow hashing (stable per-flow ECMP selection) --------------------------
//
// The hash is the classic 5-tuple for unfragmented TCP/UDP and L3-only
// (src,dst,proto) otherwise — critically for ALL fragments, first included, so
// every fragment of a datagram lands on ONE path (they share src/dst/proto and
// carry no usable ports). It is directional (src,dst not commuted), so the two
// directions of a flow balance independently, as intended.

func mixFlow(fields ...uint32) uint32 {
	h := uint32(2166136261)
	for _, v := range fields {
		h = (h ^ v) * 16777619
	}
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	return h
}

// flowHash4 hashes an IPv4 packet's flow. data/l3 as in the lookup node.
// flowHashFields4 is the IPv4 flow hash over fields that have already been
// extracted. flowHash4 parses a packet into it; the explain/dry-run path builds
// the same fields from an operator's 5-tuple. Sharing the arithmetic is the
// point: a dry run that names a different member than the traffic will actually
// take is worse than no dry run at all, and a hand-copied hash drifts silently.
func flowHashFields4(src, dst uint32, proto uint8, hasPorts bool, sport, dport uint16) uint32 {
	if hasPorts {
		return mixFlow(src, dst, uint32(proto), uint32(sport)<<16|uint32(dport))
	}
	return mixFlow(src, dst, uint32(proto))
}

// flowHashFields6 is the IPv6 twin. nh is the BASE next-header, which is what
// the packet path mixes: ports join the hash only when the transport header
// follows the fixed header directly, so a packet carrying extension headers
// hashes on addresses and the first next-header alone.
func flowHashFields6(src, dst IP6, nh uint8, hasPorts bool, sport, dport uint16) uint32 {
	h := uint32(2166136261)
	for _, b := range src {
		h = (h ^ uint32(b)) * 16777619
	}
	for _, b := range dst {
		h = (h ^ uint32(b)) * 16777619
	}
	h = (h ^ uint32(nh)) * 16777619
	if hasPorts {
		h = (h ^ (uint32(sport)<<16 | uint32(dport))) * 16777619
	}
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	return h
}

func flowHash4(data []byte, l3 int) uint32 {
	if len(data) < l3+20 {
		return 0
	}
	src := binary.BigEndian.Uint32(data[l3+12 : l3+16])
	dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
	proto := data[l3+9]
	frag := binary.BigEndian.Uint16(data[l3+6 : l3+8])
	if frag&0x3fff == 0 && (proto == 6 || proto == 17) { // not a fragment, TCP/UDP
		ihl := int(data[l3]&0x0f) * 4
		if l4 := l3 + ihl; ihl >= 20 && len(data) >= l4+4 {
			return flowHashFields4(src, dst, proto, true,
				binary.BigEndian.Uint16(data[l4:l4+2]), binary.BigEndian.Uint16(data[l4+2:l4+4]))
		}
	}
	return flowHashFields4(src, dst, proto, false, 0, 0)
}

// flowHash6 hashes an IPv6 packet's flow. Ports are included only when the base
// next-header is TCP/UDP (no extension chain walked); a fragment's next-header is
// 44, so fragments hash L3-only and stay pinned together — fragment-safe.
func flowHash6(data []byte, l3 int) uint32 {
	if len(data) < l3+40 {
		return 0
	}
	var src, dst IP6
	copy(src[:], data[l3+8:l3+24])
	copy(dst[:], data[l3+24:l3+40])
	nh := data[l3+6]
	if nh == 6 || nh == 17 { // TCP/UDP directly after the base header
		if l4 := l3 + 40; len(data) >= l4+4 {
			return flowHashFields6(src, dst, nh, true,
				binary.BigEndian.Uint16(data[l4:l4+2]), binary.BigEndian.Uint16(data[l4+2:l4+4]))
		}
	}
	return flowHashFields6(src, dst, nh, false, 0, 0)
}

// --- multipath route installation -------------------------------------------

// lbBuckets is the fixed load-balance table size — a power of 2 so `flow % T` is a
// mask, and large enough (relative to the path count) that a member change touches
// only that member's ~T/K buckets, not the whole table, which keeps
// flows sticky across path changes.
const lbBuckets = 64

// lbTableSize returns the table size for k paths: the fixed lbBuckets, unless k is
// larger (then the next power of 2 ≥ k, one bucket per path minimum).
// lbBucketsMax caps the bucket table so a pathological weight sum can't allocate an
// unbounded table; 512 buckets bound the weight-ratio quantisation error to <0.2%.
const lbBucketsMax = 512

// lbTableSize returns the equal-cost table size for k paths (next pow2 ≥ lbBuckets).
func lbTableSize(k int) int {
	t := lbBuckets
	for t < k {
		t <<= 1
	}
	return t
}

// lbTableSizeW sizes the table for a (possibly weighted) path set: at least
// lbBuckets, grown toward the weight sum (capped at lbBucketsMax) so weight ratios
// are represented finely. Equal-cost (weights == nil) reduces to lbTableSize.
func lbTableSizeW(paths int, weights []uint16) int {
	n := paths
	sum := 0
	for _, w := range weights {
		sum += int(w)
	}
	if sum > n {
		n = sum
	}
	if n > lbBucketsMax {
		n = lbBucketsMax
	}
	t := lbBuckets
	for t < n {
		t <<= 1
	}
	return t
}

// normWeights validates a weight slice against n paths: a nil/mismatched slice or
// all-equal weights returns nil (the equal-cost fast path). Otherwise it returns a
// copy with any zero clamped to 1 (every path keeps at least its share).
func normWeights(w []uint16, n int) []uint16 {
	if len(w) != n {
		return nil
	}
	allEq := true
	for i := 1; i < n; i++ {
		if w[i] != w[0] {
			allEq = false
			break
		}
	}
	if allEq {
		return nil
	}
	out := make([]uint16, n)
	for i := range w {
		if w[i] == 0 {
			out[i] = 1
		} else {
			out[i] = w[i]
		}
	}
	return out
}

// lbCounts apportions T buckets over the weights (largest-remainder / Hamilton, all
// integer), with a floor of one bucket per path so no path is black-holed. The
// returned counts sum to exactly T. weights must be non-empty and non-zero-sum for
// the weighted branch; a zero sum falls back to an even split.
func lbCounts(T int, weights []uint16) []int {
	n := len(weights)
	counts := make([]int, n)
	sum := 0
	for _, w := range weights {
		sum += int(w)
	}
	if sum == 0 { // degenerate: even split
		for i := range counts {
			counts[i] = T / n
		}
		for i := 0; i < T%n; i++ {
			counts[i]++
		}
		return counts
	}
	rema := make([]int, n)
	assigned := 0
	for i, w := range weights {
		num := T * int(w)
		counts[i] = num / sum
		rema[i] = num % sum
		assigned += counts[i]
	}
	for assigned < T { // hand leftover buckets to the largest fractional remainders
		best := 0
		for i := range rema {
			if rema[i] > rema[best] {
				best = i
			}
		}
		counts[best]++
		rema[best] = 0
		assigned++
	}
	for i := range counts { // floor 1: steal from the largest so a low-weight path isn't starved
		if counts[i] == 0 {
			mx := 0
			for j := range counts {
				if counts[j] > counts[mx] {
					mx = j
				}
			}
			if counts[mx] > 1 {
				counts[mx]--
				counts[i]++
			}
		}
	}
	return counts
}

// buildLBTable fills a fixed-size bucket table round-robin over the adjacencies
// (equal-cost). buildLBTableW is the weighted generalisation.
func buildLBTable(adjs []uint32) []uint32 {
	b := make([]uint32, lbTableSize(len(adjs)))
	for i := range b {
		b[i] = adjs[i%len(adjs)]
	}
	return b
}

// buildLBTableW fills the bucket table proportionally to weights (nil => equal,
// round-robin). Each path gets lbCounts(T, weights) contiguous buckets.
func buildLBTableW(adjs []uint32, weights []uint16) []uint32 {
	if weights == nil {
		return buildLBTable(adjs)
	}
	T := lbTableSizeW(len(adjs), weights)
	counts := lbCounts(T, weights)
	b := make([]uint32, 0, T)
	for i, a := range adjs {
		for j := 0; j < counts[i]; j++ {
			b = append(b, a)
		}
	}
	return b
}

// AddRouteV4Multi installs an equal-cost multipath route (weights == nil twin of
// AddRouteV4MultiW).
func (dp *Dataplane) AddRouteV4Multi(prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16) {
	dp.AddRouteV4MultiW(prefix, plen, nexthops, ifIDs, nil)
}

// AddRouteV4MultiW installs a multipath route with optional per-path weights. With a
// single next hop it is exactly AddRouteV4 (no object, flat fast path). With several
// it builds a load-balance object whose fixed bucket table is filled in proportion
// to the weights (nil / all-equal => even) and points the FIB leaf at the LB handle.
// nexthops, ifIDs and (if non-nil) weights are parallel and non-empty. Prefer
// UpdateRouteV4MultiW when the route already exists (it keeps surviving flows put).
func (dp *Dataplane) AddRouteV4MultiW(prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16, weights []uint16) {
	dp.addRouteV4MultiW(dp.ifFib(ifIDs[0]), prefix, plen, nexthops, ifIDs, weights)
}

func (dp *Dataplane) addRouteV4MultiW(fib *V4Fib, prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16, weights []uint16) {
	if len(nexthops) <= 1 {
		dp.fibInsert4(fib, prefix, plen, dp.adjacencyForNexthop(nexthops[0], ifIDs[0]))
		return
	}
	weights = normWeights(weights, len(nexthops))
	adjs := make([]uint32, len(nexthops))
	for i := range nexthops {
		adjs[i] = dp.adjacencyForNexthop(nexthops[i], ifIDs[i])
	}
	h := fwdMake(fwdLB, dp.allocLB(buildLBTableW(adjs, weights), adjs, weights))
	dp.fibInsert4(fib, prefix, plen, h)
}

// AddRoute6Multi / AddRoute6MultiW are the IPv6 twins.
func (dp *Dataplane) AddRoute6Multi(prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16) {
	dp.AddRoute6MultiW(prefix, plen, nexthops, ifIDs, nil)
}

func (dp *Dataplane) AddRoute6MultiW(prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16, weights []uint16) {
	dp.addRoute6MultiW(dp.ifFib6(ifIDs[0]), prefix, plen, nexthops, ifIDs, weights)
}

func (dp *Dataplane) addRoute6MultiW(fib *V6Fib, prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16, weights []uint16) {
	if len(nexthops) <= 1 {
		dp.fibInsert6(fib, prefix, plen, dp.adjacency6ForNexthop(nexthops[0], ifIDs[0]))
		return
	}
	weights = normWeights(weights, len(nexthops))
	adjs := make([]uint32, len(nexthops))
	for i := range nexthops {
		adjs[i] = dp.adjacency6ForNexthop(nexthops[i], ifIDs[i])
	}
	h := fwdMake(fwdLB, dp.allocLB(buildLBTableW(adjs, weights), adjs, weights))
	dp.fibInsert6(fib, prefix, plen, h)
}

// updateLB re-points an existing load-balance at a new (adjacency, weight) set with
// MINIMAL disruption. It computes each new path's target bucket count (weighted
// apportionment over the unchanged table size), then:
//   - pass 1: every bucket on a removed adjacency is handed to the survivor furthest
//     BELOW its target — filling toward the new shape without touching a surviving
//     bucket, so on a pure withdrawal no survivor flow moves;
//   - pass 2: any path still below target (an added member, or a weight increase)
//     pulls buckets only from paths currently ABOVE target — the minimum movement the
//     new distribution requires.
//
// Adjacency references stay balanced (release-old, retain-new per changed bucket).
func (dp *Dataplane) updateLB(lbIdx uint32, newAdjs []uint32, newWeights []uint16) {
	lb := &dp.lb[lbIdx]
	T := len(lb.buckets)
	wc := newWeights
	if wc == nil {
		wc = make([]uint16, len(newAdjs))
		for i := range wc {
			wc[i] = 1
		}
	}
	tc := lbCounts(T, wc)
	target := make(map[uint32]int, len(newAdjs))
	count := make(map[uint32]int, len(newAdjs))
	for i, a := range newAdjs {
		target[a] = tc[i]
		count[a] = 0
	}
	for _, b := range lb.buckets {
		if _, ok := target[b]; ok {
			count[b]++
		}
	}
	for i, b := range lb.buckets { // pass 1: removed-adjacency buckets → neediest survivor
		if _, ok := target[b]; ok {
			continue
		}
		best := newAdjs[0]
		bestDef := target[best] - count[best]
		for _, a := range newAdjs {
			if d := target[a] - count[a]; d > bestDef {
				best, bestDef = a, d
			}
		}
		dp.handleRelease(b)
		dp.handleRetain(best)
		lb.buckets[i] = best
		count[best]++
	}
	for _, u := range newAdjs { // pass 2: pull shortfalls from over-target donors only
		for count[u] < target[u] {
			var over uint32
			foundOver := false
			for _, c := range newAdjs {
				if count[c] > target[c] {
					over, foundOver = c, true
					break
				}
			}
			if !foundOver {
				break
			}
			for i, b := range lb.buckets {
				if b == over {
					dp.handleRelease(over)
					dp.handleRetain(u)
					lb.buckets[i] = u
					count[over]--
					count[u]++
					break
				}
			}
		}
	}
	lb.paths = append(lb.paths[:0], newAdjs...)
	if newWeights == nil {
		lb.weights = nil
	} else {
		lb.weights = append([]uint16(nil), newWeights...)
	}
}

// UpdateRouteV4Multi / UpdateRouteV4MultiW update an existing multipath route's path
// set in place, preserving surviving flows' paths. They fall back to a full install
// for a new route, a single-path result, or when the new path set needs a
// different-size table (a table-size change can't be done in place).
func (dp *Dataplane) UpdateRouteV4Multi(prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16) {
	dp.UpdateRouteV4MultiW(prefix, plen, nexthops, ifIDs, nil)
}

func (dp *Dataplane) UpdateRouteV4MultiW(prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16, weights []uint16) {
	dp.updateRouteV4MultiW(dp.ifFib(ifIDs[0]), prefix, plen, nexthops, ifIDs, weights)
}

func (dp *Dataplane) updateRouteV4MultiW(fib *V4Fib, prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16, weights []uint16) {
	weights = normWeights(weights, len(nexthops))
	masked := prefix & plenMask(plen)
	if old, had := fib.routes[v4key{masked, plen}]; had && fwdIsLB(old.adj) && len(nexthops) > 1 &&
		lbTableSizeW(len(nexthops), weights) == len(dp.lb[fwdIndex(old.adj)].buckets) {
		adjs := make([]uint32, len(nexthops))
		for i := range nexthops {
			adjs[i] = dp.adjacencyForNexthop(nexthops[i], ifIDs[i])
		}
		dp.updateLB(fwdIndex(old.adj), adjs, weights)
		return
	}
	dp.addRouteV4MultiW(fib, prefix, plen, nexthops, ifIDs, weights)
}

// UpdateRoute6Multi / UpdateRoute6MultiW are the IPv6 twins.
func (dp *Dataplane) UpdateRoute6Multi(prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16) {
	dp.UpdateRoute6MultiW(prefix, plen, nexthops, ifIDs, nil)
}

func (dp *Dataplane) UpdateRoute6MultiW(prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16, weights []uint16) {
	dp.updateRoute6MultiW(dp.ifFib6(ifIDs[0]), prefix, plen, nexthops, ifIDs, weights)
}

func (dp *Dataplane) updateRoute6MultiW(fib *V6Fib, prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16, weights []uint16) {
	weights = normWeights(weights, len(nexthops))
	masked := mask6(prefix, plen)
	if old, had := fib.routes[v6key{masked, plen}]; had && fwdIsLB(old) && len(nexthops) > 1 &&
		lbTableSizeW(len(nexthops), weights) == len(dp.lb[fwdIndex(old)].buckets) {
		adjs := make([]uint32, len(nexthops))
		for i := range nexthops {
			adjs[i] = dp.adjacency6ForNexthop(nexthops[i], ifIDs[i])
		}
		dp.updateLB(fwdIndex(old), adjs, weights)
		return
	}
	dp.addRoute6MultiW(fib, prefix, plen, nexthops, ifIDs, weights)
}

// LBInUse reports load-balance pool occupancy (tests/observability).
func (dp *Dataplane) LBInUse() (used, free int) {
	return len(dp.lb) - len(dp.lbFree), len(dp.lbFree)
}
