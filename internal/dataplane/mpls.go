package dataplane

// MPLS label switching — the label FIB, label-stack forwarding objects, and
// the four MPLS graph nodes. Design: docs/DESIGN-MPLS.md.
//
// The label FIB (LFIB) is keyed on (label << 1) | S, a 21-bit key, so
// "pop at bottom-of-stack" and "swap with more labels below" are DIFFERENT
// entries by construction and the fast path never branches on the S bit. The
// lookup node always POPS the label it looked up: SWAP is
// pop + push of a pre-built stack, PHP is pop + forward, disposition is pop +
// IP handoff. One code path each; the leaf's precomputed arc encodes the op.
//
//	ethernet-input ─0x8847─▶ mpls-input ─┬─▶ mpls-rewrite ─▶ mpls-output ─▶ tx
//	                          (lookup+pop)├─▶ ip4-rewrite/ip6-rewrite (disposition)
//	                                      ├─▶ mpls-imposition         (labelled VRF route)
//	                                      └─▶ mpls-input              (explicit-null pop)
//	ip4/ip6-lookup ─labelled route─▶ mpls-imposition ─▶ mpls-output ─▶ tx
//
// Dispositions land in ip4/ip6-REWRITE, not -input: the lookup happens inline
// here, which also means they bypass the ip4/ip6 input feature arc — ingress
// ACL, NAT, DPI, flow table. Imposition likewise leaves ip4/ip6-lookup for
// mpls-imposition and never reaches the output feature arc. Both are deliberate
// and both are documented in docs/DESIGN-MPLS.md; neither is a place to hang a
// filter.
//
// Label state lives in mplsLabelObj forwarding objects (handle kind 5), NEVER
// in adjacencies: ARP re-resolution rebuilds adjacencies from scratch, and a
// label stack stored there would be silently lost. An MPLS adjacency differs
// from its IP sibling only by EtherType 0x8847 (and the Mpls flag that
// preserves it across re-resolution) — the same neighbor entry resolves both.
//
// TTL is UNIFORM (RFC 3443 uniform model, matching Linux ip_ttl_propagate=1):
// push copies the (decremented) IP TTL into every imposed label; swap writes
// popped-1; disposition merges min(IP TTL, MPLS TTL) back so the IP layer's
// own decrement/expiry logic applies. min(), not copy, so a hostile label
// can never inflate a TTL.

import "encoding/binary"

const (
	// EtherTypeMPLS is the MPLS unicast EtherType (RFC 3032).
	EtherTypeMPLS = 0x8847
	// etherTypeMPLSMcast (0x8848) is MPLS multicast — recognized, not supported.
	etherTypeMPLSMcast = 0x8848
)

// Reserved label values (RFC 3032).
const (
	MplsLabelIPv4ExplicitNull = 0
	MplsLabelRouterAlert      = 1
	MplsLabelIPv6ExplicitNull = 2
	MplsLabelImplicitNull     = 3 // never on the wire: "pop and forward" (PHP)
	MplsLabelFirstUnreserved  = 16
	MplsLabelMax              = 0xfffff
)

const (
	// mplsMaxLabels bounds every label-stack walk over attacker-controlled
	// bytes (flow hash, TTL-expiry BoS search, and the explicit-null pop
	// self-arc).
	mplsMaxLabels = 12
	// mplsMaxL3Off enforces mplsMaxLabels on the self-arc. L3Off starts at the
	// L2 header length and advances 4 per pop, so capping it caps the walk
	// regardless of frame size: 14 + 4n <= 66 gives 13 pops untagged, 12 with
	// a VLAN tag, 11 behind two. Without this a single MTU-sized frame of stacked
	// explicit-nulls costs ~370 node dispatches instead of 12 — remote CPU
	// amplification needing no valid LFIB entry, since labels 0 and 2 are
	// installed structurally on every MPLS router. Spelled out rather than
	// reusing encapReserve: that constant is headroom for L2 prepends and only
	// coincidentally equals the largest L2 header.
	mplsMaxL3Off = EthHeaderLen + VlanTagLen + 4*mplsMaxLabels

	mplsKeyBits   = 21 // (label << 1) | S
	mplsChunkBits = 12 // 4096 leaves per chunk; 512 chunk slots
	mplsChunkMask = 1<<mplsChunkBits - 1

	// mplsDispIfBound in mplsLeaf.fibIdx means "look up in the ingress
	// interface's bound table" (the explicit-null default); any other value
	// is a dense V4/V6 FIB index for a configured VRF disposition.
	mplsDispIfBound = 0xffff
)

// mplsKey builds the 21-bit LFIB key from a label value and the
// bottom-of-stack bit.
func mplsKey(label uint32, eos bool) uint32 {
	k := label << 1
	if eos {
		k |= 1
	}
	return k
}

// mplsKeyFromWord extracts the key from a label-stack word (host uint32 of
// the big-endian wire bytes): label from bits 31:12, S from bit 8.
func mplsKeyFromWord(w uint32) uint32 { return (w>>12)<<1 | (w>>8)&1 }

// mpls-input arcs. The zero value (drop) is what an empty LFIB slot yields, so
// a miss needs no special case. Dispositions validate and look up INLINE and
// land directly in the family's rewrite node: they deliberately bypass the
// ip4/ip6 input feature arcs.
const (
	MplsNextDrop    uint8 = iota // unknown/reserved label, malformed stack
	MplsNextRewrite              // swap or PHP: label mutation in mpls-rewrite
	MplsNextIP4                  // eos disposition, lookup done inline -> ip4-rewrite
	MplsNextIP6                  // eos disposition -> ip6-rewrite
	MplsNextLookup               // pop a non-BoS null, look up the next label (self-arc)
	MplsNextImpose               // a disposition lookup hit a labelled route -> re-imposition
)

// mplsLeafSniffIP is a leaf DIRECTIVE, not an arc: a disposition whose payload
// family was never declared reads the first nibble and continues as
// MplsNextIP4 or MplsNextIP6. It lives outside the arc space (arcs are dense
// 0..n-1) so it can never be mistaken for one, and so adding a real arc later
// cannot collide with it. Never assign it to nexts[i].
const mplsLeafSniffIP uint8 = 0xff

// MplsPayload types the IP packet a disposition exposes. The label stack
// carries no protocol field, so the family has to come from somewhere: a
// static label declares it, and an LDP-learned one cannot (LDP does not
// signal it either), so it reads the first nibble — the same fallback Linux
// makes when its route carries MPT_UNSPEC.
type MplsPayload uint8

const (
	MplsPayloadV4  MplsPayload = iota // declared IPv4
	MplsPayloadV6                     // declared IPv6
	MplsPayloadAny                    // undeclared: read the first nibble
)

// mpls-rewrite arcs. The common complete-adjacency case finishes its L2
// inline and goes straight to tx; mpls-output is the slow path (ARP/ND
// resolution + park, bonds, defensive egress checks).
const (
	MplsRwNextOutput uint8 = iota // slow path: L2 + tx via mpls-output
	MplsRwNextDrop
	MplsRwNextIP4 // PHP at bottom-of-stack, IPv4 payload -> ip4-rewrite
	MplsRwNextIP6 // PHP at bottom-of-stack, IPv6 payload -> ip6-rewrite
	MplsRwNextTx  // fast path: L2 already prepended inline
)

// mplsImposeNextTx is mpls-imposition's fast-path arc (L2 done inline).
const mplsImposeNextTx uint8 = 2

// lookupNextMpls is the third arc on ip4-lookup / ip6-lookup: the resolved
// forwarding handle is a label object (a labelled route) — divert to
// mpls-imposition. Unlabelled single-path routes never reach the check.
const lookupNextMpls uint8 = 2

// mplsLeaf is one LFIB entry: 8 bytes, one cache access. `next` is the
// PRECOMPUTED mpls-input arc: the fast path never branches on
// op/EOS/payload-proto — the key and the arc already encode them.
type mplsLeaf struct {
	handle uint32 // MplsNextRewrite: fwdMplsLabel (swap) | fwdAdj (PHP) | fwdLB (ECMP)
	next   uint8  // mpls-input arc, or the mplsLeafSniffIP directive
	errc   uint8  // MplsNextDrop: the drop reason (0 = ErrMPLSNoLabel)
	fibIdx uint16 // dispositions: dense FIB index; mplsDispIfBound = ingress binding
}

// mplsCounter is the per-label packet/byte counter, in a parallel chunk so
// the leaf stays 8 bytes.
type mplsCounter struct {
	Pkts  uint64
	Bytes uint64
}

// MplsFib is the label FIB: a chunked two-level array over the 21-bit key.
// LDP allocates labels contiguously from 16 upward, so real deployments
// touch one or two 32 KiB chunks (~64 KiB/worker) instead of an 8 MiB
// flat array — the right trade for shared-nothing per-worker replicas.
type MplsFib struct {
	chunks [1 << (mplsKeyBits - mplsChunkBits)]*[1 << mplsChunkBits]mplsLeaf
	counts [1 << (mplsKeyBits - mplsChunkBits)]*[1 << mplsChunkBits]mplsCounter
	// routes is the control-plane store of operator-installed entries
	// (reserved-label defaults are structural and deliberately excluded).
	routes map[uint32]mplsLeaf
}

// lookup is the hot path: two dependent loads. A nil chunk or empty slot
// returns the zero leaf, whose arc is MplsNextDrop.
func (f *MplsFib) lookup(key uint32) mplsLeaf {
	c := f.chunks[key>>mplsChunkBits]
	if c == nil {
		return mplsLeaf{}
	}
	return c[key&mplsChunkMask]
}

// setLeaf writes a leaf (and materializes its chunk + counter chunk).
func (f *MplsFib) setLeaf(key uint32, leaf mplsLeaf) {
	ci := key >> mplsChunkBits
	if f.chunks[ci] == nil {
		f.chunks[ci] = &[1 << mplsChunkBits]mplsLeaf{}
		f.counts[ci] = &[1 << mplsChunkBits]mplsCounter{}
	}
	f.chunks[ci][key&mplsChunkMask] = leaf
}

// MplsStats are the aggregate MPLS counters (per worker; summed for display).
type MplsStats struct {
	Switched      uint64 // transit: swap / swap-and-push / PHP
	SwitchedBytes uint64
	Imposed       uint64 // IP -> MPLS (labelled-route pushes)
	ImposedBytes  uint64
	Disposed4     uint64 // MPLS -> IPv4 (pop at bottom of stack)
	Disposed6     uint64 // MPLS -> IPv6
	DisposedBytes uint64
}

// mplsLabelObj is the label-imposition forwarding object (handle kind
// fwdMplsLabel): a pre-built network-order label stack plus the handle to
// forward through after the push. `stack` is built at config time — S set on
// the last word only when the payload below is IP — and the dataplane
// patches only TTL (and, on swap, TC) bytes per packet. `next` is a plain
// MPLS-link-type adjacency or a load-balance; never another label object.
type mplsLabelObj struct {
	stack []byte
	next  uint32
}

// EnsureMplsFib creates the label FIB on first use, pre-installing the
// reserved labels (default behavior with no fast-path special
// cases): explicit-null 0/2 at BoS dispose to the ingress interface's
// v4/v6 table, above BoS they pop and continue the label lookup; router
// alert and the remaining reserved values drop with a distinct counter.
func (dp *Dataplane) EnsureMplsFib() *MplsFib {
	if dp.mplsFib != nil {
		return dp.mplsFib
	}
	f := &MplsFib{routes: make(map[uint32]mplsLeaf)}
	f.setLeaf(mplsKey(MplsLabelIPv4ExplicitNull, true), mplsLeaf{next: MplsNextIP4, fibIdx: mplsDispIfBound})
	f.setLeaf(mplsKey(MplsLabelIPv4ExplicitNull, false), mplsLeaf{next: MplsNextLookup})
	f.setLeaf(mplsKey(MplsLabelIPv6ExplicitNull, true), mplsLeaf{next: MplsNextIP6, fibIdx: mplsDispIfBound})
	f.setLeaf(mplsKey(MplsLabelIPv6ExplicitNull, false), mplsLeaf{next: MplsNextLookup})
	for label := uint32(1); label < MplsLabelFirstUnreserved; label++ {
		if label == MplsLabelIPv4ExplicitNull || label == MplsLabelIPv6ExplicitNull {
			continue
		}
		f.setLeaf(mplsKey(label, true), mplsLeaf{next: MplsNextDrop, errc: ErrMPLSReserved})
		f.setLeaf(mplsKey(label, false), mplsLeaf{next: MplsNextDrop, errc: ErrMPLSReserved})
	}
	dp.mplsFib = f
	return f
}

// SetInterfaceMpls enables/disables MPLS ingress (EtherType 0x8847) on a
// logical interface. Default off: an edge that isn't explicitly MPLS-enabled
// never accepts labels.
func (dp *Dataplane) SetInterfaceMpls(ifID uint16, on bool) {
	for int(ifID) >= len(dp.ifMpls) {
		dp.ifMpls = append(dp.ifMpls, false)
	}
	dp.ifMpls[ifID] = on
	if on {
		dp.EnsureMplsFib()
		dp.hasMpls = true
	}
}

// --- label-object pool (lifecycle mirrors the load-balance pool) ------------

// allocMplsLbl creates a label object owning one reference on its next
// handle (released when the object retires). Returns the pool index.
func (dp *Dataplane) allocMplsLbl(stack []byte, next uint32) uint32 {
	dp.handleRetain(next)
	obj := mplsLabelObj{stack: stack, next: next}
	if n := len(dp.mplsLblFree); n > 0 {
		idx := dp.mplsLblFree[n-1]
		dp.mplsLblFree = dp.mplsLblFree[:n-1]
		dp.mplsLbl[idx] = obj
		return idx
	}
	idx := uint32(len(dp.mplsLbl))
	dp.mplsLbl = append(dp.mplsLbl, obj)
	for int(idx) >= len(dp.mplsLblRefs) {
		dp.mplsLblRefs = append(dp.mplsLblRefs, 0)
	}
	return idx
}

func (dp *Dataplane) mplsLblRetain(idx uint32) {
	for int(idx) >= len(dp.mplsLblRefs) {
		dp.mplsLblRefs = append(dp.mplsLblRefs, 0)
	}
	dp.mplsLblRefs[idx]++
}

// mplsLblRelease drops one reference; at zero the object retires and
// releases its next handle (adjacency or load-balance) in turn.
func (dp *Dataplane) mplsLblRelease(idx uint32) {
	if int(idx) >= len(dp.mplsLblRefs) || dp.mplsLblRefs[idx] == 0 {
		return
	}
	if dp.mplsLblRefs[idx]--; dp.mplsLblRefs[idx] > 0 {
		return
	}
	dp.handleRelease(dp.mplsLbl[idx].next)
	dp.mplsLbl[idx] = mplsLabelObj{}
	dp.mplsLblFree = append(dp.mplsLblFree, idx)
}

// MplsLblInUse reports label-object pool occupancy (tests/observability).
func (dp *Dataplane) MplsLblInUse() (used, free int) {
	return len(dp.mplsLbl) - len(dp.mplsLblFree), len(dp.mplsLblFree)
}

// buildMplsStack pre-builds the network-order label words for a stack:
// outermost first, EXP 0, TTL 0 (patched per packet), S on the last word
// only when the payload below it is IP (eos).
func buildMplsStack(labels []uint32, eos bool) []byte {
	b := make([]byte, 4*len(labels))
	for i, l := range labels {
		w := (l & MplsLabelMax) << 12
		if eos && i == len(labels)-1 {
			w |= 0x100
		}
		binary.BigEndian.PutUint32(b[i*4:i*4+4], w)
	}
	return b
}

// filterImplicitNull removes implicit-null (3) entries from an out-label
// list: label 3 means "push nothing" (PHP), never a wire label.
func filterImplicitNull(labels []uint32) []uint32 {
	out := labels[:0:0]
	for _, l := range labels {
		if l != MplsLabelImplicitNull {
			out = append(out, l)
		}
	}
	return out
}

// --- LFIB installation (control-plane; runs on the worker via the mailbox) --

// mplsFibInsert installs a leaf under the refcount discipline (the exact
// shape of fibInsert4): retain the new handle, write, release the displaced.
func (dp *Dataplane) mplsFibInsert(key uint32, leaf mplsLeaf) {
	f := dp.EnsureMplsFib()
	old, had := f.routes[key]
	if leaf.next == MplsNextRewrite {
		dp.handleRetain(leaf.handle)
	}
	f.routes[key] = leaf
	f.setLeaf(key, leaf)
	if had && old.next == MplsNextRewrite {
		dp.handleRelease(old.handle)
	}
}

func (dp *Dataplane) mplsFibDelete(key uint32) {
	f := dp.mplsFib
	if f == nil {
		return
	}
	old, had := f.routes[key]
	if !had {
		return
	}
	delete(f.routes, key)
	f.setLeaf(key, mplsLeaf{})
	if ci := key >> mplsChunkBits; f.counts[ci] != nil {
		f.counts[ci][key&mplsChunkMask] = mplsCounter{} // a reused label starts at zero
	}
	if old.next == MplsNextRewrite {
		dp.handleRelease(old.handle)
	}
}

// MplsPath is one path of a swap/PHP label route.
type MplsPath struct {
	NextHop  uint32 // IPv4 next hop (V6 false)
	NextHop6 IP6    // IPv6 next hop (V6 true)
	V6       bool
	IfID     uint16
	Out      []uint32 // out-labels, outermost first; empty (or all implicit-null) = PHP
	Weight   uint16   // 0 = 1
}

// mplsValidLocal bounds an operator-installable local label.
func mplsValidLocal(label uint32) bool {
	return label >= MplsLabelFirstUnreserved && label <= MplsLabelMax
}

// AddMplsSwap installs a transit label route: swap (out-labels present) or
// PHP (empty after implicit-null filtering). Installs BOTH the EOS and
// non-EOS entries — Linux's LFIB has no S bit, and the two need different
// pre-built stacks (the S bit of the bottom pushed word) and, for PHP,
// different egress adjacencies (IP vs MPLS EtherType).
func (dp *Dataplane) AddMplsSwap(inLabel uint32, paths []MplsPath) {
	if !mplsValidLocal(inLabel) || len(paths) == 0 {
		return
	}
	dp.hasMpls = true
	dp.mplsFibInsert(mplsKey(inLabel, true), dp.mplsSwapLeaf(paths, true))
	dp.mplsFibInsert(mplsKey(inLabel, false), dp.mplsSwapLeaf(paths, false))
}

// mplsSwapLeaf builds the leaf for one EOS state: per-path handles (label
// object for swap, bare adjacency for PHP), a load-balance over them when
// multipath. Handles are freshly built per entry — the EOS and non-EOS
// entries own independent objects (independent stacks, independent refs).
func (dp *Dataplane) mplsSwapLeaf(paths []MplsPath, eos bool) mplsLeaf {
	handles := make([]uint32, len(paths))
	weights := make([]uint16, len(paths))
	for i, p := range paths {
		handles[i] = dp.mplsSwapPathHandle(p, eos)
		if p.Weight == 0 {
			weights[i] = 1
		} else {
			weights[i] = p.Weight
		}
	}
	h := handles[0]
	if len(handles) > 1 {
		w := normWeights(weights, len(handles))
		h = fwdMake(fwdLB, dp.allocLB(buildLBTableW(handles, w), handles, w))
	}
	return mplsLeaf{handle: h, next: MplsNextRewrite}
}

// mplsSwapPathHandle compiles one path: PHP yields the egress adjacency
// directly (IP-typed at EOS — the exposed payload is an IP packet — and
// MPLS-typed above it); swap yields a label object over an MPLS adjacency.
//
// Every adjacency here is selected by the NEXT HOP's family (p.V6), which is
// what an adjacency actually is: the protocol that resolves the neighbour and
// writes the L2 header. It is not the payload's family — mpls-rewrite reads
// that off the wire at bottom-of-stack. Conflating the two is what made every
// LDP-learned IPv6 label resolve an adjacency for 0.0.0.0.
func (dp *Dataplane) mplsSwapPathHandle(p MplsPath, eos bool) uint32 {
	out := filterImplicitNull(p.Out)
	if len(out) == 0 { // PHP: pop and forward
		if eos { // exposed payload is IP: an IP-typed adjacency
			if p.V6 {
				return dp.adjacency6ForNexthop(p.NextHop6, p.IfID)
			}
			return dp.adjacencyForNexthop(p.NextHop, p.IfID)
		}
		if p.V6 {
			return dp.adjacency6ForNexthopMpls(p.NextHop6, p.IfID)
		}
		return dp.adjacencyForNexthopMpls(p.NextHop, p.IfID)
	}
	var adjH uint32
	if p.V6 {
		adjH = dp.adjacency6ForNexthopMpls(p.NextHop6, p.IfID)
	} else {
		adjH = dp.adjacencyForNexthopMpls(p.NextHop, p.IfID)
	}
	return fwdMake(fwdMplsLabel, dp.allocMplsLbl(buildMplsStack(out, eos), adjH))
}

// AddMplsPop installs a disposition: pop at bottom-of-stack and hand the
// payload to IPv4/IPv6, looked up in `table` (or the ingress interface's
// bound table when ifBound). The non-EOS entry pops and continues the label
// lookup, mirroring explicit-null (and Linux, which has no S distinction).
// MplsPayloadAny implies ifBound: one leaf holds one FIB index, so a
// disposition that only learns its family per packet can only look up in the
// ingress interface's table (which is per-family by construction). Every
// undeclared label reaching here is LDP-learned, and those are always bound.
func (dp *Dataplane) AddMplsPop(inLabel uint32, payload MplsPayload, table FibID, ifBound bool) {
	if !mplsValidLocal(inLabel) {
		return
	}
	dp.hasMpls = true
	leaf := mplsLeaf{fibIdx: mplsDispIfBound}
	switch {
	case payload == MplsPayloadAny:
		leaf.next = mplsLeafSniffIP
	case payload == MplsPayloadV6:
		leaf.next = MplsNextIP6
		if !ifBound {
			leaf.fibIdx = dp.V6FibIndex(table)
		}
	default:
		leaf.next = MplsNextIP4
		if !ifBound {
			leaf.fibIdx = dp.V4FibIndex(table)
		}
	}
	dp.mplsFibInsert(mplsKey(inLabel, true), leaf)
	dp.mplsFibInsert(mplsKey(inLabel, false), mplsLeaf{next: MplsNextLookup})
}

// DeleteMplsLabel removes both EOS states of a local label.
func (dp *Dataplane) DeleteMplsLabel(inLabel uint32) {
	if !mplsValidLocal(inLabel) {
		return
	}
	dp.mplsFibDelete(mplsKey(inLabel, true))
	dp.mplsFibDelete(mplsKey(inLabel, false))
}

// MplsRoutes returns the installed (operator) label routes: key -> leaf.
func (dp *Dataplane) MplsRoutes() map[uint32]mplsLeaf {
	if dp.mplsFib == nil {
		return nil
	}
	return dp.mplsFib.routes
}

// MplsLabelCounter returns the per-label packet/byte counters for one key.
func (dp *Dataplane) MplsLabelCounter(label uint32, eos bool) (pkts, bytes uint64) {
	f := dp.mplsFib
	if f == nil {
		return 0, 0
	}
	key := mplsKey(label, eos)
	c := f.counts[key>>mplsChunkBits]
	if c == nil {
		return 0, 0
	}
	e := c[key&mplsChunkMask]
	return e.Pkts, e.Bytes
}

// --- labelled IP routes (imposition) ----------------------------------------

// mplsImposeHandle4 compiles one labelled IPv4 path to a forwarding handle:
// a label object (S set on the bottom word — IP payload) over an MPLS
// adjacency. Empty stacks (implicit-null) fall back to the plain adjacency.
func (dp *Dataplane) mplsImposeHandle4(nexthop uint32, ifID uint16, labels []uint32) uint32 {
	labels = filterImplicitNull(labels)
	if len(labels) == 0 {
		return dp.adjacencyForNexthop(nexthop, ifID)
	}
	adjH := dp.adjacencyForNexthopMpls(nexthop, ifID)
	return fwdMake(fwdMplsLabel, dp.allocMplsLbl(buildMplsStack(labels, true), adjH))
}

func (dp *Dataplane) mplsImposeHandle6(nexthop IP6, ifID uint16, labels []uint32) uint32 {
	labels = filterImplicitNull(labels)
	if len(labels) == 0 {
		return dp.adjacency6ForNexthop(nexthop, ifID)
	}
	adjH := dp.adjacency6ForNexthopMpls(nexthop, ifID)
	return fwdMake(fwdMplsLabel, dp.allocMplsLbl(buildMplsStack(labels, true), adjH))
}

// AddRouteV4Labels installs prefix/plen -> next hop with a label stack to
// impose (the labelled-next-hop form). An empty/implicit-null-only stack
// degenerates to AddRouteV4.
func (dp *Dataplane) AddRouteV4Labels(prefix uint32, plen uint8, nexthop uint32, ifID uint16, labels []uint32) {
	h := dp.mplsImposeHandle4(nexthop, ifID, labels)
	if fwdKind(h) == fwdMplsLabel {
		dp.hasMpls = true
	}
	dp.fibInsert4(dp.ifFib(ifID), prefix, plen, h)
}

// AddRouteV4MultiLabels installs a multipath route with per-path label
// stacks (parallel to nexthops/ifIDs; a nil stack = unlabelled path).
func (dp *Dataplane) AddRouteV4MultiLabels(prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16, stacks [][]uint32, weights []uint16) {
	dp.addRouteV4MultiLabels(dp.ifFib(ifIDs[0]), prefix, plen, nexthops, ifIDs, stacks, weights)
}

func (dp *Dataplane) addRouteV4MultiLabels(fib *V4Fib, prefix uint32, plen uint8, nexthops []uint32, ifIDs []uint16, stacks [][]uint32, weights []uint16) {
	if len(nexthops) == 1 {
		h := dp.mplsImposeHandle4(nexthops[0], ifIDs[0], stacks[0])
		if fwdKind(h) == fwdMplsLabel {
			dp.hasMpls = true
		}
		dp.fibInsert4(fib, prefix, plen, h)
		return
	}
	weights = normWeights(weights, len(nexthops))
	handles := make([]uint32, len(nexthops))
	for i := range nexthops {
		handles[i] = dp.mplsImposeHandle4(nexthops[i], ifIDs[i], stacks[i])
	}
	dp.hasMpls = true
	h := fwdMake(fwdLB, dp.allocLB(buildLBTableW(handles, weights), handles, weights))
	dp.fibInsert4(fib, prefix, plen, h)
}

// AddRoute6Labels / AddRoute6MultiLabels are the IPv6 twins.
func (dp *Dataplane) AddRoute6Labels(prefix IP6, plen uint8, nexthop IP6, ifID uint16, labels []uint32) {
	h := dp.mplsImposeHandle6(nexthop, ifID, labels)
	if fwdKind(h) == fwdMplsLabel {
		dp.hasMpls = true
	}
	dp.fibInsert6(dp.ifFib6(ifID), prefix, plen, h)
}

func (dp *Dataplane) AddRoute6MultiLabels(prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16, stacks [][]uint32, weights []uint16) {
	dp.addRoute6MultiLabels(dp.ifFib6(ifIDs[0]), prefix, plen, nexthops, ifIDs, stacks, weights)
}

func (dp *Dataplane) addRoute6MultiLabels(fib *V6Fib, prefix IP6, plen uint8, nexthops []IP6, ifIDs []uint16, stacks [][]uint32, weights []uint16) {
	if len(nexthops) == 1 {
		h := dp.mplsImposeHandle6(nexthops[0], ifIDs[0], stacks[0])
		if fwdKind(h) == fwdMplsLabel {
			dp.hasMpls = true
		}
		dp.fibInsert6(fib, prefix, plen, h)
		return
	}
	weights = normWeights(weights, len(nexthops))
	handles := make([]uint32, len(nexthops))
	for i := range nexthops {
		handles[i] = dp.mplsImposeHandle6(nexthops[i], ifIDs[i], stacks[i])
	}
	dp.hasMpls = true
	h := fwdMake(fwdLB, dp.allocLB(buildLBTableW(handles, weights), handles, weights))
	dp.fibInsert6(fib, prefix, plen, h)
}

// --- MPLS-typed adjacencies -------------------------------------------------

// adjacencyForNexthopMpls finds or creates the MPLS-link-type adjacency for a
// next hop: the same neighbor entry as the IP adjacency (one ARP resolution
// updates both), a distinct adjacency (EtherType 0x8847, Mpls flag). The
// Mpls flag survives re-resolution — resolveAdjacency re-stamps the
// EtherType from it.
func (dp *Dataplane) adjacencyForNexthopMpls(nexthop uint32, ifID uint16) uint32 {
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
			dp.Adj[ai].Kind == AdjNexthop && dp.Adj[ai].Mpls {
			return ai
		}
	}
	e := dp.ifs.entries[ifID]
	adj := Adjacency{Kind: AdjNexthop, Mpls: true, Port: e.port, IfID: ifID, NextHopIP: nexthop}
	if nb.MAC != ([6]byte{}) {
		adj = NewAdjacency(nb.MAC, dp.ifMAC(ifID), e.vlan, e.port)
		adj.setL2EtherType(EtherTypeMPLS)
		adj.Kind = AdjNexthop
		adj.Mpls = true
		adj.IfID = ifID
		adj.NextHopIP = nexthop
	}
	ai := dp.allocAdj(adj)
	nb.adjs = append(nb.adjs, ai)
	return ai
}

// adjacency6ForNexthopMpls is the IPv6-next-hop twin (ND resolves it; the
// wire EtherType is still 0x8847).
func (dp *Dataplane) adjacency6ForNexthopMpls(nexthop IP6, ifID uint16) uint32 {
	if dp.neighbors6 == nil {
		dp.neighbors6 = make(map[neighbor6Key]*Neighbor)
	}
	k := neighbor6Key{ifID, nexthop}
	nb := dp.neighbors6[k]
	if nb == nil {
		nb = &Neighbor{State: NeighborIncomplete}
		dp.putNeighbor6(k, nb)
	}
	for _, ai := range nb.adjs {
		if dp.Adj[ai].IfID == ifID && dp.Adj[ai].NextHop6 == nexthop &&
			dp.Adj[ai].Kind == AdjNexthop && dp.Adj[ai].Mpls {
			return ai
		}
	}
	e := dp.ifs.entries[ifID]
	adj := Adjacency{Kind: AdjNexthop, Mpls: true, V6: true, Port: e.port, IfID: ifID, NextHop6: nexthop}
	if nb.MAC != ([6]byte{}) {
		adj = NewAdjacency(nb.MAC, dp.ifMAC(ifID), e.vlan, e.port)
		adj.setL2EtherType(EtherTypeMPLS)
		adj.Kind = AdjNexthop
		adj.Mpls = true
		adj.V6 = true
		adj.IfID = ifID
		adj.NextHop6 = nexthop
	}
	ai := dp.allocAdj(adj)
	nb.adjs = append(nb.adjs, ai)
	return ai
}

// --- per-packet helpers -----------------------------------------------------

// mplsFlowHash hashes a labelled packet's flow for ECMP: XOR of the label
// values (walked to bottom-of-stack, bounded), mixed with the inner IP flow
// hash found by first-nibble sniff, so hashing stays flow-coherent through the
// core. data/l3 as in the node loops.
func mplsFlowHash(data []byte, l3 int) uint32 {
	h := uint32(2166136261)
	off := l3
	for n := 0; n < mplsMaxLabels; n++ {
		if off+4 > len(data) {
			return mixFlow(h)
		}
		w := binary.BigEndian.Uint32(data[off : off+4])
		h = (h ^ w>>12) * 16777619
		off += 4
		if w&0x100 != 0 { // bottom of stack
			break
		}
	}
	if off < len(data) {
		switch data[off] >> 4 {
		case 4:
			return mixFlow(h, flowHash4(data, off))
		case 6:
			return mixFlow(h, flowHash6(data, off))
		}
	}
	return mixFlow(h)
}

// mplsDispTTL4 merges the popped label's TTL into an exposed IPv4 header:
// uniform model, min() so a label can never inflate the IP TTL. The
// checksum is fixed up incrementally so downstream validation still passes.
func mplsDispTTL4(buf []byte, ip3 int, mplsTTL uint8) {
	if t := buf[ip3+8]; mplsTTL < t {
		old := binary.BigEndian.Uint16(buf[ip3+8 : ip3+10]) // TTL | protocol word
		buf[ip3+8] = mplsTTL
		csum := binary.BigEndian.Uint16(buf[ip3+10 : ip3+12])
		binary.BigEndian.PutUint16(buf[ip3+10:ip3+12],
			ChecksumUpdate16(csum, old, binary.BigEndian.Uint16(buf[ip3+8:ip3+10])))
	}
}

// mplsDispTTL6 is the IPv6 twin (hop limit; no checksum).
func mplsDispTTL6(buf []byte, ip3 int, mplsTTL uint8) {
	if mplsTTL < buf[ip3+7] {
		buf[ip3+7] = mplsTTL
	}
}

// icmpMplsTimeExceeded generates ICMP Time Exceeded for an expired label:
// walk the remaining stack to bottom (bounded), sniff the payload family,
// point L3Off at the inner IP header and reuse the ordinary IP machinery
// (shared rate limiter, RFC 1812 suppression, L2-source return path). The
// RFC 4950 label-stack extension is deliberately not implemented. popped is
// the label word already consumed by mpls-input (its S bit says whether the
// payload starts at L3Off directly).
func (dp *Dataplane) icmpMplsTimeExceeded(id BufferID, m *PacketBuffer, popped uint32) {
	data := dp.Pool.Bytes(id, m)
	ip3 := int(m.L3Off)
	if popped&0x100 == 0 { // more labels below: walk to bottom of stack
		found := false
		for n := 0; n < mplsMaxLabels; n++ {
			if ip3+4 > len(data) {
				return
			}
			w := binary.BigEndian.Uint32(data[ip3 : ip3+4])
			ip3 += 4
			if w&0x100 != 0 {
				found = true
				break
			}
		}
		if !found {
			return
		}
	}
	if ip3 >= len(data) {
		return
	}
	old := m.L3Off
	m.L3Off = uint16(ip3)
	switch data[ip3] >> 4 {
	case 4:
		dp.icmpTimeExceeded4(id, m)
	case 6:
		dp.icmpTimeExceeded6(id, m)
	}
	m.L3Off = old
}

// --- graph nodes ------------------------------------------------------------

// mplsInputFn: validate + LFIB lookup + POP, input and lookup in one node (no
// MPLS feature arc justifies a split). The looked-up label is ALWAYS popped —
// L3Off advances 4 bytes; the popped word stays readable below L3Off for
// mpls-rewrite's TTL/TC carry, so the 16-byte PacketBuffer needs no new field.
// The leaf's precomputed arc encodes the operation; the transit path is two
// dependent loads + one switch.
func mplsInputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	lf := dp.mplsFib
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		if lf == nil || m.GSOType != 0 || l3+4 > len(data) || l3 > mplsMaxL3Off {
			switch {
			case lf == nil:
				m.Error = ErrMPLSDisabled
			case m.GSOType != 0:
				m.Error = ErrMPLSUnsupported // a super-frame can't legitimately be labelled
			case l3 > mplsMaxL3Off:
				m.Error = ErrMPLSStackTooDeep // the self-arc bound; see mplsMaxL3Off
			default:
				m.Error = ErrMPLSBadHeader // truncated stack
			}
			nexts[i] = MplsNextDrop
			continue
		}
		w := binary.BigEndian.Uint32(data[l3 : l3+4])
		if w&0xff == 0 { // TTL 0 on arrival: malformed (RFC 3032)
			m.Error = ErrMPLSTTLExpired
			nexts[i] = MplsNextDrop
			continue
		}
		key := mplsKeyFromWord(w)
		leaf := lf.lookup(key)
		if c := lf.counts[key>>mplsChunkBits]; c != nil {
			e := &c[key&mplsChunkMask]
			e.Pkts++
			e.Bytes += uint64(m.Length)
		}
		m.L3Off += 4 // pop: the label just used is consumed
		switch leaf.next {
		case MplsNextRewrite:
			h := leaf.handle
			if fwdIsLB(h) {
				h = dp.resolveFwd(h, mplsFlowHash(data, l3)) // hash includes the incoming label
				if h == 0 {
					m.Error = ErrNoRoute
					nexts[i] = MplsNextDrop
					continue
				}
			}
			m.NextHop = h
			nexts[i] = MplsNextRewrite
		case MplsNextIP4:
			nexts[i] = dp.mplsDispose4(m, data, leaf, uint8(w))
		case MplsNextIP6:
			nexts[i] = dp.mplsDispose6(m, data, leaf, uint8(w))
		case mplsLeafSniffIP: // undeclared family (LDP-learned): read the nibble
			if ip3 := int(m.L3Off); ip3 < len(data) && data[ip3]>>4 == 6 {
				nexts[i] = dp.mplsDispose6(m, data, leaf, uint8(w))
			} else {
				nexts[i] = dp.mplsDispose4(m, data, leaf, uint8(w))
			}
		case MplsNextLookup: // non-BoS null: popped; look up the next label
			// Carry the popped TTL down: min(), never copy, so a stack of
			// nulls cannot launder a nearly-expired TTL into a fresh one and
			// let a loop run forever. NOT popped-1: popping a stacked null is
			// a lookup continuation inside ONE LSR, not a hop, and RFC 3443
			// uniform is one decrement per LSR. The single decrement happens
			// where the packet actually leaves — swap, PHP, or disposition.
			if nl, pTTL := int(m.L3Off), uint8(w); nl+4 <= len(data) && data[nl+3] > pTTL {
				data[nl+3] = pTTL
			}
			nexts[i] = MplsNextLookup
		default: // MplsNextDrop: unknown label (zero leaf) or reserved
			if m.Error = leaf.errc; m.Error == ErrNone {
				m.Error = ErrMPLSNoLabel
			}
			nexts[i] = MplsNextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// mplsDispose4 handles an EOS disposition to IPv4: TTL merge, validation,
// and the FIB lookup inline (in the leaf's VRF, or the ingress interface's
// bound table), landing directly in ip4-rewrite. The packet was already
// popped (m.L3Off points at the IP header).
func (dp *Dataplane) mplsDispose4(m *PacketBuffer, data []byte, leaf mplsLeaf, mplsTTL uint8) uint8 {
	ip3 := int(m.L3Off)
	if ip3+IPv4HeaderLen > len(data) || data[ip3]>>4 != 4 {
		m.Error = ErrMPLSBadHeader
		return MplsNextDrop
	}
	mplsDispTTL4(data, ip3, mplsTTL)
	dp.Mpls.Disposed4++
	dp.Mpls.DisposedBytes += uint64(m.Length)
	if !validateIPv4(m, data) {
		return MplsNextDrop
	}
	fibIdx := leaf.fibIdx
	if fibIdx == mplsDispIfBound {
		fibIdx = dp.ifV4Fib[m.InputIf]
	}
	dst := binary.BigEndian.Uint32(data[ip3+16 : ip3+20])
	adj := dp.v4Fibs[fibIdx].Lookup(dst)
	for d := 0; fwdKind(adj) == fwdNextTable && d < nextTableMaxDepth; d++ {
		adj = dp.v4Fibs[fwdNextTableTarget(adj)].Lookup(dst)
	}
	if fwdKind(adj) == fwdDrop {
		m.Error = ErrDiscardRoute
		return MplsNextDrop
	}
	if fwdIsObj(adj) {
		adj = dp.resolveFwd(adj, flowHash4(data, ip3))
		if fwdKind(adj) == fwdMplsLabel { // VRF route is itself labelled: re-impose
			m.NextHop = adj
			return MplsNextImpose
		}
	}
	if adj == 0 {
		m.Error = ErrNoRoute
		return MplsNextDrop
	}
	m.NextHop = adj
	return MplsNextIP4
}

// mplsDispose6 is the IPv6 twin.
func (dp *Dataplane) mplsDispose6(m *PacketBuffer, data []byte, leaf mplsLeaf, mplsTTL uint8) uint8 {
	ip3 := int(m.L3Off)
	if ip3+IPv6HeaderLen > len(data) || data[ip3]>>4 != 6 {
		m.Error = ErrMPLSBadHeader
		return MplsNextDrop
	}
	mplsDispTTL6(data, ip3, mplsTTL)
	dp.Mpls.Disposed6++
	dp.Mpls.DisposedBytes += uint64(m.Length)
	if !validateIPv6(m, data) {
		return MplsNextDrop
	}
	fibIdx := leaf.fibIdx
	if fibIdx == mplsDispIfBound {
		fibIdx = dp.ifV6Fib[m.InputIf]
	}
	dst := (*IP6)(data[ip3+24 : ip3+40])
	// Disposition re-enters IPv6 forwarding through its own lookup, so scope
	// holds here exactly as in ip6-lookup (see the twin there for why): a
	// multicast destination is not routed at all, and link-local never leaves
	// the link it arrived on. Without this a peer could wrap either in an
	// explicit-null label and have the covering route carry it away.
	if dst[0] == 0xff {
		m.Error = ErrMulticast
		return MplsNextDrop
	}
	adj := dp.v6Fibs[fibIdx].Lookup(dst)
	if isLinkLocal6(data[ip3+8:ip3+10]) || isLinkLocal6(dst[:2]) {
		if dp.linkLocalDenied(m.InputIf, dst, adj) {
			m.Error = ErrLinkLocal
			return MplsNextDrop
		}
	}
	if fwdKind(adj) == fwdDrop {
		m.Error = ErrDiscardRoute
		return MplsNextDrop
	}
	if fwdIsObj(adj) {
		adj = dp.resolveFwd(adj, flowHash6(data, ip3))
		if fwdKind(adj) == fwdMplsLabel {
			m.NextHop = adj
			return MplsNextImpose
		}
	}
	if adj == 0 {
		m.Error = ErrNoRoute
		return MplsNextDrop
	}
	m.NextHop = adj
	return MplsNextIP6
}

// mplsRewriteFn: the label mutation stage for transit packets. The popped
// word is re-read at buf[l3-4] (still in place below L3Off). SWAP pushes the
// object's pre-built stack, patching every pushed word's TC from the popped
// word and TTL to popped-1. PHP forwards the already-popped packet: above
// bottom-of-stack the exposed label's TTL is clamped to popped-1 and the
// packet stays MPLS; at bottom-of-stack the payload is an IP packet that
// takes the ordinary ip4/ip6-rewrite tail (whose own decrement completes
// min(ip, popped) - 1).
func mplsRewriteFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		buf := p.Data(id)
		l3 := int(m.DataOff) + int(m.L3Off)
		popped := binary.BigEndian.Uint32(buf[l3-4 : l3])
		pTTL := uint8(popped)
		h := m.NextHop
		if fwdKind(h) == fwdMplsLabel { // SWAP (possibly swap-and-push)
			if pTTL <= 1 { // this hop's decrement would expire it
				m.Error = ErrMPLSTTLExpired
				dp.icmpMplsTimeExceeded(id, m, popped)
				nexts[i] = MplsRwNextDrop
				continue
			}
			obj := &dp.mplsLbl[fwdIndex(h)]
			tgt := obj.next
			if fwdIsLB(tgt) {
				// hash the PACKET, not the pool buffer: mplsFlowHash walks to
				// bottom-of-stack bounded only by len(data), so a raw p.Data
				// slice would walk into whatever the previous packet left in
				// the tail. (Unreachable today — obj.next is always a bare
				// adjacency — but the type permits an LB here.)
				tgt = dp.resolveFwd(tgt, mplsFlowHash(p.Bytes(id, m), int(m.L3Off))) // remaining stack + payload
				if tgt == 0 {
					m.Error = ErrNoRoute
					nexts[i] = MplsRwNextDrop
					continue
				}
			}
			sl := len(obj.stack)
			newOff := l3 - sl
			if newOff < encapReserve { // keep room for the L2 mpls-output prepends
				m.Error = ErrEncapNoRoom
				nexts[i] = MplsRwNextDrop
				continue
			}
			copy(buf[newOff:l3], obj.stack)
			exp := popped & 0x00000e00 // carry TC through the swap
			ttl := uint32(pTTL - 1)
			for o := newOff; o < l3; o += 4 {
				w := binary.BigEndian.Uint32(buf[o : o+4])
				binary.BigEndian.PutUint32(buf[o:o+4], w&0xfffff100|exp|ttl)
			}
			m.Length = m.Length - m.L3Off + uint16(sl)
			m.DataOff = uint16(newOff)
			m.L3Off = 0
			m.NextHop = tgt
			dp.Mpls.Switched++
			dp.Mpls.SwitchedBytes += uint64(m.Length)
			if dp.mplsEmitL2(m, buf, &dp.Adj[tgt]) {
				nexts[i] = MplsRwNextTx
			} else {
				nexts[i] = MplsRwNextOutput
			}
			continue
		}
		// PHP: h is the egress adjacency itself; the pop already happened.
		adj := &dp.Adj[h]
		if adj.Mpls { // above bottom-of-stack: the exposed payload is MPLS
			if pTTL <= 1 {
				m.Error = ErrMPLSTTLExpired
				dp.icmpMplsTimeExceeded(id, m, popped)
				nexts[i] = MplsRwNextDrop
				continue
			}
			if int(m.L3Off)+4 > int(m.Length) {
				m.Error = ErrMPLSBadHeader
				nexts[i] = MplsRwNextDrop
				continue
			}
			// clamp the exposed label's TTL to popped-1 (uniform; min, never inflate)
			if t := pTTL - 1; buf[l3+3] > t {
				buf[l3+3] = t
			}
			dp.Mpls.Switched++
			dp.Mpls.SwitchedBytes += uint64(m.Length)
			if dp.mplsEmitL2(m, buf, adj) {
				nexts[i] = MplsRwNextTx
			} else {
				nexts[i] = MplsRwNextOutput
			}
			continue
		}
		// PHP at bottom-of-stack: the exposed payload is an IP packet. Merge
		// min(ip, popped), then the family's rewrite node performs this hop's
		// decrement, MTU/GSO checks, and L2 — including its own expiry ICMP.
		//
		// The payload MUST match the adjacency's family, so this dispatches on
		// adj.V6 and drops a mismatch. The adjacency owns a pre-built L2 header
		// with the EtherType already in it and the rewrite nodes copy that
		// verbatim, so handing ip6-rewrite a v4-typed adjacency would put an
		// IPv6 packet on the wire tagged 0x0800 — and if that adjacency is
		// still unresolved, releasePending later hands the parked packet to
		// ip4-rewrite, which decrements the v6 source address and writes an
		// IPv4 checksum into it. Cross-family PHP (a v6 payload over a
		// v4-signalled core) needs a second, payload-typed adjacency on the
		// same neighbour; until that exists it is a counted drop, not a guess.
		ip3 := l3 - int(m.DataOff)
		data := p.Bytes(id, m)
		if adj.V6 {
			if ip3+IPv6HeaderLen > len(data) || data[ip3]>>4 != 6 {
				m.Error = ErrMPLSBadHeader
				nexts[i] = MplsRwNextDrop
				continue
			}
			mplsDispTTL6(data, ip3, pTTL)
			dp.Mpls.Switched++
			dp.Mpls.SwitchedBytes += uint64(m.Length)
			nexts[i] = MplsRwNextIP6
			continue
		}
		if ip3+IPv4HeaderLen > len(data) || data[ip3]>>4 != 4 {
			m.Error = ErrMPLSBadHeader
			nexts[i] = MplsRwNextDrop
			continue
		}
		mplsDispTTL4(data, ip3, pTTL)
		dp.Mpls.Switched++
		dp.Mpls.SwitchedBytes += uint64(m.Length)
		nexts[i] = MplsRwNextIP4
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// mplsImposeFn: IP -> MPLS. Reached from ip4-lookup / ip6-lookup when the
// resolved handle is a label object (and from a VRF disposition that hit a
// labelled route). The IP TTL is decremented here (this LSR is an IP hop —
// the packet bypasses ip4/ip6-rewrite), copied into every imposed label
// (uniform), and the stack is prepended into headroom. GSO super-frames are
// software-segmented first so each segment fits the egress MTU with the
// stack on; segments re-enter this node with NextHop preserved.
func mplsImposeFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		obj := &dp.mplsLbl[fwdIndex(m.NextHop)]
		buf := p.Data(id)
		l3 := int(m.DataOff) + int(m.L3Off)
		v6 := buf[l3]>>4 == 6
		tgt := obj.next
		if fwdIsLB(tgt) { // per-path stacks live in the buckets' own objects
			var fh uint32
			if v6 {
				fh = flowHash6(buf, l3)
			} else {
				fh = flowHash4(buf, l3)
			}
			tgt = dp.resolveFwd(tgt, fh)
			if tgt == 0 {
				m.Error = ErrNoRoute
				nexts[i] = NextDrop
				continue
			}
		}
		adj := &dp.Adj[tgt]
		sl := len(obj.stack)
		mtu := dp.ifMTU(adj.IfID)
		if m.GSOType != 0 { // segment to (egress MTU - stack) so labelled segments fit
			seg := mtu
			if int(seg) > sl {
				seg -= uint16(sl)
			}
			if dp.gsoSegmentTo(id, m, seg, dp.mplsImposeNode) {
				m.Error = ErrGSOSegmented
			}
			nexts[i] = NextDrop
			continue
		}
		var total int
		if v6 {
			if hop := buf[l3+7]; hop <= 1 {
				m.Error = ErrTTLExpired
				dp.icmpTimeExceeded6(id, m)
				nexts[i] = NextDrop
				continue
			}
			total = IPv6HeaderLen + int(binary.BigEndian.Uint16(buf[l3+4:l3+6]))
		} else {
			if ttl := buf[l3+8]; ttl <= 1 {
				m.Error = ErrTTLExpired
				dp.icmpTimeExceeded4(id, m)
				nexts[i] = NextDrop
				continue
			}
			total = int(binary.BigEndian.Uint16(buf[l3+2 : l3+4]))
		}
		if total+sl > int(mtu) {
			innerMTU := mtu - uint16(sl)
			if v6 {
				m.Error = ErrMTUExceeded
				dp.icmpPacketTooBig6(id, m, innerMTU)
			} else if buf[l3+6]&ipv4FlagDF != 0 {
				m.Error = ErrMTUExceeded
				dp.icmpFragNeeded4(id, m, innerMTU)
			} else if !dp.vxlanTooBig(id, m, innerMTU) {
				m.Error = ErrFragNotImpl
			}
			nexts[i] = NextDrop
			continue
		}
		newOff := l3 - sl
		if newOff < encapReserve {
			m.Error = ErrEncapNoRoom
			nexts[i] = NextDrop
			continue
		}
		// The labelled path does not visit the output filter nodes.
		if dp.flowAsks(id) {
			dp.flowPassed(id, p.Bytes(id, m), int(m.L3Off), m.InputIf)
		}
		// IP TTL decrement (this hop), then copy into every imposed label.
		var ttl uint8
		if v6 {
			ttl = buf[l3+7] - 1
			buf[l3+7] = ttl
		} else {
			ttl = buf[l3+8] - 1
			buf[l3+8] = ttl
			c := uint32(binary.BigEndian.Uint16(buf[l3+10:l3+12])) + 0x0100
			if c >= 0xffff {
				c++
			}
			binary.BigEndian.PutUint16(buf[l3+10:l3+12], uint16(c))
		}
		copy(buf[newOff:l3], obj.stack)
		for o := newOff; o < l3; o += 4 {
			buf[o+3] = ttl
		}
		m.Length = m.Length - m.L3Off + uint16(sl)
		m.DataOff = uint16(newOff)
		m.L3Off = 0
		m.NextHop = tgt
		dp.Mpls.Imposed++
		dp.Mpls.ImposedBytes += uint64(m.Length)
		if dp.mplsEmitL2(m, buf, adj) {
			nexts[i] = mplsImposeNextTx
		} else {
			nexts[i] = NextForward
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// mplsEmitL2 is the FAST egress finish: for a complete plain-port adjacency
// within MTU it prepends the L2 and finalizes the metadata inline, saving the
// mpls-output node hop on every hot-path packet. Returns false for anything
// the slow path must handle (unresolved adjacency, bond, BVI/loopback class,
// MTU excess) — the caller then arcs to mpls-output.
func (dp *Dataplane) mplsEmitL2(m *PacketBuffer, buf []byte, adj *Adjacency) bool {
	if adj.L2Len == 0 || adj.rwArc != RewriteNextTx || dp.hasBond ||
		int(m.Length)-int(m.L3Off) > int(dp.ifMTU(adj.IfID)) {
		return false
	}
	l3 := int(m.DataOff) + int(m.L3Off)
	rw := adj.rw()
	l2len := len(rw)
	newOff := l3 - l2len
	if newOff < 0 { // encapReserve covers a 18-byte header, not two tags: mpls-output drops it
		return false
	}
	copy(buf[newOff:l3], rw)
	m.Length = m.Length - m.L3Off + uint16(l2len)
	m.DataOff = uint16(newOff)
	m.L3Off = uint16(l2len)
	m.OutputIf = adj.Port
	if int(adj.IfID) < len(dp.TxPerIfLog) {
		dp.TxPerIfLog[adj.IfID]++
		dp.TxBytesPerIfLog[adj.IfID] += uint64(m.Length)
	}
	return true
}

// mplsOutputFn: the labelled-packet egress tail — L2 prepend + tx.
// Incomplete adjacencies trigger ARP/ND and PARK the packet
// (post-mutation: the label work is done, so release simply re-enters this
// node and finishes the L2). No EnqueueByNext: parked packets leave the
// frame, so tx/drop frames are built manually like ip4-arp/ip6-nd.
func mplsOutputFn(dp *Dataplane, n *Node, in *Frame) {
	p := dp.Pool
	var out, dropF *Frame
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		adj := &dp.Adj[m.NextHop]
		if adj.L2Len == 0 { // resolve + park (released back into this node)
			if adj.V6 {
				dp.ndPendingOne(adj)
			} else {
				dp.arpPendingOne(adj)
			}
			if dp.parkPending(m.NextHop, id) {
				continue
			}
			m.Error = ErrArpPending
		} else if adj.rwArc != RewriteNextTx {
			// MPLS egress over a BVI/loopback is out of scope (validated away;
			// defensive here so a misconfig drops instead of misrouting).
			m.Error = ErrMPLSUnsupported
		} else if int(m.Length)-int(m.L3Off) > int(dp.ifMTU(adj.IfID)) {
			m.Error = ErrMTUExceeded // transit MPLS: drop + count, no ICMP
		}
		if m.Error != ErrNone {
			if dropF == nil {
				dropF = dp.GetFrame()
			}
			dropF.Buffers[dropF.N] = id
			dropF.N++
			continue
		}
		buf := p.Data(id)
		l3 := int(m.DataOff) + int(m.L3Off)
		rw := adj.rw()
		l2len := len(rw)
		newOff := l3 - l2len
		if newOff < 0 { // encapReserve covers a 18-byte header, not two tags
			m.Error = ErrEncapNoRoom
			if dropF == nil {
				dropF = dp.GetFrame()
			}
			dropF.Buffers[dropF.N] = id
			dropF.N++
			continue
		}
		copy(buf[newOff:l3], rw)
		m.Length = m.Length - m.L3Off + uint16(l2len)
		m.DataOff = uint16(newOff)
		m.L3Off = uint16(l2len)
		m.OutputIf = adj.Port
		if dp.hasBond {
			if bs := dp.ifs.entries[adj.IfID].bond; bs != nil {
				if len(bs.buckets) == 0 {
					m.Error = bs.downErr()
					if dropF == nil {
						dropF = dp.GetFrame()
					}
					dropF.Buffers[dropF.N] = id
					dropF.N++
					continue
				}
				m.OutputIf = adj.IfID // tx hashes to a member port
			}
		}
		if int(adj.IfID) < len(dp.TxPerIfLog) {
			dp.TxPerIfLog[adj.IfID]++
			dp.TxBytesPerIfLog[adj.IfID] += uint64(m.Length)
		}
		if out == nil {
			out = dp.GetFrame()
		}
		out.Buffers[out.N] = id
		out.N++
	}
	if out != nil && out.N > 0 {
		dp.SendFrame(dp.txNode, out)
	} else if out != nil {
		dp.PutFrame(out)
	}
	if dropF != nil && dropF.N > 0 {
		dp.SendFrame(dp.dropNode, dropF)
	} else if dropF != nil {
		dp.PutFrame(dropF)
	}
}
