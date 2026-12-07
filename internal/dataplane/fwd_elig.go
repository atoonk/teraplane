package dataplane

// Per-destination forwarding eligibility (docs/DESIGN-IBF.md, F2).
//
// One question, asked per destination: which forwarding-group members does the
// routing control plane hold a path to this destination for? A member being
// locally reachable says nothing about it — an IX peer's link stays up and its
// ARP stays resolved when the BGP session dies, and a healthy transit provider
// is simply not a path to a prefix it does not advertise.
//
// The answer is a bitmask of TARGETS: one bit per distinct address that binds a
// member to BGP paths (its next-hop, or an explicit bgp-neighbor). Members that
// share a next-hop share a bit, and only members whose group opted into
// eligibility get one at all, so the bit space is small — 31 targets per routing
// table, which is what lets the mask BE the trie leaf with no side table to
// intern, chase or invalidate.
//
// The structure is geo_table.go's trie, which is fib.go's 16-8-8 multibit trie
// minus the per-slot prefix-length arrays: build-once, never edited, replaced by
// an atomic pointer swap. The same invariant applies and the builder owns it —
// prefixes MUST be inserted shortest-first, so longer ones overwrite the covered
// slots of shorter ones and longest-prefix-match falls out of plain stores.
//
// What is NOT reused is the FIB itself, for a reason beyond geo's: the FIB holds
// the route the RIB SELECTED, and eligibility is explicitly not a best-path
// question. If three upstreams advertise a prefix and BGP picks one, all three
// are still legitimate paths for it — overriding that choice is the entire point
// of Intent-Based Forwarding. Eligibility therefore comes from the set of
// accepted BGP paths, which the FIB has already collapsed away.

import (
	"net/netip"
)

// EligMaxTargets is how many distinct bound targets one routing table may hold.
// The trie leaf carries 31 bits (the low bit tags value-vs-ply), so the mask is
// the leaf. Kept in sync with config.EligMaxTargets, which refuses more at
// commit time; TestEligMaxTargetsAgreesWithConfig pins the two together.
const EligMaxTargets = 31

// eligPly is one 256-slot level. Same encoding as the FIB and the geo trie:
// an even leaf is a value (value<<1), an odd one is a child ply (index<<1|1).
type eligPly struct{ leaves [256]uint32 }

// eligTrie is one address family's compiled table. 65536-slot root on the top
// 16 bits, then one byte per level.
type eligTrie struct {
	root  []uint32
	plies []*eligPly
}

func newEligTrie() *eligTrie { return &eligTrie{root: make([]uint32, 1<<16)} }

// lookup4 resolves an IPv4 address to its target mask. 0 = no bound target has a
// path here, which is also what an unwritten slot returns — the two coincide and
// mean the same thing, so no sentinel encoding is needed.
func (t *eligTrie) lookup4(dst uint32) uint32 {
	l := t.root[dst>>16]
	if l&1 == 0 {
		return l >> 1
	}
	l = t.plies[l>>1].leaves[(dst>>8)&0xff]
	if l&1 == 0 {
		return l >> 1
	}
	return t.plies[l>>1].leaves[dst&0xff] >> 1
}

// lookup6 resolves an IPv6 address, one byte per level past the /16 root.
func (t *eligTrie) lookup6(dst *IP6) uint32 {
	l := t.root[uint32(dst[0])<<8|uint32(dst[1])]
	for lvl := 2; l&1 == 1 && lvl < 16; lvl++ {
		l = t.plies[l>>1].leaves[dst[lvl]]
	}
	return l >> 1
}

// insert4 writes one mask over a prefix's slots. Callers insert shortest-first.
func (t *eligTrie) insert4(prefix uint32, plen uint8, val uint32) {
	leaf := val << 1
	switch {
	case plen <= 16:
		span := 1 << (16 - plen)
		base := prefix >> 16
		for i := 0; i < span; i++ {
			t.root[base+uint32(i)] = leaf
		}
	case plen <= 24:
		p := t.childPly(&t.root[prefix>>16])
		span := 1 << (24 - plen)
		base := (prefix >> 8) & 0xff
		for i := 0; i < span; i++ {
			p.leaves[base+uint32(i)] = leaf
		}
	default:
		p := t.childPly(&t.root[prefix>>16])
		p = t.childPly(&p.leaves[(prefix>>8)&0xff])
		span := 1 << (32 - plen)
		base := prefix & 0xff
		for i := 0; i < span; i++ {
			p.leaves[base+uint32(i)] = leaf
		}
	}
}

// insert6 writes one mask over an IPv6 prefix's slots.
func (t *eligTrie) insert6(prefix IP6, plen uint8, val uint32) {
	leaf := val << 1
	if plen <= 16 {
		span := 1 << (16 - plen)
		base := uint32(prefix[0])<<8 | uint32(prefix[1])
		for i := 0; i < span; i++ {
			t.root[base+uint32(i)] = leaf
		}
		return
	}
	slot := &t.root[uint32(prefix[0])<<8|uint32(prefix[1])]
	lvl := 2
	for ; uint8(lvl+1)*8 < plen; lvl++ {
		p := t.childPly(slot)
		slot = &p.leaves[prefix[lvl]]
	}
	p := t.childPly(slot)
	span := 1 << (uint(lvl+1)*8 - uint(plen))
	base := int(prefix[lvl])
	for i := 0; i < span; i++ {
		p.leaves[base+i] = leaf
	}
}

// childPly returns the ply behind a slot, creating it if the slot holds a value.
// A pre-existing value is pushed down over the whole new ply, so the shorter
// prefix keeps covering everything the longer one does not overwrite.
func (t *eligTrie) childPly(slot *uint32) *eligPly {
	l := *slot
	if l&1 == 1 {
		return t.plies[l>>1]
	}
	p := &eligPly{}
	if l != 0 {
		for i := range p.leaves {
			p.leaves[i] = l
		}
	}
	t.plies = append(t.plies, p)
	*slot = uint32(len(t.plies)-1)<<1 | 1
	return p
}

// --- the compiled table ------------------------------------------------------

// EligTable is one routing table's compiled eligibility, both families.
// Immutable after build; replaced whole.
type EligTable struct {
	v4, v6 *eligTrie

	// AllMask4 / AllMask6 are the targets that hold a path to EVERY destination
	// in this table — the intersection of every mask, and 0 unless a default
	// route covers the space. This is what lets an established flow skip the
	// lookup entirely: a member in this set can never be ineligible, so its
	// pinned packets need not ask. Getting a full table from three transits
	// puts all three in here, which is the common case and the one that must
	// cost nothing.
	AllMask4, AllMask6 uint32

	// AnyMask4 / AnyMask6 are the targets that hold a path to ANY destination —
	// the union. A target in Any but not in All has partial coverage; one in
	// neither holds nothing at all, which usually means its binding never
	// matched a path and the operator meant to write an explicit bgp-neighbor.
	// Aggregate only: neither says anything about a particular destination.
	AnyMask4, AnyMask6 uint32

	// Observability: what the table cost and what pruning saved.
	Nets4, Nets6 int
	Pruned       int
}

// Lookup4 returns the target mask for an IPv4 destination.
func (t *EligTable) Lookup4(dst uint32) uint32 {
	if t == nil || t.v4 == nil {
		return 0
	}
	return t.v4.lookup4(dst)
}

// Lookup6 returns the target mask for an IPv6 destination.
func (t *EligTable) Lookup6(dst *IP6) uint32 {
	if t == nil || t.v6 == nil {
		return 0
	}
	return t.v6.lookup6(dst)
}

// eligEntry is one prefix and the targets holding an accepted path to it.
type eligEntry struct {
	prefix netip.Prefix
	mask   uint32
}

// EligBuilder accumulates (prefix, mask) pairs and compiles them. Build is
// destructive of the accumulated entries; a builder is used once.
type EligBuilder struct {
	entries    []eligEntry
	hasDefault [2]bool // v4, v6: a /0 was offered, so the space is fully covered
}

// NewEligBuilder returns a builder, optionally pre-sized.
func NewEligBuilder(hint int) *EligBuilder {
	return &EligBuilder{entries: make([]eligEntry, 0, hint)}
}

// Add records that mask's targets hold an accepted path to prefix. Prefixes may
// arrive in any order; Build sorts them.
func (b *EligBuilder) Add(prefix netip.Prefix, mask uint32) {
	if !prefix.IsValid() {
		return
	}
	p := prefix.Masked()
	if p.Bits() == 0 {
		if p.Addr().Is4() {
			b.hasDefault[0] = true
		} else {
			b.hasDefault[1] = true
		}
	}
	b.entries = append(b.entries, eligEntry{prefix: p, mask: mask})
}

// Len reports how many entries have been offered, before pruning.
func (b *EligBuilder) Len() int { return len(b.entries) }

// Build compiles the table.
//
// Two things happen here that the geo builder does not do, and both matter at
// full-table scale:
//
//   - PRUNING. An entry whose mask already matches what the trie would answer
//     for it is not inserted: its covering prefix says the same thing. In the
//     ordinary deployment — several transits each carrying a full table — every
//     prefix agrees with the default route, so a million entries collapse to one
//     plus the few thousand where the members genuinely differ. This is
//     semantically transparent precisely because insertion is shortest-first:
//     the value a pruned prefix would have written is the value already there.
//   - The ALL mask, the intersection of every inserted mask, which is what lets
//     established flows skip the per-packet lookup (see fwdMember.elig).
func (b *EligBuilder) Build() *EligTable {
	t := &EligTable{v4: newEligTrie(), v6: newEligTrie()}
	sorted := sortEligEntries(b.entries)

	all4, all6 := ^uint32(0), ^uint32(0)
	var any4, any6 uint32
	for _, e := range sorted {
		a := e.prefix.Addr()
		if a.Is4() {
			v := be32Addr(a)
			if t.v4.lookup4(v) == e.mask {
				t.Pruned++
				continue
			}
			t.v4.insert4(v, uint8(e.prefix.Bits()), e.mask)
			t.Nets4++
			all4 &= e.mask
			any4 |= e.mask
			continue
		}
		var ip IP6
		copy(ip[:], a.AsSlice())
		if t.v6.lookup6(&ip) == e.mask {
			t.Pruned++
			continue
		}
		t.v6.insert6(ip, uint8(e.prefix.Bits()), e.mask)
		t.Nets6++
		all6 &= e.mask
		any6 |= e.mask
	}
	// A target only covers "everything" if everything is covered at all. With no
	// default route there are destinations no entry reaches, where the answer is
	// "no bound target has a path" — so nobody may skip the lookup.
	if !b.hasDefault[0] || t.Nets4 == 0 {
		all4 = 0
	}
	if !b.hasDefault[1] || t.Nets6 == 0 {
		all6 = 0
	}
	t.AllMask4, t.AllMask6 = all4&eligMaskAll, all6&eligMaskAll
	t.AnyMask4, t.AnyMask6 = any4&eligMaskAll, any6&eligMaskAll
	b.entries = nil
	return t
}

// eligMaskAll is every legal target bit.
const eligMaskAll = uint32(1)<<EligMaxTargets - 1

// sortEligEntries returns the entries shortest-prefix-first, stably. A counting
// sort on prefix length: the slice runs to millions of entries and the key has
// 129 possible values.
//
// Counts-then-offsets rather than a slice per bucket. At full-table scale the
// bucket-append form allocates the whole input again several times over as each
// bucket doubles, and this runs on every rebuild.
func sortEligEntries(entries []eligEntry) []eligEntry {
	var offset [130]int
	for _, e := range entries {
		offset[e.prefix.Bits()+1]++
	}
	for i := 1; i < len(offset); i++ {
		offset[i] += offset[i-1]
	}
	out := make([]eligEntry, len(entries))
	for _, e := range entries {
		b := e.prefix.Bits()
		out[offset[b]] = e
		offset[b]++
	}
	return out
}

// be32Addr packs an IPv4 address into the trie's native word order.
func be32Addr(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// --- what the datapath holds ---------------------------------------------------

// EligState is WHY the eligibility answer is what it is. All of these except
// Off and Fresh end in the same forwarding behaviour — no bound member is
// eligible, so the group applies its configured fallback — but they are
// different operational situations and an operator has to be able to tell them
// apart. "The router has not learned any routes yet" and "this peer stopped
// advertising your destination" and "we lost the feed that tells us" are three
// different problems with three different fixes.
type EligState uint8

const (
	// EligOff: no group resolving in this table opted in. Nothing is gated.
	EligOff EligState = iota
	// EligPending: opted in, but no successful sync has ever completed. Bound
	// members are ineligible — the gate is never bypassed, so a router does not
	// forward on an assumption it has not verified.
	EligPending
	// EligFresh: the table is current.
	EligFresh
	// EligStale: the producer is gone but the last table was accurate when it
	// was built, so it is still enforced. Bounded by the expiry hold.
	EligStale
	// EligExpired: stale for too long. The table is emptied, so every bound
	// member is ineligible and the group falls back. Failing OPEN here would
	// recreate exactly the blackhole this feature exists to remove.
	EligExpired
)

func (s EligState) String() string {
	switch s {
	case EligPending:
		return "pending"
	case EligFresh:
		return "fresh"
	case EligStale:
		return "stale"
	case EligExpired:
		return "expired"
	}
	return "off"
}

// Enforcing reports whether this state gates anything at all.
func (s EligState) Enforcing() bool { return s != EligOff }

// fwdEligView is one routing table's eligibility as the datapath sees it.
//
// AllMask is COPIED in rather than read through the table pointer: the common
// case is a member that holds a path everywhere, and answering that must not
// cost a pointer chase into a structure that may be cold. A member in the mask
// is eligible without the table ever being touched.
//
// Its lifetime is deliberately separate from the forwarding program's. BGP
// churn replaces this many times between commits, and rebuilding the whole
// program (and every group's bucket table) for a route update would be absurd.
type fwdEligView struct {
	table      *EligTable
	all4, all6 uint32
	state      EligState
}

// eligibleFor reports whether a target bit holds a path to a destination.
// bit == 0 means the member is not bound, and is never gated.
func (v *fwdEligView) eligibleFor(bit uint32, v6 bool, dst4 uint32, dst6 *IP6) bool {
	if bit == 0 {
		return true
	}
	all := v.all4
	if v6 {
		all = v.all6
	}
	if all&bit != 0 {
		return true // holds a path everywhere: no lookup needed
	}
	// The rare arm. A nil table (pending, or expired and emptied) answers 0,
	// which is what makes every not-yet-verified state fail closed.
	if v6 {
		return v.table.Lookup6(dst6)&bit != 0
	}
	return v.table.Lookup4(dst4)&bit != 0
}

// SetForwardingEligibility installs one routing table's eligibility view,
// through the runner mailbox like every other program swap. Independent of
// SetForwarding: route churn must not rebuild the forwarding program.
func (dp *Dataplane) SetForwardingEligibility(tab uint8, t *EligTable, state EligState) {
	for int(tab) >= len(dp.fwdElig) {
		dp.fwdElig = append(dp.fwdElig, fwdEligView{})
	}
	v := &dp.fwdElig[tab]
	v.table, v.state = t, state
	v.all4, v.all6 = 0, 0
	if t != nil {
		v.all4, v.all6 = t.AllMask4, t.AllMask6
	}
}

// SetForwardingEligibilityState changes a table's freshness label without
// replacing the table. The label is what the group's fallback decision reads for
// EXPIRED, and what observability reports; the table it applies to is unchanged.
func (dp *Dataplane) SetForwardingEligibilityState(tab uint8, state EligState) {
	for int(tab) >= len(dp.fwdElig) {
		dp.fwdElig = append(dp.fwdElig, fwdEligView{})
	}
	dp.fwdElig[tab].state = state
}

// eligView returns a member's eligibility view. Always non-nil: a member whose
// view has never been installed reads an Off/empty one, and an unbound member
// (bit 0) is not gated by it anyway.
func (dp *Dataplane) eligView(tab uint8) *fwdEligView {
	if int(tab) < len(dp.fwdElig) {
		return &dp.fwdElig[tab]
	}
	return &fwdEligNone
}

// fwdEligNone is the view a member gets before anything has been installed for
// its table. State Off, so it gates nothing — a member only reaches it when the
// control plane has not told the datapath about its table at all, which is the
// same situation as the feature not being configured.
var fwdEligNone = fwdEligView{}

// EligCoverage is how much of a routing table a target holds paths to. Aggregate
// only: it deliberately does not answer "can this member carry THIS
// destination", which is what explain is for.
type EligCoverage uint8

const (
	EligCoverUnbound EligCoverage = iota // not gated; eligibility does not apply
	EligCoverAll                         // holds a path to every destination
	EligCoverPartial                     // holds paths to some
	EligCoverNone                        // holds none at all
)

func (c EligCoverage) String() string {
	switch c {
	case EligCoverAll:
		return "all"
	case EligCoverPartial:
		return "partial"
	case EligCoverNone:
		return "none"
	}
	return "unbound"
}

// EligCoverageOf classifies one target bit against a table and family.
func (t *EligTable) EligCoverageOf(bit uint32, v6 bool) EligCoverage {
	if bit == 0 {
		return EligCoverUnbound
	}
	if t == nil {
		return EligCoverNone // pending or expired: it holds nothing
	}
	all, any := t.AllMask4, t.AnyMask4
	if v6 {
		all, any = t.AllMask6, t.AnyMask6
	}
	switch {
	case all&bit != 0:
		return EligCoverAll
	case any&bit != 0:
		return EligCoverPartial
	}
	return EligCoverNone
}

// ForwardingEligCoverage reports, per member id, how much of its table it holds
// paths to, plus each table's freshness. Read on a worker through ExecEach like
// every other snapshot; every worker holds the same tables.
func (dp *Dataplane) ForwardingEligCoverage() (map[uint16][2]EligCoverage, []EligState) {
	out := map[uint16][2]EligCoverage{}
	st := dp.fwd
	if st == nil {
		return out, nil
	}
	for id := range st.members {
		m := &st.members[id]
		if m.eligBit == 0 {
			continue
		}
		v := dp.eligView(m.eligTab)
		out[uint16(id)] = [2]EligCoverage{
			v.table.EligCoverageOf(m.eligBit, false),
			v.table.EligCoverageOf(m.eligBit, true),
		}
	}
	states := make([]EligState, len(dp.fwdElig))
	for i := range dp.fwdElig {
		states[i] = dp.fwdElig[i].state
	}
	return out, states
}
