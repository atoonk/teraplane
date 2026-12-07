package dataplane

// Tuple-space-search (TSS) classifier — the scalable backend for large ACL
// filters (docs/DESIGN-ACL.md "the documented next optimisation"; the DDoS
// inline-filter direction, docs/DESIGN-DDOS-FILTER.md). The per-term linear scan
// in aclEval is O(rules) and collapses on deep filters (RESULTS-FWDBENCH §11: 5000
// deep rules → 0.06 Mpps). TSS groups terms by their address+protocol MASK SHAPE;
// each shape is a hash table keyed on the masked fields. A packet probes one table
// per DISTINCT shape (a small constant — real ACLs and DDoS rulesets have a handful
// of shapes even with millions of rules), so cost scales with the number of shapes,
// not the number of rules.
//
// Each shape's table is a PREALLOCATED OPEN-ADDRESSING HASH (the l2fib.go pattern):
// power-of-two slots, linear probe, `cnt == 0` marks an empty slot. A slot points
// (off,cnt) into a flat, packed `idx` array holding that key's matching term indices
// in ASCENDING order. This replaced a per-shape Go map — same lookup semantics, but
// no per-key slice header, one slot per distinct key, and a sort-and-group build
// that never allocates a million-entry map (much less memory and load time at 1M
// rules; see DESIGN-DDOS-FILTER "Benchmark").
//
// Ordering: teraplane ACLs are ordered first-match. A key's index list is ascending; a
// lookup probes every shape, takes the lowest matching index across them, and
// re-checks the non-key fields (aclRecheck) on a candidate — exactly the linear
// scan's verdict, proven by the differential test (classifier_test.go). Plain TSS,
// not TupleMerge: for the few-shape filters this targets, plain TSS wins (no per-hit
// re-verification, attack-resistant probe count).

import (
	"encoding/binary"
	"sort"
)

// tssThreshold is the term count above which a filter compiles to a classifier.
// Below it the linear scan is kept: it is O(1) when it matches early and actually
// beats VPP's classifier for small ACLs (RESULTS-FWDBENCH §11 crossover ~30–60).
const tssThreshold = 48

// tssKey is a v4 shape's hash key: the masked src/dst and (when the shape
// constrains protocol) the protocol.
type tssKey struct {
	src, dst uint32
	proto    uint16
}

// tssKey6 is the IPv6 twin.
type tssKey6 struct {
	src, dst IP6
	proto    uint16
}

// tssSlot4 is one open-addressing slot: a key plus (off,cnt) into the shape's flat
// idx array. cnt == 0 means the slot is empty.
type tssSlot4 struct {
	key      tssKey
	off, cnt uint32
}

type tssSlot6 struct {
	key      tssKey6
	off, cnt uint32
}

// tssShape4 is one distinct v4 mask shape: a fixed (srcMask, dstMask, hasProto),
// an open-addressing slot table (mask = len(slots)-1, a power of two), and a packed
// ascending index array the slots point into.
type tssShape4 struct {
	srcMask, dstMask uint32
	hasProto         bool
	slots            []tssSlot4
	idx              []uint32
	mask             uint32
}

type tssShape6 struct {
	srcMask, dstMask IP6
	hasProto         bool
	slots            []tssSlot6
	idx              []uint32
	mask             uint32
}

type tssClassifier struct {
	ca      *compiledACL // back-pointer for out-of-band rule sets (aclRecheck)
	rules   []aclRule
	shapes4 []tssShape4
	shapes6 []tssShape6
}

// shape identity keys for the (build-time only) grouping map — a handful of shapes,
// so this small map never holds the per-rule bulk (that lives in flat slices).
type shapeKey4 struct {
	srcMask, dstMask uint32
	hasProto         bool
}
type shapeKey6 struct {
	srcMask, dstMask IP6
	hasProto         bool
}

type ent4 struct {
	key tssKey
	idx uint32
}
type ent6 struct {
	key tssKey6
	idx uint32
}

// protoOf returns the protocol value to store/look up in a key: the protocol when
// the shape constrains it, else a fixed 0 (both insert and lookup use the constant).
func protoOf(proto uint16, hasProto bool) uint16 {
	if hasProto {
		return proto
	}
	return 0
}

// buildTSS compiles a filter's terms into a classifier. A term is placed in the v4
// shape set unless it is v6-only, and in the v6 shape set unless it is v4-only (a
// family-any term is in both). Entries are appended in term order, so each key's
// index list ends up ascending after the stable sort-and-group (first-match).
func buildTSS(ca *compiledACL) *tssClassifier {
	t := &tssClassifier{ca: ca, rules: ca.rules}
	b4 := map[shapeKey4][]ent4{}
	b6 := map[shapeKey6][]ent6{}
	for i := range ca.rules {
		r := &ca.rules[i]
		hasProto := r.proto != aclAnyProto
		if r.family != aclFamV6 { // applies to v4 packets
			sk := shapeKey4{r.srcMask, r.dstMask, hasProto}
			b4[sk] = append(b4[sk], ent4{tssKey{r.srcNet, r.dstNet, protoOf(r.proto, hasProto)}, uint32(i)})
		}
		if r.family != aclFamV4 { // applies to v6 packets
			var src6, dst6, sm6, dm6 IP6
			if ca.rules6 != nil {
				r6 := &ca.rules6[i]
				src6, dst6, sm6, dm6 = r6.src6, r6.dst6, r6.srcMask6, r6.dstMask6
			}
			sk := shapeKey6{sm6, dm6, hasProto}
			b6[sk] = append(b6[sk], ent6{tssKey6{src6, dst6, protoOf(r.proto, hasProto)}, uint32(i)})
		}
	}
	for sk, ents := range b4 {
		t.shapes4 = append(t.shapes4, buildShape4(sk, ents))
	}
	for sk, ents := range b6 {
		t.shapes6 = append(t.shapes6, buildShape6(sk, ents))
	}
	return t
}

// tableSize returns the smallest power of two ≥ 8 that keeps the load factor ≤ 0.5.
func tableSize(nGroups int) int {
	size := 8
	for size < nGroups*2 {
		size <<= 1
	}
	return size
}

func buildShape4(sk shapeKey4, ents []ent4) tssShape4 {
	sort.Slice(ents, func(i, j int) bool {
		a, b := ents[i].key, ents[j].key
		if a.src != b.src {
			return a.src < b.src
		}
		if a.dst != b.dst {
			return a.dst < b.dst
		}
		if a.proto != b.proto {
			return a.proto < b.proto
		}
		return ents[i].idx < ents[j].idx
	})
	idx := make([]uint32, 0, len(ents))
	var groups []tssSlot4
	for i := 0; i < len(ents); {
		j, off := i, uint32(len(idx))
		for j < len(ents) && ents[j].key == ents[i].key {
			idx = append(idx, ents[j].idx)
			j++
		}
		groups = append(groups, tssSlot4{key: ents[i].key, off: off, cnt: uint32(j - i)})
		i = j
	}
	size := tableSize(len(groups))
	sh := tssShape4{srcMask: sk.srcMask, dstMask: sk.dstMask, hasProto: sk.hasProto,
		idx: idx, mask: uint32(size - 1), slots: make([]tssSlot4, size)}
	for _, g := range groups {
		h := hash4(g.key) & sh.mask
		for sh.slots[h].cnt != 0 {
			h = (h + 1) & sh.mask
		}
		sh.slots[h] = g
	}
	return sh
}

func buildShape6(sk shapeKey6, ents []ent6) tssShape6 {
	sort.Slice(ents, func(i, j int) bool {
		if c := ip6Compare(ents[i].key.src, ents[j].key.src); c != 0 {
			return c < 0
		}
		if c := ip6Compare(ents[i].key.dst, ents[j].key.dst); c != 0 {
			return c < 0
		}
		if ents[i].key.proto != ents[j].key.proto {
			return ents[i].key.proto < ents[j].key.proto
		}
		return ents[i].idx < ents[j].idx
	})
	idx := make([]uint32, 0, len(ents))
	var groups []tssSlot6
	for i := 0; i < len(ents); {
		j, off := i, uint32(len(idx))
		for j < len(ents) && ents[j].key == ents[i].key {
			idx = append(idx, ents[j].idx)
			j++
		}
		groups = append(groups, tssSlot6{key: ents[i].key, off: off, cnt: uint32(j - i)})
		i = j
	}
	size := tableSize(len(groups))
	sh := tssShape6{srcMask: sk.srcMask, dstMask: sk.dstMask, hasProto: sk.hasProto,
		idx: idx, mask: uint32(size - 1), slots: make([]tssSlot6, size)}
	for _, g := range groups {
		h := hash6(g.key) & sh.mask
		for sh.slots[h].cnt != 0 {
			h = (h + 1) & sh.mask
		}
		sh.slots[h] = g
	}
	return sh
}

func hash4(k tssKey) uint32 { return mixFlow(k.src, k.dst, uint32(k.proto)) }

func hash6(k tssKey6) uint32 {
	return mixFlow(
		binary.BigEndian.Uint32(k.src[0:]), binary.BigEndian.Uint32(k.src[4:]),
		binary.BigEndian.Uint32(k.src[8:]), binary.BigEndian.Uint32(k.src[12:]),
		binary.BigEndian.Uint32(k.dst[0:]), binary.BigEndian.Uint32(k.dst[4:]),
		binary.BigEndian.Uint32(k.dst[8:]), binary.BigEndian.Uint32(k.dst[12:]),
		uint32(k.proto))
}

func ip6Compare(a, b IP6) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// match4 returns the lowest-index v4 term that matches, or -1. It probes every
// shape; within a shape the key's index list is ascending, so the first index whose
// non-key re-check passes is that shape's best, and the minimum across shapes is the
// filter's first-match — identical to the linear scan. Address and protocol are
// exact via the key; the rest (ports, TCP flags, length, fragment, ICMP type/code)
// are re-checked with aclRecheck (shared with the linear scan).
func (t *tssClassifier) match4(src, dst uint32, proto uint16, pf *pktFields) int {
	best := -1
	for s := range t.shapes4 {
		sh := &t.shapes4[s]
		k := tssKey{src: src & sh.srcMask, dst: dst & sh.dstMask, proto: protoOf(proto, sh.hasProto)}
		for h := hash4(k) & sh.mask; ; h = (h + 1) & sh.mask {
			slot := &sh.slots[h]
			if slot.cnt == 0 {
				break // empty slot: key not present in this shape
			}
			if slot.key == k {
				for _, idx := range sh.idx[slot.off : slot.off+slot.cnt] {
					if best >= 0 && int(idx) >= best {
						break // ascending: nothing left in this key can beat best
					}
					if aclRecheck(t.ca, &t.rules[idx], pf) {
						best = int(idx)
						break
					}
				}
				break
			}
		}
	}
	return best
}

func (t *tssClassifier) match6(src, dst IP6, proto uint16, pf *pktFields) int {
	best := -1
	for s := range t.shapes6 {
		sh := &t.shapes6[s]
		k := tssKey6{src: ip6And(src, sh.srcMask), dst: ip6And(dst, sh.dstMask), proto: protoOf(proto, sh.hasProto)}
		for h := hash6(k) & sh.mask; ; h = (h + 1) & sh.mask {
			slot := &sh.slots[h]
			if slot.cnt == 0 {
				break
			}
			if slot.key == k {
				for _, idx := range sh.idx[slot.off : slot.off+slot.cnt] {
					if best >= 0 && int(idx) >= best {
						break
					}
					if aclRecheck(t.ca, &t.rules[idx], pf) {
						best = int(idx)
						break
					}
				}
				break
			}
		}
	}
	return best
}
