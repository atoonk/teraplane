package dataplane

// Verify walks the CGNAT store and checks the invariants it is built on.
//
// Every invariant here was written in a comment somewhere and enforced nowhere.
// That is how the `expedite` defect survived: it linked a session into a second
// wheel chain without unlinking it from the first, and the store carried on
// serving traffic while a sweeper freed the same slab index every lap. Nothing
// noticed until a 32-bit counter wrapped past four billion, which is two orders
// of magnitude downstream of the damage. A 60-minute certification soak and a
// six-case pressure suite had both passed on that binary.
//
// So this is the general form of the check that would have caught it in the
// first second: walk the structures, compare them against each other, and
// report every disagreement with the index it happened at.
//
// It is a control-plane operation, never on the packet path. It takes every
// shard lock, in ascending order, which is deadlock-free because nothing in the
// store ever holds two shard locks at once: the sweeper drops the forward
// shard's lock before reclaim takes the reverse shard's.
//
// BECAUSE IT HOLDS EVERY SHARD LOCK, THE WALK IS A FORWARDING STALL. That is
// not a theoretical cost. The first version allocated Go maps proportional to
// the table, took 1,538 ms at 1.9M sessions on the 100 GbE rig, and cost about
// fifty million packets: forwarding fell from 37.7 Mpps to 32.97 with 4.93 Mpps
// missed on that sample. An instrument that takes the box down in order to look
// at it cannot be used on the box it is meant to watch.
//
// So every structure below is a flat slice sized once, and nothing allocates
// per session or per wheel slot. Keep it that way.

import (
	"fmt"
	"sort"
	"time"
)

// CGViolation is one broken invariant. It names the check, the slab index it
// was found at, and what was expected against what was there, because "the
// store is inconsistent" is not something anyone can act on.
type CGViolation struct {
	Check  string // short, stable identifier, e.g. "wheel-duplicate"
	Index  uint32 // slab index, or cgNil when the finding is store-wide
	Detail string
}

func (v CGViolation) String() string {
	if v.Index == cgNil {
		return fmt.Sprintf("%s: %s", v.Check, v.Detail)
	}
	return fmt.Sprintf("%s: session %d: %s", v.Check, v.Index, v.Detail)
}

// cgVerifyMaxViolations bounds the report. A store that has gone wrong tends to
// go wrong everywhere at once: the reverted expedite fix produced 232 findings
// from 64 sessions, and at a carrier-scale table the same fault would produce
// millions. The first few hundred say everything the next million would.
const cgVerifyMaxViolations = 256

// Verify runs the consistency walk and returns every violation that is REAL, up
// to a bound. An empty slice means the store agrees with itself.
//
// Cost is O(sessions + index slots + wheel slots) with no allocation per item.
// Sample it; do not poll it. See the note at the top of this file.
//
// # WHY IT WALKS TWICE
//
// A session is allocated from the slab, and its identity written, BEFORE it is
// linked into the wheel and before its index entries exist. The walk holds every
// shard lock, so it blocks the publish step but not the allocation that precedes
// it: a session caught in that window is a live slab record that is in no wheel
// chain, and the protocol gauges have not counted it yet. That reads exactly
// like damage.
//
// It is not damage, and at carrier scale it is constant. The 100 GbE rig, at
// 100,000 new flows a second across 48 cores, reported 416 such findings on one
// walk and none on a re-read a second later.
//
// So a first walk that finds anything is a question, not an answer. The second
// walk answers it: a finding present in BOTH is real, because a blocked publish
// completes as soon as the locks are released, while genuine corruption does not
// heal. Findings present in only one walk are reported as a single transient
// summary so they are visible without being alarming.
//
// The gap between the two walks is load-bearing, not politeness. See the sleep.
//
// The cost of being wrong here is worse than the extra walk. An instrument that
// cries wolf on every carrier-scale soak gets switched off, and then it is worth
// nothing at all.
func (h *CGStoreHandle) Verify() []CGViolation {
	first := h.st.verify()
	if len(first) == 0 {
		return nil
	}
	// THE GAP MATTERS, AND LEAVING IT OUT MADE THE SECOND WALK WORTHLESS.
	//
	// The sessions that look like damage are blocked ON THE VERY LOCKS THIS
	// WALK HOLDS: they have allocated a slab record and are waiting for a shard
	// lock in order to publish it. Releasing every lock and immediately
	// retaking them does not let those goroutines run, it just races them, and
	// on a 48-core box with hundreds blocked the walk usually wins. A rig soak
	// duly reported 213 findings confirmed by both walks, which was the
	// confirmation mechanism reporting its own interference.
	//
	// So yield properly, and long enough for a blocked publish to complete.
	// Publishing is a handful of memory writes once the lock is granted, so
	// this is many orders of magnitude more than it needs, and it costs one
	// sleep on a path that already takes hundreds of milliseconds.
	time.Sleep(50 * time.Millisecond)
	second := h.st.verify()

	inSecond := make(map[CGViolation]bool, len(second))
	for _, x := range second {
		inSecond[x] = true
	}
	confirmed := make([]CGViolation, 0, len(first))
	transient := 0
	for _, x := range first {
		if inSecond[x] {
			confirmed = append(confirmed, x)
		} else {
			transient++
		}
	}
	if transient > 0 {
		confirmed = append(confirmed, CGViolation{
			Check: "transient", Index: cgNil,
			Detail: fmt.Sprintf("%d finding(s) present on one walk and gone on the next: "+
				"sessions caught mid-creation, which are allocated before they are published "+
				"into the wheel. Not damage", transient),
		})
	}
	// Nothing but bookkeeping means the store is fine. This tested for EXACTLY
	// one entry, which was wrong: when the first walk hits the report cap it
	// also appends a `truncated` marker, so an all-transient result arrived as
	// two entries and read as INCONSISTENT. A rig soak duly reported "2
	// violations" that were "256 findings, all transient" and "the report stops
	// here".
	real := 0
	for _, x := range confirmed {
		if x.Check != "transient" && x.Check != "truncated" {
			real++
		}
	}
	if real == 0 {
		return nil
	}
	return confirmed
}

func (st *cgStore) verify() []CGViolation {
	var v []CGViolation
	truncated := false
	add := func(check string, idx uint32, format string, args ...any) {
		if len(v) >= cgVerifyMaxViolations {
			truncated = true
			return
		}
		v = append(v, CGViolation{Check: check, Index: idx, Detail: fmt.Sprintf(format, args...)})
	}

	// Freeze the whole store. Ascending shard order, then the slab mutexes,
	// which are leaves.
	for i := range st.index.shards {
		st.index.shards[i].mu.Lock()
	}
	defer func() {
		for i := len(st.index.shards) - 1; i >= 0; i-- {
			st.index.shards[i].mu.Unlock()
		}
	}()

	st.sessions.mu.Lock()
	next := st.sessions.next
	st.sessions.mu.Unlock()
	st.mappings.mu.Lock()
	mapNext := st.mappings.next
	st.mappings.mu.Unlock()
	st.subs.mu.Lock()
	subNext := st.subs.next
	st.subs.mu.Unlock()

	// One allocation per structure, sized once.
	free := make([]bool, next)
	seenSlot := make([]uint32, next) // which wheel slot an index was found in
	seenAt := make([]bool, next)     // whether it was found at all
	perMapping := make([]int32, mapNext)
	perSubSessions := make([]int32, subNext)
	perSubPorts := make([]int32, subNext)
	// mapOwner is how "distinct mappings per subscriber" is counted without a
	// set per subscriber. Every session of a mapping shares the mapping's
	// subscriber, so recording the owner once and tallying afterwards is exact.
	mapOwner := make([]uint32, mapNext)
	for i := range mapOwner {
		mapOwner[i] = cgNil
	}

	// --- 1. the free list ---------------------------------------------------
	// Walked first, because everything below needs to know which indices are
	// live. A double free shows up here as an index appearing twice, which is
	// the defect itself rather than the wrapped counter it eventually becomes.
	freeWalked := uint32(0)
	st.sessions.freeMu.Lock()
	freeN := st.sessions.freeN
	idx := st.sessions.freeHead
	for idx != cgNil {
		if idx >= next {
			add("free-list-range", idx, "free-list entry is past the high water mark %d", next)
			break
		}
		if free[idx] {
			add("free-list-cycle", idx, "index appears twice in the free list: it was freed twice")
			break
		}
		free[idx] = true
		freeWalked++
		if freeWalked > next+1 {
			add("free-list-cycle", idx, "free list is longer than the slab")
			break
		}
		idx = st.sessions.at(idx).wheelNext
	}
	st.sessions.freeMu.Unlock()

	if freeWalked != freeN {
		add("free-list-count", cgNil, "free list walks %d entries but freeN says %d",
			freeWalked, freeN)
	}

	// --- 2. live set, and the gauges that claim to describe it --------------
	var byProto [256]int64
	liveN := 0
	// Sessions allocated but not yet published into the wheel. The gauges are
	// bumped at publish, so these are legitimately uncounted and the gauge check
	// has to allow for them.
	unpublished := int64(0)
	for i := uint32(0); i < next; i++ {
		if free[i] {
			continue
		}
		se := st.sessions.at(i)
		if se.inAddr == 0 {
			// Neither on the free list nor carrying an identity. The index is
			// lost: allocated, never published, never returned.
			add("orphan-index", i, "index is not free and has no inside address")
			continue
		}
		liveN++
		if se.wheelSlot == cgNil {
			unpublished++
		}
		byProto[cgProtoOf(se.state.Load())]++
		if m := se.mapIdx; m != cgNil && m < mapNext {
			perMapping[m]++
			if se.subIdx != cgNil {
				mapOwner[m] = se.subIdx
			}
		}
		if s := se.subIdx; s != cgNil && s < subNext {
			perSubSessions[s]++
		}
	}
	// A PCP pin is one mapping reference and one subscriber session that no
	// cgSession accounts for (nat_pcp.go). Credit both here, or every pinned
	// mapping reads as a refcount one above the truth.
	for m := uint32(0); m < mapNext; m++ {
		if p := st.mappings.at(m).pin.Load(); p != 0 {
			perMapping[m]++
			if o := p - 1; o < subNext {
				perSubSessions[o]++
				if mapOwner[m] == cgNil {
					mapOwner[m] = o
				}
			}
		}
	}
	for m := uint32(0); m < mapNext; m++ {
		if o := mapOwner[m]; o != cgNil && o < subNext {
			perSubPorts[o]++
		}
	}

	if got := int(next - freeN); got != liveN {
		add("live-count", cgNil, "live() reports %d but %d indices are actually in use "+
			"(next=%d freeN=%d): the slab counters have drifted or wrapped", got, liveN, next, freeN)
	}

	// The walk counts a session as soon as it has an identity; the gauge counts
	// it only once it is published. So the walk may legitimately exceed the
	// gauge by up to the number of sessions still mid-creation, and never the
	// other way. A gauge ABOVE the walk is always wrong.
	checkGauge := func(name string, gauge int64, walked int64) {
		if gauge == walked {
			return
		}
		if walked > gauge && walked-gauge <= unpublished {
			return // within the creation window
		}
		add("gauge-"+name, cgNil, "%sN says %d, walking the table finds %d "+
			"(%d session(s) mid-creation)", name, gauge, walked, unpublished)
	}
	checkGauge("tcp", st.tcpN.Load(), byProto[protoTCP])
	checkGauge("udp", st.udpN.Load(), byProto[protoUDP])
	checkGauge("icmp", st.icmpN.Load(), byProto[protoICMP])
	var other int64
	for p := 0; p < 256; p++ {
		switch uint8(p) {
		case protoTCP, protoUDP, protoICMP:
		default:
			other += byProto[p]
		}
	}
	checkGauge("other", st.otherN.Load(), other)

	// --- 3. the wheel census ------------------------------------------------
	//
	// THE LIFETIME INVARIANT: every live session is linked into exactly one
	// (shard, slot) chain, and claiming one means unlinking it under the shard
	// lock. That is the whole basis for there being no double free, and it is
	// the invariant `expedite` broke.
	//
	// No per-slot set: an index seen twice is a duplicate whether or not the
	// two sightings are in the same chain, so seenAt catches a cycle and a
	// cross-chain duplicate with one test. That matters because a per-slot map
	// would allocate 262,144 times per walk.
	for shard := range st.wheels {
		w := &st.wheels[shard]
		for slot := uint32(0); slot < cgWheelSlots; slot++ {
			n := uint32(0)
			for idx := w.slots[slot]; idx != cgNil; {
				if idx >= next {
					add("wheel-range", idx, "chain in shard %d slot %d points past the "+
						"high water mark %d", shard, slot, next)
					break
				}
				if seenAt[idx] {
					if seenSlot[idx] == slot {
						add("wheel-cycle", idx, "chain in shard %d slot %d returns to this "+
							"index: a session is its own successor, and the sweeper will "+
							"reclaim it once per lap", shard, slot)
					} else {
						add("wheel-duplicate", idx, "reachable from two chains (slot %d and "+
							"shard %d slot %d): two sweepers can claim it, and it will be "+
							"freed twice", seenSlot[idx], shard, slot)
					}
					break // the chain is not walkable past here
				}
				seenAt[idx] = true
				seenSlot[idx] = slot
				if free[idx] {
					add("wheel-freed", idx, "a FREED index is linked into shard %d slot %d; "+
						"every sweep of that slot will reclaim it again", shard, slot)
				}
				if got := st.sessions.at(idx).wheelSlot; got != slot {
					add("wheel-slot-mismatch", idx, "is linked in slot %d but records slot %d; "+
						"an unlink would go looking in the wrong chain", slot, got)
				}
				n++
				if n > next+1 {
					add("wheel-runaway", idx, "chain in shard %d slot %d is longer than the "+
						"slab", shard, slot)
					break
				}
				idx = st.sessions.at(idx).wheelNext
			}
		}
	}
	// A session not found in any chain is only a finding if it BELIEVES it is
	// filed somewhere. wheelSlot is cgNil from newSession until wheelInsert
	// publishes it, so a live record with cgNil is mid-creation: allocated, its
	// identity written, and its worker still doing the mapping, the subscriber
	// and the port allocation before it can take the shard lock this walk is
	// holding. That is not damage and there is no timing hack that separates
	// it: a 50 ms gap between walks did not, because port allocation under load
	// can block far longer than that.
	//
	// A genuinely lost session is the other case, and it is still caught: every
	// path that unlinks one either re-files it under the same lock or frees it,
	// so a live session that RECORDS a slot but is not in that slot's chain is
	// exactly the corruption this check exists for.
	for i := uint32(0); i < next; i++ {
		if free[i] || seenAt[i] {
			continue
		}
		se := st.sessions.at(i)
		if se.inAddr == 0 {
			continue // already reported as an orphan index
		}
		if se.wheelSlot == cgNil {
			unpublished++
			continue
		}
		add("wheel-orphan", i, "live session records slot %d but is in no chain at all: "+
			"nothing will ever expire it, and its port is held forever", se.wheelSlot)
	}

	// --- 4. mapping refcounts ----------------------------------------------
	// The mapping owns the external port, and it is released when its session
	// count reaches zero. A refcount above the truth strands a port forever; one
	// below it hands a live conversation's port to somebody else.
	for i := uint32(0); i < mapNext; i++ {
		held := st.mappings.at(i).sessions.Load()
		want := perMapping[i]
		if held <= 0 && want == 0 {
			continue // free, and nothing points at it
		}
		if held != want {
			add("mapping-refcount", i, "mapping holds refcount %d but %d live sessions "+
				"point at it", held, want)
		}
	}

	// --- 5. subscriber accounting ------------------------------------------
	// Two counts, and we have had a defect in each: `sessions` decides the
	// per-subscriber session limit, `ports` decides the per-subscriber port
	// limit. Either drifting upward locks a subscriber out of a resource it is
	// not using.
	for i := uint32(0); i < subNext; i++ {
		s := st.subs.at(i)
		if s.inAddr.Load() == 0 {
			continue
		}
		if got, want := s.sessions.Load(), perSubSessions[i]; got != want {
			add("subscriber-sessions", i, "subscriber counts %d sessions, %d actually "+
				"point at it", got, want)
		}
		if got, want := s.ports.Load(), perSubPorts[i]; got != want {
			add("subscriber-ports", i, "subscriber counts %d ports, %d distinct mappings "+
				"actually belong to it", got, want)
		}
		if s.sessions.Load() < 0 {
			add("subscriber-negative", i, "session count is negative (%d)", s.sessions.Load())
		}
		if s.ports.Load() < 0 {
			add("subscriber-negative", i, "port count is negative (%d)", s.ports.Load())
		}
	}

	// --- 6. the index against the slab -------------------------------------
	// Every occupied slot must resolve to a live session. A slot pointing at a
	// freed index is a lookup that hands a packet somebody else's translation.
	for shard := range st.index.shards {
		sh := &st.index.shards[shard]
		used := 0
		for j := range sh.slots {
			_, sess := sh.slots[j].load()
			if sess == cgNil {
				continue
			}
			used++
			si := sess & cgSlotIdxMask
			if si >= next {
				add("index-range", si, "index slot in shard %d points past the high water "+
					"mark %d", shard, next)
				continue
			}
			if free[si] {
				add("index-freed", si, "index slot in shard %d resolves to a FREED session: "+
					"a lookup would translate a packet with a recycled record", shard)
			}
		}
		if used != sh.used {
			add("index-used", cgNil, "shard %d counts %d used slots, %d are occupied",
				uint32(shard), sh.used, used)
		}
	}

	sort.Slice(v, func(a, b int) bool {
		if v[a].Check != v[b].Check {
			return v[a].Check < v[b].Check
		}
		return v[a].Index < v[b].Index
	})
	if truncated {
		v = append(v, CGViolation{Check: "truncated", Index: cgNil,
			Detail: fmt.Sprintf("more than %d violations; the report stops here",
				cgVerifyMaxViolations)})
	}
	return v
}
