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
// What it looks at: the session index, the expiry wheel and the free list of the sessions,
// and, if no bookkeeping was in progress, how the counts of the mappings, the subscribers
// and the protocols agree with the sessions. It does not look at the indexes of the
// mappings and of the subscribers, nor at which external ports are taken.
//
// It is a control-plane operation, never on the packet path, and it runs only when
// somebody asks for it (`show nat consistency`): nothing may call it periodically, not
// metrics, not the web UI, not a health check. It takes every
// shard lock, in ascending order, which is deadlock-free because nothing in the
// store takes two shard locks in another order: a new session is published under
// its two in ascending order too, and the sweeper drops the forward shard's lock
// before reclaim takes the reverse shard's.
//
// BECAUSE IT HOLDS EVERY SHARD LOCK, THE WALK IS A FORWARDING STALL. That is
// not a theoretical cost. The first version allocated Go maps proportional to
// the table, took 1,538 ms at 1.9M sessions on the 100 GbE rig, and cost about
// fifty million packets: forwarding fell from 37.7 Mpps to 32.97 with 4.93 Mpps
// missed on that sample. An instrument that takes the box down in order to look
// at it cannot be used on the box it is meant to watch.
//
// So every structure below is a flat slice sized once, and nothing allocates
// per session or per wheel slot in a sound store. Keep it that way. What is wrong is
// kept only as far as the report shows it. A check makes one walk.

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

// cgKeep appends a finding that is judged later, but no more than a report shows and one:
// that one says that there are more. The packets wait for the walk, so it must not spend
// its time on a list that nobody reads.
func cgKeep[T any](l []T, f T) []T {
	if len(l) > cgVerifyMaxViolations {
		return l
	}
	return append(l, f)
}

// CGCounts says what became of the counts in a check.
type CGCounts uint8

const (
	CGCountsCompared CGCounts = iota
	// CGCountsBusy: bookkeeping was in progress at every try, so they were not compared.
	CGCountsBusy
	// CGCountsOpen: the same, and none began or ended from the first try to after the walk. A
	// worker that does not get the CPU can be the reason. If there is none, a piece of
	// bookkeeping has been begun and is never done, and the counts will never be compared.
	CGCountsOpen
)

// Verify walks the store and returns what is wrong with it, up to a bound. An empty slice
// means that nothing was found; VerifyCounted says whether the counts were looked at.
func (h *CGStoreHandle) Verify() []CGViolation {
	v, _ := h.VerifyCounted()
	return v
}

// A walk that compares no counts tells less, so Verify waits a little for a moment with no
// bookkeeping in progress before it makes its walk.
const (
	cgVerifyTries = 10
	cgVerifyWait  = 5 * time.Millisecond
)

// VerifyCounted is Verify, and says what became of the counts.
//
// The expected cost is O(sessions + index slots + wheel slots), with no allocation per
// item. For each entry it looks for another one with the same key, over the slots that a
// lookup passes, and only if these are at most cgVerifySearch. Farther entries are counted
// in a finding, CGNotChecked. So the walk takes at most so many steps for each entry.
// See the note at the top of this file for who may call it.
//
// # WHAT IS NOT DAMAGE
//
// A worker reserves a session and a port of the subscriber, takes a reference to the
// mapping and writes the session's record BEFORE it publishes the session, and a sweeper
// gives all that back after the last index entry has gone. The walk holds every shard
// lock, so it stops the publishing, but not what precedes it. At carrier scale that is
// constant: the 100 GbE rig, at 100,000 new flows a second across 48 cores, reported 416
// such findings on one walk.
//
// So the counts, and the records that no wheel chain and no index names, are judged only
// if no such work was in progress at any moment of the walk (booksBegun). Then they must
// agree exactly. If the store is never found like that, they have not been compared, and
// that is no finding. The rest is checked every time: the shard locks
// hold the index and the wheel still, and the free list is walked under its own lock. It
// can change after that, but no session that the index or the wheel names is freed or
// made meanwhile.
func (h *CGStoreHandle) VerifyCounted() ([]CGViolation, CGCounts) {
	st := h.st
	first := st.books()
	last := first
	for try := 1; last.begun != last.done && try < cgVerifyTries; try++ {
		time.Sleep(cgVerifyWait)
		last = st.books()
	}
	v, counted := st.verify()
	switch {
	case counted:
		return v, CGCountsCompared
	case last == first && last.begun != last.done && st.books() == last:
		return v, CGCountsOpen
	}
	return v, CGCountsBusy
}

const (
	cgVerifyWalks  = 16  // how many wheel chains are walked at once
	cgVerifySearch = 256 // how far an entry may be from where its search starts, to be searched for
)

// CGNotChecked is the check of a finding that is not damage: part of the index was left out,
// because looking at it would have held the packets for too long.
const CGNotChecked = "index-not-checked"

// cgEntrySum is what an index entry adds to a sum that does not depend on the order. It is
// not linear, so that two entries which have each other's hash change the sum. Equal sums do
// not prove that each entry has the right hash, but wrong ones that add up to the same 64
// bits are a matter of chance, one in 2^64.
func cgEntrySum(hash, sess uint32) uint64 {
	x := uint64(sess)<<32 | uint64(hash)
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

// verify makes the walk. counted says whether no bookkeeping was in progress at any moment
// of it.
func (st *cgStore) verify() (v []CGViolation, counted bool) {
	truncated := false
	// room says whether the report takes one more finding. It is asked before add, because the
	// arguments of add are allocated before it is called, and a damaged store has many findings.
	room := func() bool {
		truncated = truncated || len(v) >= cgVerifyMaxViolations
		return len(v) < cgVerifyMaxViolations
	}
	add := func(check string, idx uint32, format string, args ...any) {
		v = append(v, CGViolation{Check: check, Index: idx, Detail: fmt.Sprintf(format, args...)})
	}

	// Freeze the whole store. Ascending shard order, then the slab mutexes, which are
	// leaves, and the subscriber stripes, whose holders wait for no session shard.
	for i := range st.index.shards {
		st.index.shards[i].mu.Lock()
	}
	defer func() {
		for i := len(st.index.shards) - 1; i >= 0; i-- {
			st.index.shards[i].mu.Unlock()
		}
	}()

	// Whatever is done by now had begun. If at the end no more has begun than this, then
	// nothing was in progress here, and nothing has begun since.
	done := st.booksDone()

	// The slab does not grow until the free list has been walked, so no index on the list is
	// past next.
	st.sessions.mu.Lock()
	next := st.sessions.next
	st.mappings.mu.Lock()
	mapNext := st.mappings.next
	st.mappings.mu.Unlock()
	st.subs.mu.Lock()
	subNext := st.subs.next
	st.subs.mu.Unlock()

	// One allocation per structure, sized once.
	//
	// The records and these slices are looked at in the order of the wheel and of the index,
	// where each look is a cache miss, and that is nearly all the time of the walk. So what
	// the checks need of the records is copied once, in the order of the memory, and packed.
	const (
		isFree   = 1 << iota // on the free list
		isCopied             // links has its successor
		isSeen               // it was found in a wheel chain
		isNamed              // its forward entry is in the index; the next bit, its reverse one
		_
		oneEntry // counts its sound forward entries up to 3, two bits; the next two, its reverse ones
	)
	entriesOf := func(is uint16, dir cgDir) uint16 { return is / oneEntry >> (2 * dir) & 3 }
	is := make([]uint16, next)
	links := make([]struct {
		next uint32 // its successor in the wheel
		at   uint32 // the wheel slot it was found in: shard*cgWheelSlots + slot
	}, next)
	read := func(idx uint32) {
		is[idx] |= isCopied
		links[idx].next = st.sessions.at(idx).wheelNext
	}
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
			if room() {
				add("free-list-range", idx, "free-list entry is past the high water mark %d", next)
			}
			break
		}
		if is[idx]&isFree != 0 {
			if room() {
				add("free-list-cycle", idx, "index appears twice in the free list: it was freed twice")
			}
			break
		}
		is[idx] |= isFree
		freeWalked++
		if freeWalked > next+1 {
			if room() {
				add("free-list-cycle", idx, "free list is longer than the slab")
			}
			break
		}
		idx = st.sessions.at(idx).wheelNext
	}
	st.sessions.freeMu.Unlock()
	st.sessions.mu.Unlock()

	if freeWalked != freeN {
		if room() {
			add("free-list-count", cgNil, "free list walks %d entries but freeN says %d",
				freeWalked, freeN)
		}
	}

	// Copy the records that the index names. The shard locks keep those as they are; the
	// others can be a worker's or a sweeper's in the middle of its work.
	//
	// An entry has the hash of its session's key. To look that up for each entry is a cache
	// miss each, so two sums are compared: over the entries, and over the keys of the
	// sessions that they name. Only if they differ is each entry looked at, in section 3.
	var inIndex, inRecords uint64
	for shard := range st.index.shards {
		sh := &st.index.shards[shard]
		for j := range sh.slots {
			if hash, sess := sh.slots[j].load(); sess != cgNil && sess&cgSlotIdxMask < next {
				is[sess&cgSlotIdxMask] |= isNamed << (sess >> 31)
				inIndex += cgEntrySum(hash, sess)
			}
		}
	}
	for i := range next {
		if is[i]&isFree != 0 || is[i]&(isNamed<<cgFwd|isNamed<<cgRev) == 0 {
			continue
		}
		read(i)
		for _, dir := range [2]cgDir{cgFwd, cgRev} {
			if is[i]&(isNamed<<dir) != 0 {
				inRecords += cgEntrySum(st.sessions.at(i).keyOf(dir).hash(), i|uint32(dir)<<31)
			}
		}
	}
	sameHashes := inIndex == inRecords

	// --- 2. the wheel census ------------------------------------------------
	//
	// THE LIFETIME INVARIANT: every live session is linked into exactly one
	// (shard, slot) chain, and claiming one means unlinking it under the shard
	// lock. That is the whole basis for there being no double free, and it is
	// the invariant `expedite` broke.
	//
	// No per-slot set: an index seen twice is a duplicate whether or not the
	// two sightings are in the same chain, so isSeen catches a cycle and a
	// cross-chain duplicate with one test. That matters because a per-slot map
	// would allocate 262,144 times per walk.
	//
	// The next session of a chain is known only when this one has been read, and that is a
	// cache miss each. So many chains are walked at once, and their misses overlap.
	type walk struct {
		shard, slot int
		idx, n      uint32
	}
	var walks [cgVerifyWalks]walk
	for i := range walks {
		walks[i] = walk{shard: i, slot: -1, idx: cgNil}
	}
	for left := len(walks); left > 0; {
		for i := range walks {
			w := &walks[i]
			for w.idx == cgNil && w.shard < len(st.wheels) { // the next chain
				if w.slot++; w.slot == cgWheelSlots {
					if w.shard, w.slot = w.shard+len(walks), -1; w.shard >= len(st.wheels) {
						left--
					}
					continue
				}
				w.idx, w.n = st.wheels[w.shard].slots[w.slot], 0
			}
			if w.idx == cgNil {
				continue
			}
			idx := w.idx
			w.idx = cgNil // the chain is not walkable past a fault
			if idx >= next {
				if room() {
					add("wheel-range", idx, "chain in shard %d slot %d points past the "+
						"high water mark %d", w.shard, w.slot, next)
				}
				continue
			}
			at := uint32(w.shard*cgWheelSlots + w.slot)
			if is[idx]&isSeen != 0 {
				if was := links[idx].at; was == at {
					if room() {
						add("wheel-cycle", idx, "chain in shard %d slot %d returns to this "+
							"index: a session is its own successor, and the sweeper will "+
							"reclaim it once per lap", w.shard, w.slot)
					}
				} else {
					if room() {
						add("wheel-duplicate", idx, "reachable from two chains (shard %d slot %d and "+
							"shard %d slot %d): two sweepers can claim it, and it will be "+
							"freed twice", was/cgWheelSlots, was%cgWheelSlots, w.shard, w.slot)
					}
				}
				continue
			}
			is[idx] |= isSeen
			links[idx].at = at
			if is[idx]&isFree != 0 {
				if room() {
					add("wheel-freed", idx, "a FREED index is linked into shard %d slot %d; "+
						"every sweep of that slot will reclaim it again", w.shard, w.slot)
				}
				continue // it can be somebody else's by now: do not read it
			}
			if is[idx]&isCopied == 0 {
				read(idx) // no entry names it, but the wheel does
			}
			if w.n++; w.n > next+1 {
				if room() {
					add("wheel-runaway", idx, "chain in shard %d slot %d is longer than the "+
						"slab", w.shard, w.slot)
				}
				continue
			}
			w.idx = links[idx].next
		}
	}

	// --- 3. the index against the slab -------------------------------------
	// Every occupied slot must resolve to a live session. A slot pointing at a
	// freed index is a lookup that hands a packet somebody else's translation.
	steps := uint64(0) // the slots that these searches pass
	for shard := range st.index.shards {
		sh := &st.index.shards[shard]
		used, far := 0, 0
		// Begin behind an empty slot. run is how many slots before this one are not empty.
		first, run := 0, 0
		for ; first < len(sh.slots); first++ {
			if _, sess := sh.slots[first].load(); sess == cgNil {
				break
			}
		}
		if first == len(sh.slots) {
			run = first
		}
		for n := range uint32(len(sh.slots)) {
			j := (uint32(first) + n) & sh.mask
			hash, sess := sh.slots[j].load()
			if sess == cgNil {
				run = 0
				continue
			}
			used++
			run++
			si := sess & cgSlotIdxMask
			if si >= next {
				if room() {
					add("index-range", si, "index slot in shard %d points past the high water "+
						"mark %d", shard, next)
				}
				continue
			}
			if is[si]&isFree != 0 {
				if room() {
					add("index-freed", si, "index slot in shard %d resolves to a FREED session: "+
						"a lookup would translate a packet with a recycled record", shard)
				}
				continue
			}
			dir := cgDir(sess >> 31)
			want := hash
			if !sameHashes {
				want = st.sessions.at(si).keyOf(dir).hash()
			}
			if hash != want || hash>>24 != uint32(shard) {
				if room() {
					add("index-foreign", si, "%s entry in shard %d has hash %#x, the session's key has %#x",
						cgEntryName[dir], shard, hash, want)
				}
				continue
			}
			if entriesOf(is[si], dir) < 3 {
				is[si] += oneEntry << (2 * dir)
			}
			// A lookup of its key ends here: it passes no empty slot, and none that
			// names another session for the same key.
			dist := (j - hash) & sh.mask
			if int(dist) >= run {
				if room() {
					add("index-unreachable", si, "%s entry in shard %d slot %d lies behind the empty slot %d",
						cgEntryName[dir], shard, j, (j-uint32(run))&sh.mask)
				}
				continue
			}
			if dist > cgVerifySearch {
				far++
				continue
			}
			for i := hash & sh.mask; i != j; i = (i + 1) & sh.mask {
				steps++
				h2, s2 := sh.slots[i].load()
				if o := s2 & cgSlotIdxMask; h2 == hash && cgDir(s2>>31) == dir && o < next &&
					is[o]&isFree == 0 && st.sessions.at(o).keyOf(dir) == st.sessions.at(si).keyOf(dir) {
					if room() {
						add("index-duplicate", si, "session %d has the same %s key, and its entry is found first",
							o, cgEntryName[dir])
					}
					break
				}
			}
		}
		if far > 0 {
			if room() {
				add(CGNotChecked, cgNil, "shard %d has %d entries that a lookup finds only after more than %d "+
					"others. That is no damage, but whether one of those has the same key was not checked",
					shard, far, cgVerifySearch)
			}
		}
		if used != sh.used {
			if room() {
				add("index-used", cgNil, "shard %d counts %d used slots, %d are occupied",
					uint32(shard), sh.used, used)
			}
		}
		if used >= len(sh.slots) {
			if room() {
				add("index-full", cgNil, "shard %d has no empty slot: a lookup of a key that is not there never ends",
					shard)
			}
		}
	}

	// --- 4. live set, and the gauges that claim to describe it --------------
	//
	// Only a record that the wheel or the index names can be read. The locks held here
	// keep it as it is: it was written before it was published, and it is freed after
	// its last entry has gone. The other ones that are not free belong to a worker or a
	// sweeper in the middle of its bookkeeping, and so do the claimed ones. If there is
	// none (judged at the end), they are lost: no sweeper comes back for them.
	var byProto [256]int64
	liveN := 0
	var unfiled, claimed []uint32
	for i := uint32(0); i < next; i++ {
		if is[i]&isFree != 0 {
			continue
		}
		liveN++
		seen := is[i]&isSeen != 0
		if !seen && is[i]/oneEntry == 0 {
			unfiled = cgKeep(unfiled, i)
			continue
		}
		se := st.sessions.at(i)
		dying := se.state.Load()&cgStateDying != 0
		if seen {
			shard, slot := links[i].at/cgWheelSlots, links[i].at%cgWheelSlots
			if se.wheelSlot != slot {
				if room() {
					add("wheel-slot-mismatch", i, "is linked in slot %d but records slot %d; "+
						"an unlink would go looking in the wrong chain", slot, se.wheelSlot)
				}
			}
			if want := se.keyOf(cgFwd).hash() >> 24; want != shard {
				if room() {
					add("wheel-shard", i, "is linked in shard %d, but its forward entry belongs in "+
						"shard %d: a sweeper would look for the entry in the wrong one", shard, want)
				}
			}
			if dying {
				// It is claimed and taken out of its chain under one lock.
				if room() {
					add("wheel-claimed", i, "is claimed by a sweeper and still in the chain of slot %d: "+
						"the next sweep drops it, and nothing will ever reclaim it", slot)
				}
			}
			// Without its two entries the session's conversation goes on in another
			// session, or an answer finds none.
			for _, dir := range [2]cgDir{cgFwd, cgRev} {
				if n := entriesOf(is[i], dir); n != 1 {
					if room() {
						add("index-missing", i, "live session has %d %s entries, want one", n, cgEntryName[dir])
					}
				}
			}
		} else if dying {
			claimed = cgKeep(claimed, i)
			// The reverse entry may still be there for a moment.
			if entriesOf(is[i], cgFwd) != 0 {
				if room() {
					add("index-claimed", i, "is claimed and still has its forward entry: that goes under the "+
						"same lock as the claim, and the sweeper does not come back for it")
				}
			}
		} else {
			// Every path that takes a session out of its chain files it again under
			// the same lock, or claims it.
			if room() {
				add("wheel-orphan", i, "live session records slot %d but is in no chain at all: "+
					"nothing will ever expire it, and its port is held forever", se.wheelSlot)
			}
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
		if room() {
			add("live-count", cgNil, "live() reports %d but %d indices are actually in use "+
				"(next=%d freeN=%d): the slab counters have drifted or wrapped", got, liveN, next, freeN)
		}
	}

	// The counts that the bookkeeping changes are compared here and judged at the end.
	type account struct {
		check     string
		idx       uint32
		got, want int64
		format    string
	}
	var differ []account
	compare := func(check string, idx uint32, got, want int64, format string) {
		if got != want {
			differ = cgKeep(differ, account{check, idx, got, want, format})
		}
	}
	checkGauge := func(name string, gauge int64, walked int64) {
		compare("gauge-"+name, cgNil, gauge, walked, name+"N says %d, walking the table finds %d")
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

	// --- 5. mapping refcounts ----------------------------------------------
	// The mapping owns the external port, and it is released when its session
	// count reaches zero. A refcount above the truth strands a port forever; one
	// below it hands a live conversation's port to somebody else.
	for i := uint32(0); i < mapNext; i++ {
		held := st.mappings.at(i).sessions.Load()
		want := perMapping[i]
		if held == 0 && want == 0 {
			continue // free, and nothing points at it
		}
		compare("mapping-refcount", i, int64(held), int64(want),
			"mapping holds refcount %d but %d live sessions point at it")
	}

	// --- 6. subscriber accounting ------------------------------------------
	// Two counts, and we have had a defect in each: `sessions` decides the
	// per-subscriber session limit, `ports` decides the per-subscriber port
	// limit. Either drifting upward locks a subscriber out of a resource it is
	// not using.
	for i := uint32(0); i < subNext; i++ {
		if s := st.subs.at(i); s.inAddr.Load() != 0 {
			compare("subscriber-sessions", i, int64(s.sessions.Load()), int64(perSubSessions[i]),
				"subscriber counts %d sessions, %d actually point at it")
		}
	}
	for i := uint32(0); i < subNext; i++ {
		if s := st.subs.at(i); s.inAddr.Load() != 0 {
			compare("subscriber-ports", i, int64(s.ports.Load()), int64(perSubPorts[i]),
				"subscriber counts %d ports, %d distinct mappings actually belong to it")
		}
	}

	if testHookVerifySteps != nil {
		testHookVerifySteps(steps)
	}

	// --- 7. the verdict on what the bookkeeping changes ---------------------
	if counted = st.booksBegun() == done; counted {
		for _, a := range differ {
			if room() {
				add(a.check, a.idx, a.format, a.got, a.want)
			}
		}
		for _, i := range unfiled {
			if room() {
				add("orphan-index", i, "index is not free, but in no wheel chain and in no index")
			}
		}
		for _, i := range claimed {
			if room() {
				add("orphan-claim", i, "is claimed, but no sweeper is reclaiming it: it holds its "+
					"mapping and its place in the subscriber's quota forever")
			}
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
	return v, counted
}

// testHookVerifySteps is nil in production. A test counts with it what a walk costs, or
// disturbs the walk.
var testHookVerifySteps func(uint64)

var cgEntryName = [2]string{"forward", "reverse"}
