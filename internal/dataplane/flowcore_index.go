package dataplane

import "sync"

// recIndex is the sharded open-addressing index shared by the session stores:
// hash-only slots, linear probing, backward-shift deletion, sized once at
// construction and never rehashed (rehashing a multi-million-entry table under
// traffic is not a thing that can be made to work).
//
// It is generic over the record type T and over a zero-size keyer K that
// derives a record's key in a given direction. That indirection is what lets
// one implementation serve records with different key derivations — NAT's
// forward key is VRF-scoped while its reverse key is not; a flow's two keys
// are plain tuple mirrors — without a func-pointer call on the probe path. Go
// stencils a specialized copy per (T, K), and with K a zero-size concrete type
// the keyOf call inlines. BenchmarkFlowLookup is the check that it stayed that
// way.
//
// Locking contract, inherited from the CGNAT store and load-bearing: lookup
// RETURNS WITH THE SHARD READ LOCK HELD. The caller reads (and atomically
// updates) the record under that lock, then releases. Removal takes the write
// lock on the same shard. That is what makes "a reader can never be looking at
// a record another worker is recycling" true.
type keyer[T any, K hashableKey] interface {
	keyOf(rec *T, rev bool) K
}

// hashableKey is what the index needs of a key: comparability (the confirm
// step) and a hash. Both instantiations of sessKeyG satisfy it.
type hashableKey interface {
	comparable
	hash() uint32
}

type idxShard struct {
	mu    sync.RWMutex
	slots []idxSlot
	mask  uint32
	used  int
	_     [24]byte // keep shards off each other's cache lines
}

type recIndex[T any, KY hashableKey, K keyer[T, KY]] struct {
	shards []idxShard
	slab   *recSlab[T]
	key    K
}

// newRecIndex sizes the table for capacity records at a 0.5 load factor split
// across shards. entriesPerRec is how many index entries each record occupies
// (2 for the forward+reverse pattern), so the table holds
// capacity*entriesPerRec*2 slots. Load factor 0.5 keeps the expected probe
// count near 1.5, which is what makes a DRAM-resident lookup affordable.
func newRecIndex[T any, KY hashableKey, K keyer[T, KY]](slab *recSlab[T], capacity uint32, entriesPerRec uint32) *recIndex[T, KY, K] {
	ix := &recIndex[T, KY, K]{shards: make([]idxShard, natStoreShards), slab: slab}
	want := uint32(uint64(capacity) * uint64(entriesPerRec) * 2 / natStoreShards)
	perShard := nextPow2AtLeast(want, 64)
	for i := range ix.shards {
		sh := &ix.shards[i]
		sh.slots = make([]idxSlot, perShard)
		sh.mask = perShard - 1
		for j := range sh.slots {
			sh.slots[j].rec = idxNil
		}
	}
	return ix
}

func (ix *recIndex[T, KY, K]) shardFor(h uint32) *idxShard {
	return &ix.shards[(h>>24)&(natStoreShards-1)]
}

// lookup resolves a key to (record index, isReverse, shard, found). On a hit
// the shard's READ LOCK IS STILL HELD and the caller must call release(sh).
// On a miss the lock is dropped before returning.
func (ix *recIndex[T, KY, K]) lookup(k KY) (idx uint32, rev bool, sh *idxShard, ok bool) {
	idx, rev, sh, _, _, ok = ix.lookupH(k)
	return idx, rev, sh, ok
}

// lookupH is lookup, also returning the key's hash and the slot the entry was
// found in, so a caller that comes back to this entry later can re-confirm it
// without hashing and usually without probing (presentLocked).
func (ix *recIndex[T, KY, K]) lookupH(k KY) (idx uint32, rev bool, sh *idxShard, hash, slot uint32, ok bool) {
	h := k.hash()
	sh = ix.shardFor(h)
	sh.mu.RLock()
	i := h & sh.mask
	for {
		s := &sh.slots[i]
		if s.rec == idxNil {
			sh.mu.RUnlock()
			return 0, false, nil, h, 0, false
		}
		if s.hash == h {
			ri, rv := s.rec&slotIdxMask, s.rec&slotRevBit != 0
			if ix.key.keyOf(ix.slab.at(ri), rv) == k {
				return ri, rv, sh, h, i, true
			}
		}
		i = (i + 1) & sh.mask
	}
}

// presentLocked reports whether the entry (hash, recIdx, rev) is still in this
// shard. The caller must hold sh's lock, and must NOT dereference the record
// before this returns true.
//
// This is the guard that makes "come back to a record by its cached index"
// safe. Holding a shard lock does not by itself prove a record still exists: a
// sweeper claims a flow under the FORWARD key's shard lock and frees the
// record afterwards, so a packet in the reverse direction — holding the
// reverse shard's lock, a different lock entirely — could dereference a record
// that was being zeroed underneath it. The race soak found exactly that, on
// an ordinary reply packet.
//
// An index entry, in contrast, is removed BEFORE the record is freed, and only
// under the lock of the shard holding it. So seeing the entry while holding
// that lock proves the record is still allocated and cannot be freed until the
// lock is released. It costs a probe of an 8-byte-slot array that the original
// lookup just walked, and no record dereference at all.
// hint is where lookupH found the entry. Checking it first bounds the common
// case to one load from a line the lookup just touched; backward-shift
// deletion can have moved the entry since, so a miss falls back to the full
// probe rather than concluding anything. It measures neutral on
// BenchmarkACLNodeTracked1M — where the probe sequences are short — and is
// kept for the clustered shard the benchmark does not reproduce.
func (ix *recIndex[T, KY, K]) presentLocked(sh *idxShard, h, recIdx uint32, rev bool, hint uint32) bool {
	want := recIdx
	if rev {
		want |= slotRevBit
	}
	if hint <= sh.mask {
		if s := &sh.slots[hint]; s.hash == h && s.rec == want {
			return true
		}
	}
	i := h & sh.mask
	for probes := uint32(0); probes <= sh.mask; probes++ {
		s := &sh.slots[i]
		if s.rec == idxNil {
			return false
		}
		if s.hash == h && s.rec == want {
			return true
		}
		i = (i + 1) & sh.mask
	}
	return false
}

func (ix *recIndex[T, KY, K]) release(sh *idxShard) { sh.mu.RUnlock() }

// insert adds an index entry for a record in one direction, REPLACING any
// existing entry under the same key. (The CGNAT store has an index of its own, where an
// entry is never replaced while its session lives: cgStore.publish.) Returns false if the
// shard is full.
func (ix *recIndex[T, KY, K]) insert(k KY, recIdx uint32, rev bool) bool {
	h := k.hash()
	sh := ix.shardFor(h)
	sh.mu.Lock()
	ok := ix.insertLocked(sh, k, h, recIdx, rev)
	sh.mu.Unlock()
	return ok
}

// insertNew adds an entry only if the key is absent: taken=true means another
// record already owns it and nothing was changed. The flow table must use
// this, not insert: two workers can race the same conversation's first packets
// from opposite directions, and with replace semantics the loser's record
// stays published-but-unreachable while its eventual claim removes the
// WINNER's entries by key — a transient where a live conversation loses its
// index and looks new again. Refusing the second insert lets the loser back
// out cleanly instead.
//
// h is k's hash, which a creator needs for more than this.
func (ix *recIndex[T, KY, K]) insertNew(k KY, h, recIdx uint32, rev bool) (ok, taken bool) {
	sh := ix.shardFor(h)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	v := recIdx
	if rev {
		v |= slotRevBit
	}
	i := h & sh.mask
	for probes := uint32(0); probes <= sh.mask; probes++ {
		s := &sh.slots[i]
		if s.rec == idxNil {
			s.hash, s.rec = h, v
			sh.used++
			return true, false
		}
		if s.hash == h {
			ri, rv := s.rec&slotIdxMask, s.rec&slotRevBit != 0
			if ix.key.keyOf(ix.slab.at(ri), rv) == k {
				return false, true
			}
		}
		i = (i + 1) & sh.mask
	}
	return false, false
}

func (ix *recIndex[T, KY, K]) insertLocked(sh *idxShard, k KY, h, recIdx uint32, rev bool) bool {
	v := recIdx
	if rev {
		v |= slotRevBit
	}
	i := h & sh.mask
	for probes := uint32(0); probes <= sh.mask; probes++ {
		s := &sh.slots[i]
		if s.rec == idxNil {
			s.hash, s.rec = h, v
			sh.used++
			return true
		}
		if s.hash == h {
			ri, rv := s.rec&slotIdxMask, s.rec&slotRevBit != 0
			if ix.key.keyOf(ix.slab.at(ri), rv) == k {
				s.rec = v // same key, new record: replace
				return true
			}
		}
		i = (i + 1) & sh.mask
	}
	return false
}

// remove deletes a key, closing the gap with backward-shift deletion so probe
// sequences stay intact without tombstones. Tombstones would be simpler, and
// under churn they accumulate until every lookup degrades into a linear scan.
func (ix *recIndex[T, KY, K]) remove(k KY) bool {
	h := k.hash()
	sh := ix.shardFor(h)
	sh.mu.Lock()
	ok := ix.removeLocked(sh, k, h)
	sh.mu.Unlock()
	return ok
}

func (ix *recIndex[T, KY, K]) removeLocked(sh *idxShard, k KY, h uint32) bool {
	i := h & sh.mask
	for {
		s := &sh.slots[i]
		if s.rec == idxNil {
			return false
		}
		if s.hash == h {
			ri, rv := s.rec&slotIdxMask, s.rec&slotRevBit != 0
			if ix.key.keyOf(ix.slab.at(ri), rv) == k {
				break
			}
		}
		i = (i + 1) & sh.mask
	}
	hole := i
	for j := (i + 1) & sh.mask; ; j = (j + 1) & sh.mask {
		s := &sh.slots[j]
		if s.rec == idxNil {
			break
		}
		ideal := s.hash & sh.mask
		if !cyclicBetween(hole, ideal, j) {
			sh.slots[hole] = *s
			hole = j
		}
	}
	sh.slots[hole].rec = idxNil
	sh.used--
	return true
}

// stats reports slot occupancy, for capacity planning and `show flows`.
func (ix *recIndex[T, KY, K]) stats() (used, capacity int) {
	for i := range ix.shards {
		sh := &ix.shards[i]
		sh.mu.RLock()
		used += sh.used
		capacity += len(sh.slots)
		sh.mu.RUnlock()
	}
	return used, capacity
}

// walkEntries visits every live index entry, under each shard's read lock in
// turn. Verify-only — it holds one shard at a time, so it never blocks the
// whole table, but it is still O(slots).
func (ix *recIndex[T, KY, K]) walkEntries(fn func(recIdx uint32, rev bool)) {
	for i := range ix.shards {
		sh := &ix.shards[i]
		sh.mu.RLock()
		for j := range sh.slots {
			if s := &sh.slots[j]; s.rec != idxNil {
				fn(s.rec&slotIdxMask, s.rec&slotRevBit != 0)
			}
		}
		sh.mu.RUnlock()
	}
}
