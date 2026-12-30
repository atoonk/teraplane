package dataplane

// The CGNAT session slab (M1, docs/DESIGN-CGNAT.md §4).
//
// The NAT-4 store keeps sessions as `map[natSessKey]*natFlow` over 256 shards.
// That is correct and it is fast at the scale it was measured at (4k-12k
// sessions, all in L2), but it costs 336 bytes and three pointer-bearing heap
// objects per session — measured, not estimated, by
// TestNATSessionMemoryFootprint. At a million sessions that is three million
// live objects for the GC to trace, and the once-a-second full-table sweep
// stalls a packet worker for 69 ms at half a million sessions.
//
// This file replaces the storage, not the model. What stays:
//
//   - one shared store across workers (NAT-4 §1.1: RSS sends a flow's forward
//     and return packets to different workers, so ownership cannot work)
//   - two entries per session, forward and reverse, so a packet in either
//     direction is one hash probe with no direction branching
//   - the VRF-scoped forward key and the unscoped reverse key
//
// What changes:
//
//   - sessions live in chunked, pointer-free slabs addressed by uint32 index,
//     so the GC traces one pointer per 64k sessions instead of three per
//     session, and growth never moves a live record
//   - the index is open addressing over flat arrays (the classifier.go
//     pattern) sized once at construction, so a lookup is one hash and one
//     linear probe over cache lines that actually contain the key
//   - allocation is a mutex-guarded bump pointer with a free list, which the
//     benchmarks put well below the DRAM miss the index probe already pays;
//     per-worker magazines were designed and not built, because there was no
//     measurement asking for them
//
// Expiry (the timer wheel) is nat_wheel.go; the port/block allocator is
// nat_pba.go. This file is the storage, and the one step that makes a session in it: publish
// puts the index entries in, files the session in the wheel and counts it, all under the
// locks of its two shards.

import (
	"sync"
	"sync/atomic"
)

// cgSession is one translated conversation: 64 bytes, one cache line,
// no pointers. The translation fields are copied in at creation so neither
// direction dereferences the mapping on the hot path.
//
// Field order is chosen for size, not aesthetics: the 32-bit addresses first,
// then the 16-bit ports, leaves only four bytes unused, between pkts and bytes.
//
// A new field has to be set in install, before the session is published. One that comes
// from the mapping belongs in mappingSnapshot (and in owns, if it tells two apart), and
// one that `show nat sessions` shows in cgListed.
type cgSession struct {
	inAddr  uint32 // inside (subscriber) address
	remAddr uint32 // remote peer
	extAddr uint32 // translated source address
	vrf     uint32 // ingress FibID: the forward key's scope

	inPort  uint16
	extPort uint16
	remPort uint16
	retIf   uint16 // ingress interface, for return-VRF steering

	// state packs protocol and connection state so one atomic load reads
	// everything expiry needs. See the cgState* constants.
	state atomic.Uint32
	// lastSeen is seconds since the store's epoch, written by whichever worker
	// touches the session. One shared word: at these table sizes the line is
	// DRAM-resident for both directions anyway, so splitting it per direction
	// buys nothing but 56 bytes of padding.
	lastSeen atomic.Uint32

	mapIdx    uint32 // owning mapping (creation and reclaim only)
	subIdx    uint32 // owning subscriber, for accounting and attribution
	wheelNext uint32 // timer-wheel link; doubles as the free-list link
	// wheelSlot is WHICH slot of the shard's wheel this session is filed in,
	// or cgNil when it is filed nowhere. The lifetime invariant says every live
	// session is linked into exactly one (shard, slot) chain; without recording
	// the slot, nothing could unlink a session from where it already is, so
	// expedite pushed it into a second chain and left the first one pointing at
	// it. That produced a session reachable twice, a self-referencing chain when
	// the two slots coincided, and a sweeper that reclaimed and freed the same
	// index until sessSlab.live() wrapped past four billion.
	wheelSlot uint32

	pkts  atomic.Uint32
	bytes atomic.Uint64
}

// State bits packed into cgSession.state.
const (
	cgStateProtoShift = 24         // bits 31..24: IP protocol
	cgStateProtoMask  = 0xff << 24 //
	cgStateTCPMask    = 0x7        // bits 2..0: TCP state (cgTCP*)
	cgStateFinFwd     = 1 << 3     // FIN seen from the inside
	cgStateFinRev     = 1 << 4     // FIN seen from the remote
	cgStateRST        = 1 << 5     // connection reset
	cgStateDying      = 1 << 6     // claimed for reclaiming: not filed or revived again (see below)
	cgStateHasPort    = 1 << 7     // a port was allocated (portless protos: no)
	// cgStateDying: an answer can still find the session by its reverse entry until that
	// goes, and is translated by it.
	//
	// cgStateHairpin: the inside host's last packet had its DESTINATION
	// translated as well (it dialled a published address and was turned back
	// in). The answer to such a packet needs its source translated too; the
	// answer to one sent straight to an inside address needs only the session.
	cgStateHairpin = 1 << 8
	// The handshake of a connection that is being opened (cgNextTCP). Ask: the
	// inside host (Fwd) or the remote (Rev) has sent an opening SYN. Answered:
	// the other side has sent the SYN-ACK to it. An established session has none
	// of them.
	cgStateAskFwd      = 1 << 9
	cgStateAskRev      = 1 << 10
	cgStateAnsweredFwd = 1 << 11
	cgStateAnsweredRev = 1 << 12
)

// TCP connection states. Deliberately coarse: enough to pick a timeout class
// and reclaim a port quickly after close, not a TCP implementation. The order counts:
// natShort takes a session from cgTCPEstablished on.
const (
	cgTCPNone        = 0 // not TCP
	cgTCPSynSent     = 1 // being opened: no complete handshake yet
	cgTCPEstablished = 2
	cgTCPClosing     = 3 // a FIN has been seen in at least one direction
	cgTCPClosed      = 4 // RST, or FIN both ways
)

func cgPackState(proto uint8, tcp uint32, hasPort bool) uint32 {
	s := uint32(proto)<<cgStateProtoShift | tcp
	if hasPort {
		s |= cgStateHasPort
	}
	return s
}

func cgProtoOf(state uint32) uint8 { return uint8(state >> cgStateProtoShift) }
func cgTCPOf(state uint32) uint32  { return state & cgStateTCPMask }

// cgChunkBits sizes a slab chunk: 2^16 records, so a session chunk is 4 MiB of
// pointer-free memory. Chunks are allocated on demand and never moved, so a
// uint32 index stays valid for the life of the store.
const (
	cgChunkBits = 16
	cgChunkSize = 1 << cgChunkBits
	cgChunkMask = cgChunkSize - 1
	// cgNil is the "no index" sentinel. Indices are 0-based, so the sentinel
	// has to be a value no real index can take.
	cgNil = ^uint32(0)
)

// sessSlab is a two-level array of sessions: a fixed spine of chunk pointers,
// each chunk a flat array. Growth appends a chunk; it never copies, so a
// concurrent reader holding an index is never chasing a moved record.
//
// The spine is guarded by mu for growth and read without it during lookup —
// safe because a chunk pointer is only ever written once (nil -> chunk) and is
// published with an atomic store before any index inside it is handed out.
type sessSlab struct {
	mu     sync.Mutex
	chunks []atomic.Pointer[[cgChunkSize]cgSession]
	next   uint32 // next never-used index
	limit  uint32 // hard cap (max-sessions)

	freeMu   sync.Mutex
	freeHead uint32 // free-list head, linked through wheelNext
	freeN    uint32
}

func newSessSlab(limit uint32) *sessSlab {
	chunks := (limit + cgChunkMask) >> cgChunkBits
	s := &sessSlab{
		chunks:   make([]atomic.Pointer[[cgChunkSize]cgSession], chunks),
		limit:    limit,
		freeHead: cgNil,
	}
	return s
}

// at resolves an index to its record. Hot path: two loads, no bounds drama.
func (s *sessSlab) at(idx uint32) *cgSession {
	c := s.chunks[idx>>cgChunkBits].Load()
	return &c[idx&cgChunkMask]
}

// alloc takes an index from the free list, or grows into fresh slab space.
// Returns cgNil when the store is at its configured limit.
func (s *sessSlab) alloc() uint32 {
	s.freeMu.Lock()
	if h := s.freeHead; h != cgNil {
		s.freeHead = s.at(h).wheelNext
		s.freeN--
		s.freeMu.Unlock()
		return h
	}
	s.freeMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.next >= s.limit {
		return cgNil
	}
	idx := s.next
	ci := idx >> cgChunkBits
	if s.chunks[ci].Load() == nil {
		s.chunks[ci].Store(new([cgChunkSize]cgSession))
	}
	s.next++
	// A fresh chunk is zeroed, and zero is slot 0 rather than "nowhere". Say
	// nowhere, the same as free() does, so no index is ever handed out claiming
	// to be filed somewhere it is not.
	s.at(idx).wheelSlot = cgNil
	return idx
}

// free returns an index to the free list. The caller must already have removed
// the session's index entries, or found them gone: until the last removal has
// returned, the number may not be given to another session, because an entry is
// removed by the number it holds. A worker can still hold the index from before
// that, and may not read the record (natShort).
func (s *sessSlab) free(idx uint32) {
	se := s.at(idx)
	*se = cgSession{} // clear state, counters, and the old links
	// Zeroing leaves wheelSlot at 0, which is a REAL slot number. A freed
	// session is filed nowhere, and anything that reads the field has to see
	// that rather than be pointed at slot zero.
	se.wheelSlot = cgNil
	s.putBack(idx)
}

// putBack puts an index on the free list whose record has no state: one that free has
// cleared, or one of a session that was never published. The next session overwrites all
// that is set before the publishing.
func (s *sessSlab) putBack(idx uint32) {
	s.freeMu.Lock()
	s.at(idx).wheelNext = s.freeHead
	s.freeHead = idx
	s.freeN++
	s.freeMu.Unlock()
}

// live reports how many indices are handed out. It reads both numbers under both locks,
// taken in the order Verify takes them: an index handed out and put back between two
// reads would be missing in one only, and the difference would wrap below zero.
func (s *sessSlab) live() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.freeMu.Lock()
	defer s.freeMu.Unlock()
	return int(s.next - s.freeN)
}

// --- the index -------------------------------------------------------------

// cgSlot is one open-addressing slot: 8 bytes, so eight of them share a cache
// line and a probe sequence is almost always a single line.
//
// The slot stores the key's full 32-bit hash rather than the key itself. Two
// things fall out of that. A hit is confirmed by comparing the key against the
// session record — which the caller is about to read anyway, to rewrite the
// packet — so the confirmation is free, and a false positive costs one wasted
// load every four billion probes. And deletion can compute any slot's ideal
// position as hash&mask without touching memory, which is what makes
// backward-shift deletion cheap.
//
// Both halves are one atomic word, so that a slot can be looked at without the
// shard's lock and is never seen half changed. What is seen that way is a hint:
// the entry may move or go at any time, and the session it names may be
// another's a moment later. Changes are made under the write lock.
//
//	bits 63..32  sess: cgNil = empty; else bit 31 = reverse entry, bits 30..0 = index
//	bits 31..0   hash: full key hash; ideal slot is hash&mask
//
// Only load and store may touch the word, and newCGIndex before anybody else has the
// index. The type does not enforce that. With -race TestCGSlotReadWithoutTheLock and
// TestCGSlotMovedWithoutTheLock look for other accesses.
type cgSlot struct{ word uint64 }

func (s *cgSlot) load() (hash, sess uint32) {
	w := atomic.LoadUint64(&s.word)
	return uint32(w), uint32(w >> 32)
}

func (s *cgSlot) store(hash, sess uint32) { atomic.StoreUint64(&s.word, uint64(sess)<<32|uint64(hash)) }

// cgDir says which of a record's two keys a call is about: a type of its own, so that
// the compiler takes no other flag in its place.
type cgDir uint8

const (
	cgFwd cgDir = iota // the inside host's key
	cgRev              // the key of what comes back
)

const (
	cgSlotRevBit  = uint32(1) << 31
	cgSlotIdxMask = cgSlotRevBit - 1
)

// cgIndexShards matches the session store's existing shard count: 256 shards
// over up to 48 workers has measured fine (93.5 Mpps through the NAT-4 store),
// and keeping the number familiar keeps the two stores comparable.
const cgIndexShards = natStoreShards

// cgIndexShard is one shard of the open-addressing table. Slots are allocated
// once, at construction: this table never rehashes, because rehashing a
// multi-million-entry table under traffic is not a thing that can be made to
// work.
type cgIndexShard struct {
	mu    sync.RWMutex
	slots []cgSlot
	mask  uint32
	used  int
	_     [24]byte // keep shards off each other's cache lines
}

type cgIndex struct {
	shards [cgIndexShards]cgIndexShard
}

// newCGIndex sizes the table for capacity sessions at a 0.5 load factor, split
// across the shards. Each session occupies two entries (forward and reverse),
// so the table holds 4x capacity slots. Load factor 0.5 keeps the expected
// probe count near 1.5, which is what makes a DRAM-resident lookup affordable.
func newCGIndex(capacity uint32) *cgIndex {
	perShard := uint32(64)
	want := uint64(capacity) * 4 / cgIndexShards
	for uint64(perShard) < want {
		perShard <<= 1
	}
	ix := &cgIndex{}
	for i := range ix.shards {
		sh := &ix.shards[i]
		sh.slots = make([]cgSlot, perShard)
		sh.mask = perShard - 1
		// Plain writes, because nobody else has the index yet: the workers get the
		// store in a command of their mailbox or before they start. Atomic ones would
		// cost the race detector a record per slot, more than 2 GB for a store of the
		// default size.
		for j := range sh.slots {
			sh.slots[j].word = uint64(cgNil) << 32
		}
	}
	return ix
}

// cgKey is a lookup key in packed form.
type cgKey struct {
	a1, a2 uint32
	ports  uint32
	aux    uint32
}

func cgMakeKey(proto uint8, srcA, dstA uint32, srcP, dstP uint16, vrf uint32) cgKey {
	return cgKey{
		a1:    srcA,
		a2:    dstA,
		ports: uint32(srcP)<<16 | uint32(dstP),
		aux:   uint32(proto)<<24 | (vrf & 0x00ffffff),
	}
}

// hash is FNV-1a over the packed key — the same mixing the existing store
// uses, over four words instead of six fields.
func (k cgKey) hash() uint32 {
	h := uint32(2166136261)
	h = (h ^ k.a1) * 16777619
	h = (h ^ k.a2) * 16777619
	h = (h ^ k.ports) * 16777619
	h = (h ^ k.aux) * 16777619
	// Final avalanche: FNV's low bits are weak, and the shard picks its slot
	// from the low bits after the shard selection takes the high ones.
	h ^= h >> 16
	return h
}

func (ix *cgIndex) shardFor(h uint32) *cgIndexShard {
	return &ix.shards[(h>>24)&(cgIndexShards-1)]
}

// keyOf rebuilds the key a session is indexed under, in the given direction.
// This is the confirmation step for a hash match, and the way removal derives
// its keys from the session record alone.
//
//	forward: (proto, inAddr, inPort, remAddr, remPort, vrf)
//	reverse: (proto, remAddr, remPort, extAddr, extPort, 0)
//
// The reverse key is unscoped because an external addr:port is globally unique
// (the allocator guarantees it) and a return packet cannot know the origin VRF.
func (se *cgSession) keyOf(dir cgDir) cgKey { return se.keyWith(cgProtoOf(se.state.Load()), dir) }

// keyWith is keyOf for a session that has no state yet.
func (se *cgSession) keyWith(proto uint8, dir cgDir) cgKey {
	if dir != cgFwd {
		return cgMakeKey(proto, se.remAddr, se.extAddr, se.remPort, se.extPort, 0)
	}
	return cgMakeKey(proto, se.inAddr, se.remAddr, se.inPort, se.remPort, se.vrf)
}

// probe is the open-addressing search. A slot matches when its stored hash and
// direction match AND the session it points at has this key in this direction: the
// second check costs the load the caller was about to make anyway. Caller holds at least
// the shard read lock.
//
// The direction matters because one session's outbound key can be another's return key: a
// host has sent to an external address and port before another host got it. Both entries
// are in the index then.
func (st *cgStore) probe(sh *cgIndexShard, k cgKey, h uint32, dir cgDir) (uint32, bool) {
	bit := cgSlotDir(dir)
	i := h & sh.mask
	for {
		hash, sess := sh.slots[i].load()
		if sess == cgNil {
			return 0, false // an empty slot ends the probe sequence
		}
		if hash == h && sess&cgSlotRevBit == bit {
			if idx := sess & cgSlotIdxMask; st.sessions.at(idx).keyOf(dir) == k {
				return idx, true
			}
		}
		i = (i + 1) & sh.mask
	}
}

func cgSlotDir(dir cgDir) uint32 {
	if dir != cgFwd {
		return cgSlotRevBit
	}
	return 0
}

// place finds the slot for a new entry, and returns it with what it holds. That is the
// slot that has this key in this direction, or else an empty one: the first on the way,
// or with skip 1 the second, if another new entry takes the first. (Both entries of a
// session can be in one shard, and their searches can end at the same empty slot: then the
// forward one has it, and the reverse one has the next.) At least one slot of a
// shard is empty (publish). If it is the only one, skip 1 returns it as well, and publish
// finds that there is no room. The caller holds the shard's write lock.
func (st *cgStore) place(sh *cgIndexShard, k cgKey, h uint32, dir cgDir, skip int) (*cgSlot, uint32) {
	bit := cgSlotDir(dir)
	for i := h & sh.mask; ; i = (i + 1) & sh.mask {
		slot := &sh.slots[i]
		hash, sess := slot.load()
		if sess == cgNil {
			if skip--; skip < 0 {
				return slot, cgNil
			}
			continue
		}
		if hash == h && sess&cgSlotRevBit == bit && st.sessions.at(sess&cgSlotIdxMask).keyOf(dir) == k {
			return slot, sess
		}
	}
}

// cgPublished is what became of a new session.
type cgPublished uint8

const (
	cgSessNew     cgPublished = iota
	cgSessTwin                // another worker has made a session of this conversation
	cgSessTaken               // another conversation's session has one of the keys
	cgSessFull                // no record or no slot is left, of the session or of what it needs
	cgSessCollide             // another host has the address for a protocol without ports
	cgSessNoPort              // no port was found: the address, the pool or the subscriber's own blocks are full
	cgSessNoRoom              // no room was found for a port block
	cgSessRetry               // the socket's mapping is about to go, or the subscriber's block has just changed: usually over a moment later
	cgSessRefused             // nothing was made for another reason: a limit, or an address of a deterministic pool
)

// publish puts a session in the index, with both entries, and in the wheel, or does
// nothing. Both shards are locked meanwhile, so nobody finds a session that then does
// not come to be. Only here and in Verify are several of these locks held at once;
// they are taken in ascending order.
//
// An entry belongs to the session it names. Only one whose session a sweeper has
// claimed is replaced. The sweeper removes what is its own (remove).
//
// The session gets its state here, so its record has none if it is not published.
func (st *cgStore) publish(idx, state, nowSec uint32) cgPublished {
	se := st.sessions.at(idx)
	fk, rk := se.keyWith(cgProtoOf(state), cgFwd), se.keyWith(cgProtoOf(state), cgRev)
	fh, rh := fk.hash(), rk.hash()
	fsh, rsh := st.index.shardFor(fh), st.index.shardFor(rh)
	one, two := fsh, rsh
	if rh>>24 < fh>>24 {
		one, two = rsh, fsh
	}
	one.mu.Lock()
	defer one.mu.Unlock()
	if two != one {
		two.mu.Lock()
		defer two.mu.Unlock()
	}

	fslot, fsess := st.place(fsh, fk, fh, cgFwd, 0)
	rslot, rsess := st.place(rsh, rk, rh, cgRev, 0)
	if rslot == fslot { // both want the same empty one
		rslot, rsess = st.place(rsh, rk, rh, cgRev, 1)
	}
	flive, rlive := st.live(fsess), st.live(rsess)
	if flive || rlive {
		// A forward entry is the bare number of the session; the reverse bit is masked off.
		if flive && rlive && fsess == rsess&cgSlotIdxMask && st.sessions.at(fsess).mapIdx == se.mapIdx {
			return cgSessTwin
		}
		return cgSessTaken
	}
	// An entry that is replaced needs no room.
	fnew, rnew := 0, 0
	if fsess == cgNil {
		fnew = 1
	}
	if rsess == cgNil {
		rnew = 1
	}
	if fsh == rsh {
		fnew, rnew = fnew+rnew, 0
	}
	if fsh.used+fnew > len(fsh.slots)-1 || rsh.used+rnew > len(rsh.slots)-1 {
		return cgSessFull
	}
	fsh.used += fnew
	rsh.used += rnew
	se.state.Store(state)
	fslot.store(fh, idx)
	rslot.store(rh, idx|cgSlotRevBit)
	st.wheelLinkLocked(fh>>24, cgFileSlot(nowSec, st.timeouts.forState(state), nowSec, cgNil, fh>>24, st.sched.cursor.Load()), idx)
	st.wheels[fh>>24].createsDone++ // all that the creation reserved is the session's now
	st.created.Add(1)
	st.countProto(cgProtoOf(state), +1)
	return cgSessNew
}

// live reports whether a slot holds a session that no sweeper has claimed.
func (st *cgStore) live(sess uint32) bool {
	return sess != cgNil && st.sessions.at(sess&cgSlotIdxMask).state.Load()&cgStateDying == 0
}

// remove takes out the entry that names session idx in this direction under the hash
// h, and no other one: the same key may be another session's by now. See sessSlab.free
// for why the number is enough.
func (st *cgStore) remove(h, idx uint32, dir cgDir) bool {
	sh := st.index.shardFor(h)
	sh.mu.Lock()
	ok := sh.remove(h, idx, dir)
	sh.mu.Unlock()
	return ok
}

// has reports whether there is an entry that names session idx in this direction under the
// hash h. Then the record is that session's for as long as the caller holds the shard's
// lock, a read lock at least.
func (sh *cgIndexShard) has(h, idx uint32, dir cgDir) bool {
	own := idx | cgSlotDir(dir)
	for i := h & sh.mask; ; i = (i + 1) & sh.mask {
		hash, sess := sh.slots[i].load()
		if sess == cgNil || hash == h && sess == own {
			return sess != cgNil
		}
	}
}

// remove closes the gap with backward-shift deletion so probe
// sequences stay intact without tombstones. Tombstones would be simpler, and
// under CGN churn they would accumulate until every lookup degraded into a
// linear scan of the shard. The caller holds the write lock.
func (sh *cgIndexShard) remove(h, idx uint32, dir cgDir) bool {
	own := idx | cgSlotDir(dir)
	i := h & sh.mask
	for {
		hash, sess := sh.slots[i].load()
		if sess == cgNil {
			return false
		}
		if hash == h && sess == own {
			break
		}
		i = (i + 1) & sh.mask
	}
	// Backward-shift: walk forward from the hole, pulling back any entry whose
	// ideal slot is at or before the hole, so no probe sequence is cut.
	hole := i
	for j := (i + 1) & sh.mask; ; j = (j + 1) & sh.mask {
		hash, sess := sh.slots[j].load()
		if sess == cgNil {
			break
		}
		ideal := hash & sh.mask
		if !cyclicBetween(hole, ideal, j) {
			sh.slots[hole].store(hash, sess)
			hole = j
		}
	}
	sh.slots[hole].store(0, cgNil)
	sh.used--
	return true
}

// (cyclicBetween — the backward-shift geometry this store established — now
// lives in flowcore.go, shared with the flow table.)

// stats reports slot occupancy, for `show nat` and capacity planning.
func (ix *cgIndex) stats() (used, capacity int) {
	for i := range ix.shards {
		sh := &ix.shards[i]
		sh.mu.RLock()
		used += sh.used
		capacity += len(sh.slots)
		sh.mu.RUnlock()
	}
	return used, capacity
}
