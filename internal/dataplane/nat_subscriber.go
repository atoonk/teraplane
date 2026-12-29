package dataplane

// Subscribers and their limits (M3, docs/DESIGN-CGNAT.md §5).
//
// A CGN has a unit of accounting above the flow: the subscriber. It is the
// thing that owns ports, the thing an operator attributes traffic to, and the
// thing that must not be able to consume the whole shared resource.
//
// The identity is the inside address within its VRF. That is what a carrier
// actually assigns per subscriber (a CPE address out of 100.64/10), it needs no
// external database to resolve, and it is what an abuse report will name. A
// richer identity — prefix, interface, VLAN, RADIUS attribute — would be a
// different key over the same table, so the structure does not preclude one;
// nothing here assumes an address.
//
// The limits exist because a shared pool with no per-subscriber cap is a pool
// one broken host empties. A machine with a stuck reconnect loop, or a laptop
// with malware scanning the internet, will otherwise take every port on its
// public address and take its neighbours offline with it.

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// cgSubscriber is one accounting unit. Counters are atomic because any worker
// may create a session for this subscriber; the port list is under the
// subscriber's stripe lock.
type cgSubscriber struct {
	// inAddr/vrf are the identity, and they are ATOMIC because a control-plane
	// walk has to read them to pick the stripe lock that protects the record —
	// a bootstrap it cannot do while already holding that lock. A plain read
	// there races the slab recycling the slot.
	inAddr atomic.Uint32
	vrf    atomic.Uint32

	sessions atomic.Int32 // live sessions
	ports    atomic.Int32 // live mappings, each of which holds one external port
	// pairAddr is the external address this subscriber was paired with, so all
	// of its traffic leaves from one identity (RFC 4787 REQ-2). Recorded rather
	// than recomputed: a pool edit must not silently re-identify a subscriber
	// mid-session.
	//
	// Atomic because two workers can create the subscriber's first two
	// mappings at the same instant — a browser opening several connections at
	// once is exactly that — and they must agree on one address.
	pairAddr atomic.Uint32
	freeNext uint32

	// --- cold: dynamic port-block allocation (nat_block.go) ---
	//
	// Everything below is untouched unless PBA is configured, and it sits after
	// the hot fields so the two stay separated. What that buys is contiguity,
	// not a guarantee: the record is 76 bytes and the slab packs them without
	// padding, so a subscriber straddles a cache-line boundary depending on its
	// index. Keeping the fields a session create touches (sessions, ports,
	// inAddr, vrf, pairAddr) in the first 24 bytes means they are on ONE line
	// wherever the record lands, which is the property that actually holds.
	nblocks atomic.Int32  // blocks currently held
	blkAddr atomic.Uint32 // external address the blocks are on
	blkIdle atomic.Uint32 // store-seconds since the subscriber drained; 0 = active
	// blkLock guards `blocks`. A CAS lock rather than a sync.Mutex because a
	// subscriber record is zeroed by value when its slab slot is recycled, and
	// it is only ever taken to allocate or release a block — a few times per
	// subscriber per day, never on the per-packet path.
	blkLock atomic.Uint32
	blocks  [cgMaxSubBlocks]cgPortBlock
	// lastRefusal is the store-second of this subscriber's most recent refusal
	// event, so a subscriber sitting at its limit reports once a second rather
	// than once per packet. Without it a subscriber that reaches its own quota
	// — trivial and self-inflicted — emits one event per new-flow PACKET, fills
	// its buffer shard in microseconds, and every event hashing to that shard
	// is dropped for the rest of the drain interval. That includes the port-block
	// records of every OTHER subscriber in the shard, which is a log-suppression
	// attack against the whole feature.
	lastRefusal atomic.Uint32
}

// refusalDue reports whether this subscriber may emit a refusal event now, and
// claims the slot if so. One per subscriber per second: enough to see that a
// subscriber is being refused, not enough to drown anyone else's records.
func (s *cgSubscriber) refusalDue(nowSec uint32) bool {
	last := s.lastRefusal.Load()
	if last == nowSec {
		return false
	}
	return s.lastRefusal.CompareAndSwap(last, nowSec)
}

// blkAcquire/blkRelease guard the subscriber's block array. Uncontended in
// practice: the only contenders are two workers creating this one subscriber's
// mappings at the same instant, and the critical section is a handful of
// bitmap words.
func (s *cgSubscriber) blkAcquire() {
	for !s.blkLock.CompareAndSwap(0, 1) {
		runtime.Gosched()
	}
}

func (s *cgSubscriber) blkRelease() { s.blkLock.Store(0) }

// cgLimits are the per-subscriber caps. Zero means unlimited, which is what
// plain masquerade uses — it has no subscriber concept and should not acquire
// one just because the engine underneath grew one.
type cgLimits struct {
	maxSessions atomic.Int32
	maxPorts    atomic.Int32
}

// Defaults, applied when a cgnat rule does not override them.
//
// 8192 sessions is generous for a household (a busy one peaks in the low
// thousands) and still bounds one subscriber to a fraction of a percent of a
// 5M table. 512 ports mirrors the block size every other carrier NAT defaults
// to, and under endpoint-independent mapping a port is an inside SOCKET rather
// than a connection, so 512 is a lot more headroom than it sounds.
const (
	cgDefaultSubSessions = 8192
	cgDefaultSubPorts    = 512
)

// subSlab is the subscriber arena — same chunked, pointer-free shape as the
// session and mapping slabs.
type subSlab struct {
	mu     sync.Mutex
	chunks []atomic.Pointer[[cgChunkSize]cgSubscriber]
	next   uint32
	limit  uint32

	freeMu   sync.Mutex
	freeHead uint32
	freeN    uint32
}

func newSubSlab(limit uint32) *subSlab {
	return &subSlab{
		chunks:   make([]atomic.Pointer[[cgChunkSize]cgSubscriber], (limit+cgChunkMask)>>cgChunkBits),
		limit:    limit,
		freeHead: cgNil,
	}
}

func (s *subSlab) at(idx uint32) *cgSubscriber {
	return &s.chunks[idx>>cgChunkBits].Load()[idx&cgChunkMask]
}

func (s *subSlab) alloc() uint32 {
	s.freeMu.Lock()
	if h := s.freeHead; h != cgNil {
		s.freeHead = s.at(h).freeNext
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
		s.chunks[ci].Store(new([cgChunkSize]cgSubscriber))
	}
	s.next++
	return idx
}

// free returns a slot to the arena.
//
// Fields are cleared individually, atomics through their stores, rather than by
// assigning a zero struct. A whole-struct assignment writes every atomic
// non-atomically — including the block lock word, which a concurrent holder
// would then see silently released — and races any reader that has to touch the
// record before it can take a lock.
//
// The caller holds the subscriber's stripe lock, so the identity is cleared
// LAST: a walk that has already read it is by then blocked on that lock.
func (s *subSlab) free(idx uint32) {
	sub := s.at(idx)
	sub.sessions.Store(0)
	sub.ports.Store(0)
	sub.pairAddr.Store(0)
	sub.nblocks.Store(0)
	sub.blkAddr.Store(0)
	sub.blkIdle.Store(0)
	sub.lastRefusal.Store(0)
	for i := range sub.blocks {
		sub.blocks[i] = cgPortBlock{}
	}
	sub.blkLock.Store(0)
	sub.inAddr.Store(0)
	sub.vrf.Store(0)

	s.freeMu.Lock()
	sub.freeNext = s.freeHead
	s.freeHead = idx
	s.freeN++
	s.freeMu.Unlock()
}

// watermark is the high-water index of the slab. Every index below it has a
// backing chunk, so a scan can visit them all without a nil test — which is
// what the block sweep relies on.
func (s *subSlab) watermark() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next
}

// live reports how many indices are handed out (see sessSlab.live).
func (s *subSlab) live() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.freeMu.Lock()
	defer s.freeMu.Unlock()
	return int(s.next - s.freeN)
}

// blkIdleAge turns a hold-down stamp into an age against the same clock that
// wrote it. Zero means "not idle"; a stamp in the future (a clock step) reads
// as zero rather than as an enormous age.
func blkIdleAge(nowRel, stamp uint32) int {
	if stamp == 0 || nowRel < stamp {
		return 0
	}
	return int(nowRel - stamp)
}

// subKey identifies a subscriber: inside address within its VRF.
func subKey(inAddr, vrf uint32) cgKey { return cgMakeKey(0, inAddr, 0, 0, 0, vrf) }

// cgSubLock is one stripe of the subscriber lock, and the number of session reservations
// made under it (see booksBegun).
type cgSubLock struct {
	sync.Mutex
	begun uint64
}

// subscriberAcquire finds or creates the subscriber for an inside address and
// reserves one session against its quota in the same step. ok is false when
// the subscriber, which is then returned, is at its session limit, or, with no
// subscriber, when the table is genuinely out of room. Each is counted.
//
// The reservation is what makes the record safe to free. A subscriber whose
// session count has reached zero has nothing referring to it, so reclaim can
// hand the slot back; without a reservation there is a window between "found
// the record" and "counted a session on it" in which the last session could go
// away and the slot be handed to a different subscriber.
//
// With ok, a piece of bookkeeping has begun (booksBegun), and the caller has to see that it
// is counted as done, once, however it goes on: publish does it for a new session, giveUp
// for a creation that comes to nothing, and whoever keeps the reservation without a
// session adds one to bookDone.
//
// Doing admission in the same locked step also makes it exact. Checking the
// limit and then incrementing let two workers at limit-1 both pass the check
// and both increment, which is precisely the moment a browser opening several
// connections at once produces.
func (st *cgStore) subscriberAcquire(inAddr, vrf, nowSec uint32) (uint32, *cgSubscriber, bool) {
	lk := &st.subLocks[mix32(inAddr)&(cgMapLockShards-1)]
	lk.Lock()
	defer lk.Unlock()

	k := subKey(inAddr, vrf)
	idx, ok := st.subLookup(k)
	if !ok {
		idx = st.subs.alloc()
		if idx == cgNil {
			st.full.Add(1)
			return cgNil, nil, false
		}
		sub := st.subs.at(idx)
		sub.inAddr.Store(inAddr)
		sub.vrf.Store(vrf)
		sub.freeNext = cgNil
		if !st.subInsert(k, idx) {
			st.subs.free(idx)
			st.full.Add(1)
			return cgNil, nil, false
		}
	}
	sub := st.subs.at(idx)
	// A subscriber that was just created holds no sessions, so it cannot be
	// over a (positive) limit — there is no half-created record to unwind here.
	if max := st.limits.maxSessions.Load(); max > 0 && sub.sessions.Load() >= max {
		st.subSessionLimit.Add(1)
		st.notifyQuota(sub, uint32(max), nowSec)
		return cgNil, sub, false
	}
	lk.begun++ // before the reservation can be seen
	sub.sessions.Add(1)
	return idx, sub, true
}

// subscriberRelease drops one session's reservation, and frees the record when
// the subscriber holds neither sessions nor ports.
//
// Without this the table only ever grew: a residential CGN sees far more
// subscribers over a week than are ever online at once, and an unbounded
// subscriber table eventually exhausts its slab — at which point new sessions
// are refused for a resource that is almost entirely idle records.
//
// The caller must have settled the subscriber's ports first, so a record with
// no sessions left really is finished with.
func (st *cgStore) subscriberRelease(idx uint32) {
	if idx == cgNil {
		return
	}
	sub := st.subs.at(idx)
	inAddr, vrf := sub.inAddr.Load(), sub.vrf.Load()
	if sub.sessions.Add(-1) > 0 {
		return
	}
	lk := &st.subLocks[mix32(inAddr)&(cgMapLockShards-1)]
	lk.Lock()
	defer lk.Unlock()
	st.subscriberFreeIfIdle(idx, inAddr, vrf)
}

// subscriberFreeIfIdle frees a subscriber record that holds no sessions, no
// ports and no blocks. The caller holds the subscriber's lock stripe.
func (st *cgStore) subscriberFreeIfIdle(idx, inAddr, vrf uint32) {
	sub := st.subs.at(idx)
	// Re-read under the lock: another worker may have acquired this subscriber
	// (a new flow from a host whose last session just aged out) between the
	// decrement and here, and its reservation is what says "still in use".
	if sub.sessions.Load() > 0 || sub.ports.Load() > 0 {
		return
	}
	// A subscriber still holding port blocks is not finished with, even at zero
	// sessions: the blocks are under hold-down so that a household draining and
	// coming back does not churn its assignment (and, once logging is on, does
	// not emit a release/allocate pair for no change in who owns what). The
	// block sweep reaps the record when the hold-down expires — see
	// reapSubscriber.
	if sub.nblocks.Load() != 0 {
		return
	}
	if sub.inAddr.Load() != inAddr || sub.vrf.Load() != vrf {
		return // already freed and re-issued; not ours to free
	}
	st.subRemove(subKey(inAddr, vrf))
	st.subs.free(idx)
}

// subscriberPortGone takes one port off a subscriber's count for a mapping
// that was freed by a caller holding no session on that subscriber: an inbound
// session refused at admission, whose looked-up reference turned out to be the
// mapping's last. The record is found by key under its lock stripe; it cannot
// have been freed and reissued, because the port counted here is what kept it.
func (st *cgStore) subscriberPortGone(inAddr, vrf uint32) {
	lk := &st.subLocks[mix32(inAddr)&(cgMapLockShards-1)]
	lk.Lock()
	defer lk.Unlock()
	idx, ok := st.subLookup(subKey(inAddr, vrf))
	if !ok {
		return
	}
	st.subs.at(idx).ports.Add(-1)
	st.subscriberFreeIfIdle(idx, inAddr, vrf)
}

// reapSubscriber frees a subscriber record that the block sweep has just taken
// the last block from. subscriberRelease already declined to free it (it held
// blocks at the time), and nothing else will call again — its sessions are long
// gone — so without this the record would linger for the life of the process.
func (st *cgStore) reapSubscriber(idx uint32) {
	sub := st.subs.at(idx)
	inAddr, vrf := sub.inAddr.Load(), sub.vrf.Load()
	if inAddr == 0 && vrf == 0 {
		return
	}
	lk := &st.subLocks[mix32(inAddr)&(cgMapLockShards-1)]
	lk.Lock()
	defer lk.Unlock()
	if sub.sessions.Load() > 0 || sub.ports.Load() > 0 || sub.nblocks.Load() != 0 {
		return // came back to life while we were taking the lock
	}
	if sub.inAddr.Load() != inAddr || sub.vrf.Load() != vrf {
		return
	}
	st.subRemove(subKey(inAddr, vrf))
	st.subs.free(idx)
}

func (st *cgStore) subLookup(k cgKey) (uint32, bool) {
	h := k.hash()
	sh := st.subIndex.shardFor(h)
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	i := h & sh.mask
	for {
		s := &sh.slots[i]
		if s.idx == cgNil {
			return 0, false
		}
		if s.hash == h {
			sub := st.subs.at(s.idx)
			if subKey(sub.inAddr.Load(), sub.vrf.Load()) == k {
				return s.idx, true
			}
		}
		i = (i + 1) & sh.mask
	}
}

func (st *cgStore) subInsert(k cgKey, idx uint32) bool {
	h := k.hash()
	sh := st.subIndex.shardFor(h)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.used >= len(sh.slots)-1 {
		return false
	}
	i := h & sh.mask
	for {
		s := &sh.slots[i]
		if s.idx == cgNil {
			s.hash, s.idx = h, idx
			sh.used++
			return true
		}
		i = (i + 1) & sh.mask
	}
}

// subRemove deletes a subscriber's index entry. It goes by the key, which is enough here:
// a subscriber is made and freed under the lock of its address (subLocks), so there are
// never two with one key. The deletion is the backward-shift one the open-addressing
// tables use: an unconditional hole would cut the probe chain of every key that hashed
// past it.
func (st *cgStore) subRemove(k cgKey) bool {
	h := k.hash()
	sh := st.subIndex.shardFor(h)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	i := h & sh.mask
	for {
		s := &sh.slots[i]
		if s.idx == cgNil {
			return false
		}
		if s.hash == h {
			sub := st.subs.at(s.idx)
			if subKey(sub.inAddr.Load(), sub.vrf.Load()) == k {
				break
			}
		}
		i = (i + 1) & sh.mask
	}
	hole := i
	for j := (i + 1) & sh.mask; ; j = (j + 1) & sh.mask {
		s := &sh.slots[j]
		if s.idx == cgNil {
			break
		}
		if !cyclicBetween(hole, s.hash&sh.mask, j) {
			sh.slots[hole] = *s
			hole = j
		}
	}
	sh.slots[hole].idx = cgNil
	sh.used--
	return true
}

// reservePort atomically claims one port against the subscriber's quota, or
// refuses. Like subscriberAcquire for sessions, the check and the increment are
// one step (a CAS loop), so two workers opening a subscriber's last two ports at
// once cannot both pass a limit-1 check and both increment — the port quota is
// exact, not merely approximate, which is what a fairness limit has to be. The
// caller releases with sub.ports.Add(-1) on any later failure, or if the mapping
// it was reserving for turned out to already exist.
func (st *cgStore) reservePort(sub *cgSubscriber, nowSec uint32) bool {
	if sub == nil {
		return true
	}
	max := st.limits.maxPorts.Load()
	for {
		cur := sub.ports.Load()
		if max > 0 && cur >= max {
			st.subPortLimit.Add(1)
			st.notifyQuota(sub, uint32(max), nowSec)
			return false
		}
		if sub.ports.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// SetLimits sets the per-subscriber caps (0 = unlimited).
func (st *cgStore) SetLimits(maxSessions, maxPorts int32) {
	st.limits.maxSessions.Store(maxSessions)
	st.limits.maxPorts.Store(maxPorts)
}

// SubscriberInfo is one subscriber, for `show nat subscribers`.
type SubscriberInfo struct {
	Address  uint32
	VRF      uint32
	Sessions int
	Ports    int
	PairAddr uint32
	// Blocks and BlkIdle answer the one question `show nat` could not: WHICH
	// subscriber is holding grid slots. A pressure run ended with sessions,
	// mappings and ports all at zero and four slots still held, and there was
	// no way to name the holder from outside the process -- the aggregate says
	// capacity is gone and nothing says who has it. Blocks is the count of port
	// blocks held; BlkIdleSecs is how long the hold-down has been running, or 0
	// if the subscriber is not idle. An AGE, not a timestamp: blkIdle is
	// stamped from the store's own relative clock, so a caller subtracting it
	// from the wall epoch gets a number in the billions -- which is exactly
	// what the first version of this reported off the rig.
	Blocks      int
	BlkIdleSecs int
}

// Subscribers lists subscribers, busiest first, bounded by limit.
// SubscriberCount is the live subscriber total, in O(1).
//
// Subscribers(limit) also returns this number, but to get it it walks the whole
// slab, materialises a SubscriberInfo for every subscriber, sorts all of them,
// and then discards all but `limit`. At 160k subscribers that is seconds of work
// ten times a minute for a soak that wants one integer -- it made the observer
// blind to subscriber growth on 68 of 73 samples. The slab already tracks its
// own live count, so nothing new has to be maintained and there is nothing to
// drift: this reads the same authority the detailed command counts by hand.
func (h *CGStoreHandle) SubscriberCount() int {
	if h == nil || h.st == nil {
		return 0
	}
	return h.st.subs.live()
}

func (h *CGStoreHandle) Subscribers(limit int) ([]SubscriberInfo, int) {
	st := h.st
	var out []SubscriberInfo
	total := 0
	nowRel := st.nowSec(time.Now().UnixNano())
	st.eachSubscriber(func(_ uint32, sub *cgSubscriber) bool {
		total++
		out = append(out, SubscriberInfo{
			Address: sub.inAddr.Load(), VRF: sub.vrf.Load(),
			Sessions: int(sub.sessions.Load()), Ports: int(sub.ports.Load()),
			PairAddr:    sub.pairAddr.Load(),
			Blocks:      int(sub.nblocks.Load()),
			BlkIdleSecs: blkIdleAge(nowRel, sub.blkIdle.Load()),
		})
		return true
	})
	// Busiest first: the interesting subscriber is the one consuming the most.
	sortSubscribers(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, total
}

// Subscriber returns one subscriber by inside address.
func (h *CGStoreHandle) Subscriber(inAddr uint32) (SubscriberInfo, bool) {
	var found SubscriberInfo
	ok := false
	h.st.eachSubscriber(func(_ uint32, sub *cgSubscriber) bool {
		if sub.inAddr.Load() == inAddr {
			found = SubscriberInfo{Address: sub.inAddr.Load(), VRF: sub.vrf.Load(),
				Sessions: int(sub.sessions.Load()), Ports: int(sub.ports.Load()),
				PairAddr:    sub.pairAddr.Load(),
				Blocks:      int(sub.nblocks.Load()),
				BlkIdleSecs: blkIdleAge(h.st.nowSec(time.Now().UnixNano()), sub.blkIdle.Load())}
			ok = true
			return false
		}
		return true
	})
	return found, ok
}

func (st *cgStore) eachSubscriber(fn func(idx uint32, sub *cgSubscriber) bool) {
	st.subs.mu.Lock()
	n := st.subs.next
	st.subs.mu.Unlock()
	for idx := uint32(0); idx < n; idx++ {
		c := st.subs.chunks[idx>>cgChunkBits].Load()
		if c == nil {
			continue
		}
		sub := &c[idx&cgChunkMask]
		if sub.inAddr.Load() == 0 {
			continue // a freed or never-used slot
		}
		if !fn(idx, sub) {
			return
		}
	}
}

func sortSubscribers(s []SubscriberInfo) {
	// Insertion sort: the caller wants a page of the busiest, and the list is
	// short in every case that reaches here.
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j].Sessions > s[j-1].Sessions; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// SetLimits sets the per-subscriber caps on a live store (0 = unlimited).
// Existing sessions are not disturbed: lowering a limit stops new ones rather
// than tearing down what is already established, which is what an operator
// tightening a policy under load expects.
func (h *CGStoreHandle) SetLimits(maxSessions, maxPorts int32) {
	h.st.SetLimits(maxSessions, maxPorts)
}

// Limits reports the per-subscriber caps.
func (h *CGStoreHandle) Limits() (maxSessions, maxPorts int32) {
	return h.st.limits.maxSessions.Load(), h.st.limits.maxPorts.Load()
}

// CGRefusals counts attempts to make a session that were refused, by cause. It does not
// count dropped packets: one whose attempt was refused can go with the session that another
// worker has made of its conversation at the same moment (findMade).
//
// A struct rather than a list of bare uint64 returns: the reasons are counted
// apart precisely because each has a DIFFERENT remedy, and a caller that has to
// get seven same-typed positions in the right order is one edit away from
// reporting pool exhaustion as a subscriber limit.
type CGRefusals struct {
	SessionLimit      uint64 // a subscriber hit max-sessions-per-subscriber
	PortLimit         uint64 // a subscriber hit max-ports-per-subscriber
	PoolExhausted     uint64 // no external port was free
	StoreFull         uint64 // the session table hit nat max-sessions
	PortlessCollision uint64 // two inside hosts, one external, GRE/ESP
	BlockGridFull     uint64 // ports free but no room for another port block
	DetGround         uint64 // the external named is a deterministic pool address
	KeyTaken          uint64 // a session or mapping of another socket had the key: a fault, not a limit
	Transient         uint64 // a mapping or block was changing hands: usually over a moment later
}

// Refusals reports how many session creations were refused, by reason.
func (h *CGStoreHandle) Refusals() CGRefusals {
	return CGRefusals{
		SessionLimit:      h.st.subSessionLimit.Load(),
		PortLimit:         h.st.subPortLimit.Load(),
		PoolExhausted:     h.st.noPort.Load(),
		StoreFull:         h.st.full.Load(),
		PortlessCollision: h.st.collide.Load(),
		BlockGridFull:     h.st.gridFull.Load(),
		DetGround:         h.st.ports.detRefused.Load(),
		KeyTaken:          h.st.taken.Load(),
		Transient:         h.st.transient.Load(),
	}
}

// Exported defaults, so the runner can apply them without duplicating numbers.
const (
	CGDefaultSubSessions = cgDefaultSubSessions
	CGDefaultSubPorts    = cgDefaultSubPorts
)

// SetFiltering chooses endpoint-independent (default) or address-dependent
// filtering on a live store.
func (h *CGStoreHandle) SetFiltering(endpointIndependent bool) {
	h.st.SetFiltering(endpointIndependent)
}
