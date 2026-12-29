package dataplane

// cgStore: the CGNAT session store (M1, docs/DESIGN-CGNAT.md §4).
//
// Same model as the NAT-4 store — one store shared by every worker, two index
// entries per session so a packet in either direction is one probe — with the
// storage replaced by pointer-free slabs, an open-addressing index, and a
// timer wheel. See nat_slab.go for the layout and nat_wheel.go for expiry.
//
// The concurrency invariant that makes reclaim safe, stated once:
//
//	Every datapath mutation of a session happens while the caller still holds
//	the read lock of the shard whose index entry it found. Reclaim removes the
//	forward entry under that shard's WRITE lock, then the reverse entry, and
//	only then frees the slab index.
//
// A reader therefore blocks removal of the entry it is using, and an index can
// never be recycled underneath a reader. The NAT-4 store's sweep collected
// candidates under a read lock and deleted them later without rechecking,
// which could reap a session that went active in between; that race cannot be
// expressed here.

import (
	"sync"
	"sync/atomic"
	"time"
)

// cgDefaultMaxSessions is the session ceiling when config does not set one.
// A million sessions of headroom costs about 88 MB of slab and index, which is
// a reasonable thing to reserve on a box built to do this job.
const cgDefaultMaxSessions = 1 << 20

// cgStore holds every stateful translation.
type cgStore struct {
	sessions *sessSlab
	index    *cgIndex
	wheels   [cgIndexShards]cgWheel
	timeouts cgTimeouts
	sched    wheelSched
	ports    *cgPortSpace

	// Endpoint-independent mapping (nat_eim.go): the external port belongs to
	// the inside socket, not to the conversation, so every remote a socket
	// talks to is seen at the same address and port (RFC 4787 REQ-1).
	mappings *mapSlab
	mapFwd   *cgMapIndex
	mapRev   *cgMapIndex
	mapLocks [cgMapLockShards]sync.Mutex

	// Subscribers (nat_subscriber.go): the accounting unit above the flow, and
	// the limits that stop one of them emptying the shared pool.
	subs     *subSlab
	subIndex *cgMapIndex
	subLocks [cgMapLockShards]cgSubLock
	limits   cgLimits
	// eif enables endpoint-independent filtering: an inbound packet to a live
	// mapping is accepted from any remote, not just ones already talked to
	// (RFC 4787 REQ-8). On by default; the alternative is address-dependent
	// filtering, which is stricter and breaks the same applications EIM fixes.
	eif atomic.Bool

	epoch int64 // wall clock (ns) at construction; lastSeen is relative to it

	// Counters. Written by workers, read by the control plane.
	created atomic.Uint64
	// bookBegun and bookDone are the part of the bookkeeping's two counts that no lock
	// guards; see booksBegun.
	bookBegun, bookDone atomic.Uint64
	expired             atomic.Uint64
	cleared             atomic.Uint64
	full                atomic.Uint64 // create refused: session limit reached
	// gridFull is a refusal that came specifically from the port-BLOCK grid
	// rather than from ports. It is counted apart from noPort because the two
	// have different fixes and different warning signs: ports run out at 100%
	// utilization, the grid runs out with the port count near zero, and an
	// operator sent to look at pool utilization for a grid refusal finds
	// nothing wrong and concludes the report is wrong.
	gridFull atomic.Uint64
	// exhaustAt rate limits exhaustion refusal records by inside address. It is
	// deliberately NOT on the subscriber record: a refused create frees that
	// record, which would reset the limiter on every refused packet. See
	// cgStore.exhaustDue.
	exhaustAt  [cgExhaustSlots]atomic.Uint32
	noPort     atomic.Uint64 // create refused: no external port free
	transient  atomic.Uint64 // create refused, which a moment later is usually over (cgSessRetry)
	expedited  atomic.Uint64
	mapCreated atomic.Uint64
	mapFreed   atomic.Uint64
	eifAccept  atomic.Uint64 // inbound accepted onto an existing mapping
	hairpin    atomic.Uint64
	// Refusals, by reason: "why can this subscriber not get out" is the
	// question these exist to answer.
	subSessionLimit atomic.Uint64
	subPortLimit    atomic.Uint64
	pcpPinned       atomic.Int64 // mappings held by a PCP lease (nat_pcp.go)
	// collide counts flows refused because their return packets could not be told
	// from another inside host's: GRE and ESP have no port, so a second host would
	// have shared a first's (proto, extAddr) reverse key.
	collide atomic.Uint64
	// taken counts sessions refused because a live session of another mapping has one
	// of their keys, or another mapping the external port that the new one was given. A
	// mapping has its external port alone, so this should stay zero.
	taken atomic.Uint64

	// byProto is a live gauge per protocol class, kept incrementally so
	// `show nat` and /metrics never walk the table.
	tcpN, udpN, icmpN, otherN atomic.Int64

	// Dynamic port-block allocation (nat_block.go). blocks is the configured
	// policy; blkLive is a gauge, blkFreed a total, and blkCursor is the
	// rotating position of the hold-down sweep.
	blocks    cgBlockPolicy
	blkLive   atomic.Int64
	blkFreed  atomic.Uint64
	blkCursor atomic.Uint32
	// interimCursor is the rotating position of the control-plane re-log walk,
	// separate from blkCursor so the two do not steal each other's progress.
	interimCursor atomic.Uint32

	// logSink is the attribution-event seam (nat_log.go). Nil unless logging is
	// configured, which is one pointer load on the paths that report. logBuf is
	// the same object typed for the control plane's drain.
	logSink logSinkHolder
	logBuf  atomic.Pointer[natLogBuffer]

	mu sync.Mutex // guards store-wide reconfiguration (not the datapath)
}

func newCGStore(maxSessions uint32, ports *cgPortSpace) *cgStore {
	if maxSessions == 0 {
		maxSessions = cgDefaultMaxSessions
	}
	// Mappings are bounded by inside sockets rather than conversations, so
	// they need far fewer slots than sessions — but a pathological workload
	// (every connection from a fresh source port) makes them 1:1, so size for
	// that rather than discovering the cap under load.
	st := &cgStore{
		sessions: newSessSlab(maxSessions),
		index:    newCGIndex(maxSessions),
		mappings: newMapSlab(maxSessions),
		mapFwd:   newCGMapIndex(maxSessions),
		mapRev:   newCGMapIndex(maxSessions),
		subs:     newSubSlab(maxSessions),
		// Sized for the whole table, not a fraction of it. Every live
		// subscriber holds at least one live session, so this bound can never
		// be the one that bites — and the alternative was a table that started
		// refusing sessions once the box had more subscribers than a guessed
		// ratio allowed, on a resource sized in the millions.
		subIndex: newCGMapIndex(maxSessions),
		ports:    ports,
		epoch:    time.Now().UnixNano(),
	}
	st.eif.Store(true)
	st.timeouts.setDefaults()
	for i := range st.wheels {
		st.wheels[i].init()
	}
	st.sched.epoch = st.epoch
	return st
}

// testHookMapRace and testHookSessRace are test-only seams, nil in production. See their
// call sites.
var testHookMapRace, testHookSessRace func()

// nowSec converts a batch clock (wall nanoseconds, read once per frame) to the
// store's second-resolution relative time.
func (st *cgStore) nowSec(nowNs int64) uint32 {
	d := nowNs - st.epoch
	if d < 0 {
		// A backward wall-clock step past the epoch. Unclamped this converts to
		// ~4.29e9 through the uint32, and the exporter renders it as the year
		// 2160 — a poisoned attribution archive nobody can un-poison. Clamp
		// instead: a bunched-up second is recoverable, a bogus century is not.
		return 0
	}
	return uint32(d / int64(time.Second))
}

// --- lookup and touch -------------------------------------------------------

// find resolves a packet's key and RETURNS WITH THE SHARD READ LOCK HELD. The
// caller must call release() when it has finished with the session.
//
// This is the invariant that makes reclaim safe, and it has to be the lock and
// not a flag. Reclaim frees the slab record — `*se = cgSession{}` — and the
// record is immediately reusable by another flow. A reader that found the
// session, then released the lock, then wrote its counters, can be writing into
// a record that now belongs to somebody else's connection. Holding the read
// lock across the packet's work means reclaim's write lock cannot be taken
// until the reader is done, and once both index entries are gone no new reader
// can find it.
//
// The cost is the lock held for a rewrite and three atomic adds rather than for
// a probe. With 256 shards and per-shard RWMutex that is not measurable next to
// the DRAM miss the probe just paid.
func (st *cgStore) find(k cgKey, dir cgDir) (*cgSession, uint32, *cgIndexShard, bool) {
	h := k.hash()
	sh := st.index.shardFor(h)
	sh.mu.RLock()
	idx, ok := st.probe(sh, k, h, dir)
	if !ok {
		sh.mu.RUnlock()
		return nil, 0, nil, false
	}
	return st.sessions.at(idx), idx, sh, true
}

// release drops the read lock find() returned with.
func release(sh *cgIndexShard) {
	if sh != nil {
		sh.mu.RUnlock()
	}
}

// touch records activity. This is the entire per-packet write cost of the
// store: two atomic adds and one atomic store, no lock, no wheel movement.
func (se *cgSession) touch(nowSec uint32, length uint64) {
	se.lastSeen.Store(nowSec)
	se.pkts.Add(1)
	se.bytes.Add(length)
}

// --- creation ---------------------------------------------------------------

// cgCreateReq is what the datapath knows when it decides a flow needs a
// session. Passing a struct keeps the call site readable at seven fields.
type cgCreateReq struct {
	Proto   uint8
	InAddr  uint32
	InPort  uint16
	RemAddr uint32
	RemPort uint16
	VRF     uint32
	RetIf   uint16
	ExtAddr uint32 // 0 = let the port space choose (pool selection)
	// PoolAddr is any address of the rule's pool, for a rule that leaves
	// ExtAddr zero. It names the pool the port space chooses from; zero means
	// the whole space, which is right only for a store with one pool.
	PoolAddr uint32
	NowSec   uint32
	// PreferPort is the external port a NEW mapping should try for, in place
	// of the inside port (port preservation). Zero keeps preservation. Only
	// PCP sets it: a MAP request's suggested external port.
	PreferPort uint16
}

// newSession makes a session for an outbound packet, with an external port if its socket
// has none yet. It returns no session (cgNil) when a limit is reached or no port is
// free, and counts why. It returns none either if another worker was faster with the
// same conversation (cgSessTwin).
func (st *cgStore) newSession(req cgCreateReq) (uint32, mappingSnapshot, cgPublished) {
	// Subscriber accounting and admission. A shared pool with no per-subscriber
	// cap is a pool one broken host empties, so the limits are checked before
	// anything is allocated — the refusal has to be cheaper than the grant.
	subIdx, sub, ok := st.subscriberAcquire(req.InAddr, req.VRF, req.NowSec)
	if !ok {
		if sub == nil {
			return cgNil, mappingSnapshot{}, cgSessFull
		}
		return cgNil, mappingSnapshot{}, cgSessRefused
	}

	// The external port comes from the inside socket's mapping, so every
	// conversation from that socket is seen at the same address and port.
	// A NEW mapping is a new port, so it is what the port limit governs;
	// reusing an existing one is free.
	//
	// The port is RESERVED against the quota before the mapping is made, in one
	// atomic step, so the port limit is exact under concurrency the same way the
	// session limit is. If the mapping then turns out to already exist — another
	// worker created it in the race window, so no new port was actually consumed
	// — the reservation is handed straight back.
	reserved := false
	if _, exists := st.mapLookup(st.mapFwd, mapFwdKey(req.Proto, req.InAddr, req.InPort, req.VRF), cgFwd); !exists {
		if !st.reservePort(sub, req.NowSec) {
			st.giveUp(subIdx)
			return cgNil, mappingSnapshot{}, cgSessRefused
		}
		reserved = true
	}
	// The window between the pre-check above and the lookup inside mappingFor is
	// where a concurrent release turns "existing mapping, no reservation needed"
	// into "new mapping, nobody reserved". It is a few instructions wide and was
	// hit once in 237,324 grid slots on the rig, so a test that waits for it to
	// happen by chance is a test that passes by luck. This seam lets one open it
	// on purpose; it is nil in every build that is not running that test.
	if testHookMapRace != nil {
		testHookMapRace()
	}
	want := req
	want.ExtAddr = st.pairedAddr(sub, req.ExtAddr)
	mapIdx, created, why := st.mappingFor(want, sub)
	if mapIdx == cgNil {
		if reserved && sub != nil {
			sub.ports.Add(-1)
		}
		st.giveUp(subIdx)
		return cgNil, mappingSnapshot{}, why
	}
	if reserved && !created && sub != nil {
		sub.ports.Add(-1) // raced: the mapping already existed, our reservation is spare
	}
	if !reserved && created && sub != nil {
		// The MIRROR of the case above, and the one that was missing.
		//
		// The pre-check found an existing mapping, so no port was reserved. But
		// that mapping was freed before mappingFor looked, and mappingFor made a
		// NEW one — which owns a port that nothing has accounted for. Every
		// mapping's port is handed back on release (`releaseMapping(...) &&
		// sub != nil` -> ports.Add(-1)), so an unaccounted mapping means one
		// decrement with no matching increment, and the subscriber's port count
		// goes NEGATIVE.
		//
		// Negative is not merely untidy, it is permanent. sweepBlocks treats
		// `ports > 0` as "still working", so -1 falls through and the subscriber
		// is stamped idle; releaseIdleBlocks treats `ports != 0` as "not idle",
		// so -1 refuses the release. The two guards disagree about what -1 means
		// and the subscriber is stranded between them, holding its port block
		// forever — and subscriberRelease will not free the record while it
		// holds blocks, so the record leaks too. That is exactly what the
		// pressure run's clear case left behind: one subscriber, one block, two
		// grid slots, sessions 0, ports -1, still there after 180 seconds.
		//
		// Accounted here rather than reserved: the mapping already exists, so
		// refusing is not available and the port is genuinely held. In this rare
		// race the subscriber can sit one port above its quota until that
		// mapping closes, which is the right trade against leaking a block for
		// the lifetime of the process.
		sub.ports.Add(1)
	}
	if created && sub != nil {
		// First mapping wins the pairing. CompareAndSwap rather than a check
		// and a store: two workers racing here must end up on one address, not
		// on whichever wrote last.
		sub.pairAddr.CompareAndSwap(0, st.mappings.at(mapIdx).extAddr)
	}
	// The reference is already held: mappingFor takes it atomically with the
	// liveness test (tryRef), or stores it before publishing a new mapping.
	// Incrementing here was the bug -- the lookup and the reference were two
	// steps, so a mapping whose last session went between them was resurrected,
	// freed twice, and its slab index put on the free list twice.
	m := st.mappings.at(mapIdx).snapshot()
	m.retIf = req.RetIf
	idx, got := st.install(mapIdx, subIdx, m, req.RemAddr, req.RemPort, req.NowSec)
	return idx, m, got
}

// install makes a mapping's session with a remote. The caller has reserved a session
// of the subscriber and holds a reference to the mapping. The session takes both over;
// if there is none in the end, they are given back here, and what that means is
// counted, except for a twin: it is no refusal, for the packet has a session.
func (st *cgStore) install(mapIdx, subIdx uint32, m mappingSnapshot, remAddr uint32, remPort uint16, nowSec uint32) (uint32, cgPublished) {
	idx, got := st.sessions.alloc(), cgSessFull
	if idx != cgNil {
		se := st.sessions.at(idx)
		se.inAddr, se.remAddr, se.extAddr, se.vrf = m.inAddr, remAddr, m.extAddr, m.vrf
		se.inPort, se.extPort, se.remPort, se.retIf = m.inPort, m.extPort, remPort, m.retIf
		// The fields are set BEFORE the session is published. It becomes
		// reclaimable the instant it is, and a sweeper that reaches it while subIdx
		// is still unset skips the subscriber's decrement: the count only ever
		// climbs, and the subscriber is eventually locked out by a limit it is not
		// actually using.
		se.mapIdx, se.subIdx = mapIdx, subIdx
		se.wheelNext, se.wheelSlot = cgNil, cgNil // filed nowhere yet
		se.lastSeen.Store(nowSec)
		tcp := uint32(cgTCPNone)
		if m.proto == protoTCP {
			tcp = cgTCPSynSent
		}
		// The state is zero until the session is published.
		state := cgPackState(m.proto, tcp, m.proto == protoTCP || m.proto == protoUDP || m.proto == protoICMP)
		if got = st.publish(idx, state, nowSec); got == cgSessNew {
			return idx, got
		}
		st.sessions.putBack(idx)
	}
	switch got {
	case cgSessFull:
		st.full.Add(1)
	case cgSessTaken:
		st.taken.Add(1)
	}
	// The port goes with the mapping, if this was its last reference. Another worker's
	// session or a PCP lease can still hold it.
	if st.releaseMapping(mapIdx) {
		st.subs.at(subIdx).ports.Add(-1)
	}
	st.giveUp(subIdx)
	return cgNil, got
}

// findMade is the one look for a session after newSession or acceptInbound. The session
// is the one made there or, whatever has kept this worker from it, another worker's of
// the same moment, if that is published by now: nobody waits for one that is not. It can
// also have gone again, and its key can have a new owner. So only a session of the
// mapping m is taken, if the creation got as far as a mapping. If its key was another
// conversation's (cgSessTaken), there is nothing to look for.
//
// A refusal that was counted stays counted if another worker's session is found here:
// CGRefusals is about attempts to make a session, not about packets.
func (st *cgStore) findMade(k cgKey, dir cgDir, m mappingSnapshot, got cgPublished) (*cgSession, uint32, *cgIndexShard, bool) {
	if testHookSessRace != nil {
		testHookSessRace()
	}
	if got == cgSessTaken {
		return nil, 0, nil, false
	}
	se, idx, sh, ok := st.find(k, dir)
	if ok && m != (mappingSnapshot{}) && !m.owns(se) { // m is empty if there was no mapping
		release(sh)
		return nil, 0, nil, false
	}
	return se, idx, sh, ok
}

// owns reports whether a session belongs to the mapping. It does not compare the protocol:
// the caller has found the session by a key that has the mapping's.
func (m *mappingSnapshot) owns(se *cgSession) bool {
	return se.inAddr == m.inAddr && se.vrf == m.vrf && se.inPort == m.inPort &&
		se.extAddr == m.extAddr && se.extPort == m.extPort
}

// Creating a session, reclaiming one, making a PCP lease and ending it are pieces of
// bookkeeping: each takes or gives back references to a mapping and a subscriber, and in
// the middle of it these do not agree with the sessions. Verify has to know whether any is
// in progress, so all are counted when they begin and when they are done. (An inbound
// creation is counted twice, see acceptInbound.) So every way out of one has to count
// it as done, once: after one that does not, Verify never compares its counts again.
//
// The common ones are counted under a lock that they hold anyway: a creation begins in
// subscriberAcquire and is done when its session is published, and a reclaim begins with
// the sweeper's claim. The caller of booksDone and of booksBegun holds all index shard
// locks, or the store is at rest.
func (st *cgStore) booksBegun() uint64 {
	n := st.bookBegun.Load()
	for i := range st.subLocks {
		lk := &st.subLocks[i]
		lk.Lock()
		n += lk.begun
		lk.Unlock()
	}
	for i := range st.wheels {
		n += st.wheels[i].reclaimsBegun
	}
	return n
}

func (st *cgStore) booksDone() uint64 {
	n := st.bookDone.Load()
	for i := range st.wheels {
		n += st.wheels[i].createsDone
	}
	return n
}

// cgBooks is how many pieces of bookkeeping had begun, and how many of them were done.
type cgBooks struct{ begun, done uint64 }

// books reads both counts of a store at work. It holds one lock at a time, for one read, so
// it costs the packets nothing. What is done is read first, so a piece that begins or ends
// meanwhile can look as if it were in progress, but none in progress is missed. Two equal
// answers mean that nothing began or ended between them.
func (st *cgStore) books() cgBooks {
	b := cgBooks{done: st.bookDone.Load()}
	for i := range st.wheels {
		mu := &st.index.shards[i].mu
		mu.RLock()
		b.done += st.wheels[i].createsDone
		mu.RUnlock()
	}
	b.begun = st.bookBegun.Load()
	for i := range st.wheels {
		mu := &st.index.shards[i].mu
		mu.RLock()
		b.begun += st.wheels[i].reclaimsBegun
		mu.RUnlock()
	}
	for i := range st.subLocks {
		lk := &st.subLocks[i]
		lk.Lock()
		b.begun += lk.begun
		lk.Unlock()
	}
	return b
}

// giveUp ends a creation that has made nothing: the subscriber's reservation goes back.
func (st *cgStore) giveUp(subIdx uint32) {
	st.subscriberRelease(subIdx)
	st.bookDone.Add(1)
}

// pairedAddr keeps a subscriber on one external address (RFC 4787 REQ-2). The
// first mapping records the address the port space chose; later ones ask for
// the same one, so a remote sees one identity per subscriber rather than a
// different source address per socket.
func (st *cgStore) pairedAddr(sub *cgSubscriber, want uint32) uint32 {
	if sub == nil {
		return want
	}
	if a := sub.pairAddr.Load(); a != 0 {
		return a
	}
	return want
}

func (st *cgStore) countProto(proto uint8, d int64) {
	switch proto {
	case protoTCP:
		st.tcpN.Add(d)
	case protoUDP:
		st.udpN.Add(d)
	case protoICMP:
		st.icmpN.Add(d)
	default:
		st.otherN.Add(d)
	}
}

// --- expiry -----------------------------------------------------------------

// wheelInsertFromLocked files a session for its deadline counted from base
// (its last use) rather than now; never in the slot the clock is in or behind
// it, where it would wait for the wheel to come round.
func (st *cgStore) wheelInsertFromLocked(shard, idx, base, nowSec uint32) {
	se := st.sessions.at(idx)
	timeout := st.timeouts.forState(se.state.Load())
	if timeout > cgRevisitSec {
		timeout = cgRevisitSec
	}
	slot := (base + timeout) / cgTickSec
	if cur := nowSec / cgTickSec; slot <= cur {
		slot = cur + 1
	}
	st.wheelLinkLocked(shard, slot&cgWheelMask, idx)
}

// wheelInsertLocked files a session in the wheel slot its deadline falls in. The wheel
// lives under the forward key's shard lock.
func (st *cgStore) wheelInsertLocked(shard, idx, nowSec uint32) {
	se := st.sessions.at(idx)
	timeout := st.timeouts.forState(se.state.Load())
	if timeout > cgRevisitSec {
		timeout = cgRevisitSec
	}
	// Never the slot the clock is in. Both cursors walk that slot shard by
	// shard through the tick, and the sweeper re-files a live session from the
	// very slot it is emptying: with a timeout shorter than a tick (`icmp 5`)
	// now+timeout is that slot, the session lands behind the cursor, and it
	// holds its port until the wheel comes round, 8192 seconds later. The next
	// slot is always ahead of both cursors, because neither is past the clock.
	slot := (nowSec + timeout) / cgTickSec
	if slot == nowSec/cgTickSec {
		slot++
	}
	st.wheelLinkLocked(shard, slot&cgWheelMask, idx)
}

// wheelLinkLocked pushes a session onto a slot's chain and records where it
// went. Every path that files a session goes through here, so wheelSlot cannot
// drift out of step with the chains: the recorded slot is what makes unlinking
// possible, and unlinking is what keeps "linked into exactly one chain" true.
func (st *cgStore) wheelLinkLocked(shard, slot, idx uint32) {
	se := st.sessions.at(idx)
	w := &st.wheels[shard]
	se.wheelNext = w.slots[slot]
	se.wheelSlot = slot
	w.slots[slot] = idx
}

// wheelUnlinkLocked removes a session from the slot it is recorded in and
// reports whether it did. The chain is singly linked, so finding the
// predecessor means walking, and the walk is bounded: expedite runs on the
// packet path off a TCP RST or a second FIN, and no packet may pay an unbounded
// cost. Not finding it within the bound is not an error, it just means the
// caller leaves the session where it is; the session stays correctly filed
// either way, which is the property that matters.
const cgUnlinkWalkBudget = 256

func (st *cgStore) wheelUnlinkLocked(shard, idx uint32) bool {
	se := st.sessions.at(idx)
	slot := se.wheelSlot
	if slot >= cgWheelSlots {
		return false // filed nowhere (cgNil), or the record is not trustworthy
	}
	w := &st.wheels[shard]
	if w.slots[slot] == idx {
		w.slots[slot] = se.wheelNext
		se.wheelSlot = cgNil
		se.wheelNext = cgNil
		return true
	}
	prev := w.slots[slot]
	for n := 0; prev != cgNil && n < cgUnlinkWalkBudget; n++ {
		pe := st.sessions.at(prev)
		if pe.wheelNext == idx {
			pe.wheelNext = se.wheelNext
			se.wheelSlot = cgNil
			se.wheelNext = cgNil
			return true
		}
		prev = pe.wheelNext
	}
	return false
}

// sweepBudget does the expiry work owed to the clock, up to a hard budget. It
// is called once per frame by every worker; the scheduler hands each of them a
// disjoint set of slots, so the work is spread rather than repeated.
//
// Returns how many sessions were reclaimed.
func (st *cgStore) sweepBudget(nowSec uint32) int {
	return st.sweepSlots(nowSec, cgSweepSlotBudget)
}

// sweepSlots does the owed expiry work up to `slots` slot visits.
//
// The budget is a parameter because the packet path and the control plane want
// very different ones. A worker gets cgSweepSlotBudget = 2, so per-frame latency
// stays bounded; the control-plane ticker gets far more, because it runs once a
// second and its job is to make sure the work happens at all.
func (st *cgStore) sweepSlots(nowSec uint32, slots uint64) int {
	return st.sweepSlotsN(nowSec, slots, cgSweepSessionBudget)
}

// sweepSlotsN sweeps with an explicit slot AND session budget. The datapath
// passes the small pair so per-frame latency stays bounded; the control-plane
// ticker passes the large pair because it runs once a second and its job is to
// keep expiry up with creation.
func (st *cgStore) sweepSlotsN(nowSec uint32, slots uint64, perSlot uint32) int {
	return st.sweepSlotsFrom(nowSec, slots, perSlot, false)
}

// sweepSlotsFrom sweeps from either schedule. cp selects the control plane's own
// cursor, which the datapath cannot consume — see wheelSched.cpCursor.
func (st *cgStore) sweepSlotsFrom(nowSec uint32, slots uint64, perSlot uint32, cp bool) int {
	var start, n uint64
	if cp {
		start, n = st.sched.claimCP(nowSec, slots)
	} else {
		start, n = st.sched.claim(nowSec, slots)
	}
	if n == 0 {
		return 0
	}
	reclaimed := 0
	for i := uint64(0); i < n; i++ {
		pos := (start + i) % (cgIndexShards * cgWheelSlots)
		// SLOT-major. The cursor advances cgIndexShards/cgTickSec positions a
		// second, so decoding the slot as pos/cgIndexShards advances it exactly
		// one slot per cgTickSec — which is what makes this a timer wheel: at any
		// moment the slot being visited is the one holding the deadlines that
		// have just come due, across every shard at once.
		//
		// Decoded the other way round (shard = pos/cgWheelSlots) the cursor
		// instead walks one shard's whole wheel before moving to the next, so a
		// given position is revisited once per cgWheelSlots*cgTickSec = 8192
		// seconds and expiry latency depends on which shard a session hashed
		// into rather than on its configured timeout. A 300-second UDP session
		// in a high-numbered shard could hold its port for over two hours.
		slot := uint32(pos / cgIndexShards)
		shard := uint32(pos % cgIndexShards)
		reclaimed += st.sweepSlotN(shard, slot, nowSec, perSlot, cgClearSpec{})
	}
	if reclaimed > 0 {
		st.expired.Add(uint64(reclaimed))
	}
	return reclaimed
}

// sweepSlot examines one wheel slot: sessions past their deadline are
// reclaimed, the rest are re-filed. The shard write lock is held throughout,
// which is what makes the reclaim safe against a concurrent reader.
func (st *cgStore) sweepSlot(shard, slot, nowSec uint32) int {
	return st.sweepSlotN(shard, slot, nowSec, cgSweepSessionBudget, cgClearSpec{})
}

// sweepSlotN is sweepSlot with an explicit per-slot session budget.
//
// The budget is a parameter for the same reason the slot budget is: the packet
// path and the control plane want very different ones. A worker must not spend
// an unbounded time in one slot, so it keeps cgSweepSessionBudget. The
// control-plane ticker runs once a second off the packet path and its job is to
// make sure expiry HAPPENS, so it gets a far larger one.
//
// Sizing this from the packet path alone is what produced the failure the soak's
// dry run found: 32 slot visits a second box-wide times 128 sessions a visit is
// 4,096 sessions a second, whatever the offered load. At 28,000 new sessions a
// second the table grew from 1.8M to 6.7M in four minutes and every subscriber
// kept its port block, because none of them ever drained.
func (st *cgStore) sweepSlotN(shard, slot, nowSec, budget uint32, clear cgClearSpec) int {
	sh := &st.index.shards[shard]
	sh.mu.Lock()

	head := st.wheels[shard].slots[slot]
	st.wheels[shard].slots[slot] = cgNil

	// Walk up to the budget. Re-filing a live session rewrites its wheelNext,
	// so `next` has to be read before that happens — the chain behind us is
	// not walkable once we have touched it.
	// A stack array, not a slice literal: sweepSlot runs on every worker on
	// every frame via sweepBudget, and `var dead []uint32` allocates as soon as
	// one session expires — a per-frame heap allocation under steady churn, and
	// 256 of them a tick on the new control-plane path. A packet-path walk is
	// bounded by cgSweepSessionBudget, so it stays in the array; a clear's
	// walk is not, and its dead list moves to the heap (an administrative
	// path).
	var deadBuf [cgSweepSessionBudget]uint32
	dead := deadBuf[:0]
	idx := head
	for visited := uint32(0); idx != cgNil && visited < budget; visited++ {
		se := st.sessions.at(idx)
		next := se.wheelNext
		state := se.state.Load()
		if state&cgStateDying != 0 {
			// Somebody else already claimed this one. It is not ours to doom,
			// re-file or free: drop it out of the chain and move on. Nothing
			// should be able to produce this now that a session is unlinked
			// before it is re-filed, which is exactly why it is worth checking
			// -- a chain that ever does go wrong heals here instead of being
			// walked round and round while the same index is freed each lap.
			idx = next
			continue
		}
		// A worker can touch the session after nowSec was sampled; then
		// lastSeen is ahead of it, and the unsigned difference wraps to some
		// four billion seconds: a session just used would read as expired.
		ls := se.lastSeen.Load()
		doomed := nowSec >= ls && nowSec-ls >= st.timeouts.forState(state)
		if !doomed && clear.takes(se) {
			// An operator clear, killing a live session on demand. It runs
			// through the SAME claim as expiry rather than beside it: the
			// session is marked dying and unlinked from its slot under this
			// shard lock, so exactly one reclaimer can ever own it.
			doomed = true
		}
		if doomed {
			se.state.Or(cgStateDying) // no store: a packet of the other direction may change the state
			se.wheelSlot = cgNil      // claimed and unlinked: filed nowhere now
			dead = append(dead, idx)
		} else {
			if clear.on {
				// A clear visits every slot whenever it runs: re-filed from
				// now, a session it keeps would have its idle deadline moved
				// out by up to a whole timeout (holding its port and its
				// subscriber's quota). From when it was last used instead.
				st.wheelInsertFromLocked(shard, idx, min(ls, nowSec), nowSec)
			} else {
				st.wheelInsertLocked(shard, idx, nowSec) // still alive: re-file
			}
		}
		idx = next
	}
	// Whatever the budget did not reach stays in THIS slot, for the next visitor
	// to the same position.
	//
	// Re-filing it forward was tried and is worse. Two schedules visit each
	// position: the datapath's, which is opportunistic and carries the small
	// per-frame budget, and the control plane's, which carries the large one.
	// The datapath usually arrives first, so moving its remainder to the next
	// slot walks the backlog around the wheel one step ahead of the very
	// visitor that could drain it, and the queue migrates forever instead of
	// shrinking. Leaving it means the control-plane pass finds it in place,
	// moments later, with a budget sized to clear it.
	w0 := &st.wheels[shard]
	if idx != cgNil {
		// Budget exhausted with entries still unvisited: this position owes work.
		// Marking it is what keeps those entries SCHEDULED — otherwise the cursor
		// moves on and nothing returns for a full wheel revolution.
		w0.markPending(slot)
	} else {
		w0.clearPending(slot)
	}
	if idx != cgNil {
		w := &st.wheels[shard]
		if w.slots[slot] == cgNil {
			w.slots[slot] = idx // the common case: nothing re-filed into this slot
		} else {
			// Something re-filed here (a timeout that is a multiple of the
			// wheel span). Append it to the remainder rather than lose it.
			tail := idx
			for next := st.sessions.at(tail).wheelNext; next != cgNil; next = st.sessions.at(tail).wheelNext {
				tail = next
			}
			st.sessions.at(tail).wheelNext = w.slots[slot]
			w.slots[slot] = idx
		}
	}

	// Forward entries live in this shard, so remove them while the lock is
	// already held.
	for _, idx := range dead {
		sh.remove(st.sessions.at(idx).keyOf(cgFwd).hash(), idx, cgFwd)
	}
	w0.reclaimsBegun += uint64(len(dead))
	sh.mu.Unlock()

	// Reverse entries hash to other shards: take those locks separately, never
	// nested, so shard order can never deadlock.
	for _, idx := range dead {
		st.reclaim(idx)
	}
	if len(dead) > 0 {
		st.bookDone.Add(uint64(len(dead)))
	}
	return len(dead)
}

// reclaim removes a session's reverse entry, returns its port, and frees the
// slab index. The forward entry is already gone.
func (st *cgStore) reclaim(idx uint32) {
	se := st.sessions.at(idx)
	state := se.state.Load()
	mapIdx := se.mapIdx
	st.remove(se.keyOf(cgRev).hash(), idx, cgRev)
	st.countProto(cgProtoOf(state), -1)
	subIdx := se.subIdx
	st.sessions.free(idx)
	// The port belongs to the mapping, so it comes back only when this was the
	// mapping's last conversation. Ports are settled BEFORE the subscriber's
	// reservation is dropped, so a record that reaches zero sessions really is
	// holding nothing and can be handed back.
	if st.releaseMapping(mapIdx) && subIdx != cgNil {
		st.subs.at(subIdx).ports.Add(-1)
	}
	st.subscriberRelease(subIdx)
}

// testHookExpediteWindow is nil in production. See its call site.
var testHookExpediteWindow func()

// expedite marks a session for early reclaim (RST, or the second FIN). The
// session is not removed here, that is the sweeper's work: it is re-filed into
// the next wheel slot, under the shard's write lock, so that the sweep sees it
// soon with its new, much shorter, closed timeout.
//
// fwd is the session's forward key, which the caller read while it held the
// shard's lock. That lock is given back before this one is taken, and in between
// a sweeper can claim the session, free it, and see its record used again: by
// another conversation, or by the same one opened anew. So the record is not
// read here until the index, under the lock, still names it for that key (a
// claim takes the entry out under the same lock). It has to be the forward key:
// another session's reverse key can be the same, and that one is filed in the
// wheel of its own forward key's shard, which is not the one locked here. The
// session is only moved if it is closed. If another packet used it after nowSec,
// the time of that packet counts: the slot after nowSec can be one that the clock
// has passed, where the session would wait for the wheel to come round.
//
// A freed record that was re-filed made a box that had created 36 sessions report
// 2,670,745,952 of them.
func (st *cgStore) expedite(idx uint32, nowSec uint32, fwd cgKey) {
	h := fwd.hash()
	// A test-only seam in the window this function has to survive. Nil in
	// production.
	if testHookExpediteWindow != nil {
		testHookExpediteWindow()
	}
	shard := (h >> 24) & (cgIndexShards - 1)
	sh := &st.index.shards[shard]
	sh.mu.Lock()
	if at, ok := st.probe(sh, fwd, h, cgFwd); !ok || at != idx {
		sh.mu.Unlock()
		return
	}
	se := st.sessions.at(idx)
	if cgTCPOf(se.state.Load()) != cgTCPClosed {
		sh.mu.Unlock()
		return
	}
	if seen := se.lastSeen.Load(); seen > nowSec {
		nowSec = seen
	}
	// Re-file into the slot the clock is about to reach, so the closed timeout
	// is applied within one tick rather than at the original deadline, which
	// wheelInsertLocked capped at cgRevisitSec.
	slot := ((nowSec + cgTickSec) / cgTickSec) & cgWheelMask
	if se.wheelSlot == slot {
		// Already scheduled exactly where we would put it. Pushing it again
		// would set wheelNext to the slot's current head, which is this session
		// itself once it is also the head: a chain that points at itself. The
		// sweeper then walks that self-reference until its budget runs out,
		// reclaiming and freeing the same index every time round.
		sh.mu.Unlock()
		return
	}
	// UNLINK BEFORE RE-FILING. A session is already in a chain, and this used
	// to push it onto a second one without removing it from the first. Both
	// halves of that were destructive: overwriting wheelNext severed the old
	// chain, orphaning every session behind this one, and the old slot's head
	// still pointed here, so sweeping it walked straight into the new slot's
	// chain and re-filed sessions the new slot also still held.
	//
	// If the predecessor is not found inside the walk budget, leave the session
	// where it is. Losing the acceleration costs at most one revisit interval
	// of port lifetime; corrupting the wheel costs the table.
	if !st.wheelUnlinkLocked(shard, idx) {
		sh.mu.Unlock()
		return
	}
	st.expedited.Add(1)
	st.wheelLinkLocked(shard, slot, idx)
	sh.mu.Unlock()
}

// --- bulk operations --------------------------------------------------------

// cgClearSpec widens a sweep's kill predicate to include live sessions an
// operator has asked to remove. The zero value means "expiry only", which is
// every call on the packet path.
//
// # SESSION LIFETIME INVARIANT
//
// The wheel is the ownership registry. Every live session is linked into
// exactly one (shard, slot) chain, and a session is CLAIMED by unlinking it from
// that chain while holding index.shards[shard].mu and setting cgStateDying. The
// claim is what confers the right to reclaim: because unlinking happens under
// the shard lock, exactly one goroutine can ever take a given session, so a
// second reclaimer cannot reach it and there is no double free.
//
// LOCK ORDERING
//
//  1. index.shards[fwd].mu   -- claim: mark dying, unlink from the wheel,
//     remove the forward index entry
//  2. released, THEN
//  3. index.shards[rev].mu   -- taken inside reclaim, never nested inside (1),
//     which is what makes shard order deadlock-free
//  4. subscriber / address locks, likewise outside (1)
//
// A new session takes the locks of both its shards at once (publish), as Verify takes
// all of them, in ascending order. Verify then waits for one subscriber stripe after the
// other as well (booksBegun). So nobody who holds a subscriber stripe may wait for a
// session shard. Nobody does, and there is no circle.
//
// st.mu is NOT part of this ordering and must never appear on the packet path.
//
// Clear used to violate all of it. It held st.mu -- a lock the datapath does not
// take -- walked the slab rather than the wheel, and called reclaim directly. So
// it freed slab entries that were still linked into their wheel slots, leaving
// the sweeper to walk chains through freed indices, and it could reclaim a
// session the sweeper had already claimed. The race detector reported 439
// warnings, dominated by sessSlab.free racing cgSession.keyOf and cgStore.newSession;
// disabling only the clear actor silenced all of them.
//
// The fix is not a wider lock. Clear now drives the ordinary sweep with a wider
// predicate, so operator removal and expiry are ONE mechanism with one claim,
// one lock order and one reclaim path.
type cgClearSpec struct {
	on     bool
	inAddr uint32 // 0 with on: every session, whatever its inside address
	// uncovered, when set, takes the sessions it says the rules no longer
	// translate as they are (ClearUncovered); inAddr is not looked at then.
	uncovered func(inAddr, vrf, ext uint32) bool
	// ext narrows the clear to sessions translated behind one of these
	// external (address, port) pairs, keyed by cgExtKey. nil: no such filter.
	ext map[uint64]bool
}

func cgExtKey(addr uint32, port uint16) uint64 { return uint64(addr)<<16 | uint64(port) }

// takes reports whether the clear removes this session.
func (c *cgClearSpec) takes(se *cgSession) bool {
	if !c.on {
		return false
	}
	if c.ext != nil {
		return c.ext[cgExtKey(se.extAddr, se.extPort)]
	}
	if c.uncovered != nil {
		return c.uncovered(se.inAddr, se.vrf, se.extAddr)
	}
	return c.inAddr == 0 || se.inAddr == c.inAddr
}

// Clear removes sessions and returns their ports: everything when inside is 0,
// otherwise one inside host's. Walks the slab rather than the index, because
// the question is about sessions, not keys.
func (st *cgStore) Clear(inside uint32, nowSec uint32) int {
	return st.clearMatching(cgClearSpec{on: true, inAddr: inside}, nowSec)
}

// clearExternal removes the sessions translated behind the given external
// (address, port) pairs. It is how a port that a static rule has just claimed
// is taken back from the dynamic mapping that held it.
func (st *cgStore) clearExternal(pairs [][2]uint32, nowSec uint32) int {
	if len(pairs) == 0 {
		return 0
	}
	spec := cgClearSpec{on: true, ext: make(map[uint64]bool, len(pairs))}
	for _, p := range pairs {
		spec.ext[cgExtKey(p[0], uint16(p[1]))] = true
	}
	return st.clearMatching(spec, nowSec)
}

func (st *cgStore) clearMatching(spec cgClearSpec, nowSec uint32) int {
	n := 0
	// Every wheel position, because a clear must be complete rather than
	// scheduled: the operator expects the ports back when the command returns.
	// This walks 256 shards x 1024 slots, which is a few milliseconds of
	// uncontended lock traffic on an administrative path -- and nothing on the
	// packet path, which is the point.
	for shard := uint32(0); shard < cgIndexShards; shard++ {
		for slot := uint32(0); slot < cgWheelSlots; slot++ {
			// One visit walks the slot's whole chain: unbounded, unlike the
			// control plane's sweep. A budgeted visit that reached only sessions
			// the clear keeps returned 0 and ended the clear for the slot, with
			// whatever lay past the budget never looked at. It repeats only
			// while a visit takes something (a session it keeps and re-files
			// into this same slot is looked at again then, and kept again), so
			// an empty slot, the common case, costs one visit.
			for {
				got := st.sweepSlotN(shard, slot, nowSec, ^uint32(0), spec)
				if got == 0 {
					break
				}
				n += got
			}
		}
	}
	st.cleared.Add(uint64(n))
	return n
}

// cgListed is a copy of a session, for the listing.
type cgListed struct {
	inAddr, remAddr, extAddr, vrf uint32
	inPort, extPort, remPort      uint16
	state, lastSeen, pkts         uint32
	bytes                         uint64
}

// cgListBatch is how many sessions the listing copies under one hold of a shard's lock.
const cgListBatch = 64

// cgListSearches is for how many moved entries the listing searches under one hold.
const cgListSearches = 8

// listSessions calls fn with a copy of every session in the index, shard by shard. A
// session that is there all the while is listed once. One that comes or goes meanwhile
// may be listed or not.
//
// The records cannot be walked without the index: an unlocked one can be freed and be
// another session's at any time (find). So the slots of a shard are copied first, and then
// the records are read, a batch at a time, each only if its entry is still there: in the
// slot where it was, or, if it has moved, where a search finds it. In a long cluster such a
// search passes all the entries before it, so few of them are made under one hold.
// That holds the shard's lock for a short time only, which matters because a creation that
// waits for it makes the packets of the shard's sessions wait too. No lock is held during
// fn. It gets the copy for the time of the call.
func (st *cgStore) listSessions(fn func(s *cgListed)) {
	type entry struct{ hash, idx, slot uint32 }
	entries := make([]entry, len(st.index.shards[0].slots)) // all shards have as many
	batch := make([]cgListed, 0, cgListBatch)
	for i := range st.index.shards {
		sh := &st.index.shards[i]
		sh.mu.RLock()
		for j := range entries {
			hash, idx := sh.slots[j].load()
			entries[j] = entry{hash, idx, uint32(j)}
		}
		sh.mu.RUnlock()
		n := 0
		for _, e := range entries {
			if e.idx&cgSlotRevBit == 0 { // a forward entry: an empty slot has this bit too
				entries[n] = e
				n++
			}
		}
		if testHookSessList != nil {
			testHookSessList()
		}
		for rest := entries[:n]; len(rest) > 0; {
			batch = batch[:0]
			searches := 0
			sh.mu.RLock()
			for len(rest) > 0 && len(batch) < cgListBatch && searches < cgListSearches {
				e := rest[0]
				rest = rest[1:]
				if hash, idx := sh.slots[e.slot].load(); hash != e.hash || idx != e.idx {
					searches++
					if testHookSessMoved != nil {
						testHookSessMoved()
					}
					if !sh.has(e.hash, e.idx, cgFwd) {
						continue
					}
				}
				se := st.sessions.at(e.idx)
				batch = append(batch, cgListed{
					inAddr: se.inAddr, remAddr: se.remAddr, extAddr: se.extAddr, vrf: se.vrf,
					inPort: se.inPort, extPort: se.extPort, remPort: se.remPort,
					state: se.state.Load(), lastSeen: se.lastSeen.Load(),
					pkts: se.pkts.Load(), bytes: se.bytes.Load(),
				})
			}
			sh.mu.RUnlock()
			for k := range batch {
				fn(&batch[k])
			}
		}
	}
}

// testHookSessList is nil in production. A test changes the store with it after the
// listing has noted a shard's entries and before it reads their records.
var testHookSessList func()

// testHookSessMoved is nil in production. A test counts with it the searches of the listing.
var testHookSessMoved func()

// Active is the live session count, from the slab's own accounting.
func (st *cgStore) Active() int { return st.sessions.live() }

// NATTimeoutSet is the configurable idle timeouts, in seconds. Zero means "use
// the built-in default" for that field.
//
// It is a struct rather than a parameter list because the list had already
// reached three and every new timeout rewrote four signatures on its way from
// the config to the sweeper.
type NATTimeoutSet struct {
	TCPEstablished uint32
	TCPTransitory  uint32 // handshake not complete, or half closed (RFC 5382 REQ-5)
	TCPClosed      uint32 // RST, or both FINs: how fast the port comes back
	UDP            uint32
	ICMP           uint32
}

// SetTimeouts retunes the idle timeouts live. A zero field means "use the
// built-in default", not "keep whatever is running": config is declarative, so
// deleting a timeout from the config has to restore the default, or the
// running state quietly stops matching the file.
//
// Sessions are untouched — the sweeper reads these on its next pass — so an
// operator can retune under load without dropping connections.
func (st *cgStore) SetTimeouts(t NATTimeoutSet) {
	def := cgTimeouts{}
	def.setDefaults()
	or := func(v uint32, d *atomic.Uint32) uint32 {
		if v == 0 {
			return d.Load()
		}
		return v
	}
	udp := or(t.UDP, &def.udp)
	st.timeouts.tcpEstablished.Store(or(t.TCPEstablished, &def.tcpEstablished))
	st.timeouts.tcpTransitory.Store(or(t.TCPTransitory, &def.tcpTransitory))
	st.timeouts.tcpClosed.Store(or(t.TCPClosed, &def.tcpClosed))
	st.timeouts.udp.Store(udp)
	// Protocols with no state of their own (GRE, ESP) age on the UDP clock:
	// they are connectionless from the NAT's point of view, and a second knob
	// for them would be a knob nobody has asked for.
	st.timeouts.other.Store(udp)
	st.timeouts.icmp.Store(or(t.ICMP, &def.icmp))
}

// --- observability ----------------------------------------------------------
//
// The store answers questions about itself without the caller walking it: a
// summary counts in place from live gauges, and a listing takes a filter and a
// limit. At a million sessions "give me all of them" is not a question anyone
// should be able to ask by accident.

// Stats summarizes the table for `show nat` and /metrics.
func (h *CGStoreHandle) Stats() NATStoreStats {
	st := h.st
	out := NATStoreStats{
		Active: st.Active(),
		TCP:    int(st.tcpN.Load()),
		UDP:    int(st.udpN.Load()),
		ICMP:   int(st.icmpN.Load()),
		Other:  int(st.otherN.Load()),
		Ports:  st.ports.used(),
	}
	return out
}

// Counters reports the store's lifetime event counts.
func (h *CGStoreHandle) Counters() (created, expired, full, noPort uint64) {
	st := h.st
	return st.created.Load(), st.expired.Load(), st.full.Load(), st.noPort.Load()
}

// CGTotals are the store's counters. The runner keeps them when it replaces the store.
type CGTotals struct {
	Created, Expired uint64
	Cleared          uint64 // sessions ended by a clear; the others are live
	EIFAccepted      uint64 // inbound packets that made a session on a live mapping
	Hairpin          uint64 // packets to another inside host's mapping
	Refused          CGRefusals
}

// Totals reads the counters, each for itself.
func (h *CGStoreHandle) Totals() CGTotals {
	st := h.st
	return CGTotals{
		Created: st.created.Load(), Expired: st.expired.Load(), Cleared: st.cleared.Load(),
		EIFAccepted: st.eifAccept.Load(), Hairpin: st.hairpin.Load(), Refused: h.Refusals(),
	}
}

// Add adds the counts of another store.
func (t *CGTotals) Add(o CGTotals) {
	t.Created += o.Created
	t.Expired += o.Expired
	t.Cleared += o.Cleared
	t.EIFAccepted += o.EIFAccepted
	t.Hairpin += o.Hairpin
	r, a := &t.Refused, &o.Refused
	r.SessionLimit += a.SessionLimit
	r.PortLimit += a.PortLimit
	r.PoolExhausted += a.PoolExhausted
	r.StoreFull += a.StoreFull
	r.PortlessCollision += a.PortlessCollision
	r.BlockGridFull += a.BlockGridFull
	r.DetGround += a.DetGround
	r.KeyTaken += a.KeyTaken
	r.Transient += a.Transient
}

// SnapshotFiltered lists matching sessions, bounded by f.Limit, and reports
// how many matched in total. The order is that of the index, so it says nothing about age;
// it is the same again as long as no session comes or goes.
//
// ruleName is given the session's INGRESS VRF as well as its external address.
// Keying on the address alone is wrong whenever several rules share one
// external IP, which is the whole point of a shared NAT gateway: the rules
// collapse onto one entry and every session gets labelled with whichever rule
// sorts last. A three-VPC gateway reported every flow as belonging to the third
// VPC, including flows from the first.
func (h *CGStoreHandle) SnapshotFiltered(f NATSessionFilter, ruleName func(ext, vrf uint32) string) ([]NATSessionInfo, int) {
	st := h.st
	nowSec := st.nowSec(time.Now().UnixNano())
	var out []NATSessionInfo
	matched := 0
	st.listSessions(func(se *cgListed) {
		proto := cgProtoOf(se.state)
		switch {
		case f.Inside != 0 && se.inAddr != f.Inside:
			return
		case f.External != 0 && se.extAddr != f.External:
			return
		case f.ExtPort != 0 && se.extPort != f.ExtPort:
			return
		case f.Remote != 0 && se.remAddr != f.Remote:
			return
		case f.HasProto && proto != f.Proto:
			return
		}
		matched++
		if f.Limit > 0 && len(out) >= f.Limit {
			return
		}
		out = append(out, NATSessionInfo{
			Proto: proto, InAddr: se.inAddr, InPort: se.inPort,
			RemAddr: se.remAddr, RemPort: se.remPort,
			ExtAddr: se.extAddr, ExtPort: se.extPort,
			Pkts:  uint64(se.pkts),
			Bytes: se.bytes,
			AgeNs: int64(cgIdle(nowSec, se.lastSeen)) * int64(time.Second),
			Rule:  ruleName(se.extAddr, se.vrf),
			State: cgTCPStateName(se.state),
		})
	})
	return out, matched
}

// cgTCPStateName renders a session's connection state for `show nat sessions`.
// An operator looking at a full table wants to see at a glance which sessions
// are established and which are half-open or closing.
func cgTCPStateName(state uint32) string {
	if cgProtoOf(state) != protoTCP {
		return ""
	}
	switch cgTCPOf(state) {
	case cgTCPSynSent:
		return "syn-sent"
	case cgTCPEstablished:
		return "established"
	case cgTCPClosing:
		return "closing"
	case cgTCPClosed:
		if state&cgStateRST != 0 {
			return "reset"
		}
		return "closed"
	}
	return ""
}

// timeNowNano is time.Now().UnixNano(), named so the lookup path reads the
// clock in one obvious place.
func timeNowNano() int64 { return time.Now().UnixNano() }

// --- lookup explain ---------------------------------------------------------

// NATLookupResult explains what the dataplane would do with one tuple: which
// session owns it, what it translates to, and how long it has left. This is
// the 3am command — "why is this customer's connection not working" — so it
// answers about a real session where there is one, and says plainly that there
// is not where there is not.
type NATLookupResult struct {
	Found     bool
	Direction string // outbound | inbound | hairpin
	InAddr    uint32
	InPort    uint16
	ExtAddr   uint32
	ExtPort   uint16
	RemAddr   uint32
	RemPort   uint16
	Proto     uint8
	VRF       uint32
	State     string
	IdleSec   uint32
	TimeoutS  uint32
	Pkts      uint64
	Bytes     uint64
	// Subscriber accounting, so "is this customer at its limit" is answered in
	// the same breath as "does this flow exist".
	SubSessions int
	SubPorts    int
	MaxSessions int
	MaxPorts    int
	// Mapping reports whether the inside socket has a mapping even when this
	// particular conversation has no session — the case where a flow was
	// refused rather than never attempted.
	HasMapping bool
	Note       string
}

// Lookup explains one tuple. src/sport is the sender as it appears on the wire.
func (h *CGStoreHandle) Lookup(proto uint8, src uint32, sport uint16, dst uint32, dport uint16, vrf uint32) NATLookupResult {
	st := h.st
	now := st.nowSec(timeNowNano())
	out := NATLookupResult{Proto: proto, VRF: vrf}
	maxS, maxP := st.limits.maxSessions.Load(), st.limits.maxPorts.Load()
	out.MaxSessions, out.MaxPorts = int(maxS), int(maxP)

	fill := func(se *cgSession, dir string) {
		state := se.state.Load()
		out.Found = true
		out.Direction = dir
		out.InAddr, out.InPort = se.inAddr, se.inPort
		out.ExtAddr, out.ExtPort = se.extAddr, se.extPort
		out.RemAddr, out.RemPort = se.remAddr, se.remPort
		out.VRF = se.vrf
		out.State = cgTCPStateName(state)
		out.IdleSec = cgIdle(now, se.lastSeen.Load())
		out.TimeoutS = st.timeouts.forState(state)
		out.Pkts, out.Bytes = uint64(se.pkts.Load()), se.bytes.Load()
		if sub, ok := h.Subscriber(se.inAddr); ok {
			out.SubSessions, out.SubPorts = sub.Sessions, sub.Ports
		}
	}

	// Try it as an outbound tuple first, then as a return.
	if se, _, sh, ok := st.find(cgMakeKey(proto, src, dst, sport, dport, vrf), cgFwd); ok {
		fill(se, "outbound")
		release(sh)
		return out
	}
	if se, _, sh, ok := st.find(cgMakeKey(proto, src, dst, sport, dport, 0), cgRev); ok {
		fill(se, "inbound")
		release(sh)
		return out
	}

	// No session. Say why, as specifically as the state allows.
	if m, ok := st.mappingByExternal(proto, dst, dport); ok {
		out.HasMapping = true
		out.InAddr, out.InPort = m.inAddr, m.inPort
		out.ExtAddr, out.ExtPort = m.extAddr, m.extPort
		if sub, ok := h.Subscriber(m.inAddr); ok {
			out.SubSessions, out.SubPorts = sub.Sessions, sub.Ports
		}
		out.Note = "no session for this remote, but the mapping is live: " +
			"endpoint-independent filtering would admit this packet and create one"
		return out
	}
	if m, ok := st.mappingByInside(proto, src, sport, vrf); ok {
		out.HasMapping = true
		out.InAddr, out.InPort = m.inAddr, m.inPort
		out.ExtAddr, out.ExtPort = m.extAddr, m.extPort
		if sub, ok := h.Subscriber(m.inAddr); ok {
			out.SubSessions, out.SubPorts = sub.Sessions, sub.Ports
		}
		out.Note = "the inside socket has a mapping, but no session with this remote yet"
		return out
	}
	if sub, ok := h.Subscriber(src); ok {
		out.SubSessions, out.SubPorts = sub.Sessions, sub.Ports
		switch {
		case maxS > 0 && int32(sub.Sessions) >= maxS:
			out.Note = "no session, and the subscriber is AT its session limit: this is why it cannot get out"
		case maxP > 0 && int32(sub.Ports) >= maxP:
			out.Note = "no session, and the subscriber is AT its port limit: this is why it cannot get out"
		default:
			out.Note = "no session yet; the subscriber is known and within its limits"
		}
		return out
	}
	out.Note = "no session, no mapping, and this inside address has never been seen"
	return out
}

// cgIdle is how long a session has been idle at now: 0 when a worker touched
// it after now was read (lastSeen ahead of now), where the unsigned
// difference would wrap to some 136 years.
func cgIdle(now, lastSeen uint32) uint32 {
	if lastSeen > now {
		return 0
	}
	return now - lastSeen
}
