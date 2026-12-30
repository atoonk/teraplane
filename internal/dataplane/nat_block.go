package dataplane

// Dynamic port-block allocation (PBA) — the allocation policy that makes
// attribution loggable (docs/DESIGN-CGNAT.md §5.4, RFC 6888 REQ-14).
//
// Without it a subscriber's ports are scattered across an address one at a
// time, so the only record of "who had 198.51.100.7:41000" is one log line per
// port. At carrier scale that is the stream that melts collectors: five million
// sessions with minute-long lifetimes is ~166k records/s.
//
// With it a subscriber is handed a contiguous BLOCK of ports and allocates
// inside it, so one log record covers the whole block — two to three orders of
// magnitude fewer. This is what Cisco calls bulk port allocation, Juniper
// secured PBA, A10 port batching and 6WIND port-blocks, and RFC 6888 REQ-14 is
// the requirement it satisfies.
//
// It costs pool efficiency: a subscriber holds its whole block whether it is
// using it or not, so the block size is a direct trade between log volume and
// how many subscribers an address seats. The default is deliberately small
// (128) and grows in steps rather than handing out one large block, so a light
// subscriber holds a little and a heavy one still reaches its port limit.
//
// This is the DYNAMIC sibling of deterministic mode (nat_det.go). Both give a
// subscriber a block and allocate inside it with cgAddrPorts.nextIn; they
// differ only in how the block is chosen — computed arithmetic there, allocated
// from a grid here. Everything downstream is shared, which is why this is a
// bookkeeping change rather than a second allocator.

import (
	"sync/atomic"
	"time"
)

const (
	// cgMaxSubBlocks bounds the per-subscriber block array. A subscriber that
	// wants more ports than this many blocks provide must be configured with a
	// bigger block, which is the trade the operator should be making anyway:
	// more ports per subscriber at a finer grain means more log records per
	// subscriber. Config validation enforces
	// max-ports-per-subscriber <= cgMaxSubBlocks * port-block-size, so the
	// limit is a commit error rather than a runtime refusal.
	cgMaxSubBlocks = 8

	// cgDefaultBlockSize is the block a subscriber gets on first use. 128 ports
	// against the default 512-port cap means a subscriber grows in four steps,
	// so a mostly-idle household occupies an eighth of what a fixed 512-port
	// block would cost the pool. Cisco's guidance ("half the port limit") points
	// at bigger blocks and fewer records; this default leans the other way,
	// toward pool utilisation, because the record rate is affordable either way.
	cgDefaultBlockSize = 128

	// cgDefaultBlockIdle is how long a subscriber's blocks are held after its
	// last port is returned. Without a hold-down a subscriber that drains and
	// comes back — every household, several times a day — releases and
	// re-allocates, and each round trip is two log records for no change in
	// who owns what.
	cgDefaultBlockIdle = 120
)

// cgPortBlock is one contiguous port range on a subscriber's paired external
// address. Zero hi means the slot is empty.
type cgPortBlock struct {
	lo, hi uint16
}

func (b cgPortBlock) empty() bool { return b.hi == 0 }

// cgBlockPolicy is the configured shape of dynamic block allocation. size == 0
// means PBA is off and ports are allocated one at a time, which is the
// behaviour every deployment had before this existed.
type cgBlockPolicy struct {
	size     atomic.Int32 // ports per block; 0 = PBA off
	idleSecs atomic.Int32 // hold-down before a drained subscriber's blocks go back
	maxBlk   atomic.Int32 // blocks per subscriber, derived from the port limit
}

func (p *cgBlockPolicy) on() bool { return p.size.Load() > 0 }

// SetPortBlocks configures dynamic port-block allocation. size 0 turns it off.
//
// Changing the size does NOT disturb live blocks: a block is just a [lo,hi]
// range and nothing requires them to be uniform, so the new size applies to
// blocks allocated from now on and existing subscribers keep what they hold.
// Cisco flushes every translation on this edit and documents it as a
// maintenance window; there is no reason to.
// flush is called between batches when the allocator is being switched OFF, for
// the same reason DrainForShutdown takes one: the releases go through the same
// bounded buffer as ordinary traffic, and a box with tens of thousands of live
// blocks produces more records than it holds. nil is allowed.
func (h *CGStoreHandle) SetPortBlocks(size, idleSecs, maxPorts int, flush func()) {
	if h == nil || h.st == nil {
		return
	}
	if size < 0 {
		size = 0
	}
	if size > 0 {
		// Round up to the grid. A block is a whole number of 64-port slots, so
		// asking for 100 gets 128 rather than silently getting 64.
		size = ((size + cgBlockGrain - 1) / cgBlockGrain) * cgBlockGrain
	}
	if idleSecs <= 0 {
		idleSecs = cgDefaultBlockIdle
	}
	maxBlk := cgMaxSubBlocks
	if size > 0 && maxPorts > 0 {
		maxBlk = (maxPorts + size - 1) / size
		if maxBlk > cgMaxSubBlocks {
			maxBlk = cgMaxSubBlocks
		}
		if maxBlk < 1 {
			maxBlk = 1
		}
	}
	// Turning PBA OFF is not a policy change, it is a teardown. With size 0 the
	// hold-down sweep returns immediately, so nothing would ever release the
	// blocks already held: their grid slots stay claimed for the life of the
	// process, their subscribers can never be reaped (subscriberRelease refuses
	// a record still holding blocks) so the subscriber slab leaks without bound,
	// their ports get handed to other subscribers by the per-port allocator —
	// which knows nothing of blkUsed — and every one keeps an allocation record
	// with no matching release. Release them first.
	if size == 0 && h.st.blocks.on() {
		h.st.releaseAllBlocks(flush)
	}
	h.st.blocks.size.Store(int32(size))
	h.st.blocks.idleSecs.Store(int32(idleSecs))
	h.st.blocks.maxBlk.Store(int32(maxBlk))
}

// releaseAllBlocks hands every live block back and reaps the subscribers that
// were only alive because they held one. Used when the allocator is switched
// off and when the store is retired. Returns the number of BLOCKS released.
//
// flush is called between batches to move what has been emitted out to the
// collectors. It is not an optimisation: every release goes through the same
// bounded event buffer as ordinary traffic, and a box with tens of thousands of
// live blocks produces far more records than the buffer holds. Emitting the
// whole teardown in one pass and draining afterwards — which is what this did —
// overflows the buffer and drops most of the release records, leaving the
// collector with allocation records that never close. Nobody notices, because a
// released block is never restated: the divergence is permanent, and it is the
// exact failure the teardown drain exists to prevent.
//
// nil flush is allowed for callers with no pipeline attached.
func (st *cgStore) releaseAllBlocks(flush func()) int {
	limit := st.subs.watermark()
	nowSec := st.nowSec(time.Now().UnixNano())
	batch := st.teardownBatch()
	blocks := 0
	since := 0
	for pos := uint32(0); pos < limit; pos++ {
		sub := st.subs.at(pos)
		if sub == nil || sub.nblocks.Load() == 0 {
			continue
		}
		if n := st.releaseBlocks(sub, nowSec); n > 0 {
			blocks += n
			st.reapSubscriber(pos)
			since++
		}
		// Between subscribers, holding no store lock — flush reaches into the
		// runner's encoders and sockets, which must never happen under one.
		if flush != nil && since >= batch {
			flush()
			since = 0
		}
	}
	if flush != nil && since > 0 {
		flush()
	}
	return blocks
}

// teardownBatch is how many subscribers releaseAllBlocks retires between
// flushes, derived from the buffer actually installed rather than assumed.
//
// A subscriber contributes at most cgMaxSubBlocks records, and events shard by
// subscriber, so the batch that cannot overflow even a perfectly skewed shard
// is shardCap/cgMaxSubBlocks. Real hashing spreads them, so we allow four times
// that — still 4x under the balanced-case capacity — which keeps the flush
// count proportionate on a large box without betting the records on the hash
// being even.
func (st *cgStore) teardownBatch() int {
	buf := st.logBuf.Load()
	if buf == nil {
		return 1 << 20 // no buffer: nothing to overflow, so never break the walk
	}
	shardCap := len(buf.shards[0].buf)
	n := shardCap / cgMaxSubBlocks * 4
	if n < 1 {
		n = 1
	}
	return n
}

// allocPort is the one place the store asks for an external port. It routes to
// whichever allocation policy is configured — deterministic arithmetic, dynamic
// blocks, or a plain per-port bitmap — so mappingFor never has to know which.
func (st *cgStore) allocPort(sub *cgSubscriber, want, inAddr uint32, preferred uint16, hasPort bool, nowSec uint32) (uint32, uint16, bool) {
	addr, port, why := st.allocPortFrom(sub, want, 0, inAddr, preferred, hasPort, nowSec)
	return addr, port, why == cgSessNew
}

// allocPortFrom is allocPort for a rule that draws from a pool. poolAddr is any
// address of that pool; it confines a subscriber with no address yet to the
// rule's own pool, where the whole port space used to be the candidate list. With no
// port the last result says why: cgSessNoPort, cgSessRetry, or, counted already,
// cgSessNoRoom or cgSessRefused.
func (st *cgStore) allocPortFrom(sub *cgSubscriber, want, poolAddr, inAddr uint32, preferred uint16, hasPort bool, nowSec uint32) (uint32, uint16, cgPublished) {
	// Portless protocols consume no port, deterministic mode computes its own
	// block, and with PBA off the bitmap is the policy. All three are the
	// pre-existing path, unchanged.
	if !hasPort || sub == nil || st.ports.plan.Load().det != nil || !st.blocks.on() {
		return st.ports.allocFrom(want, poolAddr, inAddr, preferred, hasPort)
	}
	// A masquerade external is exempt even when PBA is on store-wide. A box with
	// both a cgnat rule and a masquerade shares one port space, and block-
	// managing the masquerade address collapses it from 64512 ports to a grid of
	// cgBlockSlots — 126 subscribers at a 512-port block, where an office LAN
	// behind that address previously had tens of thousands of sessions. The
	// operator asked for blocks for their CGNAT subscribers; nothing in the
	// config asked for the side effect.
	//
	// Checked against `want` because a masquerade rule always names its external
	// explicitly, and a subscriber that already holds blocks is caught by the
	// blkAddr test below regardless.
	if want != 0 && sub.blkAddr.Load() == 0 {
		if ap := st.ports.byIP[want]; ap != nil && ap.noBlocks {
			return st.ports.allocFrom(want, poolAddr, inAddr, preferred, hasPort)
		}
	}
	// A subscriber that already holds blocks stays on the address they are on,
	// whatever pick would have said. Its blocks are ranges within THAT address's
	// bitmap, and allocating against a different one would hand out a port some
	// other subscriber's block covers. Resolve that FIRST: pick() locks every
	// pool address in turn to test fullness, and for an established subscriber
	// its answer is discarded anyway.
	var ap *cgAddrPorts
	if a := sub.blkAddr.Load(); a != 0 {
		ap = st.ports.byIP[a]
		if ap == nil {
			// The subscriber is pinned to an address this port space does not
			// have. Refuse rather than fall back to another one and allocate
			// inside a range that belongs to someone else there.
			return 0, 0, cgSessNoPort
		}
	} else {
		// Ask for an address with room for a whole block, not merely a free
		// port: without that this returns an address whose grid is full and the
		// allocation fails outright while other pool addresses sit idle.
		slots := int(st.blocks.size.Load()) / cgBlockGrain
		if slots < 1 {
			slots = 1
		}
		ap = st.ports.pickIn(st.ports.plan.Load(), want, poolAddr, inAddr, slots)
		if ap == nil {
			// Every address in the pool refused a block. pick only rejects on
			// fullness, so this is grid exhaustion pool-wide.
			st.gridFull.Add(1)
			return 0, 0, cgSessNoRoom
		}
	}
	if ap == nil {
		return 0, 0, cgSessNoPort
	}
	p, newBlk, why := st.allocInBlocks(sub, ap, preferred)
	if why != cgSessNew {
		return 0, 0, why
	}
	// Report a NEW block once both the subscriber and address locks are
	// released. Every mapping on this external address serialises on ap.mu, so
	// the exporter's shard mutex has no business nested under it — and doing it
	// here rather than mid-function avoids an unlock/relock dance that a later
	// edit would very easily get wrong.
	if !newBlk.empty() {
		st.notifyBlock(natLogBlockAlloc, sub, ap.addr, newBlk.lo, newBlk.hi, nowSec)
	}
	return ap.addr, p, cgSessNew
}

// allocInBlocks is the PBA allocation path: try the subscriber's existing
// blocks, and take another one when they are full.
//
// Lock order is subscriber-then-address (sub.blkLock, then ap.mu), and it is
// only place both are held. Nothing takes them the other way round.
// allocInBlocks returns the allocated port and, when it had to take a new block
// to get it, that block — so the caller can report it after the locks are gone.
// With no port the last result says why, as that of allocPortFrom.
func (st *cgStore) allocInBlocks(sub *cgSubscriber, ap *cgAddrPorts, preferred uint16) (uint16, cgPortBlock, cgPublished) {
	size := int(st.blocks.size.Load())
	maxBlk := int(st.blocks.maxBlk.Load())
	if size <= 0 || sub == nil {
		return 0, cgPortBlock{}, cgSessRetry // blocks have just been switched off
	}
	slots := size / cgBlockGrain
	if slots < 1 {
		slots = 1
	}
	var none cgPortBlock

	sub.blkAcquire()
	defer sub.blkRelease()

	// Re-check the pinning under the lock. Two workers creating this
	// subscriber's first two mappings can both have seen blkAddr == 0 and
	// resolved DIFFERENT addresses via pick() (it falls forward when the hashed
	// address is full). Continuing would allocate against one address using
	// ranges recorded for another.
	if a := sub.blkAddr.Load(); a != 0 && a != ap.addr {
		return 0, none, cgSessRetry
	}

	// The subscriber is live again: whatever hold-down was running is void.
	sub.blkIdle.Store(0)

	ap.mu.Lock()
	defer ap.mu.Unlock()

	// Port preservation, but only where it is legitimate — inside a block this
	// subscriber already owns. Preserving a port outside its blocks would hand
	// it a port the log says belongs to someone else, which is the one thing
	// this allocator exists to make impossible.
	if preferred >= cgPortMin {
		for i := 0; i < cgMaxSubBlocks; i++ {
			b := sub.blocks[i]
			if b.empty() || preferred < b.lo || preferred > b.hi {
				continue
			}
			if ap.take(preferred) {
				return preferred, none, cgSessNew
			}
			break
		}
	}

	for i := 0; i < cgMaxSubBlocks; i++ {
		b := sub.blocks[i]
		if b.empty() {
			continue
		}
		if p, ok := ap.nextIn(b.lo, b.hi); ok {
			return p, none, cgSessNew
		}
	}

	// Every block this subscriber holds is full. Take another, up to its cap.
	if int(sub.nblocks.Load()) >= maxBlk {
		return 0, none, cgSessNoPort
	}
	slot := -1
	for i := 0; i < cgMaxSubBlocks; i++ {
		if sub.blocks[i].empty() {
			slot = i
			break
		}
	}
	if slot < 0 {
		return 0, none, cgSessNoPort
	}
	lo, hi, ok := ap.allocBlock(slots)
	if !ok {
		// The address has ports free but no GRID room. Counted apart from a
		// port refusal: this is the one that arrives while utilization reads
		// near zero.
		st.gridFull.Add(1)
		return 0, none, cgSessNoRoom
	}
	sub.blocks[slot] = cgPortBlock{lo: lo, hi: hi}
	sub.blkAddr.Store(ap.addr)
	sub.nblocks.Add(1)
	st.blkLive.Add(1)

	p, ok := ap.nextIn(lo, hi)
	if !ok {
		// Cannot happen: the block was just claimed and every port in it is
		// free by construction. Unwind rather than return a bad port.
		ap.freeBlock(lo, hi)
		sub.blocks[slot] = cgPortBlock{}
		sub.nblocks.Add(-1)
		st.blkLive.Add(-1)
		return 0, none, cgSessNoPort
	}
	return p, cgPortBlock{lo: lo, hi: hi}, cgSessNew
}

// releaseBlocks hands a subscriber's blocks back. It is called when the
// hold-down expires, and unconditionally when the store is torn down.
//
// Returns the number of blocks released, so the caller can tell whether the
// subscriber is now free of them.

// withSubscriberLocked runs fn with BOTH the subscriber's stripe lock and its
// block lock held, skipping the record if it was recycled in between.
//
// The stripe lock is the one that guards the record's LIFETIME. subSlab.free
// zeroes the whole record — including blkLock itself — and both reapers call it
// under the stripe lock, so a walk holding only blkLock can have that lock word
// reset underneath it. reLogSubscriber documents this hazard at length and takes
// the stripe lock; the three block-release walks did not, and the window is real
// though narrow: releaseBlocksLocked drops nblocks to zero as its last store, so
// between that store and the deferred blkRelease a reaper can see a drained
// record, free it, and hand the slot to a new owner whose freshly-taken blkLock
// our release would then clear.
//
// Lock order is stripe -> blkLock -> ap.mu throughout, which is the order
// reLogSubscriber and allocInBlocks already use. Nothing takes them the other
// way round.
func (st *cgStore) withSubscriberLocked(sub *cgSubscriber, fn func() int) int {
	if sub == nil {
		return 0
	}
	inAddr := sub.inAddr.Load()
	if inAddr == 0 {
		return 0
	}
	lk := &st.subLocks[mix32(inAddr)&(cgMapLockShards-1)]
	lk.Lock()
	defer lk.Unlock()
	if sub.inAddr.Load() != inAddr {
		return 0 // recycled while we were taking the lock
	}
	sub.blkAcquire()
	defer sub.blkRelease()
	return fn()
}

func (st *cgStore) releaseBlocks(sub *cgSubscriber, nowSec uint32) int {
	return st.withSubscriberLocked(sub, func() int {
		return st.releaseBlocksLocked(sub, nowSec)
	})
}

// releaseIdleBlocks releases a drained subscriber's blocks, re-checking under
// the lock that it is still drained and still idle since the moment the sweep
// observed it.
//
// The re-check is what closes a race with real consequences. The sweep tests
// sessions and ports OUTSIDE the lock; a worker handling the subscriber's first
// packet after the idle period increments both and then takes the lock to
// allocate. If the sweep's reads land first but it wins the lock second, it
// frees a block whose ports are live — and freeBlock clears their bits, so the
// range is handed to a different subscriber while the first still uses it. Two
// subscribers behind one external address and port, and a log that names the
// wrong one. Both increments happen before allocInBlocks takes the lock, so
// re-reading them here closes the window in either ordering.
func (st *cgStore) releaseIdleBlocks(sub *cgSubscriber, since, nowSec uint32) int {
	if sub == nil {
		return 0
	}
	return st.withSubscriberLocked(sub, func() int {
		// `> 0`, not `!= 0`, and the same on both sides of the hold-down.
		//
		// sweepBlocks decides a subscriber is idle with `ports > 0 ||
		// sessions > 0`, and this decided it was NOT idle with `!= 0`. The two
		// agree on every non-negative count and disagree on exactly one value:
		// -1 is stamped idle by the first and refused release by the second, so
		// a subscriber whose accounting ever went negative was stranded between
		// them, holding its port block for the lifetime of the process. That is
		// what the pressure run found (sessions 0, ports -1, one block held
		// after 180s of silence).
		//
		// The accounting bug that produced the -1 is fixed at its source in
		// nat_cgstore.go, where a mapping created on the unreserved path now
		// accounts for its port. This is the second line of defence: a count
		// that goes negative for any future reason must still give its capacity
		// back, because stranded grid slots are unrecoverable without a restart
		// and they end as block-grid-full on a pool that reads empty.
		if sub.sessions.Load() > 0 || sub.ports.Load() > 0 || sub.blkIdle.Load() != since {
			return 0
		}
		return st.releaseBlocksLocked(sub, nowSec)
	})
}

// releaseDrainedBlocks releases the blocks of a subscriber that holds no
// sessions and no ports, skipping the hold-down.
//
// The hold-down exists to stop a household that drains and comes back from
// churning blocks and log records. An explicit `clear nat sessions` is not that
// case: the operator has just thrown the table away, so waiting two minutes to
// hand the ranges back buys nothing and — because the block sweep rides the
// packet path — on a drained box the wait never ends.
//
// The drained re-check is kept, and it is the part that matters: it is taken
// under the same lock allocInBlocks takes, so a worker creating this
// subscriber's next mapping either has not incremented yet (and this release is
// correct) or has (and it is refused). Without it, freeBlock would clear the
// in-use bits of live ports and the range could be handed to a second
// subscriber.
func (st *cgStore) releaseDrainedBlocks(sub *cgSubscriber, nowSec uint32) int {
	if sub == nil {
		return 0
	}
	return st.withSubscriberLocked(sub, func() int {
		if sub.sessions.Load() > 0 || sub.ports.Load() > 0 {
			return 0
		}
		return st.releaseBlocksLocked(sub, nowSec)
	})
}

// releaseClearedBlocks hands back the blocks of every subscriber left drained by
// a Clear, emitting the release records as it goes. inside 0 means all of them.
//
// Returns the number of blocks released. flush is called between batches for
// the same reason releaseAllBlocks does it: the records go through the bounded
// buffer, and a full table's worth would overflow it.
func (st *cgStore) releaseClearedBlocks(inside uint32, flush func()) int {
	return st.releaseClearedBlocksWhere(func(in, _, _ uint32) bool { return inside == 0 || in == inside }, flush)
}

// releaseClearedBlocksWhere is releaseClearedBlocks for the drained
// subscribers for which take(inside address, table, block address) is true.
func (st *cgStore) releaseClearedBlocksWhere(take func(inAddr, vrf, blkAddr uint32) bool, flush func()) int {
	limit := st.subs.watermark()
	nowSec := st.nowSec(time.Now().UnixNano())
	batch := st.teardownBatch()
	blocks, since := 0, 0
	for pos := uint32(0); pos < limit; pos++ {
		sub := st.subs.at(pos)
		if sub == nil || sub.nblocks.Load() == 0 {
			continue
		}
		if !take(sub.inAddr.Load(), sub.vrf.Load(), sub.blkAddr.Load()) {
			continue
		}
		if n := st.releaseDrainedBlocks(sub, nowSec); n > 0 {
			blocks += n
			st.reapSubscriber(pos)
			since++
		}
		if flush != nil && since >= batch {
			flush()
			since = 0
		}
	}
	if flush != nil && since > 0 {
		flush()
	}
	return blocks
}

func (st *cgStore) releaseBlocksLocked(sub *cgSubscriber, nowSec uint32) int {
	addr := sub.blkAddr.Load()
	if addr == 0 {
		return 0
	}
	ap := st.ports.byIP[addr]
	n := 0
	for i := 0; i < cgMaxSubBlocks; i++ {
		b := sub.blocks[i]
		if b.empty() {
			continue
		}
		if ap != nil {
			ap.mu.Lock()
			ap.freeBlock(b.lo, b.hi)
			ap.mu.Unlock()
		}
		st.notifyBlock(natLogBlockFree, sub, addr, b.lo, b.hi, nowSec)
		sub.blocks[i] = cgPortBlock{}
		n++
	}
	// blkAddr and blkIdle are cleared BEFORE the count that gates reaping.
	//
	// nblocks reaching zero is the only thing keeping subscriberRelease and
	// reapSubscriber from freeing this record, so decrementing it first opens a
	// window in which the slot can be freed, reissued, and given a new blkAddr
	// by its new owner — which these two stores would then clobber. The result
	// is a subscriber whose blocks[] is non-empty while blkAddr is zero, and a
	// later release that frees its ranges against the wrong address, clearing
	// another subscriber's grid slots.
	//
	// subSlab.free already clears identity last for exactly this reason; this is
	// the same discipline on the way out.
	sub.blkAddr.Store(0)
	sub.blkIdle.Store(0)
	if n > 0 {
		st.blkLive.Add(int64(-n))
		st.blkFreed.Add(uint64(n))
		sub.nblocks.Add(int32(-n))
	}
	return n
}

// sweepBlocks is the hold-down: a budgeted rotating walk of the subscriber
// slab, releasing the blocks of subscribers that have been drained for longer
// than the configured idle time.
//
// It runs on the CONTROL PLANE, driven by the exporter's one-second ticker, not
// on the packet path.
//
// It used to ride the session wheel's claim, and the arithmetic there did not
// work. The claim of that time granted at most two slot-visits per call and
// demanded cgIndexShards/cgTickSec = 32 a second, so at most ~16 calls a
// second reached this walk however many packets arrived or cores were running.
// At cgBlockSweepBudget = 64 slots each, that is 1024 subscriber slots a second
// for the whole box, and a subscriber needs TWO visits to be released: one to
// stamp blkIdle, one to act on it. Against a 120-second hold-down, a million
// subscribers reclaimed in about 33 minutes and five million in about 2.7
// hours. Worse, it advanced only while packets flowed, so the box with nothing
// to do — the one whose blocks are all idle — is the box that never reclaims
// them.
//
// Off the packet path the budget can be sized from the table instead: a full
// pass within the hold-down at any scale, which is the property the
// configuration promises. The packet path loses an atomic load.
//
// This walk is also what interim re-logging reuses: same iterator, different
// predicate.
func (st *cgStore) sweepBlocks(nowSec uint32) { st.sweepBlocksPaced(nowSec, nil) }

// sweepBlocksPaced is the walk with pauses: it reads three counters of every
// subscriber, which the packet workers write when a session begins and ends, so
// a long walk in one go pulls those lines away from them as the session sweep's
// chunks do (nat_pace.go). pace nil is a walk without pauses.
func (st *cgStore) sweepBlocksPaced(nowSec uint32, pace *cgPacer) {
	if !st.blocks.on() {
		return
	}
	idle := uint32(st.blocks.idleSecs.Load())
	limit := st.subs.watermark()
	if limit == 0 {
		return
	}
	// The budget is sized from the table so a full pass takes about a QUARTER of
	// the hold-down, whatever the table size. That is what turns the configured
	// timeout into an actual bound instead of a lower bound.
	//
	// The bound is idle + 2P, not idle, and the two passes are unavoidable. A
	// subscriber that drains at T is not noticed until the next visit, up to one
	// pass P later, and that visit only STAMPS the moment it was observed idle.
	// Releasing needs a further visit after the timer has run, up to another P.
	// So with P = idle/4 a drained subscriber's blocks come back between one and
	// one and a half hold-downs after it stopped, and never later.
	//
	// The cost is atomic loads on the control plane: at five million subscribers
	// and a 120-second hold-down this is ~167k slots a tick, a fraction of a
	// millisecond, once a second, off the packet path entirely.
	budget := int(limit) * 4 / int(max32(idle, 1))
	if budget < cgBlockSweepBudget {
		budget = cgBlockSweepBudget
	}
	pos := st.blkCursor.Load()
	every := cgBlockPauseEvery(budget)
	for i := 0; i < budget; i++ {
		if pace != nil && i%every == every-1 && i != budget-1 {
			pace.pause()
		}
		if pos >= limit {
			pos = 0
		}
		sub := st.subs.at(pos)
		pos++
		if sub == nil || sub.nblocks.Load() == 0 {
			continue
		}
		// Still working: not idle, nothing to reclaim.
		if sub.ports.Load() > 0 || sub.sessions.Load() > 0 {
			if sub.blkIdle.Load() != 0 {
				sub.blkIdle.Store(0)
			}
			continue
		}
		since := sub.blkIdle.Load()
		if since == 0 {
			sub.blkIdle.Store(nowSec)
			continue
		}
		if nowSec < since {
			// The clock stepped backward past the moment this subscriber
			// drained — nowSec clamps at the epoch, so this is reachable with an
			// ordinary large NTP correction. Unsigned, nowSec-since would be a
			// number near 2^32, sail past every hold-down, and release the blocks
			// of every idle subscriber on the box in one sweep: a burst of
			// release records, and every one of those subscribers re-allocating
			// a different range on its next packet. Re-stamp and start the
			// hold-down again from here.
			sub.blkIdle.Store(nowSec)
			continue
		}
		if nowSec-since < idle {
			continue
		}
		if st.releaseIdleBlocks(sub, since, nowSec) > 0 {
			st.reapSubscriber(pos - 1)
		}
	}
	st.blkCursor.Store(pos)
}

// cgBlockSweepBudget is the FLOOR on how many subscriber slots one sweep call
// inspects. The real budget scales with the table so a full pass fits inside the
// hold-down; this keeps a small table responsive without the division deciding
// it. The work per slot is two atomic loads in the common "not idle" case.
const cgBlockSweepBudget = 64

// max32 is a local helper; the generic builtin is avoided here to keep this
// file readable against the rest of the package.
func max32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// SweepBlocks advances the port-block hold-down by one tick's worth of work.
//
// Exported because the walk lives on the control plane now: the runner's
// one-second drain ticker calls it. That is what makes reclaim independent of
// packet rate, so a box whose subscribers have all gone idle — precisely the box
// with blocks to reclaim — actually reclaims them.
//
// Returns the number of blocks released, for observability and for tests that
// need to know a pass did something.
func (h *CGStoreHandle) SweepBlocks() int {
	if h == nil || h.st == nil {
		return 0
	}
	st := h.st
	before := st.blkLive.Load()
	st.sweepBlocks(st.nowSec(time.Now().UnixNano()))
	if n := before - st.blkLive.Load(); n > 0 {
		return int(n)
	}
	return 0
}

// SweepBlocksPaced is SweepBlocks with short pauses in a long walk, for the
// runner's ticker. stop ends the pauses when it is closed; the walk itself is
// short and goes on to its end.
func (h *CGStoreHandle) SweepBlocksPaced(stop <-chan struct{}) int {
	if h == nil || h.st == nil {
		return 0
	}
	st := h.st
	before := st.blkLive.Load()
	var pace cgPacer
	// A session sweep that is behind waits for this walk: no pauses then.
	pace.begin(st.sweepOnTime(st.nowTick(time.Now().UnixNano())), stop, nil)
	st.sweepBlocksPaced(st.nowSec(time.Now().UnixNano()), &pace)
	if n := before - st.blkLive.Load(); n > 0 {
		return int(n)
	}
	return 0
}

// SweepBlocksAt is SweepBlocks at a caller-supplied store-second, for tests that
// drive simulated time rather than waiting on a wall clock.
func (h *CGStoreHandle) SweepBlocksAt(nowSec uint32) int {
	if h == nil || h.st == nil {
		return 0
	}
	before := h.st.blkLive.Load()
	h.st.sweepBlocks(nowSec)
	if n := before - h.st.blkLive.Load(); n > 0 {
		return int(n)
	}
	return 0
}

// CGSweepInterval is how often the owner of a store calls SweepSessions.
const CGSweepInterval = time.Second / cgSweepHz

// SweepSessions does the session expiry that the clock owes, and reports how many
// sessions ended. The owner of the store calls it every CGSweepInterval, off the
// packet path. It is ALL of the scheduled expiry: a packet worker does none, so
// in a store that nobody sweeps no session ends, and no port or port block comes
// back. The runner starts a ticker with every store it makes (startNATBlockSweep).
// A store that a Dataplane makes for itself, with no runner, has none: its owner
// sweeps it, or its sessions stay (a test, a benchmark).
//
// One call does an eighth of a second's work: the positions of the wheel that
// have fallen due since the last, and a share of those left over. It holds a
// shard's lock for cgSweepChunk sessions at a time, without a pause
// between them.
func (h *CGStoreHandle) SweepSessions() int {
	if h == nil || h.st == nil {
		return 0
	}
	return h.st.sweepSessions(h.st.nowTick(time.Now().UnixNano()), cgSweepHz)
}

// SweepSessionsPaced is SweepSessions with a pause after each of those holds while
// the sweep is on time, so that the packet workers are not slowed by a tick's
// work in a row (nat_pace.go). It is the one for a ticker beside running
// workers. stop ends the pauses when it is closed: the tick then ends as fast
// as one without them.
func (h *CGStoreHandle) SweepSessionsPaced(stop <-chan struct{}) int {
	if h == nil || h.st == nil {
		return 0
	}
	return h.st.sweepSessionsPaced(func() uint64 { return h.st.nowTick(time.Now().UnixNano()) }, cgSweepHz, stop)
}

// SweepSessionsAt is SweepSessions at a caller-supplied store-second, for tests
// driving simulated time. It does the work of a whole second, for a caller that
// comes once a second: all that the schedule owes by the end of that second.
func (h *CGStoreHandle) SweepSessionsAt(nowSec uint32) int {
	if h == nil || h.st == nil {
		return 0
	}
	return h.st.sweepSessions(cgLastTick(nowSec), 1)
}

// cgLastTick is the last tick of a store-second.
func cgLastTick(nowSec uint32) uint64 { return uint64(nowSec)*cgSweepHz + cgSweepHz - 1 }
