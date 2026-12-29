package dataplane

// The NAT attribution event stream: what the store reports, and the buffer it
// reports into.
//
// The store must not know how an event is encoded or where it goes — that is
// the exporter's job, above this package — so this is a seam rather than a
// direct call. Equally important, the whole path has to cost nothing when
// nobody is logging, which is the common case: an atomic pointer load and a
// nil test.
//
// Buffering policy, and the failure this design is chosen to avoid: a collector
// that goes away must never stall forwarding, and an event that cannot be
// buffered must never disappear quietly. A silent drop is the worst available
// behaviour for a stream whose entire purpose is attribution: an operator
// discovers the gap when they try to answer an abuse report about it. Here a
// full buffer increments a counter that `show nat logging` and /metrics both
// report.

import (
	"sync"
	"sync/atomic"
	"time"
)

// NATLogKind identifies what happened. The numbering is ours; the mapping to
// RFC 8158 natEvent code points and to syslog MSGIDs belongs to the encoders.
type NATLogKind uint8

const (
	NATLogBlockAlloc  NATLogKind = iota + 1 // subscriber was given a port block
	NATLogBlockFree                         // subscriber's port block went back
	NATLogBlockActive                       // interim re-log of a live block
	NATLogPoolExhaust                       // an address pool ran out
	NATLogQuota                             // a subscriber hit a configured limit
	NATLogPCPMap                            // a PCP client pinned one external port
	NATLogPCPUnmap                          // the pin was released, expired, or cleared
)

// natLogKind aliases retained for the store's internal call sites.
const (
	natLogBlockAlloc  = NATLogBlockAlloc
	natLogBlockFree   = NATLogBlockFree
	natLogBlockActive = NATLogBlockActive
)

func (k NATLogKind) String() string {
	switch k {
	case NATLogBlockAlloc:
		return "block-alloc"
	case NATLogBlockFree:
		return "block-free"
	case NATLogBlockActive:
		return "block-active"
	case NATLogPoolExhaust:
		return "pool-exhausted"
	case NATLogQuota:
		return "quota-exceeded"
	case NATLogPCPMap:
		return "pcp-map"
	case NATLogPCPUnmap:
		return "pcp-unmap"
	}
	return "unknown"
}

// NATLogEvent is one attribution record. Fixed size and pointer-free so the
// buffers are plain preallocated arrays: appending is a bounded array write,
// never an allocation.
//
// There is no session start time here because cgSession does not carry one — it
// holds only lastSeen, and widening it past 64 bytes would cost the hot path a
// cache line to serve a cold feature. Events are timestamped when emitted
// instead, which for block events (minutes to hours long) is far finer than the
// thing being described.
type NATLogEvent struct {
	Kind    NATLogKind
	Proto   uint8 // PCP events only: blocks are protocol-agnostic
	PortLo  uint16
	PortHi  uint16
	InAddr  uint32 // subscriber
	VRF     uint32
	ExtAddr uint32
	NowSec  uint32 // store-relative; the exporter stamps wall clock on emit
	Limit   uint32 // quota events: the limit that was hit
}

type natLogEvent = NATLogEvent

// natLogSink receives events from the store.
type natLogSink interface {
	// emit must not block and must not allocate. It is called from forwarding
	// workers, and from the control plane during teardown.
	emit(natLogEvent)
}

// --- the buffer -------------------------------------------------------------

// natLogShards is how many independent buffers events are spread across.
//
// Sharding rather than one buffer because the emit path is shared by every
// worker; sharding by subscriber rather than by worker because the store has no
// worker identity to key on (a session can be created by one worker and swept
// by another), and a subscriber's events are what an exporter would want kept
// in order anyway.
const natLogShards = 16

// NATLogShards is natLogShards for callers outside this package: the runner
// paces its control-plane walks against the per-shard capacity, and guessing at
// it there is how a pacing bound silently stops matching the buffer.
const NATLogShards = natLogShards

// natLogShard is one buffer. A mutex, not a lock-free ring: block events happen
// once per hundred-odd ports, so the emit path here is nowhere near the
// per-packet path, and sixteen shards make contention immeasurable even if
// per-session logging is turned on. Lock-free per-worker buffers pay off when
// events are per-session by default, which ours are not.
type natLogShard struct {
	mu      sync.Mutex
	buf     []natLogEvent
	n       int
	dropped uint64
	// Pad to a full 128 bytes: mutex(8) + slice(24) + int(8) + uint64(8) = 48,
	// so 80 bytes of padding. The original [40]byte made the struct 88 — not a
	// multiple of a cache line, so adjacent shards shared one and the padding
	// achieved the opposite of its purpose. 128 also clears the adjacent-line
	// prefetcher.
	_ [80]byte
}

// natLogBuffer is the store's event sink: bounded, countable, and drainable
// from the control plane without touching a worker.
type natLogBuffer struct {
	shards  [natLogShards]natLogShard
	emitted atomic.Uint64
	dropped atomic.Uint64
	// droppedRecords and droppedRefusals split `dropped` by what was lost.
	// Only the first is a hole in attribution; the second is a bounded,
	// attacker-provokable side effect of the half-shard reservation.
	droppedRecords  atomic.Uint64
	droppedRefusals atomic.Uint64
}

// newNATLogBuffer preallocates capacity events, split across the shards.
func newNATLogBuffer(capacity int) *natLogBuffer {
	if capacity < natLogShards {
		capacity = natLogShards
	}
	per := (capacity + natLogShards - 1) / natLogShards
	b := &natLogBuffer{}
	for i := range b.shards {
		b.shards[i].buf = make([]natLogEvent, per)
	}
	return b
}

func (b *natLogBuffer) emit(e natLogEvent) {
	sh := &b.shards[mix32(e.InAddr)&(natLogShards-1)]
	// Refusal events may only fill HALF a shard. Block lifecycle records are the
	// attribution itself and get the whole thing, so a burst of refusals — which
	// a subscriber can produce at packet rate simply by sitting at its own limit
	// — can never evict another subscriber's port-block records. Without this the
	// exporter's careful "block records are never rate limited" policy is a lie:
	// the records are gone before the exporter ever sees them.
	limit := len(sh.buf)
	refusal := false
	switch e.Kind {
	case NATLogPoolExhaust, NATLogQuota:
		limit /= 2
		refusal = true
	}
	sh.mu.Lock()
	if sh.n >= limit {
		sh.dropped++
		sh.mu.Unlock()
		b.dropped.Add(1)
		// Counted apart as well as together. A refusal flood is bounded by the
		// half-shard reservation and drops only refusals, while a dropped BLOCK
		// record is a permanent hole in attribution — the thing the docs tell
		// operators to alert on. Sharing one counter lets anyone who can provoke
		// refusals drive that alert indefinitely without ever costing a single
		// attribution record, which trains the operator to ignore it.
		if refusal {
			b.droppedRefusals.Add(1)
		} else {
			b.droppedRecords.Add(1)
		}
		return
	}
	sh.buf[sh.n] = e
	sh.n++
	sh.mu.Unlock()
	b.emitted.Add(1)
}

// drain moves buffered events into dst and returns how many were taken. dst is
// the caller's reusable slice, so a drain allocates nothing.
//
// Partial drains are fine and expected: what does not fit stays buffered and
// comes out on the next call, which is why a slow exporter costs latency rather
// than records.
func (b *natLogBuffer) drain(dst []natLogEvent) int {
	n := 0
	for i := range b.shards {
		if n >= len(dst) {
			break
		}
		sh := &b.shards[i]
		sh.mu.Lock()
		take := sh.n
		if take > len(dst)-n {
			take = len(dst) - n
		}
		copy(dst[n:], sh.buf[:take])
		// Shift the remainder down rather than dropping it.
		if take < sh.n {
			copy(sh.buf, sh.buf[take:sh.n])
		}
		sh.n -= take
		sh.mu.Unlock()
		n += take
	}
	return n
}

// pending reports how many events are buffered, for the queue-depth gauge.
func (b *natLogBuffer) pending() int {
	n := 0
	for i := range b.shards {
		sh := &b.shards[i]
		sh.mu.Lock()
		n += sh.n
		sh.mu.Unlock()
	}
	return n
}

// --- store wiring -----------------------------------------------------------

// setLogSink installs (or removes, with nil) the event sink.
func (st *cgStore) setLogSink(s natLogSink) {
	if s == nil {
		st.logSink.Store(nil)
		return
	}
	st.logSink.Store(&s)
}

func (st *cgStore) logging() bool { return st.logSink.Load() != nil }

// notifyBlock reports a port-block lifecycle event. A pointer load and a branch
// when no sink is installed.
func (st *cgStore) notifyBlock(kind NATLogKind, sub *cgSubscriber, extAddr uint32, lo, hi uint16, nowSec uint32) {
	p := st.logSink.Load()
	if p == nil || sub == nil {
		return
	}
	(*p).emit(natLogEvent{
		Kind:    kind,
		InAddr:  sub.inAddr.Load(),
		VRF:     sub.vrf.Load(),
		ExtAddr: extAddr,
		PortLo:  lo,
		PortHi:  hi,
		NowSec:  nowSec,
	})
}

// logSinkHolder is the store field's type; kept here so nat_cgstore.go does not
// have to know about logging at all.
type logSinkHolder = atomic.Pointer[natLogSink]

// --- the control-plane handle ----------------------------------------------

// NATLogStats is what `show nat logging` and /metrics report about the buffer
// itself, as opposed to the collectors above it.
type NATLogStats struct {
	Enabled  bool   `json:"enabled"`
	Capacity int    `json:"capacity"`
	Pending  int    `json:"pending"`
	Emitted  uint64 `json:"emitted"`
	Dropped  uint64 `json:"dropped"`
	// DroppedRecords is the half that matters: attribution records lost to a
	// full buffer, which is a permanent hole. DroppedRefusals is the other half,
	// bounded by the half-shard reservation and provokable by anyone who can
	// cause refusals — alerting on the two together lets that traffic bury the
	// signal.
	DroppedRecords  uint64 `json:"droppedRecords"`
	DroppedRefusals uint64 `json:"droppedRefusals"`
}

// EnableNATLogging installs an event buffer of the given capacity, replacing
// any existing one. Capacity is in events.
func (h *CGStoreHandle) EnableNATLogging(capacity int) {
	if h == nil || h.st == nil {
		return
	}
	h.st.mu.Lock()
	defer h.st.mu.Unlock()
	buf := newNATLogBuffer(capacity)
	h.st.logBuf.Store(buf)
	h.st.setLogSink(buf)
}

// DisableNATLogging removes the sink. Events stop being produced at the source
// rather than being produced and thrown away.
func (h *CGStoreHandle) DisableNATLogging() {
	if h == nil || h.st == nil {
		return
	}
	h.st.mu.Lock()
	defer h.st.mu.Unlock()
	h.st.setLogSink(nil)
	h.st.logBuf.Store(nil)
}

// DrainNATLog moves buffered events into dst, returning how many were taken.
func (h *CGStoreHandle) DrainNATLog(dst []NATLogEvent) int {
	if h == nil || h.st == nil {
		return 0
	}
	buf := h.st.logBuf.Load()
	if buf == nil {
		return 0
	}
	return buf.drain(dst)
}

// InjectNATLogEvent puts a synthetic event into the buffer, as if the
// dataplane had produced it.
//
// This exists for `teractl test nat logging`: the fastest way for an operator
// to find out whether records actually reach their collector is to send one on
// demand, rather than waiting for a subscriber to fill a block and then
// wondering which half of the pipeline is broken. It is the difference between
// "the config looks right" and "I watched a record arrive".
//
// Reports false when logging is not configured, so the caller can say so
// rather than silently succeeding.
func (h *CGStoreHandle) InjectNATLogEvent(e NATLogEvent) bool {
	if h == nil || h.st == nil {
		return false
	}
	buf := h.st.logBuf.Load()
	if buf == nil {
		return false
	}
	if e.NowSec == 0 {
		// Otherwise the record is stamped at store construction — hours stale on
		// a long-running box, and invisible in the collector's recent view,
		// which is exactly where an operator looks after running this.
		e.NowSec = h.st.nowSec(time.Now().UnixNano())
	}
	buf.emit(e)
	return true
}

// Epoch is the wall-clock instant the store's relative timestamps count from.
//
// Sessions and events carry seconds since this point rather than absolute time,
// because a cgSession is 64 bytes and one cache line and a wall-clock stamp
// does not fit in either. The exporter converts on the way out, which is the
// only place absolute time is needed.
func (h *CGStoreHandle) Epoch() time.Time {
	if h == nil || h.st == nil {
		return time.Time{}
	}
	return time.Unix(0, h.st.epoch)
}

// NATLogStats reports the buffer's state.
func (h *CGStoreHandle) NATLogStats() NATLogStats {
	if h == nil || h.st == nil {
		return NATLogStats{}
	}
	buf := h.st.logBuf.Load()
	if buf == nil {
		return NATLogStats{}
	}
	capacity := 0
	for i := range buf.shards {
		capacity += len(buf.shards[i].buf)
	}
	return NATLogStats{
		Enabled:         true,
		Capacity:        capacity,
		Pending:         buf.pending(),
		Emitted:         buf.emitted.Load(),
		Dropped:         buf.dropped.Load(),
		DroppedRecords:  buf.droppedRecords.Load(),
		DroppedRefusals: buf.droppedRefusals.Load(),
	}
}

// NATBlockStats reports dynamic port-block allocation, for `show nat` and the
// pool metrics.
type NATBlockStats struct {
	Enabled   bool   `json:"enabled"`
	Size      int    `json:"size"`
	MaxBlocks int    `json:"maxBlocks"`
	IdleSecs  int    `json:"idleSecs"`
	Live      int64  `json:"live"`
	Freed     uint64 `json:"freed"`
}

func (h *CGStoreHandle) NATBlockStats() NATBlockStats {
	if h == nil || h.st == nil {
		return NATBlockStats{}
	}
	st := h.st
	return NATBlockStats{
		Enabled:   st.blocks.on(),
		Size:      int(st.blocks.size.Load()),
		MaxBlocks: int(st.blocks.maxBlk.Load()),
		IdleSecs:  int(st.blocks.idleSecs.Load()),
		Live:      st.blkLive.Load(),
		Freed:     st.blkFreed.Load(),
	}
}

// notifyQuota reports a subscriber refused by one of its own limits, carrying
// the limit so the record says what to change rather than merely that something
// broke.
//
// Rate limiting happens above this, at the exporter, not here: the store's job
// is to report what happened, and a refusal that is dropped for being too
// frequent should be dropped by something that can COUNT the drops. A fixed
// limit at the source would make a burst of refusals invisible rather than
// summarised.
func (st *cgStore) notifyQuota(sub *cgSubscriber, limit, nowSec uint32) {
	p := st.logSink.Load()
	if p == nil || sub == nil {
		return
	}
	if !sub.refusalDue(nowSec) {
		return
	}
	(*p).emit(natLogEvent{
		Kind:   NATLogQuota,
		InAddr: sub.inAddr.Load(),
		VRF:    sub.vrf.Load(),
		Limit:  limit,
		NowSec: nowSec,
	})
}

// notifyAllocFailure reports a port allocation that failed, choosing the right
// event for the reason.
//
// A subscriber that has taken all the blocks its cap allows is a QUOTA
// condition, not an exhausted pool: reporting it as exhaustion sends an
// operator to check a pool that has plenty of room. It also carries the
// subscriber's address so the event shards with that subscriber's other
// records instead of piling every exhaustion event into shard 0.
func (st *cgStore) notifyAllocFailure(sub *cgSubscriber, inAddr, extAddr, nowSec uint32) {
	p := st.logSink.Load()
	if p == nil {
		return
	}
	if sub != nil && st.blocks.on() {
		if maxBlk := st.blocks.maxBlk.Load(); maxBlk > 0 && sub.nblocks.Load() >= maxBlk {
			st.notifyQuota(sub, uint32(maxBlk)*uint32(st.blocks.size.Load()), nowSec)
			return
		}
	}
	// The rate limit is keyed off a table that outlives the subscriber RECORD,
	// not off the record itself.
	//
	// sub.refusalDue was the whole limiter, and on this path it does not limit
	// anything. When the pool or the grid is exhausted the create unwinds and
	// subscriberRelease frees the subscriber slot — sessions, ports and blocks
	// are all zero — which zeroes lastRefusal with it. The next packet from the
	// same inside address creates a fresh record with a fresh clock and emits
	// again, so it was one refusal event per new-flow PACKET from ONE address:
	// the original log-suppression flood at a sixteenth of the attacker's cost,
	// on the path an attacker can most easily reach.
	//
	// The quota refusals the first round fixed are genuinely fixed, because
	// those leave the record alive (ports or sessions are non-zero) so its clock
	// survives. Only the exhaustion path recycles, and that is exactly the path
	// an attacker drives.
	if !st.exhaustDue(inAddr, nowSec) {
		return
	}
	(*p).emit(natLogEvent{
		Kind:    NATLogPoolExhaust,
		InAddr:  inAddr,
		ExtAddr: extAddr,
		NowSec:  nowSec,
	})
}

// InterimReLog re-emits a block-active record for every live port block, up to
// budget subscribers per call, and reports how many it emitted.
//
// This is the loss-insurance Juniper calls PORT_BLOCK_ACTIVE and nobody else
// copies. Over UDP a lost allocation record leaves a subscriber unattributable
// for the whole life of its block — which can be hours — and no care at the
// exporter recovers a datagram the network dropped. Periodically restating live
// blocks converts a lossy stream into an eventually-consistent one: every
// archive window then holds at least one record per live block.
//
// It runs on the control plane, walking a bounded slice of the subscriber slab
// per call, so a million-subscriber table costs a predictable trickle rather
// than one enormous burst — and, unlike the hold-down sweep, it does not depend
// on packets arriving to make progress.
func (h *CGStoreHandle) InterimReLog(budget int) int {
	if h == nil || h.st == nil {
		return 0
	}
	st := h.st
	if st.logSink.Load() == nil || !st.blocks.on() {
		return 0
	}
	limit := st.subs.watermark()
	if limit == 0 {
		return 0
	}
	nowSec := st.nowSec(time.Now().UnixNano())
	// Never walk further than one full pass in a single call. Without this a
	// budget larger than the table wraps and restates the same subscribers over
	// and over — on a small table a generous budget would emit hundreds of
	// duplicate records for the same block, which is precisely the flood the
	// pacing exists to prevent.
	if budget > int(limit) {
		budget = int(limit)
	}
	if budget <= 0 {
		return 0
	}
	// Claim the slots this call walks before walking them. The cursor used to
	// be loaded here and stored after the loop, so two walkers that overlapped
	// started from the same slot and the later store moved the cursor BACK:
	// the low slots were restated twice and as many high ones were not reached
	// in that pass. Advancing the cursor first, by compare-and-swap, gives each
	// caller a slice of its own. The value stored may equal limit; it wraps on
	// the next call, so slots added since are walked rather than skipped.
	var pos uint32
	for {
		cur := st.interimCursor.Load()
		pos = cur
		if pos >= limit {
			pos = 0
		}
		next := pos + uint32(budget)
		if next > limit {
			next -= limit
		}
		if st.interimCursor.CompareAndSwap(cur, next) {
			break
		}
	}
	emitted := 0
	for i := 0; i < budget; i++ {
		if pos >= limit {
			pos = 0
		}
		sub := st.subs.at(pos)
		pos++
		if sub == nil || sub.nblocks.Load() == 0 {
			continue
		}
		emitted += st.reLogSubscriber(sub, nowSec)
	}
	return emitted
}

// reLogSubscriber restates one subscriber's live blocks.
//
// It takes the subscriber's STRIPE lock, not just its block lock, because
// subSlab.free zeroes the whole record — including blkLock itself — while
// holding only the stripe lock. Walking with the block lock alone races that
// memset: the lock word can be reset under a holder, mutual exclusion is lost,
// and after the slot is reused the walk emits block-active records naming a
// DIFFERENT subscriber. A wrong attribution record is the one thing this
// feature exists to prevent, so the walk takes the lock that actually guards
// the record's lifetime.
//
// blkAddr is read inside the block lock as well: read outside it, a subscriber
// whose first block lands between the two would be restated with XSADDR 0.0.0.0
// — and an interim record exists precisely for the case where it is the only
// record a collector ever sees.
func (st *cgStore) reLogSubscriber(sub *cgSubscriber, nowSec uint32) int {
	// The identity is read atomically to choose the lock — a bootstrap that
	// cannot itself be done under the lock — and re-read once held, so a slot
	// recycled in the window is skipped rather than restated under a new
	// owner's name.
	inAddr := sub.inAddr.Load()
	if inAddr == 0 {
		return 0
	}
	lk := &st.subLocks[mix32(inAddr)&(cgMapLockShards-1)]
	lk.Lock()
	defer lk.Unlock()
	if sub.inAddr.Load() != inAddr {
		return 0
	}

	sub.blkAcquire()
	defer sub.blkRelease()

	addr := sub.blkAddr.Load()
	if addr == 0 {
		return 0
	}
	n := 0
	for j := 0; j < cgMaxSubBlocks; j++ {
		b := sub.blocks[j]
		if b.empty() {
			continue
		}
		st.notifyBlock(NATLogBlockActive, sub, addr, b.lo, b.hi, nowSec)
		n++
	}
	return n
}

// InterimSubscribers reports how many subscriber slots the interim walk has to
// cover, so the caller can pace a full pass over the configured interval.
func (h *CGStoreHandle) InterimSubscribers() int {
	if h == nil || h.st == nil {
		return 0
	}
	return int(h.st.subs.watermark())
}

// DrainForShutdown emits a release record for every live port block and clears
// them, for use when the store is being retired.
//
// Without it a store replacement leaves every open block with an allocation
// record and no matching release, so a collector's view of who holds what
// diverges permanently from reality. buildNATStore drops the old store on the
// floor when the pool shape changes (runner/nat.go), and Clear flushes the
// table from the control plane; both need this.
// flush is called between batches so the records reach the collectors instead
// of overflowing the buffer; it may be nil when the caller does not care.
func (h *CGStoreHandle) DrainForShutdown(flush func()) int {
	if h == nil || h.st == nil {
		return 0
	}
	st := h.st
	if st.logSink.Load() == nil {
		return 0
	}
	return st.releaseAllBlocks(flush)
}

// AllocPortsForTest drives n real port allocations for one subscriber, exactly
// as the packet path would, and reports how many succeeded.
//
// This is test support, and it is exported reluctantly: the runner package
// cannot reach the store's internals, and the regression tests that matter most
// here — that a logging reconfiguration does not release a LIVE subscriber's
// blocks — have to observe real allocator state from outside this package.
// Nothing in the daemon calls it. The ports belong to no mapping, and each keeps a session
// reserved that is none, so Verify finds the subscriber's counts wrong after it.
func (h *CGStoreHandle) AllocPortsForTest(inAddr uint32, n int) int {
	if h == nil || h.st == nil {
		return 0
	}
	st := h.st
	ok := 0
	for i := 0; i < n; i++ {
		idx, sub, acquired := st.subscriberAcquire(inAddr, 0, 1)
		if !acquired {
			break
		}
		if !st.reservePort(sub, 1) {
			st.giveUp(idx)
			break
		}
		if _, _, allocated := st.allocPort(sub, sub.pairAddr.Load(), inAddr, 0, true, 1); !allocated {
			sub.ports.Add(-1)
			st.giveUp(idx)
			break
		}
		st.bookDone.Add(1) // of subscriberAcquire: the reservation is kept
		if sub.pairAddr.Load() == 0 {
			sub.pairAddr.CompareAndSwap(0, sub.blkAddr.Load())
		}
		ok++
	}
	return ok
}

// cgExhaustSlots sizes the exhaustion rate-limit table. A power of two so the
// index is a mask, and large enough that ordinary collisions between real
// subscribers are rare while the memory is trivial (16k x 4 bytes).
const cgExhaustSlots = 1 << 14

// exhaustDue reports whether an exhaustion refusal for this inside address may
// be emitted, at most one per address per second.
//
// The state lives in a fixed table hashed by inside address rather than on the
// subscriber record, because the record's lifetime is controlled by the very
// thing being rate limited: a refused create frees it, and a freed record has a
// zeroed clock. A limiter whose state can be reset by the flood it is limiting
// is not a limiter.
//
// A fixed table means two inside addresses can share a slot and one can suppress
// the other's refusal for a second. That is the right trade: refusals are a
// symptom, they are counted whether or not they are logged, and the alternative
// is an unbounded per-address map an attacker fills by choosing addresses.
func (st *cgStore) exhaustDue(inAddr, nowSec uint32) bool {
	slot := &st.exhaustAt[mix32(inAddr)&(cgExhaustSlots-1)]
	last := slot.Load()
	if last == nowSec {
		return false
	}
	// A backward clock step leaves `last` in the future. Emitting is the right
	// answer there: the alternative is a limiter wedged shut for the size of the
	// step, which is the failure mode that hides an exhaustion event.
	return slot.CompareAndSwap(last, nowSec)
}
