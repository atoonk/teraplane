package dataplane

import "sync/atomic"

// The flow expiry wheel (M1, docs/DESIGN-DPI.md §4.2).
//
// A per-shard lazy timer wheel, carried over from nat_wheel.go with its
// hard-won properties intact:
//
//   - A packet touch NEVER moves a record. touch() stores lastSeen and nothing
//     else; the sweeper recomputes the deadline on visit and re-files. Moving
//     records on every packet is what makes a wheel expensive.
//   - Two clock-paced cursors over one schedule: the datapath sweeps
//     opportunistically with a small budget, and a control-plane ticker
//     guarantees progress. With one cursor the datapath claimed all owed
//     visits with its small budget and expiry collapsed to a fraction of its
//     ceiling (nat_wheel.go:167); with no control-plane cursor a quiet box
//     never expires anything at all (natsweep.go:1-30).
//   - A pending bitmap so a budget-limited visit is retried in the next tick
//     rather than waiting a full revolution.
//   - Every filing goes through linkLockedAvoiding and unlinkLocked, and a
//     record records WHERE it is filed (wheelSlot). Pushing onto a second chain without
//     unlinking from the first is commit be4aec0's session-wrap bug: the old
//     chain is severed and, when the two slots coincide, the record becomes
//     its own successor and is freed once per lap.
//
// The wheel is guarded by the owning index shard's lock — no separate lock.

const (
	flowWheelSlots = 1024
	flowTickSec    = 8   // seconds per slot; horizon = 8192s
	flowRevisitSec = 512 // cap on unexamined time for a long-lived record

	flowSweepSlotBudget   = 2   // datapath: slots per call
	flowSweepRecordBudget = 128 // datapath: records per slot visit
	flowCPSweepBudget     = 256 // control plane: slots per tick
	flowCPSweepRecBudget  = 4096
	flowUnlinkWalkBudget  = 256 // bounded chain walk; unlink is on the packet path
	flowWheelShards       = natStoreShards
)

// flowWheel is one wheel per index shard, each a slot array of chain heads
// plus a bitmap of slots that still owe work.
type flowWheelG[A flowAddr[A]] struct {
	shards [flowWheelShards]flowWheelShard
	sched  flowSched
}

type flowWheel = flowWheelG[addr4]

type flowWheelShard struct {
	slots [flowWheelSlots]uint32
	// pending is written only under this shard's lock, but it is READ without
	// it by drainPending on every other worker, so the words are atomic. The
	// lock makes the read-modify-write safe; the atomics make the concurrent
	// read legal. The race soak found this one: a plain word, a comment
	// claiming a lock the reader never took.
	pending [flowWheelSlots / 64]atomic.Uint64
	_       [40]byte
}

func newFlowWheelG[A flowAddr[A]]() *flowWheelG[A] {
	w := &flowWheelG[A]{}
	for i := range w.shards {
		for j := range w.shards[i].slots {
			w.shards[i].slots[j] = idxNil
		}
	}
	return w
}

// flowSched paces both cursors against the wall clock. Each advances at
// flowWheelShards/flowTickSec visits per second, so one full revolution takes
// exactly the horizon regardless of packet rate.
type flowSched struct {
	base     atomic.Int64  // unix seconds at which position 0 was due
	cursor   atomic.Uint64 // datapath position
	cpCursor atomic.Uint64 // control-plane position
	started  atomic.Bool
}

func (s *flowSched) start(nowUnix int64) {
	if s.started.CompareAndSwap(false, true) {
		s.base.Store(nowUnix)
	}
}

// owed returns how many positions the given cursor may advance now, and the
// position to start from.
func (s *flowSched) owed(nowUnix int64, cp bool) (from uint64, n uint64) {
	base := s.base.Load()
	if base == 0 {
		return 0, 0
	}
	elapsed := nowUnix - base
	if elapsed < 0 {
		// Clock stepped backward: rebase rather than sweep the whole wheel.
		s.base.Store(nowUnix)
		return 0, 0
	}
	due := uint64(elapsed) * flowWheelShards / flowTickSec
	c := &s.cursor
	if cp {
		c = &s.cpCursor
	}
	cur := c.Load()
	if due <= cur {
		return cur, 0
	}
	return cur, due - cur
}

func (s *flowSched) advance(cp bool, to uint64) {
	if cp {
		s.cpCursor.Store(to)
	} else {
		s.cursor.Store(to)
	}
}

// slotFor picks the slot a record is filed in, given its deadline. Records
// further out than the horizon are filed at the revisit cap so nothing is ever
// unexamined for longer than flowRevisitSec.
func slotFor(nowSec, deadline uint32) uint32 {
	d := deadline
	if d < nowSec {
		d = nowSec
	}
	ahead := d - nowSec
	if ahead > flowRevisitSec {
		ahead = flowRevisitSec
	}
	return ((nowSec + ahead) / flowTickSec) % flowWheelSlots
}

// insert files a new record, for its creator. h is the hash of its forward
// key. Takes the shard write lock itself.
func (w *flowWheelG[A]) insert(ft *flowTableG[A], idx, h, nowSec uint32) {
	sh := ft.index.shardFor(h)
	sh.mu.Lock()
	w.linkLockedAvoiding(ft, w.shardOfHash(h), idx, nowSec, idxNil)
	ft.expFiled(idx, h)
	sh.mu.Unlock()
}

// shardOfHash is the wheel shard of a record whose forward key hashes to h.
func (w *flowWheelG[A]) shardOfHash(h uint32) *flowWheelShard {
	return &w.shards[(h>>24)&(flowWheelShards-1)]
}

// wheelShardOf maps a record to its wheel shard — the same shard its forward
// key indexes into, so one lock covers both.
func (w *flowWheelG[A]) shardOf(ft *flowTableG[A], idx uint32) *flowWheelShard {
	f := ft.slab.at(idx)
	return w.shardOfHash(ft.index.key.keyOf(f, false).hash())
}

// linkLockedAvoiding files a record into the slot its deadline implies, never
// into the slot named by `vacating` (idxNil: any). The caller holds the record's
// index shard write lock, and ws is the wheel shard that goes with it. A record
// must be unlinked first: this asserts that by refusing to file a record that
// claims to be filed somewhere already. Only its creator files a record for the
// first time (createInit).
//
// The sweeper re-files a live record it just unlinked, and its deadline is
// frequently within the same 8-second tick it is being swept from — the slot
// arithmetic then hands back the very slot the cursor is leaving, which the
// cursor will not return to for a full revolution (8192s). A record whose
// timeout is 300s would then live for over two hours. Bumping one slot forward
// costs at most one tick of imprecision on the expiry deadline and is what
// makes the lazy wheel actually lazy rather than leaky.
func (w *flowWheelG[A]) linkLockedAvoiding(ft *flowTableG[A], ws *flowWheelShard, idx uint32, nowSec, vacating uint32) {
	f := ft.slab.at(idx)
	if f.wheelSlot != idxNil {
		return // already filed; the sweeper re-files on visit
	}
	deadline := f.lastSeen.Load() + ft.timeouts.forState(f.state.Load())
	slot := slotFor(nowSec, deadline)
	// Never the slot the clock is in. The control-plane cursor walks that slot
	// shard by shard through the tick, so in the shards it has already passed
	// a record filed there is behind the cursor: nothing looks at it again
	// until the datapath cursor reaches it, which takes traffic, or the wheel
	// comes round. Only a deadline inside the current tick lands there, which
	// means a timeout shorter than a tick (`icmp 5`): one flow in eight
	// created in the second second of a tick and one in four in the third
	// stayed listed long after their timeout. The next slot is always ahead
	// of both cursors, because neither is ever past the clock.
	if slot == (nowSec/flowTickSec)%flowWheelSlots {
		slot = (slot + 1) % flowWheelSlots
	}
	if slot == vacating {
		slot = (slot + 1) % flowWheelSlots
	}
	f.wheelNext = ws.slots[slot]
	ws.slots[slot] = idx
	f.wheelSlot = slot
}

// unlinkLocked removes a record from its chain. Bounded walk: unlink runs on
// the packet path (a TCP close expedites), and an unbounded walk there is a
// stall. Failing to find the predecessor leaves the record filed where it is,
// costing one revisit interval rather than the table's integrity.
// unlinkLocked removes a record from its chain and reports whether it
// succeeded. budget bounds the predecessor walk; 0 means unbounded.
//
// The bound exists because expedite runs on the packet path and an unbounded
// walk there is a stall. It is NOT acceptable for a caller that then frees the
// record: leaving a freed record linked is how a chain acquires a pointer to
// something that later belongs to a different flow. So callers that reclaim
// pass 0 and check the result; only expedite accepts failure, and its failure
// is harmless (the record stays filed where it is, costing one revisit).
func (w *flowWheelG[A]) unlinkLocked(ft *flowTableG[A], idx uint32, budget int) bool {
	f := ft.slab.at(idx)
	slot := f.wheelSlot
	if slot == idxNil {
		return true // filed nowhere: already satisfied
	}
	ws := w.shardOf(ft, idx)
	if ws.slots[slot] == idx {
		ws.slots[slot] = f.wheelNext
		f.wheelSlot, f.wheelNext = idxNil, idxNil
		return true
	}
	prev := ws.slots[slot]
	for n := 0; prev != idxNil; n++ {
		if budget > 0 && n >= budget {
			return false
		}
		p := ft.slab.at(prev)
		if p.wheelNext == idx {
			p.wheelNext = f.wheelNext
			f.wheelSlot, f.wheelNext = idxNil, idxNil
			return true
		}
		prev = p.wheelNext
	}
	return false
}

// markPending records that a slot still owes work after a budget-limited visit.
func (ws *flowWheelShard) markPending(slot uint32) {
	ws.pending[slot/64].Or(1 << (slot % 64))
}

func (ws *flowWheelShard) clearPending(slot uint32) {
	ws.pending[slot/64].And(^(uint64(1) << (slot % 64)))
}

// sweepBudget is the datapath's opportunistic sweep: called once per vector by
// every worker, bounded so it never becomes a stall. Returns how many records
// were reclaimed.
func (ft *flowTableG[A]) sweepBudget(nowUnix int64) int {
	ft.wheel.sched.start(nowUnix)
	from, n := ft.wheel.sched.owed(nowUnix, false)
	if n == 0 {
		return 0
	}
	if n > flowSweepSlotBudget {
		n = flowSweepSlotBudget
	}
	return ft.sweepPositions(from, n, flowSweepRecordBudget, nowUnix, false, nil)
}

// sweepControlPlane is the guaranteed-progress sweep, driven by a 1s ticker.
// The datapath supplies 2 slot visits per call against a schedule that demands
// 32/s, so below ~16 vectors/s the opportunistic sweep falls behind
// permanently and a quiet box never reclaims anything.
func (ft *flowTableG[A]) sweepControlPlane(nowUnix int64) int {
	ft.wheel.sched.start(nowUnix)
	from, n := ft.wheel.sched.owed(nowUnix, true)
	if n == 0 {
		return 0
	}
	if n > flowCPSweepBudget {
		n = flowCPSweepBudget
	}
	return ft.sweepPositions(from, n, flowCPSweepRecBudget, nowUnix, true, nil)
}

// sweepPositions visits n positions from `from`. Positions are decoded
// SLOT-MAJOR (slot = pos/shards, shard = pos%shards) so every shard's slot k
// is visited before any shard's slot k+1. Shard-major would make expiry
// latency depend on which shard a flow hashed into — CGNAT measured a
// 300-second UDP session in a high-numbered shard holding its port for over
// two hours (nat_cgstore.go:533).
//
// match, when non-nil, is Clear's predicate: a record is reclaimed if it
// matches regardless of its deadline.
func (ft *flowTableG[A]) sweepPositions(from, n uint64, recBudget int, nowUnix int64, cp bool, match func(*flowRecG[A]) bool) int {
	nowSec := ft.nowSec(nowUnix)
	reclaimed := 0
	pos := from
	for i := uint64(0); i < n; i++ {
		slot := uint32((pos / flowWheelShards) % flowWheelSlots)
		shard := uint32(pos % flowWheelShards)
		reclaimed += ft.sweepSlot(shard, slot, nowSec, recBudget, match)
		pos++
	}
	ft.wheel.sched.advance(cp, pos)
	// Drain a little backlog each pass: slots a budget-limited visit left
	// unfinished are retried rather than waiting a full revolution.
	reclaimed += ft.drainPending(nowSec, recBudget, match)
	return reclaimed
}

// sweepSlot walks one (shard, slot) chain: expired records are claimed and
// reclaimed, live ones are re-filed against their current deadline.
func (ft *flowTableG[A]) sweepSlot(shard, slot uint32, nowSec uint32, budget int, match func(*flowRecG[A]) bool) int {
	ws := &ft.wheel.shards[shard]
	sh := &ft.index.shards[shard]

	// One pass, one lock, and NO hand-rolled list surgery. An earlier version
	// spliced records out during the walk and re-filed them afterwards; every
	// individual mutation was correct under the lock and the chains still
	// acquired duplicates under concurrency. Rather than keep bisecting a
	// pointer dance, the walk now only DECIDES, and every structural change
	// goes through the same unlink/link pair the rest of the wheel uses —
	// which is what the design claimed all along ("every filing goes through
	// linkLockedAvoiding and unlinkLocked"). The cost is a second traversal of at most
	// `budget` records; the benefit is that there is exactly one place where a
	// chain is edited.
	var doomed []uint32
	var refile []uint32
	sh.mu.Lock()
	visited := 0
	idx := ws.slots[slot]
	for idx != idxNil && visited < budget {
		f := ft.slab.at(idx)
		next := f.wheelNext
		st := f.state.Load()
		if st&flowStDying == 0 && st&flowStPublished != 0 {
			expired := false
			if match != nil {
				expired = match(f)
			} else {
				expired = nowSec >= f.lastSeen.Load()+ft.timeouts.forState(st)
			}
			if expired {
				doomed = append(doomed, idx)
			} else {
				// Every live record we visit is re-filed. Leaving one in place
				// because its deadline still points at THIS slot is not an
				// optimization, it is a leak: the cursor does not return to a
				// slot for a full revolution (8192s), so a record with a 300s
				// timeout would live for over two hours. linkLockedAvoiding
				// bumps it one slot forward in exactly that case, costing one
				// tick of expiry precision.
				refile = append(refile, idx)
			}
		}
		idx = next
		visited++
	}
	// Claim the doomed: unlink, mark dying, drop the forward index entry. The
	// unlink is unbounded because we are about to free these records, and a
	// freed record must not stay reachable from a chain.
	claimed := doomed[:0]
	for _, d := range doomed {
		f := ft.slab.at(d)
		if f.state.Load()&flowStDying != 0 {
			continue
		}
		if !ft.wheel.unlinkLocked(ft, d, 0) {
			continue // not where it claimed to be; leave it for the next pass
		}
		f.state.Or(flowStDying)
		fk := ft.index.key.keyOf(f, false)
		ft.index.removeLocked(sh, fk, fk.hash())
		claimed = append(claimed, d)
	}
	// Re-file the movers through the same pair, never into the slot being
	// vacated (see linkLockedAvoiding).
	for _, r := range refile {
		if ft.slab.at(r).state.Load()&flowStDying != 0 {
			continue
		}
		if ft.wheel.unlinkLocked(ft, r, 0) {
			ft.wheel.linkLockedAvoiding(ft, ws, r, nowSec, slot)
		}
	}
	if idx != idxNil {
		ws.markPending(slot)
	} else {
		ws.clearPending(slot)
	}
	sh.mu.Unlock()

	reason := uint8(FlowEndIdle)
	if match != nil {
		reason = FlowEndForced // an operator clear, not an idle timeout
	}
	for _, d := range claimed {
		ft.reclaimWhy(d, reason)
	}
	if match != nil {
		ft.cleared.Add(uint64(len(claimed)))
	} else {
		ft.expired.Add(uint64(len(claimed)))
	}
	return len(claimed)
}

// drainPending retries slots a budget-limited visit left unfinished.
func (ft *flowTableG[A]) drainPending(nowSec uint32, budget int, match func(*flowRecG[A]) bool) int {
	n := 0
	for s := range ft.wheel.shards {
		ws := &ft.wheel.shards[s]
		for w := range ws.pending {
			bits := atomicLoadPending(ws, w)
			for bits != 0 {
				b := trailingZeros64(bits)
				bits &^= 1 << b
				n += ft.sweepSlot(uint32(s), uint32(w*64+b), nowSec, budget, match)
			}
		}
	}
	return n
}

// atomicLoadPending reads a pending word without the shard lock. Legal because
// every mutation is atomic (see the field); a plain read here raced the sweeper
// on another worker.
func atomicLoadPending(ws *flowWheelShard, word int) uint64 {
	return ws.pending[word].Load()
}

func trailingZeros64(x uint64) int {
	n := 0
	for x&1 == 0 {
		x >>= 1
		n++
	}
	return n
}

// expedite re-files a record so the sweeper reaches it soon — used when a TCP
// close drops a flow into a much shorter timeout class. It must never run
// while the caller holds the shard lock (the CGNAT self-deadlock), and it
// re-checks liveness under the lock because between the decision and the lock
// a sweeper may have claimed and freed the record (commit f6d20d1).
func (ft *flowTableG[A]) expedite(idx uint32, nowSec uint32, wantKey sessKeyG[A]) {
	h := wantKey.hash()
	sh := ft.index.shardFor(h)
	sh.mu.Lock()
	ft.expediteLocked(sh, h, idx, nowSec, wantKey)
	sh.mu.Unlock()
}

// expediteLocked is expedite under the lock of wantKey's shard, sh. The forward
// index entry is asked for before the record is read: seen under this lock it
// proves that the record is allocated and, since a claim takes it out first,
// that nobody is tearing it down (presentLocked).
//
// A record that is filed nowhere is one its creator has not finished with
// (createInit), and is left alone. The creator may still take it back and free
// it, and a freed record in a chain is what the wheel must never have; or it
// files it, a moment from now, by the state this packet has just given it.
func (ft *flowTableG[A]) expediteLocked(sh *idxShard, h, idx, nowSec uint32, wantKey sessKeyG[A]) {
	if !ft.index.presentLocked(sh, h, idx, false, h&sh.mask) {
		return
	}
	f := ft.slab.at(idx)
	if f.wheelSlot == idxNil || ft.index.key.keyOf(f, false) != wantKey {
		return
	}
	if ft.wheel.unlinkLocked(ft, idx, flowUnlinkWalkBudget) {
		ft.wheel.linkLockedAvoiding(ft, ft.wheel.shardOfHash(h), idx, nowSec, idxNil)
	}
}

// clear reclaims every flow matching the predicate, driving the ordinary sweep
// with a wider test rather than walking the slab and freeing directly. That is
// the CGNAT Clear lesson (commit 140a332): a second teardown path took a lock
// the datapath never takes and freed records still linked into wheel slots,
// producing 439 race warnings. One claim protocol, one lock order, one reclaim.
func (ft *flowTableG[A]) clear(nowUnix int64, match func(*flowRecG[A]) bool) int {
	total := 0
	for shard := uint32(0); shard < flowWheelShards; shard++ {
		for slot := uint32(0); slot < flowWheelSlots; slot++ {
			for {
				n := ft.sweepSlot(shard, slot, ft.nowSec(nowUnix), flowCPSweepRecBudget, match)
				total += n
				if n == 0 {
					break
				}
			}
		}
	}
	return total
}
