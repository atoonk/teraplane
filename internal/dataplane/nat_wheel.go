package dataplane

// Session expiry for the CGNAT store (M1, docs/DESIGN-CGNAT.md §4.6).
//
// The NAT-4 store expired sessions by scanning the entire table once a second,
// inline on whichever packet worker won a CAS. Measured
// (TestNATSweepLatency): 10 ms at 100k sessions, 69 ms at 500k, and it grows
// superlinearly as the table leaves cache. A 69 ms stall on a worker at 100
// GbE is millions of dropped packets, once a second, forever.
//
// The replacement is a per-shard timer wheel:
//
//   - each session sits in exactly one wheel slot, in the wheel belonging to
//     the shard that owns its forward key, so wheel work and index removal
//     take the same lock
//   - a packet touch NEVER moves a session between slots. It writes lastSeen
//     and nothing else; the sweeper recomputes the deadline when it visits.
//     This is what makes the wheel compatible with a store shared by 48
//     workers: the hot path takes no wheel lock at all.
//   - a session found to be alive is filed again for its deadline, its last use
//     plus its timeout, and at most cgRevisitSec ahead (the rule is cgFileSlot),
//     so a long TCP timeout does not mean a session is invisible for two hours
//     after its state changes
//   - a packet worker does none of the scheduled work. The control plane walks
//     the wheel, paced by the wall clock (SweepSessions), and holds a shard's
//     lock for cgSweepChunk sessions at a time.
//
// The workers used to do a share of it: two positions of the wheel a batch,
// 128 sessions each. The clock counted whole seconds, so the 32 positions of
// a second fell due together and a worker did its share in 16 batches in a
// row: 2 to 4 ms without a packet handled in between, once a second, while a
// 10G port's queue overflowed (1.2 million of 1.4 billion packets missed at
// 20,000 new sessions a second). That share was 4,096 sessions a second at
// most. The control plane did the rest all along, and now does all of it.

import (
	"math/bits"
	"sync/atomic"
)

const (
	// cgWheelSlots x cgTickSec is the horizon: 1024 x 8 s = 8192 s, which
	// covers the RFC 5382 established-connection timeout (7440 s) with room.
	cgWheelSlots = 1024
	cgTickSec    = 8
	cgWheelMask  = cgWheelSlots - 1

	// cgRevisitSec is how far ahead of now a session is filed at most (a slot
	// further if its deadline is there, see cgFileSlot). A session
	// whose TCP state changes (FIN, RST) gets a much shorter timeout than the one
	// it was scheduled under; this bounds how long that takes to notice, for the
	// cases expedite() misses. It is not the longest time between two looks at a
	// session: the slot filed in is visited up to a slot later, and later still
	// if the sweep is behind.
	cgRevisitSec = 512

	// cgSweepChunk is how many sessions the sweep looks at under one hold of a
	// shard's lock. Every packet of a session in that shard waits meanwhile, and
	// so does a creation there, so this is what a packet can lose to the sweep at
	// a time: at about a microsecond a session, well under 0.1 ms.
	cgSweepChunk = 64

	// cgSweepHz is how many times a second the control plane's session pass runs
	// (CGSweepInterval), and so the unit the schedule counts in. The wheel owes
	// cgIndexShards/cgTickSec = 32 positions a second, which is cgSweepPerTick a
	// tick: the work of a second comes in eight pieces and not in one.
	cgSweepHz      = 8
	cgSweepPerTick = cgIndexShards / cgTickSec / cgSweepHz

	// cgSweepTrail is how many ticks the schedule stays behind the clock: the
	// first shards of a slot are visited one second after the slot's eight
	// seconds began, and its last shards as the ninth ends. It is the second
	// that the schedule had when it counted in whole seconds, and it keeps the
	// visits where they were. Nothing depends on it for being right: a session
	// is filed by where the cursor is (cgFileSlot), not by this margin.
	cgSweepTrail = cgSweepHz - 1
)

// The ticks of a slot's eight seconds take all the shards between them, no more and
// no fewer: at a rate that does not divide them, cgSweepPerTick rounds down, to
// nothing at 64 Hz, and the schedule never comes round. These do not compile then.
var (
	_ [cgSweepPerTick*cgSweepHz*cgTickSec - cgIndexShards]struct{}
	_ [cgIndexShards - cgSweepPerTick*cgSweepHz*cgTickSec]struct{}
)

// cgWheel is one shard's timer wheel. It is guarded by the owning index
// shard's lock: wheel mutation always accompanies index mutation, so a
// separate lock would only add a second acquisition.
type cgWheel struct {
	slots [cgWheelSlots]uint32 // session index heads; cgNil = empty

	// pending marks slots a budget-limited visit could not finish.
	//
	// Without it, a visit that hits its budget leaves the remainder where it is
	// and the cursor moves on — and the cursor does not return to that position
	// for a whole revolution, cgWheelSlots x cgTickSec = 8192 seconds. That is
	// invisible while traffic flows, because new sessions keep the counters
	// moving, and it is the entire population once traffic stops: a synchronised
	// burst that puts several budgets' worth of deadlines in one slot leaves the
	// overflow expired-but-unreclaimed for over two hours.
	//
	// The bit is the continuation state. A position that still owes work stays
	// marked until a visit has looked at all of it, and the sweep goes on with
	// marked positions every tick (sweepPending), so reclaim depends on how much
	// work is outstanding rather than on where the cursor happens to be. The store
	// counts the marked positions (cgStore.pendingN).
	//
	// One bit per slot, guarded by the owning index shard's lock like slots.
	pending [cgWheelSlots / 64]uint64

	// Parts of the bookkeeping's two counts, for they are changed under this lock (see
	// booksBegun): one for each session claimed here, and one for each published.
	reclaimsBegun, createsDone uint64
}

func (w *cgWheel) markPending(slot uint32)    { w.pending[slot/64] |= 1 << (slot % 64) }
func (w *cgWheel) clearPending(slot uint32)   { w.pending[slot/64] &^= 1 << (slot % 64) }
func (w *cgWheel) isPending(slot uint32) bool { return w.pending[slot/64]&(1<<(slot%64)) != 0 }

// nextPending returns the first marked slot at or after `from`, going round the
// wheel, and whether there is one. Callers hold the shard lock.
func (w *cgWheel) nextPending(from uint32) (uint32, bool) {
	const words = cgWheelSlots / 64
	from &= cgWheelMask
	word, bit := from/64, from%64
	// The first word is looked at twice: above `from` first, and below it last.
	if v := w.pending[word] &^ (1<<bit - 1); v != 0 {
		return word*64 + uint32(bits.TrailingZeros64(v)), true
	}
	for i := uint32(1); i <= words; i++ {
		at := (word + i) % words
		v := w.pending[at]
		if i == words {
			v &= 1<<bit - 1
		}
		if v != 0 {
			return at*64 + uint32(bits.TrailingZeros64(v)), true
		}
	}
	return 0, false
}

func (w *cgWheel) init() {
	for i := range w.slots {
		w.slots[i] = cgNil
	}
}

// cgTimeouts holds the idle timeouts in seconds, read atomically so an
// operator can retune them live.
type cgTimeouts struct {
	tcpEstablished atomic.Uint32
	tcpTransitory  atomic.Uint32
	tcpClosed      atomic.Uint32
	udp            atomic.Uint32
	icmp           atomic.Uint32
	other          atomic.Uint32
}

// Defaults. TCP established stays at the current 600 s rather than RFC 5382's
// 7440 s floor until TCP state tracking can reclaim closed connections early
// (M4) — without that, a 12x longer hold is a port-exhaustion regression
// wearing a compliance badge.
func (t *cgTimeouts) setDefaults() {
	t.tcpEstablished.Store(600)
	t.tcpTransitory.Store(240) // RFC 5382 REQ-5: handshake not complete, or half closed
	t.tcpClosed.Store(10)      // RST or both FINs: the port comes back fast
	t.udp.Store(300)
	t.icmp.Store(60) // RFC 5508 REQ-2
	t.other.Store(300)
}

// forState is the idle timeout that applies to a session's current state.
func (t *cgTimeouts) forState(state uint32) uint32 {
	switch cgProtoOf(state) {
	case protoTCP:
		switch cgTCPOf(state) {
		case cgTCPEstablished:
			return t.tcpEstablished.Load()
		case cgTCPClosed:
			return t.tcpClosed.Load()
		default: // SYN sent, closing
			return t.tcpTransitory.Load()
		}
	case protoICMP:
		return t.icmp.Load()
	case protoUDP:
		return t.udp.Load()
	}
	return t.other.Load()
}

// A per-worker ring of closing sessions was built here for M4 and never used:
// expedite() re-files the session into the slot the clock is about to reach,
// which needs no queue and no second consumer, so the ring was a data structure
// with a producer and no reader. Deleted rather than left looking load-bearing.

// --- scheduling -------------------------------------------------------------

// wheelSched paces the sweep: the cursor goes on only as fast as the clock says it
// should. Only the control plane sweeps by it (cgStore.sweepSessions).
//
// A position is a slot of one shard's wheel, numbered slot*cgIndexShards + shard:
// all shards of a slot come before the next slot. The numbers go on past the wheel's
// end, so position p is in slot p/cgIndexShards counted from the store's beginning,
// the same count as a store-second divided by cgTickSec. The clock is counted in
// ticks of 1/cgSweepHz s since the store was made. A tick owes cgSweepPerTick
// positions, and the schedule trails the clock by cgSweepTrail ticks. So the cursor
// is never past the clock: the visits of slot S are from second 8S+1 to the end of
// second 8S+8.
//
// The cursor is also what filing goes by: a session is never filed in a position
// that the cursor has passed (cgFileSlot), whatever the clock reading it is filed
// with.
//
// The clock is the wall clock, and it can be set.
//
// Set back, the schedule waits until the clock has caught up with the cursor. No
// position is visited by it meanwhile, so sessions do not end at their timeout,
// and the store says so (NATSweepStats.WaitSec). Positions with work left are
// still gone on with, and a session there that is past its timeout by the clock
// as it is now ends. A session that is filed in that time goes to the first slot
// in which the cursor has not passed its shard, or to the slot of its own deadline
// if that is later, and is looked at when the schedule comes there.
// Sessions that were last used by the clock before the step live longer by the
// size of the step.
//
// Set forward, or after the machine was paused, the schedule is behind by the size
// of the step, and sessions that were idle are past their timeout by the new clock:
// they end. The cursor makes up for it at up to cgCPSweepBudget positions a second,
// a quarter of the wheel, and leaves out whole turns of the wheel if it is more
// than one behind. So it is on time again within about four seconds, or as soon as
// it has looked at the sessions that the step ended, of which a tick may look at
// its part of cgCPSweepExamBudget and takes the time that takes.
// Until then the store reports the lag, and a session that is made in that time
// may be looked at late by as much.
//
// One case is not within a slot even when the sweep has made up for the step. After
// a step of about a turn of the wheel or more, the cursor comes by every slot of
// the wheel on its way, also the one a session made just after the step is filed
// in for the turn to come. A visit moves what it keeps out of the slot it empties,
// so that session goes one slot on. If the position still holds more of the turn
// before than a visit looks at, the session can be met there again and moved again
// after the cursor has passed both slots, and it then ends up to two slots after
// its timeout, 17 s, not one.
//
// The two do not undo each other. A clock that is set forward by mistake and set
// back when the mistake is seen leaves the cursor where the sweep had taken it by
// then, and the schedule waits for that: up to the whole of the step, if the sweep
// had made up for it, and less if the clock was set back before it had.
//
// A clock that cannot be set is not used yet.
type wheelSched struct {
	cursor atomic.Uint64 // the next position to visit; everything before it is done
}

// claim says which positions the clock owes at nowTick, and takes up to budget of
// them: the first one and how many. The cursor only ever goes forward.
func (s *wheelSched) claim(nowTick, budget uint64) (uint64, uint64) {
	if nowTick < cgSweepTrail {
		return 0, 0
	}
	target := (nowTick - cgSweepTrail) * cgSweepPerTick
	for {
		cur := s.cursor.Load()
		if cur >= target {
			return 0, 0 // at the clock, or ahead of a clock that was set back
		}
		// More than a turn of the wheel behind: the clock was set forward by more
		// than 8192 s. Every position is due then, and one turn visits every one
		// of them, so the turns before the last are left out.
		const turn = cgIndexShards * cgWheelSlots
		if target-cur > turn {
			s.cursor.CompareAndSwap(cur, target-turn)
			continue
		}
		n := min(target-cur, budget)
		if s.cursor.CompareAndSwap(cur, cur+n) {
			return cur, n
		}
	}
}

// behind is how many positions the clock owes at nowTick that the cursor has not
// reached: how late the sweep is, 32 positions to the second.
func (s *wheelSched) behind(nowTick uint64) uint64 {
	if nowTick < cgSweepTrail {
		return 0
	}
	target, cur := (nowTick-cgSweepTrail)*cgSweepPerTick, s.cursor.Load()
	if cur >= target {
		return 0
	}
	return target - cur
}

// cgFirstUnswept is the first slot, counted from the store's beginning, in which the
// sweep has not passed the shard's position. swept is the cursor: the next position
// the sweep visits.
//
// With the cursor at 32,288, which is slot 126 and shard 32 (126*256 + 32): shards 0
// to 31 of slot 126 are done, so for them the answer is 127. Shard 32 is the next to
// be visited and shards 33 to 255 follow, so for them it is 126.
func cgFirstUnswept(shard uint32, swept uint64) uint64 {
	return (swept + cgIndexShards - 1 - uint64(shard)) / cgIndexShards
}
