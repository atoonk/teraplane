package dataplane

// Session expiry for the CGNAT store (M1, docs/DESIGN-CGNAT.md §4.6).
//
// The NAT-4 store expires sessions by scanning the entire table once a second,
// inline on whichever packet worker wins a CAS. Measured
// (TestNATSweepLatency): 10 ms at 100k sessions, 69 ms at 500k, and it grows
// superlinearly as the table leaves cache. A 69 ms stall on a worker at 100
// GbE is millions of dropped packets, once a second, forever.
//
// The replacement is a per-shard timer wheel with a strict per-call budget:
//
//   - each session sits in exactly one wheel slot, in the wheel belonging to
//     the shard that owns its forward key, so wheel work and index removal
//     take the same lock
//   - a packet touch NEVER moves a session between slots. It writes lastSeen
//     and nothing else; the sweeper recomputes the deadline when it visits.
//     This is what makes the wheel compatible with a store shared by 48
//     workers: the hot path takes no wheel lock at all.
//   - a session found to be alive is re-inserted at min(deadline, now+cgRevisit),
//     so a long TCP timeout does not mean a session is invisible for two hours
//     after its state changes
//   - workers claim slots from one atomic cursor, paced by the wall clock, and
//     stop at a budget. Expiry cost per frame is bounded by construction.

import (
	"sync/atomic"
)

const (
	// cgWheelSlots x cgTickSec is the horizon: 1024 x 8 s = 8192 s, which
	// covers the RFC 5382 established-connection timeout (7440 s) with room.
	cgWheelSlots = 1024
	cgTickSec    = 8
	cgWheelMask  = cgWheelSlots - 1

	// cgRevisitSec caps how long a session can sit unexamined. A session whose
	// TCP state changes (FIN, RST) gets a much shorter timeout than the one it
	// was scheduled under; the revisit cap bounds how long that takes to
	// notice, for the cases expedite() misses.
	cgRevisitSec = 512

	// cgSweepSlotBudget / cgSweepSessionBudget bound one call. Steady state
	// needs 256 shards / 8 s = 32 slot visits per second across the box, so
	// this is generous by three orders of magnitude and still bounded.
	cgSweepSlotBudget    = 2
	cgSweepSessionBudget = 128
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
	// marked until it is genuinely empty, and the sweep drains marked positions
	// with priority, so reclaim depends on how much work is outstanding rather
	// than on where the cursor happens to be. Work per call stays bounded: the
	// same per-slot budget, over a capped number of positions.
	//
	// One bit per slot, guarded by the owning index shard's lock like slots.
	pending [cgWheelSlots / 64]uint64

	// Parts of the bookkeeping's two counts, for they are changed under this lock (see
	// booksBegun). begun is the reclaims that began here, one for each session claimed.
	// done is the creations that are done, one for each session published. They are not
	// two counts of the same thing.
	begun, done uint64
}

func (w *cgWheel) markPending(slot uint32)  { w.pending[slot/64] |= 1 << (slot % 64) }
func (w *cgWheel) clearPending(slot uint32) { w.pending[slot/64] &^= 1 << (slot % 64) }

// nextPending returns the first marked slot at or after `from`, and whether one
// was found. Callers hold the shard lock.
func (w *cgWheel) nextPending(from uint32) (uint32, bool) {
	for i := 0; i < cgWheelSlots/64; i++ {
		word := (from/64 + uint32(i)) % (cgWheelSlots / 64)
		v := w.pending[word]
		if v == 0 {
			continue
		}
		for b := 0; b < 64; b++ {
			if v&(1<<uint(b)) != 0 {
				return word*64 + uint32(b), true
			}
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

// wheelSched paces sweeping across workers. Slots are claimed from one atomic
// cursor so no two workers sweep the same slot, and the cursor only advances
// as fast as wall-clock time says it should.
type wheelSched struct {
	cursor atomic.Uint64 // next (shard*cgWheelSlots + slot) to visit
	epoch  int64         // nanosecond wall clock at store creation
	// startSec is when sweeping began, in store-relative seconds. It is what
	// makes the schedule rebaseable after a backward clock step.
	startSec atomic.Uint32

	// cpCursor is the CONTROL PLANE's own position in the same wheel.
	//
	// One shared cursor cannot serve both callers. The datapath sweeps once per
	// frame on every worker, so at any real packet rate it claims the visits the
	// clock owes within milliseconds — and it claims them with the small
	// per-slot session budget that bounds per-frame latency. The control-plane
	// tick then finds nothing owed, and its large budget, the one sized to keep
	// expiry up with creation, is only ever spendable on an idle box. Measured
	// on the rig: expiry sat at 6,874 sessions/s against a 131,072/s ceiling.
	//
	// Two cursors, one schedule. Both advance at cgIndexShards/cgTickSec, so
	// each covers the whole wheel on time; the datapath's pass is opportunistic
	// and cheap, the control plane's is guaranteed and thorough. They overlap,
	// and that costs a second walk of a chain the first pass already shortened —
	// far cheaper than the table growing without bound.
	cpCursor   atomic.Uint64
	cpStartSec atomic.Uint32
}

// rebase re-anchors the schedule so that `nowSec` corresponds to the cursor's
// current position: the clock resumes from where the sweep actually is, rather
// than owing (or being owed) the size of the step.
func (s *wheelSched) rebase(nowSec uint32) {
	cur := s.cursor.Load()
	const visitsPerSec = cgIndexShards / cgTickSec
	back := uint32(cur / visitsPerSec)
	if back > nowSec {
		back = nowSec
	}
	s.startSec.Store(nowSec - back)
}

// claimCP is claim for the control plane, on its own cursor. Same schedule, same
// rebasing, independent accounting — see cpCursor.
func (s *wheelSched) claimCP(nowSec uint32, budget uint64) (uint64, uint64) {
	const visitsPerSec = cgIndexShards / cgTickSec
	start := s.cpStartSec.Load()
	if nowSec < start {
		s.rebaseCP(nowSec)
		return 0, 0
	}
	target := uint64(nowSec-start) * visitsPerSec
	for {
		cur := s.cpCursor.Load()
		if cur >= target {
			if cur > target+visitsPerSec*cgTickSec {
				s.rebaseCP(nowSec)
			}
			return 0, 0
		}
		n := target - cur
		if n > budget {
			n = budget
		}
		if s.cpCursor.CompareAndSwap(cur, cur+n) {
			return cur, n
		}
	}
}

func (s *wheelSched) rebaseCP(nowSec uint32) {
	cur := s.cpCursor.Load()
	const visitsPerSec = cgIndexShards / cgTickSec
	back := uint32(cur / visitsPerSec)
	if back > nowSec {
		back = nowSec
	}
	s.cpStartSec.Store(nowSec - back)
}

// due reports how many slot visits the clock says are owed, and claims up to
// budget of them. Returns the first claimed position and the count.
//
// The whole table must be visited once per cgTickSec, which is
// cgIndexShards*cgWheelSlots visits per (cgWheelSlots*cgTickSec) seconds =
// cgIndexShards/cgTickSec visits per second: 32/s for 256 shards on an 8 s
// tick.
func (s *wheelSched) claim(nowSec uint32, budget uint64) (uint64, uint64) {
	const visitsPerSec = cgIndexShards / cgTickSec
	start := s.startSec.Load()
	if nowSec < start {
		// The clock stepped backward past where sweeping began. Rebase rather
		// than compute a target from an underflowed subtraction.
		s.rebase(nowSec)
		return 0, 0
	}
	target := uint64(nowSec-start) * visitsPerSec
	for {
		cur := s.cursor.Load()
		if cur >= target {
			// Ahead of the clock. Normally that just means the last claim took a
			// chunk and nothing is owed yet.
			//
			// But `target` is derived from wall clock, so a BACKWARD step leaves
			// the cursor stranded far ahead of it and this returns "nothing
			// owed" for the whole size of the step. Sessions stop expiring for
			// that long, and with them ports and port blocks stop coming back —
			// a box booted with a fast clock and corrected once NTP settles
			// could stop reclaiming for hours. startSec exists precisely to
			// rebase this and was never written to.
			//
			// One tick's worth of slack, so an ordinary chunked claim is not
			// mistaken for a clock step.
			if cur > target+visitsPerSec*cgTickSec {
				s.rebase(nowSec)
			}
			return 0, 0
		}
		n := target - cur
		if n > budget {
			n = budget
		}
		if s.cursor.CompareAndSwap(cur, cur+n) {
			return cur, n
		}
	}
}
