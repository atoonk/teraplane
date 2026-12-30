package dataplane

// Pauses of the sweep on the control plane.
//
// The sweep does its work in chunks: one hold of a shard's lock, cgSweepChunk
// sessions. It ran the chunks of a tick back to back, and that cost the packet
// workers more than the work itself. A chunk writes to lines the workers read:
// the shard's lock, the index, the session, port, mapping and subscriber records.
// One chunk moves a few of them to the sweep's core and the workers fetch them
// back. A tick's worth in a row keeps them moving for the whole of it, and where
// the sweep's core is in another cache group than the workers' that is slow: the
// workers forwarded slowly for 0.8 to 2.9 ms at a time and their receive queue,
// 1024 packets deep, overflowed. Measured on a 24-core EPYC 9254 with four cache
// groups, two workers at 6.0 Mpps and 20,000 new sessions a second: 14,700 to
// 15,600 packets missed a second with the chunks back to back, 520 with no sweep
// at all, and about 600 with a short wait after each chunk. Smaller chunks
// without the wait did not help.
//
// So a pause follows every chunk while the sweep is on time (cgPacer.chunk).
//
// The pause is a nanosleep, not time.Sleep and not a timer. The Go runtime waits
// for timers in whole milliseconds: measured, time.Sleep and a timer with select
// give 1.06 ms for anything shorter than a millisecond, which is too coarse for
// hundreds of chunks in a tick of 125 ms. A nanosleep gives what is asked and
// about 53 us on top, the kernel's timer slack: 73 us for 20 us asked, 150 to
// 240 us one time in a hundred, and a few milliseconds at worst on a loaded
// machine. Nothing spins.
//
// How long: the pauses spread the chunks that are expected over half a tick
// (cgPaceSpreadNs), between cgPaceMinNs and cgPaceMaxNs a pause. Expected are the
// chunks of the tick before, or twice those this tick has done once that is
// more: the work that is due cannot be counted without walking it, and a tick
// can have a third more than the one before at a steady rate. Pauses end where
// the tick's window does (cgPaceWindowNs), whatever was expected. With the costs
// measured above:
//
//   - 20,000 sessions a second, about 60 chunks a tick: every pause asks
//     cgPaceMaxNs, and the tick takes about 20 ms.
//   - Up to about 100 chunks a tick (50,000 a second) the same; from there the
//     pause shrinks, and from about 700 chunks (350,000 a second) it is the
//     shortest. At 200,000 a second, about 520 chunks, a tick takes 55 to 80 ms.
//   - From about 850 chunks a tick on (some 430,000 sessions looked at a
//     second) the shortest pause no longer fits: the window ends in the middle
//     of the tick and the chunks after it run back to back, as all of them did.
//     The tick's budget of sessions is not touched.
//
// And no pause at all in a tick of a sweep that is behind: one that has more
// positions due than a tick's own (a stall, a clock that was set forward) or
// that begins with positions still owing work. It catches up exactly as a sweep
// without pauses does. Pauses change when a chunk runs within its tick, never
// what a tick does, so an idle session lives as long as it did.
//
// The walker's lock (walkMu) is held through the pauses. Given back between
// chunks it would let a clear in while a visit is in the middle of a position,
// and keeping the two apart is what the lock is for. A clear says that it waits
// instead (walkWant), and a tick that sees it, or the runner's stop, makes no
// more pauses: either waits for what is left of the tick's work, as before, and
// for at most the one pause the tick was in. A nanosleep cannot be woken, which
// is why a pause is never long.

import "sync/atomic"

const (
	// cgPaceSpreadNs is the time the pauses spread the expected chunks over:
	// half a tick, so that a tick with more chunks than expected has room.
	cgPaceSpreadNs = int64(CGSweepInterval) / 2

	// cgPaceWindowNs is the part of a tick in which pauses are made at all. The
	// rest is for the chunks that are left then, which run back to back, and for
	// pauses that take longer than asked. A tick with everything it can have (its
	// own positions and the budget for those left over, some 2,300 chunks) ends
	// before the next is due with chunks of up to 25 us. Slower ones make it
	// late; the next tick finds itself behind and does not pause.
	cgPaceWindowNs = int64(CGSweepInterval) * 3 / 5

	// cgPaceMinNs and cgPaceMaxNs are the shortest and the longest pause asked
	// for. The shortest is what was measured to be enough between two chunks
	// (20 us of waiting); the kernel makes it about 73 us. The longest bounds
	// what a clear or a stop waits for a pause that has begun.
	cgPaceMinNs = 20_000
	cgPaceMaxNs = 250_000

	// cgPaceOverheadNs is what a chunk and its pause take over what is asked: the
	// kernel's slack and the chunk itself, by estimate. Only the spreading uses
	// it; if it is wrong, the tick is a little shorter or longer.
	cgPaceOverheadNs = 70_000

	// cgBlockPauses is how many parts the block walk does its slots in at most,
	// with a pause of cgPaceMinNs between two: 256 pauses are about 20 ms. The
	// session tick waits for the walk, so its pauses end after cgBlockWindowNs
	// however slow they are. A part is never fewer than cgBlockPauseSlots slots.
	cgBlockPauses     = 256
	cgBlockPauseSlots = 512
	cgBlockWindowNs   = int64(CGSweepInterval) / 4
)

// cgBlockPauseEvery is after how many slots the block walk pauses, for a walk of
// that many.
func cgBlockPauseEvery(slots int) int {
	return max(cgBlockPauseSlots, (slots+cgBlockPauses-1)/cgBlockPauses)
}

// cgPacer makes the pauses of one walker. The session sweep's is in the store
// and is the tick's while it holds walkMu; the block walk makes one for a call.
type cgPacer struct {
	// now is a clock in nanoseconds and sleep sleeps for so many, or a little
	// longer. Nil is the machine's (cgPaceClock, cgPaceSleep); the tests give
	// their own, in simulated time.
	now   func() int64
	sleep func(ns int64)

	active bool            // a tick is under way that counts its chunks here
	on     bool            // it makes pauses: false from the first reason not to on
	stop   <-chan struct{} // closed: no more pauses
	want   *atomic.Int32   // nonzero: a walker waits for the lock this one holds
	begun  int64           // when the tick began
	chunks int             // chunks of this tick so far
	last   int             // chunks of the tick before
	over   bool            // the tick before took longer than a tick
}

// begin starts a tick. onTime is false for a sweep that is behind: it makes no
// pause in this tick. Neither does the tick after one that took too long, so that
// the sweep makes up for it at once: it can be late by less than a tick, which
// onTime does not show.
func (p *cgPacer) begin(onTime bool, stop <-chan struct{}, want *atomic.Int32) {
	if p.now == nil {
		p.now = cgPaceClock
	}
	if p.sleep == nil {
		p.sleep = cgPaceSleep
	}
	p.active, p.on, p.stop, p.want, p.chunks = true, onTime && !p.over, stop, want, 0
	p.begun = p.now()
}

// end ends the tick: no pause is made until the next begins.
func (p *cgPacer) end() {
	p.over = p.now()-p.begun > int64(CGSweepInterval)
	p.active, p.on, p.stop, p.last = false, false, nil, p.chunks
}

// chunk is called after each chunk of the session sweep, with no shard's lock
// held. It pauses if the tick is paced and still has room for it.
func (p *cgPacer) chunk() {
	if !p.active {
		return // a sweep without a pacer: nothing is written here
	}
	p.chunks++
	if !p.on || p.hurried() {
		return
	}
	left := cgPaceWindowNs - (p.now() - p.begun)
	if left <= 0 {
		// More work than the window has room for: the rest goes back to back.
		p.on = false
		return
	}
	ask := cgPaceSpreadNs/int64(max(p.last, 2*p.chunks)) - cgPaceOverheadNs
	if ask < cgPaceMinNs {
		ask = cgPaceMinNs
	} else if ask > cgPaceMaxNs {
		ask = cgPaceMaxNs
	}
	p.sleep(ask)
}

// pause is the shortest pause, for a walker that sizes its own parts (the block
// walk).
func (p *cgPacer) pause() {
	if !p.on || p.hurried() {
		return
	}
	if p.now()-p.begun >= cgBlockWindowNs {
		p.on = false
		return
	}
	p.sleep(cgPaceMinNs)
}

// hurried says that somebody waits for this walker, and ends its pauses if so.
func (p *cgPacer) hurried() bool {
	if p.want != nil && p.want.Load() != 0 {
		p.on = false
		return true
	}
	select {
	case <-p.stop: // nil never is
		p.on = false
		return true
	default:
		return false
	}
}
