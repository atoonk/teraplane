package dataplane

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// paceClock is the pacer's clock and sleep in simulated time. Reading the clock
// costs what a chunk costs, for the pacer reads it once a chunk; a sleep takes
// what was asked and what a nanosleep adds to it.
type paceClock struct {
	ns      int64
	reads   int
	pauses  int
	asked   []int64
	onSleep func(n int) // called in each sleep, with its number in the run
}

const (
	paceTestChunkNs = 15_000 // a chunk of 64 sessions, and reading the clock
	paceTestSlackNs = 53_000 // what a nanosleep takes over what it is asked
)

func (c *paceClock) attach(st *cgStore) {
	st.pace.now = func() int64 { c.reads++; c.ns += paceTestChunkNs; return c.ns }
	st.pace.sleep = func(ns int64) {
		c.pauses++
		c.asked = append(c.asked, ns)
		c.ns += ns + paceTestSlackNs
		if c.onSleep != nil {
			c.onSleep(c.pauses)
		}
	}
}

// tick is one paced tick, as the runner's ticker gives it. It reports the sessions
// that ended, the chunks, the pauses and the simulated time it took.
func (c *paceClock) tick(st *cgStore, nowTick uint64, stop <-chan struct{}) (dead, chunks, pauses int, took time.Duration) {
	c.pauses, c.asked, c.reads = 0, c.asked[:0], 0
	began := c.ns
	dead = st.sweepSessionsPaced(func() uint64 { return nowTick }, cgSweepHz, stop)
	// The chunks after the last pause read no clock, and take their time too.
	c.ns += int64(max(st.pace.chunks-c.reads, 0)) * paceTestChunkNs
	return dead, st.pace.chunks, c.pauses, time.Duration(c.ns - began)
}

// A tick of a sweep that is on time never runs two chunks back to back: a pause
// follows every one. Back to back, a tick's chunks pull the lines the packet
// workers read to another core for 0.8 to 2.9 ms on end, and their receive queue
// overflows meanwhile (measured: 43% more missed than with no sweep fix at all).
//
// And pacing changes nothing else: a second store with the same load, swept
// without a pacer, ends the same sessions in every tick. So capacity, the
// lifetime of a session and the catch-up are those of the sweep without pauses.
// That is checked through a stall of the sweep and a clock that is set forward,
// where the paced sweep makes no pause at all until it is on time again.
func TestPacedSweepPausesAfterEveryChunkAndEndsTheSameSessions(t *testing.T) {
	if testing.Short() {
		t.Skip("millions of sessions")
	}
	for _, c := range []struct {
		perSec, timeout int
	}{
		{20000, 60},
		{100000, 10},
	} {
		t.Run(fmt.Sprintf("%d a second", c.perSec), func(t *testing.T) {
			if raceEnabled && c.perSec > 20000 {
				t.Skip("too many sessions for the race detector")
			}
			const (
				start   = 1000
				stall   = 4 // seconds
				unseen  = 0 // a second of ticks that are not judged
				onTime  = 1 // every tick is on time: a pause after each chunk
				stalled = 2 // the first tick is behind: no pause in it
			)
			size := uint32(c.perSec * (c.timeout + 3*cgTickSec + stall))
			paced := newSweepRig(t, size, start, NATTimeoutSet{UDP: uint32(c.timeout)})
			plain := newSweepRig(t, size, start, NATTimeoutSet{UDP: uint32(c.timeout)})
			clock := &paceClock{}
			clock.attach(paced.st)
			stop := make(chan struct{})

			var ticks, chunkSum, pauseSum, worstChunks, backToBack int
			var longest time.Duration
			second := func(sec uint32, load bool, what int) {
				t.Helper()
				paced.now, plain.now = sec, sec
				for tick := 0; tick < cgSweepHz; tick++ {
					if load {
						paced.add(c.perSec/cgSweepHz, -1)
						plain.add(c.perSec/cgSweepHz, -1)
					}
					nowTick := uint64(sec)*cgSweepHz + uint64(tick)
					dead, chunks, pauses, took := clock.tick(paced.st, nowTick, stop)
					if want := plain.st.sweepSessions(nowTick, cgSweepHz); dead != want {
						t.Fatalf("second %d tick %d: the paced sweep ended %d sessions, the sweep without pauses %d", sec, tick, dead, want)
					}
					if what == stalled && tick == 0 && (pauses != 0 || chunks == 0) {
						t.Fatalf("second %d: the first tick of a sweep that is behind made %d pauses in %d chunks", sec, pauses, chunks)
					}
					if what != onTime {
						continue
					}
					ticks++
					chunkSum += chunks
					pauseSum += pauses
					worstChunks = max(worstChunks, chunks)
					backToBack += chunks - pauses
					if took > longest {
						longest = took
					}
				}
			}
			sec := uint32(start)
			for i := 0; i < c.timeout+3*cgTickSec; i++ { // until sessions end at the rate they are made
				sec++
				second(sec, true, unseen)
			}
			for i := 0; i < 3*cgTickSec; i++ {
				sec++
				second(sec, true, onTime)
			}
			t.Logf("%d sessions a second: %d chunks a tick (at most %d), %d pauses a tick, a tick took at most %v of simulated time",
				c.perSec, chunkSum/ticks, worstChunks, pauseSum/ticks, longest)
			if chunkSum/ticks < c.perSec/cgSweepHz/cgSweepChunk {
				t.Fatalf("%d chunks a tick: the fixture does not have the sweep work", chunkSum/ticks)
			}
			if backToBack != 0 {
				t.Errorf("%d chunks of ticks that were on time had no pause after them", backToBack)
			}
			if longest > CGSweepInterval {
				t.Errorf("a tick with its pauses took %v, more than the tick", longest)
			}

			// The sweep stalls for some seconds (a long clear, a machine that was
			// stopped), the load does not come in that time. It catches up without a
			// pause, and is paced again once it is on time.
			sec += stall
			second(sec, true, stalled)
			for i := 0; i < stall; i++ {
				sec++
				second(sec, true, unseen)
			}
			for i := 0; i < cgTickSec; i++ {
				sec++
				second(sec, true, onTime)
			}
			// The clock is set forward by 100 s: every session is due at once.
			sec += 100
			second(sec, true, stalled)
			for i := 0; i < c.timeout+3*cgTickSec; i++ {
				sec++
				second(sec, true, unseen)
			}
			for i := 0; i < cgTickSec; i++ {
				sec++
				second(sec, true, onTime)
			}
			if backToBack != 0 {
				t.Errorf("after the stall and the clock step: %d chunks of ticks that were on time had no pause after them", backToBack)
			}
			if a, b := paced.st.Active(), plain.st.Active(); a != b {
				t.Errorf("%d sessions live in the paced store, %d in the other", a, b)
			}
			paced.atRest()
			plain.atRest()
		})
	}
}

// The pause is sized from the work: half a tick over the chunks that are expected,
// which are those of the tick before, or twice those done once that is more. Few
// chunks get the longest pause, many get shorter ones, and when there are more
// than the window has room for with the shortest pause, the chunks after the
// window run back to back, so that the tick's work is done whatever it is. A tick
// with far more work than the one before is no different.
func TestPauseShrinksAsTheWorkGrows(t *testing.T) {
	for _, c := range []struct {
		chunks, before int      // of this tick, and of the tick before
		ask            [2]int64 // the first pause asked for, from and to
		paused         [2]int   // chunks that got a pause, from and to
		tooLongFor     time.Duration
		whatHappened   string
	}{
		{60, 60, [2]int64{cgPaceMaxNs, cgPaceMaxNs}, [2]int{60, 60}, 25 * time.Millisecond, "20,000 a second"},
		{200, 200, [2]int64{200_000, cgPaceMaxNs}, [2]int{200, 200}, 70 * time.Millisecond, "100,000 a second"},
		{520, 520, [2]int64{40_000, 60_000}, [2]int{520, 520}, 70 * time.Millisecond, "200,000 a second"},
		{690, 520, [2]int64{40_000, 60_000}, [2]int{690, 690}, 100 * time.Millisecond, "200,000 a second, a third more than the tick before"},
		{600, 0, [2]int64{cgPaceMaxNs, cgPaceMaxNs}, [2]int{300, 600}, 90 * time.Millisecond, "the first tick of a load"},
		{2304, 2304, [2]int64{cgPaceMinNs, cgPaceMinNs}, [2]int{700, 1000}, 110 * time.Millisecond, "all that a tick can have"},
		{2304, 60, [2]int64{cgPaceMaxNs, cgPaceMaxNs}, [2]int{300, 1000}, 110 * time.Millisecond, "all that a tick can have, after a quiet one"},
	} {
		t.Run(c.whatHappened, func(t *testing.T) {
			st := &cgStore{}
			clock := &paceClock{}
			clock.attach(st)
			p := &st.pace
			p.last = c.before
			p.begin(true, nil, &st.walkWant)
			began := clock.ns
			for i := 0; i < c.chunks; i++ {
				p.chunk()
			}
			p.end()
			took := time.Duration(clock.ns-began) + time.Duration(max(c.chunks-clock.reads, 0))*paceTestChunkNs
			t.Logf("%d chunks: %d paused, the first pause asks %d ns, the last %d ns, the tick takes %v",
				c.chunks, clock.pauses, clock.asked[0], clock.asked[len(clock.asked)-1], took)
			if a := clock.asked[0]; a < c.ask[0] || a > c.ask[1] {
				t.Errorf("the first pause asks %d ns, want %d to %d", a, c.ask[0], c.ask[1])
			}
			for i, a := range clock.asked {
				if a < cgPaceMinNs || a > cgPaceMaxNs {
					t.Fatalf("pause %d asks %d ns, outside %d to %d", i, a, cgPaceMinNs, cgPaceMaxNs)
				}
			}
			if clock.pauses < c.paused[0] || clock.pauses > c.paused[1] {
				t.Errorf("%d chunks got a pause, want %d to %d", clock.pauses, c.paused[0], c.paused[1])
			}
			if took > c.tooLongFor {
				t.Errorf("the tick takes %v with its pauses, want at most %v", took, c.tooLongFor)
			}
		})
	}
}

// A stop ends the pauses of the tick that is under way: the tick goes on as one
// without a pacer and ends, and the runner's stop waits no longer for it than it
// did, but for the one pause it may be in.
func TestStopEndsThePausesOfATick(t *testing.T) {
	r := newSweepRig(t, 1<<17, 1000, NATTimeoutSet{UDP: 16})
	clock := &paceClock{}
	clock.attach(r.st)
	stop := make(chan struct{})
	r.add(100000, -1)
	for r.now < 1000+16+cgTickSec { // on time until the sessions are due
		r.now++
		for tick := 0; tick < cgSweepHz; tick++ {
			nowTick := uint64(r.now)*cgSweepHz + uint64(tick)
			if _, chunks, pauses, _ := clock.tick(r.st, nowTick, stop); chunks >= 12 && pauses == chunks && clock.onSleep == nil {
				// The next tick with as much to do is stopped at its third pause.
				clock.onSleep = func(n int) {
					if n == 3 {
						close(stop)
					}
				}
			} else if clock.onSleep != nil && chunks >= 12 {
				if pauses != 3 {
					t.Fatalf("a tick that was stopped in its third pause made %d pauses in %d chunks", pauses, chunks)
				}
				r.atRest()
				return
			}
		}
	}
	t.Fatal("the fixture did not have two ticks with work")
}

// A clear does not wait for the pauses of a tick: it says that it waits, and the
// tick makes no more of them. The lock stays with the tick, so the clear still
// comes after the whole of it, as it has to (walkMu).
func TestClearEndsThePausesOfATick(t *testing.T) {
	r := newSweepRig(t, 1<<17, 1000, NATTimeoutSet{UDP: 16})
	clock := &paceClock{}
	clock.attach(r.st)
	r.add(100000, -1)
	cleared := make(chan int, 1)
	armed, done := false, false
	for r.now < 1000+16+cgTickSec && !done {
		r.now++
		for tick := 0; tick < cgSweepHz && !done; tick++ {
			nowTick := uint64(r.now)*cgSweepHz + uint64(tick)
			_, chunks, pauses, _ := clock.tick(r.st, nowTick, nil)
			switch {
			case !armed && chunks >= 12 && pauses == chunks:
				armed = true
				clock.onSleep = func(n int) {
					if n != 3 {
						return
					}
					// A clear arrives in the third pause, and waits for the lock.
					go func() { cleared <- r.st.Clear(0, r.now) }()
					for began := time.Now(); r.st.walkWant.Load() == 0; runtime.Gosched() {
						if time.Since(began) > 10*time.Second {
							t.Error("a clear that waits for the walker's lock does not say so")
							return
						}
					}
				}
			case armed && chunks >= 12:
				if pauses != 3 {
					t.Fatalf("a clear waited from the third pause on, and the tick made %d pauses in %d chunks", pauses, chunks)
				}
				done = true
			}
		}
	}
	if !done {
		t.Fatal("the fixture did not have two ticks with work")
	}
	select {
	case <-cleared:
	case <-time.After(30 * time.Second):
		t.Fatal("the clear did not get the lock after the tick")
	}
	if n := r.st.walkWant.Load(); n != 0 {
		t.Errorf("%d walkers are counted as waiting when none is", n)
	}
	if n := r.st.Active(); n != 0 {
		t.Errorf("%d sessions are there after the clear", n)
	}
	r.atRest()
}

// The block walk pauses too: it reads the counters of each subscriber, which the
// packet workers write when a session begins and ends. The session pass waits for the
// walk, so the pauses end with the walk's window, however long each takes, and with a
// stop.
func TestBlockWalkPauses(t *testing.T) {
	const subscribers = 10000
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: 60})
	r.h.SetPortBlocks(64, 1, 512, nil) // a hold-down of 1 s: a walk is four times the table
	r.add(subscribers, -1)
	slots := int(r.st.subs.watermark()) * 4
	want := (slots - 1) / cgBlockPauseEvery(slots)
	if want < 20 {
		t.Fatalf("a walk of %d slots has %d pauses, too few for the test", slots, want)
	}
	walk := func(sleep time.Duration, stop <-chan struct{}) (pauses int, slept time.Duration) {
		var now int64
		p := &cgPacer{now: func() int64 { return now }, sleep: func(ns int64) {
			if ns != cgPaceMinNs {
				t.Errorf("a pause of the block walk asks %d ns", ns)
			}
			pauses++
			now += int64(sleep)
		}}
		p.begin(true, stop, nil)
		r.st.sweepBlocksPaced(r.now, p)
		return pauses, time.Duration(now)
	}
	if n, _ := walk(75*time.Microsecond, nil); n != want {
		t.Errorf("a walk of %d slots made %d pauses, want %d", slots, n, want)
	}
	// Each pause takes 5 ms, on a machine with too much to do.
	if n, slept := walk(5*time.Millisecond, nil); n == 0 || slept > CGSweepInterval/2 {
		t.Errorf("with slow sleeps the walk made %d pauses of %v together, want some and at most %v", n, slept, CGSweepInterval/2)
	}
	stopped := make(chan struct{})
	close(stopped)
	if n, _ := walk(75*time.Microsecond, stopped); n != 0 {
		t.Errorf("%d pauses after a stop", n)
	}
	for _, c := range []struct{ slots, pauses int }{{64, 0}, {4096, 7}, {1 << 20, cgBlockPauses - 1}} {
		if n := (c.slots - 1) / cgBlockPauseEvery(c.slots); n != c.pauses {
			t.Errorf("a walk of %d slots: %d pauses, want %d", c.slots, n, c.pauses)
		}
	}
}

// The time that the pauses and the chunks take counts here: a tick begins when its
// ticker fires or when the tick before ends, whichever is later, and the load goes on
// meanwhile. With chunks of 200 us, ten times what they take on a quiet machine, the
// sweep stays on time at a steady rate, and after a burst, whose ticks have more to do
// than they have time for, it is on time again: no session outlives its bound by more
// than the second in which the burst ends.
func TestPacedSweepKeepsUpInItsOwnTime(t *testing.T) {
	if testing.Short() {
		t.Skip("millions of sessions")
	}
	const (
		start, timeout = 1000, 10
		perTick        = 5000   // sessions a tick: 40,000 a second
		burst          = 150000 // for two seconds
		chunkNs        = 200_000
	)
	r := newSweepRig(t, 1<<22, start, NATTimeoutSet{UDP: timeout})
	var ns, slept int64
	r.st.pace.now = func() int64 { return ns }
	r.st.pace.sleep = func(ask int64) { ns += ask + paceTestSlackNs; slept++ }
	testHookSweepHold = func(_, _ uint32, _ int, _ bool) { ns += chunkNs }
	t.Cleanup(func() { testHookSweepHold = nil })
	tickNs := int64(CGSweepInterval)
	made := map[uint32][]cgKey{} // sessions by the second they were made in
	var loaded int64             // ticks whose load has come
	worstLate, late := int64(0), 0
	for next := tickNs; next < 90*int64(time.Second); {
		if ns < next {
			ns = next // the ticker fires
		} else if l := ns - next; l > 0 {
			late++
			if l > worstLate {
				worstLate = l
			}
		}
		for ; loaded < ns/tickNs; loaded++ { // what came since the tick before
			r.now = start + uint32(loaded/cgSweepHz)
			n := perTick
			if sec := loaded / cgSweepHz; sec >= 40 && sec < 42 {
				n = burst
			}
			made[r.now] = append(made[r.now], r.add(n, -1)...)
		}
		r.st.sweepSessionsPaced(func() uint64 { return start*cgSweepHz + uint64(ns/tickNs) }, cgSweepHz, nil)
		sec := start + uint32(ns/int64(time.Second))
		for s, keys := range made {
			if s+timeout+cgTickSec+2 >= sec {
				continue
			}
			if n := r.live(keys); n != 0 {
				t.Fatalf("second %d: %d of the %d sessions made in second %d are still live", sec, n, len(keys), s)
			}
			delete(made, s)
		}
		for next += tickNs; next <= ns-tickNs; next += tickNs {
			// A ticker holds one tick, and drops the others.
		}
	}
	t.Logf("%d pauses; %d ticks began late, by %v at worst", slept, late, time.Duration(worstLate))
	if slept == 0 || late == 0 {
		t.Errorf("%d pauses and %d late ticks: the test needs both", slept, late)
	}
	if lag := r.st.sched.behind(start*cgSweepHz + uint64(ns/tickNs)); lag > cgSweepPerTick || r.st.pendingN.Load() != 0 {
		t.Errorf("at the end the sweep is %d positions behind and %d owe work", lag, r.st.pendingN.Load())
	}
	r.atRest()
}

// A sweep that waited for a clear looks at the clock when it has the lock, not before:
// it is behind then, and must not pause.
func TestSweepThatWaitedForAClearDoesNotPause(t *testing.T) {
	r := newSweepRig(t, 1<<17, 1000, NATTimeoutSet{UDP: 16})
	clock := &paceClock{}
	clock.attach(r.st)
	tick := uint64(1001) * cgSweepHz
	clock.tick(r.st, tick, nil)
	paced := r.st.paced.Load()
	var now atomic.Uint64
	now.Store(tick + 1)
	r.st.walkMu.Lock() // a clear
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.st.sweepSessionsPaced(now.Load, cgSweepHz, nil)
	}()
	time.Sleep(50 * time.Millisecond) // the sweep is at the lock
	now.Store(tick + 5)
	r.st.walkMu.Unlock()
	<-done
	if n := r.st.paced.Load(); n != paced {
		t.Error("a sweep that waited four ticks for the lock takes itself to be on time")
	}
}

// A tick that took longer than a tick is followed by one without pauses, or a load
// that fits its ticks without them would make every tick late.
func TestTickAfterALateOneDoesNotPause(t *testing.T) {
	var now int64
	pauses := 0
	p := &cgPacer{now: func() int64 { return now }, sleep: func(ns int64) { now += ns + paceTestSlackNs; pauses++ }}
	tick := func(chunks int) int {
		pauses = 0
		p.begin(true, nil, nil)
		for i := 0; i < chunks; i++ {
			now += 180_000 // a slow machine: 600 of them take 108 ms
			p.chunk()
		}
		p.end()
		return pauses
	}
	if n := tick(600); n == 0 || now <= int64(CGSweepInterval) {
		t.Fatalf("the first tick made %d pauses and took %v: the test needs a late one", n, time.Duration(now))
	}
	if n := tick(600); n != 0 {
		t.Errorf("%d pauses in the tick after one that was late", n)
	}
	if n := tick(60); n != 60 {
		t.Errorf("%d pauses in 60 chunks once the sweep was in time again", n)
	}
}

// A sweep that is stopped while it waits for a clear does nothing when it gets the
// lock: the one who stops it waits for it.
func TestSweepStoppedAtTheLockDoesNothing(t *testing.T) {
	r := newSweepRig(t, 1<<17, 1000, NATTimeoutSet{UDP: 16})
	r.add(50000, -1)
	stop := make(chan struct{})
	r.st.walkMu.Lock() // a clear
	ended := make(chan int)
	go func() {
		ended <- r.st.sweepSessionsPaced(func() uint64 { return 1100 * cgSweepHz }, cgSweepHz, stop)
	}()
	close(stop)
	r.st.walkMu.Unlock()
	if n := <-ended; n != 0 || r.st.Active() != 50000 {
		t.Errorf("a sweep that was stopped ended %d sessions", n)
	}
}

// What the pause really is: a nanosleep, which gives what is asked and some tens
// of microseconds (the kernel's timer slack). time.Sleep and a timer give a whole
// millisecond for anything shorter, which is too coarse for a pause a chunk.
func TestPaceSleepIsShort(t *testing.T) {
	var worst, sum time.Duration
	const n = 50
	for i := 0; i < n; i++ {
		t0 := time.Now()
		cgPaceSleep(cgPaceMinNs)
		d := time.Since(t0)
		if d < cgPaceMinNs {
			t.Fatalf("a sleep of %d ns took %v", cgPaceMinNs, d)
		}
		sum += d
		if d > worst {
			worst = d
		}
	}
	t.Logf("a pause of %d ns asked: %v on average, %v at worst", cgPaceMinNs, sum/n, worst)
	// A loaded machine can be late; a millisecond every time is the timer, which is
	// all there is on other systems.
	if runtime.GOOS == "linux" && sum/n > 700*time.Microsecond {
		t.Errorf("a pause of %d ns asked takes %v on average: that is a timer, not a nanosleep", cgPaceMinNs, sum/n)
	}
}
