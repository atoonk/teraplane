package txretry

import (
	"errors"
	"testing"
	"time"
)

// ring is a scripted transmit queue: call i takes takes[i] frames (the last
// entry repeats), holds inFlight[i] frames afterwards, and returns errs[i].
type ring struct {
	takes    []int
	inFlight []int
	errs     []error
	calls    int
	asked    int // NumInFlight calls
}

func pick[T any](s []T, i int) T {
	var zero T
	if len(s) == 0 {
		return zero
	}
	if i >= len(s) {
		return s[len(s)-1]
	}
	return s[i]
}

func (r *ring) NumInFlight() int {
	r.asked++
	return pick(r.inFlight, r.calls-1)
}

func (r *ring) send(want int) (int, error) {
	i := r.calls
	r.calls++
	n := pick(r.takes, i)
	if n > want {
		n = want
	}
	return n, pick(r.errs, i)
}

// drive runs one burst of total frames through the policy and returns what
// it sent, the stats, and how many waits it paid.
func drive(t *testing.T, r *ring, total int) (int, Stats, int) {
	t.Helper()
	waits := 0
	old := spin
	spin = func(d time.Duration) {
		if d != Wait {
			t.Errorf("waited %v, want %v", d, Wait)
		}
		waits++
	}
	defer func() { spin = old }()
	var s Stats
	sent := 0
	for b := Begin(&s); b.Next(r, total-sent); {
		n, err := r.send(total - sent)
		sent += n
		b.Took(n, err)
	}
	return sent, s, waits
}

func TestWholeBurstIsOneAttempt(t *testing.T) {
	r := &ring{takes: []int{32}, inFlight: []int{32}}
	sent, s, waits := drive(t, r, 32)
	if sent != 32 || r.calls != 1 || waits != 0 {
		t.Fatalf("sent %d in %d calls with %d waits, want 32 in 1 with none", sent, r.calls, waits)
	}
	if r.asked != 0 {
		t.Errorf("asked the ring for its in-flight count %d times on the fast path", r.asked)
	}
	if s.Bursts != 1 || s.ByAttempts[0] != 1 || s.MaxAttempts != 1 || s.ZeroProgress != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestEmptyBurstMakesNoAttempt(t *testing.T) {
	r := &ring{takes: []int{32}}
	sent, s, _ := drive(t, r, 0)
	if sent != 0 || r.calls != 0 || s.Bursts != 0 {
		t.Fatalf("an empty burst made %d calls, stats %+v", r.calls, s)
	}
}

// The ixgbe 64-byte case that cost two thirds of the forwarding rate: the
// ring takes part of the burst while frames are outstanding. The next call
// is made at once, without asking how much is in flight and without waiting.
func TestProgressRetriesAtOnce(t *testing.T) {
	r := &ring{takes: []int{21, 11}, inFlight: []int{1000}}
	sent, s, waits := drive(t, r, 32)
	if sent != 32 || r.calls != 2 {
		t.Fatalf("sent %d in %d calls, want 32 in 2", sent, r.calls)
	}
	if waits != 0 || s.Waits != 0 {
		t.Errorf("waited %d times (stats %d) although every attempt made progress", waits, s.Waits)
	}
	if r.asked != 0 {
		t.Errorf("asked for the in-flight count %d times; progress alone decides", r.asked)
	}
	if s.ByAttempts[1] != 1 || s.MaxAttempts != 2 {
		t.Errorf("stats %+v, want one two-attempt burst", s)
	}
}

// The WireGuard funnel: the ring is full of frames the wire has yet to send.
// An attempt that takes nothing is followed by one wait, then a retry.
func TestZeroProgressWithFramesOutstandingWaits(t *testing.T) {
	r := &ring{takes: []int{10, 0, 22}, inFlight: []int{1024}}
	sent, s, waits := drive(t, r, 32)
	if sent != 32 || r.calls != 3 {
		t.Fatalf("sent %d in %d calls, want 32 in 3", sent, r.calls)
	}
	if waits != 1 || s.Waits != 1 || s.ZeroProgress != 1 {
		t.Errorf("waits %d stats %+v, want exactly one wait after the one empty attempt", waits, s)
	}
}

// A ring that took nothing and holds nothing will never have room: stop at
// once, no wait, and the rest is dropped by the caller.
func TestZeroProgressWithNothingOutstandingStops(t *testing.T) {
	r := &ring{takes: []int{3, 0}, inFlight: []int{0}}
	sent, s, waits := drive(t, r, 10)
	if sent != 3 || r.calls != 2 {
		t.Fatalf("sent %d in %d calls, want 3 in 2", sent, r.calls)
	}
	if waits != 0 || s.IdleStops != 1 || s.CapDrops != 0 {
		t.Errorf("waits %d stats %+v, want an idle stop and no wait", waits, s)
	}
}

// A queue error ends the burst whatever the ring holds: a closed queue or a
// refused descriptor will refuse the same frames again.
func TestQueueErrorStops(t *testing.T) {
	bad := errors.New("closed")
	for _, took := range []int{0, 5} {
		r := &ring{takes: []int{took}, inFlight: []int{1024}, errs: []error{bad}}
		sent, s, waits := drive(t, r, 32)
		if sent != took || r.calls != 1 || waits != 0 {
			t.Errorf("took %d with an error: sent %d in %d calls with %d waits, want one call", took, sent, r.calls, waits)
		}
		if s.ErrorStops != 1 || s.Bursts != 1 {
			t.Errorf("took %d with an error: stats %+v", took, s)
		}
	}
}

// Sixteen attempts is the budget, progressing ones included (VPP's
// n_retry). What is left then is counted as a cap drop.
func TestAttemptsAreCapped(t *testing.T) {
	r := &ring{takes: []int{1}, inFlight: []int{1024}}
	sent, s, waits := drive(t, r, Attempts+10)
	if r.calls != Attempts || sent != Attempts {
		t.Fatalf("sent %d in %d calls, want %d in %d", sent, r.calls, Attempts, Attempts)
	}
	if waits != 0 {
		t.Errorf("waited %d times on a ring that kept making progress", waits)
	}
	if s.CapDrops != 10 || s.ByAttempts[Attempts-1] != 1 || s.MaxAttempts != Attempts {
		t.Errorf("stats %+v, want 10 cap drops after %d attempts", s, Attempts)
	}
}

// The cap holds for a ring stuck at zero with frames outstanding too: at most
// Attempts-1 waits, never an unbounded spin.
func TestStuckRingIsBounded(t *testing.T) {
	r := &ring{takes: []int{0}, inFlight: []int{1024}}
	sent, s, waits := drive(t, r, 32)
	if sent != 0 || r.calls != Attempts || waits != Attempts-1 {
		t.Fatalf("sent %d in %d calls with %d waits, want 0 in %d with %d", sent, r.calls, waits, Attempts, Attempts-1)
	}
	if s.CapDrops != 32 || s.ZeroProgress != Attempts {
		t.Errorf("stats %+v", s)
	}
}

// The wait itself is real and short: one Wait, not a scheduler tick.
func TestWaitIsBounded(t *testing.T) {
	start := time.Now()
	spin(Wait)
	if took := time.Since(start); took < Wait || took > 50*Wait {
		t.Errorf("spin(%v) took %v", Wait, took)
	}
}

func TestBurstDoesNotAllocate(t *testing.T) {
	var s Stats
	r := &ring{takes: []int{21, 11}, inFlight: []int{1}}
	got := testing.AllocsPerRun(100, func() {
		r.calls = 0
		sent := 0
		for b := Begin(&s); b.Next(r, 32-sent); {
			n, err := r.send(32 - sent)
			sent += n
			b.Took(n, err)
		}
	})
	if got != 0 {
		t.Fatalf("a burst made %v allocations", got)
	}
}

func TestStatsAdd(t *testing.T) {
	a := Stats{Bursts: 1, MaxAttempts: 3, Waits: 2, CapDrops: 4}
	a.ByAttempts[2] = 1
	b := Stats{Bursts: 2, MaxAttempts: 5, ZeroProgress: 1, IdleStops: 1, ErrorStops: 1}
	b.ByAttempts[4] = 2
	a.Add(&b)
	if a.Bursts != 3 || a.MaxAttempts != 5 || a.ByAttempts[2] != 1 || a.ByAttempts[4] != 2 ||
		a.Waits != 2 || a.CapDrops != 4 || a.ZeroProgress != 1 || a.IdleStops != 1 || a.ErrorStops != 1 {
		t.Fatalf("sum %+v", a)
	}
}
