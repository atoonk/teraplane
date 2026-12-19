package bgp

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The coalescer's contract, which is entirely about not losing a change while
// refusing to do the same full-table walk a thousand times a second.

// timed adapts a test's push to the coalescer: the work it reports is all the
// time it took.
func timed(f func()) func() time.Duration {
	return func() time.Duration {
		start := time.Now()
		f()
		return time.Since(start)
	}
}

// newTestCoalescer runs a coalescer on short windows and returns it plus a
// counter of fires and a cancel func.
func newTestCoalescer(t *testing.T, quiet, maxDelay time.Duration, fn func()) (*coalescer, *atomic.Int64, context.CancelFunc) {
	t.Helper()
	var fires atomic.Int64
	c := newCoalescer(quiet, maxDelay, timed(func() {
		fires.Add(1)
		if fn != nil {
			fn()
		}
	}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); c.run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("coalescer did not stop when its context was cancelled")
		}
	})
	return c, &fires, cancel
}

// TestCoalescerSingleSignal: one signal produces exactly one fire, quickly.
func TestCoalescerSingleSignal(t *testing.T) {
	c, fires, _ := newTestCoalescer(t, 5*time.Millisecond, 200*time.Millisecond, nil)
	c.signal()
	waitFor(t, fires, 1, time.Second)
	// And it stays at one: an unsignalled coalescer must be idle, not spinning.
	time.Sleep(50 * time.Millisecond)
	if got := fires.Load(); got != 1 {
		t.Fatalf("fires = %d after a single signal, want 1", got)
	}
}

// TestCoalescerCollapsesABurst is the whole point: a peer converging a full table
// signals once per UPDATE, and each fire is a full two-family Loc-RIB walk.
func TestCoalescerCollapsesABurst(t *testing.T) {
	c, fires, _ := newTestCoalescer(t, 20*time.Millisecond, 2*time.Second, nil)
	const signals = 500
	for i := 0; i < signals; i++ {
		c.signal()
		time.Sleep(100 * time.Microsecond)
	}
	waitFor(t, fires, 1, 2*time.Second)
	if got := fires.Load(); got > 5 {
		t.Fatalf("%d signals produced %d full-table pushes; the burst did not coalesce", signals, got)
	}
}

// TestCoalescerDoesNotStarveUnderSustainedChurn: churn that never goes quiet must
// still converge into the RIB. Without the max-delay bound, a flapping peer would
// defer every push for ever and the FIB would never catch up.
func TestCoalescerDoesNotStarveUnderSustainedChurn(t *testing.T) {
	const quiet, maxDelay = 30 * time.Millisecond, 60 * time.Millisecond
	c, fires, _ := newTestCoalescer(t, quiet, maxDelay, nil)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			c.signal() // never quiet for a full `quiet` window
			time.Sleep(2 * time.Millisecond)
		}
	}()
	// Over 400ms of unbroken churn, the max-delay bound should force several
	// pushes; a quiet-window-only debounce would produce none at all.
	time.Sleep(400 * time.Millisecond)
	close(stop)
	wg.Wait()
	if got := fires.Load(); got < 2 {
		t.Fatalf("fires = %d under 400ms of sustained churn, want several: the "+
			"max-delay bound is not forcing convergence", got)
	}
}

// TestCoalescerKeepsASignalRaisedDuringAFire: the level-triggered contract. A
// change that lands while a push is running must cause another push, because that
// push read the table before the change existed.
func TestCoalescerKeepsASignalRaisedDuringAFire(t *testing.T) {
	var once sync.Once
	inFire := make(chan struct{})
	release := make(chan struct{})
	c, fires, _ := newTestCoalescer(t, 5*time.Millisecond, 200*time.Millisecond, func() {
		once.Do(func() {
			close(inFire)
			<-release
		})
	})
	c.signal()
	select {
	case <-inFire:
	case <-time.After(time.Second):
		t.Fatal("the first push never started")
	}
	c.signal() // arrives while the push is mid-flight
	close(release)

	waitFor(t, fires, 2, 2*time.Second)
}

// waitFor blocks until the counter reaches want, or fails.
func waitFor(t *testing.T, n *atomic.Int64, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n.Load() >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("counter reached %d, want %d within %s", n.Load(), want, timeout)
}

// A push that takes long is followed by a rest in proportion, so pushes of a
// big table cannot run back to back; and a change raised meanwhile is still
// pushed.
func TestCoalescerRestsAfterASlowPush(t *testing.T) {
	const work = 40 * time.Millisecond
	var mu sync.Mutex
	var starts []time.Time
	var c *coalescer
	c = newCoalescer(time.Millisecond, 5*time.Millisecond, timed(func() {
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		time.Sleep(work)
	}))
	c.rest = 2
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.run(ctx)
	c.signal()
	time.Sleep(work / 2) // the first push is running
	c.signal()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(starts)
		mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the change raised during the first push was never pushed")
		}
		time.Sleep(time.Millisecond)
	}
	mu.Lock()
	gap := starts[1].Sub(starts[0])
	mu.Unlock()
	if gap < 3*work {
		t.Errorf("second push started %v after the first; want at least the push (%v) and two rests", gap, work)
	}
}
