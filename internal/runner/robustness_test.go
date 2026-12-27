package runner

// Phase 0 of the robustness program (docs/DESIGN-ROBUSTNESS.md): prove the
// worker's recover backstop contains a panic — in a live-config command or in
// packet processing — instead of letting it crash the daemon. The root causes
// are still bugs to fix (fuzzing drives the dataplane with no recover so panics
// surface there), but production must degrade to a counted panic and keep
// forwarding.

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// stubIO is an ioPort that idles (Read returns 0) or panics on Read, and
// discards on Write. It lets a Worker run with no real backend. Fields are
// atomic because the test goroutine toggles readPanics while the worker
// goroutine reads it.
type stubIO struct {
	readPanics atomic.Bool
	allocPanic atomic.Int32 // >0: allocate that many buffers into f, then panic
	reads      atomic.Int64
}

func (s *stubIO) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	s.reads.Add(1)
	if n := s.allocPanic.Load(); n > 0 {
		// simulate a node/parser panicking mid-batch AFTER buffers were pulled
		// from the pool — those buffers would leak without reclamation.
		for i := int32(0); i < n; i++ {
			id, ok := dp.Pool.Alloc()
			if !ok {
				break
			}
			f.Buffers[f.N] = id
			f.N++
		}
		panic("robustness-test: panic after allocating buffers")
	}
	if s.readPanics.Load() {
		panic("robustness-test: boom in Read")
	}
	time.Sleep(200 * time.Microsecond) // don't busy-spin the idle loop
	return 0
}
func (s *stubIO) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {}
func (s *stubIO) Close() error                                      { return nil }

// runWorker starts a worker goroutine over dp+io and returns a stop func.
func runWorker(dp *dataplane.Dataplane, io ioPort) (*Worker, func()) {
	w := newWorker(0, dp, io, -1)
	go w.run(64)
	return w, func() { w.requestStop(); <-w.done; w.closeWake() }
}

// ask runs fn on the worker goroutine and waits for it (mailbox round-trip).
func ask(w *Worker, fn func(*dataplane.Dataplane)) {
	done := make(chan struct{})
	w.post(func(dp *dataplane.Dataplane) { fn(dp); close(done) })
	<-done
}

func TestWorkerRecoversCommandPanic(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	w, stop := runWorker(dp, &stubIO{})
	defer stop()

	// a live-config command that panics (simulating a future ordering bug that
	// hands a handler a stale index) must not kill the worker.
	w.post(func(*dataplane.Dataplane) { panic("robustness-test: boom in command") })

	// the worker must still service subsequent commands.
	var panics uint64
	ask(w, func(dp *dataplane.Dataplane) { panics = dp.Panics })
	if panics != 1 {
		t.Fatalf("Panics = %d after a panicking command, want 1 (contained + counted)", panics)
	}
	// and a second command still round-trips (worker alive).
	ask(w, func(*dataplane.Dataplane) {})
}

// stubRunner builds a runner with n stub workers (no real I/O), each running.
func stubRunner(n int) *Runner {
	r := &Runner{}
	for i := 0; i < n; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
		w := newWorker(i, dp, &stubIO{}, -1)
		go w.run(64)
		r.Workers = append(r.Workers, w)
	}
	return r
}

// TestExecEachStopNoDeadlock reproduces the config-churn deadlock: a state poll
// (ExecEach) landing exactly as the runner is stopped — e.g. a `GET /stats`
// racing a port-restart commit — must never orphan a mailbox command and hang
// wg.Wait() forever holding r.mu. Many pollers race a Stop; all must return.
func TestExecEachStopNoDeadlock(t *testing.T) {
	for attempt := 0; attempt < 20; attempt++ { // the race is timing-sensitive; retry to hit the window
		r := stubRunner(4)
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					r.ExecEach(func(int, *dataplane.Dataplane) {}) // the fan-out under test
				}
			}()
		}
		time.Sleep(2 * time.Millisecond) // let pollers ramp into ExecEach
		r.Stop()                         // races the in-flight ExecEach calls
		close(stop)

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("attempt %d: ExecEach deadlocked against Stop (orphaned mailbox command)", attempt)
		}
	}
}

// A panic mid-batch pulls buffers from the pool that RunVector never frees.
// After the recover, the pool must be whole again (no per-batch leak) — else a
// steady trickle of malformed-packet panics would slowly exhaust it.
func TestWorkerReclaimsBuffersAfterPanic(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, PoolSize: 64})
	cap0 := dp.Pool.Cap()
	io := &stubIO{}
	io.allocPanic.Store(10) // each forward batch leaks 10 buffers, then panics
	w, stop := runWorker(dp, io)
	defer stop()

	// let several panics accumulate.
	deadline := time.Now().Add(2 * time.Second)
	var panics uint64
	for time.Now().Before(deadline) {
		ask(w, func(dp *dataplane.Dataplane) { panics = dp.Panics })
		if panics >= 3 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if panics < 3 {
		t.Fatalf("expected repeated forward panics, got %d", panics)
	}
	// stop panicking and read the pool: it must be fully reclaimed.
	io.allocPanic.Store(0)
	var free, capNow int
	ask(w, func(dp *dataplane.Dataplane) { free, capNow = dp.Pool.NumFree(), dp.Pool.Cap() })
	if free != capNow || capNow != cap0 {
		t.Fatalf("buffer leak after %d recovered panics: NumFree %d != Cap %d (cap0 %d)", panics, free, capNow, cap0)
	}
}

func TestWorkerRecoversForwardPanic(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	io := &stubIO{}
	io.readPanics.Store(true)
	w, stop := runWorker(dp, io)
	defer stop()

	// Read panics every batch; the worker must recover each time and keep
	// looping (counting panics), not die or hot-spin into a crash.
	deadline := time.Now().Add(2 * time.Second)
	var panics uint64
	for time.Now().Before(deadline) {
		ask(w, func(dp *dataplane.Dataplane) { panics = dp.Panics })
		if panics >= 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if panics < 3 {
		t.Fatalf("forward-path panics counted = %d, want the worker to keep recovering (>=3)", panics)
	}
	// stop the panics and confirm the worker is still responsive.
	io.readPanics.Store(false)
	ask(w, func(*dataplane.Dataplane) {})
}
