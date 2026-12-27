package runner

// Correctness + behavior proofs for ADAPTIVE POLLING (idle workers sleep on the
// backend's kick eventfds + a control-plane wake fd instead of spinning). The
// central risk is a LOST WAKEUP — a worker that sleeps while (or just as) work
// arrives and never wakes. Tests set idleSleepTimeoutMs very high so a lost
// wakeup manifests as a hang (test timeout), not a 1ms-masked latency blip.

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"golang.org/x/sys/unix"
)

// waitStub is a spinIO that also implements waitPoller: it exposes a kick
// eventfd and reports pending work via an atomic set by the producer. This lets
// the adaptive path run without a real vhost-user backend.
type waitStub struct {
	reads   atomic.Int64
	kickfd  int
	pending atomic.Bool  // producer sets true, then kicks; Read clears it
	armed   atomic.Int64 // number of ArmWait calls that returned "safe to sleep"
	slept   atomic.Int64 // times WaitFDs was consulted (i.e. actually slept)
}

func newWaitStub(t *testing.T) *waitStub {
	fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return &waitStub{kickfd: fd}
}

func (s *waitStub) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	s.reads.Add(1)
	if s.pending.Swap(false) { // consume one unit of "work"
		var buf [8]byte
		_, _ = unix.Read(s.kickfd, buf[:]) // drain the kick like a real RX
		if id, ok := dp.Pool.Alloc(); ok {
			dp.Pool.Meta(id).Reset(dataplane.Headroom, 64, 0)
			f.Buffers[f.N] = id
			f.N++
			dp.RxPackets++ // mark "did work" so the loop stays hot
			return 1
		}
	}
	return 0
}
func (s *waitStub) Write(dp *dataplane.Dataplane, f *dataplane.Frame) { dp.Pool.FreeN(f.Buffers[:f.N]) }
func (s *waitStub) Close() error                                      { return nil }

func (s *waitStub) ArmWait() bool {
	safe := !s.pending.Load()
	if safe {
		s.armed.Add(1)
	}
	return safe
}
func (s *waitStub) WaitFDs(dst []int32) []int32 {
	s.slept.Add(1)
	return append(dst, int32(s.kickfd))
}

// produce makes one unit of work visible and kicks, mirroring a guest: set the
// flag (release), THEN kick the eventfd the sleeper polls.
func (s *waitStub) produce() {
	s.pending.Store(true)
	var one [8]byte
	one[0] = 1
	_, _ = unix.Write(s.kickfd, one[:])
}

func withAdaptive(t *testing.T, timeoutMs int) func() {
	prevA := SetAdaptivePoll(true)
	prevT := idleSleepTimeoutMs
	idleSleepTimeoutMs = timeoutMs
	return func() { SetAdaptivePoll(prevA); idleSleepTimeoutMs = prevT }
}

// startWaitWorker launches a worker over a waitStub with adaptive polling on.
func startWaitWorker(t *testing.T, io *waitStub) (*Worker, func()) {
	w := newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1}), io, -1)
	if w.wakefd.Load() < 0 {
		t.Fatal("adaptive polling not enabled (wakefd not created)")
	}
	go w.run(64)
	return w, func() { w.requestStop(); <-w.done; w.closeWake() }
}

// TestAdaptiveWakesOnWork: the worker sleeps when idle and each produced packet
// wakes it and is forwarded. A lost wakeup hangs on the WaitGroup.
func TestAdaptiveWakesOnWork(t *testing.T) {
	defer withAdaptive(t, 60000)() // 60s timeout: a lost wakeup = hang, not mask
	io := newWaitStub(t)
	_, stop := startWaitWorker(t, io)
	defer stop()

	// let it reach the sleep state.
	deadline := time.Now().Add(2 * time.Second)
	for io.slept.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if io.slept.Load() == 0 {
		t.Fatal("worker never slept when idle")
	}

	const rounds = 200
	for i := 0; i < rounds; i++ {
		got := io.reads.Load()
		io.produce()
		// the Read count must advance (worker woke and polled the backend).
		woke := time.Now().Add(5 * time.Second)
		for io.reads.Load() == got {
			if time.Now().After(woke) {
				t.Fatalf("round %d: worker did not wake on produce (lost wakeup)", i)
			}
			time.Sleep(50 * time.Microsecond)
		}
	}
	// slept many times but not once per round busy-spun: adaptive actually idled.
	if io.slept.Load() < 5 {
		t.Fatalf("worker barely slept (%d) — not adaptive", io.slept.Load())
	}
}

// TestAdaptiveNoLostWakeupRace: hammer produce() from several goroutines while
// the worker races arm/sleep. Every produced unit must be consumed (reads keeps
// climbing); a single lost wakeup stalls forever under the 60s timeout.
func TestAdaptiveNoLostWakeupRace(t *testing.T) {
	defer withAdaptive(t, 60000)()
	io := newWaitStub(t)
	_, stop := startWaitWorker(t, io)
	defer stop()

	const total = 3000
	var produced atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for produced.Add(1) <= total {
				// one at a time per goroutine: wait for the worker to consume
				// before issuing the next, so pending is a clean 0/1 signal.
				for io.pending.Load() {
					time.Sleep(20 * time.Microsecond)
				}
				io.produce()
			}
		}()
	}
	wg.Wait()
	// drain the last one.
	deadline := time.Now().Add(5 * time.Second)
	for io.pending.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if io.pending.Load() {
		t.Fatal("final unit never consumed — lost wakeup")
	}
	if io.slept.Load() == 0 {
		t.Fatal("never slept during the race — not exercising adaptive path")
	}
}

// TestAdaptivePromptStopWhileSleeping: a sleeping worker stops promptly (the
// control-plane wakefd fires), well under the safety timeout.
func TestAdaptivePromptStopWhileSleeping(t *testing.T) {
	defer withAdaptive(t, 60000)() // if stop relied on the timeout, this would take 60s
	io := newWaitStub(t)
	_, stop := startWaitWorker(t, io)

	deadline := time.Now().Add(2 * time.Second)
	for io.slept.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if io.slept.Load() == 0 {
		t.Fatal("worker never slept")
	}
	start := time.Now()
	stop()
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("stop while sleeping took %v (safety timeout was 60s — wakefd stop failed)", d)
	}
}

// TestAdaptiveCommandWhileSleeping: a command posted to a sleeping worker runs
// promptly via the control-plane wakefd (Exec round-trip does not hang).
func TestAdaptiveCommandWhileSleeping(t *testing.T) {
	defer withAdaptive(t, 60000)()
	io := newWaitStub(t)
	w, stop := startWaitWorker(t, io)
	defer stop()

	deadline := time.Now().Add(2 * time.Second)
	for io.slept.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	done := make(chan struct{})
	w.post(func(*dataplane.Dataplane) { close(done) })
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("command to a sleeping worker did not run (lost control-plane wakeup)")
	}
}

// TestAdaptiveDisabledByDefault: without the gate, no wakefd, pure spin (the
// byte-for-byte old hot path).
func TestAdaptiveDisabledByDefault(t *testing.T) {
	defer SetAdaptivePoll(SetAdaptivePoll(false)) // force OFF (default is now on)
	io := newWaitStub(t)
	w := newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1}), io, -1)
	if w.wakefd.Load() >= 0 {
		t.Fatal("adaptive polling on without the gate")
	}
	go w.run(64)
	defer func() { w.requestStop(); <-w.done; w.closeWake() }()
	time.Sleep(50 * time.Millisecond)
	if io.slept.Load() != 0 {
		t.Fatal("worker slept with adaptive polling disabled")
	}
	if io.reads.Load() < 100 { // spinning => many reads
		t.Fatalf("worker not spinning (reads=%d)", io.reads.Load())
	}
}
