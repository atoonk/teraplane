package runner

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestQueueLockOversubscribed: many more contenders than cores, each doing
// enough work under the lock to be preempted while holding it. This is the
// shape the bounded spin exists for -- an unyielding waiter keeps the holder
// off the CPU -- so the test asserts both that the lock is exclusive (every
// increment survives) and that the whole thing finishes, rather than
// livelocking until the package timeout.
func TestQueueLockOversubscribed(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	var l queueLock
	const goroutines, rounds = 32, 2000
	var wg sync.WaitGroup
	count := 0 // guarded by l: the race detector checks that claim
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < rounds; i++ {
				l.Lock()
				count++
				for k := 0; k < 500; k++ { // work under the lock
					count += k & 1
					count -= k & 1
				}
				l.Unlock()
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("32 contenders on 2 cores did not finish in 60s: a waiter is starving the holder")
	}
	if count != goroutines*rounds {
		t.Fatalf("count = %d, want %d: the lock let two writers in", count, goroutines*rounds)
	}
}

// TestQueueLockPinnedThreads: the shape the bounded spin exists for, which
// the goroutine test above does not model -- Go preempts a spinning
// goroutine asynchronously. Here every contender holds its OS thread (as
// Worker.run does) and is pinned to ONE cpu, so a waiter only lets the
// holder finish by giving the core back.
//
// It asserts exclusion and an upper bound on how long the work takes, not
// a hang: under CFS an unyielding spinner is preempted at the end of its
// timeslice, so the failure mode is throughput, not livelock. Measured
// here, 8 threads on one cpu, five runs each and stable to the
// millisecond: 6ms with the yield, 13ms with spinLimit raised out of
// reach. 2.2x of one core's time, not a hang -- which is why the bound is
// worth having and also why nothing outside this shape needs it.
func TestQueueLockPinnedThreads(t *testing.T) {
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		t.Skipf("no affinity control: %v", err)
	}
	cpu := -1
	for c := 0; c < 1024 && cpu < 0; c++ {
		if set.IsSet(c) {
			cpu = c
		}
	}
	if cpu < 0 {
		t.Skip("no cpu in the affinity mask")
	}
	var l queueLock
	const threads, rounds = 8, 200
	var wg sync.WaitGroup
	var pinned atomic.Int32
	count := 0 // guarded by l
	start := time.Now()
	for g := 0; g < threads; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			var one unix.CPUSet
			one.Set(cpu)
			if err := unix.SchedSetaffinity(0, &one); err != nil {
				return
			}
			pinned.Add(1)
			for i := 0; i < rounds; i++ {
				l.Lock()
				count++
				for k := 0; k < 20000; k++ { // long enough to be preempted holding it
					count += k & 1
					count -= k & 1
				}
				l.Unlock()
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("8 threads pinned to one cpu did not finish in 60s")
	}
	el := time.Since(start)
	if n := pinned.Load(); n != threads {
		t.Skipf("only %d of %d threads could pin themselves", n, threads)
	}
	if count != threads*rounds {
		t.Fatalf("count = %d, want %d: the lock let two writers in", count, threads*rounds)
	}
	t.Logf("%d threads x %d rounds on cpu %d: %s", threads, rounds, cpu, el.Round(time.Millisecond))
	// Generous: 6ms here with the yield, 13ms without. The bound is set
	// well above both so a loaded CI box does not fail it; what it
	// catches is a change that makes waiters spin for a whole timeslice
	// or worse.
	if el > 500*time.Millisecond {
		t.Errorf("took %s: waiters are spinning instead of yielding the core", el.Round(time.Millisecond))
	}
}
