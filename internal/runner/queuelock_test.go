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
// It asserts exclusion and an upper bound on the CPU time the work takes, not
// a hang: under CFS an unyielding spinner is preempted at the end of its
// timeslice, so the failure mode is throughput, not livelock. The bound is
// against the same work done by one thread that never waits, measured right
// before it: that holds under the race detector, which makes the work itself
// some fifty times slower, and CPU time does not count the other work on the
// cpu. Measured here: 0.8 to 1.3 times the lone thread with the yield; 3.1 to
// 4.8 times with spinLimit raised out of reach, and far more under the race
// detector.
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
	const threads, rounds = 8, 50
	// run has n threads share the rounds, and returns the CPU time they used.
	run := func(n int) time.Duration {
		var wg sync.WaitGroup
		var pinned atomic.Int32
		var used atomic.Int64
		count := 0 // guarded by l
		for g := 0; g < n; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runtime.LockOSThread() // for good: the thread ends pinned
				var one unix.CPUSet
				one.Set(cpu)
				if err := unix.SchedSetaffinity(0, &one); err != nil {
					return
				}
				pinned.Add(1)
				before := threadCPU()
				for i := 0; i < threads*rounds/n; i++ {
					l.Lock()
					count++
					for k := 0; k < 200000; k++ { // long enough to be preempted holding it
						count += k & 1
						count -= k & 1
					}
					l.Unlock()
				}
				used.Add(int64(threadCPU() - before))
			}()
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(60 * time.Second):
			t.Fatalf("%d threads pinned to one cpu did not finish in 60s", n)
		}
		if p := pinned.Load(); int(p) != n {
			t.Skipf("only %d of %d threads could pin themselves", p, n)
		}
		if count != threads*rounds {
			t.Fatalf("count = %d, want %d: the lock let two writers in", count, threads*rounds)
		}
		return time.Duration(used.Load())
	}
	// Other work on the cpu only ever adds to a measurement, so the least of
	// several is the one to judge. A quiet host needs one.
	const limit = 2
	alone, shared := time.Duration(1<<62), time.Duration(1<<62)
	start, tries := time.Now(), 0
	for tries < 100 && time.Since(start) < 20*time.Second {
		tries++
		alone, shared = min(alone, run(1)), min(shared, run(threads))
		if shared <= limit*alone {
			break
		}
	}
	ratio := float64(shared) / float64(alone)
	t.Logf("%d rounds on cpu %d, %d tries: %s of CPU time in one thread, %s in %d (%.2fx)", threads*rounds, cpu, tries,
		alone.Round(time.Microsecond), shared.Round(time.Microsecond), threads, ratio)
	if ratio > limit {
		t.Errorf("%.2f times the CPU time of the work alone: waiters are spinning instead of yielding the core", ratio)
	}
}

// threadCPU is the CPU time the calling thread has used.
func threadCPU() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts); err != nil {
		panic(err)
	}
	return time.Duration(ts.Nano())
}
