package runner

import (
	"runtime"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pktio"
)

// pollingRunner is a runner whose n workers have not started and will poll.
func pollingRunner(t *testing.T, n int) *Runner {
	t.Helper()
	r := &Runner{}
	for i := range n {
		w := newWorker(i, dataplane.NewForwarder(dataplane.Config{Routes: -1, PoolSize: 256}),
			pktio.NewPort("nic0", &idleDev{caps: nicCaps}), -1)
		r.Workers = append(r.Workers, w)
		t.Cleanup(w.closeWake)
	}
	t.Cleanup(r.releaseProcs)
	return r
}

// TestTimersBesidePollingWorkers: with a worker that polls for every thread
// slot, a goroutine whose timer fires still runs soon. Without the slot it
// waits for Go to interrupt a worker, about 10 ms.
func TestTimersBesidePollingWorkers(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("one CPU: the kernel's own time slices are what would be measured")
	}
	old := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(old) })
	t.Setenv("GOMAXPROCS", "2")
	r := pollingRunner(t, 2)
	r.initWorkerIdle(&config.Config{})
	for _, w := range r.Workers {
		go w.run(64)
	}
	t.Cleanup(func() {
		for _, w := range r.Workers {
			w.requestStop()
			<-w.done
		}
	})
	late, n := 0, 100
	for range n {
		start := time.Now()
		time.Sleep(time.Millisecond)
		if time.Since(start) > 5*time.Millisecond {
			late++
		}
	}
	if late > n/4 {
		t.Errorf("%d of %d sleeps of 1ms took more than 5ms beside two polling workers", late, n)
	}
}

// TestRaiseProcs: one slot more than there are polling workers, only when they
// fill what there is; the CPU limits go on from the number before; and a stop
// brings it back, so that starts one after the other do not climb.
func TestRaiseProcs(t *testing.T) {
	old := runtime.GOMAXPROCS(3)
	t.Cleanup(func() { runtime.GOMAXPROCS(old) })
	t.Setenv("GOMAXPROCS", "3")
	for _, tc := range []struct{ polling, want int }{{0, 3}, {1, 3}, {2, 3}, {3, 4}, {5, 6}, {3, 4}} {
		r := pollingRunner(t, tc.polling)
		r.initWorkerIdle(&config.Config{})
		if got := runtime.GOMAXPROCS(0); got != tc.want {
			t.Errorf("%d polling workers: GOMAXPROCS %d, want %d", tc.polling, got, tc.want)
		}
		if got := hostCPULimits().procs; got != 3 {
			t.Errorf("%d polling workers: the limits have GOMAXPROCS %d, want the 3 from before", tc.polling, got)
		}
		r.close()
		r.close() // a stop after a failed start
		if got := runtime.GOMAXPROCS(0); got != 3 {
			t.Fatalf("%d polling workers: GOMAXPROCS %d after the stop, want 3", tc.polling, got)
		}
	}

	// A second runner beside the first keeps the room it needs.
	a, b := pollingRunner(t, 3), pollingRunner(t, 4)
	a.initWorkerIdle(&config.Config{})
	b.initWorkerIdle(&config.Config{})
	a.close()
	if got := runtime.GOMAXPROCS(0); got != 5 {
		t.Errorf("GOMAXPROCS %d with a runner of four polling workers left, want 5", got)
	}
	b.close()
	if got := runtime.GOMAXPROCS(0); got != 3 {
		t.Errorf("GOMAXPROCS %d at the end, want 3", got)
	}
}

// TestReleaseProcsGoesBackToAutomatic: with no GOMAXPROCS in the environment
// the number after the stop is Go's own choice, which it keeps up to date.
func TestReleaseProcsGoesBackToAutomatic(t *testing.T) {
	old := runtime.GOMAXPROCS(0)
	t.Cleanup(func() { runtime.GOMAXPROCS(old) })
	t.Setenv("GOMAXPROCS", "")
	runtime.SetDefaultGOMAXPROCS()
	auto := runtime.GOMAXPROCS(0)
	r := pollingRunner(t, auto)
	r.initWorkerIdle(&config.Config{})
	if got := runtime.GOMAXPROCS(0); got != auto+1 {
		t.Fatalf("GOMAXPROCS %d with %d polling workers, want one more", got, auto)
	}
	r.close()
	if got := runtime.GOMAXPROCS(0); got != auto {
		t.Errorf("GOMAXPROCS %d after the stop, want %d", got, auto)
	}
}
