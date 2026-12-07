// Package robustness provides shared test-support for the router's robustness
// tier: resource-usage probes (goroutines, open file descriptors, heap) used by
// leak/soak/churn tests across packages. It has no production callers — only
// _test.go files import it — so it deliberately avoids the testing package and
// returns plain values the caller asserts on.
//
// See docs/DESIGN-ROBUSTNESS.md for the testing program this supports.
package robustness

import (
	"fmt"
	"os"
	"runtime"
	"time"
)

// Snapshot is a point-in-time resource census of the current process.
type Snapshot struct {
	Goroutines int    // runtime.NumGoroutine()
	OpenFDs    int    // entries in /proc/self/fd (Linux); -1 if unavailable
	HeapAllocB uint64 // runtime.MemStats.HeapAlloc
}

// Take settles the runtime (GC + a brief pause to let just-finished goroutines
// exit and munmaps land) and returns a resource census. Settling matters for
// leak assertions: a goroutine that is returning but not yet gone, or a GC that
// hasn't run, would otherwise read as a false positive.
func Take() Snapshot {
	// Let transient goroutines finish and free their stacks/fds. Two GC rounds
	// because finalizers (e.g. os.File fd close) run after the first.
	for i := 0; i < 3; i++ {
		runtime.GC()
		time.Sleep(5 * time.Millisecond)
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return Snapshot{
		Goroutines: runtime.NumGoroutine(),
		OpenFDs:    countFDs(),
		HeapAllocB: ms.HeapAlloc,
	}
}

// countFDs counts open descriptors via /proc/self/fd. Returns -1 off Linux or
// if the directory can't be read (the caller should skip the fd assertion).
func countFDs() int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	// ReadDir itself holds one fd on the directory while open; it's closed by
	// the time this returns, so no adjustment is needed.
	return len(ents)
}

// Delta is the growth from a baseline snapshot to a later one.
type Delta struct {
	Goroutines int
	OpenFDs    int // 0 if either side lacked /proc/self/fd
	HeapAllocB int64
}

// Since returns the growth of s relative to base.
func (s Snapshot) Since(base Snapshot) Delta {
	fdGrowth := 0
	if base.OpenFDs >= 0 && s.OpenFDs >= 0 {
		fdGrowth = s.OpenFDs - base.OpenFDs
	}
	return Delta{
		Goroutines: s.Goroutines - base.Goroutines,
		OpenFDs:    fdGrowth,
		HeapAllocB: int64(s.HeapAllocB) - int64(base.HeapAllocB),
	}
}

// Leaked reports whether goroutines or fds grew beyond the given slack. Heap is
// reported for context but not gated (GC timing makes it noisy).
func (d Delta) Leaked(slackGoroutines, slackFDs int) bool {
	return d.Goroutines > slackGoroutines || d.OpenFDs > slackFDs
}

func (d Delta) String() string {
	return fmt.Sprintf("goroutines %+d, open-fds %+d, heap %+d KiB",
		d.Goroutines, d.OpenFDs, d.HeapAllocB/1024)
}
