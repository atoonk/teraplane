package percpu

import (
	"sync"
	"testing"
	"unsafe"
)

// Any idx is correct: Load sums every slot, so a caller that passes a hash, a
// shard, or a worker id all read back the same total. This is the property that
// lets hot paths pass whatever index is already in a register.
func TestLoadSumsEverySlot(t *testing.T) {
	var c Counter
	for i := 0; i < 500; i++ {
		c.Inc(i) // walks past slots, wrapping via the mask
	}
	c.Add(3, 7)
	if got := c.Load(); got != 507 {
		t.Fatalf("Load = %d, want 507", got)
	}
}

// Concurrent writers on distinct slots must not lose increments. Run with
// -race: this is the shape the hot path uses (one worker per slot).
func TestConcurrentWritersLoseNothing(t *testing.T) {
	var c Counter
	const workers, per = 32, 1000
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				c.Inc(w)
			}
		}(w)
	}
	wg.Wait()
	if got := c.Load(); got != workers*per {
		t.Fatalf("Load = %d, want %d", got, workers*per)
	}
}

// A Counter must occupy whole cache lines per slot: two workers sharing a line
// is the false sharing this package exists to remove (per-worker throughput
// halved on every doubling of the worker count before it).
func TestSlotIsOneCacheLine(t *testing.T) {
	if got := unsafe.Sizeof(slot{}); got != 64 {
		t.Fatalf("slot size = %d bytes, want 64", got)
	}
}

// Distinct indices must land in distinct slots. Hot paths pass a worker or
// shard index precisely so increments stay on that core's cache line; a caller
// that passes one fixed index for every worker (as the tunnel drop counters
// once did) puts the whole fleet back on a single contended line, and does so
// on the path that runs hottest when the router is overloaded.
func TestDistinctIndicesUseDistinctSlots(t *testing.T) {
	var c Counter
	for i := 0; i < slots; i++ {
		c.Add(i, uint64(i+1))
	}
	for i := 0; i < slots; i++ {
		if got := c.s[i].v.Load(); got != uint64(i+1) {
			t.Fatalf("slot %d holds %d, want %d: indices are colliding", i, got, i+1)
		}
	}
	// And one fixed index piles everything onto a single slot, which is the
	// shape being avoided.
	var one Counter
	for i := 0; i < slots; i++ {
		one.Add(63, 1)
	}
	if got := one.s[63].v.Load(); got != uint64(slots) {
		t.Fatalf("fixed-index slot holds %d, want %d", got, slots)
	}
}
