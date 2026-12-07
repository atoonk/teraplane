package wgconn

import (
	"fmt"
	"sync"
	"testing"

	"github.com/tailscale/wireguard-go/replay"
)

// TestReplayWindowMatchesTheRealFilter pins our local replayWindow constant to
// the filter a real peer runs.
//
// The constant is deliberately local -- the fork exists to enable this
// datapath, not to export conveniences -- so something has to notice if
// upstream changes the window. This drives the actual replay.Filter: a counter
// exactly replayWindow behind the highest seen is still accepted, one further
// back is not. If upstream resizes the window, this fails here instead of
// silently invalidating every batch bound below.
func TestReplayWindowMatchesTheRealFilter(t *testing.T) {
	// Advance the filter to a high counter, then probe backwards.
	var f replay.Filter
	const top = 100000
	if !f.ValidateCounter(top, ^uint64(0)>>1) {
		t.Fatal("filter rejected the first counter")
	}
	if !f.ValidateCounter(top-replayWindow, ^uint64(0)>>1) {
		t.Errorf("a counter %d behind the top was rejected: the real window is "+
			"SMALLER than our replayWindow constant, so every batch bound is too loose", replayWindow)
	}
	var g replay.Filter
	if !g.ValidateCounter(top, ^uint64(0)>>1) {
		t.Fatal("filter rejected the first counter")
	}
	if g.ValidateCounter(top-replayWindow-1, ^uint64(0)>>1) {
		t.Errorf("a counter %d behind the top was accepted: the real window is "+
			"LARGER than our constant, so the bound is needlessly tight", replayWindow+1)
	}
}

// TestTxBatchStaysInsideTheReplayWindow is the invariant that only lived in a
// comment, with a constant ("48 workers") that config had already outgrown:
// config accepts `queues 64`, queues are workers 1:1, and 64 x 128 = 8192 puts
// the worst-case displacement 63 counters past the window.
func TestTxBatchStaysInsideTheReplayWindow(t *testing.T) {
	t.Setenv("TERAPLANE_WG_TXBATCH", "") // hermetic: an ambient knob must not fail this
	for _, workers := range []int{1, 2, 8, 32, 48, 63, 64, 128, 256} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			bm, err := txBatchMaxFor(workers)
			if err != nil {
				t.Fatalf("txBatchMaxFor(%d): %v", workers, err)
			}
			if bm < 1 {
				t.Fatalf("batch %d is not usable", bm)
			}
			// The budget is the window MINUS the slow path's reserve: both
			// senders draw from one nonce counter, so spending the whole
			// window on workers leaves the other sender nothing.
			if worst := workers*bm - 1; worst+slowPathReserve > replayWindow {
				t.Errorf("workers=%d batch=%d: worst case %d plus the %d slow-path reserve exceeds the %d-packet window",
					workers, bm, worst, slowPathReserve, replayWindow)
			}
		})
	}
}

// TestTxBatchClampBoundary pins where the default stops being safe.
//
// The budget is (replayWindow - slowPathReserve), so the default 128 holds
// while workers <= (8128-256)/128 = 61. The rigs this was tuned on (48 workers)
// are therefore untouched, which matters: their measured behaviour is the only
// evidence any of these numbers have. Above 61 the batch shrinks, and at the
// 64-worker ceiling it is 123.
func TestTxBatchClampBoundary(t *testing.T) {
	t.Setenv("TERAPLANE_WG_TXBATCH", "")
	const lastUnclamped = (replayWindow - slowPathReserve) / txBatchDefault // 61

	for _, workers := range []int{1, 8, 48, lastUnclamped} {
		bm, err := txBatchMaxFor(workers)
		if err != nil {
			t.Fatalf("workers=%d: %v", workers, err)
		}
		if bm != txBatchDefault {
			t.Errorf("workers=%d: batch %d, want the untouched default %d", workers, bm, txBatchDefault)
		}
	}
	for _, workers := range []int{lastUnclamped + 1, 63, MaxSupportedWorkers} {
		bm, err := txBatchMaxFor(workers)
		if err != nil {
			t.Fatalf("workers=%d: %v", workers, err)
		}
		if bm >= txBatchDefault {
			t.Errorf("workers=%d: batch %d was not reduced from %d", workers, bm, txBatchDefault)
		}
		if worst := workers*bm - 1; worst+slowPathReserve > replayWindow {
			t.Errorf("workers=%d batch=%d: worst case %d plus the %d reserve exceeds the %d window",
				workers, bm, worst, slowPathReserve, replayWindow)
		}
	}
}

// TestTxBatchEnvOverride: valid-but-unsafe values are clamped, malformed and
// non-positive ones are rejected in favour of the default.
func TestTxBatchEnvOverride(t *testing.T) {
	for _, tc := range []struct {
		env     string
		workers int
		want    int
		note    string
	}{
		{"256", 8, 256, "valid and safe at 8 workers"},
		{"256", 64, 123, "valid but unsafe: clamped to the window minus the slow-path reserve"},
		{"64", 8, 64, "valid, below the default"},
		{"0", 8, txBatchDefault, "non-positive: rejected"},
		{"-5", 8, txBatchDefault, "negative: rejected"},
		{"banana", 8, txBatchDefault, "malformed: rejected"},
		{"99999", 8, wgMaxTxBatchCeiling, "above the ceiling: capped"},
	} {
		t.Run(tc.env+"/"+fmt.Sprint(tc.workers), func(t *testing.T) {
			t.Setenv("TERAPLANE_WG_TXBATCH", tc.env)
			bm, err := txBatchMaxFor(tc.workers)
			if err != nil {
				t.Fatalf("%s: %v", tc.note, err)
			}
			if bm != tc.want {
				t.Errorf("%s: batch %d, want %d", tc.note, bm, tc.want)
			}
			if worst := tc.workers*bm - 1; worst > replayWindow {
				t.Errorf("%s: displacement %d exceeds the window", tc.note, worst)
			}
		})
	}
}

// TestNewFastPathTxSizesForTheCeiling: the production constructor takes no
// worker count at all, so a caller cannot hand it the live one -- the mistake
// that made the batch go stale across a runner replacement, and the one a
// worker-count parameter kept inviting.
func TestNewFastPathTxSizesForTheCeiling(t *testing.T) {
	t.Setenv("TERAPLANE_WG_TXBATCH", "")
	f, err := NewFastPathTx(1420)
	if err != nil {
		t.Fatal(err)
	}
	want, err := txBatchMaxFor(MaxSupportedWorkers)
	if err != nil {
		t.Fatal(err)
	}
	if f.BatchMax() != want {
		t.Errorf("batch %d, want the ceiling-safe %d", f.BatchMax(), want)
	}
	if _, err := txBatchMaxFor(0); err == nil {
		t.Error("txBatchMaxFor(0) succeeded; want an error")
	}
}

// TestFastPathTxInstancesAreIndependent is why the batch cap and its pool moved
// off the package: two devices with different worker counts must not share a
// limit, and must not hand each other arenas sized for the other's bound.
func TestFastPathTxInstancesAreIndependent(t *testing.T) {
	t.Setenv("TERAPLANE_WG_TXBATCH", "") // "" reads as unset, and Setenv restores the caller's value
	small, err := newFastPathTx(64)
	if err != nil {
		t.Fatal(err)
	}
	big, err := newFastPathTx(8)
	if err != nil {
		t.Fatal(err)
	}
	if small.BatchMax() >= big.BatchMax() {
		t.Fatalf("64-worker batch %d should be smaller than the 8-worker batch %d",
			small.BatchMax(), big.BatchMax())
	}
	// Exercise both pools concurrently: an arena sized for the smaller bound
	// must never be handed to the instance with the larger one.
	var wg sync.WaitGroup
	for _, f := range []*FastPathTx{small, big} {
		f := f
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 50; j++ {
					b, _ := f.pool.Get().(*txBatch)
					if b == nil {
						b = newTxBatch(f.effBatchMax())
					}
					if got := cap(b.bufs); got < f.effBatchMax() {
						t.Errorf("pooled batch holds %d, instance needs %d", got, f.effBatchMax())
					}
					f.pool.Put(b)
				}
			}()
		}
	}
	wg.Wait()
}

// TestZeroValueFastPathTxDoesNotSpin: &FastPathTx{} has no batch cap, and a
// stride of zero in the chunk loop would hang a forwarding worker forever.
func TestZeroValueFastPathTxDoesNotSpin(t *testing.T) {
	f := &FastPathTx{}
	if f.effBatchMax() < 1 {
		t.Fatalf("zero-value batch stride is %d; the chunk loop would never advance", f.effBatchMax())
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pkts := make([][]byte, 300)
		for i := range pkts {
			pkts[i] = make([]byte, 40)
		}
		// No device: punts everything, but it must TERMINATE.
		_ = f.TryEncryptBatch(pkts, nil, 0)
	}()
	<-done
}

// TestTxBatchIsSafeAtTheWorkerCeiling is the runner-replacement guarantee.
//
// A FastPathTx is built once and SURVIVES runner replacement: a commit that
// raises a queue count builds a new runner with more workers and re-points
// the node at it without rebuilding the fast path. So an instance sized for
// the workers present at start (48 -> batch 128) would be unsafe the moment
// the box grew to 64 (64*128-1 = 8191 > 8128). Production sizes for the
// ceiling instead; this pins that the ceiling-sized batch is safe at the
// ceiling, so no runner the box can grow to can push a peer past the window.
func TestTxBatchIsSafeAtTheWorkerCeiling(t *testing.T) {
	t.Setenv("TERAPLANE_WG_TXBATCH", "") // "" reads as unset, and Setenv restores the caller's value
	f, err := NewFastPathTx(1420)
	if err != nil {
		t.Fatal(err)
	}
	if worst := MaxSupportedWorkers*f.BatchMax() - 1; worst > replayWindow {
		t.Fatalf("ceiling-sized batch %d at %d workers displaces up to %d, past the %d window",
			f.BatchMax(), MaxSupportedWorkers, worst, replayWindow)
	}
	// And the ceiling really is the ceiling this package enforces elsewhere:
	// the decrypt scratch is a fixed [maxScratchWorkers] array, and a worker
	// index beyond it is refused. Raising one without the other is a bug.
	if MaxSupportedWorkers != maxScratchWorkers {
		t.Fatalf("MaxSupportedWorkers=%d but the decrypt scratch holds %d workers",
			MaxSupportedWorkers, maxScratchWorkers)
	}
}
