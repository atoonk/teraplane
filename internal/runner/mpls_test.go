package runner

// Regression tests for the MPLS review round. These cover the seam the netns
// labs structurally cannot reach: the labs all run single-queue veth, so they
// only ever exercise ONE worker, and nothing else in the tree calls
// MplsSummary/MplsStats or drives both label writers at once.

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// startMplsRunner builds a W-worker runner over idle spin workers, with the
// MPLS bookkeeping maps initialised the way NewRunner does.
func startMplsRunner(t *testing.T, w int) *Runner {
	t.Helper()
	r := &Runner{
		mplsIfApplied:    map[uint16]bool{},
		mplsStaticLabels: map[uint32]mplsDesiredLabel{},
		mplsLcpLabels:    map[uint32]mplsDesiredLabel{},
		mplsLabelApplied: map[uint32]string{},
	}
	for i := 0; i < w; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		dp.SetInterfaceAddr(0, 0x0a000001)
		dp.SetInterfaceMpls(0, true)
		r.Workers = append(r.Workers, newWorker(i, dp, &spinIO{}, -1))
	}
	for _, w := range r.Workers {
		go w.run(64)
	}
	t.Cleanup(r.Stop)
	return r
}

func lcpPop(label uint32) LcpMplsLabel { return LcpMplsLabel{Pop: true} }

// TestMplsSummaryMultiWorker: MplsSummary and MplsStats fan out over every
// worker via ExecEach, which runs the closure CONCURRENTLY on each worker's
// goroutine. Accumulating into shared state there is a concurrent map write —
// a runtime throw that no recover can contain, so it kills the whole router.
// A /metrics scrape reaches both, so this needed no attacker at all.
func TestMplsSummaryMultiWorker(t *testing.T) {
	r := startMplsRunner(t, 8)

	labels := map[uint32]LcpMplsLabel{}
	for l := uint32(16000); l < 16200; l++ {
		labels[l] = lcpPop(l)
	}
	r.SetLcpMpls(labels)

	cfg := &config.Config{}
	for i := 0; i < 50; i++ {
		st := r.MplsSummary(cfg)
		if len(st.Labels) != len(labels) {
			t.Fatalf("summary listed %d labels, want %d", len(st.Labels), len(labels))
		}
		_ = r.MplsStats()
	}
}

// TestMplsStatsFoldsAcrossWorkers pins the per-worker-slot fold itself: each
// replica carries its own counters and the total must be their sum, not one
// worker's copy.
func TestMplsStatsFoldsAcrossWorkers(t *testing.T) {
	const workers = 4
	r := startMplsRunner(t, workers)
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		dp.Mpls.Switched = uint64(i) + 1 // 1+2+3+4 = 10
		dp.Mpls.Disposed4 = 2
	})
	got := r.MplsStats()
	if got.Switched != 10 {
		t.Fatalf("switched = %d, want 10 (sum over %d workers)", got.Switched, workers)
	}
	if got.Disposed4 != 2*workers {
		t.Fatalf("disposed4 = %d, want %d", got.Disposed4, 2*workers)
	}
}

// TestMplsReconcileIsAtomic: the static writer (the engine's commit
// goroutine) and the netlink writer (the LCP watcher) both compute a delta,
// update the applied fingerprints, and then program the workers. Those two
// halves have to be atomic with respect to each other — otherwise the deltas
// can commit in one order and land in the other, and because the fingerprint
// then says "already applied", that label stays wrong until something else
// changes it.
//
// This is an ORDERING bug, not a data race: both writers lock the maps
// correctly, so -race cannot see it, and a storm of concurrent calls will not
// reliably reproduce it either. So park one writer in the window between its
// merge and its Exec and prove the other cannot get through.
func TestMplsReconcileIsAtomic(t *testing.T) {
	r := startMplsRunner(t, 2)

	inWindow := make(chan struct{})
	release := make(chan struct{})
	otherDone := make(chan struct{})

	// Only the FIRST reconcile parks. Note this cannot be a sync.Once: Do
	// blocks later callers until the first f returns, which would stall
	// writer B for reasons that have nothing to do with the lock under test.
	var parked atomic.Bool
	r.testHookMplsReconcile = func() {
		if parked.CompareAndSwap(false, true) {
			close(inWindow)
			<-release
		}
	}
	t.Cleanup(func() { r.testHookMplsReconcile = nil })

	go func() { // writer A: parks in the merge->Exec window
		r.SetLcpMpls(map[uint32]LcpMplsLabel{16001: lcpPop(16001)})
	}()
	<-inWindow

	go func() { // writer B: must not be able to overtake A
		defer close(otherDone)
		r.SetMPLS(&config.Config{})
	}()

	select {
	case <-otherDone:
		close(release)
		t.Fatal("a second reconcile completed while the first was between its " +
			"merge and its programming: bookkeeping and dataplane can invert")
	case <-time.After(250 * time.Millisecond):
		// correct: B is blocked on mplsMu until A has finished programming
	}
	close(release)
	<-otherDone
}

// TestMplsReconcileConcurrentWriters is the companion smoke test: both
// writers churning flat out must still converge on a state where the
// bookkeeping and every worker's LFIB agree.
func TestMplsReconcileConcurrentWriters(t *testing.T) {
	r := startMplsRunner(t, 4)

	lcpA := map[uint32]LcpMplsLabel{16001: lcpPop(16001), 16002: lcpPop(16002)}
	lcpB := map[uint32]LcpMplsLabel{16002: lcpPop(16002), 16003: lcpPop(16003)}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // the LCP watcher: churns the learned set
		defer wg.Done()
		for i := 0; i < 300; i++ {
			if i%2 == 0 {
				r.SetLcpMpls(lcpA)
			} else {
				r.SetLcpMpls(lcpB)
			}
		}
	}()
	go func() { // the commit goroutine: churns the static block
		defer wg.Done()
		for i := 0; i < 300; i++ {
			r.SetMPLS(&config.Config{})
		}
	}()
	wg.Wait()

	// Settle on a known final state, then the dataplane must agree with the
	// bookkeeping: every label the merge believes it applied is programmed,
	// and nothing else is.
	final := map[uint32]LcpMplsLabel{16005: lcpPop(16005), 16006: lcpPop(16006)}
	r.SetLcpMpls(final)

	r.mapMu.RLock()
	applied := len(r.mplsLabelApplied)
	r.mapMu.RUnlock()
	if applied != len(final) {
		t.Fatalf("bookkeeping holds %d labels, want %d", applied, len(final))
	}

	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		// two LFIB keys per label (EOS and non-EOS)
		if n := len(dp.MplsRoutes()); n != 2*len(final) {
			t.Errorf("worker %d has %d LFIB entries, want %d", i, n, 2*len(final))
		}
	})
}

// TestSetLcpMplsPopFamilyIsUndeclared: neither LDP nor the kernel MPLS route
// states the payload family of a disposition, so a learned pop must be
// programmed as "read it off the wire". Defaulting it to IPv4 is what made
// every LDP-learned IPv6 label drop as mpls-bad-header.
func TestSetLcpMplsPopFamilyIsUndeclared(t *testing.T) {
	r := startMplsRunner(t, 2)
	r.SetLcpMpls(map[uint32]LcpMplsLabel{16020: lcpPop(16020)})

	r.mapMu.RLock()
	dl, ok := r.mplsLcpLabels[16020]
	r.mapMu.RUnlock()
	if !ok {
		t.Fatal("learned label not recorded")
	}
	if dl.payload != dataplane.MplsPayloadAny {
		t.Fatalf("learned pop payload = %v, want MplsPayloadAny", dl.payload)
	}

	st := r.MplsSummary(&config.Config{})
	if len(st.Labels) != 1 || st.Labels[0].Payload != "any" {
		t.Fatalf("show mpls payload = %+v, want one row reading \"any\"", st.Labels)
	}
}
