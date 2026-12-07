package runner

// Slice E policy: interim re-logging, rate limiting, and the teardown drain.
//
// These are the behaviours that decide whether an attribution log is TRUSTWORTHY
// rather than merely present — whether a lost datagram is recoverable, whether a
// burst is summarised or silently swallowed, and whether the record set stays
// consistent when the table underneath is replaced.

import (
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// --- rate limiting ---------------------------------------------------------

func TestTokenBucketAllowsThenSuppresses(t *testing.T) {
	b := newTokenBucket(10)
	now := time.Now()

	allowed := 0
	for i := 0; i < 100; i++ {
		if b.allow(now) {
			allowed++
		}
	}
	if allowed != 10 {
		t.Fatalf("a 10/s bucket allowed %d of 100 instantaneous records, want 10", allowed)
	}
	if b.suppressed != 90 {
		t.Fatalf("suppressed = %d, want 90 — every discarded record must be counted", b.suppressed)
	}

	// Tokens refill with time.
	if !b.allow(now.Add(time.Second)) {
		t.Fatal("bucket did not refill after a second")
	}
}

func TestTokenBucketZeroRateIsUnlimited(t *testing.T) {
	b := newTokenBucket(0)
	now := time.Now()
	for i := 0; i < 1000; i++ {
		if !b.allow(now) {
			t.Fatal("a zero-rate bucket suppressed a record; zero must mean unlimited")
		}
	}
	if b.suppressed != 0 {
		t.Fatalf("suppressed = %d on an unlimited bucket", b.suppressed)
	}
}

// TestRateLimitNeverTouchesBlockRecords is the important one. Exhaustion and
// quota are the same refusal restated and can be thinned; a block record IS the
// attribution, and dropping one to save bandwidth defeats the feature.
func TestRateLimitNeverTouchesBlockRecords(t *testing.T) {
	nl := &natLogger{
		exhaustLimit: newTokenBucket(1),
		quotaLimit:   newTokenBucket(1),
	}
	evs := make([]dataplane.NATLogEvent, 0, 300)
	for i := 0; i < 100; i++ {
		evs = append(evs,
			dataplane.NATLogEvent{Kind: dataplane.NATLogBlockAlloc, InAddr: uint32(i)},
			dataplane.NATLogEvent{Kind: dataplane.NATLogPoolExhaust},
			dataplane.NATLogEvent{Kind: dataplane.NATLogQuota, InAddr: uint32(i)},
		)
	}
	kept := nl.rateLimit(evs)

	blocks, exhaust, quota := 0, 0, 0
	for _, e := range kept {
		switch e.Kind {
		case dataplane.NATLogBlockAlloc:
			blocks++
		case dataplane.NATLogPoolExhaust:
			exhaust++
		case dataplane.NATLogQuota:
			quota++
		}
	}
	if blocks != 100 {
		t.Fatalf("%d of 100 block records survived rate limiting; block records must never be dropped", blocks)
	}
	if exhaust > 5 || quota > 5 {
		t.Fatalf("rate limit did not bite: %d exhaustion, %d quota survived a 1/s limit", exhaust, quota)
	}
	if nl.exhaustLimit.suppressed == 0 || nl.quotaLimit.suppressed == 0 {
		t.Fatal("records were dropped without being counted")
	}
}

// TestRateLimitAlsoBlockActive: interim re-logs are block records too, and
// thinning them would undo the loss insurance they exist to provide.
func TestRateLimitAlsoBlockActive(t *testing.T) {
	nl := &natLogger{exhaustLimit: newTokenBucket(1), quotaLimit: newTokenBucket(1)}
	evs := make([]dataplane.NATLogEvent, 200)
	for i := range evs {
		evs[i] = dataplane.NATLogEvent{Kind: dataplane.NATLogBlockActive, InAddr: uint32(i)}
	}
	if got := len(nl.rateLimit(evs)); got != 200 {
		t.Fatalf("%d of 200 interim re-logs survived; they must never be rate limited", got)
	}
}

// --- teardown wiring -------------------------------------------------------
//
// That DrainForShutdown actually emits a release per live block is proved in
// the dataplane package, where blocks can be allocated directly. What is under
// test here is that the runner CALLS it — on an explicit stop, and on the store
// replacement that a pool-shape change triggers.

func TestTeardownDrainsBeforeDisabling(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	sink := &countingSink{}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	r.natCGStore.InjectNATLogEvent(dataplane.NATLogEvent{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 0x64400001, PortLo: 1024, PortHi: 1151,
	})
	r.stopNATLogging(true)

	evs, closed := sink.got()
	if len(evs) == 0 {
		t.Fatal("teardown discarded a buffered record")
	}
	if !closed {
		t.Fatal("teardown did not close the sink")
	}
}

// TestStoreReplacementRestartsThePipeline: a pool-shape change replaces the
// session store, and the exporter must be re-pointed at the new one rather than
// left holding a table that no longer exists.
func TestStoreReplacementRestartsThePipeline(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	r.mu.Lock()
	first := r.natLog
	firstStore := r.natCGStore
	r.mu.Unlock()

	cfg2 := mustParse(t, natLogBase+`nat {
    pool wan { prefix 203.0.113.128/26; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 128; }
    logging { collector 10.0.0.5; }
}
`)
	r.buildNATStore(cfg2)
	t.Cleanup(func() { r.stopNATLogging(true) })

	r.mu.Lock()
	second := r.natLog
	secondStore := r.natCGStore
	r.mu.Unlock()

	if firstStore == secondStore {
		t.Fatal("a pool change did not replace the store; the test premise is gone")
	}
	if first == second {
		t.Fatal("the exporter still points at the retired store")
	}
	if st := r.NATLogging(); !st.Enabled {
		t.Fatal("logging did not come back up against the new store")
	}
}

// TestLoggingEditDoesNotReleaseLiveBlocks is a regression test for a bug that
// would have been service-affecting on a routine 3am config edit.
//
// buildNATStore REUSES the store when the pool shape is unchanged, then calls
// startNATLogging. If only the logging block changed — a new collector address,
// a different interim-interval — startNATLogging used to tear the pipeline down
// with stopNATLogging, which called DrainForShutdown on the LIVE store. That
// walks every subscriber and releases its blocks, and cgAddrPorts.freeBlock
// clears the in-use port bits of sessions that are still running. The freed
// range could then be handed to a DIFFERENT subscriber, so two subscribers
// translate behind one external address and port: return traffic is
// misdelivered, and the attribution log names the wrong customer — the exact
// failure this whole feature exists to prevent.
func TestLoggingEditDoesNotReleaseLiveBlocks(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	store := r.natCGStore

	// A subscriber with a live block and live ports.
	store.AllocPortsForTest(0x64400001, 40)
	before := store.NATBlockStats()
	if before.Live == 0 {
		t.Fatal("no block was allocated; the test premise is gone")
	}
	portsBefore := store.Stats().Ports

	// A logging-only edit: same pool, same rule, different collector.
	cfg2 := mustParse(t, natLogBase+`nat {
    pool wan { prefix 203.0.113.64/26; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 128; }
    logging { collector 10.0.0.9; }
}
`)
	r.buildNATStore(cfg2)
	t.Cleanup(func() { r.stopNATLogging(true) })

	if store != r.natCGStore {
		t.Fatal("a logging-only edit replaced the session store")
	}
	after := store.NATBlockStats()
	if after.Live != before.Live {
		t.Fatalf("a logging-only edit released %d live block(s): %d -> %d",
			before.Live-after.Live, before.Live, after.Live)
	}
	portsAfter := store.Stats().Ports
	for addr, b := range portsBefore {
		if a := portsAfter[addr]; a.Used < b.Used {
			t.Fatalf("a logging-only edit freed %d in-use port(s) on %08x: %d -> %d — "+
				"those ports can now be reissued to another subscriber while the "+
				"original still uses them", b.Used-a.Used, addr, b.Used, a.Used)
		}
	}
}

// TestStopReleasesBlocksOnlyAfterWorkersAreDown is B7, asserted behaviourally
// rather than by reading the source.
//
// Runner.Stop used to call stopNATLogging(true) — and therefore
// DrainForShutdown, and therefore releaseAllBlocks — BEFORE requesting worker
// stop. freeBlock clears the in-use port bits of the ranges it hands back, so a
// session created in that window could be given a port inside a block another
// subscriber still holds: misdelivered return traffic and a log naming the wrong
// customer. The same class of corruption the first review caught on the config
// path, narrowed to the shutdown window.
//
// The test observes the ordering through the sink. Release records can only be
// written while the log pipeline is draining, which is the last thing Stop does;
// if any worker is still running at that moment, the ordering has regressed.
func TestStopReleasesBlocksOnlyAfterWorkersAreDown(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	// Real workers, so "still running" is a question with an answer.
	for i := 0; i < 4; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
		w := newWorker(i, dp, &stubIO{}, -1)
		go w.run(64)
		r.Workers = append(r.Workers, w)
	}

	sink := &orderingSink{r: r}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	// Live blocks for the teardown to release.
	for i := 0; i < 8; i++ {
		if r.natCGStore.AllocPortsForTest(uint32(0x64400000+i), 2) == 0 {
			t.Fatalf("subscriber %d took no block", i)
		}
	}
	if r.natCGStore.NATBlockStats().Live == 0 {
		t.Fatal("setup: no live blocks to release")
	}

	r.Stop()

	releases, liveAtRelease := sink.result()
	if releases == 0 {
		t.Fatal("shutdown emitted no release records; every live block would be " +
			"left open in the collector's view")
	}
	if liveAtRelease != 0 {
		t.Fatalf("%d workers were still forwarding when %d release records were "+
			"written: freeBlock clears in-use port bits, so a session created in "+
			"that window can be handed a port inside a block another subscriber "+
			"still holds", liveAtRelease, releases)
	}
}

// orderingSink counts release records and, for each batch, how many workers were
// still running when it arrived.
type orderingSink struct {
	mu            sync.Mutex
	r             *Runner
	releases      int
	liveAtRelease int
}

func (s *orderingSink) Write(evs []dataplane.NATLogEvent) {
	n := 0
	for _, e := range evs {
		if e.Kind == dataplane.NATLogBlockFree {
			n++
		}
	}
	if n == 0 {
		return
	}
	live := 0
	for _, w := range s.r.Workers {
		select {
		case <-w.done: // stopped
		default:
			live++
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releases += n
	if live > s.liveAtRelease {
		s.liveAtRelease = live
	}
}
func (s *orderingSink) Close() error { return nil }
func (s *orderingSink) Name() string { return "ordering" }
func (s *orderingSink) result() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releases, s.liveAtRelease
}
