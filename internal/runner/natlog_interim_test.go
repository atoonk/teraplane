package runner

// Pacing of the interim re-log walk for SMALL subscriber populations.
//
// natlog_scale_test.go covers the other end — enough subscribers that a tick's
// share is thousands of records and the bounded buffer is the constraint. The
// bug these cover is the opposite regime, and it is the one every lab and every
// small deployment sits in: fewer live subscribers than there are drain ticks in
// an interim interval.

import (
	"fmt"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// natLogSmallConf: two subscribers' worth of pool and the 128-port block the
// hardware run used, with the interim interval left at an explicit 60.
const natLogSmallConf = `nat {
    pool wan { prefix 198.51.100.0/30; }
    cgnat subs { from 10.200.0.0/24; pool wan; port-block-size 128; }
    logging { interim-interval 60; collector 127.0.0.1 { format syslog; port 5514; events port-blocks; } }
}
`

// smallInterimRig seats n subscribers, then takes the RUNNING pipeline down and
// hands back a logger the test drives tick by tick.
//
// The background ticker has to go: it advances the same store cursor the test
// is stepping, so anything counted with it running is the sum of two walkers and
// a pacing assertion measured against it is meaningless.
func smallInterimRig(t *testing.T, n int) (*Runner, *natLogger, *countingSink) {
	t.Helper()
	r := natLogRunner(t, natLogSmallConf)
	for i := 0; i < n; i++ {
		if got := r.natCGStore.AllocPortsForTest(uint32(0x0AC80000+10+i), 1); got != 1 {
			t.Fatalf("subscriber %d did not get a port block", i)
		}
	}
	// Stops the drain goroutine. retiring=false, so the blocks just seated stay
	// held — releasing them here would leave nothing to restate.
	r.stopNATLogging(false)
	r.natCGStore.EnableNATLogging(dataplane.NATLogShards * 256)
	// Clear the allocation records so what is counted is the walk's own.
	r.natCGStore.DrainNATLog(make([]dataplane.NATLogEvent, 4096))

	// Built through the daemon's own constructor, so the logger under test
	// cannot drift from the one production runs — including its queue depth,
	// which is what interimChunk sizes the walk against.
	cfg := mustParse(t, natLogBase+natLogSmallConf)
	plan, ok := cfg.LogPlanOf()
	if !ok {
		t.Fatal("the rig config carries no logging plan")
	}
	sink := &countingSink{}
	nl := newNATLogger(plan, cfg.System.Hostname, r.natCGStore.Epoch())
	nl.sinks = []NATLogSink{sink}
	return r, nl, sink
}

func interimActive(t *testing.T, s *countingSink) int {
	t.Helper()
	evs, _ := s.got()
	n := 0
	for _, e := range evs {
		if e.Kind == dataplane.NATLogBlockActive {
			n++
		}
	}
	return n
}

// TestInterimHonoursIntervalForASmallPopulation is the hardware defect.
//
// Two live blocks at interim-interval 60: interimStep sized a tick's budget as
// ceil(total/ticks) and then forced it to at least one, so every 100ms drain
// tick restated a whole subscriber. A two-slot table was walked end to end in
// 200 milliseconds and each block was restated 300 times per configured
// interval. The collector saw 60 PORT_BLOCK_ACTIVE records in six seconds where
// it was sized for two per minute.
//
// The invariant is a full pass per interval at ANY population, not a floor of
// one subscriber per tick.
func TestInterimHonoursIntervalForASmallPopulation(t *testing.T) {
	r, nl, sink := smallInterimRig(t, 2)

	const interval = 60
	ticks := interval * int(time.Second/natLogDrainInterval)

	// Half an interval covers half the table, not the table 150 times over.
	for i := 0; i < ticks/2; i++ {
		nl.interimStep(r.natCGStore, interval)
		nl.drainOnce(r.natCGStore)
	}
	if got := interimActive(t, sink); got != 1 {
		t.Fatalf("half an interim interval restated %d of 2 live blocks, want 1: "+
			"the walk is not pacing against the configured interval", got)
	}

	for i := ticks / 2; i < ticks; i++ {
		nl.interimStep(r.natCGStore, interval)
		nl.drainOnce(r.natCGStore)
	}
	if got := interimActive(t, sink); got != 2 {
		t.Fatalf("one interim interval restated %d records for 2 live blocks, want 2: "+
			"each block must be restated about once per interval, no more and no less", got)
	}

	// And the pass keeps its period rather than being a one-off: a second
	// interval restates each block once more.
	for i := 0; i < ticks; i++ {
		nl.interimStep(r.natCGStore, interval)
		nl.drainOnce(r.natCGStore)
	}
	if got := interimActive(t, sink); got != 4 {
		t.Fatalf("two interim intervals restated %d records for 2 live blocks, want 4", got)
	}
}

// TestInterimCoversEverySubscriberOncePerInterval: pacing that skipped anyone
// would be worse than the flood it replaces, since an interim record is the only
// cover a collector has for an allocation record the network dropped.
func TestInterimCoversEverySubscriberOncePerInterval(t *testing.T) {
	const subs = 7
	r, nl, sink := smallInterimRig(t, subs)

	const interval = 30
	ticks := interval * int(time.Second/natLogDrainInterval)
	for i := 0; i < ticks; i++ {
		nl.interimStep(r.natCGStore, interval)
		nl.drainOnce(r.natCGStore)
	}

	evs, _ := sink.got()
	seen := map[uint32]int{}
	for _, e := range evs {
		if e.Kind == dataplane.NATLogBlockActive {
			seen[e.InAddr]++
		}
	}
	if len(seen) != subs {
		t.Fatalf("%d of %d subscribers were restated in a full interval; the rest get "+
			"no cover for a lost allocation record", len(seen), subs)
	}
	for addr, n := range seen {
		if n != 1 {
			t.Errorf("subscriber %d.%d.%d.%d restated %d times in one interval, want 1",
				byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr), n)
		}
	}
}

// TestInterimRateIsSaneOnTheLivePipeline measures the running daemon rather than
// a hand-driven logger, because that is what the hardware run measured: `show
// nat logging` emitted climbing by 32 in five seconds with no traffic offered.
func TestInterimRateIsSaneOnTheLivePipeline(t *testing.T) {
	r := natLogRunner(t, natLogSmallConf)
	sink := &countingSink{}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	for i := 0; i < 2; i++ {
		if got := r.natCGStore.AllocPortsForTest(uint32(0x0AC8000A+i), 1); got != 1 {
			t.Fatalf("subscriber %d did not get a port block", i)
		}
	}
	// Let the allocation records through, then start counting.
	time.Sleep(3 * natLogDrainInterval)
	sink.reset()

	time.Sleep(time.Second)

	// One second of a 60-second interval over two blocks is a thirtieth of a
	// record. Zero is the honest expectation; one is allowed for the tick that
	// happens to spend the accumulator. Before the fix this was ten a second.
	if got := interimActive(t, sink); got > 1 {
		t.Fatalf("%d interim records in one second for 2 live blocks at "+
			"interim-interval 60; expected at most 1. The walk is running at the "+
			"drain rate rather than the configured interval", got)
	}
}

// natLogSmallConfPort is natLogSmallConf with the collector port varied, which
// is the cheapest edit that makes samePlan false and so rebuilds the pipeline
// against the same store.
func natLogSmallConfPort(port int) string {
	return fmt.Sprintf(`nat {
    pool wan { prefix 198.51.100.0/30; }
    cgnat subs { from 10.200.0.0/24; pool wan; port-block-size 128; }
    logging { interim-interval 60; collector 127.0.0.1 { format syslog; port %d; events port-blocks; } }
}
`, port)
}

// TestInterimCreditSurvivesAPipelineRebuild is the fail-open the pacing fix
// introduced and the review caught.
//
// The walk's POSITION always survived a rebuild — the cursor lives in the store
// — but its unspent credit lived on the natLogger, and startNATLogging builds a
// new one for any collector, hostname, queue-depth, observation-domain or
// interval edit. Below one slot per tick the credit IS the pass: discard it
// often enough and the walk never reaches a whole slot, so the loss insurance
// silently stops existing while `show nat logging` still reports the interval.
func TestInterimCreditSurvivesAPipelineRebuild(t *testing.T) {
	r := natLogRunner(t, natLogSmallConf)
	for i := 0; i < 2; i++ {
		if got := r.natCGStore.AllocPortsForTest(uint32(0x0AC8000A+i), 1); got != 1 {
			t.Fatalf("subscriber %d did not get a port block", i)
		}
	}

	// Wait for the running walk to bank some credit. At interval 60 with two
	// subscribers a tick banks 2 of the 600 needed, so this is a few ticks.
	var before int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		nl := r.natLog
		r.mu.Unlock()
		nl.mu.Lock()
		before = nl.interimAcc
		nl.mu.Unlock()
		if before > 0 {
			break
		}
		time.Sleep(natLogDrainInterval)
	}
	if before == 0 {
		t.Fatal("the walk banked no credit in 5s; the rest of this test proves nothing")
	}

	r.startNATLogging(mustParse(t, natLogBase+natLogSmallConfPort(5516)))

	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	after := nl.interimAcc
	nl.mu.Unlock()
	if after < before {
		t.Fatalf("a collector edit dropped the interim walk's credit (%d -> %d). "+
			"Repeat the edit faster than interval/population and the walk never "+
			"restates anything at all", before, after)
	}
}

// TestInterimSurvivesRebuildChurn is the same defect measured as an operator
// would see it: records at the collector, not a field on a struct.
//
// 30 subscribers at interval 60 earn a slot every 20 ticks (2s), and the
// pipeline is rebuilt every 700ms — far too often for any credit to survive if
// a rebuild discards it. Before the fix this produced exactly zero.
func TestInterimSurvivesRebuildChurn(t *testing.T) {
	r := natLogRunner(t, natLogSmallConf)
	sink := &countingSink{}
	install := func() {
		r.mu.Lock()
		nl := r.natLog
		r.mu.Unlock()
		nl.mu.Lock()
		nl.sinks = []NATLogSink{sink}
		nl.mu.Unlock()
	}
	install()
	for i := 0; i < 30; i++ {
		if got := r.natCGStore.AllocPortsForTest(uint32(0x0AC8000A+i), 1); got != 1 {
			t.Fatalf("subscriber %d did not get a port block", i)
		}
	}
	time.Sleep(3 * natLogDrainInterval)
	sink.reset()

	for i := 0; i < 7; i++ {
		time.Sleep(700 * time.Millisecond)
		r.startNATLogging(mustParse(t, natLogBase+natLogSmallConfPort(5520+i)))
		install()
	}

	// ~4.9s at one slot per 2s is two or three; one is enough to prove the walk
	// is not starved, and asserting a tight count would make this timing-fragile.
	if got := interimActive(t, sink); got < 1 {
		t.Fatalf("no interim records at all across %v of rebuild churn with 30 live "+
			"blocks; the walk is being starved by pipeline rebuilds", 7*700*time.Millisecond)
	}
}

// TestOneInterimWalkerPerStore: a second logger against the same store would
// double the restatement rate and, sharing one cursor, would interleave into
// visible duplicates — which is what a repeat of the same block per drain tick
// looked like on the hardware.
//
// A rebuild is the only way a second one can appear (startNATLogging on a
// changed plan), so pin that the old walker is gone before the new one runs.
func TestOneInterimWalkerPerStore(t *testing.T) {
	r := natLogRunner(t, natLogSmallConf)
	r.mu.Lock()
	first := r.natLog
	r.mu.Unlock()
	if first == nil {
		t.Fatal("no logger after the pipeline was started")
	}

	// A changed collector: the one edit that rebuilds the pipeline against the
	// SAME store.
	cfg := mustParse(t, natLogBase+`nat {
    pool wan { prefix 198.51.100.0/30; }
    cgnat subs { from 10.200.0.0/24; pool wan; port-block-size 128; }
    logging { interim-interval 60; collector 127.0.0.1 { format syslog; port 5515; events port-blocks; } }
}
`)
	store := r.natCGStore
	r.startNATLogging(cfg)

	r.mu.Lock()
	second := r.natLog
	r.mu.Unlock()
	if second == nil || second == first {
		t.Fatalf("a collector change did not rebuild the pipeline (first=%p second=%p)", first, second)
	}
	if r.natCGStore != store {
		t.Fatal("a logging-only edit replaced the store; the blocks it holds were dropped")
	}
	select {
	case <-first.stop:
	default:
		t.Fatal("the previous walker is still running against the shared store: " +
			"two walkers restate at twice the configured rate")
	}

	// Re-applying the same plan must not build a third.
	r.startNATLogging(cfg)
	r.mu.Lock()
	third := r.natLog
	r.mu.Unlock()
	if third != second {
		t.Fatal("an unchanged plan rebuilt the pipeline")
	}
}
