package runner

// Scale behaviour of the control-plane walks. Every other test in this package
// runs with a handful of subscribers; these run with enough that the bounded
// event buffer matters, which is the only regime where the pacing is doing any
// work at all.

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// natLogScaleConf: a wide pool and the smallest block, so thousands of
// subscribers each hold a block on the default 4096-record buffer.
const natLogScaleConf = `nat {
    pool wan { prefix 203.0.113.0/24; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 64; max-ports-per-subscriber 512; }
    logging { collector 10.0.0.5; interim-interval 60; }
}
`

// TestInterimWalkLosesNothingAtScale is B3, and it is the loss-insurance
// mechanism becoming the loss.
//
// interimStep sized a tick's budget as total/interval and handed the whole
// thing to InterimReLog in ONE call, which emitted every one of those
// subscribers' records into the bounded buffer before the drain that follows it
// ran. At the default 4096-record queue that starts dropping around 246k
// subscribers at interim-interval 60 — and interim records exist precisely for
// the collector that missed the original allocation, so dropping them silently
// removes the only backstop the design has against UDP loss.
func TestInterimWalkLosesNothingAtScale(t *testing.T) {
	r := natLogRunner(t, natLogScaleConf)
	sink := &countingSink{}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	const subscribers = 12000
	seated := 0
	for i := 0; i < subscribers; i++ {
		if r.natCGStore.AllocPortsForTest(uint32(0x64400000+i), 1) == 1 {
			seated++
		}
	}
	if seated < 10000 {
		t.Fatalf("only %d subscribers seated; the scale under test was not reached", seated)
	}
	// Clear the allocation records so what is counted below is the walk's own.
	nl.drainOnce(r.natCGStore)
	sink.reset()
	before := r.NATLogging().Buffer.Dropped

	// ONE INTERVAL's worth of ticks at an interval of 1 second, which is a full
	// pass over the table — the same shape as a 60s interval at 720k
	// subscribers, or the default 900s interval at 10.8M.
	//
	// A full pass is the invariant, not a single call: the walk paces itself
	// across the ticks in an interval, so how many calls that takes follows
	// natLogDrainInterval rather than being fixed at one.
	for i := 0; i < int(time.Second/natLogDrainInterval); i++ {
		nl.interimStep(r.natCGStore, 1)
		nl.drainOnce(r.natCGStore)
	}

	if d := r.NATLogging().Buffer.Dropped - before; d != 0 {
		t.Errorf("the interim walk dropped %d of its own records; those are the "+
			"records that cover a collector's missed allocations", d)
	}
	evs, _ := sink.got()
	// Count DISTINCT subscribers restated, not raw events. The defect this
	// guards is a subscriber getting NO interim record; a subscriber restated
	// twice is harmless. The pipeline's own background ticker also advances
	// the walk, so on a loaded box the manual loop below overlaps it and a
	// slice of the table is legitimately covered twice — measured at 12020
	// events for 12000 distinct subscribers under six concurrent -race runs.
	// Asserting the raw count made that a failure and read as lost coverage
	// when nothing had been lost.
	covered := map[uint32]bool{}
	for _, e := range evs {
		if e.Kind == dataplane.NATLogBlockActive {
			covered[e.InAddr] = true
		}
	}
	if len(covered) != seated {
		t.Errorf("restated %d distinct live blocks, %d are held — %d subscribers get no "+
			"interim cover at all", len(covered), seated, seated-len(covered))
	}
}

// TestMasqueradeExternalIsBlockExemptInTheRealStoreShape covers B5 on the path
// production actually takes.
//
// The dataplane test for this builds a store from NATConfig; the daemon builds
// it from natStoreShape. Both must mark plain masquerade externals exempt from
// port blocks, or a cgnat rule elsewhere in the file collapses a masquerade
// address from 64512 ports to a grid of 1008 slots.
func TestMasqueradeExternalIsBlockExemptInTheRealStoreShape(t *testing.T) {
	cfg := mustParse(t, natLogBase+`nat {
    pool public { prefix 198.51.100.0/24; }
    masquerade office { from 10.0.0.0/24; to 203.0.113.9; }
    cgnat subs { from 100.64.0.0/10; pool public; port-block-size 128; }
}
`)
	pools, _, _ := natStoreShape(cfg)
	var masq, cg int
	for _, p := range pools {
		if p.NoBlocks {
			masq += len(p.Addrs)
			continue
		}
		cg += len(p.Addrs)
	}
	if masq != 1 {
		t.Errorf("%d masquerade externals marked block-exempt, want 1", masq)
	}
	if cg != 256 {
		t.Errorf("%d cgnat pool addresses are block-managed, want 256", cg)
	}
}

// TestPoolAddressAlsoMasqueradedStaysBlockManaged: an address named by BOTH a
// masquerade rule and a cgnat pool must keep its grid. The cgnat subscribers on
// it need their blocks, and the alternative is handing the same range out twice
// — once by the block allocator and once by the per-port one, which knows
// nothing of blkUsed.
func TestPoolAddressAlsoMasqueradedStaysBlockManaged(t *testing.T) {
	cfg := mustParse(t, natLogBase+`nat {
    pool public { prefix 198.51.100.0/24; }
    masquerade office { from 10.0.0.0/24; to 198.51.100.7; }
    cgnat subs { from 100.64.0.0/10; pool public; port-block-size 128; }
}
`)
	pools, reserved, _ := natStoreShape(cfg)
	st := dataplane.NewCGStore(1<<16, pools, reserved)
	shared := uint32(198<<24 | 51<<16 | 100<<8 | 7)
	stat, ok := st.Stats().Ports[shared]
	if !ok {
		t.Fatal("the shared address is not in the port space")
	}
	if stat.BlocksCap == 0 {
		t.Fatal("an address in a cgnat pool lost its block grid because a " +
			"masquerade rule also names it; its ranges could be handed out twice")
	}
}

// TestInterimPacingFollowsTheDrainInterval: the interim walk's per-tick budget
// is derived from natLogDrainInterval, not from an assumption about it.
//
// The budget used to be total/intervalSecs with a comment asserting one tick per
// second. That was true only while the drain interval happened to be a second,
// and it is exactly the kind of coupling that breaks silently: shortening the
// interval to give the buffer headroom would instead have made the interim walk
// ten times faster, multiplying the restatement rate by ten on the buffer the
// change was meant to protect.
func TestInterimPacingFollowsTheDrainInterval(t *testing.T) {
	r := natLogRunner(t, natLogScaleConf)
	sink := &countingSink{}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	const subscribers = 6000
	seated := 0
	for i := 0; i < subscribers; i++ {
		if r.natCGStore.AllocPortsForTest(uint32(0x64400000+i), 1) == 1 {
			seated++
		}
	}
	nl.drainOnce(r.natCGStore)
	sink.reset()

	// One tick of a 60-second interim interval. A full pass must take the whole
	// interval, so one tick restates about total/(60 * ticksPerSecond).
	nl.interimStep(r.natCGStore, 60)
	nl.drainOnce(r.natCGStore)

	evs, _ := sink.got()
	active := 0
	for _, e := range evs {
		if e.Kind == dataplane.NATLogBlockActive {
			active++
		}
	}
	perSec := int(time.Second / natLogDrainInterval)
	want := seated / (60 * perSec)
	if active > want*4+16 {
		t.Fatalf("one tick restated %d blocks; with a %v drain interval a 60s "+
			"pass should restate about %d per tick. The walk is pacing against "+
			"an assumed tick rate rather than the real one, so it completes in "+
			"a fraction of the configured interval and multiplies the record rate",
			active, natLogDrainInterval, want)
	}
	t.Logf("%d restated per tick (interval %v, %d ticks/s, %d subscribers)",
		active, natLogDrainInterval, perSec, seated)
}
