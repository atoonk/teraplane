package runner

// The attribution-log pipeline as the runner assembles it: config in, a store
// that produces events, a drain that moves them, and a state report an operator
// can act on.

import (
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

const natLogBase = `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/10; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
`

// countingSink records what the pipeline hands it.
//
// Write is only ever called from the drain goroutine, so a real sink needs no
// locking; this one has some because the TEST reads it from another goroutine.
type countingSink struct {
	mu      sync.Mutex
	batches int
	events  []dataplane.NATLogEvent
	closed  bool
}

func (s *countingSink) Write(evs []dataplane.NATLogEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches++
	// The contract says the sink must not retain the slice, so copy.
	s.events = append(s.events, evs...)
}
func (s *countingSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}
func (s *countingSink) Name() string { return "counting" }

func (s *countingSink) got() ([]dataplane.NATLogEvent, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]dataplane.NATLogEvent(nil), s.events...), s.closed
}

func natLogRunner(t *testing.T, conf string) *Runner {
	t.Helper()
	r := &Runner{}
	cfg := mustParse(t, natLogBase+conf)
	r.buildNATStore(cfg)
	if r.natCGStore == nil {
		t.Fatal("config did not build a NAT store")
	}
	r.applyCGNATPolicy(cfg)
	r.startNATLogging(cfg)
	t.Cleanup(func() { r.stopNATLogging(true) })
	return r
}

const natLogConf = `nat {
    pool wan { prefix 203.0.113.64/26; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 128; }
    logging { collector 10.0.0.5; }
}
`

// TestNATLogPipelineReportsState: `show nat logging` must describe what is
// actually configured, since a config dump cannot tell a working exporter from
// a broken one.
func TestNATLogPipelineReportsState(t *testing.T) {
	r := natLogRunner(t, natLogConf)

	st := r.NATLogging()
	if !st.Enabled {
		t.Fatal("logging reports disabled after a logging block was configured")
	}
	if !st.Blocks.Enabled || st.Blocks.Size != 128 {
		t.Fatalf("block allocator not reported: %+v", st.Blocks)
	}
	if st.Buffer.Capacity == 0 {
		t.Fatal("event buffer has no capacity")
	}
	if len(st.Collectors) != 1 {
		t.Fatalf("got %d collectors, want 1", len(st.Collectors))
	}
	c := st.Collectors[0]
	if c.Address != "10.0.0.5" || c.Port != 4739 || c.Format != "ipfix" {
		t.Fatalf("collector defaults wrong: %+v", c)
	}
	if st.InterimInterval != 900 {
		t.Fatalf("interim interval = %d, want 900", st.InterimInterval)
	}
}

// TestNATLogEventsFlowToSinks is the end-to-end wiring: a port block allocated
// in the dataplane reaches a sink through the drain.
func TestNATLogEventsFlowToSinks(t *testing.T) {
	r := natLogRunner(t, natLogConf)

	sink := &countingSink{}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	// Two blocks' worth of events, as the allocator would have produced them.
	// That the ALLOCATOR produces them correctly is proved in the dataplane
	// package (TestBlockEventsReachTheSink); what is under test here is that
	// the runner's drain carries them to a sink intact.
	for i := 0; i < 2; i++ {
		ok := r.natCGStore.InjectNATLogEvent(dataplane.NATLogEvent{
			Kind:    dataplane.NATLogBlockAlloc,
			InAddr:  0x64400001,
			ExtAddr: 0xCB007140,
			PortLo:  uint16(1024 + i*128),
			PortHi:  uint16(1024 + i*128 + 127),
		})
		if !ok {
			t.Fatal("InjectNATLogEvent refused with logging configured")
		}
	}

	nl.drainOnce(r.natCGStore)

	evs, _ := sink.got()
	if len(evs) != 2 {
		t.Fatalf("%d events reached the sink, want 2", len(evs))
	}
	for _, e := range evs {
		if e.Kind != dataplane.NATLogBlockAlloc {
			t.Fatalf("unexpected event kind %v", e.Kind)
		}
		if e.InAddr != 0x64400001 {
			t.Fatalf("event names the wrong subscriber: %08x", e.InAddr)
		}
		if int(e.PortHi)-int(e.PortLo)+1 != 128 {
			t.Fatalf("event range is %d ports, want 128", int(e.PortHi)-int(e.PortLo)+1)
		}
	}
}

// TestNATLogLiveEditKeepsPipeline: an unrelated commit must not tear the
// exporter down. Rebuilding would drop whatever is buffered and, once there are
// sockets, reset every collector — so a busy operator editing timeouts would
// punch holes in their own attribution log.
func TestNATLogLiveEditKeepsPipeline(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	r.mu.Lock()
	first := r.natLog
	r.mu.Unlock()

	// A commit that changes something else entirely.
	cfg2 := mustParse(t, natLogBase+`nat {
    pool wan { prefix 203.0.113.64/26; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 128; max-sessions-per-subscriber 4096; }
    logging { collector 10.0.0.5; }
    timeouts { udp 120; }
}
`)
	r.applyCGNATPolicy(cfg2)
	r.startNATLogging(cfg2)

	r.mu.Lock()
	second := r.natLog
	r.mu.Unlock()
	if first != second {
		t.Fatal("an unrelated commit rebuilt the logging pipeline")
	}
}

// TestNATLogCollectorEditRebuilds: changing where logs go MUST take effect.
func TestNATLogCollectorEditRebuilds(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	r.mu.Lock()
	first := r.natLog
	r.mu.Unlock()

	cfg2 := mustParse(t, natLogBase+`nat {
    pool wan { prefix 203.0.113.64/26; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 128; }
    logging { collector 10.0.0.9; }
}
`)
	r.startNATLogging(cfg2)
	r.mu.Lock()
	second := r.natLog
	r.mu.Unlock()
	if first == second {
		t.Fatal("changing the collector address did not rebuild the pipeline")
	}
	st := r.NATLogging()
	if len(st.Collectors) != 1 || st.Collectors[0].Address != "10.0.0.9" {
		t.Fatalf("collector edit did not take effect: %+v", st.Collectors)
	}
}

// TestNATLogRemovalDrainsFirst: removing the logging block must not discard
// records the dataplane has already produced.
func TestNATLogRemovalDrainsFirst(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	sink := &countingSink{}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	r.natCGStore.InjectNATLogEvent(dataplane.NATLogEvent{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 0x64400002, PortLo: 1024, PortHi: 1151,
	})

	// Remove logging from the configuration entirely.
	cfg2 := mustParse(t, natLogBase+`nat {
    pool wan { prefix 203.0.113.64/26; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 128; }
}
`)
	r.startNATLogging(cfg2)

	evs, closed := sink.got()
	if len(evs) == 0 {
		t.Fatal("tearing down the pipeline discarded a buffered record")
	}
	if !closed {
		t.Fatal("sink was not closed on teardown")
	}
	if st := r.NATLogging(); st.Enabled {
		t.Fatal("logging still reports enabled after the block was removed")
	}
}

// TestNATLogDrainIsPeriodic: the goroutine actually runs, rather than only
// moving records when a test calls drainOnce by hand.
func TestNATLogDrainIsPeriodic(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	sink := &countingSink{}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	nl.mu.Lock()
	nl.sinks = []NATLogSink{sink}
	nl.mu.Unlock()

	r.natCGStore.InjectNATLogEvent(dataplane.NATLogEvent{
		Kind: dataplane.NATLogBlockAlloc, InAddr: 0x64400003, PortLo: 1024, PortHi: 1151,
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if evs, _ := sink.got(); len(evs) > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the drain goroutine never delivered a buffered record")
}

// TestNATLogAbsentWithoutConfig: no logging block, no pipeline, no cost.
func TestNATLogAbsentWithoutConfig(t *testing.T) {
	r := natLogRunner(t, `nat {
    pool wan { prefix 203.0.113.64/26; }
    cgnat subs { from 100.64.0.0/10; pool wan; port-block-size 128; }
}
`)
	if st := r.NATLogging(); st.Enabled {
		t.Fatal("logging is enabled without a logging block")
	}
	// With no pipeline there is no buffer, so an injection has nowhere to go
	// and must say so rather than reporting success.
	if r.natCGStore.InjectNATLogEvent(dataplane.NATLogEvent{Kind: dataplane.NATLogBlockAlloc}) {
		t.Fatal("InjectNATLogEvent reported success with logging unconfigured")
	}
	if st := r.NATLogging(); st.Buffer.Emitted != 0 {
		t.Fatalf("events were produced with no logging configured: %d", st.Buffer.Emitted)
	}
}

// reset drops what has been recorded so a test can measure one phase in
// isolation without building a second sink.
func (s *countingSink) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches, s.events = 0, nil
}
