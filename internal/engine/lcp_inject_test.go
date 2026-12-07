package engine

import (
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// batchSink counts sink writes and the frames they carried, and can hold the
// worker inside a write so a backlog forms behind it.
type batchSink struct {
	mu     sync.Mutex
	writes int
	frames int
	hold   chan struct{} // the first write parks here until it is closed
	once   sync.Once
}

func (s *batchSink) Close() error { return nil }
func (s *batchSink) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	s.once.Do(func() { <-s.hold })
	s.mu.Lock()
	s.writes++
	s.frames += f.N
	s.mu.Unlock()
	dp.Pool.FreeChainN(f.Buffers[:f.N])
}

func (s *batchSink) snapshot() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writes, s.frames
}

// TestLCPInjectPumpBatchesBacklog: TAP frames that queue up while one inject is
// in flight leave in ONE further round trip, not one each. The pump used to
// hand the runner a frame at a time, and the synchronous post-and-wait per
// frame capped linux-cp egress near 12.5 kpps on every driver (EC2 routed
// ring, kernel VRF to kernel VRF iperf).
func TestLCPInjectPumpBatchesBacklog(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, PoolSize: 1024, Outputs: 2})
	sink := &batchSink{hold: make(chan struct{})}
	dp.Sink = sink
	r, stopRunner := runner.NewTestRunner(dp)
	defer stopRunner()

	e := &Engine{}
	e.run.Store(r)
	m := newLCPManager(e, nil)
	defer close(m.done)
	go e.lcpInjectPump(m)

	frame := make([]byte, 64)
	frame[12], frame[13] = 0x08, 0x00
	// One frame goes in and parks the worker inside the sink; the rest pile up.
	// (The wait below only proves the pump took the first frame; if it scoops
	// some of the backlog into that first batch the total is still <= 2 writes.)
	m.inject <- lcpInject{port: 1, frame: frame}
	deadline := time.Now().Add(2 * time.Second)
	for len(m.inject) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	const backlog = 200
	for i := 0; i < backlog; i++ {
		m.inject <- lcpInject{port: 1, frame: frame}
	}
	close(sink.hold)

	deadline = time.Now().Add(2 * time.Second)
	for {
		w, f := sink.snapshot()
		if f == backlog+1 {
			if w > 2 {
				t.Fatalf("%d frames left in %d sink writes; the backlog should have gone in one batch (2 writes total)", f, w)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d frames reached the sink in %d writes", f, backlog+1, w)
		}
		time.Sleep(time.Millisecond)
	}
}
