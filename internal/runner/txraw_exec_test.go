package runner

// TxRawFrame must schedule ONE worker, not fan out to all of them.
//
// It used to go through execWorker0, which is ExecEach with an `i == 0` filter:
// every worker got the command and the caller waited for every worker to
// answer, so one Linux-CP frame cost the SLOWEST worker's mailbox latency. On a
// 12-queue AF_XDP box that was ~100ms and the inject path capped near 20
// frames/s (50 pps control-plane ping: 100% loss, measured on hardware).

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// blockIO models a worker that is slow to reach its mailbox: Read parks until
// the test releases it. This is what an idle AF_XDP queue does for real.
type blockIO struct{ release chan struct{} }

func (b *blockIO) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	<-b.release
	return 0
}
func (b *blockIO) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {}
func (b *blockIO) Close() error                                      { return nil }

// TestTxRawFrameSingleWorkerNoBarrier: with eleven of twelve workers wedged in
// their Read, one responsive worker must still be enough to put a frame on the
// wire. Under the old all-worker barrier this blocks until the wedged workers
// are released, so the test discriminates structurally rather than on timing.
func TestTxRawFrameSingleWorkerNoBarrier(t *testing.T) {
	r := &Runner{}
	release := make(chan struct{})
	defer close(release)

	for i := 0; i < 12; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, PoolSize: 64})
		var io ioPort
		if i == 0 {
			io = &spinIO{}
		} else {
			io = &blockIO{release: release}
		}
		w := newWorker(i, dp, io, -1)
		go w.run(64)
		r.Workers = append(r.Workers, w)
	}
	t.Cleanup(func() {
		for _, w := range r.Workers {
			w.requestStop()
		}
	})

	frame := make([]byte, 64)
	frame[12], frame[13] = 0x08, 0x00

	done := make(chan struct{})
	go func() { r.TxRawFrame(0, frame); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("TxRawFrame blocked on workers that are busy elsewhere: it is " +
			"fanning out to every worker and waiting for all of them, so one slow " +
			"queue stalls all Linux-CP egress")
	}
}
