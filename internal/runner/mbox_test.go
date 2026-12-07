package runner

// Correctness proofs for the pend-flag mailbox wakeup (see the ordering contract
// on Worker.pend). The stakes: ExecEach's wg.Wait() holds r.mu, so a single lost
// wakeup deadlocks the entire control plane. These tests run the loop at MAX
// spin rate (a Read that returns 0 without sleeping — the hostile case for a
// racy flag) and hammer it from concurrent senders; any lost wakeup hangs the
// test (each ask() waits for its command to execute).

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// spinIO keeps the worker loop at maximum spin: Read returns 0 immediately.
type spinIO struct{ reads atomic.Int64 }

func (s *spinIO) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	s.reads.Add(1)
	return 0
}
func (s *spinIO) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {}
func (s *spinIO) Close() error                                      { return nil }

// TestMailboxNoLostWakeupsSequential: 5000 command round-trips against a
// max-spin worker. A lost wakeup = ask() blocks forever = test timeout.
func TestMailboxNoLostWakeupsSequential(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	w, stopW := runWorker(dp, &spinIO{})
	defer stopW()
	applied := 0
	for i := 0; i < 5000; i++ {
		ask(w, func(*dataplane.Dataplane) { applied++ })
	}
	if applied != 5000 {
		t.Fatalf("applied %d commands, want 5000", applied)
	}
}

// TestMailboxNoLostWakeupsConcurrent: 8 goroutines post commands concurrently
// (channel sends + flag stores interleaving with the worker's clear-then-drain)
// while the loop spins. Every command must execute exactly once.
func TestMailboxNoLostWakeupsConcurrent(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	io := &spinIO{}
	w, stopW := runWorker(dp, io)
	defer stopW()

	const senders, per = 8, 400
	var executed atomic.Int64
	var wg sync.WaitGroup
	wg.Add(senders)
	readsBefore := io.reads.Load()
	for g := 0; g < senders; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < per; i++ {
				done := make(chan struct{})
				w.post(func(*dataplane.Dataplane) {
					executed.Add(1)
					close(done)
				})
				<-done // round-trip each: a lost wakeup hangs here
			}
		}()
	}
	wg.Wait()
	if got := executed.Load(); got != senders*per {
		t.Fatalf("executed %d commands, want %d", got, senders*per)
	}
	// starvation check: the forwarding loop kept running throughout.
	if io.reads.Load() == readsBefore {
		t.Fatal("forwarding starved while commands were flowing")
	}
}

// TestMailboxPromptStopUnderSpin: stop latency stays one-batch-prompt.
func TestMailboxPromptStopUnderSpin(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	w := newWorker(0, dp, &spinIO{}, -1)
	go w.run(64)
	time.Sleep(20 * time.Millisecond) // let it spin

	start := time.Now()
	w.requestStop()
	select {
	case <-w.done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop (lost stop wakeup)")
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("stop took %v, want prompt (<100ms)", d)
	}
}

// TestMailboxStopRaceWithSenders: hammer posts from one goroutine while another
// stops the worker — the shutdown path must not lose the stop or panic, and
// pre-stop round-trips must all have completed (the ExecEach stop-first check is
// what protects post-stop sends at the Runner layer; at the Worker layer we only
// require that stop wins promptly).
func TestMailboxStopRaceWithSenders(t *testing.T) {
	for round := 0; round < 20; round++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
		w := newWorker(0, dp, &spinIO{}, -1)
		go w.run(64)

		var stopped atomic.Bool
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { // sender: fire-and-forget posts until stop flips
			defer wg.Done()
			for !stopped.Load() {
				select {
				case w.mbox <- func(*dataplane.Dataplane) {}:
					w.pend.Store(true)
				default: // mbox full because the worker exited: stop sending
					return
				}
			}
		}()
		time.Sleep(time.Millisecond)
		w.requestStop()
		select {
		case <-w.done:
		case <-time.After(2 * time.Second):
			t.Fatalf("round %d: worker did not stop while being hammered", round)
		}
		stopped.Store(true)
		wg.Wait()
	}
}
