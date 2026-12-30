package trafficgen

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A TxBackend reports backpressure as (0, nil) and permanent failure as a
// non-nil error. The send loop retries on the former and must STOP on the
// latter.
//
// Folding the two together is the bug this guards: if a permanently closed
// socket returns 0 with no error, the retry loop spins at 100% CPU forever, with
// no log line and no counter to show for it. That is worse than a crash, because
// nothing anywhere reports it.

// deadTx always fails, as a closed AF_XDP socket does.
type deadTx struct{ calls atomic.Int64 }

func (d *deadTx) SendBatch(fr [][]byte) (int, error) {
	d.calls.Add(1)
	return 0, net.ErrClosed
}
func (d *deadTx) Close() error { return nil }

// stallTx always reports backpressure and never fails, which the loop SHOULD
// retry. It exists to prove the fix did not turn ordinary congestion into a
// stop.
type stallTx struct{ calls atomic.Int64 }

func (s *stallTx) SendBatch(fr [][]byte) (int, error) {
	s.calls.Add(1)
	return 0, nil
}
func (s *stallTx) Close() error { return nil }

func txTestConfig() GenConfig {
	return GenConfig{PacketSize: 64, Flows: 1, Batch: 16, DstIP: 2, SrcIP: 1}
}

// A permanently failing backend must make the generator return promptly rather
// than spin. Without the fix this test hangs until the deadline.
func TestSendStopsOnPermanentError(t *testing.T) {
	tx := &deadTx{}
	g := NewGenerator(txTestConfig(), tx)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- g.Run(ctx) }()

	select {
	case <-done:
		// Returned on its own, which is the point.
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatalf("generator did not stop on a permanent send error after %d calls; "+
			"it is spinning (an error is being treated as backpressure)", tx.calls.Load())
	}
}

// Backpressure must still be retried, or the fix would have turned a full ring
// into a fatal condition.
func TestSendRetriesOnBackpressure(t *testing.T) {
	tx := &stallTx{}
	g := NewGenerator(txTestConfig(), tx)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- g.Run(ctx) }()

	select {
	case <-done:
		if n := tx.calls.Load(); n < 2 {
			t.Fatalf("backend was called %d times; a stalling backend should be retried, not abandoned", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("generator did not honour context cancellation")
	}
}

// partTx takes some frames of its second batch. Then it fails for good, as a DPDK queue
// does, or the run is over.
type partTx struct {
	calls, packets, bytes int
	over                  func() // instead of an error
}

func (p *partTx) SendBatch(fr [][]byte) (int, error) {
	p.calls++
	var err error
	if p.calls == 2 {
		if fr = fr[:7]; p.over != nil {
			p.over()
		} else {
			err = net.ErrClosed
		}
	}
	for _, f := range fr {
		p.packets++
		p.bytes += len(f)
	}
	return len(fr), err
}
func (p *partTx) Close() error { return nil }

// What went out of a batch before an error or the end of the run was sent, and is counted.
func TestSendCountsAPartOfABatch(t *testing.T) {
	for _, fails := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		tx := &partTx{}
		if !fails {
			tx.over = cancel
		}
		g := NewGenerator(txTestConfig(), tx)
		if err := g.Run(ctx); (err != nil) != fails {
			t.Errorf("Run said %v", err)
		}
		if g.Sent() != 16+7 || int(g.Sent()) != tx.packets || int(g.Bytes()) != tx.bytes {
			t.Errorf("fails %v: counted %d packets and %d bytes, want %d and %d", fails, g.Sent(), g.Bytes(), tx.packets, tx.bytes)
		}
	}
}
