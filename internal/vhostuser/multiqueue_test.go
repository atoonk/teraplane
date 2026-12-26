package vhostuser

import (
	"bytes"
	"testing"
	"time"
)

// waitQueuePairReady blocks until the backend has published a device with queue
// pair qp fully set up. Higher queue pairs come up incrementally after qp0
// triggers publish, so this polls queuePairReady rather than just Device().
func waitQueuePairReady(t *testing.T, s *Server, qp int) *device {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if d := s.Device(); d != nil && d.queuePairReady(qp) {
			return d
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("queue pair %d never became ready", qp)
	return nil
}

func drainQ(d *device, qp, max int) [][]byte {
	var got [][]byte
	if !d.acquire(qp) {
		return nil
	}
	defer d.release(qp)
	d.receiveQueue(qp, max, nil, func(fr []byte, _ gsoMeta) bool {
		got = append(got, append([]byte(nil), fr...))
		return true
	}, nil)
	return got
}

func pushQ(d *device, qp int, frames [][]byte) int {
	if !d.acquire(qp) {
		return 0
	}
	defer d.release(qp)
	i := 0
	sent, _ := d.transmitQueue(qp, func() ([]byte, bool) {
		if i < len(frames) {
			f := frames[i]
			i++
			return f, true
		}
		return nil, false
	})
	return sent
}

// TestMultiqueueRoundTrip drives four queue pairs independently: a distinct
// frame set injected on each guest-TX ring must arrive on the matching backend
// receive queue and nowhere else, and backend transmits on each guest-RX ring
// must reach the matching frontend queue. This is the core isolation property:
// per-queue cursors and gather scratch, no cross-queue bleed.
func TestMultiqueueRoundTrip(t *testing.T) {
	const pairs = 4
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{QueuePairs: pairs})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)

	// wait for every queue pair to come up.
	var d *device
	for qp := 0; qp < pairs; qp++ {
		d = waitQueuePairReady(t, s, qp)
	}

	// guest -> backend on each queue pair, with a queue-tagged frame.
	for qp := 0; qp < pairs; qp++ {
		w := ethFrame(byte(0x40+qp), 100+qp*8)
		if err := f.InjectQ(qp, w); err != nil {
			t.Fatalf("inject qp%d: %v", qp, err)
		}
	}
	for qp := 0; qp < pairs; qp++ {
		want := ethFrame(byte(0x40+qp), 100+qp*8)
		got := waitFrames(t, func() [][]byte { return drainQ(d, qp, 8) }, 1)
		if len(got) != 1 {
			t.Fatalf("qp%d: backend received %d frames, want 1", qp, len(got))
		}
		if !bytes.Equal(got[0], want) {
			t.Fatalf("qp%d: frame mismatch", qp)
		}
	}

	// backend -> guest on each queue pair.
	for qp := 0; qp < pairs; qp++ {
		reply := [][]byte{ethFrame(byte(0x80+qp), 200+qp*8)}
		if n := pushQ(d, qp, reply); n != 1 {
			t.Fatalf("qp%d: backend transmitted %d, want 1", qp, n)
		}
	}
	for qp := 0; qp < pairs; qp++ {
		want := ethFrame(byte(0x80+qp), 200+qp*8)
		rgot := f.RecvQ(qp, time.Now().Add(2*time.Second))
		if len(rgot) != 1 {
			t.Fatalf("qp%d: guest received %d frames, want 1", qp, len(rgot))
		}
		if !bytes.Equal(rgot[0], want) {
			t.Fatalf("qp%d: reply mismatch", qp)
		}
	}
	if s.Panics() != 0 {
		t.Fatalf("backend recovered %d panics", s.Panics())
	}
}

// TestMultiqueueConcurrentWorkers runs one goroutine per queue pair, each doing
// its own receiveQueue/transmitQueue, to shake out data races on the shared
// device (run with -race). Each worker only touches its own vrings, so there
// must be no shared mutable state between them.
func TestMultiqueueConcurrentWorkers(t *testing.T) {
	const pairs = 4
	const rounds = 50
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{QueuePairs: pairs})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	for qp := 0; qp < pairs; qp++ {
		waitQueuePairReady(t, s, qp)
	}
	d := s.Device()

	// each queue pair's worker drains RX and re-transmits back to the guest.
	stop := make(chan struct{})
	done := make(chan struct{}, pairs)
	for qp := 0; qp < pairs; qp++ {
		go func(qp int) {
			defer func() { done <- struct{}{} }()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if !d.acquire(qp) {
					return
				}
				d.receiveQueue(qp, 8, nil, func([]byte, gsoMeta) bool { return true }, nil)
				d.transmitQueue(qp, func() ([]byte, bool) { return nil, false })
				d.release(qp)
			}
		}(qp)
	}
	for r := 0; r < rounds; r++ {
		for qp := 0; qp < pairs; qp++ {
			_ = f.InjectQ(qp, ethFrame(byte(qp), 64+qp))
		}
		time.Sleep(200 * time.Microsecond)
	}
	close(stop)
	for i := 0; i < pairs; i++ {
		<-done
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d under concurrent workers", s.Panics())
	}
}

// TestQueueNumAdvertised checks GET_QUEUE_NUM reports the backend cap so a guest
// can size its channels.
func TestQueueNumAdvertised(t *testing.T) {
	s := serve(t)
	f, err := Connect(s.Socket(), FrontendConfig{QueuePairs: 1})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)
	n, err := f.call(reqGetQueueNum, nil)
	if err != nil {
		t.Fatalf("GET_QUEUE_NUM: %v", err)
	}
	if n != maxQueuePairs {
		t.Fatalf("GET_QUEUE_NUM = %d, want %d", n, maxQueuePairs)
	}
}
