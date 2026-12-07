package pktio

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/txretry"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// txBurst allocates n packets of ln bytes in dp's pool and returns their ids.
func txBurst(t *testing.T, dp *dataplane.Dataplane, n, ln int) []dataplane.BufferID {
	t.Helper()
	src := make([]byte, ln)
	ids := make([]dataplane.BufferID, 0, n)
	for i := 0; i < n; i++ {
		id, ok := dp.Pool.AllocChainFrom(src)
		if !ok {
			t.Fatalf("pool exhausted at %d", i)
		}
		ids = append(ids, id)
	}
	return ids
}

func fakePort(t *testing.T, take int) (*Port, *fakeTx, *dataplane.Dataplane) {
	t.Helper()
	dev := newFakeDevice(1, packetio.Capabilities{Backend: "fake", MaxFrameSize: 128})
	dev.tx[0].take = take
	p := NewPort("fake0", dev)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
	return p, dev.tx[0], dp
}

// TestWriteRetriesAShortTransmit pins the X550 WireGuard finding: a 100-frame
// burst into a ring that takes 32 per call used to send 32 and DROP 68, and
// TCP through the tunnel collapsed to 0.55 Gbit/s on a 10G link. The port now
// offers the remainder again, and the drop counter stays at zero.
func TestWriteRetriesAShortTransmit(t *testing.T) {
	p, tx, dp := fakePort(t, 32)
	ids := txBurst(t, dp, 100, 64)

	p.writeIDs(dp, ids)

	if p.TxPackets != 100 || p.TxDropped != 0 {
		t.Fatalf("sent %d dropped %d, want 100 sent and nothing dropped", p.TxPackets, p.TxDropped)
	}
	if tx.calls != 4 {
		t.Errorf("ring was offered the burst %d times, want 4 (32+32+32+4)", tx.calls)
	}
	// Refused on attempts 1..3: 68 + 36 + 4.
	if p.TxRingFull != 108 {
		t.Errorf("TxRingFull = %d, want 108", p.TxRingFull)
	}
	// Bytes count what went out, once, even though refused frames were
	// copied into the ring's frames more than once.
	if p.TxBytes != 100*64 {
		t.Errorf("TxBytes = %d, want %d", p.TxBytes, 100*64)
	}
}

// TestWriteGivesUpOnARingThatTakesNothing: a dead queue must cost one call
// and a counted drop, never a spin.
func TestWriteGivesUpOnARingThatTakesNothing(t *testing.T) {
	p, tx, dp := fakePort(t, 0)
	ids := txBurst(t, dp, 10, 64)

	start := time.Now()
	p.writeIDs(dp, ids)

	if tx.calls != 1 {
		t.Errorf("a ring that takes nothing was offered the burst %d times, want 1", tx.calls)
	}
	if p.TxDropped != 10 || p.TxPackets != 0 || p.TxBytes != 0 {
		t.Errorf("sent %d dropped %d bytes %d, want 0 sent, 10 dropped, 0 bytes", p.TxPackets, p.TxDropped, p.TxBytes)
	}
	if took := time.Since(start); took > txretry.Wait {
		t.Errorf("a dead ring held the worker for %v: it waited although nothing was in flight", took)
	}
}

// TestWriteRetriesAreBounded: a ring that keeps taking a trickle is not
// retried forever; what is left after the last attempt is dropped and counted,
// and the whole thing takes about txretry.Attempts x txretry.Wait, not longer.
func TestWriteRetriesAreBounded(t *testing.T) {
	p, tx, dp := fakePort(t, 1)
	const burst = txretry.Attempts + 10
	ids := txBurst(t, dp, burst, 64)

	start := time.Now()
	p.writeIDs(dp, ids)
	took := time.Since(start)

	if tx.calls != txretry.Attempts {
		t.Errorf("ring offered %d times, want %d", tx.calls, txretry.Attempts)
	}
	if p.TxPackets != txretry.Attempts || p.TxDropped != burst-txretry.Attempts {
		t.Errorf("sent %d dropped %d, want %d and %d", p.TxPackets, p.TxDropped, txretry.Attempts, burst-txretry.Attempts)
	}
	if limit := 20 * txretry.Attempts * txretry.Wait; took > limit {
		t.Errorf("a saturated ring held the worker for %v, more than %v", took, limit)
	}
}

// syncTx is a fakeTx whose frames complete as soon as they are sent: a short
// send on it means the ring is simply too small for the burst, and nothing
// outstanding will ever free room.
type syncTx struct{ *fakeTx }

func (q *syncTx) SendFunc(count int, build func(int, []byte) int) (int, error) {
	n, err := q.fakeTx.SendFunc(count, build)
	q.inFlight = 0
	return n, err
}

// TestWriteDoesNotWaitOnAnIdleRing: with nothing in flight a retry cannot
// succeed, so the port neither retries nor waits.
func TestWriteDoesNotWaitOnAnIdleRing(t *testing.T) {
	p, tx, dp := fakePort(t, 3)
	p.txq = &syncTx{fakeTx: tx}
	ids := txBurst(t, dp, 10, 64)

	start := time.Now()
	p.writeIDs(dp, ids)

	if tx.calls != 1 {
		t.Errorf("a ring with nothing in flight was offered the remainder %d times, want 1", tx.calls)
	}
	if p.TxPackets != 3 || p.TxDropped != 7 {
		t.Errorf("sent %d dropped %d, want 3 and 7", p.TxPackets, p.TxDropped)
	}
	if took := time.Since(start); took > txretry.Wait {
		t.Errorf("waited %v on a ring with nothing in flight", took)
	}
}

// TestWriteDoesNotAllocate pins the Frankfurt GC finding: the frame-filling
// callback handed to SendFunc was a closure built per call, and because the
// queue is an interface it escaped to the heap. At 15 Mpps on the dpdk path
// that was 360 MB/s of garbage from the transmit side alone, and every
// collection cycle it caused dropped packets on an otherwise idle router.
func TestWriteDoesNotAllocate(t *testing.T) {
	p, _, dp := fakePort(t, 64)
	src := make([]byte, 64)
	ids := make([]dataplane.BufferID, 0, 32)
	burst := func() {
		ids = ids[:0]
		for i := 0; i < 32; i++ {
			id, ok := dp.Pool.AllocChainFrom(src)
			if !ok {
				t.Fatal("pool exhausted")
			}
			ids = append(ids, id)
		}
		p.writeIDs(dp, ids)
	}
	burst() // anything built once per port is built here
	if got := testing.AllocsPerRun(200, burst); got != 0 {
		t.Fatalf("one transmit burst made %v heap allocations, want 0", got)
	}
	if p.TxDropped != 0 {
		t.Fatalf("dropped %d of the bursts' packets", p.TxDropped)
	}
}
