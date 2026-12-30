package pktio

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	checked := dp.Pool.Owned(ids[0]) // such a pool writes over all that comes back, which takes longer

	start := time.Now()
	p.writeIDs(dp, ids)

	if tx.calls != 1 {
		t.Errorf("a ring that takes nothing was offered the burst %d times, want 1", tx.calls)
	}
	if p.TxDropped != 10 || p.TxPackets != 0 || p.TxBytes != 0 {
		t.Errorf("sent %d dropped %d bytes %d, want 0 sent, 10 dropped, 0 bytes", p.TxPackets, p.TxDropped, p.TxBytes)
	}
	if took := time.Since(start); took > txretry.Wait && !checked {
		t.Errorf("a dead ring held the worker for %v: it waited although nothing was in flight", took)
	}
}

// TestWriteRetriesAreBounded: a ring that keeps taking a trickle is not
// retried forever; what is left after the last attempt is dropped and counted
// as a cap drop. Every attempt made progress, so none of them waited.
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
	if p.TxRetry.CapDrops != 10 || p.TxRetry.Waits != 0 || p.TxRetry.MaxAttempts != txretry.Attempts {
		t.Errorf("retry stats %+v, want 10 cap drops, no waits, %d attempts", p.TxRetry, txretry.Attempts)
	}
	if limit := 20 * txretry.Attempts * txretry.Wait; took > limit {
		t.Errorf("a saturated ring held the worker for %v, more than %v", took, limit)
	}
}

// TestWriteDoesNotWaitWhileTheRingTakesFrames pins the X550 64-byte
// regression: ixgbe frees descriptors lazily, so about one write in two came
// back short with frames outstanding, and the port waited 10 us before each
// retry. One worker forwarded 3.1 Mpps instead of 9.3. A short send that made
// progress is retried at once, with no wait, until the burst is out.
func TestWriteDoesNotWaitWhileTheRingTakesFrames(t *testing.T) {
	p, tx, dp := fakePort(t, 0)
	tx.script = []int{21, 11}
	tx.inFlight = 1000
	ids := txBurst(t, dp, 32, 64)

	p.writeIDs(dp, ids)

	if tx.calls != 2 || p.TxPackets != 32 || p.TxDropped != 0 {
		t.Fatalf("%d calls sent %d dropped %d, want 2 calls and all 32 sent", tx.calls, p.TxPackets, p.TxDropped)
	}
	if p.TxRetry.Waits != 0 {
		t.Errorf("waited %d times although every attempt made progress", p.TxRetry.Waits)
	}
}

// TestWriteWaitsOnlyWhenTheRingTookNothing: the WireGuard funnel. The ring
// is full of frames the wire has yet to send; the attempt that takes nothing
// is followed by one wait, and the next attempt gets the rest out.
func TestWriteWaitsOnlyWhenTheRingTookNothing(t *testing.T) {
	p, tx, dp := fakePort(t, 0)
	tx.script = []int{10, 0, 64}
	tx.inFlight = 1024
	ids := txBurst(t, dp, 32, 64)

	start := time.Now()
	p.writeIDs(dp, ids)

	if tx.calls != 3 || p.TxPackets != 32 || p.TxDropped != 0 {
		t.Fatalf("%d calls sent %d dropped %d, want 3 calls and all 32 sent", tx.calls, p.TxPackets, p.TxDropped)
	}
	if p.TxRetry.Waits != 1 || p.TxRetry.ZeroProgress != 1 {
		t.Errorf("retry stats %+v, want one empty attempt and one wait", p.TxRetry)
	}
	if took := time.Since(start); took < txretry.Wait {
		t.Errorf("took %v; the empty attempt should have been followed by a %v wait", took, txretry.Wait)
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

// TestWriteDoesNotWaitOnAnIdleRing: with nothing in flight, a ring that takes
// a little each call is retried at once (it is making progress), and the
// first call that takes nothing ends the burst without a wait: nothing
// outstanding can free room.
func TestWriteDoesNotWaitOnAnIdleRing(t *testing.T) {
	p, tx, dp := fakePort(t, 0)
	tx.script = []int{3, 3, 0}
	p.txq = &syncTx{fakeTx: tx}
	ids := txBurst(t, dp, 10, 64)

	p.writeIDs(dp, ids)

	if tx.calls != 3 {
		t.Errorf("ring offered the burst %d times, want 3 (3, 3, then nothing)", tx.calls)
	}
	if p.TxPackets != 6 || p.TxDropped != 4 {
		t.Errorf("sent %d dropped %d, want 6 and 4", p.TxPackets, p.TxDropped)
	}
	if p.TxRetry.IdleStops != 1 || p.TxRetry.Waits != 0 {
		t.Errorf("retry stats %+v, want one idle stop and no wait", p.TxRetry)
	}
}

// TestWriteRecoversAfterALinkDown models a link that goes down with the ring
// full: the NIC holds every descriptor and frees none. Each burst then costs
// at most Attempts calls and Attempts-1 waits, and is dropped as cap drops.
// The policy keeps no state between bursts, so the first burst after the link
// comes back goes out in one call.
func TestWriteRecoversAfterALinkDown(t *testing.T) {
	p, tx, dp := fakePort(t, 0)
	tx.inFlight = 1024
	for i := 0; i < 3; i++ {
		start := time.Now()
		p.writeIDs(dp, txBurst(t, dp, 32, 64))
		if took, limit := time.Since(start), 20*txretry.Attempts*txretry.Wait; took > limit {
			t.Fatalf("burst %d on a dead link held the worker for %v, more than %v", i, took, limit)
		}
	}
	if tx.calls != 3*txretry.Attempts || p.TxDropped != 96 || p.TxRetry.CapDrops != 96 ||
		p.TxRetry.Waits != 3*(txretry.Attempts-1) {
		t.Fatalf("%d calls, %d dropped, stats %+v; want %d calls, 96 cap drops, %d waits",
			tx.calls, p.TxDropped, p.TxRetry, 3*txretry.Attempts, 3*(txretry.Attempts-1))
	}

	tx.take, tx.inFlight, tx.calls = 64, 0, 0 // the link is back and the ring drained
	p.writeIDs(dp, txBurst(t, dp, 32, 64))
	if tx.calls != 1 || p.TxPackets != 32 {
		t.Fatalf("first burst after the link came back: %d calls, %d sent; want 1 call, 32 sent", tx.calls, p.TxPackets)
	}
}

// TestWriteStopsOnAQueueError: a closed queue is not congestion. The burst
// ends on the first error even with frames in flight, and is counted as a
// TX error, not retried for 150 us.
func TestWriteStopsOnAQueueError(t *testing.T) {
	p, tx, dp := fakePort(t, 0)
	tx.err = packetio.ErrClosed
	tx.inFlight = 1024
	ids := txBurst(t, dp, 10, 64)

	p.writeIDs(dp, ids)

	if tx.calls != 1 || p.TxErrors != 1 || p.TxDropped != 10 {
		t.Errorf("%d calls, %d errors, %d dropped; want 1, 1, 10", tx.calls, p.TxErrors, p.TxDropped)
	}
	if p.TxRetry.ErrorStops != 1 {
		t.Errorf("retry stats %+v, want one error stop", p.TxRetry)
	}
}

// TestWriteStopsOnAFailedQueue: dpdk's SendFunc takes nothing on a queue that
// has failed, with no error and its frames still in flight, which is what a
// full ring looks like. The burst must not wait for it, and counts as an error.
func TestWriteStopsOnAFailedQueue(t *testing.T) {
	p, tx, dp := fakePort(t, 0)
	tx.dead = packetio.ErrQueueFailed
	tx.inFlight = 1024

	p.writeIDs(dp, txBurst(t, dp, 10, 64))

	if tx.calls != 1 || p.TxErrors != 1 || p.TxDropped != 10 || p.TxRetry.Waits != 0 {
		t.Errorf("%d calls, %d errors, %d dropped, %d waits; want 1, 1, 10, 0", tx.calls, p.TxErrors, p.TxDropped, p.TxRetry.Waits)
	}
	if n, why := p.QueueErr(); n != 1 || why == nil {
		t.Errorf("QueueErr() = %d, %v; want the transmit queue", n, why)
	}
}

// TestQueueErr: receive and transmit count separately, a closed queue has not
// failed, and with both failed the reason is the receive queue's.
func TestQueueErr(t *testing.T) {
	failed := func(why string) error { return fmt.Errorf("%w: %s", packetio.ErrQueueFailed, why) }
	for _, c := range []struct {
		name   string
		rx, tx error
		n      int
		why    string
	}{
		{"healthy", nil, nil, 0, ""},
		{"both closed", packetio.ErrClosed, packetio.ErrClosed, 0, ""},
		{"receive failed", failed("lost"), nil, 1, "receive queue 1: packetio: queue failed: lost"},
		{"transmit failed", nil, failed("stuck"), 1, "transmit queue 1: packetio: queue failed: stuck"},
		{"receive closed, transmit failed", packetio.ErrClosed, failed("stuck"), 1, "transmit queue 1: packetio: queue failed: stuck"},
		{"receive failed, transmit closed", failed("lost"), packetio.ErrClosed, 1, "receive queue 1: packetio: queue failed: lost"},
		{"both failed", failed("lost"), failed("stuck"), 2, "receive queue 1: packetio: queue failed: lost"},
		{"packetio's advice", failed("lost. Close the device and open it again"), nil, 1, "receive queue 1: packetio: queue failed: lost"},
		{"packetio's advice, transmit", nil, failed("stuck. Close the device and open it again"), 1, "transmit queue 1: packetio: queue failed: stuck"},
		{"other memory", failed("the driver delivered a packet in other memory than the buffer it was given (x), which is not supported"), nil, 1,
			"receive queue 1: packetio: queue failed: the driver delivered a packet in other memory than the buffer it was given (x), which is not supported. " +
				"A restart does not help: the driver would do the same again. Look at the devargs of the interface"},
	} {
		dev := newFakeDevice(2, packetio.Capabilities{Backend: "fake", MaxFrameSize: 128})
		dev.rx[1].dead, dev.tx[1].dead = c.rx, c.tx
		n, err := NewPortOnQueue("fake0", dev, 1).QueueErr()
		why := ""
		if err != nil {
			why = err.Error()
		}
		if n != 0 && !errors.Is(err, packetio.ErrQueueFailed) {
			t.Errorf("%s: %v is no ErrQueueFailed", c.name, err)
		}
		if n != c.n || why != c.why {
			t.Errorf("%s: QueueErr() = %d, %q; want %d, %q", c.name, n, why, c.n, c.why)
		}
	}
}

// TestPacketioStillSaysSo: Port.QueueErr looks for these words in packetio's errors.
func TestPacketioStillSaysSo(t *testing.T) {
	dir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/atoonk/packetio").Output()
	if err != nil {
		t.Skipf("no go command: %v", err)
	}
	src, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "dpdk/internal/queue/queue.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"` + packetioAdvice + `"`, `"` + packetioElsewhere} {
		if !bytes.Contains(src, []byte(s)) {
			t.Errorf("packetio does not say %s any more", s)
		}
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
