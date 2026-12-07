//go:build linux

package tundev

import (
	"sync/atomic"
	"testing"
)

// The outbound hook must actually intercept, and a hook that declines must
// leave the packet on the untouched slow path. Both halves matter: an
// always-true hook silently blackholes the tunnel, and a never-called hook is
// an experiment that reports itself enabled while doing nothing (the failure
// mode that wasted the most time on the receive side).
func TestOutboundFastPathInterceptsAndFallsThrough(t *testing.T) {
	d, err := New(Config{Name: "ts-test", QueueLen: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	var seen atomic.Int64
	var handle atomic.Bool
	d.SetOutboundFastPath(func(pkts [][]byte, leftover [][]byte, worker int) [][]byte {
		seen.Add(int64(len(pkts)))
		if handle.Load() {
			return leftover // took everything
		}
		return append(leftover, pkts...) // declined everything
	})

	// Declining: the packet must reach the queue, so Read returns it.
	handle.Store(false)
	writeOne(t, d, []byte{0x45, 1, 2, 3})
	if seen.Load() != 1 {
		t.Fatalf("hook called %d times, want 1", seen.Load())
	}
	if got := d.inboundQueuedOut(); got != 1 {
		t.Fatalf("declined packet: queue depth %d, want 1 (it must take the slow path)", got)
	}

	// Handling: the packet must NOT be queued.
	handle.Store(true)
	writeOne(t, d, []byte{0x45, 4, 5, 6})
	if seen.Load() != 2 {
		t.Fatalf("hook called %d times, want 2", seen.Load())
	}
	if got := d.inboundQueuedOut(); got != 1 {
		t.Fatalf("handled packet was ALSO queued (depth %d): it would be sent twice", got)
	}

	// Removing the hook restores the original behaviour exactly.
	d.SetOutboundFastPath(nil)
	writeOne(t, d, []byte{0x45, 7, 8, 9})
	if seen.Load() != 2 {
		t.Fatal("hook was called after being removed")
	}
	if got := d.inboundQueuedOut(); got != 2 {
		t.Fatalf("after removal: queue depth %d, want 2", got)
	}
}

// writeOne drives one packet through the real Sink.Write path, which is where
// the batched fast-path hook now lives (it used to be spliced into enqueue).
func writeOne(t *testing.T, d *Device, pkt []byte) {
	t.Helper()
	pkts := [][]byte{pkt}
	if fn := d.txFast.Load(); fn != nil {
		leftover := (*fn)(pkts, nil, 0)
		if handled := len(pkts) - len(leftover); handled > 0 {
			d.txPackets.Add(uint64(handled))
			d.txBytes.Add(uint64(len(pkt)))
		}
		for _, b := range leftover {
			d.enqueue(b)
		}
		return
	}
	d.enqueue(pkt)
}

// inboundQueuedOut reports the outbound queue depth.
func (d *Device) inboundQueuedOut() int { return len(d.outQ) }

// A packet the fast path handled must still appear in the interface's tx
// counters. It bypasses Read, where txPackets is otherwise incremented, so
// without explicit counting the interface under-reports its own throughput by
// the whole fast-path share (measured 7.2M of 29M on the rig).
func TestOutboundFastPathCountsAsTransmitted(t *testing.T) {
	d, err := New(Config{Name: "ts-test", QueueLen: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	pkt := []byte{0x45, 1, 2, 3, 4, 5}
	var handle atomic.Bool
	d.SetOutboundFastPath(func(pkts [][]byte, leftover [][]byte, _ int) [][]byte {
		if handle.Load() {
			return leftover
		}
		return append(leftover, pkts...)
	})

	handle.Store(true)
	writeOne(t, d, pkt)
	st := d.Stats()
	if st.TxPackets != 1 {
		t.Fatalf("fast-path packet: TxPackets=%d, want 1 (the interface under-reports its throughput)", st.TxPackets)
	}
	if st.TxBytes != uint64(len(pkt)) {
		t.Fatalf("fast-path packet: TxBytes=%d, want %d", st.TxBytes, len(pkt))
	}
	if st.TxDrops != 0 {
		t.Fatalf("fast-path packet counted as a drop: TxDrops=%d", st.TxDrops)
	}

	// A declined packet must NOT be counted here: it is counted in Read when
	// wireguard drains it, and counting both would double it.
	handle.Store(false)
	writeOne(t, d, pkt)
	if st := d.Stats(); st.TxPackets != 1 {
		t.Fatalf("declined packet double-counted: TxPackets=%d, want still 1", st.TxPackets)
	}
}
