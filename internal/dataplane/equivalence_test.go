package dataplane_test

import (
	"sort"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

// TestScalarVectorEquivalence runs identical mixed traffic through both
// modes and requires identical results: same forwarded packet bytes (as a
// multiset — vector mode may legally reorder across paths), same tx/drop
// counters, no buffer leaks, and (steady-state) no allocations.
func TestScalarVectorEquivalence(t *testing.T) {
	const packets = 50_000
	cfg := memio.Config{
		Flows:        333,
		Routes:       17,
		PacketSize:   96,
		PctNonIP:     10,
		PctBadHeader: 7,
		PctTTL1:      5,
		PctNoRoute:   9,
		Divergence:   80,
		Seed:         7,
	}

	type result struct {
		tx, rx  uint64
		drops   [dataplane.NumErrors]uint64
		perIf   []uint64
		packets []string
	}

	run := func(mode string, frameSize int) result {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: 17, Outputs: 3})
		// Fixed clock so the Time Exceeded rate limiter is deterministic across
		// the scalar and vector runs (PctTTL1 traffic expires): both emit exactly
		// one ICMP for the first expiry, so tx/drops/packets stay identical.
		dp.Clock = func() time.Time { return time.Unix(1, 0) }
		src := memio.New(cfg)
		var out []string
		dp.TxHook = func(_ dataplane.BufferID, _ *dataplane.PacketBuffer, b []byte) {
			out = append(out, string(b))
		}
		var n int
		if mode == "scalar" {
			n = dp.RunScalar(src, frameSize, packets)
		} else {
			n = dp.RunVector(src, frameSize, packets)
		}
		if n != packets {
			t.Fatalf("%s processed %d packets, want %d", mode, n, packets)
		}
		if dp.Pool.NumFree() != dp.Pool.Cap() {
			t.Fatalf("%s leaked buffers: %d free of %d", mode, dp.Pool.NumFree(), dp.Pool.Cap())
		}
		sort.Strings(out)
		return result{tx: dp.TxPackets, rx: dp.RxPackets, drops: dp.Drops, perIf: dp.TxPerIf, packets: out}
	}

	scalar := run("scalar", 256)
	for _, frameSize := range []int{1, 3, 64, 256} {
		vector := run("vector", frameSize)
		if vector.tx != scalar.tx || vector.rx != scalar.rx {
			t.Fatalf("frame=%d: tx/rx %d/%d, scalar %d/%d",
				frameSize, vector.tx, vector.rx, scalar.tx, scalar.rx)
		}
		if vector.drops != scalar.drops {
			t.Fatalf("frame=%d: drops %v, scalar %v", frameSize, vector.drops, scalar.drops)
		}
		for i := range vector.perIf {
			if vector.perIf[i] != scalar.perIf[i] {
				t.Fatalf("frame=%d: if%d count %d, scalar %d",
					frameSize, i, vector.perIf[i], scalar.perIf[i])
			}
		}
		if len(vector.packets) != len(scalar.packets) {
			t.Fatalf("frame=%d: %d forwarded packets, scalar %d",
				frameSize, len(vector.packets), len(scalar.packets))
		}
		for i := range vector.packets {
			if vector.packets[i] != scalar.packets[i] {
				t.Fatalf("frame=%d: forwarded packet multiset differs at %d", frameSize, i)
			}
		}
		if scalar.tx == 0 || scalar.tx == packets {
			t.Fatalf("degenerate traffic mix: tx=%d of %d", scalar.tx, packets)
		}
	}
}

// TestSteadyStateZeroAlloc verifies the no-per-packet-allocation claim for
// both modes after warmup.
func TestSteadyStateZeroAlloc(t *testing.T) {
	for _, mode := range []string{"scalar", "vector"} {
		dp := dataplane.NewForwarder(dataplane.Config{})
		src := memio.New(memio.Config{PctNoRoute: 5, PctNonIP: 5, Divergence: 50})
		run := dp.RunVector
		if mode == "scalar" {
			run = dp.RunScalar
		}
		run(src, 256, 10_000) // warmup: frame free list, pending growth
		allocs := testing.AllocsPerRun(10, func() {
			run(src, 256, 5_000)
		})
		if allocs > 0 {
			t.Fatalf("%s mode: %.1f allocs per 5k-packet run, want 0", mode, allocs)
		}
	}
}

// TestTrace exercises the packet tracer through the vector graph.
func TestTrace(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{})
	src := memio.New(memio.Config{})
	dp.ArmTrace(3)
	dp.RunVector(src, 64, 1000)
	if len(dp.Traces) != 3 {
		t.Fatalf("traces = %d, want 3", len(dp.Traces))
	}
	want := "rx -> ethernet-input -> ip4-input -> ip4-lookup -> ip4-rewrite -> tx"
	for i, tr := range dp.Traces {
		got := ""
		for j, s := range tr {
			if j > 0 {
				got += " -> "
			}
			got += s
		}
		if got != want {
			t.Fatalf("trace %d = %q, want %q", i, got, want)
		}
	}
}
