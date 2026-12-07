package dataplane_test

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

// TestFeatureArc splices two feature nodes between ip4-input and ip4-lookup
// and verifies ordering, pass-through, drops, and trace visibility.
func TestFeatureArc(t *testing.T) {
	dropEvery := 4 // feature B drops every 4th packet it sees
	seenA, seenB, killed := 0, 0, 0

	featA := func(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
		var nexts [dataplane.MaxFrame]uint8
		for i := 0; i < in.N; i++ {
			seenA++
			nexts[i] = dataplane.NextForward
		}
		dp.EnqueueByNext(n, in, &nexts)
	}
	featB := func(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
		var nexts [dataplane.MaxFrame]uint8
		for i := 0; i < in.N; i++ {
			seenB++
			if seenB%dropEvery == 0 {
				dp.Pool.Meta(in.Buffers[i]).Error = dataplane.ErrFiltered
				nexts[i] = dataplane.NextDrop
				killed++
			} else {
				nexts[i] = dataplane.NextForward
			}
		}
		dp.EnqueueByNext(n, in, &nexts)
	}

	dp := dataplane.NewForwarder(dataplane.Config{
		IPv4Features: []dataplane.Feature{
			{Name: "feat-a", Fn: featA},
			{Name: "feat-b", Fn: featB},
		},
	})
	src := memio.New(memio.Config{})
	dp.ArmTrace(1)
	const total = 10_000
	dp.RunVector(src, 64, total)

	if seenA != total || seenB != total {
		t.Fatalf("features saw %d/%d packets, want %d", seenA, seenB, total)
	}
	if got := dp.Drops[dataplane.ErrFiltered]; got != uint64(killed) {
		t.Fatalf("filtered drops = %d, want %d", got, killed)
	}
	if want := uint64(total - killed); dp.TxPackets != want {
		t.Fatalf("TxPackets = %d, want %d", dp.TxPackets, want)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d free of %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
	path := strings.Join(dp.Traces[0], " -> ")
	want := "rx -> ethernet-input -> ip4-input -> feat-a -> feat-b -> ip4-lookup -> ip4-rewrite -> tx"
	if path != want {
		t.Fatalf("trace = %q, want %q", path, want)
	}
}

// TestScalarRejectsFeatures documents that feature arcs are graph-only.
func TestScalarRejectsFeatures(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{
		IPv4Features: []dataplane.Feature{{Name: "noop",
			Fn: func(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
				var nexts [dataplane.MaxFrame]uint8
				dp.EnqueueByNext(n, in, &nexts)
			}}},
	})
	defer func() {
		if recover() == nil {
			t.Fatal("RunScalar with features did not panic")
		}
	}()
	dp.RunScalar(memio.New(memio.Config{}), 64, 100)
}
