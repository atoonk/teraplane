package runner

// Regression tests for the tailscale egress splitter's frame and buffer
// ownership. The double-recycle these catch was a real production bug: the
// splitter recycled its INPUT frame after a 100%-tunnel-bound split, but that
// frame belongs to RunPending, which recycles every dispatched frame itself.
// The same frame then sat on the free list twice, two nodes were handed the
// same frame, and ~12% of tunnel egress vanished with no drop counter.

import (
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// recordSink mimics tundev.Sink's contract: consume (free) the buffers
// synchronously, never recycle the input frame.
type recordSink struct {
	pkts int
}

func (r *recordSink) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	r.pkts += f.N
	dp.Pool.FreeN(f.Buffers[:f.N])
	f.N = 0
}

func (r *recordSink) Close() error { return nil }

// fillFrame allocates n buffers bound for OutputIf out and puts them in a
// fresh frame.
func fillFrame(t *testing.T, dp *dataplane.Dataplane, n int, out uint16) *dataplane.Frame {
	t.Helper()
	f := dp.GetFrame()
	for i := 0; i < n; i++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatalf("pool exhausted at %d", i)
		}
		m := dp.Pool.Meta(id)
		m.Reset(dataplane.Headroom, 64, 0)
		m.OutputIf = out
		f.Buffers[f.N] = id
		f.N++
	}
	return f
}

// TestSplitterDoesNotRecycleInputFrame feeds a 100%-tunnel-bound frame (the
// pure-ACK-train shape) and asserts the splitter leaves the input frame alone:
// recycling it here AND in RunPending put it on the free list twice.
func TestSplitterDoesNotRecycleInputFrame(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	const tunIf = 3
	tun := &recordSink{}
	s := newTunnelSplitSink(&recordSink{}, tunIf)
	s.set(tunIf, tun)

	f := fillFrame(t, dp, 10, tunIf)
	s.Write(dp, f)

	if tun.pkts != 10 {
		t.Fatalf("tunnel sink got %d packets, want 10", tun.pkts)
	}
	// The splitter's own per-destination frame is legitimately recycled, so the
	// free list may hand that one out; the INPUT frame must never reappear.
	for i := 0; i < 4; i++ {
		if g := dp.GetFrame(); g == f {
			t.Fatalf("input frame was recycled by the splitter (pull %d): double-free, "+
				"RunPending recycles it too", i)
		}
	}
}

// TestSplitterFreesBuffersExactlyOnce pushes a full mixed frame through and
// asserts no buffer ID comes back from the pool twice afterwards (a
// double-freed ID sits on the LIFO free list twice and surfaces immediately).
func TestSplitterFreesBuffersExactlyOnce(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	const tunIf = 2
	tun, base := &recordSink{}, &recordSink{}
	s := newTunnelSplitSink(base, tunIf)
	s.set(tunIf, tun)

	// Mixed frame: alternate tunnel-bound and wire-bound packets.
	f := dp.GetFrame()
	for i := 0; i < 32; i++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatalf("pool exhausted at %d", i)
		}
		m := dp.Pool.Meta(id)
		m.Reset(dataplane.Headroom, 64, 0)
		if i%2 == 0 {
			m.OutputIf = tunIf
		} else {
			m.OutputIf = 1 // wire
		}
		f.Buffers[f.N] = id
		f.N++
	}
	s.Write(dp, f)

	if tun.pkts != 16 || base.pkts != 16 {
		t.Fatalf("split %d tunnel / %d wire, want 16/16", tun.pkts, base.pkts)
	}
	// Every buffer was freed exactly once: re-allocating must yield unique IDs.
	seen := map[dataplane.BufferID]bool{}
	var ids []dataplane.BufferID
	for i := 0; i < 64; i++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		if seen[id] {
			t.Fatalf("buffer %d allocated twice: it was on the free list twice", id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	dp.Pool.FreeN(ids)
}
