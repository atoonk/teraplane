package dataplane

import "testing"

// Measurement-only experiments for the graph/dispatch attribution pass
// (docs/RESULTS-FWDBENCH.md). The profile put the dispatch cost almost entirely
// in EnqueueByNext's run-length scan (`for j < count && nexts[j] == arc`). These
// benchmarks isolate that scan and compare contained alternatives:
//   1. scanRuns    — the current run-length detection (baseline)
//   2. uniformOR   — an OR-accumulator uniformity check (the proposed fast-path
//                    detector; also foldable into the node's classify loop)
//   3. the real EnqueueByNext on a uniform frame vs a direct-handoff fast path.

//go:noinline
func scanRuns(in *Frame, nexts *[MaxFrame]uint8) int {
	runs := 0
	i, count := 0, in.N
	for i < count {
		arc := nexts[i]
		j := i + 1
		for j < count && nexts[j] == arc {
			j++
		}
		runs++
		i = j
	}
	return runs
}

//go:noinline
func uniformOR(nexts *[MaxFrame]uint8, n int) uint8 {
	var acc uint8
	for i := 0; i < n; i++ {
		acc |= nexts[i]
	}
	return acc
}

func benchNexts(divergeAt int) *[MaxFrame]uint8 {
	var nx [MaxFrame]uint8
	if divergeAt >= 0 && divergeAt < MaxFrame {
		nx[divergeAt] = 1 // one packet takes a different arc
	}
	return &nx
}

func benchFullFrame() *Frame {
	f := &Frame{N: MaxFrame}
	for i := range f.Buffers {
		f.Buffers[i] = BufferID(i)
	}
	return f
}

// --- 1 & 2: isolate the scan vs the OR uniformity detector ------------------

func BenchmarkDispatchScanUniform(b *testing.B) {
	in := benchFullFrame()
	nx := benchNexts(-1) // all arc 0 (the steady-state forwarding case)
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		sink += scanRuns(in, nx)
	}
	_ = sink
}

func BenchmarkDispatchORUniform(b *testing.B) {
	in := benchFullFrame()
	nx := benchNexts(-1)
	b.ResetTimer()
	var sink uint8
	for i := 0; i < b.N; i++ {
		sink |= uniformOR(nx, in.N)
	}
	_ = sink
}

// --- 3: the real EnqueueByNext on a uniform frame vs direct handoff ---------

// enqueueDirectHandoff is the prototype fast path: if the whole frame took arc 0
// (detected by the OR accumulator), hand the input frame straight to n.next[0]
// with no per-packet scan and no buffer copy. Returns true if it consumed `in`.
func enqueueDirectHandoff(dp *Dataplane, n *Node, in *Frame, nexts *[MaxFrame]uint8) bool {
	if uniformOR(nexts, in.N) == 0 { // every packet -> arc 0 (NextForward/RewriteNextTx)
		dp.SendFrame(n.next[0], in)
		return true
	}
	dp.EnqueueByNext(n, in, nexts)
	return false
}

func benchEnqueueSetup(b *testing.B) (*Dataplane, *Node) {
	dp := NewForwarder(Config{Routes: 16, Outputs: 4})
	nid, ok := dp.NodeByName("ip4-rewrite")
	if !ok {
		b.Fatal("no ip4-rewrite node")
	}
	return dp, &dp.Nodes[nid]
}

func drain(dp *Dataplane) {
	for _, pf := range dp.pending {
		dp.PutFrame(pf.frame)
	}
	dp.pending = dp.pending[:0]
}

func BenchmarkEnqueueCurrentUniform(b *testing.B) {
	dp, n := benchEnqueueSetup(b)
	nx := benchNexts(-1)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		in := dp.GetFrame()
		in.N = MaxFrame
		dp.EnqueueByNext(n, in, nx)
		drain(dp)
		dp.PutFrame(in) // current path copies, so `in` is still owned by the caller
	}
}

func BenchmarkEnqueueHandoffUniform(b *testing.B) {
	dp, n := benchEnqueueSetup(b)
	nx := benchNexts(-1)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		in := dp.GetFrame()
		in.N = MaxFrame
		consumed := enqueueDirectHandoff(dp, n, in, nx)
		drain(dp) // direct handoff put `in` into pending; drain recycles it
		if !consumed {
			dp.PutFrame(in)
		}
	}
}

// Divergent frame (one packet to a different arc): the fast path must fall back
// to the scan, so this measures the fast path's worst case (OR + full scan).
func BenchmarkEnqueueHandoffDivergent(b *testing.B) {
	dp, n := benchEnqueueSetup(b)
	nx := benchNexts(200)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		in := dp.GetFrame()
		in.N = MaxFrame
		consumed := enqueueDirectHandoff(dp, n, in, nx)
		drain(dp)
		if !consumed {
			dp.PutFrame(in)
		}
	}
}
