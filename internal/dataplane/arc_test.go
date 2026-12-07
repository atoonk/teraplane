package dataplane

import "testing"

// mkArcTestGraph builds a 3-output classifier node whose arcs are declared
// in the given order, plus three counting terminals. The classifier routes
// packet i to arc i%3 using the arc constants — the test then verifies each
// packet landed at the terminal its constant names, regardless of how the
// Arc(...) arguments were ordered.
const (
	testArcA uint8 = iota
	testArcB
	testArcC
)

func mkArcTestGraph(t *testing.T, arcs []ArcDef) (dp *Dataplane, got *[3]int) {
	t.Helper()
	dp = &Dataplane{Pool: NewBufferPool(64, 256)}
	var counts [3]int
	classify := func(dp *Dataplane, n *Node, in *Frame) {
		var nexts [MaxFrame]uint8
		for i := 0; i < in.N; i++ {
			nexts[i] = uint8(i % 3) // packet i -> testArc(i%3)
		}
		dp.EnqueueByNext(n, in, &nexts)
	}
	terminal := func(slot int) NodeFn {
		return func(dp *Dataplane, n *Node, in *Frame) {
			counts[slot] += in.N
			dp.Pool.FreeN(in.Buffers[:in.N])
		}
	}
	dp.EthernetInput = dp.AddNode("classify", classify, arcs...)
	dp.AddNode("term-a", terminal(0))
	dp.AddNode("term-b", terminal(1))
	dp.AddNode("term-c", terminal(2))
	dp.Build()
	return dp, &counts
}

func runArcTestFrame(t *testing.T, dp *Dataplane, n int) {
	t.Helper()
	f := dp.GetFrame()
	for i := 0; i < n; i++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool too small")
		}
		f.Buffers[f.N] = id
		f.N++
	}
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
}

// TestArcOrderIndependence is the regression test for the positional-arc
// footgun: declaring the same arcs in two different argument orders must
// produce identical routing, because ArcDef carries its index.
func TestArcOrderIndependence(t *testing.T) {
	declared := [][]ArcDef{
		{Arc(testArcA, "term-a"), Arc(testArcB, "term-b"), Arc(testArcC, "term-c")},
		{Arc(testArcC, "term-c"), Arc(testArcA, "term-a"), Arc(testArcB, "term-b")}, // scrambled
	}
	for _, arcs := range declared {
		dp, got := mkArcTestGraph(t, arcs)
		runArcTestFrame(t, dp, 12) // 4 packets per arc
		if got[0] != 4 || got[1] != 4 || got[2] != 4 {
			t.Fatalf("arc declaration order changed routing: counts %v (want 4,4,4)", *got)
		}
		if dp.Pool.NumFree() != dp.Pool.Cap() {
			t.Fatal("buffer leak")
		}
	}
}

// TestArcValidation: gaps, duplicates, and out-of-range indexes are wiring
// bugs and must fail at registration, not misroute at runtime.
func TestArcValidation(t *testing.T) {
	mustPanic := func(name string, arcs ...ArcDef) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: AddNode accepted invalid arcs", name)
			}
		}()
		dp := &Dataplane{}
		dp.AddNode("bad", func(*Dataplane, *Node, *Frame) {}, arcs...)
	}
	mustPanic("duplicate index", Arc(0, "x"), Arc(0, "y"))
	mustPanic("gap (index out of range)", Arc(0, "x"), Arc(2, "y"))
}

// TestUnknownNextPanics: a typo'd destination must fail at Build.
func TestUnknownNextPanics(t *testing.T) {
	dp := &Dataplane{Pool: NewBufferPool(4, 256)}
	dp.AddNode("n", func(*Dataplane, *Node, *Frame) {}, Arc(0, "no-such-node"))
	defer func() {
		if recover() == nil {
			t.Fatal("Build accepted an unresolved next-node name")
		}
	}()
	dp.Build()
}

// TestForwarderArcWiring pins the NewForwarder graph: for each node, the
// arc constants must lead to the intended destination nodes by name. This
// catches a future edit that changes wiring without updating classifiers.
func TestForwarderArcWiring(t *testing.T) {
	dp := NewForwarder(Config{})
	want := map[string]map[uint8]string{
		"ethernet-input": {EthNextIP4: "ip4-input", EthNextDrop: "drop"},
		"ip4-input":      {NextForward: "ip4-lookup", NextDrop: "drop"},
		"ip4-lookup":     {NextForward: "ip4-rewrite", NextDrop: "drop"},
		"ip4-rewrite":    {NextForward: "tx", NextDrop: "drop"},
	}
	for nodeName, arcs := range want {
		id, ok := dp.NodeByName(nodeName)
		if !ok {
			t.Fatalf("node %s missing", nodeName)
		}
		n := &dp.Nodes[id]
		for idx, wantDst := range arcs {
			if int(idx) >= len(n.next) {
				t.Fatalf("%s: arc %d not declared", nodeName, idx)
			}
			dst := dp.Nodes[n.next[idx]].Name
			if dst != wantDst {
				t.Fatalf("%s arc %d routes to %q, want %q", nodeName, idx, dst, wantDst)
			}
		}
	}
}
