package dataplane

// Tests for the gated per-node cycle profiler (profiler.go / cycles_*).
// Correctness of the gate and the per-stage attribution; the throughput
// no-regression check for gated-OFF lives in benchmarks/ (needs memio).

import "testing"

// profRig: a minimal 2-port forwarder (10.0.0.0/24 via if0, 203.0.113.0/24 via
// if1) so an injected packet traverses ethernet-input -> ip4-input ->
// ip4-lookup -> ip4-rewrite -> tx.
func profRig(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
	return dp
}

// TestProfilerGatedOff: with profiling never armed, no node accumulates
// cycles and StageProfile reports zero cost.
func TestProfilerGatedOff(t *testing.T) {
	dp := profRig(t)
	for i := 0; i < 50; i++ {
		inject(t, dp, 0, mkTCP(0x0a000005, 0xcb007109, 1000, 80))
	}
	for i := range dp.Nodes {
		if dp.Nodes[i].Cycles != 0 {
			t.Fatalf("node %q accumulated cycles with profiling OFF: %d", dp.Nodes[i].Name, dp.Nodes[i].Cycles)
		}
	}
	if p := dp.StageProfile(); len(p) > 0 {
		for _, s := range p {
			if s.CyclesPerVec != 0 {
				t.Fatalf("StageProfile reported cost with profiling OFF: %+v", s)
			}
		}
	}
}

// TestProfilerAttributes: with profiling armed, the nodes a forwarded packet
// traverses accumulate cycles, StageProfile reports overhead-corrected
// cycles/packet per stage, and the expected stages are present.
func TestProfilerAttributes(t *testing.T) {
	dp := profRig(t)
	dp.ArmProfiling()
	const n = 2000
	for i := 0; i < n; i++ {
		inject(t, dp, 0, mkTCP(0x0a000005, 0xcb007109, uint16(1000+i%50000), 80))
	}
	dp.DisarmProfiling()

	prof := dp.StageProfile()
	if len(prof) == 0 {
		t.Fatal("StageProfile empty after a profiled run")
	}
	seen := map[string]StageStat{}
	for _, s := range prof {
		seen[s.Name] = s
		if s.Vectors == 0 {
			t.Errorf("stage %q has zero vectors but was reported", s.Name)
		}
	}
	// the core forwarding stages must all be present and have traffic
	for _, want := range []string{"ethernet-input", "ip4-input", "ip4-lookup", "ip4-rewrite", "tx"} {
		s, ok := seen[want]
		if !ok {
			t.Fatalf("stage %q missing from profile", want)
		}
		if s.Vectors < n/2 { // each packet visits each of these once
			t.Errorf("stage %q vectors=%d, want ~%d", want, s.Vectors, n)
		}
	}
	if seen["ip4-lookup"].Unit == "" {
		t.Error("profile unit not set")
	}
	// sorted descending by cycles/packet
	for i := 1; i < len(prof); i++ {
		if prof[i-1].CyclesPerVec < prof[i].CyclesPerVec {
			t.Fatalf("StageProfile not sorted descending: %v", prof)
		}
	}
	t.Logf("overhead/dispatch=%d %s; per-stage cycles/pkt:", dp.ProfileOverhead(), cyclesUnit)
	for _, s := range prof {
		t.Logf("  %-16s %8.1f  (vec=%d)", s.Name, s.CyclesPerVec, s.Vectors)
	}
}
