package dataplane

// Per-node cycle profiling (E0 of the K8s-datapath investigation,
// docs/RESULTS-K8S-DATAPATH). This reports cycles per vector for each node:
// with profiling armed, RunPending brackets each node's Fn with cyclesNow()
// (TSC on amd64) and accumulates raw cycles into Node.Cycles. StageProfile then
// subtracts the calibrated empty-bracket cost per dispatch and reports
// cycles/packet per stage.
//
// This path is GATED (dp.profiling): the production forwarding loop never
// enters it, so the hot path is one predictable branch, identical to the
// tracing/capture gates. Investigation-only.

import "sort"

// ArmProfiling turns on per-node cycle accumulation and calibrates the
// measurement overhead (the cost of the two cyclesNow() calls that bracket
// each Fn). It resets every node's Cycles counter. Call ResetGraphCounters
// first if Calls/Vectors must also be zeroed for a clean cycles/packet.
func (dp *Dataplane) ArmProfiling() {
	dp.profOverhead = calibrateBracket()
	for i := range dp.Nodes {
		dp.Nodes[i].Cycles = 0
	}
	dp.profiling = true
}

// DisarmProfiling stops accumulation.
func (dp *Dataplane) DisarmProfiling() { dp.profiling = false }

// ProfileOverhead is the calibrated per-dispatch bracket cost (in cyclesUnit).
func (dp *Dataplane) ProfileOverhead() uint64 { return dp.profOverhead }

// calibrateBracket measures the empty cyclesNow()-pair cost, taking the
// minimum over many trials to reject scheduling/interrupt noise. This is the
// per-Fn-dispatch overhead StageProfile subtracts out.
func calibrateBracket() uint64 {
	const trials = 4096
	best := ^uint64(0)
	for i := 0; i < trials; i++ {
		t0 := cyclesNow()
		t1 := cyclesNow()
		if d := t1 - t0; d < best {
			best = d
		}
	}
	return best
}

// StageStat is one node's profiled cost.
type StageStat struct {
	Name         string
	Calls        uint64  // frames dispatched
	Vectors      uint64  // packets dispatched
	RawCycles    uint64  // accumulated bracket cycles (incl. overhead)
	CyclesPerVec float64 // overhead-corrected cycles per packet
	Unit         string  // "tsc-cycles" (amd64) or "nanoseconds"
}

// StageProfile snapshots the per-node profile, overhead-corrected. Nodes with
// zero Vectors are omitted. Sorted by descending cycles/packet so the hot
// stages surface first.
func (dp *Dataplane) StageProfile() []StageStat {
	out := make([]StageStat, 0, len(dp.Nodes))
	for i := range dp.Nodes {
		n := &dp.Nodes[i]
		if n.Vectors == 0 {
			continue
		}
		corrected := int64(n.Cycles) - int64(dp.profOverhead)*int64(n.Calls)
		if corrected < 0 {
			corrected = 0 // a node cheaper than the bracket noise floor
		}
		out = append(out, StageStat{
			Name: n.Name, Calls: n.Calls, Vectors: n.Vectors,
			RawCycles: n.Cycles, Unit: cyclesUnit,
			CyclesPerVec: float64(corrected) / float64(n.Vectors),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CyclesPerVec > out[j].CyclesPerVec })
	return out
}

// ResetGraphCounters zeroes Calls/Vectors/Cycles on every node (for a clean
// measurement window after warmup).
func (dp *Dataplane) ResetGraphCounters() {
	for i := range dp.Nodes {
		dp.Nodes[i].Calls, dp.Nodes[i].Vectors, dp.Nodes[i].Cycles = 0, 0, 0
	}
}
