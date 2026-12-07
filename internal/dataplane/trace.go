package dataplane

// Packet tracing: arming costs a map insert per traced packet, but when tracing
// is off the entire feature is one predictable `if dp.tracing` branch per
// frame. Because dispatch is run-to-completion, every traced packet's journey
// finishes within the same RunPending call, so the trace map never sees a
// recycled BufferID.

// ArmTrace records the node-by-node path of the next n packets entering the
// dataplane.
func (dp *Dataplane) ArmTrace(n int) {
	dp.tracing = true
	dp.traceLeft = n
	dp.Traces = nil // each arm starts a fresh capture
	if dp.traceIdx == nil {
		dp.traceIdx = make(map[BufferID]int)
	}
}

// CopyTraces returns a snapshot of the captured packet traces — each is the
// node-by-node path of one traced packet. Called on the worker goroutine (the
// Traces slice is worker-owned) via Runner.Traces.
func (dp *Dataplane) CopyTraces() [][]string {
	out := make([][]string, len(dp.Traces))
	for i, p := range dp.Traces {
		out[i] = append([]string(nil), p...)
	}
	return out
}

// traceArm assigns trace slots to freshly received packets.
func (dp *Dataplane) traceArm(f *Frame) {
	for i := 0; i < f.N && dp.traceLeft > 0; i++ {
		dp.traceIdx[f.Buffers[i]] = len(dp.Traces)
		dp.Traces = append(dp.Traces, []string{"rx"})
		dp.traceLeft--
	}
}

// traceFrame appends a node visit for every traced packet in a frame.
func (dp *Dataplane) traceFrame(nodeName string, f *Frame) {
	for i := 0; i < f.N; i++ {
		dp.tracePacket(f.Buffers[i], nodeName)
	}
}

func (dp *Dataplane) tracePacket(id BufferID, nodeName string) {
	if ti, ok := dp.traceIdx[id]; ok {
		dp.Traces[ti] = append(dp.Traces[ti], nodeName)
	}
}

// traceForget drops the trace-index entries for buffers terminating at a
// terminal node (tx/drop), where they are freed back to the pool. Without
// this, a recycled BufferID inherits the freed packet's trace slot and later
// nodes append to it — producing impossible paths like "drop → tx" (only the
// non-terminal loopback-output recirculates a buffer, and it must keep its
// slot, so cleanup lives in the terminal nodes, not here).
func (dp *Dataplane) traceForget(f *Frame) {
	for i := 0; i < f.N; i++ {
		delete(dp.traceIdx, f.Buffers[i])
	}
}

// traceDisarm turns tracing fully off once all requested packets have been
// captured. Called by the runners after a run-to-completion pass, at which
// point every traced journey has finished and no live packet is in the map.
func (dp *Dataplane) traceDisarm() {
	if dp.traceLeft == 0 {
		dp.tracing = false
		dp.traceIdx = nil
	}
}
