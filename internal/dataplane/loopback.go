package dataplane

// Loopback interfaces (docs/DESIGN-LOOPBACK.md) — a first-class virtual interface
// PAIR that models a cable inside one dataplane. A frame transmitted on one
// loopback is re-injected at ethernet-input as if received on its PEER, so it
// takes a full ingress path (classify -> VRF FIB -> forward): a genuine interface
// boundary and a real forwarding hop (TTL decremented, L2 rewritten). Chaining
// loopbacks across VRFs turns one process into an N-hop router — a traceroute
// through N loopback-connected VRFs shows N hops. TTL bounds any mis-wired loop
// (each hop decrements it; expiry drops + ICMP Time Exceeded).
//
// A loopback is first-class: its own ifID, MAC, MTU, admin state, VRF binding,
// address, and rx/tx counters, participating in the normal graph. To keep the
// re-injection and counters coherent, a loopback's virtual PORT equals its ifID.

// AddLoopbackPair creates the two ends of a loopback cable and links them.
// Returns the two ifIDs (each equal to its own virtual port). Bind each end to a
// VRF (BindInterfaceV4Fib) and address it like any interface; a frame sent out
// end A arrives on end B and vice-versa.
func (dp *Dataplane) AddLoopbackPair(macA, macB [6]byte) (a, b uint16) {
	a = uint16(len(dp.ifs.entries)) // port == ifID
	dp.AddInterface(a, 0)
	dp.SetPortMAC(a, macA)
	b = uint16(len(dp.ifs.entries))
	dp.AddInterface(b, 0)
	dp.SetPortMAC(b, macB)
	dp.ifs.entries[a].loopPeer = b + 1
	dp.ifs.entries[b].loopPeer = a + 1
	for int(b) >= len(dp.TxPerIf) { // virtual ports need tx counters too
		dp.TxPerIf = append(dp.TxPerIf, 0)
		dp.TxBytesPerIf = append(dp.TxBytesPerIf, 0)
	}
	return a, b
}

// isLoopback reports whether logical interface ifID is a loopback.
func (dp *Dataplane) isLoopback(ifID uint16) bool {
	return int(ifID) < len(dp.ifs.entries) && dp.ifs.entries[ifID].loopPeer != 0
}

// SetInterfaceDown sets a logical interface's admin state.
func (dp *Dataplane) SetInterfaceDown(ifID uint16, down bool) {
	if int(ifID) < len(dp.ifs.entries) {
		dp.ifs.entries[ifID].down = down
	}
}

// loopbackOutputFn is the egress of a loopback: the frame already carries the
// peer's L2 header (ip4-rewrite prepended it, TTL decremented), so it is
// re-injected at ethernet-input on the peer's port for a full ingress pass.
// m.OutputIf is the loopback's port (== its ifID). Reached via RewriteNextLoop.
func loopbackOutputFn(dp *Dataplane, n *Node, in *Frame) {
	p := dp.Pool
	// Re-inject the whole surviving batch at ethernet-input in ONE frame, so the
	// vector stays full across loopback hops (no per-packet recirculation). A
	// fresh frame is used because the dispatcher recycles `in` after this returns.
	var out *Frame
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		e := &dp.ifs.entries[m.OutputIf]
		peerPort := e.loopPeer - 1
		if e.down || dp.ifs.entries[peerPort].down {
			m.Error = ErrNoInterface
			dp.Drops[m.Error]++
			p.FreeChain(id) // chain-safe: a GSO chain dropped here must free its tail
			continue
		}
		dp.TxPerIf[m.OutputIf]++
		// This is where it leaves the interface it came in by. The peer looks
		// at it as a packet of its own, in its own table.
		if dp.flowAsks(id) {
			dp.flowPassed(id, p.Bytes(id, m), int(m.L3Off), m.InputIf)
		}
		m.InputIf = peerPort // re-enter on the peer's port; ethernet-input reclassifies
		m.L3Off = 0
		m.NextHop = 0
		if p.steeredLive != 0 {
			p.unsteer(id) // it arrives afresh: whatever NAT steered on the first pass is history
		}
		if p.localLive != 0 {
			p.unmarkLocal(id) // and it is now a received packet: the next hop decrements its TTL
		}
		if out == nil {
			out = dp.GetFrame()
		}
		out.Buffers[out.N] = id
		out.N++
		if out.N == MaxFrame {
			dp.SendFrame(dp.EthernetInput, out)
			out = nil
		}
	}
	if out != nil && out.N > 0 {
		dp.SendFrame(dp.EthernetInput, out)
	}
}
