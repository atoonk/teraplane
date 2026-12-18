package dataplane

// Linux Control Plane seam. For an interface flagged `lcp`, control-plane traffic
// (ARP/ND, and packets addressed to the router) is handed to a Punt sink instead
// of being processed in the dataplane, so the paired Linux TAP -- and an unmodified
// routing daemon (FRR/BIRD) on it -- owns it. Frames the daemon transmits on the
// TAP are injected back onto the wire via TxRaw. The dataplane depends only on the
// tiny Punt interface, so the lcp/tap/netlink machinery stays out of this package.
//
//	wire -> arp-input / ip4-local / ip6-local -> Punt.PuntFrame(ifID, L2 frame)   (RX)
//	TAP  -> TxRaw(port, L2 frame) -> tx                                            (TX)

// Punt receives full Ethernet frames punted from an lcp interface (the Linux
// Control Plane writes them to that interface's TAP). Must be safe to call from
// any worker goroutine; it copies the bytes it keeps.
type Punt interface {
	PuntFrame(ifID uint16, frame []byte)
}

// SetPuntSink attaches (nil detaches) the Linux Control Plane punt sink. Called on
// the worker goroutine via the runner mailbox, so it races nothing on the hot path.
func (dp *Dataplane) SetPuntSink(p Punt) { dp.puntSink = p }

// SetInterfaceLCP flags (or clears) a logical interface as Linux-Control-Plane
// mirrored. Called per worker via the runner mailbox.
func (dp *Dataplane) SetInterfaceLCP(ifID uint16, lcp bool) {
	if int(ifID) < len(dp.ifs.entries) {
		dp.ifs.entries[ifID].lcp = lcp
	}
}

// ifLCP reports whether a logical interface is mirrored to a Linux TAP.
func (dp *Dataplane) ifLCP(ifID uint16) bool {
	return int(ifID) < len(dp.ifs.entries) && dp.ifs.entries[ifID].lcp
}

// puntToTap hands a punted frame (the full L2 frame in the buffer) to the sink.
// A frame that came in for a VRRP virtual MAC is readdressed to the
// interface's own first (vrrpPuntMAC), in place.
// Returns true when the frame was punted (caller drops it). No-op / false when
// no sink is attached.
func (dp *Dataplane) puntToTap(ifID uint16, frame []byte) bool {
	if dp.puntSink == nil {
		return false
	}
	if dp.hasVRRP {
		dp.vrrpPuntMAC(ifID, frame)
	}
	dp.puntSink.PuntFrame(ifID, frame)
	return true
}

// RawFrame is one complete Ethernet frame the router itself originated (one
// the Linux Control Plane read from a TAP, or one of VRRP's), and the
// interface it leaves on: a physical port, a bond, whose member the dataplane
// picks, or an IRB, whose bridge domain it is switched into.
type RawFrame struct {
	Port uint16
	Data []byte
}

// TxRaw transmits a complete Ethernet frame the Linux Control Plane read from a
// TAP straight out its paired physical port, as the router originated it (the
// daemon/kernel already set the destination MAC from its own neighbor table). It
// bypasses the FIB and egress features -- this is the router's own control-plane
// traffic. Runs on a worker goroutine via the runner mailbox. The single-frame
// form of TxRawBatch, kept for the tests.
func (dp *Dataplane) TxRaw(port uint16, frame []byte) {
	dp.TxRawBatch([]RawFrame{{Port: port, Data: frame}})
}

// TxRawBatch is TxRaw for a batch: every frame goes into one frame vector and
// the sink is written once. The inject pump drains what the TAP readers
// queued while the previous batch was in flight, so one mailbox round trip
// (and one port TX call) carries as many frames as have piled up; frame by
// frame, the round trip alone capped control-plane egress near 12 kpps.
func (dp *Dataplane) TxRawBatch(frames []RawFrame) {
	f := dp.GetFrame()
	for _, rf := range frames {
		if dp.isBVI(rf.Port) {
			dp.txRawBVI(rf.Port, rf.Data)
			continue
		}
		id, ok := dp.txRawAlloc(rf.Port, rf.Data)
		if !ok {
			continue
		}
		f.Buffers[f.N] = id
		f.N++
		if f.N == MaxFrame {
			dp.txRawFlush(f)
		}
	}
	dp.txRawFlush(f)
	dp.PutFrame(f)
}

// txRawBVI sends a complete, untagged Ethernet frame the router originated
// on an IRB (VRRP's advertisements and announcements): it goes into the
// IRB's bridge domain as a routed frame does, to the member the destination
// was learned on or to all of them, each adding its own tag. As on a routed
// port, the interface's output filter is for what the router forwards and
// does not see these frames: a filter that denied them would leave every
// router of the group Active.
//
// A gateway detached from its domain (DetachBVI) sends nothing, with one
// exception: what its DHCP client sends. That is the RELEASE of the lease it
// held there, which a commit that took the gateway away gives back only once
// the commit stands, after the detach (runner/dhcp.go).
func (dp *Dataplane) txRawBVI(bvi uint16, frame []byte) {
	if len(frame) < EthHeaderLen {
		dp.Drops[ErrBadLength]++
		return
	}
	if bd := dp.bds[dp.ifs.entries[bvi].bviBd-1]; bd.bvi != bvi+1 && (bd.bviIdle != bvi+1 || !dhcpClientFrame(frame)) {
		dp.Drops[ErrNoRoute]++ // out of its domain
		return
	}
	id, ok := dp.Pool.Alloc()
	if !ok {
		dp.Drops[ErrNoBuffer]++
		return
	}
	buf := dp.Pool.Data(id)
	if Headroom+len(frame) > len(buf) {
		dp.Pool.Free(id)
		dp.Drops[ErrBadLength]++
		return
	}
	n := copy(buf[Headroom:], frame)
	m := dp.Pool.Meta(id)
	m.Reset(uint16(Headroom), uint16(n), bvi)
	m.L3Off = EthHeaderLen
	m.OutputIf = bvi
	bd := dp.ifs.entries[bvi].bviBd - 1
	to := dp.l2FloodNode
	switch dp.bviBridge(m, bvi, bd, buf[Headroom:Headroom+6], buf[Headroom:Headroom+n]) {
	case L2NextOutput:
		to = dp.l2OutputNode
	case L2NextDrop: // for the gateway's own MAC: nowhere to send it
		dp.Drops[m.Error]++
		dp.Pool.Free(id)
		return
	}
	dp.injectTo(to, id) // runs with the worker's next RunPending
}

func (dp *Dataplane) txRawFlush(f *Frame) {
	if f.N == 0 {
		return
	}
	if dp.Sink == nil {
		dp.Pool.FreeN(f.Buffers[:f.N])
		f.N = 0
		return
	}
	// Write straight to the egress port (the Sink dispatches by OutputIf and frees
	// the buffers). Bypasses the forwarding graph -- this is the router's own
	// control-plane traffic, already routed by Linux, so it needs no FIB/feature pass.
	dp.Sink.Write(dp, f)
	f.N = 0
}

// rawFlowHash is the flow hash of a complete Ethernet frame (one 802.1Q tag
// allowed): the same hash tx gives a routed packet, so a connection the host
// originates stays on one member. Anything that is not IP hashes to 0.
func rawFlowHash(frame []byte) uint32 {
	l3 := EthHeaderLen
	if len(frame) >= 18 && frame[12] == 0x81 && frame[13] == 0x00 {
		l3 = 18
	}
	if len(frame) < l3 {
		return 0
	}
	switch uint16(frame[l3-2])<<8 | uint16(frame[l3-1]) {
	case 0x0800:
		return flowHash4(frame, l3)
	case 0x86dd:
		return flowHash6(frame, l3)
	}
	return 0
}

// txRawAlloc copies one control-plane frame into a pool buffer addressed to
// port and accounts it on that port. False means it was dropped and counted.
func (dp *Dataplane) txRawAlloc(port uint16, frame []byte) (BufferID, bool) {
	if len(frame) < 14 {
		dp.Drops[ErrBadLength]++
		return 0, false
	}
	// A bond's twin names the bond: the frame leaves on the member its flow
	// hashes to, as a routed packet for the bond does (tx). With no member to
	// send on it is dropped under the reason a routed packet would be.
	if dp.hasBond && int(port) < len(dp.ifs.entries) {
		if bs := dp.ifs.entries[port].bond; bs != nil {
			if len(bs.buckets) == 0 {
				dp.Drops[bs.downErr()]++
				return 0, false
			}
			port = bs.buckets[rawFlowHash(frame)%uint32(len(bs.buckets))]
		}
	}
	if dp.lacpTxBlocked(port, frame) { // an LACP member outside the bundle (lacp.go)
		dp.Drops[ErrLACPNotDistributing]++
		return 0, false
	}
	id, ok := dp.Pool.Alloc()
	if !ok {
		dp.Drops[ErrNoBuffer]++ // pool exhausted; visible, not silent
		return 0, false
	}
	buf := dp.Pool.Data(id)
	off := Headroom
	if off+len(frame) > len(buf) {
		// The TAP's MTU follows the config, so this is a frame the kernel
		// built past the pool's own ceiling; drop it whole and say so.
		dp.Pool.Free(id)
		dp.Drops[ErrBadLength]++
		return 0, false
	}
	n := copy(buf[off:], frame)
	// L3 sits past the Ethernet header (18 with an 802.1Q tag, else 14).
	l3off := 14
	if n >= 14 && buf[off+12] == 0x81 && buf[off+13] == 0x00 {
		l3off = 18
	}
	m := dp.Pool.Meta(id)
	m.Reset(uint16(off), uint16(n), port)
	m.L3Off = uint16(l3off)
	m.OutputIf = port
	// The graph's tx node is bypassed, so account here: the router's own
	// control-plane frames are part of what the port transmits.
	dp.TxPackets++
	dp.TxBytes += uint64(n)
	if int(port) < len(dp.TxPerIf) {
		dp.TxPerIf[port]++
		dp.TxBytesPerIf[port] += uint64(n)
	}
	return id, true
}
