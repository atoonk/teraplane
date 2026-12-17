package dataplane

import "encoding/binary"

// Scalar mode: the naive baseline. Each packet is carried from first parse
// to transmit (or drop) before the next packet is touched — the whole
// forwarding code path runs per packet, kernel-style. It calls exactly the
// same stage helpers as the vector nodes, so both modes produce identical
// packets and counters; only the processing order differs.
//
// I/O note: packets still arrive from the source in bursts of frameSize (as
// they would from any real RX ring or recvmmsg call), and when a Sink is
// present, forwarded packets accumulate into a burst that is drained once
// per input burst. So frameSize=1 is the fully naive configuration (one
// syscall per packet in each direction with a real backend), and
// frameSize=N isolates "batched I/O + scalar processing" from full vector
// processing.

// forwardOne runs the full pipeline for a single packet. Forwarded packets
// are appended to txf when non-nil (Sink present), else counted and freed.
func (dp *Dataplane) forwardOne(id BufferID, txf *Frame) {
	p := dp.Pool
	m := &p.meta[id]
	data := p.Bytes(id, m)
	if dp.tracing {
		dp.tracePacket(id, "scalar-pipeline")
	}
	port := m.InputIf // physical ingress port, before classification overwrites it
	ln := p.LiveLen(id, m)
	if dp.hasBond && dp.lacpBlocked(port, data) { // an LACP member outside the bundle
		dp.countRxPort(port, ln)
		dp.Drops[ErrLACPNotCollecting]++
		p.FreeChain(id)
		return
	}
	if dp.classifyEthFast(m, data) {
		if int(m.InputIf) < len(dp.RxPerIf) {
			dp.RxPerIf[m.InputIf]++
			dp.RxBytesPerIf[m.InputIf] += ln
			dp.RxBytes += ln
		}
		dp.countRxPort(port, ln)
		if !dp.rxMACHit(m, data) && !dp.rxMACOurs(m, data) { // parity with ethernet-input (rxmac.go)
			dp.Drops[ErrNotOurMAC]++
			p.FreeChain(id)
			return
		}
		if dp.hasVRRP { // parity with ethernet-input (vrrp.go)
			if e := dp.vrrpRx(m, data, EthNextIP4); e != ErrNone {
				dp.Drops[e]++
				p.FreeChain(id)
				return
			}
		}
		if dp.hasDHCP { // parity with ethernet-input (dhcp.go)
			if e := dp.dhcpRx(m, data, EthNextIP4); e != ErrNone {
				dp.Drops[e]++
				p.FreeChain(id)
				return
			}
		}
	} else {
		next := dp.classifyEthSlow(m, data)
		if int(m.InputIf) < len(dp.RxPerIf) {
			dp.RxPerIf[m.InputIf]++
			dp.RxBytesPerIf[m.InputIf] += ln
			dp.RxBytes += ln
		}
		dp.countRxPort(port, ln)
		if next != EthNextDrop && next != EthNextL2 && !dp.rxMACHit(m, data) && !dp.rxMACOurs(m, data) {
			dp.Drops[ErrNotOurMAC]++ // parity with ethernet-input (rxmac.go)
			p.FreeChain(id)
			return
		}
		if dp.hasVRRP && next != EthNextDrop && next != EthNextL2 { // parity with ethernet-input
			if e := dp.vrrpRx(m, data, next); e != ErrNone {
				dp.Drops[e]++
				p.FreeChain(id)
				return
			}
		}
		if dp.hasDHCP && next == EthNextIP4 { // parity with ethernet-input
			if e := dp.dhcpRx(m, data, next); e != ErrNone {
				dp.Drops[e]++
				p.FreeChain(id)
				return
			}
		}
		switch next {
		case EthNextArp:
			// Same lcp discipline as the vector node: glean, then the kernel
			// owns the frame. Without this the scalar path answered ARP the
			// kernel should have seen.
			if dp.ifs.entries[m.InputIf].lcp && dp.puntSink != nil && !(dp.hasVRRP && dp.vrrpArpOurs(id, m)) {
				dp.arpGlean(id, m)
				if dp.puntToTap(m.InputIf, data) {
					dp.Drops[ErrArpConsumed]++
					p.Free(id)
					return
				}
			}
			if !dp.processArp(id, m) {
				dp.Drops[ErrArpConsumed]++
				p.Free(id)
				return
			}
			goto transmit // buffer now holds the reply
		case EthNextIP6:
			if !dp.forwardOne6(id, m, data) {
				return // forwardOne6 freed or parked the buffer itself
			}
			goto transmit
		case EthNextL2:
			switch dp.bridgeOne(id, m, data) {
			case bridgeTx:
				goto transmit
			case bridgeConsumed:
				return // bridgeOne owns the buffer (encapsulated/recirculated or freed)
			default: // bridgeDrop
				dp.Drops[m.Error]++
				p.FreeChain(id)
				return
			}
		case EthNextDrop:
			dp.Drops[m.Error]++
			p.FreeChain(id)
			return
		}
	}
	if !validateIPv4(m, data) ||
		!dp.lookupIPv4(m, data) {
		dp.Drops[m.Error]++
		p.FreeChain(id)
		return
	}
	if adj := &dp.Adj[m.NextHop]; adj.L2Len == 0 { // unresolved adjacency
		if adj.Kind == AdjLocal {
			if dp.hasVRRP { // parity with ip4-local
				if virtual, reply := dp.vrrpDeliver(id, m); virtual {
					if reply {
						goto transmit
					}
					dp.Drops[m.Error]++
					p.FreeChain(id)
					return
				}
			}
			if dp.hasBFD && dp.bfdRx(m, data, false) { // parity with ip4-local (bfd.go)
				dp.Drops[ErrLocalConsumed]++
				p.FreeChain(id)
				return
			}
			if dp.icmpLocal4(id, m) {
				goto transmit // buffer now holds an echo reply
			}
			dp.Drops[ErrLocal]++
			p.FreeChain(id)
			return
		}
		l3 := int(m.L3Off)
		if data[l3+8] <= 1 { // TTL expiry precedes resolution (parity with ip4-rewrite)
			m.Error = ErrTTLExpired
			dp.icmpTimeExceeded4(id, m)
			dp.Drops[ErrTTLExpired]++
			p.FreeChain(id)
			return
		}
		dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
		ai, ec := dp.resolvePending(adj, m.NextHop, dst, p.rxIf(id, m))
		if ai == 0 {
			dp.Drops[ec]++
			p.FreeChain(id)
			return
		}
		m.NextHop = ai
		if ec != ErrNone { // still resolving: park (parity with ip4-arp)
			if !dp.parkPending(ai, id) {
				dp.Drops[ec]++
				p.FreeChain(id)
			}
			return
		}
		// born-complete host adjacency: fall through and forward
	}
	if dp.egressMTUConsumed4(id, m, dp.Adj[m.NextHop].IfID, data) { // parity with the vector node
		dp.Drops[m.Error]++
		p.FreeChain(id) // an incapable-egress GSO chain lands here after segmentation
		return
	}
	if !dp.rewriteIPv4(id, m, p.Data(id)) {
		if m.Error == ErrTTLExpired { // parity with the vector ip4-rewrite node
			dp.icmpTimeExceeded4(id, m)
		}
		dp.Drops[m.Error]++
		p.FreeChain(id)
		return
	}
	if a := &dp.Adj[m.NextHop]; int(a.IfID) < len(dp.TxPerIfLog) { // per-subif egress
		dp.TxPerIfLog[a.IfID]++
		dp.TxBytesPerIfLog[a.IfID] += p.LiveLen(id, m)
	}
transmit:
	dp.TxPackets++
	txln := p.LiveLen(id, m)
	dp.TxBytes += txln
	dp.TxPerIf[m.OutputIf]++
	dp.TxBytesPerIf[m.OutputIf] += txln
	if dp.TxHook != nil {
		dp.TxHook(id, m, p.Bytes(id, m))
	}
	if txf != nil {
		txf.Buffers[txf.N] = id
		txf.N++
		return // Sink owns the buffer from Write onward
	}
	p.Free(id)
}

// RunScalar mirrors RunVector's I/O but processes each packet to completion
// individually. Returns packets processed.
func (dp *Dataplane) RunScalar(src Source, frameSize, maxPackets int) int {
	if dp.hasFeatures {
		panic("dataplane: scalar mode does not run IPv4 feature nodes; use vector mode")
	}
	if dp.hasBVI {
		panic("dataplane: scalar mode does not support IRB/BVI; use vector mode")
	}
	if dp.hasMpls {
		panic("dataplane: scalar mode does not support MPLS; use vector mode")
	}
	if frameSize > MaxFrame {
		frameSize = MaxFrame
	}
	f := dp.GetFrame()
	var txf *Frame
	if dp.Sink != nil {
		txf = dp.GetFrame()
	}
	done := 0
	for done < maxPackets {
		want := frameSize
		if r := maxPackets - done; r < want {
			want = r
		}
		f.N = 0
		n := src.Read(dp, f, want)
		if n == 0 {
			break
		}
		if dp.tracing {
			dp.traceArm(f)
		}
		for i := 0; i < n; i++ {
			dp.forwardOne(f.Buffers[i], txf)
		}
		if len(dp.pending) > 0 {
			dp.RunPending() // locally generated packets (ARP requests)
		}
		if txf != nil && txf.N > 0 {
			dp.Sink.Write(dp, txf)
			txf.N = 0
		}
		if dp.tracing {
			dp.traceDisarm()
		}
		done += n
	}
	dp.PutFrame(f)
	if txf != nil {
		dp.PutFrame(txf)
	}
	dp.RxPackets += uint64(done)
	return done
}
