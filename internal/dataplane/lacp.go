package dataplane

// LACP in the dataplane is two small things. The protocol itself (state
// machines, timers, what to send) runs outside, on the control side:
//
//   - A slow-protocol frame (EtherType 0x8809: LACP, marker) arriving on a
//     member of an LACP bond is handed to the SlowSink with its PHYSICAL
//     port, and consumed. LACP is per link, so the member matters, not the
//     bond the member classifies as.
//   - A member that LACP has not placed in the bundle accepts nothing else.
//     A static bond accepts on any member; an LACP bond accepts only on the
//     members that are collecting (lacpRx), so a link cabled to the wrong
//     switch, or one the partner has not agreed to yet, cannot deliver
//     frames into the bond.
//
//   - The same holds for sending. Routed traffic is spread over the
//     distributing members (the control side passes them to SetBondActive)
//     and dropped when there are none. The router's own frames for the bond
//     (ARP and neighbor requests, replies, the Linux control plane's
//     frames) are addressed to one member port instead, and a member that
//     is not distributing sends none of them (lacpTx): a link with no LACP
//     agreement carries LACPDUs and nothing else, in both directions.

const etherTypeSlow = 0x8809 // IEEE 802.3 Slow Protocols

// SlowSink receives slow-protocol frames from LACP bond members. It is called
// on a worker goroutine in the receive path: it must copy the frame (the
// buffer is reused as soon as it returns) and must not block.
type SlowSink interface {
	SlowFrame(port uint16, frame []byte)
}

// SetSlowSink attaches (nil detaches) the consumer of slow-protocol frames.
// Called on the worker goroutine via the runner mailbox.
func (dp *Dataplane) SetSlowSink(s SlowSink) { dp.slowSink = s }

// lacpRx, per physical port: what the port may receive.
const (
	lacpRxOff        uint8 = iota // not a member of an LACP bond: no gate
	lacpRxBlocked                 // an LACP member outside the bundle: slow protocols only
	lacpRxCollecting              // an LACP member in the bundle
)

// SetBondLACP turns the LACP receive gate of a bond on or off, and names the
// members that are collecting. With it on, a member not listed receives only
// slow-protocol frames. Off (a static bond), every member receives. Returns
// false if ifID is not a bond.
func (dp *Dataplane) SetBondLACP(ifID uint16, on bool, collecting []uint16) bool {
	if int(ifID) >= len(dp.ifs.entries) {
		return false
	}
	bs := dp.ifs.entries[ifID].bond
	if bs == nil {
		return false
	}
	bs.lacp = on
	bs.collecting = bs.collecting[:0]
	if on {
		for _, p := range bs.members { // config order, members only
			for _, c := range collecting {
				if c == p {
					bs.collecting = append(bs.collecting, p)
					break
				}
			}
		}
	}
	dp.applyLACP(bs)
	return true
}

// applyLACP writes a bond's gates into the per-port tables: what each member
// may receive (from collecting) and whether it may send (from active).
func (dp *Dataplane) applyLACP(bs *bondState) {
	for _, p := range bs.members {
		st, noTx := lacpRxOff, false
		if bs.lacp {
			st, noTx = lacpRxBlocked, true
			for _, c := range bs.collecting {
				if c == p {
					st = lacpRxCollecting
					break
				}
			}
			for _, a := range bs.active {
				if a == p {
					noTx = false
					break
				}
			}
		}
		dp.setLACPRx(p, st)
		dp.setLACPTx(p, noTx)
	}
}

func (dp *Dataplane) setLACPTx(port uint16, blocked bool) {
	if int(port) >= len(dp.lacpTx) {
		if !blocked {
			return
		}
		dp.lacpTx = append(dp.lacpTx, make([]bool, int(port)+1-len(dp.lacpTx))...)
	}
	dp.lacpTx[port] = blocked
}

func (dp *Dataplane) setLACPRx(port uint16, st uint8) {
	if int(port) >= len(dp.lacpRx) {
		if st == lacpRxOff {
			return
		}
		dp.lacpRx = append(dp.lacpRx, make([]uint8, int(port)+1-len(dp.lacpRx))...)
	}
	dp.lacpRx[port] = st
}

// BondCollecting returns the members of an LACP bond that accept frames
// (show / test helper). nil for a static bond.
func (dp *Dataplane) BondCollecting(ifID uint16) []uint16 {
	if int(ifID) < len(dp.ifs.entries) {
		if bs := dp.ifs.entries[ifID].bond; bs != nil && bs.lacp {
			return bs.collecting
		}
	}
	return nil
}

// BondGated reports whether a bond's members accept frames only when LACP
// has put them in the bundle (show / test helper).
func (dp *Dataplane) BondGated(ifID uint16) bool {
	if int(ifID) < len(dp.ifs.entries) {
		if bs := dp.ifs.entries[ifID].bond; bs != nil {
			return bs.lacp
		}
	}
	return false
}

// lacpBlocked reports whether a frame arrived on an LACP member that is not
// in the bundle and is not itself a slow-protocol frame. dp.lacpRx is empty
// until some bond runs LACP, so every other topology pays one length check,
// and that only where bonds exist at all (callers gate on hasBond).
func (dp *Dataplane) lacpBlocked(port uint16, data []byte) bool {
	lr := dp.lacpRx
	if int(port) >= len(lr) || lr[port] != lacpRxBlocked {
		return false
	}
	return len(data) < EthHeaderLen || data[12] != 0x88 || data[13] != 0x09
}

// consumeSlow hands a slow-protocol frame on an LACP member to the sink.
// False means the port is not an LACP member (or nothing listens) and the
// frame takes its usual path.
func (dp *Dataplane) consumeSlow(port uint16, data []byte) bool {
	lr := dp.lacpRx
	if int(port) >= len(lr) || lr[port] == lacpRxOff || dp.slowSink == nil {
		return false
	}
	dp.slowSink.SlowFrame(port, data)
	return true
}

// lacpTxFilter takes out of a frame bound for the wire every packet LACP does
// not let out, and counts it: one addressed to a member that is not
// distributing (the router's own frames name a member port), and one that
// still names an LACP bond with no member to send on (a reply, a bridged
// frame; the tx node would have nothing to hash it to). The tx node calls it
// only when some port is gated (dp.lacpTx is not empty), before it picks a
// member for the packets that name a bond.
func (dp *Dataplane) lacpTxFilter(in *Frame) {
	p, lt, es, w := dp.Pool, dp.lacpTx, dp.ifs.entries, 0
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		out := int(p.meta[id].OutputIf)
		blocked := out < len(lt) && lt[out]
		if !blocked && out < len(es) {
			bs := es[out].bond
			blocked = bs != nil && bs.lacp && len(bs.buckets) == 0
		}
		if blocked {
			dp.Drops[ErrLACPNotDistributing]++
			if dp.tracing {
				delete(dp.traceIdx, id)
			}
			p.FreeChain(id)
			continue
		}
		in.Buffers[w] = id
		w++
	}
	in.N = w
}

// lacpTxBlocked is the same question for a frame that bypasses the graph
// (TxRaw: the Linux control plane's frames, and LACP's own, which pass).
func (dp *Dataplane) lacpTxBlocked(port uint16, frame []byte) bool {
	lt := dp.lacpTx
	if int(port) >= len(lt) || !lt[port] {
		return false
	}
	return len(frame) < EthHeaderLen || frame[12] != 0x88 || frame[13] != 0x09
}

// TxSlow transmits the control side's slow-protocol frames, each out the
// member port it names, and shows them to an armed capture like any other
// transmitted frame. (TxRaw, which carries the Linux control plane's frames,
// does not: those are captured on the twin.)
func (dp *Dataplane) TxSlow(frames []RawFrame) {
	if dp.capturing {
		for _, rf := range frames {
			if !dp.isBVI(rf.Port) { // an IRB's are captured where they are bridged (bviBridge)
				dp.captureTx(rf.Port, rf.Data)
			}
		}
	}
	dp.TxRawBatch(frames)
}
