package dataplane

// The L2 datapath, l2-input -> l2-fwd/l2-flood -> l2-output:
//
//	ethernet-input ─(L2-mode if)→ l2-input ─┬─ l2-output ── tx
//	                                         ├─ l2-flood ── l2-output (clones)
//	                                         └─ drop (hairpin, no members)
//
// l2-input learns the source MAC (datapath write into the shared L2Fib)
// and looks up the destination: known unicast picks the output interface,
// broadcast/multicast/unknown floods, a destination learned on the ingress
// interface is filtered (bridges never hairpin). l2-flood replicates the
// buffer to every other domain member — the one place in the dataplane
// that clones packets. l2-output rewrites only the VLAN tagging (push /
// pop / re-tag) to match the output interface; the MACs and payload pass
// through untouched, because that is what a bridge is.

import "encoding/binary"

// l2-input arcs. The last three are the BVI diversion (docs/DESIGN-IRB.md):
// a frame addressed to the domain's BVI is reclassified to the L3 side by
// its inner EtherType.
const (
	L2NextOutput uint8 = iota
	L2NextFlood
	L2NextDrop
	L2NextIP4
	L2NextIP6
	L2NextArp
)

func macU64(b []byte) uint64 {
	return uint64(binary.BigEndian.Uint16(b[0:2]))<<32 | uint64(binary.BigEndian.Uint32(b[2:6]))
}

// l2InputFn: source learning + destination decision. Reached only for
// frames whose classified interface is in L2 mode, so ifL2Bd is nonzero.
func l2InputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	fib := dp.l2fib
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		bdIdx := dp.ifL2Bd[m.InputIf] - 1
		bd := dp.bds[bdIdx]

		// learn the source (unless it's a group address, which no station
		// legitimately sends from)
		if data[6]&1 == 0 {
			if !fib.learn(l2Key(bdIdx, macU64(data[6:12])), m.InputIf) {
				dp.L2.LearnFull++
			}
		}

		if data[0]&1 == 1 { // broadcast/multicast destination
			dp.L2.Flooded++
			m.NextHop = 0 // to all: see l2FloodFn
			nexts[i] = L2NextFlood
			continue
		}
		out, ok := fib.lookup(l2Key(bdIdx, macU64(data[0:6])))
		switch {
		case !ok: // unknown unicast
			dp.L2.Flooded++
			nexts[i] = dp.l2Miss(m)
		case bd.bvi != 0 && out == bd.bvi-1: // addressed to the BVI: route it
			dp.L2.BviPunt++
			m.InputIf = out   // the BVI is the L3 input interface
			if dp.capturing { // capture the frame being routed out of the domain (RX on the BVI)
				dp.captureBviIn(out, data)
			}
			nexts[i], _, _ = bviL3Arc(dp, m, data)
			if nexts[i] == L2NextDrop {
				m.Error = ErrNotIPv4
			} else if e := dp.bviHook(m, data); e != ErrNone {
				m.Error = e
				nexts[i] = L2NextDrop
			}
		case out == m.InputIf: // hairpin: bridges filter these
			dp.L2.Hairpin++
			m.Error = ErrFiltered
			nexts[i] = L2NextDrop
		default:
			dp.L2.KnownUnicast++
			nexts[i] = dp.l2Hit(m, out)
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// l2Miss sends a packet to an unknown destination to all members of its domain.
func (dp *Dataplane) l2Miss(m *PacketBuffer) uint8 {
	if dp.l2Missed == 0 {
		dp.l2Missed = 1 + dp.l2fib.count
	}
	m.NextHop = 0
	return L2NextFlood
}

// l2Hit sends a packet to the interface of its destination. A flood takes one
// node more. So if a destination was missed and one learned since, in this run
// of the graph, this packet might overtake one of its flow that is flooded. Then
// it goes by way of l2-flood as well, which sends it to this interface only.
func (dp *Dataplane) l2Hit(m *PacketBuffer, out uint16) uint8 {
	m.NextHop = uint32(out)
	if dp.l2Missed != 0 && dp.l2fib.count >= dp.l2Missed {
		m.NextHop++
		return L2NextFlood
	}
	return L2NextOutput
}

// cloneBuffer allocates a copy of a packet (metadata + payload bytes). It refuses
// a buffer CHAIN (a GSO super-frame): a contiguous copy would truncate it. In
// phase 3a a flooded super-frame therefore reaches only the first bridge member
// (the original); clones to further members are dropped (CloneFail) — safe and
// lossy, and super-frames are unicast in practice. Chain-aware flood clone is a
// later phase.
func (dp *Dataplane) cloneBuffer(id BufferID, m *PacketBuffer) (BufferID, bool) {
	if m.GSOType != 0 { // a super-frame chain: can't contiguously copy (see doc)
		return 0, false
	}
	nid, ok := dp.Pool.Alloc()
	if !ok {
		return 0, false
	}
	nm := dp.Pool.Meta(nid)
	*nm = *m
	if dp.Pool.IsLocal(id) { // a copy of a router-originated packet stays one
		dp.Pool.MarkLocal(nid)
	}
	copy(dp.Pool.Data(nid)[m.DataOff:int(m.DataOff)+int(m.Length)],
		dp.Pool.Data(id)[m.DataOff:int(m.DataOff)+int(m.Length)])
	return nid, true
}

// l2FloodFn replicates to every domain member except the ingress
// interface: the original buffer takes the first member, clones take the
// rest (sent to l2-output in their own frames). A packet with a NextHop is not
// flooded: it is for the interface with that number less one, and came this way
// so that it does not overtake any that are (l2Hit).
func l2FloodFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	var cf *Frame
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		if m.NextHop != 0 {
			m.NextHop--
			nexts[i] = NextForward
			continue
		}
		bd := dp.bds[dp.ifL2Bd[m.InputIf]-1]
		// VXLAN split-horizon: a BUM frame that arrived FROM the overlay (its ingress
		// is a VXLAN tunnel) must never be re-flooded to ANOTHER VXLAN tunnel — only
		// to local L2 members (and the BVI). Head-end replication already delivered it
		// to every VTEP; without this a full mesh of 3+ VTEPs loops into a storm.
		fromOverlay := dp.ifs.entries[m.InputIf].vxlanTun != nil

		// BVI punt: a broadcast/multicast entering the domain (ARP for the
		// gateway, ND, IP multicast) is also delivered up to the BVI for L3.
		// Skip frames the BVI itself sourced (InputIf == the BVI) to avoid a
		// loop, and skip unknown unicast (handled by the member flood only).
		if bd.bvi != 0 && m.InputIf != bd.bvi-1 {
			data := p.Bytes(id, m)
			if data[0]&1 == 1 {
				if pid, ok := dp.cloneBuffer(id, m); ok {
					pm := p.Meta(pid)
					pm.InputIf = bd.bvi - 1
					if e := dp.bviHook(pm, p.Bytes(pid, pm)); e != ErrNone {
						// A VRRP advertisement or a DHCP reply: its consumer has it now.
						// The original goes on to the other members: routers of the same
						// group, or hosts waiting for their own reply.
						if dp.capturing { // it arrived on the BVI all the same
							dp.captureBviIn(bd.bvi-1, p.Bytes(pid, pm))
						}
						dp.Drops[e]++
						p.Free(pid)
					} else if _, to, ok := bviL3Arc(dp, pm, p.Bytes(pid, pm)); ok {
						dp.L2.BviPunt++
						if dp.capturing { // capture the broadcast punted up to the BVI (RX on the BVI)
							dp.captureBviIn(bd.bvi-1, p.Bytes(pid, pm))
						}
						dp.injectTo(to, pid)
					} else {
						p.Free(pid)
					}
				}
			}
		}

		first := true
		for _, mem := range bd.members {
			if mem == m.InputIf {
				continue
			}
			if fromOverlay && dp.ifs.entries[mem].vxlanTun != nil {
				continue // VXLAN split-horizon: no overlay -> overlay flooding
			}
			if first {
				first = false
				m.NextHop = uint32(mem)
				nexts[i] = NextForward
				continue
			}
			cid, ok := dp.cloneBuffer(id, m)
			if !ok {
				dp.L2.CloneFail++
				continue
			}
			p.Meta(cid).NextHop = uint32(mem)
			dp.L2.FloodCopies++
			if cf == nil {
				cf = dp.GetFrame()
			}
			cf.Buffers[cf.N] = cid
			cf.N++
			if cf.N == MaxFrame {
				dp.SendFrame(dp.l2OutputNode, cf)
				cf = nil
			}
		}
		if first { // no other members: nowhere to flood
			dp.L2.NoMembers++
			m.Error = ErrNoInterface
			nexts[i] = NextDrop
		}
	}
	if cf != nil && cf.N > 0 {
		dp.SendFrame(dp.l2OutputNode, cf)
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// l2Rewrite adjusts only the VLAN tagging of the L2 header to match the
// output interface — push, pop, or re-tag; MACs and payload are untouched.
func (dp *Dataplane) l2Rewrite(id BufferID, m *PacketBuffer, buf []byte, out *ifEntry) bool {
	l3 := int(m.DataOff) + int(m.L3Off)
	want := EthHeaderLen
	if out.vlan != 0 {
		want += VlanTagLen
	}
	have := int(m.L3Off)
	if have == want {
		if out.vlan != 0 { // same shape, possibly different VID
			binary.BigEndian.PutUint16(buf[int(m.DataOff)+14:int(m.DataOff)+16], out.vlan)
		}
		return true
	}
	newOff := l3 - want
	if newOff < 0 {
		m.Error = ErrBadLength
		return false
	}
	var macs [12]byte
	copy(macs[:], buf[m.DataOff:m.DataOff+12])
	et0, et1 := buf[l3-2], buf[l3-1] // payload EtherType survives the move
	copy(buf[newOff:], macs[:])
	w := newOff + 12
	if out.vlan != 0 {
		buf[w], buf[w+1] = 0x81, 0x00
		binary.BigEndian.PutUint16(buf[w+2:w+4], out.vlan)
		w += 4
	}
	buf[w], buf[w+1] = et0, et1
	m.Length = m.Length - uint16(have) + uint16(want)
	m.DataOff = uint16(newOff)
	m.L3Off = uint16(want)
	if m.GSOType != 0 {
		// A retagged GSO chain changed length in its HEAD buffer only: keep
		// the sidecar total (vhost egress trusts it) and the descriptor's
		// header geometry (hdrLen/csumStart are frame-relative) in sync.
		p := dp.Pool
		p.adjustChainTotal(id, want-have)
		flags, gsoSize, hdrLen, csumStart, csumOff := p.GSO(id)
		p.SetGSO(id, flags, gsoSize, hdrLen+want-have, csumStart+want-have, csumOff)
	}
	return true
}

// l2OutputFn: tag rewrite for the chosen interface (in m.NextHop), then tx.
// l2-output arcs: NextForward(0) -> tx, NextDrop(1) -> drop, plus the VXLAN
// egress arc (B3) that re-injects an encapsulated frame into the underlay lookup.
const L2OutNextEncap uint8 = 2

func l2OutputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		out := &dp.ifs.entries[uint16(m.NextHop)]
		mtu := out.mtu // read from the already-loaded `out` (no second ifs.entries lookup)
		if mtu == 0 {
			mtu = DefaultMTU
		}
		// A GSO super-frame bridged to a chain-incapable member (a VXLAN tunnel,
		// a port without VNET_HDR) is software-segmented, regardless of size (its
		// L4 checksum is still the pseudo-header partial). Placed BEFORE the
		// VXLAN branch: encapVXLAN4 rewrites the head only, so encapsulating a
		// chain would corrupt it; each ≤MTU segment re-enters this node (NextHop
		// is the member ifID) and takes the encap or tag-rewrite individually.
		if m.GSOType != 0 && !(dp.gsoEntryOK(out, m.GSOType) && dp.gsoSegFits(id, m, mtu)) {
			if dp.gsoSegmentTo(id, m, mtu, dp.l2OutputNode) {
				m.Error = ErrGSOSegmented
			}
			nexts[i] = NextDrop
			continue
		}
		if out.vxlanTun != nil { // VXLAN egress: encapsulate, then re-lookup the VTEP
			if dp.encapVXLAN4(m, p.Data(id), out.vxlanTun) {
				nexts[i] = L2OutNextEncap
			} else {
				nexts[i] = NextDrop
			}
			continue
		}
		// egress member MTU: a bridge obeys the outgoing port's MTU. L3Off is the
		// L2 header length, so Length-L3Off is the payload that MTU limits. No
		// ICMP here — bridging has no L3 sender context (drop, like a switch). A GSO
		// super-frame (chain) is exempt: it reached here only for a chain-capable
		// member, which segments (or offloads) it to gso_size on the way out.
		if m.GSOType == 0 && int(m.Length)-int(m.L3Off) > int(mtu) {
			m.Error = ErrMTUExceeded
			nexts[i] = NextDrop
			continue
		}
		if dp.l2Rewrite(id, m, p.Data(id), out) {
			m.OutputIf = out.port
			if out.bond != nil { // bridged to a bond: tx hashes the frame to a member port
				m.OutputIf = uint16(m.NextHop)
			}
			nexts[i] = NextForward
		} else {
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// bridgeResult is the disposition of the ORIGINAL buffer after scalar bridging.
type bridgeResult uint8

const (
	bridgeTx       bridgeResult = iota // original ready to transmit (m.OutputIf set)
	bridgeDrop                         // drop the original (m.Error set)
	bridgeConsumed                     // bridgeOne already disposed of the original
)

// bridgeOne is the scalar-mode L2 pipeline. It returns how the caller should
// dispose of the ORIGINAL buffer: transmit it (m.OutputIf set), drop it, or
// leave it alone because bridgeOne already handled it (a VXLAN egress that was
// encapsulated and recirculated into ip4-lookup, or an all-tunnel flood whose
// original was freed after cloning). Flood clones to normal members are injected
// via the tx node; VXLAN members are encapsulated and injected into ip4-lookup.
func (dp *Dataplane) bridgeOne(id BufferID, m *PacketBuffer, data []byte) bridgeResult {
	fib := dp.l2fib
	bdIdx := dp.ifL2Bd[m.InputIf] - 1
	if data[6]&1 == 0 {
		if !fib.learn(l2Key(bdIdx, macU64(data[6:12])), m.InputIf) {
			dp.L2.LearnFull++
		}
	}
	flood := data[0]&1 == 1
	if !flood {
		out, ok := fib.lookup(l2Key(bdIdx, macU64(data[0:6])))
		if ok {
			if out == m.InputIf {
				dp.L2.Hairpin++
				m.Error = ErrFiltered
				return bridgeDrop
			}
			dp.L2.KnownUnicast++
			// GSO chain to a chain-incapable member: software-segment, parity
			// with l2-output (which also handles the VXLAN-member case; the
			// segments re-enter it via NextHop = the member ifID).
			if m.GSOType != 0 && !dp.gsoPassFits(id, m, out) {
				m.NextHop = uint32(out)
				if dp.gsoSegmentTo(id, m, dp.ifMTU(out), dp.l2OutputNode) {
					dp.Drops[ErrGSOSegmented]++
				} else {
					dp.Drops[m.Error]++
				}
				dp.Pool.FreeChain(id)
				return bridgeConsumed
			}
			if tun := dp.ifs.entries[out].vxlanTun; tun != nil { // VXLAN egress
				if !dp.encapVXLAN4(m, dp.Pool.Data(id), tun) {
					return bridgeDrop // headroom exhausted (m.Error set)
				}
				dp.injectTo(dp.ip4LookupNode, id) // recirculate the outer packet
				return bridgeConsumed
			}
			// egress MTU; a chain never reaches here (the gate above segments it)
			if m.GSOType == 0 && int(m.Length)-int(m.L3Off) > int(dp.ifMTU(out)) {
				m.Error = ErrMTUExceeded
				return bridgeDrop
			}
			e := &dp.ifs.entries[out]
			if !dp.l2Rewrite(id, m, dp.Pool.Data(id), e) {
				return bridgeDrop
			}
			m.OutputIf = e.port
			if e.bond != nil { // bridged to a bond: tx hashes to a member port
				m.OutputIf = out
			}
			return bridgeTx
		}
	}
	dp.L2.Flooded++
	bd := dp.bds[bdIdx]
	payload := int(m.Length) - int(m.L3Off) // L3 bytes; invariant under retagging
	// VXLAN split-horizon: a frame that arrived from the overlay is never re-encapped
	// to another VTEP (only local members get it); otherwise a 3+ VTEP mesh storms.
	fromOverlay := dp.ifs.entries[m.InputIf].vxlanTun != nil
	// Head-end replication to VXLAN tunnel members FIRST, from the pristine frame
	// (before any in-place rewrite for a normal member). Each remote VTEP gets its
	// own encapsulated clone, recirculated through ip4-lookup for underlay routing.
	tunnels := 0
	for _, mem := range bd.members {
		if mem == m.InputIf || fromOverlay {
			continue
		}
		tun := dp.ifs.entries[mem].vxlanTun
		if tun == nil {
			continue
		}
		cid, cok := dp.cloneBuffer(id, m)
		if !cok {
			dp.L2.CloneFail++
			continue
		}
		cm := dp.Pool.Meta(cid)
		if !dp.encapVXLAN4(cm, dp.Pool.Data(cid), tun) {
			dp.Drops[cm.Error]++
			dp.Pool.Free(cid)
			continue
		}
		dp.L2.FloodCopies++
		dp.injectTo(dp.ip4LookupNode, cid)
		tunnels++
	}
	first := true
	ok := false
	for _, mem := range bd.members {
		if mem == m.InputIf {
			continue
		}
		if dp.ifs.entries[mem].vxlanTun != nil {
			continue // handled by the head-end replication pass above
		}
		if first { // original buffer takes the first member
			first = false
			if m.GSOType != 0 && !dp.gsoPassFits(id, m, mem) {
				// A flooded super-frame toward a chain-incapable member: segment
				// it toward that member, exactly as the vector path does when
				// the original reaches l2-output. Without this the head would be
				// transmitted alone (a truncated packet) and its tails leaked.
				// The original is consumed here, so the remaining members get
				// nothing — same lossiness as cloneBuffer refusing chains
				// (l2.go's flood-clone limitation), just reported honestly.
				m.NextHop = uint32(mem)
				if dp.gsoSegmentTo(id, m, dp.ifMTU(mem), dp.l2OutputNode) {
					dp.Drops[ErrGSOSegmented]++
				} else {
					dp.Drops[m.Error]++
				}
				for _, other := range bd.members {
					if other != m.InputIf && other != mem {
						dp.L2.CloneFail++ // a member this frame cannot reach
					}
				}
				dp.Pool.FreeChain(id)
				return bridgeConsumed
			}
			if payload > int(dp.ifMTU(mem)) { // egress member MTU (parity with l2-output)
				m.Error = ErrMTUExceeded
				continue // clones may still reach larger-MTU members
			}
			e := &dp.ifs.entries[mem]
			if ok = dp.l2Rewrite(id, m, dp.Pool.Data(id), e); ok {
				m.OutputIf = e.port
				if e.bond != nil { // flood to a bond: one member port, chosen by tx hash
					m.OutputIf = mem
				}
			}
			continue
		}
		if payload > int(dp.ifMTU(mem)) { // per-member: vector drops the clone at l2-output
			dp.Drops[ErrMTUExceeded]++
			continue
		}
		cid, cok := dp.cloneBuffer(id, m)
		if !cok {
			dp.L2.CloneFail++
			continue
		}
		cm := dp.Pool.Meta(cid)
		e := &dp.ifs.entries[mem]
		if !dp.l2Rewrite(cid, cm, dp.Pool.Data(cid), e) {
			dp.Drops[cm.Error]++
			dp.Pool.Free(cid)
			continue
		}
		cm.OutputIf = e.port
		if e.bond != nil { // flood clone to a bond: one member port, chosen by tx hash
			cm.OutputIf = mem
		}
		dp.L2.FloodCopies++
		dp.injectToTx(cid) // flushed by RunScalar's RunPending
	}
	if first { // no normal member took the original buffer
		if tunnels > 0 { // but it WAS replicated to VXLAN tunnel(s) via clones:
			dp.Pool.Free(id) // the original is now unused — free it here
			return bridgeConsumed
		}
		dp.L2.NoMembers++
		m.Error = ErrNoInterface
		return bridgeDrop
	}
	if ok {
		return bridgeTx
	}
	return bridgeDrop
}
