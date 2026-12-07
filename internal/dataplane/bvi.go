package dataplane

// IRB / BVI: routing in and out of a bridge domain (docs/DESIGN-IRB.md).
//
// A BVI is a port-less logical interface that is a routed L3 interface (its
// own MAC + addresses + FIB binding, answers ARP/ND) whose "wire" is a
// bridge domain rather than a physical port. It bridges the L2 and L3 halves
// of the graph in two directions:
//
//   bridged -> routed: a frame in the domain addressed to the BVI's MAC (or
//     a broadcast/multicast, e.g. ARP for the gateway) is diverted from the
//     L2 path up to ip4-input / ip6-input / arp-input. l2-input recognizes
//     the BVI MAC (installed as a static l2fib entry); l2-flood punts a copy
//     of broadcasts up to the BVI.
//   routed -> bridged: a routed packet whose egress adjacency is the BVI,
//     and any frame the BVI itself sources (ARP request, ARP/ND reply, ICMP
//     echo reply), carries a fully-formed L2 header (dst = host, src = BVI)
//     into bvi-output, which bridges it into the domain: an l2fib lookup on
//     the destination MAC picks the member (l2-output pushes its VLAN tag),
//     or a miss/broadcast floods.
//
// The BVI has ifL2Bd set to its domain (so l2-flood can resolve the domain
// from InputIf when flooding a BVI-sourced frame) but is deliberately NOT in
// BridgeDomain.members, so it is never a plain l2-output egress.

import "encoding/binary"

// AddBVI creates the Bridge Virtual Interface for a bridge domain: a
// port-less logical interface with its own MAC. Configure it afterwards like
// any routed interface (SetInterfaceAddr / BindInterfaceV4Fib / AddConnectedV4).
// Returns the BVI's logical interface id.
//
// A domain that already has its BVI keeps it as it is, MAC included: to change
// the MAC, DetachBVI first.
func (dp *Dataplane) AddBVI(id BdID, mac [6]byte) uint16 {
	idx := dp.BdIndex(id)
	bd := dp.bds[idx]
	if bd.bvi != 0 {
		return bd.bvi - 1 // one BVI per domain; idempotent
	}
	if bd.bviIdle != 0 { // a detached BVI goes back into service, under this MAC
		ifID := bd.bviIdle - 1
		dp.ifs.entries[ifID].mac = mac
		bd.bvi, bd.bviIdle = bd.bviIdle, 0
		dp.hasBVI = true
		dp.l2fib.insertStatic(l2Key(idx, macU64(mac[:])), ifID)
		return ifID
	}
	it := &dp.ifs
	ifID := uint16(len(it.entries))
	it.entries = append(it.entries, ifEntry{mac: mac, bviBd: idx + 1})
	// extend the per-interface parallel arrays, mirroring AddInterface (the
	// BVI has no physical port, so it is not registered in untaggedIf/vlans)
	for int(ifID) >= len(dp.ifV4Fib) {
		dp.ifV4Fib = append(dp.ifV4Fib, 0)
	}
	for int(ifID) >= len(dp.ifV6Fib) {
		dp.ifV6Fib = append(dp.ifV6Fib, 0)
	}
	for int(ifID) >= len(dp.ifL2Bd) {
		dp.ifL2Bd = append(dp.ifL2Bd, 0)
	}
	dp.ensurePerIf(ifID)
	// mark the BVI's domain so l2-flood can resolve it from InputIf when
	// flooding a BVI-sourced frame; the BVI is not added to bd.members.
	dp.ifL2Bd[ifID] = idx + 1
	dp.bds[idx].bvi = ifID + 1
	dp.hasBVI = true
	// the BVI's own MAC resolves to itself in l2-input's destination lookup,
	// so frames addressed to the gateway are diverted to L3.
	dp.l2fib.insertStatic(l2Key(idx, macU64(mac[:])), ifID)
	return ifID
}

// DetachBVI takes a bridge domain's BVI out of the domain, which is then a
// plain switched domain again: a frame to the BVI's MAC is switched like any
// other (flooded, until a host with that MAC is learned), broadcasts are no
// longer punted up, and BVIFor reports no BVI. The caller removes the BVI's
// addresses and routes first, as for any interface that goes away; the logical
// interface id itself stays reserved for the domain's next AddBVI.
func (dp *Dataplane) DetachBVI(id BdID) {
	idx, ok := dp.bdByID[id]
	if !ok {
		return
	}
	bd := dp.bds[idx]
	if bd.bvi == 0 {
		return
	}
	ifID := bd.bvi - 1
	dp.l2fib.delete(l2Key(idx, macU64(dp.ifs.entries[ifID].mac[:])))
	bd.bviIdle, bd.bvi = bd.bvi, 0
	dp.hasBVI = false
	for _, o := range dp.bds {
		if o.bvi != 0 {
			dp.hasBVI = true
			break
		}
	}
}

// BVIMAC returns the MAC of a bridge domain's BVI, if it has one.
func (dp *Dataplane) BVIMAC(id BdID) ([6]byte, bool) {
	ifID, ok := dp.BVIFor(id)
	if !ok {
		return [6]byte{}, false
	}
	return dp.ifs.entries[ifID].mac, true
}

// BVIFor returns the BVI logical interface id of a bridge domain, if it has
// one (config-side helper).
func (dp *Dataplane) BVIFor(id BdID) (uint16, bool) {
	idx, ok := dp.bdByID[id]
	if !ok {
		return 0, false
	}
	if b := dp.bds[idx].bvi; b != 0 {
		return b - 1, true
	}
	return 0, false
}

// bviOutputFn bridges a BVI-sourced frame (dst = host MAC, src = BVI MAC,
// already written by the caller) into the BVI's bridge domain. The BVI id is
// carried in m.OutputIf. A known destination MAC picks the member and goes
// to l2-output (which pushes the member's VLAN tag); a broadcast/multicast
// or unknown MAC floods into the domain.
func bviOutputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		bviID := m.OutputIf
		bdIdx := dp.ifs.entries[bviID].bviBd - 1
		buf := p.Data(id)
		off := int(m.DataOff)
		// egress ACL on the BVI: routed-into-the-domain traffic bypasses the
		// acl-output node, so the BVI applies its own egress filter here.
		if dp.acl != nil && !dp.aclEgressAllow(bviID, m, p.Bytes(id, m)) {
			m.Error = ErrACLDeny
			nexts[i] = L2NextDrop
			continue
		}
		if dp.capturing { // capture the frame the BVI routes into the domain (TX on the BVI)
			dp.captureBviOut(bviID, p.Bytes(id, m))
		}
		dp.L2.BviInject++
		if buf[off]&1 == 0 { // unicast: try the MAC table
			if out, ok := dp.l2fib.lookup(l2Key(bdIdx, macU64(buf[off:off+6]))); ok {
				m.NextHop = uint32(out)
				nexts[i] = L2NextOutput // -> l2-output
				continue
			}
		}
		// broadcast/multicast or unknown host: flood into the domain.
		// InputIf = the BVI so l2-flood resolves the domain from ifL2Bd, and
		// so its punt-up guard suppresses re-punting to the BVI.
		m.InputIf = bviID
		nexts[i] = L2NextFlood
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// bviReclassify decides where a frame addressed to a BVI (unicast to its MAC,
// or a punted broadcast) enters the L3 side, from the inner EtherType that
// sits immediately before L3Off. Returns the l2-input arc and, for the flood
// punt, the node id.
func bviL3Arc(dp *Dataplane, m *PacketBuffer, data []byte) (uint8, NodeID, bool) {
	et := binary.BigEndian.Uint16(data[int(m.L3Off)-2 : int(m.L3Off)])
	switch et {
	case EtherTypeIPv4:
		return L2NextIP4, dp.ip4InputNode, true
	case EtherTypeIPv6:
		return L2NextIP6, dp.ip6InputNode, true
	case etherTypeARP:
		return L2NextArp, dp.arpInputNode, true
	default:
		return L2NextDrop, 0, false
	}
}

// injectTo dispatches one locally generated buffer to a node.
func (dp *Dataplane) injectTo(to NodeID, id BufferID) {
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(to, f)
}
