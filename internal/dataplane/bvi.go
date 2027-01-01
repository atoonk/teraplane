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
//   routed -> bridged: a routed packet whose egress adjacency is the BVI
//     carries a fully-formed L2 header (dst = host, src = BVI) into
//     bvi-output, which applies the BVI's egress filter and bridges it into
//     the domain: an l2fib lookup on the destination MAC picks the member
//     (l2-output pushes its VLAN tag), or a miss/broadcast floods. A frame
//     the BVI itself sources (ARP request, ARP/ND reply, ICMP echo reply)
//     takes bvi-local-output: the same, without the filter.
//
// The BVI has ifL2Bd set to its domain (so l2-flood can resolve the domain
// from InputIf when flooding a BVI-sourced frame) but is deliberately NOT in
// BridgeDomain.members, so it is never a plain l2-output egress.

import (
	"encoding/binary"
	"math/bits"
)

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
		dp.ownInsert(l2Key(idx, macU64(mac[:])), ifID)
		dp.vrrpBridgeMACs(ifID, dp.ifs.entries[ifID].vrrp, true)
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
	dp.ownInsert(l2Key(idx, macU64(mac[:])), ifID)
	return ifID
}

// ownInsert puts one of the router's own MACs in the MAC table. With no room
// for it the frames to that MAC are flooded, not routed, until there is:
// restoreOwn puts it in then.
func (dp *Dataplane) ownInsert(key uint64, ifID uint16) {
	if !dp.l2fib.insertOwn(key, ifID) {
		dp.L2.OwnFull++
		dp.ownMissing = true
	}
}

// restoreOwn installs the own MACs that found no room when they were added:
// every gateway's, and the virtual router MACs of its Active groups. Called
// where room appears (a gateway or a virtual MAC leaves, stations age out).
// One commit that binds a gateway before it unbinds another can find the
// reserve full for a moment, and nothing else would come back for the entry.
func (dp *Dataplane) restoreOwn() {
	if !dp.ownMissing {
		return
	}
	dp.ownMissing = false
	for idx, bd := range dp.bds {
		if bd.bvi == 0 {
			continue
		}
		ifID := bd.bvi - 1
		e := &dp.ifs.entries[ifID]
		if !dp.l2fib.insertOwn(l2Key(uint16(idx), macU64(e.mac[:])), ifID) {
			dp.ownMissing = true
		}
		if e.vrrp == nil {
			continue
		}
		for fam := 0; fam < 2; fam++ {
			for w, set := range e.vrrp.active[fam] {
				for ; set != 0; set &= set - 1 {
					mac := vrrpMAC(fam == 1, uint8(w<<6+bits.TrailingZeros64(set)))
					if !dp.l2fib.insertOwn(l2Key(uint16(idx), macU64(mac[:])), ifID) {
						dp.ownMissing = true
					}
				}
			}
		}
	}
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
	dp.vrrpBridgeMACs(ifID, dp.ifs.entries[ifID].vrrp, false)
	dp.l2fib.delete(l2Key(idx, macU64(dp.ifs.entries[ifID].mac[:])))
	dp.SetInterfaceTCPMSS(ifID, 0) // the unit's clamp goes with the gateway; the next AddBVI's unit sets its own
	bd.bviIdle, bd.bvi = bd.bvi, 0
	dp.hasBVI = false
	for _, o := range dp.bds {
		if o.bvi != 0 {
			dp.hasBVI = true
			break
		}
	}
	dp.restoreOwn()
}

// BridgePorts lists the members of a bridge domain that are local ports:
// interfaces, VLANs and bonds, not its tunnels.
func (dp *Dataplane) BridgePorts(id BdID) []uint16 {
	idx, ok := dp.bdByID[id]
	if !ok {
		return nil
	}
	var out []uint16
	for _, m := range dp.bds[idx].members {
		if e := &dp.ifs.entries[m]; e.bond != nil || e.port != 0xffff {
			out = append(out, m)
		}
	}
	return out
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

// bviOutputFn bridges a packet routed out of a BVI (dst = host MAC, src = BVI
// MAC, already written by the caller) into the BVI's bridge domain. The BVI
// id is carried in m.OutputIf. A known destination MAC picks the member and
// goes to l2-output (which pushes the member's VLAN tag); a broadcast/multicast
// or unknown MAC floods into the domain.
func bviOutputFn(dp *Dataplane, n *Node, in *Frame) { bviOutput(dp, n, in, true) }

// bviLocalOutputFn is the same for a frame the router itself sends from the
// BVI: its ARP, its neighbor discovery, its ICMP. The egress filter of the
// BVI is for what is routed into the domain and is not applied to these, as
// on a routed port, where they go straight to tx. A filter that ends in a
// deny would otherwise take the gateway's neighbor advertisements, and with
// them IPv6 for every host behind it.
func bviLocalOutputFn(dp *Dataplane, n *Node, in *Frame) { bviOutput(dp, n, in, false) }

func bviOutput(dp *Dataplane, n *Node, in *Frame, filter bool) {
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
		if filter && dp.acl != nil && !dp.aclEgressAllow(id, bviID, m, p.Bytes(id, m)) {
			m.Error = ErrACLDeny
			nexts[i] = L2NextDrop
			continue
		}
		nexts[i] = dp.bviBridge(m, bviID, bdIdx, buf[off:off+6], p.Bytes(id, m))
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// bviBridge sends one frame a BVI sources into its bridge domain: to the
// member its destination was learned on (l2-output), or to all of them
// (l2-flood). Returns the arc: the same from bvi-output and from the frames
// the control plane sends raw (TxRaw).
func (dp *Dataplane) bviBridge(m *PacketBuffer, bviID, bdIdx uint16, dst, frame []byte) uint8 {
	if dp.capturing { // capture the frame the BVI routes into the domain (TX on the BVI)
		dp.captureBviOut(bviID, frame)
	}
	dp.L2.BviInject++
	if dst[0]&1 == 0 { // unicast: try the MAC table
		if out, ok := dp.l2fib.lookup(l2Key(bdIdx, macU64(dst))); ok {
			if dp.ifs.entries[out].bviBd != 0 {
				// The destination MAC is the gateway's own, or a virtual
				// router's it is Active for: a neighbor entry said that a
				// host is at the gateway's MAC (a forged ARP or neighbor
				// advertisement does that). A BVI is no member to send out
				// of: l2-output would read its port field, which names none,
				// and the packet would leave port 0 untagged.
				m.Error = ErrL2ToSelf
				return L2NextDrop
			}
			return dp.l2Hit(m, out)
		}
		m.InputIf = bviID
		return dp.l2Miss(m)
	}
	// broadcast/multicast: flood into the domain.
	// InputIf = the BVI so l2-flood resolves the domain from ifL2Bd, and
	// so its punt-up guard suppresses re-punting to the BVI.
	m.InputIf = bviID
	m.NextHop = 0 // to all: see l2FloodFn
	return L2NextFlood
}

// bviL3Arc decides where a frame addressed to a BVI (unicast to its MAC,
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

// bviVRRP runs VRRP's receive hook (vrrpRx) on a frame the bridge hands up
// to its BVI, as ethernet-input does on a routed port: an advertisement goes
// to VRRP, and a frame for a virtual router MAC this router is not Active for
// stops here. m.InputIf is the BVI already.
func (dp *Dataplane) bviVRRP(m *PacketBuffer, data []byte) ErrorCode {
	if !dp.hasVRRP || dp.ifs.entries[m.InputIf].vrrp == nil {
		return ErrNone
	}
	next := uint8(EthNextArp) // anything but IP: only the virtual MAC check applies
	switch binary.BigEndian.Uint16(data[int(m.L3Off)-2 : int(m.L3Off)]) {
	case EtherTypeIPv4:
		next = EthNextIP4
	case EtherTypeIPv6:
		next = EthNextIP6
	}
	return dp.vrrpRx(m, data, next)
}

// bviDHCP runs the DHCP client's receive hook (dhcpRx) on a frame the bridge
// hands up to its BVI, as ethernet-input does on a routed port. m.InputIf is
// the BVI already.
func (dp *Dataplane) bviDHCP(m *PacketBuffer, data []byte) ErrorCode {
	if !dp.hasDHCP || binary.BigEndian.Uint16(data[int(m.L3Off)-2:int(m.L3Off)]) != EtherTypeIPv4 {
		return ErrNone
	}
	return dp.dhcpRx(m, data, EthNextIP4)
}

// bviHook offers a frame handed up to the BVI to VRRP, then to DHCP.
func (dp *Dataplane) bviHook(m *PacketBuffer, data []byte) ErrorCode {
	if e := dp.bviVRRP(m, data); e != ErrNone {
		return e
	}
	return dp.bviDHCP(m, data)
}

// injectTo dispatches one locally generated buffer to a node.
func (dp *Dataplane) injectTo(to NodeID, id BufferID) {
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(to, f)
}
