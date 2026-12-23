package dataplane

import "encoding/binary"

// VXLAN — Foundation B3 of docs/DESIGN-FORWARDING-OBJECTS.md, the first product
// tunnel. VXLAN is L2-over-L3: it carries an inner Ethernet frame across an IP
// underlay, so it plugs into the L2/bridge-domain datapath (not an L3 route).
//
// A VXLAN tunnel is a per-(VNI, remote-VTEP) LOGICAL INTERFACE that is a member
// of a bridge domain. This is the key simplification: a multi-site overlay is
// just several tunnel members in one BD, so MAC learning, known-unicast
// forwarding, and BUM flooding all fall out of the EXISTING l2fib + flood
// machinery — a MAC learned from a decapsulated frame is learned "behind" that
// tunnel, and flooding replicates to every tunnel member (head-end replication).
//
//   egress (BD -> VXLAN): l2-output sees the output interface is a VXLAN tunnel,
//     prepends [outer-IP | UDP:4789 | VXLAN(VNI)] around the whole inner frame
//     (the B2 midchain shape), and re-injects into ip4-lookup on the remote VTEP
//     — the underlay resolves it, adds the outer L2, and sends it.
//   ingress (VXLAN -> BD): a UDP:4789 packet addressed to us is diverted at
//     ip4-local to vxlan-input, which maps (VNI, outer-src) -> the tunnel, strips
//     the outer headers, and re-injects the inner frame into l2-input with
//     InputIf = the tunnel (so its source MAC is learned behind it).
//
// wire: [ underlay-L2 | outer-IP | UDP | VXLAN(8) | inner-Eth-frame ]

const (
	vxlanPort    = 4789
	vxlanHdrLen  = 8                               // flags(1)+rsvd(3)+VNI(3)+rsvd(1)
	vxlanOverIP  = IPv4HeaderLen + 8 + vxlanHdrLen // 20 + UDP 8 + VXLAN 8 = 36
	vxlanUDPFlag = 0x08                            // VXLAN header flags: I bit (VNI valid)
)

// vxlanTunnel is one (VNI, remote-VTEP) overlay endpoint, a bridge-domain member.
type vxlanTunnel struct {
	ifID       uint16 // logical interface id (BD member)
	localVTEP  uint32
	remoteVTEP uint32
	vni        uint32
	encap      []byte // pre-built [outer-IP | UDP | VXLAN] template (per-packet: lengths + csum)
	// ipCsumBase is the ones-complement sum of the CONSTANT outer-IP header words
	// (everything but the total-length field, which is 0 in the template). Per
	// packet the checksum is base + total-length, folded — no full-header sum.
	ipCsumBase uint32
}

func vxlanDecapKey(vni, remoteVTEP uint32) uint64 {
	return uint64(vni)<<32 | uint64(remoteVTEP)
}

// buildVXLANEncap forms the 36-byte constant encap template. Per-packet the outer
// IP total length + checksum and the UDP length are patched; VNI is constant.
func buildVXLANEncap(localVTEP, remoteVTEP, vni uint32) []byte {
	b := make([]byte, vxlanOverIP)
	// outer IPv4
	b[0] = 0x45
	b[8] = 64 // TTL
	b[9] = 17 // UDP
	binary.BigEndian.PutUint32(b[12:16], localVTEP)
	binary.BigEndian.PutUint32(b[16:20], remoteVTEP)
	// UDP (offset 20): dst 4789; the src port is overwritten per packet with
	// inner-flow entropy (vxlanSrcPort) — the template value is just a default.
	// length + checksum are patched/zero per packet.
	binary.BigEndian.PutUint16(b[20:22], vxlanPort)
	binary.BigEndian.PutUint16(b[22:24], vxlanPort)
	// VXLAN (offset 28): flags, then 24-bit VNI at bytes 4..6.
	b[28] = vxlanUDPFlag
	b[32] = byte(vni >> 16)
	b[33] = byte(vni >> 8)
	b[34] = byte(vni)
	return b
}

// AddVXLANTunnel allocates a VXLAN tunnel logical interface, binds it into bridge
// domain bd, registers its encap + decap, and returns its interface id. localVTEP
// must be a local address (so decap packets reach ip4-local). The underlay route
// to remoteVTEP must be programmed separately. For B3 validation (no config
// wiring yet).
func (dp *Dataplane) AddVXLANTunnel(bd BdID, localVTEP, remoteVTEP, vni uint32) uint16 {
	it := &dp.ifs
	// Reuse a torn-down tunnel's id before minting a new one: see
	// vxlanFreeIfIDs. A reused slot is a tombstone -- its old tunnel is
	// unregistered and its L2FIB entries purged by RemoveVXLANTunnel -- so
	// nothing points at it when it comes back.
	reuse := false
	var ifID uint16
	if n := len(dp.vxlanFreeIfIDs); n > 0 {
		ifID = dp.vxlanFreeIfIDs[n-1]
		dp.vxlanFreeIfIDs = dp.vxlanFreeIfIDs[:n-1]
		reuse = true
	} else {
		// The id space is finite and this allocator is driven by PEERS: the
		// fabric decides how many VTEPs to advertise. Minting past the uint16
		// ceiling would wrap to id 0 and give a tunnel the first physical
		// port's interface. Refuse instead; the caller gets no tunnel, which
		// is a missing overlay path rather than a corrupted local one.
		if len(it.entries) >= maxLogicalIfs {
			return InvalidIfID
		}
		ifID = uint16(len(it.entries))
	}
	enc := buildVXLANEncap(localVTEP, remoteVTEP, vni)
	var csumBase uint32
	for i := 0; i < IPv4HeaderLen; i += 2 { // template has total-length=0 and csum=0
		csumBase += uint32(binary.BigEndian.Uint16(enc[i : i+2]))
	}
	tun := &vxlanTunnel{ifID: ifID, localVTEP: localVTEP, remoteVTEP: remoteVTEP, vni: vni,
		encap: enc, ipCsumBase: csumBase}
	if reuse {
		it.entries[ifID] = ifEntry{port: 0xffff, vxlanTun: tun}
		// A recycled slot must not inherit the previous tunnel's counters --
		// the same reset the ephemeral-port allocator does, for the same
		// reason. Done here rather than after ensurePerIf below because that
		// only GROWS the slices; for a reused id they are already long enough
		// and it does nothing at all.
		dp.resetIfSlot(ifID)
	} else {
		it.entries = append(it.entries, ifEntry{port: 0xffff, vxlanTun: tun}) // portless member
	}
	// grow the per-interface arrays (mirrors AddInterface, minus the port maps).
	dp.V4FibIndex(0)
	dp.V6FibIndex(0)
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
	if dp.vxlanDecap == nil {
		dp.vxlanDecap = map[uint64]*vxlanTunnel{}
	}
	dp.vxlanDecap[vxlanDecapKey(vni, remoteVTEP)] = tun
	dp.SetInterfaceL2Bridge(ifID, bd)
	if owner, ok := dp.OwnerOfAddr4(localVTEP); ok {
		dp.ifV4Fib[ifID] = dp.ifV4Fib[owner]
	} else {
		dp.ifV4Fib[ifID] = 0 // a reused slot must not keep the last tunnel's table
	}
	return ifID
}

// rebindVXLANUnderlays keeps every tunnel interface in the routing table of
// the interface that owns its local VTEP address. That is the table the
// encapsulated packet is looked up in (encapVXLAN4 names the tunnel as the
// packet's input interface), and the one the remote VTEP's packets arrive in.
// Called when an address or a table binding changes; a no-op without tunnels.
func (dp *Dataplane) rebindVXLANUnderlays() {
	if len(dp.vxlanDecap) == 0 {
		return
	}
	table := map[uint32]uint16{} // by local VTEP: there is usually one
	for _, tun := range dp.vxlanDecap {
		idx, seen := table[tun.localVTEP]
		if !seen {
			if owner, ok := dp.OwnerOfAddr4(tun.localVTEP); ok {
				idx = dp.ifV4Fib[owner]
			}
			table[tun.localVTEP] = idx
		}
		dp.ifV4Fib[tun.ifID] = idx
	}
}

// VXLAN outer UDP source-port entropy range: the IANA Dynamic/Private range
// 49152-65535 (RFC 6335), which RFC 7348 §5 recommends deriving from a hash of
// the inner headers. 16384 ports (14 bits) — ample fan-out for underlay ECMP.
const (
	vxlanSrcPortBase = 0xc000 // 49152
	vxlanSrcPortMask = 0x3fff // 16383 -> ports 49152..65535
)

// etherTypeQinQ is the 802.1ad service-VLAN TPID (outer tag of a double-tagged
// frame). The inner customer tag uses EtherTypeVlan (0x8100).
const etherTypeQinQ = 0x88a8

// innerL3Off walks an inner Ethernet frame at off, skipping up to two 802.1Q/
// 802.1ad tags (QinQ), and returns the offset of the L3 header and the L3
// ethertype. A VXLAN inner frame may carry a tenant VLAN tag that is opaque to
// bridging (the VNI, not the tag, selects the domain) — but the source-port
// hash and MTU/BVI accounting must still see past it. Bounds-safe: stops at the
// frame or buffer end and returns whatever it reached.
func innerL3Off(buf []byte, off, length int) (l3 int, ethType uint16) {
	end := off + length
	if end > len(buf) {
		end = len(buf)
	}
	l3 = off + EthHeaderLen
	if off+EthHeaderLen > end {
		return l3, 0
	}
	ethType = binary.BigEndian.Uint16(buf[off+12 : off+14])
	for tags := 0; (ethType == EtherTypeVlan || ethType == etherTypeQinQ) && tags < 2; tags++ {
		if l3+VlanTagLen > end {
			return l3, ethType
		}
		ethType = binary.BigEndian.Uint16(buf[l3+2 : l3+4]) // ethertype after the tag
		l3 += VlanTagLen
	}
	return l3, ethType
}

// vxlanSrcPort derives a STABLE outer UDP source port from the inner frame, so
// every packet of one inner flow takes the same underlay ECMP path (in-order),
// while distinct flows spread. It reuses the dataplane flow hash (a pure
// function of packet bytes, so identical across worker replicas — the
// determinism requirement is met for free). Behavior by inner frame:
//   - IPv4/IPv6 TCP/UDP (incl. behind a tenant VLAN tag): 5-tuple hash.
//   - fragments / ICMP / other L4: L3 3-tuple hash — every fragment of a
//     datagram pins to ONE port (reuses flowHash4/6's fragment-safe rule).
//   - non-IP (ARP, etc.) or a runt frame: inner src+dst MAC hash — still stable.
//
// The result is confined to the ephemeral range; the VXLAN dst port is untouched.
func vxlanSrcPort(buf []byte, innerStart, innerLen int) uint16 {
	var h uint32
	if innerLen >= EthHeaderLen {
		// Fast path: read the inner ethertype once. The common case is an
		// untagged IPv4/IPv6 frame — go straight to the flow hash. Only a VLAN
		// tag takes the slower innerL3Off walk.
		et := binary.BigEndian.Uint16(buf[innerStart+12 : innerStart+14])
		l3 := innerStart + EthHeaderLen
		if et == EtherTypeVlan || et == etherTypeQinQ {
			l3, et = innerL3Off(buf, innerStart, innerLen)
		}
		switch et {
		case EtherTypeIPv4:
			h = flowHash4(buf, l3)
		case EtherTypeIPv6:
			h = flowHash6(buf, l3)
		default: // non-IP: stable on the inner MAC pair
			h = mixFlow(
				binary.BigEndian.Uint32(buf[innerStart:innerStart+4]),
				binary.BigEndian.Uint32(buf[innerStart+4:innerStart+8]),
				binary.BigEndian.Uint32(buf[innerStart+8:innerStart+12]))
		}
	}
	return vxlanSrcPortBase | uint16(h&vxlanSrcPortMask)
}

// encapVXLAN4 prepends the tunnel's VXLAN encap around the whole inner frame and
// prepares the packet for underlay re-lookup on the remote VTEP. Same headroom
// bound as the midchain engine; the inner frame is opaque (no inner TTL touched,
// unlike IP-in-IP). Returns false (m.Error set) on exhausted headroom.
func (dp *Dataplane) encapVXLAN4(m *PacketBuffer, buf []byte, tun *vxlanTunnel) bool {
	start := int(m.DataOff) // start of the inner Ethernet frame
	innerLen := int(m.Length)
	enc := tun.encap
	encLen := len(enc)
	newOff := start - encLen
	if newOff < encapReserve { // room for the encap + the underlay L2 to come
		m.Error = ErrEncapNoRoom
		return false
	}
	copy(buf[newOff:start], enc)
	// outer UDP source port: inner-flow entropy for underlay ECMP (dst stays
	// 4789). Does not touch the outer IP checksum (which covers only the IP
	// header) nor the UDP checksum (0, per RFC 7348 §5 for VXLAN over IPv4).
	binary.BigEndian.PutUint16(buf[newOff+20:newOff+22], vxlanSrcPort(buf, start, innerLen))
	// outer IP total length + INCREMENTAL checksum: only the length field varies,
	// so fold base + total-length instead of re-summing the whole header.
	total := uint16(encLen + innerLen)
	binary.BigEndian.PutUint16(buf[newOff+2:newOff+4], total)
	csum := tun.ipCsumBase + uint32(total)
	csum = (csum & 0xffff) + (csum >> 16)
	csum = (csum & 0xffff) + (csum >> 16)
	binary.BigEndian.PutUint16(buf[newOff+10:newOff+12], ^uint16(csum))
	// UDP length = UDP header(8) + VXLAN(8) + inner frame; checksum left 0 (allowed).
	binary.BigEndian.PutUint16(buf[newOff+24:newOff+26], uint16(8+vxlanHdrLen+innerLen))

	m.Length = uint16(innerLen + encLen)
	m.DataOff = uint16(newOff)
	m.L3Off = 0         // outer IP sits at DataOff
	m.NextHop = 0       // re-resolved by the underlay lookup
	m.OutputIf = 0xffff // set by the underlay adjacency
	// The underlay lookup selects its table by the input interface. Left as
	// it was, that is wherever the inner frame came from: the routed ingress
	// port, the gateway, a member port. The tunnel interface is bound to the
	// local VTEP's table (rebindVXLANUnderlays), as a GRE tunnel is to its own
	// (encapRelookupIf).
	m.InputIf = tun.ifID
	dp.unsteerOuter(m)
	return true
}

// isVXLANArrival reports whether a packet addressed to us is a VXLAN arrival that
// vxlan-input should decapsulate: UDP to port 4789 for a registered (VNI, src)
// tunnel. Checked only for local-delivered packets (ip4-local), off the fast path.
func (dp *Dataplane) isVXLANArrival(m *PacketBuffer, data []byte) bool {
	if dp.vxlanDecap == nil {
		return false
	}
	if m.isSuperFrame() {
		return false
	}
	l3 := int(m.L3Off)
	if len(data) < l3+vxlanOverIP+EthHeaderLen { // outer + inner Eth must be present
		return false
	}
	if data[l3+9] != 17 || data[l3] != 0x45 { // outer proto UDP, no outer options: vxlan-input strips a fixed-length outer header
		return false
	}
	udp := l3 + IPv4HeaderLen
	if binary.BigEndian.Uint16(data[udp+2:udp+4]) != vxlanPort { // dst port 4789
		return false
	}
	vx := udp + 8
	vni := uint32(data[vx+4])<<16 | uint32(data[vx+5])<<8 | uint32(data[vx+6])
	src := binary.BigEndian.Uint32(data[l3+12 : l3+16])
	_, ok := dp.vxlanDecap[vxlanDecapKey(vni, src)]
	return ok
}

// vxlanInputFn decapsulates a VXLAN arrival and re-injects the inner Ethernet
// frame into l2-input with InputIf = the tunnel, so it bridges into the domain
// and its source MAC is learned behind the tunnel. Reached from ip4-local.
func vxlanInputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		if len(data) < l3+vxlanOverIP+EthHeaderLen {
			m.Error = ErrBadLength
			nexts[i] = NextDrop
			continue
		}
		src := binary.BigEndian.Uint32(data[l3+12 : l3+16])
		vx := l3 + IPv4HeaderLen + 8
		vni := uint32(data[vx+4])<<16 | uint32(data[vx+5])<<8 | uint32(data[vx+6])
		tun := dp.vxlanDecap[vxlanDecapKey(vni, src)]
		if tun == nil { // unknown VNI/VTEP: drop
			m.Error = ErrNoInterface
			nexts[i] = NextDrop
			continue
		}
		// strip the outer headers: the inner Ethernet frame starts l3+36 in.
		strip := uint16(l3 + vxlanOverIP)
		m.DataOff += strip
		m.Length -= strip
		m.InputIf = tun.ifID // BD member: learning attributes MACs to the tunnel
		// L3Off stays at the L2 header: a tenant VLAN tag is OPAQUE payload carried
		// transparently (RFC 7348 — the VNI, not the inner tag, selects the domain).
		// Advancing past the tag here would make l2Rewrite treat it as a port tag
		// and strip it on egress to an untagged member. (The source-port hash sees
		// past the tag on its own; a BVI punt of a tagged tenant frame is not a
		// supported combination.)
		m.L3Off = EthHeaderLen
		nexts[i] = 0 // -> l2-input
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// RemoveVXLANTunnel tears down the (vni, remoteVTEP) tunnel: unregisters decap,
// removes it from its bridge domain, purges l2fib stations learned behind it
// (so they re-learn instead of blackholing), and tombstones the interface.
// No-op if the tunnel doesn't exist.
func (dp *Dataplane) RemoveVXLANTunnel(vni, remoteVTEP uint32) {
	tun := dp.vxlanDecap[vxlanDecapKey(vni, remoteVTEP)]
	if tun == nil {
		return
	}
	delete(dp.vxlanDecap, vxlanDecapKey(vni, remoteVTEP))
	dp.SetInterfaceL3(tun.ifID) // remove from bd.members (portless-safe)
	dp.l2fib.purgeByInterface(tun.ifID)
	dp.ifs.entries[tun.ifID] = ifEntry{port: 0xffff} // tombstone
	// The id returns to the pool. Everything that referred to it is gone by
	// now: the decap registration above, the domain membership, and every
	// L2FIB station behind it.
	dp.vxlanFreeIfIDs = append(dp.vxlanFreeIfIDs, tun.ifID)
}

// LookupVXLANTunnel returns the (vni, remoteVTEP) tunnel's interface id, which
// is what an L2FIB entry pointing at that remote has to name.
func (dp *Dataplane) LookupVXLANTunnel(vni, remoteVTEP uint32) (uint16, bool) {
	tun := dp.vxlanDecap[vxlanDecapKey(vni, remoteVTEP)]
	if tun == nil {
		return 0, false
	}
	return tun.ifID, true
}

// NumVXLANTunnels returns the count of registered VXLAN tunnels (diagnostic).
func (dp *Dataplane) NumVXLANTunnels() int { return len(dp.vxlanDecap) }
