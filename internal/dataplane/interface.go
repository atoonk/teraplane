package dataplane

import (
	"slices"

	"github.com/atoonk/teraplane/internal/wire"
)

// Logical interfaces: L3 configuration and packet accounting attach to a
// *logical* interface, which is either a physical port itself (untagged
// traffic) or an 802.1Q subinterface of one. ethernet-input maps (physical
// port, VLAN id) -> logical interface and rewrites PacketBuffer.InputIf during
// subinterface demux. I/O backends never look at VLAN tags; they just say which
// physical port a frame arrived on.
//
// Lookup is one load from a dense per-port [4096]uint16 table (0 = no
// subinterface). 8 KB per physical port buys a branch-free hot path. A unit
// behind two tags is looked up one level down, in serviceTables: by the service
// tag, then by the customer tag, only for a frame whose outer tag is 0x88a8 or
// one no unit of the port's own took.

// vlanTable maps VID (1..4094) to logical interface id + 1 (0 = none).
type vlanTable [4096]uint16

// ifEntry describes one logical interface.
type ifEntry struct {
	port   uint16    // physical port
	vlan   wire.VLAN // 0 = untagged main interface
	addrs  []uint32  // interface IPv4 addresses; ARP answers for each
	addrs6 []IP6     // interface IPv6 addresses; ND answers for each
	// ll6 is the link-local address the dataplane derived from the interface's
	// MAC (SetInterfaceLinkLocal6); zero = none. It is also in addrs6, so ND,
	// local delivery and the teardown drains treat it like any other address.
	ll6 IP6
	// mac is the interface's own MAC. Zero means "use the physical port's
	// MAC" (every physical/subinterface); a BVI (docs/DESIGN-IRB.md) has no
	// port, so it carries its own MAC here.
	mac [6]byte
	// bviBd is bridge-domain index + 1 when this logical interface is the
	// BVI (router port) of a bridge domain; 0 = not a BVI. A BVI is a routed
	// L3 interface whose egress is the domain, not a physical port.
	bviBd uint16
	// mtu is the interface's L3 MTU in bytes. 0 means the default (see ifMTU);
	// the egress check drops packets larger than this (ICMP Frag Needed /
	// Packet Too Big for routed traffic).
	mtu uint16
	// mtuDefault is what an unset mtu means here (SetInterfaceMTU(id, 0)):
	// 0 for DefaultMTU, a tunnel's inner MTU otherwise.
	mtuDefault uint16
	// tcpMSS caps the MSS of TCP SYNs routed in or out of this interface
	// (tcpmss.go): 0 = off, TCPMSSFromMTU = derived from mtu.
	tcpMSS uint16
	// vxlanTun is non-nil when this logical interface is a VXLAN tunnel (B3):
	// l2-output encapsulates to its remote VTEP instead of sending to a port.
	vxlanTun *vxlanTunnel
	// greTun is non-nil when this logical interface is a GRE tunnel (docs/
	// DESIGN-GRE.md): a routed L3 midchain tunnel. Egress is via the tunnel's
	// midchain adjacency (routes point at it), not this ifEntry.
	greTun *greTunnel
	// loopPeer is peerPort+1 when this logical interface is a LOOPBACK
	// (docs/DESIGN-LOOPBACK.md): a virtual interface pair modelling a cable.
	// A frame transmitted here is re-injected at ethernet-input as if received
	// on the peer's port, so it takes a full ingress path (a real hop). 0 = not
	// a loopback.
	loopPeer uint16
	// bond is non-nil when this logical interface is a link bundle (docs/
	// DESIGN-BOND.md): a virtual routed interface with its own MAC whose egress
	// is load-balanced by 5-tuple hash across the member physical ports. Ingress
	// on any member classifies as this interface (untaggedIf points here).
	bond *bondState
	// userTun marks a userspace tunnel-terminator interface (AddTunnelInterface:
	// WireGuard/Tailscale). Like a loopback it has port == ifID, which aliases
	// into the physical-port index space — without this marker a tunnel whose
	// ifID collides with a GSO-capable port index would wrongly pass gsoEntryOK
	// and ship a buffer chain to a sink that copies head-only.
	userTun bool
	// down marks the interface administratively down (drop on ingress/egress).
	down bool
	// lcp marks the interface as mirrored to a Linux TAP (Linux Control Plane):
	// its control-plane traffic (ARP/ND, packets for the router) is punted to the
	// puntSink (the paired TAP) instead of being answered in the dataplane, so an
	// unmodified Linux routing daemon owns it. Transit forwarding is unaffected.
	lcp bool
	// vrrp is non-nil when the interface has VRRP virtual routers (vrrp.go).
	vrrp *vrrpIf
	// dhcp marks an interface that runs a DHCP client (dhcp.go), and dhcpMAC
	// is the hardware address its replies carry.
	dhcp    bool
	dhcpMAC [6]byte
	// bfd marks an interface that runs BFD (bfd.go).
	bfd bool
}

// DefaultMTU is the L3 MTU assumed for an interface with no explicit mtu set.
const DefaultMTU = 1500

// SetInterfaceMTU sets a logical interface's L3 MTU. 0 restores the
// interface's default: DefaultMTU, or what a tunnel carries (DefaultMTU less
// its encapsulation; the GRE constructors set it, SetInterfaceDefaultMTU does
// for wireguard and tailscale). Boot,
// a live change and the undo of a failed commit all come through here, so an
// mtu taken out of the config, or put back by a revert, lands on the same
// value a boot of that config gives.
func (dp *Dataplane) SetInterfaceMTU(ifID uint16, mtu uint16) {
	if int(ifID) < len(dp.ifs.entries) {
		e := &dp.ifs.entries[ifID]
		if mtu == 0 {
			mtu = e.mtuDefault
		}
		e.mtu = mtu
	}
}

// SetInterfaceDefaultMTU says what an unset mtu means on this interface (a
// tunnel's inner MTU), and applies it if no mtu is set.
func (dp *Dataplane) SetInterfaceDefaultMTU(ifID uint16, mtu uint16) {
	if int(ifID) < len(dp.ifs.entries) {
		e := &dp.ifs.entries[ifID]
		if e.mtu == 0 || e.mtu == e.mtuDefault {
			e.mtu = mtu
		}
		e.mtuDefault = mtu
	}
}

// GSO super-frame types as the egress sites and the runner name them, and
// the per-type capability bits a port carries (GSOCap* = 1 << GSOType*).
const (
	GSOTypeTCPv4 uint8 = gsoTypeTCPv4
	GSOTypeTCPv6 uint8 = gsoTypeTCPv6
	GSOTypeUDPL4 uint8 = gsoTypeUDPL4
	GSOCapTCPv4  uint8 = 1 << gsoTypeTCPv4
	GSOCapTCPv6  uint8 = 1 << gsoTypeTCPv6
	GSOCapUDPL4  uint8 = 1 << gsoTypeUDPL4
	GSOCapAll          = GSOCapTCPv4 | GSOCapTCPv6 | GSOCapUDPL4
)

// SetPortGSOCapable marks a physical port as able to transmit any GSO
// super-frame chain intact (vhost-user with passthrough), or none.
func (dp *Dataplane) SetPortGSOCapable(port uint16, capable bool) {
	if capable {
		dp.SetPortGSOTypes(port, GSOCapAll)
	} else {
		dp.SetPortGSOTypes(port, 0)
	}
}

// SetPortGSOTypes marks which super-frame types a physical port transmits
// intact, as a GSOCap* mask. The egress sites consult it: a super-frame of
// a type the port does not carry is software-segmented into MTU-sized
// packets (gso.go) rather than truncated -- PMTUD is not a substitute,
// because the sender's MSS already fits and its TSO keeps producing
// super-frames regardless.
//
// The mask is per type because a kernel netdev's segmentation offloads are:
// an AF_PACKET port with VNET_HDR transmits with PACKET_QDISC_BYPASS, and on
// that path the kernel drops (tx_dropped, no software-GSO fallback) any
// super-frame the netdev cannot segment itself -- `ethtool -K dev tso off`
// turns every passed TCPv4 chain into a drop. So the runner reads the
// netdev's tx-tcp-segmentation / tx-tcp6-segmentation / tx-udp-segmentation
// features and passes only what the device segments.
func (dp *Dataplane) SetPortGSOTypes(port uint16, types uint8) {
	for int(port) >= len(dp.gsoPorts) {
		dp.gsoPorts = append(dp.gsoPorts, 0)
	}
	dp.gsoPorts[port] = types
}

// GSOEgressOK reports whether a GSO super-frame of gsoType may egress logical
// interface ifID intact — the decision the egress sites make, exported so the
// runner's port-wiring tests assert the outcome rather than the flag behind it.
func (dp *Dataplane) GSOEgressOK(ifID uint16, gsoType uint8) bool {
	return dp.gsoPassOK(ifID, gsoType)
}

// gsoPassOK reports whether a GSO super-frame of gsoType may egress logical
// interface ifID intact. Virtual egresses (BVI, tunnels, loopback pairs,
// bonds) copy or re-inject contiguously, so they never pass a chain; a plain
// port interface passes when its port carries that type.
func (dp *Dataplane) gsoPassOK(ifID uint16, gsoType uint8) bool {
	if int(ifID) >= len(dp.ifs.entries) {
		return false
	}
	return dp.gsoEntryOK(&dp.ifs.entries[ifID], gsoType)
}

// gsoSegFits reports whether the segments a capable egress cuts from
// super-frame id fit the egress MTU. A pass-through egress segments to the
// head's gso_size whatever its own MTU is (the kernel and a virtio guest cut
// to gso_size, they do not clamp), so a GRO train from a jumbo ingress --
// gso_size 8960 on a 9000-byte link -- handed intact to a 1500-byte egress
// would put 9 KB frames on the wire. hdrLen counts from the frame start, so
// the L2 header (the ingress one: hdrLen and L3Off describe the same bytes)
// comes off before comparing with the L3 MTU.
func (dp *Dataplane) gsoSegFits(id BufferID, m *PacketBuffer, mtu uint16) bool {
	_, gsoSize, hdrLen, _, _ := dp.Pool.GSO(id)
	return hdrLen-int(m.L3Off)+gsoSize <= int(mtu)
}

// gsoPassFits is the whole pass-intact decision for a routed or bridged
// super-frame: the egress carries chains of this type AND its MTU takes the
// segments. Anything else is software-segmented to the egress MTU.
func (dp *Dataplane) gsoPassFits(id BufferID, m *PacketBuffer, ifID uint16) bool {
	return dp.gsoPassOK(ifID, m.GSOType) && dp.gsoSegFits(id, m, dp.ifMTU(ifID))
}

// gsoEntryOK is gsoPassOK for an already-loaded ifEntry (the L2 paths).
func (dp *Dataplane) gsoEntryOK(e *ifEntry, gsoType uint8) bool {
	if gsoType >= 8 {
		return false
	}
	want := uint8(1) << gsoType
	if e.bviBd != 0 || e.vxlanTun != nil || e.greTun != nil || e.loopPeer != 0 || e.userTun {
		return false
	}
	if bs := e.bond; bs != nil {
		// The bond TX path is chain-aware end to end (tx hashes the head's
		// 5-tuple to a member, the member port's writer walks the chain), so a
		// bond carries a chain iff EVERY active member port can — the hash may
		// pick any of them. All-members-down means not capable (and rewrite
		// drops it as interface-down before this matters).
		if len(bs.active) == 0 {
			return false
		}
		for _, port := range bs.active {
			if int(port) >= len(dp.gsoPorts) || dp.gsoPorts[port]&want == 0 {
				return false
			}
		}
		return true
	}
	return int(e.port) < len(dp.gsoPorts) && dp.gsoPorts[e.port]&want != 0
}

// InterfaceMTU returns a logical interface's effective L3 MTU (its default
// when unset); for a tunnel this is the inner MTU the encap check applies.
func (dp *Dataplane) InterfaceMTU(ifID uint16) uint16 { return dp.ifMTU(ifID) }

// ifMTU returns a logical interface's effective L3 MTU (its default when unset).
func (dp *Dataplane) ifMTU(ifID uint16) uint16 {
	if int(ifID) >= len(dp.ifs.entries) {
		return DefaultMTU
	}
	if m := dp.ifs.entries[ifID].mtu; m != 0 {
		return m
	}
	return DefaultMTU
}

func (e *ifEntry) hasAddr6(ip IP6) bool {
	for _, a := range e.addrs6 {
		if a == ip {
			return true
		}
	}
	return false
}

// srcAddr6For picks the source address for a solicitation or an ICMPv6
// error toward target: the interface's link-local for a link-local target,
// else an address in the target's /64, else the first global address, else
// whatever is there. A link-local source keeps a link-local exchange on the
// link (RFC 4861 7.2.2); a global source keeps an error routable back to an
// off-link sender.
func (e *ifEntry) srcAddr6For(target IP6) IP6 {
	if len(e.addrs6) == 0 {
		return IP6{}
	}
	// A VRRP virtual address the router does not own is never a source: it
	// is here only while this router is the Active Router, and the answer
	// would go to whichever router is by then. One that brought its subnet
	// is the exception (vrrpIf.noSource6): the first choice for a target in
	// that subnet, and for any other the last, after every global address the
	// router has for good.
	v := e.vrrp
	virt := func(a IP6) bool { return v != nil && v.virtual6(a) }
	if isLinkLocal6(target[:]) {
		for _, a := range e.addrs6 {
			if isLinkLocal6(a[:]) && !virt(a) {
				return a
			}
		}
	} else if a, ok := v.brought6(target); ok && e.hasAddr6(a) {
		return a
	}
	for _, a := range e.addrs6 {
		if virt(a) {
			continue
		}
		if a[0] == target[0] && a[1] == target[1] { // crude same-region heuristic
			var m1, m2 IP6
			copy(m1[:8], a[:8])
			copy(m2[:8], target[:8])
			if m1 == m2 {
				return a
			}
		}
	}
	for _, a := range e.addrs6 {
		if !isLinkLocal6(a[:]) && !virt(a) {
			return a
		}
	}
	for _, a := range e.addrs6 {
		if !isLinkLocal6(a[:]) && !v.noSource6(a) {
			return a
		}
	}
	for _, a := range e.addrs6 {
		if !virt(a) {
			return a
		}
	}
	return IP6{}
}

// eui64LinkLocal is fe80:: + the modified EUI-64 of mac (RFC 4291 appendix
// A): the universal/local bit flipped, ff:fe in the middle.
func eui64LinkLocal(mac [6]byte) IP6 {
	var ip IP6
	ip[0], ip[1] = 0xfe, 0x80
	ip[8] = mac[0] ^ 0x02
	ip[9], ip[10] = mac[1], mac[2]
	ip[11], ip[12] = 0xff, 0xfe
	ip[13], ip[14], ip[15] = mac[3], mac[4], mac[5]
	return ip
}

// serviceTables is, for one port and one tag protocol, the units behind two
// tags: st[S] is the vlanTable of the customer tags under service tag S, nil for
// a service tag that has no unit. It is the shape of the port's own vlanTable
// one level down, so the lookup is the same two loads and nothing is hashed. A
// port with no pair has none (nil), a service tag with no pair has no table,
// and the last pair under a tag frees it: what is held follows the units.
//
// The memory is the 32 KB of this index for each protocol a port uses and 8 KB
// for each service tag that has a pair, on every port, in every worker's
// dataplane and on every member of a bond: 40 KB for one service tag, 112 KB
// for ten, 832 KB for a hundred, 32 MB for 4094.
type serviceTables [4096]*vlanTable

// at is the table of the customer tags under service tag s, nil for none.
func (st *serviceTables) at(s uint16) *vlanTable { return st[s&0xfff] }

// set makes the frames tagged S then C classify as the interface id + 1.
func (st *serviceTables) set(s, c, id uint16) {
	t := st[s&0xfff]
	if t == nil {
		t = &vlanTable{}
		st[s&0xfff] = t
	}
	t[c&0xfff] = id
}

// clear forgets the unit behind S then C while it is still id's, and frees the
// table under S with its last unit.
func (st *serviceTables) clear(s, c, id uint16) {
	t := st[s&0xfff]
	if t == nil || t[c&0xfff] != id {
		return
	}
	t[c&0xfff] = 0
	for _, e := range t {
		if e != 0 {
			return
		}
	}
	st[s&0xfff] = nil
}

// empty reports whether no service tag has a table.
func (st *serviceTables) empty() bool {
	for _, t := range st {
		if t != nil {
			return false
		}
	}
	return true
}

// interfaces holds the port/VLAN <-> logical-interface mappings.
type interfaces struct {
	entries []ifEntry
	// untaggedIf[port] = logical if + 1 for untagged frames (0 = none)
	untaggedIf []uint16
	// l2Untagged[port] = logical if + 1 when the port's untagged interface
	// is in L2 mode (kept out of untaggedIf so the IPv4 fast path never
	// pays for bridging)
	l2Untagged []uint16
	// vlans[port] = VID -> logical if + 1
	vlans []*vlanTable
	// svcAD[port] and svcQ[port] = the units behind two tags whose outer tag is
	// 802.1ad (0x88a8) and 802.1Q (0x8100), nil while the port has none of
	// that protocol: such a port behaves exactly as one that has no pair. The
	// 802.1Q one is read only for a frame whose single tag found no unit.
	svcAD, svcQ []*serviceTables
	// hasStacked says some port has a unit behind two tags: set with the first,
	// cleared with the last. What is done only for such a unit
	// (slideForUnderlayPair) is not done without one.
	hasStacked bool
	// portMACs[port] = the port's own MAC (ARP replies, adjacency SrcMAC)
	portMACs [][6]byte
	// rxMACs[logical if] = the destination MAC a frame for the interface
	// carries, as macKey reads it (rxmac.go). Only what the receive check
	// has already worked out: rxMACUnknown, or an index past the end, sends
	// it to ifMAC.
	rxMACs []uint64
}

func (it *interfaces) ensurePort(port uint16) {
	for int(port) >= len(it.untaggedIf) {
		it.untaggedIf = append(it.untaggedIf, 0)
		it.l2Untagged = append(it.l2Untagged, 0)
		it.vlans = append(it.vlans, nil)
		it.svcAD = append(it.svcAD, nil)
		it.svcQ = append(it.svcQ, nil)
		it.portMACs = append(it.portMACs, [6]byte{})
	}
}

// SetPortMAC records a physical port's own MAC address (used as the source
// in ARP messages and adjacency rewrites).
func (dp *Dataplane) SetPortMAC(port uint16, mac [6]byte) {
	dp.ifs.ensurePort(port)
	dp.ifs.portMACs[port] = mac
	dp.forgetRxMACs()
}

func (dp *Dataplane) portMAC(port uint16) [6]byte { return dp.ifs.portMACs[port] }

// ifMAC returns a logical interface's own MAC: its explicitly set MAC (a
// BVI) or, for a physical/subinterface, the MAC of its physical port. This
// is the source MAC for ARP/ND replies and adjacency rewrites, so a BVI
// sources frames from its own address rather than a port it does not have.
func (dp *Dataplane) ifMAC(ifID uint16) [6]byte {
	e := &dp.ifs.entries[ifID]
	if e.mac != ([6]byte{}) {
		return e.mac
	}
	return dp.ifs.portMACs[e.port]
}

// isBVI reports whether a logical interface is a bridge-virtual interface.
func (dp *Dataplane) isBVI(ifID uint16) bool {
	return int(ifID) < len(dp.ifs.entries) && dp.ifs.entries[ifID].bviBd != 0
}

// SetInterfaceAddr adds an IPv4 address to the logical interface: the
// router answers ARP requests for it, uses it as the sender in requests it
// originates, and installs a /32 LOCAL route so traffic addressed to us is
// recognized (and dropped with the local-delivery counter until a punt
// path exists). Multiple addresses per interface are allowed.
func (dp *Dataplane) SetInterfaceAddr(ifID uint16, ip uint32) {
	e := &dp.ifs.entries[ifID]
	for _, a := range e.addrs {
		if a == ip {
			return
		}
	}
	e.addrs = append(e.addrs, ip)
	adj := Adjacency{Kind: AdjLocal, Port: e.port, IfID: ifID}
	dp.fibInsert4(dp.ifFib(ifID), ip, 32, dp.allocAdj(adj))
	dp.rebindVXLANUnderlays()
}

// InterfaceAddrs is a copy of the addresses ifID answers for, as the dataplane
// holds them: IPs without prefix lengths, the derived link-local included.
func (dp *Dataplane) InterfaceAddrs(ifID uint16) (v4 []uint32, v6 []IP6) {
	if int(ifID) >= len(dp.ifs.entries) {
		return nil, nil
	}
	e := &dp.ifs.entries[ifID]
	return append([]uint32(nil), e.addrs...), append([]IP6(nil), e.addrs6...)
}

// hasAddr reports whether ip is one of the interface's addresses.
func (e *ifEntry) hasAddr(ip uint32) bool {
	for _, a := range e.addrs {
		if a == ip {
			return true
		}
	}
	return false
}

// srcAddrFor picks the interface address to use as the ARP sender when
// talking to target: same /16 if available, else the first address. A VRRP
// virtual address the router does not own is never picked, unless it brought
// its subnet: then it is the first choice for a target in that subnet, and
// the last for any other (see srcAddr6For).
func (e *ifEntry) srcAddrFor(target uint32) uint32 {
	if len(e.addrs) == 0 {
		return 0
	}
	v := e.vrrp
	if a, ok := v.brought4(target); ok && e.hasAddr(a) {
		return a
	}
	virt := func(a uint32) bool { return v != nil && v.virtual4(a) }
	for _, a := range e.addrs {
		if a>>16 == target>>16 && !virt(a) {
			return a
		}
	}
	for _, a := range e.addrs {
		if !virt(a) {
			return a
		}
	}
	for _, a := range e.addrs {
		if !v.noSource4(a) {
			return a
		}
	}
	return 0
}

// ensurePerIf grows every logical-interface-keyed counter slice so index id is
// a valid subscript, keeping RxPerIf, RxBytesPerIf, TxPerIfLog and
// TxBytesPerIfLog the same length. Called at interface registration only.
func (dp *Dataplane) ensurePerIf(id uint16) {
	for int(id) >= len(dp.RxPerIf) {
		dp.RxPerIf = append(dp.RxPerIf, 0)
		dp.RxBytesPerIf = append(dp.RxBytesPerIf, 0)
		dp.TxPerIfLog = append(dp.TxPerIfLog, 0)
		dp.TxBytesPerIfLog = append(dp.TxBytesPerIfLog, 0)
	}
}

// InvalidIfID is returned by an allocator that has no id left to give. It is
// never a valid logical interface, because allocation stops one short of it.
const InvalidIfID uint16 = 0xffff

// maxLogicalIfs is the ceiling on logical interface ids: they are uint16 and
// indexed unchecked on the hot path, so the counter has to stop before it
// wraps. Wrapping would hand out id 0 -- the first physical port -- to a
// tunnel, and the two would then share an interface's counters, FIB binding
// and bridge membership. Peer-driven allocation (VXLAN tunnels from EVPN
// routes) is the path that could ever get here.
const maxLogicalIfs = int(InvalidIfID)

// resetIfSlot zeroes the per-interface state a RECYCLED id must not inherit
// from its previous tenant. Both recycling allocators call it -- ephemeral
// ports and VXLAN tunnels -- because a reused slot that keeps the old
// counters reports the previous tunnel's traffic as the new one's, and an
// operator reading `show interfaces` cannot tell which numbers are real.
func (dp *Dataplane) resetIfSlot(id uint16) {
	dp.ifV4Fib[id] = 0
	dp.ifV6Fib[id] = 0
	dp.ifL2Bd[id] = 0
	dp.RxPerIf[id] = 0
	dp.RxBytesPerIf[id] = 0
	dp.TxPerIfLog[id] = 0
	dp.TxBytesPerIfLog[id] = 0
}

// FreeIfIDs is how many more logical interfaces this dataplane can name. The
// id of a removed interface is a tombstone that is not given again, so the
// number only goes down, until the ports restart and the dataplane is built
// anew.
func (dp *Dataplane) FreeIfIDs() int { return maxLogicalIfs - len(dp.ifs.entries) }

// AddInterface registers a logical interface for (physical port, vlan).
// vlan 0 = the port's untagged/main interface. Returns the logical
// interface id used in PacketBuffer.InputIf and Adjacency accounting.
func (dp *Dataplane) AddInterface(port uint16, vlan wire.VLAN) uint16 {
	it := &dp.ifs
	it.ensurePort(port)
	id := uint16(len(it.entries))
	it.entries = append(it.entries, ifEntry{port: port, vlan: vlan})
	dp.V4FibIndex(0) // default tables exist before any packet flows
	dp.V6FibIndex(0)
	for int(id) >= len(dp.ifV4Fib) {
		dp.ifV4Fib = append(dp.ifV4Fib, 0) // default table bindings
	}
	for int(id) >= len(dp.ifV6Fib) {
		dp.ifV6Fib = append(dp.ifV6Fib, 0)
	}
	for int(id) >= len(dp.ifL2Bd) {
		dp.ifL2Bd = append(dp.ifL2Bd, 0) // routed mode by default
	}
	dp.ensurePerIf(id)
	if vlan == 0 {
		it.untaggedIf[port] = id + 1
	} else {
		it.setVLAN(port, vlan, id)
	}
	return id
}

// serviceSet is the per-port index of the protocol v's outer tag uses.
func (it *interfaces) serviceSet(v wire.VLAN) *[]*serviceTables {
	if v.OuterIs8021Q() {
		return &it.svcQ
	}
	return &it.svcAD
}

// setVLAN makes a frame tagged v, received on port, classify as ifID.
func (it *interfaces) setVLAN(port uint16, v wire.VLAN, ifID uint16) {
	it.ensurePort(port)
	if v.IsStacked() {
		it.hasStacked = true
		set := *it.serviceSet(v)
		if set[port] == nil {
			set[port] = &serviceTables{}
		}
		set[port].set(v.Outer(), v.Inner(), ifID+1)
		return
	}
	if it.vlans[port] == nil {
		it.vlans[port] = &vlanTable{}
	}
	it.vlans[port][v.Outer()&0xfff] = ifID + 1
}

// clearVLAN undoes setVLAN, only while the entry is still ifID's: a port that
// moved to another owner in the same commit may have been written by it. The
// last pair of a service tag frees its table and the last one of a port frees
// the port's index, so a port with no pair is exactly a port that never had one.
func (it *interfaces) clearVLAN(port uint16, v wire.VLAN, ifID uint16) {
	if int(port) >= len(it.vlans) {
		return
	}
	if !v.IsStacked() {
		if it.vlans[port] != nil && it.vlans[port][v.Outer()&0xfff] == ifID+1 {
			it.vlans[port][v.Outer()&0xfff] = 0
		}
		return
	}
	set := *it.serviceSet(v)
	st := set[port]
	if st == nil {
		return
	}
	st.clear(v.Outer(), v.Inner(), ifID+1)
	if st.empty() {
		set[port] = nil
		it.hasStacked = slices.ContainsFunc(it.svcAD, func(t *serviceTables) bool { return t != nil }) ||
			slices.ContainsFunc(it.svcQ, func(t *serviceTables) bool { return t != nil })
	}
}

// VLANInterface reports which logical interface a frame tagged vid on a
// physical port is received as (show / test helper).
func (dp *Dataplane) VLANInterface(port uint16, vid wire.VLAN) (uint16, bool) {
	it := &dp.ifs
	var e uint16
	switch {
	case vid.IsStacked():
		set := it.svcAD
		if vid.OuterIs8021Q() {
			set = it.svcQ
		}
		if int(port) < len(set) && set[port] != nil {
			if t := set[port].at(vid.Outer()); t != nil {
				e = t[vid.Inner()&0xfff]
			}
		}
	case int(port) < len(it.vlans) && it.vlans[port] != nil:
		e = it.vlans[port][vid.Outer()&0xfff]
	}
	return e - 1, e != 0
}

// InterfacePort returns the physical port a logical interface transmits on.
func (dp *Dataplane) InterfacePort(ifID uint16) uint16 {
	return dp.ifs.entries[ifID].port
}

// The per-packet lookup lives in packet.go (classifyEthernet /
// classifyVlanTagged), kept there so the untagged fast path inlines into
// the node loops.
