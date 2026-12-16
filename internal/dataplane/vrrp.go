package dataplane

// VRRP in the dataplane. The protocol (elections, timers, what to send) runs
// outside, on the control side (internal/vrrp, driven by the runner). The
// dataplane holds, per logical interface, the virtual routers configured
// there and which of them this router is the Active Router for, and does
// these things with that:
//
//   - An advertisement (IP protocol 112) arriving on such an interface is
//     handed to the VRRPSink and consumed: as one of the interface's own
//     virtual routers if its VRID is configured there, else as another's.
//   - A frame addressed to a virtual router MAC (00:00:5e:00:01:xx for IPv4,
//     00:00:5e:00:02:xx for IPv6) is accepted only while this router is the
//     Active Router of that virtual router. A Backup that a switch floods
//     such a frame to must not route it: the Active Router already does.
//   - While Active, the virtual addresses are addresses of the interface:
//     ARP and neighbor solicitations for them are answered, with the virtual
//     MAC, and a local route makes sure packets to them are not forwarded.
//   - A virtual address the router does not own answers a ping (accept) and
//     nothing else. Nothing listens on it: a router is managed by an address
//     of its own, which does not move to another box on a failover.
//   - The router never uses a virtual address it does not own as the source
//     of a packet of its own (an ARP request, an ICMP error): the answer
//     would go to whichever router is Active by then. The exception is an
//     address that brings its own subnet (below): there is no other.
//   - A virtual address can bring its subnet with it (a prefix length in
//     Bits4/Bits6): the interface has no address of its own there, and is in
//     that subnet only while this router is the Active Router. The connected
//     route comes and goes with the address, and the address is what the
//     router asks its neighbors from, with the virtual MAC.
//
// Every worker holds its own copy, programmed by SetVRRP.

import (
	"math/bits"
	"slices"
)

// protoVRRP is the IP protocol number of VRRP.
const protoVRRP = 112

// vrrpGroup6 is ff02::12, where IPv6 advertisements go (224.0.0.18 in IPv4).
var vrrpGroup6 = IP6{0: 0xff, 1: 0x02, 15: 0x12}

// VRRPGroup is one virtual router on an interface, in one address family.
type VRRPGroup struct {
	VRID   uint8
	V6     bool
	Active bool // this router is the Active Router
	Owner  bool // the addresses are the interface's own (priority 255)
	Accept bool // answer pings to the virtual addresses while Active
	Addrs4 []uint32
	Addrs6 []IP6
	// Bits4 and Bits6 run beside Addrs4 and Addrs6 (shorter, or nil, is all
	// zero). A length other than zero says the address brings its subnet: a
	// connected route for it is installed while the group is Active.
	Bits4 []uint8
	Bits6 []uint8
}

// bits4 is the prefix length address i brings, 0 for none.
func (g *VRRPGroup) bits4(i int) uint8 {
	if i < len(g.Bits4) {
		return g.Bits4[i]
	}
	return 0
}

func (g *VRRPGroup) bits6(i int) uint8 {
	if i < len(g.Bits6) {
		return g.Bits6[i]
	}
	return 0
}

// vrrpConn4 is a connected prefix a virtual address brought.
type vrrpConn4 struct {
	pfx  uint32
	plen uint8
}

type vrrpConn6 struct {
	pfx  IP6
	plen uint8
}

// vrrpIf is the VRRP state of one logical interface.
type vrrpIf struct {
	groups []VRRPGroup
	// active, per family (0 = IPv4, 1 = IPv6): one bit per VRID this router
	// is the Active Router for.
	active [2][4]uint64
	// here, per family: one bit per VRID configured on the interface.
	here [2][4]uint64
	// added: the virtual addresses SetVRRP put on the interface, which are
	// the ones it takes off again. An address that was already there (the
	// owner's) is never recorded here.
	added4 []uint32
	added6 []IP6
	// conn4 and conn6 are the connected routes SetVRRP installed for the
	// addresses that bring their subnet, which are the ones it removes.
	conn4 []vrrpConn4
	conn6 []vrrpConn6
}

// VRRPSink receives VRRP advertisements. It is called on a worker goroutine in
// the receive path: it must copy the packet (the buffer is reused as soon as
// it returns) and must not block. l3 starts at the IP header.
type VRRPSink interface {
	// VRRPPacket is an advertisement for a VRID configured on the interface.
	VRRPPacket(ifID uint16, l3 []byte)
	// VRRPOtherPacket is one for any other VRID: some other routers' group
	// on the same LAN. Kept apart, so that however many of those there
	// are, they cannot crowd out the interface's own.
	VRRPOtherPacket(ifID uint16, l3 []byte)
}

// SetVRRPSink attaches (nil detaches) the consumer of VRRP advertisements.
// Called on the worker goroutine via the runner mailbox.
func (dp *Dataplane) SetVRRPSink(s VRRPSink) { dp.vrrpSink = s }

// SetVRRP replaces the virtual routers of a logical interface (none removes
// them). The virtual addresses of every Active group the router does not own
// are put on the interface; those of a group that is no longer Active, or no
// longer there, are taken off. Returns false if ifID is not an interface.
func (dp *Dataplane) SetVRRP(ifID uint16, groups []VRRPGroup) bool {
	if int(ifID) >= len(dp.ifs.entries) {
		return false
	}
	e := &dp.ifs.entries[ifID]
	old := e.vrrp
	var v *vrrpIf
	if len(groups) > 0 {
		v = &vrrpIf{groups: make([]VRRPGroup, len(groups))}
		for i, g := range groups {
			g.Addrs4 = append([]uint32(nil), g.Addrs4...)
			g.Addrs6 = append([]IP6(nil), g.Addrs6...)
			g.Bits4 = append([]uint8(nil), g.Bits4...)
			g.Bits6 = append([]uint8(nil), g.Bits6...)
			v.groups[i] = g
			v.here[vrrpFam(g.V6)][g.VRID>>6] |= 1 << (g.VRID & 63)
			if g.Active {
				v.active[vrrpFam(g.V6)][g.VRID>>6] |= 1 << (g.VRID & 63)
			}
		}
	}
	// What should be on the interface now. An address that is there without
	// VRRP having put it (the interface's own) is left alone, whatever the
	// group says about ownership.
	//
	// own4/own6 are the addresses the new groups call the interface's own. One
	// that VRRP put there itself is the case of a router that was Active for
	// an address and is then made its owner: the commit gave the interface
	// the address (which changed nothing, it was there), and now tells VRRP.
	// The address is the interface's from here on and is not taken off.
	var want4, own4 []uint32
	var want6, own6 []IP6
	var conn4 []vrrpConn4
	var conn6 []vrrpConn6
	if v != nil {
		for i := range v.groups {
			g := &v.groups[i]
			if g.Owner {
				own4 = append(own4, g.Addrs4...)
				own6 = append(own6, g.Addrs6...)
				continue
			}
			if !g.Active {
				continue
			}
			want4 = append(want4, g.Addrs4...)
			want6 = append(want6, g.Addrs6...)
			for j, ip := range g.Addrs4 {
				if b := g.bits4(j); b > 0 && b < 32 {
					if c := (vrrpConn4{ip & plenMask(b), b}); !slices.Contains(conn4, c) {
						conn4 = append(conn4, c)
					}
				}
			}
			for j, ip := range g.Addrs6 {
				if b := g.bits6(j); b > 0 && b < 128 && !isLinkLocal6(ip[:]) {
					if c := (vrrpConn6{mask6(ip, b), b}); !slices.Contains(conn6, c) {
						conn6 = append(conn6, c)
					}
				}
			}
		}
	}
	var had4 []uint32
	var had6 []IP6
	var hadConn4 []vrrpConn4
	var hadConn6 []vrrpConn6
	if old != nil {
		had4, had6 = old.added4, old.added6
		hadConn4, hadConn6 = old.conn4, old.conn6
	}
	// Off first, with the old table still in place, then the new table, then
	// on: a packet between two steps sees either the old state or the new.
	// A subnet goes before its address and comes after it, as on an interface
	// with an address of its own. The neighbors learned in it go with it: on
	// the Backup they are reached through the Active Router, if at all.
	for _, c := range hadConn4 {
		if !slices.Contains(conn4, c) {
			dp.RemoveConnected4(ifID, c.pfx, c.plen, nil)
		}
	}
	for _, c := range hadConn6 {
		if !slices.Contains(conn6, c) {
			dp.RemoveConnected6(ifID, c.pfx, c.plen, nil)
		}
	}
	for _, ip := range had4 {
		if !has4(want4, ip) && !has4(own4, ip) {
			dp.vrrpDelAddr4(ifID, ip)
		}
	}
	for _, ip := range had6 {
		if !has6(want6, ip) && !has6(own6, ip) {
			dp.RemoveInterfaceAddr6(ifID, ip, 128)
		}
	}
	e = &dp.ifs.entries[ifID]
	dp.vrrpBridgeMACs(ifID, old, false)
	e.vrrp = v
	dp.vrrpBridgeMACs(ifID, v, true)
	dp.restoreOwn() // a group that left Active made room
	for _, ip := range want4 {
		if has4(had4, ip) {
			v.added4 = append(v.added4, ip)
		} else if !e.hasAddr(ip) {
			dp.SetInterfaceAddr(ifID, ip)
			v.added4 = append(v.added4, ip)
		}
	}
	for _, ip := range want6 {
		if has6(had6, ip) {
			v.added6 = append(v.added6, ip)
		} else if !dp.ifs.entries[ifID].hasAddr6(ip) {
			dp.SetInterfaceAddr6(ifID, ip)
			v.added6 = append(v.added6, ip)
		}
	}
	for _, c := range conn4 {
		if !slices.Contains(hadConn4, c) {
			dp.AddConnectedV4(c.pfx, c.plen, ifID)
		}
	}
	for _, c := range conn6 {
		if !slices.Contains(hadConn6, c) {
			dp.AddConnected6(c.pfx, c.plen, ifID)
		}
	}
	if v != nil {
		v.conn4, v.conn6 = conn4, conn6
	}
	dp.hasVRRP = false
	for i := range dp.ifs.entries {
		if dp.ifs.entries[i].vrrp != nil {
			dp.hasVRRP = true
			break
		}
	}
	return true
}

// VRRPSettle is called at the end of a commit that changed the addresses of
// an interface with virtual routers, with own, the addresses the interface
// has itself from here on.
//
// A commit that turns an address of the interface into a virtual address of
// a group on it, or the other way round, changes both in separate steps, in
// an order neither knows of, and each step writes the same address and the
// same connected route. SetVRRP found the address there and left it to the
// interface, and the address step then removed it with its subnet; or the
// address step found it there, and SetVRRP then took away what it had put.
// Either way the workers ended with less than the configuration says.
//
// What is settled here: an address in own is the interface's and no longer
// one VRRP takes off, every virtual address of an Active group the router
// does not own is on the interface and VRRP's to take off, and the subnets
// those bring are installed. The caller puts back the interface's own.
func (dp *Dataplane) VRRPSettle(ifID uint16, own4 []uint32, own6 []IP6) {
	if int(ifID) >= len(dp.ifs.entries) {
		return
	}
	e := &dp.ifs.entries[ifID]
	v := e.vrrp
	if v == nil {
		return
	}
	v.added4 = slices.DeleteFunc(v.added4, func(ip uint32) bool { return has4(own4, ip) })
	v.added6 = slices.DeleteFunc(v.added6, func(ip IP6) bool { return has6(own6, ip) })
	for i := range v.groups {
		g := &v.groups[i]
		if g.Owner || !g.Active {
			continue
		}
		for _, ip := range g.Addrs4 {
			if has4(own4, ip) {
				continue
			}
			// What the interface has decides, not the note of having added
			// it: an address step undone since may have taken it off.
			if !slices.Contains(e.addrs, ip) {
				dp.SetInterfaceAddr(ifID, ip)
			}
			if !has4(v.added4, ip) {
				v.added4 = append(v.added4, ip)
			}
		}
		for _, ip := range g.Addrs6 {
			if has6(own6, ip) {
				continue
			}
			if !slices.Contains(e.addrs6, ip) {
				dp.SetInterfaceAddr6(ifID, ip)
			}
			if !has6(v.added6, ip) {
				v.added6 = append(v.added6, ip)
			}
		}
	}
	for _, c := range v.conn4 {
		dp.AddConnectedV4(c.pfx, c.plen, ifID)
	}
	for _, c := range v.conn6 {
		dp.AddConnected6(c.pfx, c.plen, ifID)
	}
}

// vrrpBridgeMACs puts (on) or takes off the virtual router MACs of an IRB's
// Active groups in its bridge domain's MAC table, as entries that lead to
// the IRB like its own MAC does. Without one a frame for the virtual MAC is
// switched, not routed. Taken off, the address is learned again from
// whichever router advertises from it, so a Backup's bridge carries the
// hosts' frames toward the Active Router. Nothing to do for an interface
// that is not an IRB, or an IRB out of its domain (DetachBVI, AddBVI).
func (dp *Dataplane) vrrpBridgeMACs(ifID uint16, v *vrrpIf, on bool) {
	e := &dp.ifs.entries[ifID]
	if v == nil || e.bviBd == 0 || dp.bds[e.bviBd-1].bvi != ifID+1 {
		return
	}
	for fam := 0; fam < 2; fam++ {
		for w, set := range v.active[fam] {
			for ; set != 0; set &= set - 1 {
				mac := vrrpMAC(fam == 1, uint8(w<<6+bits.TrailingZeros64(set)))
				key := l2Key(e.bviBd-1, macU64(mac[:]))
				if on {
					dp.ownInsert(key, ifID)
				} else if out, ok := dp.l2fib.lookup(key); ok && out == ifID {
					dp.l2fib.delete(key)
				}
			}
		}
	}
}

// vrrpDelAddr4 takes a virtual address off the interface. Unlike
// RemoveInterfaceAddr there is no connected route to consider: a virtual
// address lies inside a subnet the interface is in by an address of its own,
// and brought no route but its /32. The subnet of one that did bring it is
// SetVRRP's to remove (vrrpIf.conn4).
func (dp *Dataplane) vrrpDelAddr4(ifID uint16, ip uint32) {
	e := &dp.ifs.entries[ifID]
	for i, a := range e.addrs {
		if a == ip {
			e.addrs = append(e.addrs[:i], e.addrs[i+1:]...)
			break
		}
	}
	dp.fibDeleteOwned4(dp.ifFib(ifID), ip, 32, func(h uint32) bool { return dp.ownsLocal(h, ifID) })
}

// VRRPGroups returns the virtual routers of a logical interface as this
// worker holds them (show / test helper).
func (dp *Dataplane) VRRPGroups(ifID uint16) []VRRPGroup {
	if int(ifID) < len(dp.ifs.entries) {
		if v := dp.ifs.entries[ifID].vrrp; v != nil {
			return v.groups
		}
	}
	return nil
}

func vrrpFam(v6 bool) int {
	if v6 {
		return 1
	}
	return 0
}

func has4(s []uint32, ip uint32) bool {
	for _, a := range s {
		if a == ip {
			return true
		}
	}
	return false
}

func has6(s []IP6, ip IP6) bool {
	for _, a := range s {
		if a == ip {
			return true
		}
	}
	return false
}

// group4 returns the virtual router holding ip, if any.
func (v *vrrpIf) group4(ip uint32) *VRRPGroup {
	if v == nil {
		return nil
	}
	for i := range v.groups {
		if g := &v.groups[i]; !g.V6 && has4(g.Addrs4, ip) {
			return g
		}
	}
	return nil
}

// group6 is the IPv6 twin of group4.
func (v *vrrpIf) group6(ip IP6) *VRRPGroup {
	if v == nil {
		return nil
	}
	for i := range v.groups {
		if g := &v.groups[i]; g.V6 && has6(g.Addrs6, ip) {
			return g
		}
	}
	return nil
}

// virtual4 reports whether ip is a virtual address the router does not own:
// one that may sit on the interface now and on another router a moment
// later, so nothing of the router's own is sent from it.
func (v *vrrpIf) virtual4(ip uint32) bool {
	g := v.group4(ip)
	return g != nil && !g.Owner
}

// virtual6 is the IPv6 twin of virtual4.
func (v *vrrpIf) virtual6(ip IP6) bool {
	g := v.group6(ip)
	return g != nil && !g.Owner
}

// noSource4 reports whether ip is a virtual address nothing of the router's
// own is sent from: one it does not own, in a subnet the interface is in by
// an address of its own. One that brought its subnet is the only address the
// interface has there, and the router asks from it.
func (v *vrrpIf) noSource4(ip uint32) bool {
	if v == nil {
		return false
	}
	for i := range v.groups {
		g := &v.groups[i]
		if g.V6 {
			continue
		}
		for j, a := range g.Addrs4 {
			if a == ip {
				return !g.Owner && g.bits4(j) == 0
			}
		}
	}
	return false
}

// noSource6 is the IPv6 twin of noSource4.
func (v *vrrpIf) noSource6(ip IP6) bool {
	if v == nil {
		return false
	}
	for i := range v.groups {
		g := &v.groups[i]
		if !g.V6 {
			continue
		}
		for j, a := range g.Addrs6 {
			if a == ip {
				return !g.Owner && g.bits6(j) == 0
			}
		}
	}
	return false
}

// brought4 returns the virtual address of the interface whose own subnet
// holds target, if there is one and this router holds it now.
func (v *vrrpIf) brought4(target uint32) (uint32, bool) {
	if v == nil {
		return 0, false
	}
	for i := range v.groups {
		g := &v.groups[i]
		if g.V6 || !g.Active || g.Owner {
			continue
		}
		for j, a := range g.Addrs4 {
			if b := g.bits4(j); b > 0 && (a^target)&plenMask(b) == 0 {
				return a, true
			}
		}
	}
	return 0, false
}

// brought6 is the IPv6 twin of brought4.
func (v *vrrpIf) brought6(target IP6) (IP6, bool) {
	if v == nil {
		return IP6{}, false
	}
	for i := range v.groups {
		g := &v.groups[i]
		if !g.V6 || !g.Active || g.Owner {
			continue
		}
		for j, a := range g.Addrs6 {
			if b := g.bits6(j); b > 0 && mask6(a, b) == mask6(target, b) {
				return a, true
			}
		}
	}
	return IP6{}, false
}

// vrrpMAC is the virtual router MAC address (RFC 9568 section 7.3).
func vrrpMAC(v6 bool, vrid uint8) [6]byte {
	if v6 {
		return [6]byte{0x00, 0x00, 0x5e, 0x00, 0x02, vrid}
	}
	return [6]byte{0x00, 0x00, 0x5e, 0x00, 0x01, vrid}
}

// vrrpMAC4 returns the MAC to answer for ip with on ifID: the virtual router
// MAC when ip belongs to a group this router is Active for (the owner's
// included: a host must hold the same MAC whichever router answers), else
// own.
//
// The Ethernet source of the answer is the virtual MAC too. RFC 9568 8.1.2
// has the frame leave from the physical MAC, but the implementations a
// Teraplane shares a LAN with (keepalived and FRR on a macvlan) send it from
// the virtual one, and a switch that checks an ARP reply's Ethernet source
// against its sender hardware address drops the mixed form.
func (dp *Dataplane) vrrpMAC4(ifID uint16, ip uint32, own [6]byte) [6]byte {
	if g := dp.ifs.entries[ifID].vrrp.group4(ip); g != nil && g.Active {
		return vrrpMAC(false, g.VRID)
	}
	return own
}

// vrrpMAC6 is the IPv6 twin; router reports that ip is a virtual router's
// address, whose advertisements carry the Router flag (RFC 9568 6.4.3).
func (dp *Dataplane) vrrpMAC6(ifID uint16, ip IP6, own [6]byte) (mac [6]byte, router bool) {
	if g := dp.ifs.entries[ifID].vrrp.group6(ip); g != nil && g.Active {
		return vrrpMAC(true, g.VRID), true
	}
	return own, false
}

// vrrpRx is the receive hook, run after classification for a routed frame on
// an interface with virtual routers, and for a frame a bridge domain hands up
// to its IRB. It returns ErrNone for a frame that
// goes on, or the reason it stops here.
func (dp *Dataplane) vrrpRx(m *PacketBuffer, d []byte, next uint8) ErrorCode {
	if int(m.InputIf) >= len(dp.ifs.entries) {
		return ErrNone
	}
	v := dp.ifs.entries[m.InputIf].vrrp
	if v == nil {
		return ErrNone
	}
	// To a virtual router MAC: ours to take only while Active for it.
	if d[0] == 0x00 && d[1] == 0x00 && d[2] == 0x5e && d[3] == 0x00 && (d[4] == 0x01 || d[4] == 0x02) {
		if v.active[d[4]-1][d[5]>>6]&(1<<(d[5]&63)) == 0 {
			return ErrVRRPNotActive
		}
	}
	l3 := int(m.L3Off)
	vrid, fam := -1, 0
	switch next {
	// An advertisement is protocol 112 to the VRRP group address. Protocol
	// 112 to anything else is somebody's traffic through this router and is
	// forwarded like any other: taking it here would let one host on the LAN
	// have its packets for a far destination dropped, and feed the protocol
	// packets no neighbour sent. The TTL of 255 is checked where the reason
	// is counted (vrrp.Parse), not here.
	case EthNextIP4:
		if len(d) < l3+20 || d[l3+9] != protoVRRP ||
			d[l3+16] != 224 || d[l3+17] != 0 || d[l3+18] != 0 || d[l3+19] != 18 {
			return ErrNone
		}
		if at := l3 + int(d[l3]&0x0f)*4 + 1; at < len(d) {
			vrid = int(d[at])
		}
	case EthNextIP6:
		if len(d) < l3+IPv6HeaderLen || d[l3+6] != protoVRRP || IP6(d[l3+24:l3+40]) != vrrpGroup6 {
			return ErrNone
		}
		if at := l3 + IPv6HeaderLen + 1; at < len(d) {
			vrid = int(d[at])
		}
		fam = 1
	default:
		return ErrNone
	}
	if dp.vrrpSink != nil {
		if vrid >= 0 && v.here[fam][vrid>>6]&(1<<(vrid&63)) != 0 {
			dp.vrrpSink.VRRPPacket(m.InputIf, d[l3:])
		} else { // another group's, or too short to say: the protocol counts why
			dp.vrrpSink.VRRPOtherPacket(m.InputIf, d[l3:])
		}
	}
	return ErrLocalConsumed
}

// vrrpPuntMAC readdresses a frame that is about to be handed to the
// interface's Linux twin: one that came in for a virtual router MAC leaves
// here for the interface's own. The twin has the interface's MAC and a
// kernel drops a unicast frame for any other, so without this a host that
// uses the virtual router as its gateway could not reach the Active Router's
// own addresses on other interfaces, nor an address owner's at all. vrrpRx
// has already dropped such an IP frame on a router that is not Active. Every
// punt goes through here (puntToTap), a link-local destination's included.
func (dp *Dataplane) vrrpPuntMAC(ifID uint16, d []byte) {
	if int(ifID) >= len(dp.ifs.entries) || dp.ifs.entries[ifID].vrrp == nil || len(d) < 6 {
		return
	}
	if d[0] == 0x00 && d[1] == 0x00 && d[2] == 0x5e && d[3] == 0x00 && (d[4] == 0x01 || d[4] == 0x02) {
		// Only while Active for it. A frame that vrrpRx never saw (one that
		// is not IP, punted by its ethertype) keeps the virtual MAC on a
		// router that is not Active, and the kernel drops it there.
		if dp.ifs.entries[ifID].vrrp.active[d[4]-1][d[5]>>6]&(1<<(d[5]&63)) == 0 {
			return
		}
		mac := dp.ifMAC(ifID)
		copy(d[:6], mac[:])
	}
}

// vrrpArpOurs reports whether the buffer holds an ARP request for an address
// of a virtual router this router is Active for. On a Linux Control Plane
// interface that request is answered here and not by the kernel: the twin
// does not hold a virtual address, and for the owner's it would answer with
// the interface MAC.
func (dp *Dataplane) vrrpArpOurs(id BufferID, m *PacketBuffer) bool {
	v := dp.ifs.entries[m.InputIf].vrrp
	if v == nil {
		return false
	}
	_, op, _, _, targetIP, ok := dp.arpParse(id, m)
	if !ok || op != arpOpRequest {
		return false
	}
	g := v.group4(targetIP)
	return g != nil && g.Active
}

// vrrpNDOurs is the IPv6 twin, and wider: it reports whether an IPv6 packet
// on a Linux Control Plane interface is the dataplane's to handle and must
// not go to the twin. That is a neighbor solicitation for an address of an
// Active virtual router, and any packet addressed to a virtual address the
// router does not own (the link-local one among them, which would otherwise
// be punted with the rest of fe80::/10 to a kernel that does not hold it).
func (dp *Dataplane) vrrpNDOurs(ifID uint16, data []byte, l3 int) bool {
	v := dp.ifs.entries[ifID].vrrp
	if v == nil || len(data) < l3+IPv6HeaderLen {
		return false
	}
	if g := v.group6(IP6(data[l3+24 : l3+40])); g != nil && g.Active && !g.Owner {
		return true
	}
	if data[l3+6] != protoICMPv6 || len(data) < l3+IPv6HeaderLen+24 || data[l3+IPv6HeaderLen] != icmp6NeighSol {
		return false
	}
	g := v.group6(IP6(data[l3+IPv6HeaderLen+8 : l3+IPv6HeaderLen+24]))
	return g != nil && g.Active
}

// vrrpDeliver handles a packet that reached local delivery and is addressed
// to a virtual address the router does not own. virtual reports that it was
// one (the caller is done with the packet either way); reply that the buffer
// now holds an echo reply to send, else m.Error says why it stops here.
//
// Such an address answers a ping when the group accepts, and nothing else.
// The packet does not go to the Linux twin (which does not hold the address
// and would route it back out) nor to the host stack.
func (dp *Dataplane) vrrpDeliver(id BufferID, m *PacketBuffer) (virtual, reply bool) {
	h := m.NextHop
	if h == 0 || fwdIsObj(h) || int(h) >= len(dp.Adj) {
		return false, false
	}
	// The interface that holds the address, which is not always the one the
	// packet came in on.
	a := &dp.Adj[h]
	if a.Kind != AdjLocal || int(a.IfID) >= len(dp.ifs.entries) {
		return false, false
	}
	v := dp.ifs.entries[a.IfID].vrrp
	data := dp.Pool.Bytes(id, m)
	l3 := int(m.L3Off)
	var g *VRRPGroup
	if a.V6 {
		if len(data) < l3+IPv6HeaderLen {
			return false, false
		}
		dst := IP6(data[l3+24 : l3+40])
		// A link-local address is the arrival interface's (ip6-lookup made
		// sure of that), and the one local route for it may name another
		// interface holding the same address: the same virtual router id on
		// two VLANs gives both the same link-local.
		if isLinkLocal6(dst[:2]) && int(m.InputIf) < len(dp.ifs.entries) {
			v = dp.ifs.entries[m.InputIf].vrrp
		}
		g = v.group6(dst)
	} else {
		if len(data) < l3+20 {
			return false, false
		}
		g = v.group4(uint32(data[l3+16])<<24 | uint32(data[l3+17])<<16 | uint32(data[l3+18])<<8 | uint32(data[l3+19]))
	}
	if g == nil || g.Owner {
		return false, false
	}
	if g.Accept {
		if a.V6 {
			reply = dp.icmpLocal6(id, m)
		} else {
			reply = dp.icmpLocal4(id, m)
		}
	}
	if !reply && m.Error != ErrLocalConsumed { // (consumed: an echo reply a ping session claimed)
		m.Error = ErrVRRPAddress
	}
	return true, reply
}
