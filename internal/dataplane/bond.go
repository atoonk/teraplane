package dataplane

// Link bundling — the bond aggregated interface (docs/DESIGN-BOND.md).
//
// A bond is a port-less logical interface (its own MAC + addresses + FIB
// binding, answers ARP/ND) whose "wire" is a set of physical member ports
// rather than one port. Two data-plane behaviors:
//
//   RX (accept on any member): each member port's untagged ingress classifies
//     as the bond's logical interface (untaggedIf[memberPort] = bond), so the
//     bond's MAC-match / ACL / L3 lookup apply regardless of which physical
//     link a frame arrived on. Members carry no L3 of their own.
//   TX (spread across members): a routed packet whose egress adjacency is the
//     bond leaves ip4/ip6-rewrite with OutputIf = the bond's ifID (like a BVI);
//     the tx node then hashes its 5-tuple and rewrites OutputIf to one member
//     port. The L2 rewrite (src = the bond's MAC, member-independent, like a
//     Linux bond) is unchanged, so a plain L2 switch sees one stable MAC.
//
// "Static/on" mode — no LACP — so it interoperates with any switch. Phase 1/2:
// every configured member is assumed up (link-carrier detection is Phase 3).
// The member bucket table reuses the ECMP load-balance table shape (fwd.go) so
// a member change can re-point buckets with minimal flow disruption.

// bondState is a link bundle's runtime: a fixed bucket table over the ACTIVE
// (up) member ports. flowHash % len(buckets) selects the egress member. members
// is the full configured set; active is the subset the link monitor has found
// up. Buckets are built over active, so a member going down redistributes only
// its flows; when active is empty the bond is down (drops at rewrite).
type bondState struct {
	members []uint16 // configured member physical ports, in order
	active  []uint16 // the subset currently up (buckets are built over this)
	buckets []uint16 // flowHash % len -> active member port
	// subs are the bond's 802.1Q subinterfaces (bond0.<vid>). Each member port
	// classifies a tagged frame for vid as the subinterface (vlans[member][vid]),
	// and the subinterface shares this bondState so its egress hashes to a member
	// exactly like the bond. Kept here so a live member change re-points every
	// subinterface's per-member VLAN classification too.
	subs []bondSub
	// lacp is set when LACP decides membership (lacp.go). collecting is then
	// the members that accept frames; active (above) the members that send.
	// The two differ for a moment on the way up and on the way down.
	lacp       bool
	collecting []uint16
}

// downErr is the drop reason for a routed packet whose bond has no member to
// send on: for an LACP bond, the same one its own frames are counted under.
func (bs *bondState) downErr() uint8 {
	if bs.lacp {
		return ErrLACPNotDistributing
	}
	return ErrNoInterface
}

// bondSub is one 802.1Q subinterface of a bond: its logical interface id and VID.
type bondSub struct {
	ifID uint16
	vid  uint16
}

// rebuild fills the bucket table round-robin over the ACTIVE members (equal-
// cost), reusing the ECMP table sizing so member changes disturb ~1/K of flows.
func (bs *bondState) rebuild() {
	if len(bs.active) == 0 {
		bs.buckets = nil
		return
	}
	ports := make([]uint32, len(bs.active))
	for i, p := range bs.active {
		ports[i] = uint32(p)
	}
	tbl := buildLBTable(ports)
	bs.buckets = make([]uint16, len(tbl))
	for i, v := range tbl {
		bs.buckets[i] = uint16(v)
	}
}

// AddBond creates a link-bundle logical interface with its own MAC, backed by
// the given member physical ports, and classifies ingress on every member as
// this interface. e.port is the primary member so the bond's own control frames
// (ARP/ND requests, replies) egress a real port; forwarded traffic is re-hashed
// to a member at tx. Configure it afterwards like any routed interface
// (SetInterfaceAddr / BindInterfaceV4Fib / AddConnectedV4). Returns the bond's
// logical interface id.
func (dp *Dataplane) AddBond(mac [6]byte, members []uint16) uint16 {
	it := &dp.ifs
	ifID := uint16(len(it.entries))
	bs := &bondState{members: append([]uint16(nil), members...), active: append([]uint16(nil), members...)}
	bs.rebuild()
	primary := uint16(0)
	if len(members) > 0 {
		primary = members[0]
	}
	it.entries = append(it.entries, ifEntry{mac: mac, bond: bs, port: primary})
	// extend the per-interface parallel arrays, mirroring AddBVI (the bond has
	// no physical port of its own; its members are separate physical ports).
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
	dp.hasBond = true
	for _, port := range members {
		it.ensurePort(port)
		it.untaggedIf[port] = ifID + 1 // ingress on a member is the bond
		// The member was a routed link until now and may have derived a
		// link-local; the bond owns the bundle's L3 from here.
		dp.ClearInterfaceLinkLocal6(port)
	}
	return ifID
}

// AddBondSubif creates an 802.1Q subinterface (bond0.<vid>) of a bond: a routed
// logical interface with the bond's MAC that classifies a tagged frame for vid
// arriving on ANY member as itself, and load-balances its egress across the same
// members (it shares the bond's bondState). Configure it afterwards like any
// routed subinterface (address / table / mtu). Returns 0 if bondIfID is not a
// bond, else the subinterface's logical id.
func (dp *Dataplane) AddBondSubif(bondIfID, vid uint16) uint16 {
	it := &dp.ifs
	if int(bondIfID) >= len(it.entries) || it.entries[bondIfID].bond == nil {
		return 0
	}
	bs := it.entries[bondIfID].bond
	primary := it.entries[bondIfID].port // control frames egress the primary member
	mac := it.entries[bondIfID].mac      // the subinterface sources from the bond MAC
	ifID := uint16(len(it.entries))
	it.entries = append(it.entries, ifEntry{port: primary, vlan: vid, mac: mac, bond: bs})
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
	for _, port := range bs.members { // tagged ingress on any member is this subinterface
		it.ensurePort(port)
		if it.vlans[port] == nil {
			it.vlans[port] = &vlanTable{}
		}
		it.vlans[port][vid&0xfff] = ifID + 1
	}
	bs.subs = append(bs.subs, bondSub{ifID: ifID, vid: vid})
	return ifID
}

// countRxPort tallies a received frame against its PHYSICAL ingress port, so a
// bond member's RX (which classifies to the bond, not the member) is still
// visible per member. Guarded so a recirculated frame carrying a virtual InputIf
// (loopback/GRE re-injection) is ignored.
func (dp *Dataplane) countRxPort(port uint16, length uint64) {
	if dp.hasBond && int(port) < len(dp.RxPerPort) { // no cost without bonds
		dp.RxPerPort[port]++
		dp.RxBytesPerPort[port] += length
	}
}

// isBond reports whether a logical interface is a link bundle.
func (dp *Dataplane) isBond(ifID uint16) bool {
	return int(ifID) < len(dp.ifs.entries) && dp.ifs.entries[ifID].bond != nil
}

// BondMembers returns a bond's member physical ports (show / test helper).
func (dp *Dataplane) BondMembers(ifID uint16) []uint16 {
	if int(ifID) < len(dp.ifs.entries) {
		if bs := dp.ifs.entries[ifID].bond; bs != nil {
			return bs.members
		}
	}
	return nil
}

// SetBondMembers reconciles a bond's member set live (Phase 2). It re-points
// the untaggedIf classification for added/removed members and rebuilds the
// bucket table, keeping surviving members' flows on their existing port where
// possible (minimal disruption). Returns false if ifID is not a bond.
func (dp *Dataplane) SetBondMembers(ifID uint16, members []uint16) bool {
	if int(ifID) >= len(dp.ifs.entries) {
		return false
	}
	bs := dp.ifs.entries[ifID].bond
	if bs == nil {
		return false
	}
	old := map[uint16]bool{}
	for _, p := range bs.members {
		old[p] = true
	}
	want := map[uint16]bool{}
	for _, p := range members {
		want[p] = true
	}
	it := &dp.ifs
	bridged := int(ifID) < len(dp.ifL2Bd) && dp.ifL2Bd[ifID] != 0
	for _, p := range members { // added members: classify ingress as the bond
		if !old[p] {
			it.ensurePort(p)
			if bridged { // a bridged bond: the member's untagged ingress bridges as the bond
				it.untaggedIf[p] = 0
				it.l2Untagged[p] = ifID + 1
			} else {
				it.untaggedIf[p] = ifID + 1
				it.l2Untagged[p] = 0
			}
			dp.ClearInterfaceLinkLocal6(p) // the bond answers for the bundle now
			for _, sub := range bs.subs {  // and each subinterface's tagged ingress
				if it.vlans[p] == nil {
					it.vlans[p] = &vlanTable{}
				}
				it.vlans[p][sub.vid&0xfff] = sub.ifID + 1
			}
		}
	}
	for _, p := range bs.members { // removed members: restore their own ingress if
		if !want[p] {
			it.ensurePort(p)
			// Only what is still this bond's. A port that moved to another
			// bond or into a bridge in the same commit may have been written
			// by its new owner already (bridges are set before bonds, and
			// the bonds in name order), and is that owner's to classify.
			switch {
			case it.untaggedIf[p] == ifID+1:
				it.untaggedIf[p] = p + 1     // physical ifID == port
				dp.SetInterfaceLinkLocal6(p) // a routed link again, and IPv6 links have one
			case it.l2Untagged[p] == ifID+1: // it bridged as the bond: out of that bridge
				it.l2Untagged[p] = 0
				it.untaggedIf[p] = p + 1
				dp.SetInterfaceLinkLocal6(p)
			}
			// The LACP gates go unless another bond has the port now: no
			// one else would ever open them again.
			if !dp.inAnotherBond(p, ifID) {
				dp.setLACPRx(p, lacpRxOff)
				dp.setLACPTx(p, false)
			}
			for _, sub := range bs.subs { // drop this member's subinterface classification
				if it.vlans[p] != nil && it.vlans[p][sub.vid&0xfff] == sub.ifID+1 {
					it.vlans[p][sub.vid&0xfff] = 0
				}
			}
		}
	}
	bs.members = append([]uint16(nil), members...)
	if bs.lacp {
		// LACP decides who carries traffic: a member that stays keeps its
		// place, one that just joined waits for its negotiation.
		bs.active = keepMembers(bs.active, want)
		bs.collecting = keepMembers(bs.collecting, want)
		dp.applyLACP(bs)
	} else {
		bs.active = append([]uint16(nil), members...) // reset active to all; the monitor refines
	}
	bs.updateBuckets()
	if int(ifID) < len(it.entries) && len(members) > 0 {
		dp.setBondPort(ifID, members[0])
	}
	return true
}

// setBondPort names the member a bond's own frames leave on (an ARP or
// neighbor request and its answer), for the bond and for every VLAN on it. A
// VLAN used to keep the member the bond had when the VLAN was made: after
// that member lost its link or left the bond, the VLAN went on asking and
// answering through it.
func (dp *Dataplane) setBondPort(ifID, port uint16) {
	it := &dp.ifs
	it.entries[ifID].port = port
	for _, sub := range it.entries[ifID].bond.subs {
		if int(sub.ifID) < len(it.entries) {
			it.entries[sub.ifID].port = port
		}
	}
}

// inAnotherBond reports whether port is a member of a bond other than ifID.
// A bond's VLAN subinterfaces share its bondState and are the same bond.
func (dp *Dataplane) inAnotherBond(port, ifID uint16) bool {
	self := dp.ifs.entries[ifID].bond
	for i := range dp.ifs.entries {
		bs := dp.ifs.entries[i].bond
		if bs == nil || bs == self {
			continue
		}
		for _, m := range bs.members {
			if m == port {
				return true
			}
		}
	}
	return false
}

// keepMembers returns the ports of list that are still members.
func keepMembers(list []uint16, member map[uint16]bool) []uint16 {
	out := make([]uint16, 0, len(list))
	for _, p := range list {
		if member[p] {
			out = append(out, p)
		}
	}
	return out
}

// SetBondActive marks which of a bond's members are currently UP (Phase 3, link
// detection). It rebuilds the bucket table over the active subset with minimal
// disruption (only a member going down/up moves its ~1/K of flows) and points
// the bond's control-frame egress at the first active member. Empty active =>
// the bond is down (buckets empty; routed traffic drops at rewrite). active must
// be a subset of the configured members. Returns false if ifID is not a bond.
func (dp *Dataplane) SetBondActive(ifID uint16, active []uint16) bool {
	if int(ifID) >= len(dp.ifs.entries) {
		return false
	}
	bs := dp.ifs.entries[ifID].bond
	if bs == nil {
		return false
	}
	member := map[uint16]bool{}
	for _, p := range bs.members {
		member[p] = true
	}
	up := make([]uint16, 0, len(active))
	for _, p := range active { // keep config order, drop any non-member
		if member[p] {
			up = append(up, p)
		}
	}
	bs.active = up
	bs.updateBuckets()
	if bs.lacp {
		dp.applyLACP(bs) // a member that does not distribute sends nothing but LACP
	}
	if len(up) > 0 {
		dp.setBondPort(ifID, up[0]) // control frames egress a live member
	} else if len(bs.members) > 0 {
		dp.setBondPort(ifID, bs.members[0])
	}
	return true
}

// BondActive returns a bond's currently-up member ports (show / test helper).
func (dp *Dataplane) BondActive(ifID uint16) []uint16 {
	if int(ifID) < len(dp.ifs.entries) {
		if bs := dp.ifs.entries[ifID].bond; bs != nil {
			return bs.active
		}
	}
	return nil
}

// updateBuckets re-points the bucket table onto the current ACTIVE set with
// minimal disruption: a surviving member keeps up to its fair share of its
// current buckets; only buckets whose member left (or a surviving member's
// surplus) move, to give members their target share. So a member going up/down
// reshuffles ~1/K of flows, not the whole table (like the ECMP updateLB).
func (bs *bondState) updateBuckets() {
	if len(bs.active) == 0 {
		bs.buckets = nil
		return
	}
	T := lbTableSize(len(bs.active))
	if len(bs.buckets) != T { // active count crossed a power-of-2 boundary: full rebuild
		bs.rebuild()
		return
	}
	// target buckets per member: even split, the first `extra` members get one more.
	base, extra := T/len(bs.active), T%len(bs.active)
	target := make(map[uint16]int, len(bs.active))
	for i, p := range bs.active {
		target[p] = base
		if i < extra {
			target[p]++
		}
	}
	// pass 1: each surviving member keeps its first target[p] buckets; the rest
	// (its surplus, and any bucket whose member is now down) are freed for reuse.
	have := make(map[uint16]int, len(bs.active))
	free := make([]int, 0)
	for i, p := range bs.buckets {
		if have[p] < target[p] { // target[p] is 0 for a departed/down member
			have[p]++
		} else {
			free = append(free, i)
		}
	}
	// pass 2: hand the freed buckets to members still short of their target.
	fi := 0
	for _, p := range bs.active {
		for have[p] < target[p] && fi < len(free) {
			bs.buckets[free[fi]] = p
			fi++
			have[p]++
		}
	}
}
