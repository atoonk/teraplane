package dataplane

import "testing"

// bondRig builds a bond over k member ports (0..k-1) plus a host-facing ingress
// port k. The bond owns 10.0.9.1 with a static next-hop 10.0.9.2; 1.0.0.0/8
// routes via the bond, so traffic injected on the ingress port egresses the
// bond, load-balanced across the members. Returns dp, the bond ifID, ingress.
func bondRig(t *testing.T, k int) (dp *Dataplane, bondIf, ingress uint16) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: k + 1})
	members := make([]uint16, k)
	for i := 0; i < k; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		members[i] = uint16(i)
	}
	ingress = uint16(k)
	dp.SetPortMAC(ingress, [6]byte{2, 0, 0, 0, 0, 0xff})
	dp.SetInterfaceAddr(ingress, 0x0a000101) // 10.0.1.1 (host side)
	bondIf = dp.AddBond([6]byte{2, 0xb0, 0xbd, 0, 0, 1}, members)
	dp.SetInterfaceAddr(bondIf, 0x0a000901) // 10.0.9.1 (bond side)
	nh := uint32(0x0a000902)                // 10.0.9.2 next-hop reachable via the bond
	dp.AddNeighborStatic(bondIf, nh, [6]byte{2, 0xaa, 0, 0, 0, 1})
	dp.AddRouteV4(0x01000000, 8, nh, bondIf) // 1.0.0.0/8 via the bond
	return dp, bondIf, ingress
}

// TestBondDistributesAndPins: many flows spread across all member ports, and
// each flow deterministically pins to one member (re-injecting is identical).
func TestBondDistributesAndPins(t *testing.T) {
	const K = 3
	dp, _, ingress := bondRig(t, K)
	byPort := map[uint16]int{}
	const N = 600
	for i := 0; i < N; i++ {
		src := flowSrc(i)
		sport := uint16(1024 + i)
		pkt := mkV4Flow(0x01020304, src, sport, 80, 6)
		out, meta := inject(t, dp, ingress, pkt)
		if out == nil {
			t.Fatalf("flow %d dropped: %v", i, dp.Drops)
		}
		if int(meta.OutputIf) >= K {
			t.Fatalf("flow %d egressed non-member port %d", i, meta.OutputIf)
		}
		byPort[meta.OutputIf]++
		out2, meta2 := inject(t, dp, ingress, pkt) // same flow must pin to same member
		if out2 == nil || meta2.OutputIf != meta.OutputIf {
			t.Fatalf("flow %d not pinned: %d then %d", i, meta.OutputIf, meta2.OutputIf)
		}
	}
	for m := uint16(0); m < K; m++ {
		if byPort[m] == 0 {
			t.Fatalf("member port %d received no traffic", m)
		}
		if byPort[m] < N/10 {
			t.Errorf("member %d starved: %d/%d (<10%%)", m, byPort[m], N)
		}
	}
}

// TestBondEgressUsesBondMAC: every member egresses with the bond's own source
// MAC (a Linux-bond "on" mode property) and the next-hop's dst MAC, so a plain
// L2 switch sees one stable MAC regardless of which link a frame took.
func TestBondEgressUsesBondMAC(t *testing.T) {
	dp, _, ingress := bondRig(t, 3)
	wantSrc := [6]byte{2, 0xb0, 0xbd, 0, 0, 1} // the bond MAC
	wantDst := [6]byte{2, 0xaa, 0, 0, 0, 1}    // the next-hop MAC
	for i := 0; i < 60; i++ {
		pkt := mkV4Flow(0x01020304, flowSrc(i), uint16(1024+i), 80, 6)
		out, _ := inject(t, dp, ingress, pkt)
		if out == nil {
			t.Fatalf("flow %d dropped", i)
		}
		var dst, src [6]byte
		copy(dst[:], out[0:6])
		copy(src[:], out[6:12])
		if src != wantSrc {
			t.Fatalf("flow %d src MAC %x, want the bond MAC %x", i, src, wantSrc)
		}
		if dst != wantDst {
			t.Fatalf("flow %d dst MAC %x, want the next-hop MAC %x", i, dst, wantDst)
		}
	}
}

// TestBondSubinterfaceTagsAndSpreads: a routed 802.1Q subinterface of a bond
// (bond0.<vid>) tags its egress with the VID, sources from the bond MAC, and
// load-balances the tagged frames across the members with per-flow stickiness,
// exactly like the bond itself.
func TestBondSubinterfaceTagsAndSpreads(t *testing.T) {
	const K = 3
	dp, bondIf, ingress := bondRig(t, K)
	const vid = 100
	sub := dp.AddBondSubif(bondIf, vid)
	if sub == 0 {
		t.Fatal("AddBondSubif returned 0 (not a bond?)")
	}
	dp.SetInterfaceAddr(sub, 0x0a000701) // 10.0.7.1 on bond0.100
	nh := uint32(0x0a000702)             // 10.0.7.2 reachable via the subinterface
	dp.AddNeighborStatic(sub, nh, [6]byte{2, 0xaa, 0, 0, 0, 2})
	dp.AddRouteV4(0x02000000, 8, nh, sub) // 2.0.0.0/8 via bond0.100
	wantSrc := [6]byte{2, 0xb0, 0xbd, 0, 0, 1}
	byPort := map[uint16]int{}
	const N = 300
	for i := 0; i < N; i++ {
		src := flowSrc(i)
		pkt := mkV4Flow(0x02030405, src, uint16(1024+i), 80, 6)
		out, meta := inject(t, dp, ingress, pkt)
		if out == nil {
			t.Fatalf("flow %d dropped: %v", i, dp.Drops)
		}
		if int(meta.OutputIf) >= K {
			t.Fatalf("flow %d egressed non-member port %d", i, meta.OutputIf)
		}
		var esrc [6]byte
		copy(esrc[:], out[6:12])
		if esrc != wantSrc {
			t.Fatalf("flow %d src MAC %x, want the bond MAC %x", i, esrc, wantSrc)
		}
		if out[12] != 0x81 || out[13] != 0x00 {
			t.Fatalf("flow %d egress not 802.1Q-tagged: %02x%02x", i, out[12], out[13])
		}
		if got := (uint16(out[14])<<8 | uint16(out[15])) & 0xfff; got != vid {
			t.Fatalf("flow %d egress VID %d, want %d", i, got, vid)
		}
		byPort[meta.OutputIf]++
		out2, meta2 := inject(t, dp, ingress, pkt)
		if out2 == nil || meta2.OutputIf != meta.OutputIf {
			t.Fatalf("flow %d not pinned: %d then %d", i, meta.OutputIf, meta2.OutputIf)
		}
	}
	for m := uint16(0); m < K; m++ {
		if byPort[m] == 0 {
			t.Fatalf("subinterface egress: member %d carried no tagged traffic", m)
		}
	}
}

// TestBondSubinterfaceRxOnAnyMember: a VID-tagged frame addressed to the
// subinterface, arriving on ANY member, classifies as bond0.<vid> and is
// delivered locally (the router answers ICMP echo to its own address). This
// proves each member's vlans[member][vid] points at the subinterface.
func TestBondSubinterfaceRxOnAnyMember(t *testing.T) {
	const K = 3
	dp, bondIf, _ := bondRig(t, K)
	const vid = 100
	sub := dp.AddBondSubif(bondIf, vid)
	dp.SetInterfaceAddr(sub, 0x0a000701) // 10.0.7.1 on bond0.100
	bondMAC := [6]byte{2, 0xb0, 0xbd, 0, 0, 1}
	for m := uint16(0); m < K; m++ {
		// a tagged ICMP echo request to 10.0.7.1 arriving on member m
		echo := mkEchoReq(bondMAC, [6]byte{2, 0, 0, 0, 0, 0x55}, vid, 0x0a000705, 0x0a000701)
		out, meta := inject(t, dp, m, echo)
		if int(meta.InputIf) != int(sub) {
			t.Fatalf("member %d: tagged frame classified as if %d, want subinterface %d", m, meta.InputIf, sub)
		}
		if out == nil {
			t.Fatalf("member %d: no echo reply for the subinterface address", m)
		}
		if out[12] != 0x81 || (uint16(out[14])<<8|uint16(out[15]))&0xfff != vid {
			t.Fatalf("member %d: echo reply not tagged for VID %d", m, vid)
		}
	}
}

// TestBondBridgeMemberEgressHashes: a bond that is an L2 bridge member
// load-balances bridged egress across its members. hostA is learned behind the
// bond; many flows to it from the access port bridge out the bond, each hashed
// to a member port (not the bond's logical id, not one fixed port).
func TestBondBridgeMemberEgressHashes(t *testing.T) {
	const K = 2
	dp := NewForwarder(Config{Routes: -1, Outputs: K + 1})
	members := []uint16{0, 1}
	for i := 0; i < K; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
	}
	acc := dp.AddInterface(uint16(K), 0) // access port
	dp.SetPortMAC(uint16(K), [6]byte{2, 0, 0, 0, 0, 0xaa})
	bondIf := dp.AddBond([6]byte{2, 0xb0, 0xbd, 0, 0, 1}, members)
	dp.SetInterfaceL2Bridge(bondIf, 1) // both into one domain
	dp.SetInterfaceL2Bridge(acc, 1)
	ha := [6]byte{0x0a, 0, 0, 0, 0, 0x10} // behind the bond
	hb := [6]byte{0x0b, 0, 0, 0, 0, 0x20} // on the access port
	// learn hostA on the bond: a frame from ha arriving on a member
	learn := mkV4Flow(0x0a000520, 0x0a000510, 1, 9, 17)
	copy(learn[0:6], hb[:])
	copy(learn[6:12], ha[:])
	injectAll(t, dp, members[0], learn)
	// now many hostB->hostA flows on the access port bridge out the bond
	byPort := map[uint16]int{}
	for i := 0; i < 200; i++ {
		pkt := mkV4Flow(0x0a000510, 0x0a000520, uint16(1024+i), 9, 17) // 10.0.5.20 -> .10
		copy(pkt[0:6], ha[:])
		copy(pkt[6:12], hb[:])
		outs, metas := injectAll(t, dp, uint16(K), pkt)
		if len(metas) != 1 || outs == nil {
			t.Fatalf("flow %d: expected one bridged egress, got %d", i, len(metas))
		}
		if int(metas[0].OutputIf) >= K {
			t.Fatalf("flow %d egressed if %d, want a member port (< %d)", i, metas[0].OutputIf, K)
		}
		byPort[metas[0].OutputIf]++
	}
	for m := uint16(0); m < K; m++ {
		if byPort[m] == 0 {
			t.Fatalf("bridged bond egress: member %d carried no traffic (spread failed)", m)
		}
	}
}

// TestBondLinkDownRebalance: marking a member down (SetBondActive) shifts its
// flows to the up members and puts none on the down one; marking it up again
// restores it. Surviving members mostly keep their flows (consistent hashing).
func TestBondLinkDownRebalance(t *testing.T) {
	dp, bondIf, ingress := bondRig(t, 3)
	const N = 600
	flow := func(i int) []byte {
		return mkV4Flow(0x01020304, flowSrc(i), uint16(1024+i), 80, 6)
	}
	mapFlows := func() map[int]uint16 {
		m := map[int]uint16{}
		for i := 0; i < N; i++ {
			out, meta := inject(t, dp, ingress, flow(i))
			if out == nil {
				t.Fatalf("flow %d dropped", i)
			}
			m[i] = meta.OutputIf
		}
		return m
	}
	before := mapFlows()
	// member port 2 goes down
	if !dp.SetBondActive(bondIf, []uint16{0, 1}) {
		t.Fatal("SetBondActive failed")
	}
	after := mapFlows()
	moved := 0
	for i := 0; i < N; i++ {
		if after[i] == 2 {
			t.Fatalf("flow %d still egresses the down member 2", i)
		}
		if after[i] != before[i] {
			moved++
		}
	}
	if moved > N*55/100 {
		t.Fatalf("link-down moved %d/%d flows (>55%%): not minimal-disruption", moved, N)
	}
	// member 2 comes back up: it carries traffic again
	dp.SetBondActive(bondIf, []uint16{0, 1, 2})
	back := mapFlows()
	on2 := 0
	for i := 0; i < N; i++ {
		if back[i] == 2 {
			on2++
		}
	}
	if on2 == 0 {
		t.Fatal("member 2 got no traffic after coming back up")
	}
}

// TestBondAllDownDrops: with every member down the bond is down — routed traffic
// to it is dropped (no member to egress), not misdirected.
func TestBondAllDownDrops(t *testing.T) {
	dp, bondIf, ingress := bondRig(t, 2)
	dp.SetBondActive(bondIf, nil) // both members down
	drops0 := dp.Drops[ErrNoInterface]
	for i := 0; i < 40; i++ {
		pkt := mkV4Flow(0x01020304, flowSrc(i), uint16(1024+i), 80, 6)
		out, _ := inject(t, dp, ingress, pkt)
		if out != nil {
			t.Fatalf("flow %d egressed a down bond", i)
		}
	}
	if dp.Drops[ErrNoInterface] <= drops0 {
		t.Fatalf("no-interface drops did not increase (bond-down not counted)")
	}
	// bring one member up: traffic flows again on that member
	dp.SetBondActive(bondIf, []uint16{1})
	out, meta := inject(t, dp, ingress, mkV4Flow(0x01020304, 0x14000099, 1, 80, 6))
	if out == nil || meta.OutputIf != 1 {
		t.Fatalf("after one member up, flow egress = %v (want port 1)", meta.OutputIf)
	}
}

// TestBondMemberChangeMinimalDisruption: removing a member moves only that
// member's flows (about 1/K); adding it back moves about 1/K again. Surviving
// members' flows stay put — the consistent-hash property.
func TestBondMemberChangeMinimalDisruption(t *testing.T) {
	dp, bondIf, ingress := bondRig(t, 3)
	const N = 600
	flow := func(i int) []byte {
		return mkV4Flow(0x01020304, flowSrc(i), uint16(1024+i), 80, 6)
	}
	mapFlows := func() map[int]uint16 {
		m := map[int]uint16{}
		for i := 0; i < N; i++ {
			out, meta := inject(t, dp, ingress, flow(i))
			if out == nil {
				t.Fatalf("flow %d dropped", i)
			}
			m[i] = meta.OutputIf
		}
		return m
	}
	before := mapFlows()
	// remove member port 2 (keep 0,1)
	if !dp.SetBondMembers(bondIf, []uint16{0, 1}) {
		t.Fatal("SetBondMembers failed")
	}
	after := mapFlows()
	moved, toGone := 0, 0
	for i := 0; i < N; i++ {
		if after[i] == 2 {
			toGone++ // no flow may egress the removed member
		}
		if after[i] != before[i] {
			moved++
		}
	}
	if toGone != 0 {
		t.Fatalf("%d flows still egress the removed member 2", toGone)
	}
	// only the removed member's ~1/3 of flows should have moved; a full reshuffle
	// (moving >~half) would mean the hash wasn't consistent.
	if moved > N*55/100 {
		t.Fatalf("member removal moved %d/%d flows (>55%%): not minimal-disruption", moved, N)
	}
	// both remaining members still carry traffic
	c0, c1 := 0, 0
	for i := 0; i < N; i++ {
		switch after[i] {
		case 0:
			c0++
		case 1:
			c1++
		}
	}
	if c0 == 0 || c1 == 0 {
		t.Fatalf("after removal a surviving member is idle: p0=%d p1=%d", c0, c1)
	}
}

// A member moves from one bond to another in one commit. The runner
// reconciles the bonds in name order, so the bond that gains the port may be
// written before the bond that loses it; the loser must not take back a port
// that is someone else's by then.
func TestBondMemberMovesToAnotherBond(t *testing.T) {
	for _, lacp := range []bool{false, true} {
		dp := NewForwarder(Config{Routes: -1, Outputs: 4})
		for p := uint16(0); p < 3; p++ {
			dp.SetPortMAC(p, [6]byte{2, 0, 0, 0, 0, byte(p + 1)})
		}
		a := dp.AddBond([6]byte{2, 0xb0, 0xbd, 0, 0, 1}, []uint16{0})
		z := dp.AddBond([6]byte{2, 0xb0, 0xbd, 0, 0, 2}, []uint16{1, 2})
		subA := dp.AddBondSubif(a, 100)
		dp.AddBondSubif(z, 100)
		if lacp {
			dp.SetBondLACP(a, true, []uint16{0})
			dp.SetBondLACP(z, true, []uint16{1, 2})
		}
		// The gaining bond first, as bondA sorts before bondZ.
		dp.SetBondMembers(a, []uint16{0, 1})
		if lacp {
			dp.SetBondLACP(a, true, []uint16{0})
		}
		dp.SetBondMembers(z, []uint16{2})

		if got := dp.ifs.untaggedIf[1]; got != a+1 {
			t.Errorf("lacp=%v: untagged frames on the moved port go to interface %d, want the new bond %d", lacp, got-1, a)
		}
		if got := dp.ifs.vlans[1][100]; got != subA+1 {
			t.Errorf("lacp=%v: VLAN 100 on the moved port goes to interface %d, want the new bond's %d", lacp, got-1, subA)
		}
		if lacp {
			if int(1) >= len(dp.lacpRx) || dp.lacpRx[1] != lacpRxBlocked {
				t.Errorf("lacp=%v: the moved port has lost its LACP receive gate", lacp)
			}
			if int(1) >= len(dp.lacpTx) || !dp.lacpTx[1] {
				t.Errorf("lacp=%v: the moved port has lost its LACP transmit gate", lacp)
			}
		}
		if ll := dp.ifs.entries[1].ll6; ll != (IP6{}) {
			t.Errorf("lacp=%v: the moved port has a link-local of its own again", lacp)
		}
	}
}

// A member of an LACP bond that had no partner (its ingress and egress
// blocked) becomes a bridge port of its own in one commit. Bridges are set
// before bonds, so the port is no longer the bond's to classify when the bond
// lets it go; its LACP gates must go all the same, for nothing would open
// them again.
func TestBondMemberMovesIntoABridge(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	for p := uint16(0); p < 3; p++ {
		dp.SetPortMAC(p, [6]byte{2, 0, 0, 0, 0, byte(p + 1)})
	}
	b := dp.AddBond([6]byte{2, 0xb0, 0xbd, 0, 0, 1}, []uint16{0, 1})
	dp.SetBondLACP(b, true, []uint16{0}) // port 1 hears no partner: blocked
	dp.SetBondActive(b, []uint16{0})
	if len(dp.lacpRx) < 2 || len(dp.lacpTx) < 2 {
		t.Fatalf("setup: port 1 has no gate")
	}
	if dp.lacpRx[1] != lacpRxBlocked || !dp.lacpTx[1] {
		t.Fatalf("setup: port 1 is not gated (rx %v, tx %v)", dp.lacpRx[1], dp.lacpTx[1])
	}
	dp.SetInterfaceL2Bridge(2, 7)
	dp.SetInterfaceL2Bridge(1, 7) // the bridge first
	dp.SetBondMembers(b, []uint16{0})

	if dp.lacpRx[1] != lacpRxOff {
		t.Errorf("the port that left the bond still has its LACP receive gate")
	}
	if dp.lacpTx[1] {
		t.Errorf("the port that left the bond still has its LACP transmit gate")
	}
	if got := dp.ifs.l2Untagged[1]; got != 1+1 {
		t.Errorf("the port bridges as interface %d, want itself", int(got)-1)
	}
	if got := dp.ifs.untaggedIf[1]; got != 0 {
		t.Errorf("the bridged port is routed as interface %d", int(got)-1)
	}
}

// A port leaves an LACP bond that has a VLAN subinterface. The subinterface
// shares the bond's state and is the same bond, not another one that still
// has the port: the port's gates must go, or it stays blocked for good.
func TestBondMemberLeavesABondWithAVLAN(t *testing.T) {
	for _, bridge := range []bool{false, true} {
		dp := NewForwarder(Config{Routes: -1, Outputs: 4})
		for p := uint16(0); p < 3; p++ {
			dp.SetPortMAC(p, [6]byte{2, 0, 0, 0, 0, byte(p + 1)})
		}
		b := dp.AddBond([6]byte{2, 0xb0, 0xbd, 0, 0, 1}, []uint16{0, 1})
		if dp.AddBondSubif(b, 100) == 0 {
			t.Fatal("setup: no subinterface")
		}
		dp.SetBondLACP(b, true, []uint16{0}) // port 1 hears no partner: blocked
		dp.SetBondActive(b, []uint16{0})
		if dp.lacpRx[1] != lacpRxBlocked || !dp.lacpTx[1] {
			t.Fatalf("setup: port 1 is not gated (rx %v, tx %v)", dp.lacpRx[1], dp.lacpTx[1])
		}
		if bridge {
			dp.SetInterfaceL2Bridge(2, 7)
			dp.SetInterfaceL2Bridge(1, 7)
		}
		dp.SetBondMembers(b, []uint16{0})
		if dp.lacpRx[1] != lacpRxOff || dp.lacpTx[1] {
			t.Errorf("into a bridge %v: the port that left still has its LACP gates (rx %v, tx %v)",
				bridge, dp.lacpRx[1], dp.lacpTx[1])
		}
	}
}

// A bond that is a bridge port loses a member, then gains one. The member
// that left must not go on bridging as the bond, and the one that joined
// must bridge as the bond rather than be routed as it.
func TestBridgedBondMemberLeavesAndJoins(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	for p := uint16(0); p < 4; p++ {
		dp.SetPortMAC(p, [6]byte{2, 0, 0, 0, 0, byte(p + 1)})
	}
	b := dp.AddBond([6]byte{2, 0xb0, 0xbd, 0, 0, 1}, []uint16{0, 1})
	dp.SetInterfaceL2Bridge(b, 7)
	dp.SetInterfaceL2Bridge(2, 7)

	dp.SetBondMembers(b, []uint16{0})
	if got := dp.ifs.l2Untagged[1]; got != 0 {
		t.Errorf("the port that left still bridges as interface %d", int(got)-1)
	}
	if got := dp.ifs.untaggedIf[1]; got != 1+1 {
		t.Errorf("the port that left is interface %d on ingress, want itself", int(got)-1)
	}
	if got := dp.ifs.l2Untagged[0]; got != b+1 {
		t.Errorf("the member that stayed bridges as interface %d, want the bond", int(got)-1)
	}

	dp.SetBondMembers(b, []uint16{0, 3})
	if got := dp.ifs.l2Untagged[3]; got != b+1 {
		t.Errorf("the port that joined bridges as interface %d, want the bond %d", int(got)-1, b)
	}
	if got := dp.ifs.untaggedIf[3]; got != 0 {
		t.Errorf("the port that joined a bridged bond is routed as interface %d", int(got)-1)
	}
}
