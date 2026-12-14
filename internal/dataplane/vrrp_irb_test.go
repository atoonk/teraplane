package dataplane

import (
	"encoding/binary"
	"testing"
)

// VRRP on an IRB: the gateway of a bridge domain. What differs from a routed
// port is all in how frames get to and from the interface. Advertisements
// arrive through the bridge, the virtual MAC has to lead to the IRB while
// this router is Active and to the other router while it is not, and what
// VRRP sends goes into the bridge domain, not out a port.

const irbVIP = 0x0a0000fe // 10.0.0.254, in the IRB's subnet

func irbGroup(active bool) []VRRPGroup {
	return []VRRPGroup{{VRID: vrVRID, Addrs4: []uint32{irbVIP}, Active: active, Accept: true}}
}

func irbVRRPRig(t *testing.T, vlan uint16) (*Dataplane, uint16, *vrSink) {
	t.Helper()
	dp, bvi := irbHome(t, vlan)
	sink := &vrSink{}
	dp.SetVRRPSink(sink)
	free := dp.Pool.NumFree()
	t.Cleanup(func() {
		if got := dp.Pool.NumFree(); got != free {
			t.Errorf("buffers leaked: %d free, %d before the test", got, free)
		}
	})
	return dp, bvi, sink
}

// An advertisement from the other router arrives on a bridge member. VRRP
// gets it, as arriving on the IRB, and the bridge still carries it to the
// other members: a third router of the group may be behind one of them.
func TestVRRPOnIRBHearsAdvertisements(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		dp, bvi, sink := irbVRRPRig(t, vlan)
		dp.SetVRRP(bvi, irbGroup(false))
		outs, metas := injectAll(t, dp, 0, vrAdvert4(vlan))
		if len(sink.pkts) != 1 || sink.ifs[0] != bvi {
			t.Fatalf("vlan %d: VRRP got %d advertisements on %v, want one on the IRB %d (drops %v)", vlan, len(sink.pkts), sink.ifs, bvi, dp.Drops)
		}
		if sink.pkts[0][9] != protoVRRP {
			t.Fatalf("vlan %d: what VRRP got does not start at the IP header: %x", vlan, sink.pkts[0][:20])
		}
		if len(outs) != 1 || metas[0].OutputIf != 1 {
			t.Fatalf("vlan %d: the advertisement went to %d members, want the one other member", vlan, len(outs))
		}
		// Without a virtual router on the IRB nothing is taken.
		dp.SetVRRP(bvi, nil)
		sink.pkts = nil
		injectAll(t, dp, 0, vrAdvert4(vlan))
		if len(sink.pkts) != 0 {
			t.Fatalf("vlan %d: an advertisement was taken on an IRB without vrrp", vlan)
		}
	}
}

// While Backup, the virtual MAC belongs to the other router. A host's frame
// for it is switched toward the port that router was heard on and is never
// routed here, even though this router has the same route.
func TestVRRPOnIRBBackupSwitchesTheVirtualMAC(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	dp.SetVRRP(bvi, irbGroup(false))
	toWAN := mkIP4(vrMAC4, hostA, 0, hostIP, wanDst, 17, []byte{1, 2, 3, 4})

	// Not heard yet: unknown unicast, flooded to the other member only.
	outs, metas := injectAll(t, dp, 0, toWAN)
	if len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatalf("before the Active Router is heard: %d copies (%v), want one, to member 1", len(outs), metas)
	}
	// The Active Router advertises from the virtual MAC, on member 1.
	injectAll(t, dp, 1, vrAdvert4(0))
	if id, ok := dp.LookupL2Fib(1, vrMAC4); !ok || id == bvi {
		t.Fatalf("the virtual MAC is on interface %d (%v), want the member where the Active Router is", id, ok)
	}
	outs, metas = injectAll(t, dp, 0, toWAN)
	if len(outs) != 1 || metas[0].OutputIf != 1 || string(outs[0]) != string(toWAN) {
		t.Fatalf("a frame for the virtual MAC: %d copies, want it switched unchanged to member 1", len(outs))
	}
	// An ARP request for the virtual address is the Active Router's to answer.
	outs, _ = injectAll(t, dp, 0, mkArpReq(hostA, 0, hostIP, irbVIP))
	if arpReplyIn(outs) != nil {
		t.Fatal("a Backup answered ARP for the virtual address")
	}
}

// Becoming Active moves the virtual MAC to the IRB at once, over what the
// bridge learned from the old Active Router, and nothing the old one still
// sends moves it back. Going Backup hands it back to learning.
func TestVRRPOnIRBActiveRoutesTheVirtualMAC(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	dp.SetVRRP(bvi, irbGroup(false))
	injectAll(t, dp, 1, vrAdvert4(0)) // learned on member 1
	toWAN := mkIP4(vrMAC4, hostA, 0, hostIP, wanDst, 17, []byte{1, 2, 3, 4})

	dp.SetVRRP(bvi, irbGroup(true))
	if id, ok := dp.LookupL2Fib(1, vrMAC4); !ok || id != bvi {
		t.Fatalf("Active: the virtual MAC is on interface %d (%v), want the IRB %d", id, ok, bvi)
	}
	if out, meta := inject(t, dp, 0, toWAN); out == nil || meta.OutputIf != 2 {
		t.Fatalf("Active: a frame for the virtual MAC was not routed to the WAN (drops %v)", dp.Drops)
	}
	// A late advertisement of the old Active Router must not take it back.
	injectAll(t, dp, 1, vrAdvert4(0))
	if id, _ := dp.LookupL2Fib(1, vrMAC4); id != bvi {
		t.Fatalf("the old Active Router's advertisement moved the virtual MAC to interface %d", id)
	}
	// ARP for the virtual address: answered from the virtual MAC, into the
	// bridge toward the host.
	outs, metas := injectAll(t, dp, 0, mkArpReq(hostA, 0, hostIP, irbVIP))
	var reply []byte
	for i, o := range outs {
		if binary.BigEndian.Uint16(o[12:14]) == etherTypeARP && binary.BigEndian.Uint16(o[14+6:14+8]) == arpOpReply {
			if metas[i].OutputIf != 0 {
				t.Fatalf("the ARP reply left on port %d, want the host's member 0", metas[i].OutputIf)
			}
			reply = o
		}
	}
	if reply == nil {
		t.Fatalf("Active: no ARP reply for the virtual address (drops %v)", dp.Drops)
	}
	if [6]byte(reply[14+8:14+14]) != vrMAC4 {
		t.Fatalf("the ARP reply says %x, want the virtual MAC %x", reply[14+8:14+14], vrMAC4)
	}

	// Backup again: the entry goes, and the next advertisement teaches the
	// bridge where the new Active Router is.
	dp.SetVRRP(bvi, irbGroup(false))
	if id, ok := dp.LookupL2Fib(1, vrMAC4); ok {
		t.Fatalf("Backup: the virtual MAC is still in the MAC table, on interface %d", id)
	}
	if outs, metas := injectAll(t, dp, 0, toWAN); len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatalf("Backup: a frame for the virtual MAC: %d copies, want one flooded to member 1 and none routed", len(outs))
	}
	injectAll(t, dp, 1, vrAdvert4(0))
	if id, ok := dp.LookupL2Fib(1, vrMAC4); !ok || id == bvi {
		t.Fatalf("Backup: the virtual MAC is on interface %d (%v), want the member the Active Router is behind", id, ok)
	}
	if outs, metas := injectAll(t, dp, 0, toWAN); len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatalf("Backup: a frame for the virtual MAC: %d copies, want it switched to member 1", len(outs))
	}
}

// What VRRP sends on an IRB goes to every member of the bridge domain, with
// the member's own tag. The runner builds the frame untagged.
func TestVRRPOnIRBSendsIntoTheBridge(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		dp, bvi, _ := irbVRRPRig(t, vlan)
		dp.SetVRRP(bvi, irbGroup(true))
		var outs [][]byte
		var ports []uint16
		dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
			outs = append(outs, append([]byte(nil), b...))
			ports = append(ports, m.OutputIf)
		}
		adv := vrAdvert4(0)
		dp.TxSlow([]RawFrame{{Port: bvi, Data: adv}})
		dp.RunPending()
		dp.TxHook = nil
		if len(outs) != 2 || ports[0] == ports[1] {
			t.Fatalf("vlan %d: the advertisement left on ports %v, want both members (drops %v)", vlan, ports, dp.Drops)
		}
		for _, o := range outs {
			l3 := EthHeaderLen
			if vlan != 0 {
				if binary.BigEndian.Uint16(o[12:14]) != EtherTypeVlan || binary.BigEndian.Uint16(o[14:16])&0xfff != vlan {
					t.Fatalf("vlan %d: a member sent it without its tag: %x", vlan, o[:18])
				}
				l3 += VlanTagLen
			}
			if [6]byte(o[6:12]) != vrMAC4 || string(o[l3:]) != string(adv[EthHeaderLen:]) {
				t.Fatalf("vlan %d: the frame was changed on the way out: %x", vlan, o)
			}
		}
		// A unicast frame for a host the bridge knows goes to that member alone.
		injectAll(t, dp, 0, mkArpReq(hostA, vlan, hostIP, gwIP))
		outs, ports = nil, nil
		dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) { ports = append(ports, m.OutputIf) }
		uni := append([]byte(nil), adv...)
		copy(uni[0:6], hostA[:])
		dp.TxSlow([]RawFrame{{Port: bvi, Data: uni}})
		dp.RunPending()
		dp.TxHook = nil
		if len(ports) != 1 || ports[0] != 0 {
			t.Fatalf("vlan %d: a frame for a known host left on ports %v, want member 0 alone", vlan, ports)
		}
	}
}

// An IRB taken out of its domain takes the virtual MAC with it, and brings
// it back when it returns.
func TestVRRPOnIRBFollowsTheGatewayInAndOut(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	dp.SetVRRP(bvi, irbGroup(true))
	dp.DetachBVI(1)
	if id, ok := dp.LookupL2Fib(1, vrMAC4); ok {
		t.Fatalf("detached: the virtual MAC is still in the MAC table, on interface %d", id)
	}
	dp.TxSlow([]RawFrame{{Port: bvi, Data: vrAdvert4(0)}})
	dp.RunPending()
	if dp.AddBVI(1, bviMAC) != bvi {
		t.Fatal("the domain's IRB came back as another interface")
	}
	if id, ok := dp.LookupL2Fib(1, vrMAC4); !ok || id != bvi {
		t.Fatalf("attached again: the virtual MAC is on interface %d (%v), want the IRB", id, ok)
	}
}

// The LAN's stations cannot crowd the gateway out of the MAC table: a router
// that takes over with the table as full as learning can make it still routes
// the frames for its virtual MAC.
func TestVRRPOnIRBTakesOverWithAFullMACTable(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	dp.SetVRRP(bvi, irbGroup(false))
	bcast := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	for i := uint32(0); dp.L2.LearnFull == 0; i++ {
		if i > l2FibSlots {
			t.Fatal("the MAC table never filled")
		}
		src := [6]byte{0x02, 0xbb, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)}
		injectAll(t, dp, 0, mkIP4(bcast, src, 0, hostIP, 0x0a0000ff, 17, []byte{1}))
	}
	dp.SetVRRP(bvi, irbGroup(true))
	if id, ok := dp.LookupL2Fib(1, vrMAC4); !ok || id != bvi || dp.L2.OwnFull != 0 {
		t.Fatalf("the virtual MAC is on interface %d (%v), want the IRB %d; own-full %d", id, ok, bvi, dp.L2.OwnFull)
	}
	_, metas := injectAll(t, dp, 0, mkIP4(vrMAC4, hostA, 0, hostIP, wanDst, 17, []byte{1, 2, 3, 4}))
	if len(metas) != 1 || metas[0].OutputIf != 2 {
		t.Fatalf("a frame for the virtual MAC was not routed to the WAN: %v", metas)
	}
	// A gateway added to a full table has its MAC too.
	other := [6]byte{0x02, 0xcc, 0, 0, 0, 9}
	bvi2 := dp.AddBVI(9, other)
	if id, ok := dp.LookupL2Fib(9, other); !ok || id != bvi2 {
		t.Fatalf("a new gateway's MAC is on interface %d (%v), want %d", id, ok, bvi2)
	}
	// The reserve is the router's alone: a station entry still finds no room.
	before := dp.L2.LearnFull
	dp.AddL2FibStatic(1, [6]byte{0x02, 0xdd, 0, 0, 0, 1}, 1)
	if dp.L2.LearnFull != before+1 {
		t.Fatal("a static station entry was admitted into the router's own reserve")
	}
	// With the reserve gone too, the failure is counted, not silent.
	for i := 0; dp.l2fib.count < l2FibOwnLoad; i++ {
		dp.l2fib.insertOwn(l2Key(40, uint64(i+1)), bvi)
	}
	dp.SetVRRP(bvi, append(irbGroup(true), VRRPGroup{VRID: vrVRID + 1, Addrs4: []uint32{irbVIP - 1}, Active: true}))
	if dp.L2.OwnFull != 1 {
		t.Fatalf("own-full is %d after a virtual MAC found no room, want 1", dp.L2.OwnFull)
	}
}

// A static station entry (EVPN's, for a MAC a remote VTEP announces) neither
// replaces nor removes an entry of the gateway's own: its MAC, or the MAC of
// a virtual router this router is Active for.
func TestVRRPOnIRBStationEntriesLeaveTheGatewayAlone(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	dp.SetVRRP(bvi, irbGroup(true))
	for _, mac := range [][6]byte{vrMAC4, bviMAC} {
		dp.AddL2FibStatic(1, mac, 1)
		if id, _ := dp.LookupL2Fib(1, mac); id != bvi {
			t.Fatalf("%x: a station entry moved the gateway's MAC to interface %d", mac, id)
		}
		dp.DeleteL2Fib(1, mac)
		if id, ok := dp.LookupL2Fib(1, mac); !ok || id != bvi {
			t.Fatalf("%x: a station withdrawal removed the gateway's MAC (%d, %v)", mac, id, ok)
		}
	}
	// While Backup the virtual MAC is a station like any other.
	dp.SetVRRP(bvi, irbGroup(false))
	dp.AddL2FibStatic(1, vrMAC4, 1)
	if id, ok := dp.LookupL2Fib(1, vrMAC4); !ok || id != 1 {
		t.Fatalf("Backup: the station entry is on interface %d (%v), want member 1", id, ok)
	}
	dp.DeleteL2Fib(1, vrMAC4)
	if _, ok := dp.LookupL2Fib(1, vrMAC4); ok {
		t.Fatal("Backup: the station entry was not withdrawn")
	}
}

// The IRB's output filter is for what the router forwards into the LAN. The
// router's own advertisements pass it, as they do on a routed port: a filter
// that took them would leave every router of the group Active.
func TestVRRPOnIRBOutputFilterDoesNotSeeAdvertisements(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	dp.SetVRRP(bvi, irbGroup(true))
	dp.SetACL(ACLConfig{MaxIf: bvi, HasOut: true,
		Attach: map[uint16]ACLAttach{bvi: {Egress: []string{"lan-out"}}},
		Filters: []ACLSpec{{Name: "lan-out", HasDefault: true, DefaultPermit: false,
			Rules: []ACLRuleSpec{{Name: "tcp", Proto: 6, Disp: ACLPermit}}}}})
	sent := 0
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) { sent++ }
	defer func() { dp.TxHook = nil }()
	dp.TxSlow([]RawFrame{{Port: bvi, Data: vrAdvert4(0)}})
	dp.RunPending()
	if sent != 2 || dp.Drops[ErrACLDeny] != 0 {
		t.Fatalf("the advertisement left on %d members with %d filter drops, want 2 and 0", sent, dp.Drops[ErrACLDeny])
	}
	// The filter is there and does its work on what the router forwards.
	// Nor does it see the gateway's ARP, which is no IP packet.
	outs, _ := injectAll(t, dp, 0, mkArpReq(hostA, 0, hostIP, gwIP))
	if len(outs) != 2 || dp.Drops[ErrACLDeny] != 0 {
		t.Fatalf("ARP for the gateway with the filter on: %d frames out and %d filter drops, want 2 (the flood and the reply) and 0", len(outs), dp.Drops[ErrACLDeny])
	}
	before := dp.Drops[ErrACLDeny]
	inject(t, dp, 2, mkIP4(wanMAC, [6]byte{2, 0, 0, 0, 0, 0x77}, 0, wanDst, hostIP, 17, []byte{1, 2, 3, 4}))
	if dp.Drops[ErrACLDeny] != before+1 {
		t.Fatalf("a forwarded UDP packet into the LAN: %d filter drops, want 1 (the filter is not in effect)", dp.Drops[ErrACLDeny]-before)
	}
}

// Every virtual router has its own MAC: both families, and a VRID from the
// upper end of the range.
func TestVRRPOnIRBEveryGroupHasItsMAC(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	gs := []VRRPGroup{
		{VRID: 7, Addrs4: []uint32{irbVIP}, Active: true},
		{VRID: 200, Addrs4: []uint32{irbVIP - 1}, Active: true},
		{VRID: 200, V6: true, Addrs6: []IP6{{0: 0xfe, 1: 0x80, 15: 1}}, Active: true},
		{VRID: 64, Addrs4: []uint32{irbVIP - 2}, Active: false},
	}
	dp.SetVRRP(bvi, gs)
	want := map[[6]byte]bool{
		{0, 0, 0x5e, 0, 1, 7}: true, {0, 0, 0x5e, 0, 1, 200}: true, {0, 0, 0x5e, 0, 2, 200}: true,
		{0, 0, 0x5e, 0, 1, 64}: false, {0, 0, 0x5e, 0, 2, 7}: false,
	}
	for mac, on := range want {
		if id, ok := dp.LookupL2Fib(1, mac); ok != on || (on && id != bvi) {
			t.Errorf("%x: in the MAC table %v on interface %d, want %v", mac, ok, id, on)
		}
	}
	// One group yields: its MAC alone goes.
	gs[1].Active = false
	dp.SetVRRP(bvi, gs)
	want[[6]byte{0, 0, 0x5e, 0, 1, 200}] = false
	for mac, on := range want {
		if _, ok := dp.LookupL2Fib(1, mac); ok != on {
			t.Errorf("after VRID 200 yields: %x in the MAC table %v, want %v", mac, ok, on)
		}
	}
	dp.SetVRRP(bvi, nil)
	if id, ok := dp.LookupL2Fib(1, bviMAC); !ok || id != bvi {
		t.Fatal("removing the virtual routers took the gateway's own MAC")
	}
}

// A frame for an IRB that is out of its domain goes nowhere, and is counted.
func TestVRRPOnIRBDetachedSendsNothing(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	dp.SetVRRP(bvi, irbGroup(true))
	dp.DetachBVI(1)
	sent := 0
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) { sent++ }
	defer func() { dp.TxHook = nil }()
	dp.TxSlow([]RawFrame{{Port: bvi, Data: vrAdvert4(0)}, {Port: bvi, Data: []byte{1, 2, 3}}})
	dp.RunPending()
	if sent != 0 || dp.Drops[ErrNoRoute] != 1 || dp.Drops[ErrBadLength] != 1 {
		t.Fatalf("sent %d, no-route %d, bad-length %d; want 0, 1, 1", sent, dp.Drops[ErrNoRoute], dp.Drops[ErrBadLength])
	}
}

// A neighbor entry that puts a host at the gateway's own MAC, or at the MAC
// of a virtual router it is Active for (a forged ARP reply does that), must
// not send routed packets out of a port: the MAC table resolves such a MAC
// to the IRB itself, which is no member of the domain, and the packet used
// to leave port 0 without its VLAN tag.
func TestIRBDropsWhatResolvesToItsOwnMAC(t *testing.T) {
	for _, tc := range []struct {
		name string
		mac  [6]byte
	}{{"the gateway's MAC", bviMAC}, {"the virtual router's MAC", vrMAC4}} {
		t.Run(tc.name, func(t *testing.T) {
			dp, bvi := irbHome(t, 10)
			dp.SetVRRPSink(&vrSink{})
			dp.SetVRRP(bvi, irbGroup(true))
			const victim = 0x0a000009
			arp := mkArp(10, arpOpReply, tc.mac, victim, gwIP, bviMAC)
			copy(arp[6:12], hostA[:]) // sent from the attacker's own MAC
			injectAll(t, dp, 0, arp)
			before := dp.Drops[ErrL2ToSelf]
			outs, metas := injectAll(t, dp, 2, mkIP4(wanMAC, wanNHMAC, 0, wanDst, victim, 17, []byte{1, 2, 3, 4}))
			for i, o := range outs {
				if [6]byte(o[0:6]) == tc.mac {
					t.Errorf("a packet for %x left port %d (tagged: %v)", tc.mac, metas[i].OutputIf,
						binary.BigEndian.Uint16(o[12:14]) == EtherTypeVlan)
				}
			}
			if got := dp.Drops[ErrL2ToSelf] - before; got != 1 {
				t.Errorf("l2-to-self = %d, want 1 (%v)", got, dropNames(dp))
			}
		})
	}
}

// The egress filter of an IRB is for what is routed into the domain. The
// gateway's own neighbor advertisements, ARP replies and echo replies are
// not filtered, as on a routed port: a filter ending in a deny used to take
// the neighbor advertisements, and with them IPv6 for every host.
func TestIRBEgressFilterLeavesTheGatewaysOwnFramesAlone(t *testing.T) {
	dp, bvi := irbHome6(t, 0)
	dp.SetACL(ACLConfig{MaxIf: bvi, HasOut: true,
		Attach: map[uint16]ACLAttach{bvi: {Egress: []string{"lan-out"}}},
		Filters: []ACLSpec{{Name: "lan-out", HasDefault: true, DefaultPermit: false,
			Rules: []ACLRuleSpec{{Name: "tcp", Proto: 6, Disp: ACLPermit}}}}})
	outs, _ := injectAll(t, dp, 0, mkArpReq(hostA, 0, hostIP, gwIP))
	if arpReplyIn(outs) == nil {
		t.Error("no ARP reply from the gateway")
	}
	outs, _ = injectAll(t, dp, 0, mkNSBridged(0, lanV6, gwV6, hostA6))
	na := false
	for _, o := range outs {
		if len(o) > 14+IPv6HeaderLen && o[14+6] == protoICMPv6 && o[14+IPv6HeaderLen] == icmp6NeighAdv {
			na = true
		}
	}
	if !na {
		t.Errorf("no neighbor advertisement from the gateway (%v)", dropNames(dp))
	}
	outs, _ = injectAll(t, dp, 0, mkEchoReq(bviMAC, hostA, 0, hostIP, gwIP))
	echo := false
	for _, o := range outs {
		if len(o) > 34 && o[12] == 0x08 && o[23] == 1 && o[34] == 0 {
			echo = true
		}
	}
	if !echo {
		t.Errorf("no echo reply from the gateway (%v)", dropNames(dp))
	}
	if n := dp.Drops[ErrACLDeny]; n != 0 {
		t.Errorf("the filter took %d of the gateway's own frames", n)
	}
}

// An own MAC that found no room is put in when room appears. A commit that
// binds one gateway before it unbinds another can find the reserve full for
// the moment between the two, and the new gateway's MAC used to stay out for
// good: its hosts resolved it and their frames were flooded, not routed.
func TestOwnMACsReturnWhenThereIsRoom(t *testing.T) {
	dp, bvi, _ := irbVRRPRig(t, 0)
	dp.SetVRRP(bvi, irbGroup(false))
	leaving := [6]byte{0x02, 0xcc, 0, 0, 0, 8}
	dp.AddBVI(8, leaving)
	for i := 0; dp.l2fib.count < l2FibOwnLoad; i++ {
		dp.l2fib.insertOwn(l2Key(40, uint64(i+1)), bvi)
	}
	// a gateway and a virtual router MAC, both with nowhere to go
	arriving := [6]byte{0x02, 0xcc, 0, 0, 0, 9}
	bvi9 := dp.AddBVI(9, arriving)
	dp.SetVRRP(bvi, irbGroup(true))
	if _, ok := dp.LookupL2Fib(9, arriving); ok || dp.L2.OwnFull != 2 {
		t.Fatalf("the table was not full: own-full %d", dp.L2.OwnFull)
	}
	// the other half of the commit: one gateway leaves, and one of the two
	// waiting MACs has its place
	dp.DetachBVI(8)
	_, gw := dp.LookupL2Fib(9, arriving)
	_, vr := dp.LookupL2Fib(1, vrMAC4)
	if gw == vr {
		t.Fatalf("one entry of room: gateway MAC in %v, virtual MAC in %v, want one of them", gw, vr)
	}
	// the other comes with the tick that finds room for it
	dp.l2fib.delete(l2Key(40, 1))
	dp.BridgeTick()
	if id, ok := dp.LookupL2Fib(9, arriving); !ok || id != bvi9 {
		t.Fatalf("the new gateway's MAC is on interface %d (%v), want %d", id, ok, bvi9)
	}
	if id, ok := dp.LookupL2Fib(1, vrMAC4); !ok || id != bvi {
		t.Fatalf("the virtual MAC is on interface %d (%v), want the IRB %d", id, ok, bvi)
	}
	if _, ok := dp.LookupL2Fib(8, leaving); ok {
		t.Fatal("the gateway that left has its MAC back")
	}
	if dp.ownMissing {
		t.Fatal("still looking for room with every MAC in")
	}
}

// A port moved from one bridge domain to another leaves the first: it is no
// longer flooded to there, and the stations learned behind it go with it.
func TestBridgeMemberMovesBetweenDomains(t *testing.T) {
	dp, _, _ := irbVRRPRig(t, 0)
	id := dp.AddInterface(1, 77)
	dp.SetInterfaceL2Bridge(id, 1)
	st := [6]byte{0x02, 0xee, 0, 0, 0, 1}
	dp.l2fib.learn(l2Key(dp.BdIndex(1), macU64(st[:])), id)
	dp.SetInterfaceL2Bridge(id, 5)
	for _, m := range dp.BridgePorts(1) {
		if m == id {
			t.Fatal("still a port of the domain it left")
		}
	}
	if got := dp.BridgePorts(5); len(got) != 1 || got[0] != id {
		t.Fatalf("ports of the new domain: %v, want [%d]", got, id)
	}
	if _, ok := dp.LookupL2Fib(1, st); ok {
		t.Fatal("a station behind the port is still in the old domain's table")
	}
}
