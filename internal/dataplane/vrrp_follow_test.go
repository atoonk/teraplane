package dataplane

import (
	"testing"
	"time"
)

// A virtual address that brings its subnet: port 2 of the rig has no address
// of its own, and is in 203.0.113.0/24 and 2001:db8:2::/64 only while the
// router is the Active Router of the virtual router there.
const (
	vfVIP  = 0xcb007101 // 203.0.113.1
	vfHost = 0xcb007109 // 203.0.113.9
	vfVRID = 20
)

var (
	vfIfMAC = [6]byte{0x02, 0x0d, 0x57, 0, 0, 0x03}
	vfVIP6  = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	vfHost6 = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)
	vfVLL6  = ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x02, vfVRID)
	vfMAC4  = [6]byte{0x00, 0x00, 0x5e, 0x00, 0x01, vfVRID}
	vfMAC6  = [6]byte{0x00, 0x00, 0x5e, 0x00, 0x02, vfVRID}
)

func vfRig(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetPortMAC(0, vrIfMAC)
	dp.SetPortMAC(2, vfIfMAC)
	dp.SetInterfaceAddr(0, vrOwn)
	dp.AddConnectedV4(0xc0000200, 24, 0)
	dp.SetInterfaceAddr6(0, vrOwn6)
	dp.AddConnected6(mask6(vrOwn6, 64), 64, 0)
	dp.AddNeighborStatic(0, vrHost, vrHostMAC)
	dp.AddNeighbor6Static(0, vrHost6, vrHostMAC)
	if _, ok := dp.SetInterfaceLinkLocal6(2); !ok {
		t.Fatal("no link-local on port 2")
	}
	free := dp.Pool.NumFree()
	t.Cleanup(func() {
		if got := dp.Pool.NumFree(); got != free {
			t.Errorf("buffers leaked: %d free, %d before the test", got, free)
		}
	})
	return dp
}

func vfGroups(active bool, bits4, bits6 uint8) []VRRPGroup {
	return []VRRPGroup{
		{VRID: vfVRID, Active: active, Accept: true, Addrs4: []uint32{vfVIP}, Bits4: []uint8{bits4}},
		{VRID: vfVRID, V6: true, Active: active, Accept: true, Addrs6: []IP6{vfVLL6, vfVIP6}, Bits6: []uint8{0, bits6}},
	}
}

// vfRoute4 is what a lookup of ip finds: the kind of adjacency and its
// interface, ok false for no route at all.
func vfRoute4(dp *Dataplane, ip uint32) (kind uint8, ifID uint16, ok bool) {
	ai := dp.v4Fibs[0].Lookup(ip)
	if ai == 0 {
		return 0, 0, false
	}
	return dp.Adj[ai].Kind, dp.Adj[ai].IfID, true
}

func vfRoute6(dp *Dataplane, ip IP6) (kind uint8, ifID uint16, ok bool) {
	ai := dp.v6Fibs[0].Lookup(&ip)
	if ai == 0 {
		return 0, 0, false
	}
	return dp.Adj[ai].Kind, dp.Adj[ai].IfID, true
}

// The subnet is a connected route exactly while the router is the Active
// Router, with the address; the neighbors learned in it go with it.
func TestVRRPBroughtSubnetFollowsTheState(t *testing.T) {
	dp := vfRig(t)
	in := func(what string, want bool) {
		t.Helper()
		_, if4, ok4 := vfRoute4(dp, vfHost)
		_, if6, ok6 := vfRoute6(dp, vfHost6)
		if ok4 != want || ok6 != want || (want && (if4 != 2 || if6 != 2)) {
			t.Fatalf("%s: a route to the LAN: IPv4 %t (if %d), IPv6 %t (if %d), want %t on 2", what, ok4, if4, ok6, if6, want)
		}
		l6, okl := vrLocal6(dp, vfVIP6)
		if vrLocal4(dp, vfVIP) != want || okl != want || (want && l6 != 2) {
			t.Fatalf("%s: the virtual addresses are local: %t and %t, want %t", what, vrLocal4(dp, vfVIP), okl, want)
		}
	}
	if !dp.SetVRRP(2, vfGroups(false, 24, 64)) {
		t.Fatal("SetVRRP refused port 2")
	}
	in("a Backup", false)
	dp.SetVRRP(2, vfGroups(true, 24, 64))
	in("the Active Router", true)
	// A link-local address brings nothing, whatever length it was given.
	if _, _, ok := vfRoute6(dp, ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77)); ok {
		t.Fatal("a route for fe80::/64 came with the virtual link-local")
	}

	// Hosts learned while Active: host routes of the subnet.
	dp.AddNeighborStatic(2, vfHost, vrFarMAC)
	dp.AddNeighbor6Static(2, vfHost6, vrFarMAC)
	out, _ := inject(t, dp, 0, mkIP4(vrIfMAC, vrHostMAC, 0, vrHost, vfHost, protoUDP, make([]byte, 8)))
	if out == nil || [6]byte(out[0:6]) != vrFarMAC {
		t.Fatalf("a packet for a host of the LAN was not forwarded to it: %x", out)
	}

	// The same again is nothing new.
	dp.SetVRRP(2, vfGroups(true, 24, 64))
	in("written twice", true)

	// A Backup again: the subnet, the addresses and what was learned there.
	dp.SetVRRP(2, vfGroups(false, 24, 64))
	in("a Backup again", false)
	out, _ = inject(t, dp, 0, mkIP4(vrIfMAC, vrHostMAC, 0, vrHost, vfHost, protoUDP, make([]byte, 8)))
	if out != nil && [6]byte(out[0:6]) == vrFarMAC {
		t.Fatal("a Backup still forwards to a host it learned while it was the Active Router")
	}

	// Another length while Active: the old subnet goes, the new one comes.
	dp.SetVRRP(2, vfGroups(true, 24, 64))
	dp.SetVRRP(2, vfGroups(true, 29, 64))
	if _, _, ok := vfRoute4(dp, vfHost); ok {
		t.Fatal("203.0.113.9 still has a route when the subnet is 203.0.113.0/29")
	}
	if k, ifID, ok := vfRoute4(dp, 0xcb007106); !ok || ifID != 2 || k == AdjLocal {
		t.Fatalf("203.0.113.6 in the /29: route %t, interface %d", ok, ifID)
	}
	if !vrLocal4(dp, vfVIP) {
		t.Fatal("the virtual address went with its old subnet")
	}
	// No length any more: an address like any other virtual address.
	dp.SetVRRP(2, vfGroups(true, 0, 0))
	if _, _, ok := vfRoute4(dp, 0xcb007106); ok {
		t.Fatal("a subnet is left of an address that brings none")
	}
	if _, _, ok := vfRoute6(dp, vfHost6); ok {
		t.Fatal("an IPv6 subnet is left of an address that brings none")
	}
	// The virtual routers removed while Active.
	dp.SetVRRP(2, vfGroups(true, 24, 64))
	in("back", true)
	dp.SetVRRP(2, nil)
	in("removed", false)
	if a4, a6 := dp.InterfaceAddrs(2); len(a4) != 0 || len(a6) != 1 {
		t.Fatalf("left on the interface: %x %x, want its link-local alone", a4, a6)
	}
}

// The address that brought the subnet is the one the router asks its
// neighbors from, with the virtual MAC: it has no other there, and a host
// that answers must answer the Active Router.
func TestVRRPBroughtAddressIsTheSource(t *testing.T) {
	dp := vfRig(t)
	ns6 := func(out []byte) (eth, slla [6]byte, src IP6) {
		icmp := out[EthHeaderLen+IPv6HeaderLen:]
		if icmp[0] != icmp6NeighSol {
			t.Fatalf("not a solicitation: %x", out)
		}
		return [6]byte(out[6:12]), [6]byte(icmp[26:32]), IP6(out[EthHeaderLen+8 : EthHeaderLen+24])
	}
	one := func(what string, fn func()) []byte {
		t.Helper()
		outs := vrOwnTx(dp, fn)
		if len(outs) != 1 {
			t.Fatalf("%s: %d frames sent, want 1", what, len(outs))
		}
		return outs[0]
	}
	e := &dp.ifs.entries[2]

	// A Backup has no address on the LAN, and asks nothing there.
	dp.SetVRRP(2, vfGroups(false, 24, 64))
	if got := e.srcAddrFor(vfHost); got != 0 {
		t.Fatalf("a Backup would ask from %x", got)
	}

	dp.SetVRRP(2, vfGroups(true, 24, 64))
	if eth, mac, _, ip, tgt := vrArp(t, one("ARP", func() { dp.sendArpRequest(2, vfHost) })); ip != vfVIP || mac != vfMAC4 || eth != vfMAC4 || tgt != vfHost {
		t.Fatalf("ARP request for %x from %x (%x, frame from %x), want the virtual address and MAC", tgt, ip, mac, eth)
	}
	if eth, slla, src := ns6(one("NS", func() { dp.sendNS(2, vfHost6) })); src != vfVIP6 || slla != vfMAC6 || eth != vfMAC6 {
		t.Fatalf("solicitation from %x (%x, frame from %x), want the virtual address and MAC", src, slla, eth)
	}
	// A link-local target is asked from the interface's own link-local, as
	// ever: that one the router has for good.
	ll := ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)
	if eth, slla, src := ns6(one("link-local NS", func() { dp.sendNS(2, ll) })); src != e.ll6 || slla != vfIfMAC || eth != vfIfMAC {
		t.Fatalf("link-local solicitation from %x (%x, frame from %x), want the interface's own", src, slla, eth)
	}
	// It is the only address there is, so also the source toward anything
	// else (an ICMP error to a sender elsewhere).
	if got := e.srcAddrFor(0x08080808); got != vfVIP {
		t.Fatalf("source toward a far address: %x, want the virtual address", got)
	}
	if got := e.srcAddr6For(vrHost6); got != vfVIP6 {
		t.Fatalf("IPv6 source toward a far address: %x, want the virtual address", got)
	}

	// On an interface that has an address of its own, that one stays the
	// source for everything outside the subnet brought, wherever the virtual
	// address stands in the list.
	dp.SetVRRP(2, nil)
	g := vfGroups(true, 24, 64)
	g = append(g, vrGroup4(true))
	g[2].VRID = 7
	dp.SetVRRP(0, g)
	e0 := &dp.ifs.entries[0]
	vrVirtualFirst(e0)
	for _, tc := range []struct {
		name         string
		target, want uint32
	}{
		{"its own subnet", vrHost, vrOwn},
		{"the subnet brought", vfHost, vfVIP},
		{"far away", 0x08080808, vrOwn},
	} {
		if got := e0.srcAddrFor(tc.target); got != tc.want {
			t.Errorf("%s: source %x, want %x", tc.name, got, tc.want)
		}
	}
	far6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)
	for _, tc := range []struct {
		name         string
		target, want IP6
	}{
		{"its own subnet", vrHost6, vrOwn6},
		{"the subnet brought", vfHost6, vfVIP6},
		{"far away", far6, vrOwn6},
	} {
		if got := e0.srcAddr6For(tc.target); got != tc.want {
			t.Errorf("IPv6, %s: source %x, want %x", tc.name, got, tc.want)
		}
	}
	dp.SetVRRP(0, nil)
}
