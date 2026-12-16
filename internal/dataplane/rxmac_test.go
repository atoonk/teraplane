package dataplane

import "testing"

// The rig of the destination MAC tests is the VRRP one without virtual
// routers: a LAN on port 0 (vrIfMAC), an uplink on port 1 (vrUpMAC), a host
// on each side.

var rxOther = [6]byte{0x02, 0xde, 0xad, 0x00, 0x00, 0x01} // somebody else on the LAN

// rxWant sends pkt and checks that it was taken (something left the router)
// or dropped as not ours, counted once, and that the interface counted its
// arrival either way.
func rxWant(t *testing.T, dp *Dataplane, path vrPath, name string, port uint16, pkt []byte, taken bool) {
	t.Helper()
	drops, rx := dp.Drops[ErrNotOurMAC], rxArrivals(dp)
	out := path.send(t, dp, port, pkt)
	d := dp.Drops[ErrNotOurMAC] - drops
	if taken && (out == nil || d != 0) {
		t.Fatalf("%s: not taken (not-our-mac +%d): %v", name, d, dropNames(dp))
	}
	if !taken && (out != nil || d != 1) {
		t.Fatalf("%s: taken, or not counted (sent %v, not-our-mac +%d): %v", name, out != nil, d, dropNames(dp))
	}
	if got := rxArrivals(dp) - rx; got != 1 {
		t.Fatalf("%s: the interfaces counted %d arrivals, want 1", name, got)
	}
}

func rxArrivals(dp *Dataplane) (n uint64) {
	for _, c := range dp.RxPerIf {
		n += c
	}
	return n
}

// A routed interface takes a unicast frame only when it is for the
// interface's MAC. A switch floods a frame whose destination it has not
// learned to every port; a router that routed its copy would deliver the
// packet a second time, and one that answered it would answer for a neighbour.
func TestDestinationMACOfARoutedInterface(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			bcast := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
			for _, c := range []struct {
				name  string
				pkt   []byte
				taken bool
			}{
				{"IPv4 through the router, to its MAC", vrFwd4(vrIfMAC), true},
				{"IPv4 through the router, to another MAC", vrFwd4(rxOther), false},
				{"IPv6 through the router, to its MAC", vrFwd6(vrIfMAC), true},
				{"IPv6 through the router, to another MAC", vrFwd6(rxOther), false},
				{"a ping of the router, to its MAC", vrEcho4(vrIfMAC, vrOwn), true},
				{"a ping of the router, to another MAC", vrEcho4(rxOther, vrOwn), false},
				{"an IPv6 ping of the router, to its MAC", mkEcho6(0, vrHost6, vrOwn6, vrHostMAC, vrIfMAC), true},
				{"an IPv6 ping of the router, to another MAC", mkEcho6(0, vrHost6, vrOwn6, vrHostMAC, rxOther), false},
				{"a broadcast ARP request", mkArp(0, arpOpRequest, vrHostMAC, vrHost, vrOwn, bcast), true},
				{"an ARP request to its MAC", mkArp(0, arpOpRequest, vrHostMAC, vrHost, vrOwn, vrIfMAC), true},
				{"an ARP request to another MAC", mkArp(0, arpOpRequest, vrHostMAC, vrHost, vrOwn, rxOther), false},
				{"a neighbor solicitation, to the group", mkNS(0, vrHost6, vrOwn6, vrHostMAC), true},
				// One bit from the interface's MAC, and the other port's MAC.
				{"one bit off", vrFwd4([6]byte{vrIfMAC[0], vrIfMAC[1], vrIfMAC[2], vrIfMAC[3], vrIfMAC[4], vrIfMAC[5] ^ 1}), false},
				{"one bit off in the first byte", vrFwd4([6]byte{vrIfMAC[0] ^ 4, vrIfMAC[1], vrIfMAC[2], vrIfMAC[3], vrIfMAC[4], vrIfMAC[5]}), false},
				{"the MAC of the router's other port", vrFwd4(vrUpMAC), false},
				// Twice: the answer for a frame does not depend on the one before.
				{"to its MAC again", vrFwd4(vrIfMAC), true},
				{"to another MAC again", vrFwd4(rxOther), false},
			} {
				rxWant(t, dp, path, c.name, 0, c.pkt, c.taken)
			}
			// The other way, on the uplink.
			back := func(dst [6]byte) []byte {
				return mkIP4(dst, vrFarMAC, 0, vrFar, vrHost, protoUDP, make([]byte, 8))
			}
			rxWant(t, dp, path, "uplink, to its MAC", 1, back(vrUpMAC), true)
			rxWant(t, dp, path, "uplink, to the LAN port's MAC", 1, back(vrIfMAC), false)
			// What one interface has just taken says nothing about another.
			rxWant(t, dp, path, "LAN, to the uplink's MAC, after the uplink took one", 0, vrFwd4(vrUpMAC), false)
			rxWant(t, dp, path, "LAN, to its MAC", 0, vrFwd4(vrIfMAC), true)
			rxWant(t, dp, path, "uplink, to the LAN port's MAC, after the LAN took one", 1, back(vrIfMAC), false)
		})
	}
}

// A VLAN has the MAC of its port.
func TestDestinationMACOfAVLAN(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sub := dp.AddInterface(0, 100)
			dp.SetInterfaceAddr(sub, 0xcb007101) // 203.0.113.1
			dp.AddConnectedV4(0xcb007100, 24, sub)
			pkt := func(dst [6]byte) []byte {
				return mkIP4(dst, vrHostMAC, 100, 0xcb007102, vrFar, protoUDP, make([]byte, 8))
			}
			rxWant(t, dp, path, "tagged, to the port's MAC", 0, pkt(vrIfMAC), true)
			rxWant(t, dp, path, "tagged, to another MAC", 0, pkt(rxOther), false)
			rxWant(t, dp, path, "tagged, to the port's MAC again", 0, pkt(vrIfMAC), true)
		})
	}
}

// The MAC an interface answers to follows the port's: what was the right
// destination a moment ago is somebody else's after the change.
func TestDestinationMACFollowsAChange(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sub := dp.AddInterface(0, 100)
			dp.SetInterfaceAddr(sub, 0xcb007101)
			tagged := func(dst [6]byte) []byte {
				return mkIP4(dst, vrHostMAC, 100, 0xcb007102, vrFar, protoUDP, make([]byte, 8))
			}
			rxWant(t, dp, path, "before", 0, vrFwd4(vrIfMAC), true)
			rxWant(t, dp, path, "before, tagged", 0, tagged(vrIfMAC), true)
			next := [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
			dp.SetPortMAC(0, next)
			rxWant(t, dp, path, "the old MAC", 0, vrFwd4(vrIfMAC), false)
			rxWant(t, dp, path, "the old MAC, tagged", 0, tagged(vrIfMAC), false)
			rxWant(t, dp, path, "the new MAC", 0, vrFwd4(next), true)
			rxWant(t, dp, path, "the new MAC, tagged", 0, tagged(next), true)
			rxWant(t, dp, path, "the uplink is not touched", 1, mkIP4(vrUpMAC, vrFarMAC, 0, vrFar, vrHost, protoUDP, make([]byte, 8)), true)
		})
	}
}

// An interface that has no MAC has nothing to compare with, and the switch
// that turns the check off does.
func TestDestinationMACNotChecked(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			dp.SetPortMAC(0, [6]byte{})
			rxWant(t, dp, path, "no MAC on the port", 0, vrFwd4(rxOther), true)
			dp.SetPortMAC(0, vrIfMAC)
			rxWant(t, dp, path, "a MAC again", 0, vrFwd4(rxOther), false)
			AcceptAnyMAC = true // strictMAC, in the rig, puts it back
			rxWant(t, dp, path, "switched off", 0, vrFwd4(rxOther), true)
			AcceptAnyMAC = false
			rxWant(t, dp, path, "switched on", 0, vrFwd4(rxOther), false)
		})
	}
}

// A bond has one MAC on all its members, and so has a VLAN on it. A member's
// own MAC is not the bond's.
func TestDestinationMACOfABond(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			strictMAC(t)
			dp, bondIf, ingress := bondRig(t, 2)
			bondMAC := [6]byte{2, 0xb0, 0xbd, 0, 0, 1}
			member0 := [6]byte{2, 0, 0, 0, 0, 1}
			host := uint32(0x0a000102)
			dp.AddNeighborStatic(ingress, host, vrHostMAC)
			dp.AddConnectedV4(0x0a000100, 24, ingress)
			sub := dp.AddBondSubif(bondIf, 30)
			dp.SetInterfaceAddr(sub, 0x0a001e01)
			in := func(dst [6]byte, vlan uint16) []byte {
				return mkIP4(dst, [6]byte{2, 0xaa, 0, 0, 0, 1}, vlan, 0x0a000902, host, protoUDP, make([]byte, 8))
			}
			for port := uint16(0); port < 2; port++ {
				rxWant(t, dp, path, "the bond's MAC on a member", port, in(bondMAC, 0), true)
				rxWant(t, dp, path, "another MAC on a member", port, in(rxOther, 0), false)
				rxWant(t, dp, path, "the first member's own MAC", port, in(member0, 0), false)
				rxWant(t, dp, path, "the bond's MAC, on its VLAN", port, in(bondMAC, 30), true)
				rxWant(t, dp, path, "another MAC, on its VLAN", port, in(rxOther, 30), false)
			}
		})
	}
}

// A bridged port is not judged at the port: the bridge domain forwards by
// destination MAC, and its gateway routes only what is for the gateway.
func TestDestinationMACLeavesABridgeAlone(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		strictMAC(t)
		dp, _ := irbHome(t, vlan)
		dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 0x10})
		dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 0x11})
		// Host A to host B through the bridge: for neither port's MAC.
		outs, _ := injectAll(t, dp, 0, mkIP4(hostB, hostA, vlan, hostIP, 0x0a000003, 17, []byte{1}))
		if len(outs) == 0 || dp.Drops[ErrNotOurMAC] != 0 {
			t.Fatalf("vlan %d: a bridged frame was judged by the port's MAC: %v", vlan, dropNames(dp))
		}
		// To the gateway's MAC: routed out of the WAN.
		if out, meta := inject(t, dp, 0, mkIP4(bviMAC, hostA, vlan, hostIP, wanDst, 17, []byte{1})); out == nil || meta.OutputIf != 2 {
			t.Fatalf("vlan %d: the gateway did not route a frame for its MAC: %v", vlan, dropNames(dp))
		}
		// On the routed WAN port the check holds.
		back := func(dst [6]byte) []byte { return mkIP4(dst, wanNHMAC, 0, wanDst, 0xc0a80001, 17, []byte{1}) }
		if out, _ := inject(t, dp, 2, back(rxOther)); out != nil || dp.Drops[ErrNotOurMAC] != 1 {
			t.Fatalf("vlan %d: the WAN port took a frame for another MAC: %v", vlan, dropNames(dp))
		}
	}
}

// A loopback pair hands a packet from one routing table to the next inside
// the router, addressed to the far end's MAC.
func TestDestinationMACThroughALoopbackPair(t *testing.T) {
	strictMAC(t)
	dp, dst, sinkMAC := loopChainRig(t, 4)
	in := func(dstMAC [6]byte) []byte {
		return ethV4(dstMAC, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x0a000001, dst, 64)
	}
	out, _ := inject(t, dp, 0, in([6]byte{2, 0, 0, 0, 0, 0}))
	if out == nil || [6]byte(out[0:6]) != sinkMAC || out[EthHeaderLen+8] != 60 {
		t.Fatalf("not carried through the four tables: %v", dropNames(dp))
	}
	if out, _ := inject(t, dp, 0, in(rxOther)); out != nil || dp.Drops[ErrNotOurMAC] != 1 {
		t.Fatalf("a frame for another MAC entered the chain: %v", dropNames(dp))
	}
}

// A port that comes and goes (a pod's) is judged by the MAC it has now, not
// by the one the interface id had under its last tenant.
func TestDestinationMACOfAReusedInterface(t *testing.T) {
	strictMAC(t)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, vrIfMAC)
	dp.SetInterfaceAddr(0, vrOwn)
	dp.AddConnectedV4(0xc0000200, 24, 0)
	dp.AddNeighborStatic(0, vrHost, vrHostMAC)
	first, second := [6]byte{0x02, 0xee, 0, 0, 0, 1}, [6]byte{0x02, 0xee, 0, 0, 0, 2}
	pod := func(dst [6]byte) []byte {
		return mkIP4(dst, [6]byte{0x02, 0xee, 0, 0, 0, 9}, 0, 0x0a630002, vrHost, protoUDP, make([]byte, 8))
	}
	// Both ports exist before either tenant: nothing but the reuse itself
	// tells the check that the interface changed hands.
	for port, mac := range map[uint16][6]byte{2: first, 3: second} {
		dp.EnsurePortCounters(port)
		dp.SetPortMAC(port, mac)
	}
	add := func(port uint16, mac [6]byte) uint16 {
		id := dp.AddEphemeralInterface(port)
		dp.SetInterfaceAddr(id, 0x0a630001)
		return id
	}
	a := add(2, first)
	if out, _ := inject(t, dp, 2, pod(first)); out == nil {
		t.Fatalf("the first tenant's frame was not routed: %v", dropNames(dp))
	}
	dp.RemoveEphemeralInterface(a)
	if b := add(3, second); b != a {
		t.Fatalf("interface id %d was not reused (got %d)", a, b)
	}
	if out, _ := inject(t, dp, 3, pod(first)); out != nil || dp.Drops[ErrNotOurMAC] != 1 {
		t.Fatalf("the reused interface answers to its last tenant's MAC: %v", dropNames(dp))
	}
	if out, _ := inject(t, dp, 3, pod(second)); out == nil {
		t.Fatalf("the second tenant's frame was not routed: %v", dropNames(dp))
	}
}

// BenchmarkRoutedFrameForOurMAC is the whole graph for a routed frame, the
// path the destination MAC check sits on: ns/op is per packet.
func BenchmarkRoutedFrameForOurMAC(b *testing.B) {
	strictMAC(b)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, vrIfMAC)
	dp.SetPortMAC(1, vrUpMAC)
	dp.SetInterfaceAddr(0, vrOwn)
	dp.SetInterfaceAddr(1, vrUp)
	dp.AddConnectedV4(0xc6336400, 24, 1)
	dp.AddNeighborStatic(1, vrFar, vrFarMAC)
	pkt := vrFwd4(vrIfMAC)
	const burst = 256
	b.ResetTimer()
	for n := 0; n < b.N; n += burst {
		f := dp.GetFrame()
		for i := 0; i < burst; i++ {
			id, ok := dp.Pool.Alloc()
			if !ok {
				b.Fatal("pool exhausted")
			}
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
			f.Buffers[i] = id
		}
		f.N = burst
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	b.StopTimer()
	if dp.TxPackets == 0 || dp.Drops[ErrNotOurMAC] != 0 {
		b.Fatalf("nothing forwarded: %v", dropNames(dp))
	}
}
