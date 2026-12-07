package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

// buildTaggedARPReply builds an 802.1Q-tagged ARP reply frame.
func buildTaggedARPReply(dst, src [6]byte, vid uint16, senderIP, targetIP uint32) []byte {
	f := make([]byte, 0, 64)
	f = append(f, dst[:]...)
	f = append(f, src[:]...)
	f = binary.BigEndian.AppendUint16(f, 0x8100)
	f = binary.BigEndian.AppendUint16(f, vid)
	f = binary.BigEndian.AppendUint16(f, 0x0806)
	f = binary.BigEndian.AppendUint16(f, 1)      // htype ethernet
	f = binary.BigEndian.AppendUint16(f, 0x0800) // ptype
	f = append(f, 6, 4)
	f = binary.BigEndian.AppendUint16(f, 2) // op reply
	f = append(f, src[:]...)
	f = binary.BigEndian.AppendUint32(f, senderIP)
	f = append(f, dst[:]...)
	f = binary.BigEndian.AppendUint32(f, targetIP)
	for len(f) < 60 {
		f = append(f, 0)
	}
	return f
}

// punts records what the dataplane hands to the Linux Control Plane.
type punts struct{ frames [][]byte }

func (p *punts) PuntFrame(ifID uint16, frame []byte) {
	p.frames = append(p.frames, append([]byte(nil), frame...))
}

// TestArpGleanOnLinuxCP is the regression test for the stuck-adjacency class:
// on an lcp interface the kernel owns ARP, so replies were punted BEFORE any
// learn -- and the kernel drops replies it never asked for. The dataplane's
// own requests (a VXLAN outer next hop, dp ping) therefore drew answers that
// passed through its hands once a second while its adjacency stayed
// incomplete forever. The dataplane must GLEAN from the frame and still punt
// it: both consumers, one frame.
func TestArpGleanOnLinuxCP(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	const vid = 2131
	sub := dp.AddInterface(0, vid)
	dp.SetInterfaceAddr(sub, 0x0a010001) // 10.1.0.1 on the subif
	dp.SetInterfaceLCP(0, true)
	dp.SetInterfaceLCP(sub, true)
	sink := &punts{}
	dp.SetPuntSink(sink)

	// A route via 10.1.0.2 creates the incomplete adjacency the glean must
	// later resolve -- the exact rig state.
	dp.AddRouteV4(0x0a020002, 32, 0x0a010002, sub)

	peer := [6]byte{0x02, 0xdd, 0, 0, 0, 0x02}
	our := [6]byte{0x02, 0xaa, 0, 0, 0, 0x01}
	reply := buildTaggedARPReply(our, peer, vid, 0x0a010002, 0x0a010001)

	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], reply)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(reply)), 0) // port 0; classify does the rest
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()

	// Both consumers got it: the kernel (punt) AND the neighbor table (glean).
	if len(sink.frames) != 1 {
		t.Fatalf("%d frames punted, want 1: the kernel no longer sees ARP on its interface", len(sink.frames))
	}
	nb := dp.neighbors[neighborKey{sub, 0x0a010002}]
	if nb == nil || nb.MAC != peer {
		t.Fatalf("the reply was punted without being learned: neighbor=%+v -- the "+
			"dataplane's own adjacencies can never resolve on an lcp interface", nb)
	}
	// And the adjacency the route parked on is now complete.
	ai := dp.v4Fibs[0].Lookup(0x0a020002)
	if ai == 0 || dp.Adj[ai].L2Len == 0 {
		t.Fatal("the route's adjacency is still unresolved after the glean")
	}
}

// TestNeighborLCPOriginRules pins the origin separation. LCP imports and
// config statics used to share one state, so a kernel neighbor going FAILED
// deleted a neighbor the OPERATOR had pinned -- and unresolved its
// adjacencies permanently.
func TestNeighborLCPOriginRules(t *testing.T) {
	mk := func() *Dataplane {
		dp := NewForwarder(Config{Routes: -1, Outputs: 1})
		dp.SetInterfaceAddr(0, 0x0a010001)
		return dp
	}
	peer := [6]byte{0x02, 0xdd, 0, 0, 0, 0x02}
	other := [6]byte{0x02, 0xee, 0, 0, 0, 0x03}

	t.Run("a kernel withdrawal must not unpin a config static", func(t *testing.T) {
		dp := mk()
		dp.AddNeighborStatic(0, 0x0a010002, peer)
		dp.DeleteNeighborLCP(0, 0x0a010002) // the kernel flapped
		nb := dp.neighbors[neighborKey{0, 0x0a010002}]
		if nb == nil || nb.State != NeighborStatic || nb.MAC != peer {
			t.Fatalf("the kernel unpinned an operator-configured neighbor: %+v", nb)
		}
	})
	t.Run("an LCP import must not overwrite a config static", func(t *testing.T) {
		dp := mk()
		dp.AddNeighborStatic(0, 0x0a010002, peer)
		dp.AddNeighborLCP(0, 0x0a010002, other)
		if nb := dp.neighbors[neighborKey{0, 0x0a010002}]; nb.MAC != peer {
			t.Fatalf("the kernel's view overwrote the operator's pin: %+v", nb)
		}
	})
	t.Run("a kernel withdrawal removes its own import", func(t *testing.T) {
		dp := mk()
		dp.AddNeighborLCP(0, 0x0a010002, peer)
		dp.DeleteNeighborLCP(0, 0x0a010002)
		if nb := dp.neighbors[neighborKey{0, 0x0a010002}]; nb != nil {
			t.Fatalf("the import survived its own withdrawal: %+v", nb)
		}
	})
	t.Run("a wire glean must not move a kernel-imported entry", func(t *testing.T) {
		// This asserted the OPPOSITE and was wrong. An LCP entry never
		// expires, so letting a wire glean take its MAC made ARP spoofing
		// STICKY: one forged gratuitous ARP repointed every adjacency at the
		// attacker forever, while the kernel -- which has its own
		// gratuitous-ARP defenses -- kept the correct MAC and silently
		// disagreed. On a plain interface the same spoof self-heals in
		// neighborTTL. The kernel owns what it imported.
		dp := mk()
		dp.AddNeighborLCP(0, 0x0a010002, peer)
		dp.neighborUpdate(0, 0x0a010002, other, NeighborReachable, dp.now().Add(time.Minute))
		nb := dp.neighbors[neighborKey{0, 0x0a010002}]
		if nb.MAC != peer {
			t.Errorf("a wire glean moved a kernel-imported next hop to %v: one forged "+
				"gratuitous ARP would redirect it permanently (LCP entries never expire)",
				nb.MAC)
		}
		if nb.State != NeighborLCP || !nb.Expires.IsZero() {
			t.Errorf("the import was downgraded to an expiring entry: state=%d expires=%v",
				nb.State, nb.Expires)
		}
	})
	t.Run("the kernel may still move its own import", func(t *testing.T) {
		// The legitimate path: the neighbor really changed and netlink says so.
		dp := mk()
		dp.AddNeighborLCP(0, 0x0a010002, peer)
		dp.AddNeighborLCP(0, 0x0a010002, other)
		if nb := dp.neighbors[neighborKey{0, 0x0a010002}]; nb.MAC != other {
			t.Errorf("a kernel update could not move its own import: %v", nb.MAC)
		}
	})
	t.Run("a kernel withdrawal leaves a dynamic glean to its own TTL", func(t *testing.T) {
		dp := mk()
		dp.neighborUpdate(0, 0x0a010002, peer, NeighborReachable, dp.now().Add(time.Minute))
		dp.DeleteNeighborLCP(0, 0x0a010002) // kernel cache eviction is not evidence
		if nb := dp.neighbors[neighborKey{0, 0x0a010002}]; nb == nil {
			t.Fatal("a kernel cache eviction deleted a neighbor the wire taught us")
		}
	})
}

// TestNeighbor6LCPOriginRules is the IPv6 twin of TestNeighborLCPOriginRules.
//
// It exists because the first version of this fix changed only IPv4: the
// runner kept routing v6 LCP imports to AddNeighbor6Static and v6 withdrawals
// to DeleteNeighbor6Static, so for IPv6 the exact defect the fix was written
// for -- a kernel neighbor blip deleting an operator's pinned static and
// unresolving its adjacencies permanently -- was still live.
func TestNeighbor6LCPOriginRules(t *testing.T) {
	ip := IP6{0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	peer := [6]byte{0x02, 0xdd, 0, 0, 0, 0x02}
	other := [6]byte{0x02, 0xee, 0, 0, 0, 0x03}
	mk := func() *Dataplane { return NewForwarder(Config{Routes: -1, Outputs: 1}) }

	t.Run("a kernel withdrawal must not unpin a config static", func(t *testing.T) {
		dp := mk()
		dp.AddNeighbor6Static(0, ip, peer)
		dp.DeleteNeighbor6LCP(0, ip)
		nb := dp.neighbors6[neighbor6Key{0, ip}]
		if nb == nil || nb.State != NeighborStatic || nb.MAC != peer {
			t.Fatalf("the kernel unpinned an operator-configured IPv6 neighbor: %+v", nb)
		}
	})
	t.Run("an LCP import must not overwrite a config static", func(t *testing.T) {
		dp := mk()
		dp.AddNeighbor6Static(0, ip, peer)
		dp.AddNeighbor6LCP(0, ip, other)
		if nb := dp.neighbors6[neighbor6Key{0, ip}]; nb.MAC != peer {
			t.Fatalf("the kernel's view overwrote the operator's pin: %+v", nb)
		}
	})
	t.Run("a kernel withdrawal removes its own import", func(t *testing.T) {
		dp := mk()
		dp.AddNeighbor6LCP(0, ip, peer)
		dp.DeleteNeighbor6LCP(0, ip)
		if nb := dp.neighbors6[neighbor6Key{0, ip}]; nb != nil {
			t.Fatalf("the import survived its own withdrawal: %+v", nb)
		}
	})
	t.Run("a wire glean must not move a kernel-imported entry", func(t *testing.T) {
		dp := mk()
		dp.AddNeighbor6LCP(0, ip, peer)
		dp.neighbor6Update(0, ip, other, NeighborReachable, dp.now().Add(time.Minute))
		if nb := dp.neighbors6[neighbor6Key{0, ip}]; nb.MAC != peer {
			t.Errorf("a spoofed NA moved a kernel-imported next hop to %v, permanently "+
				"(LCP entries never expire)", nb.MAC)
		}
	})
}

// TestNeighborStateNamesCoversEveryState: the array is indexed by state, so a
// state added without a name panics whatever indexes it (examples/router does).
func TestNeighborStateNamesCoversEveryState(t *testing.T) {
	if got, want := len(NeighborStateNames), int(NeighborLCP)+1; got != want {
		t.Fatalf("NeighborStateNames has %d entries for %d states: indexing it with the "+
			"highest state panics", got, want)
	}
	for i, n := range NeighborStateNames {
		if n == "" {
			t.Errorf("state %d has no name", i)
		}
	}
}

// TestArpNoDoubleLearnWithoutASink: an lcp interface with no punt sink
// attached keeps the frame, so the full path handles it -- once. The glean
// must not also run, or every counter double-counts and the same neighbor is
// re-fanned to every peer, precisely when a sink is missing or the punt queue
// is under pressure and those counters are being read.
func TestArpNoDoubleLearnWithoutASink(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.SetInterfaceLCP(0, true) // lcp, but NO sink attached

	peer := [6]byte{0x02, 0xdd, 0, 0, 0, 0x02}
	our := [6]byte{0x02, 0xaa, 0, 0, 0, 0x01}
	reply := buildTaggedARPReply(our, peer, 0, 0x0a010002, 0x0a010001)
	reply = append(reply[:12], reply[16:]...) // strip the tag: untagged frame

	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], reply)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(reply)), 0)
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()

	if got := dp.Arp.RepliesLearned; got != 1 {
		t.Errorf("replies-learned = %d for one frame, want 1", got)
	}
	if nb := dp.neighbors[neighborKey{0, 0x0a010002}]; nb == nil || nb.MAC != peer {
		t.Errorf("the frame was not learned at all: %+v", nb)
	}
}

// TestNeighborLearnCapPerInterface: ARP requests are broadcast, and on an lcp
// interface the dataplane learns from every one so its own adjacencies can
// resolve -- so a host spraying spoofed sender addresses creates an entry per
// address. The table had no bound at all; the kernel's gc_thresh used to cap
// this before the dataplane learned here.
//
// What must NOT happen is as important: a neighbor a route depends on is never
// refused and never evicted to make room for a stranger.
func TestNeighborLearnCapPerInterface(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetInterfaceAddr(0, 0x0a010001)
	mac := func(i int) [6]byte { return [6]byte{2, 0, byte(i >> 24), byte(i >> 16), byte(i >> 8), byte(i)} }
	exp := dp.now().Add(time.Minute)

	// Spray past the cap on interface 0.
	for i := 0; i < maxLearnedPerIf+500; i++ {
		dp.neighborUpdate(0, uint32(0x0b000000+i), mac(i), NeighborReachable, exp)
	}
	if got := dp.learnedPerIf[0]; got > maxLearnedPerIf {
		t.Errorf("interface 0 holds %d neighbors, past the cap of %d", got, maxLearnedPerIf)
	}
	if dp.Arp.LearnRefused == 0 {
		t.Error("nothing was counted as refused, so an operator cannot tell this is happening")
	}

	// A DIFFERENT interface is unaffected: the cap is per interface, so one
	// noisy segment cannot deny service to another.
	dp.SetInterfaceAddr(1, 0x0a020001)
	dp.neighborUpdate(1, 0x0b000001, mac(1), NeighborReachable, exp)
	if _, ok := dp.LookupNeighbor(1, 0x0b000001); !ok {
		t.Error("a learn on a quiet interface was refused because another interface is noisy")
	}

	// The operator and the kernel are always heard, even at the cap.
	dp.AddNeighborStatic(0, 0x0c000001, mac(1))
	if nb, ok := dp.LookupNeighbor(0, 0x0c000001); !ok || nb.State != NeighborStatic {
		t.Error("a config static was refused by the wire-learn cap")
	}
	dp.AddNeighborLCP(0, 0x0c000002, mac(2))
	if nb, ok := dp.LookupNeighbor(0, 0x0c000002); !ok || nb.State != NeighborLCP {
		t.Error("a kernel import was refused by the wire-learn cap")
	}

	// And a next hop a ROUTE depends on still resolves at the cap: the
	// adjacency creates the entry, and the reply that completes it is an
	// update to an existing entry, not a new one.
	dp.AddRouteV4(0x0d000000, 24, 0x0c000009, 0)
	dp.neighborUpdate(0, 0x0c000009, mac(9), NeighborReachable, exp)
	nb, ok := dp.LookupNeighbor(0, 0x0c000009)
	if !ok || nb.MAC != mac(9) {
		t.Error("a routed next hop could not resolve while the interface was at the cap: " +
			"traffic would blackhole because strangers filled the table")
	}
}

// TestNeighborCountTracksTheTable: the per-interface learn count is maintained
// incrementally (walking the table per new address would make an
// address-spraying attack quadratic), so it must not drift from reality.
//
// It counts WIRE LEARNS -- entries in NeighborReachable, in either family --
// and nothing else, so every transition into and out of that state has to
// adjust it: expiry reverts a route-backed entry to incomplete rather than
// deleting it, an import can overwrite a learn, and a deletion of a learned
// entry has to give the budget back.
func TestNeighborCountTracksTheTable(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetInterfaceAddr(0, 0x0a010001)
	mac := [6]byte{2, 0, 0, 0, 0, 1}
	exp := dp.now().Add(time.Minute)
	v6 := func(i byte) IP6 { return IP6{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i} }

	check := func(why string) {
		t.Helper()
		want := map[uint16]int{}
		for k, nb := range dp.neighbors {
			if nb.State == NeighborReachable {
				want[k.ifID]++
			}
		}
		for k, nb := range dp.neighbors6 {
			if nb.State == NeighborReachable {
				want[k.ifID]++
			}
		}
		for ifID, n := range want {
			if dp.learnedPerIf[ifID] != n {
				t.Fatalf("%s: interface %d charged %d, table holds %d learned",
					why, ifID, dp.learnedPerIf[ifID], n)
			}
		}
		for ifID, n := range dp.learnedPerIf {
			if want[ifID] != n {
				t.Fatalf("%s: interface %d is charged %d learns it does not hold "+
					"(leaked budget: the cap will refuse learns the table has room for)",
					why, ifID, n)
			}
		}
	}
	dp.neighborUpdate(0, 0x0b000001, mac, NeighborReachable, exp)
	dp.neighborUpdate(0, 0x0b000002, mac, NeighborReachable, exp)
	check("after two learns")
	dp.neighborUpdate(0, 0x0b000001, mac, NeighborReachable, exp) // refresh, not new
	check("after a refresh")
	dp.neighbor6Update(0, v6(1), mac, NeighborReachable, exp) // same shared budget
	check("after a v6 learn")
	dp.AddNeighborLCP(0, 0x0b000003, mac)
	dp.DeleteNeighborLCP(0, 0x0b000003)
	dp.AddNeighbor6LCP(0, v6(3), mac)
	dp.DeleteNeighbor6LCP(0, v6(3))
	check("after an import and its withdrawal")
	dp.AddNeighborStatic(0, 0x0b000004, mac)
	dp.DeleteNeighborStatic(0, 0x0b000004)
	dp.AddNeighbor6Static(0, v6(4), mac)
	dp.DeleteNeighbor6Static(0, v6(4))
	check("after a static and its removal")

	// An import landing ON a learned entry takes the row over: the learn's
	// budget has to come back, or a flapping kernel neighbour leaks one unit
	// of the cap per flap until the interface stops learning entirely.
	dp.neighborUpdate(0, 0x0b000005, mac, NeighborReachable, exp)
	dp.AddNeighborLCP(0, 0x0b000005, mac)
	check("after an import overwrote a learn")

	// A route-backed learn expires to incomplete (the entry SURVIVES, so the
	// count has to fall without the row going away).
	dp.AddRouteV4(0x0e000000, 24, 0x0b000006, 0)
	dp.neighborUpdate(0, 0x0b000006, mac, NeighborReachable, exp)
	check("after a routed next hop resolved")
	dp.NeighborTick(dp.now().Add(2 * neighborTTL))
	dp.NeighborTick6(dp.now().Add(2 * neighborTTL))
	check("after the expiry sweep")
	if _, ok := dp.LookupNeighbor(0, 0x0b000006); !ok {
		t.Error("expiry deleted a route-backed entry instead of reverting it")
	}
}
