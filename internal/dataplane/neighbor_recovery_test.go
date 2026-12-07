package dataplane

// Recovery tests: every neighbor state machine driven OUT of failure, not just
// into it.
//
// Three review rounds in a row shipped a bug of exactly one shape -- a state
// machine tested up to the failure and never past it. The worst of them lived
// here: the withdrawal paths deleted a neighbor along with its resolution list,
// which orphaned the adjacency a route pointed at. Every test asserted the row
// was gone (it was) and none asserted the route could resolve again (it could
// not), so an ordinary kernel ARP garbage collection blackholed a prefix for
// the life of the process. The tests below are written the other way round: get
// to the broken state by whatever route, then require the system to come back.

import (
	"testing"
	"time"
)

func recoveryV6(i byte) IP6 {
	return IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i}
}

// TestNeighborWithdrawalRecovers drives every way a neighbor's mapping can be
// withdrawn, then re-learns it, and requires the route to forward again.
//
// The failing case was DeleteNeighborLCP: the kernel ages an idle neighbor out
// (RTM_DELNEIGH), the dataplane deletes the entry, and the adjacency the FIB
// holds is left permanently incomplete -- the neighbor coming straight back
// builds a NEW entry whose resolution list does not contain it.
func TestNeighborWithdrawalRecovers(t *testing.T) {
	const (
		nh  = uint32(0x0a010002)
		dst = uint32(0x0a770001)
	)
	mac := [6]byte{2, 0, 0, 0, 0, 1}

	for _, tc := range []struct {
		name     string
		add      func(*Dataplane)
		withdraw func(*Dataplane)
	}{
		{"kernel import withdrawn by netlink",
			func(dp *Dataplane) { dp.AddNeighborLCP(0, nh, mac) },
			func(dp *Dataplane) { dp.DeleteNeighborLCP(0, nh) }},
		{"operator static removed",
			func(dp *Dataplane) { dp.AddNeighborStatic(0, nh, mac) },
			func(dp *Dataplane) { dp.DeleteNeighborStatic(0, nh) }},
		{"wire learn aged out",
			func(dp *Dataplane) {
				dp.neighborUpdate(0, nh, mac, NeighborReachable, dp.now().Add(neighborTTL))
			},
			func(dp *Dataplane) { dp.NeighborTick(dp.now().Add(2 * neighborTTL)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2})
			dp.SetInterfaceAddr(0, 0x0a010001)
			dp.AddRouteV4(0x0a770000, 16, nh, 0)

			tc.add(dp)
			ai := dp.v4Fibs[0].Lookup(dst)
			if ai == 0 || dp.Adj[ai].L2Len == 0 {
				t.Fatal("precondition: the route never resolved in the first place")
			}

			tc.withdraw(dp)
			if dp.Adj[ai].L2Len != 0 {
				t.Error("withdrawal left the adjacency resolved: traffic keeps going to a MAC " +
					"the control plane has retracted")
			}

			// ...and back. This is the half that was missing.
			tc.add(dp)
			if dp.Adj[ai].L2Len == 0 {
				nb, _ := dp.LookupNeighbor(0, nh)
				t.Fatalf("the route is STILL unresolved after the neighbor returned: "+
					"10.119.0.0/16 blackholes for the life of the process "+
					"(adjacency %d orphaned; the neighbor now lists %d adjacencies, want 1)",
					ai, len(nb.adjs))
			}
			if dp.v4Fibs[0].Lookup(dst) != ai {
				t.Error("the route points at a different adjacency than the one it was given: " +
					"the FIB and the neighbor table disagree about who resolves this next hop")
			}
		})
	}
}

// TestNeighbor6WithdrawalRecovers is the IPv6 twin -- the same defect was
// copied into DeleteNeighbor6LCP when the v6 side was written.
func TestNeighbor6WithdrawalRecovers(t *testing.T) {
	nh, dstPfx := recoveryV6(2), recoveryV6(0)
	mac := [6]byte{2, 0, 0, 0, 0, 2}

	for _, tc := range []struct {
		name     string
		add      func(*Dataplane)
		withdraw func(*Dataplane)
	}{
		{"kernel import withdrawn by netlink",
			func(dp *Dataplane) { dp.AddNeighbor6LCP(0, nh, mac) },
			func(dp *Dataplane) { dp.DeleteNeighbor6LCP(0, nh) }},
		{"operator static removed",
			func(dp *Dataplane) { dp.AddNeighbor6Static(0, nh, mac) },
			func(dp *Dataplane) { dp.DeleteNeighbor6Static(0, nh) }},
		{"wire learn aged out",
			func(dp *Dataplane) {
				dp.neighbor6Update(0, nh, mac, NeighborReachable, dp.now().Add(neighborTTL))
			},
			func(dp *Dataplane) { dp.NeighborTick6(dp.now().Add(2 * neighborTTL)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2})
			dp.SetInterfaceAddr6(0, recoveryV6(1))
			dp.AddRoute6(dstPfx, 64, nh, 0)
			dst := recoveryV6(0x77)

			tc.add(dp)
			ai := dp.v6Fibs[0].Lookup(&dst)
			if ai == 0 || dp.Adj[ai].L2Len == 0 {
				t.Fatal("precondition: the route never resolved in the first place")
			}
			tc.withdraw(dp)
			if dp.Adj[ai].L2Len != 0 {
				t.Error("withdrawal left the adjacency resolved")
			}
			tc.add(dp)
			if dp.Adj[ai].L2Len == 0 {
				nb, _ := dp.LookupNeighbor6(0, nh)
				t.Fatalf("the route is STILL unresolved after the neighbor returned "+
					"(adjacency %d orphaned; neighbor lists %d adjacencies, want 1)",
					ai, len(nb.adjs))
			}
		})
	}
}

// TestWithdrawalDropsPureCacheEntries: the flip side. An entry NO route depends
// on must actually go away, or a withdrawal leaks a row per neighbor and the
// table grows without bound.
func TestWithdrawalDropsPureCacheEntries(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetInterfaceAddr(0, 0x0a010001)
	mac := [6]byte{2, 0, 0, 0, 0, 3}

	dp.AddNeighborLCP(0, 0x0a0100fe, mac) // nothing routes via it
	dp.DeleteNeighborLCP(0, 0x0a0100fe)
	if _, ok := dp.LookupNeighbor(0, 0x0a0100fe); ok {
		t.Error("a cache entry with no adjacency survived its withdrawal")
	}
	dp.AddNeighbor6LCP(0, recoveryV6(0xfe), mac)
	dp.DeleteNeighbor6LCP(0, recoveryV6(0xfe))
	if _, ok := dp.LookupNeighbor6(0, recoveryV6(0xfe)); ok {
		t.Error("a v6 cache entry with no adjacency survived its withdrawal")
	}
}

// TestNeighbor6LearnCap: the IPv6 half of the per-interface learn cap. This
// existed for IPv4 only for a release -- which bounded the smaller of the two
// address spaces and left the /64 unbounded.
func TestNeighbor6LearnCap(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetInterfaceAddr6(0, recoveryV6(1))
	exp := dp.now().Add(time.Minute)
	spray := func(i int) IP6 {
		ip := recoveryV6(0)
		ip[12], ip[13], ip[14], ip[15] = byte(i>>24), byte(i>>16), byte(i>>8), byte(i)
		return ip
	}
	for i := 0; i < maxLearnedPerIf+500; i++ {
		dp.neighbor6Update(0, spray(i), [6]byte{2, 0, 0, 0, 0, byte(i)}, NeighborReachable, exp)
	}
	if got := dp.learnedPerIf[0]; got > maxLearnedPerIf {
		t.Errorf("interface 0 holds %d learned v6 neighbors, past the cap of %d", got, maxLearnedPerIf)
	}
	if dp.Nd.LearnRefused == 0 {
		t.Error("nothing counted as refused, so an operator cannot tell this is happening")
	}
	// The operator and the kernel are still heard at the cap.
	dp.AddNeighbor6Static(0, recoveryV6(0xf1), [6]byte{2, 0, 0, 0, 1, 1})
	if nb, ok := dp.LookupNeighbor6(0, recoveryV6(0xf1)); !ok || nb.State != NeighborStatic {
		t.Error("a config static was refused by the wire-learn cap")
	}
	dp.AddNeighbor6LCP(0, recoveryV6(0xf2), [6]byte{2, 0, 0, 0, 1, 2})
	if nb, ok := dp.LookupNeighbor6(0, recoveryV6(0xf2)); !ok || nb.State != NeighborLCP {
		t.Error("a kernel import was refused by the wire-learn cap")
	}
}

// TestLearnBudgetIsSharedAcrossFamilies: one interface, one budget. Filling it
// from IPv4 must stop IPv6 learning on that interface too -- two independent
// caps would just be a bigger cap reached by alternating families.
func TestLearnBudgetIsSharedAcrossFamilies(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.SetInterfaceAddr6(0, recoveryV6(1))
	exp := dp.now().Add(time.Minute)
	for i := 0; i < maxLearnedPerIf; i++ {
		dp.neighborUpdate(0, uint32(0x0b000000+i), [6]byte{2, 0, 0, 0, 0, byte(i)}, NeighborReachable, exp)
	}
	if dp.neighbor6Update(0, recoveryV6(9), [6]byte{2, 0, 0, 0, 9, 9}, NeighborReachable, exp) {
		t.Error("v6 learned past a budget IPv4 had already spent on the same interface")
	}
	if dp.Nd.LearnRefused == 0 {
		t.Error("the v6 refusal was not counted")
	}
}

// TestGleanDoesNotSpendTheLearnBudget: ordinary forwarding to on-link hosts
// installs an incomplete entry per destination. Those are not learns and must
// not draw down the cap -- when they did, 4096 packets to unused addresses on
// a connected subnet permanently switched ARP learning off for that interface,
// with nothing in the counters to say so.
func TestGleanDoesNotSpendTheLearnBudget(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 24, 0)
	for i := 0; i < maxLearnedPerIf+100; i++ {
		dp.gleanHostRouteIdx(uint32(0x0a010000+i), 0) // as ip4-arp does per destination
	}
	if got := dp.learnedPerIf[0]; got != 0 {
		t.Errorf("glean host routes charged %d against the learn budget; they are not learns", got)
	}
	mac := [6]byte{2, 0, 0, 0, 0, 7}
	if !dp.neighborUpdate(0, 0x0a0100c8, mac, NeighborReachable, dp.now().Add(neighborTTL)) {
		t.Error("ARP learning was refused after ordinary forwarding to on-link hosts: " +
			"spraying DESTINATIONS disables resolution on the interface")
	}
	if dp.Arp.LearnRefused != 0 {
		t.Errorf("LearnRefused = %d with no attacker present", dp.Arp.LearnRefused)
	}
}

// TestImportsDoNotSpendTheLearnBudget: same argument for the kernel and the
// operator. A busy linux-cp interface imports the kernel's whole neighbor
// cache; that is not evidence of an attack and must not exhaust the cap.
func TestImportsDoNotSpendTheLearnBudget(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetInterfaceAddr(0, 0x0a010001)
	for i := 0; i < maxLearnedPerIf+100; i++ {
		dp.AddNeighborLCP(0, uint32(0x0b000000+i), [6]byte{2, 0, 0, 0, 0, byte(i)})
	}
	if got := dp.learnedPerIf[0]; got != 0 {
		t.Errorf("kernel imports charged %d against the wire-learn budget", got)
	}
	if !dp.neighborUpdate(0, 0x0c000001, [6]byte{2, 0, 0, 0, 1, 1}, NeighborReachable, dp.now().Add(neighborTTL)) {
		t.Error("the kernel's own imports consumed the budget and disabled ARP learning here")
	}
}

// TestRefusedLearnIsNotCountedOrPublished: at the cap, a refused learn must not
// be reported as a learn and must not be fanned out to the other workers.
func TestRefusedLearnIsNotCountedOrPublished(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetInterfaceAddr(0, 0x0a010001)
	published := 0
	dp.NeighborPublish = func(NeighborEvent) { published++ }
	exp := dp.now().Add(neighborTTL)
	for i := 0; i < maxLearnedPerIf; i++ {
		dp.neighborUpdate(0, uint32(0x0b000000+i), [6]byte{2, 0, 0, 0, 0, byte(i)}, NeighborReachable, exp)
	}
	before, pubBefore := dp.Arp.RequestsLearned, published

	// 200 more ARP requests from strangers, through the real learn path.
	for i := 0; i < 200; i++ {
		dp.arpLearn(0, arpOpRequest, [6]byte{2, 0, 0, 0, 9, byte(i)},
			uint32(0x0c000000+i), 0x0a010001)
	}
	if dp.Arp.RequestsLearned != before {
		t.Errorf("requests-learned rose by %d while the table learned nothing: "+
			"the counter reports success during the exact failure it exists to show",
			dp.Arp.RequestsLearned-before)
	}
	if published != pubBefore {
		t.Errorf("%d refused learns were still fanned out to every worker: "+
			"the cap bounds the table but not the work", published-pubBefore)
	}
	if dp.Arp.LearnRefused < 200 {
		t.Errorf("LearnRefused = %d, want at least 200", dp.Arp.LearnRefused)
	}

	// A neighbor that is NOT new still refreshes at the cap -- an established
	// peer must not stop resolving because strangers filled the table.
	if !dp.neighborUpdate(0, 0x0b000001, [6]byte{2, 0, 0, 0, 0, 1}, NeighborReachable, exp) {
		t.Error("an existing neighbor could not be refreshed at the cap")
	}
}

// TestUnsolicitedAdvertisementCreatesNoEntry: RFC 4861 §7.2.5 -- an NA for a
// target we hold no entry for is discarded, not learned. Without this, any host
// on the segment mints a table row per address it names, and the cap only turns
// unbounded growth into bounded-but-full.
func TestUnsolicitedAdvertisementCreatesNoEntry(t *testing.T) {
	dp := v6Rig(t)
	stranger := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xbe, 0xef)

	inject(t, dp, 0, mkNA(0, stranger, [6]byte{2, 0, 0, 0, 0xbe, 0xef}, ourV6))
	if _, ok := dp.LookupNeighbor6(0, stranger); ok {
		t.Error("an unsolicited advertisement created a neighbor entry")
	}
	if dp.Nd.AdvNoEntry != 1 {
		t.Errorf("nd adverts-no-entry = %d, want 1 (the discard is invisible otherwise)", dp.Nd.AdvNoEntry)
	}
	if dp.Nd.AdvLearned != 0 {
		t.Error("a discarded advertisement was counted as learned")
	}

	// The entry we DO solicit still resolves: the rule bounds strangers, not
	// the router's own resolution. peerV6 has an entry because a route points
	// at it, so its advertisement is an update and is taken.
	inject(t, dp, 0, mkNA(0, peerV6, peer6MAC, ourV6))
	if nb, ok := dp.LookupNeighbor6(0, peerV6); !ok || nb.State != NeighborReachable {
		t.Fatal("the router's own next hop could not be resolved by its advertisement")
	}
}

// TestArpReplyAtTheCapReachesTheWorkerThatAsked: the learn cap bounds NEW
// rows, and an incomplete entry a worker is resolving is not one. But the cap
// is checked on whichever replica the reply reaches, and that replica has no
// entry: it refused the reply and told nobody, so with an interface at its cap
// -- 4096 requests from distinct senders is all it takes -- a connected host
// resolved only if its reply happened to land on the worker that had asked.
func TestArpReplyAtTheCapReachesTheWorkerThatAsked(t *testing.T) {
	clk := time.Unix(1000, 0)
	ourMAC := [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}
	newRep := func() *Dataplane {
		dp := NewForwarder(Config{Routes: -1, Outputs: 1})
		dp.Clock = func() time.Time { return clk }
		dp.SetPortMAC(0, ourMAC)
		dp.SetInterfaceAddr(0, 0x0a020001)
		dp.AddConnectedV4(0x0a020000, 16, 0)
		return dp
	}
	w0, w1, w2 := newRep(), newRep(), newRep()
	var events []NeighborEvent
	w1.NeighborPublish = func(ev NeighborEvent) { events = append(events, ev) }
	fanout := func() {
		for _, ev := range events {
			w0.ApplyNeighborEvent(ev)
			w2.ApplyNeighborEvent(ev)
		}
		events = nil
	}

	// Fill the interface to its cap with frames the learn rules accept:
	// requests for our address, each from a different sender.
	for i := 0; i < maxLearnedPerIf; i++ {
		mac := [6]byte{2, 0xaa, 0, 0, byte(i >> 8), byte(i)}
		inject(t, w1, 0, mkArp(0, arpOpRequest, mac, uint32(0x0a021000+i), 0x0a020001, broadcastMAC))
	}
	fanout()
	if w0.learnedPerIf[0] != maxLearnedPerIf || w1.learnedPerIf[0] != maxLearnedPerIf {
		t.Fatalf("precondition: replicas hold %d and %d learned entries, want the cap of %d",
			w0.learnedPerIf[0], w1.learnedPerIf[0], maxLearnedPerIf)
	}

	// Worker 0 forwards to a connected host it has never seen, and asks.
	const host = 0x0a020077
	hostMAC := [6]byte{0x02, 0xee, 0, 0, 0, 0x77}
	inject(t, w0, 0, mkVlanPacket(0, host))
	if nb, ok := w0.LookupNeighbor(0, host); !ok || nb.State != NeighborIncomplete || w0.Arp.RequestsSent != 1 {
		t.Fatalf("precondition: worker 0 did not glean and ask (%+v)", w0.Arp)
	}

	// The reply arrives on worker 1, which is at the cap and holds no entry.
	inject(t, w1, 0, mkArp(0, arpOpReply, hostMAC, host, 0x0a020001, ourMAC))
	if _, ok := w1.LookupNeighbor(0, host); ok {
		t.Fatal("worker 1 created an entry past the learn cap")
	}
	if w1.Arp.LearnRefused != 1 || w1.Arp.RepliesLearned != 0 {
		t.Fatalf("worker 1 did not refuse and count the learn: %+v", w1.Arp)
	}
	if len(events) != 1 || !events[0].RefreshOnly {
		t.Fatalf("worker 1 published %d events for the refused reply, want one refresh-only: %+v", len(events), events)
	}
	fanout()

	if nb, _ := w0.LookupNeighbor(0, host); nb.State != NeighborReachable || nb.MAC != hostMAC {
		t.Fatalf("worker 0 asked, worker 1 heard the answer at the cap, and worker 0 is still waiting: %+v "+
			"(w1 arp %+v)", nb, w1.Arp)
	}
	if w0.Arp.RefreshApplied != 1 {
		t.Fatalf("worker 0 refresh-applied = %d, want 1", w0.Arp.RefreshApplied)
	}
	// Handing it on must not become a way past the cap: the replica that was
	// not waiting creates nothing.
	if _, ok := w2.LookupNeighbor(0, host); ok {
		t.Fatal("a refresh-only reply created an entry on a replica that held none")
	}
	if w2.learnedPerIf[0] != maxLearnedPerIf {
		t.Fatalf("worker 2 holds %d learned entries, want the cap of %d", w2.learnedPerIf[0], maxLearnedPerIf)
	}

	// And it is bounded: a flood of replies past the cap costs the peers at
	// most the per-second ceiling.
	for i := 0; i < ndRefreshPerSec*3; i++ {
		inject(t, w1, 0, mkArp(0, arpOpReply, hostMAC, uint32(0x0a030000+i), 0x0a020001, ourMAC))
	}
	if len(events) != ndRefreshPerSec-1 { // one of this second's budget went to the real reply
		t.Fatalf("a reply flood at the cap published %d hand-offs in one second, want %d", len(events), ndRefreshPerSec-1)
	}
}
