package dataplane

import (
	"testing"
	"time"
)

// What a frame from the segment may teach the neighbor table.
//
// The table used to take the sender of every ARP frame and every neighbor
// solicitation it saw. That is more than any host stack does, and it meant a
// station could put rows into the router's table without the router ever
// having been addressed: by announcing addresses (gratuitous ARP), by asking
// for a third party, or by claiming the router's own address. The rules now:
//
//   - a NEW entry comes from a frame addressed to us -- an ARP request or a
//     neighbor solicitation for one of our addresses on that interface -- or
//     from an ARP reply (which answers a request some worker sent);
//   - any other ARP frame may only UPDATE an entry that already exists, which
//     is what keeps a gratuitous ARP after a failover working;
//   - a solicitation for somebody else teaches nothing (RFC 4861 7.2.3);
//   - an advertisement without the Override flag does not move a reachable
//     entry to a different MAC (RFC 4861 7.2.5);
//   - our own address is never learned from the wire.

var (
	ourMACTest   = [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}
	otherMACTest = [6]byte{0x02, 0xee, 0x00, 0x00, 0x00, 0x99}
)

const (
	ourIPTest      = 0x0a020001 // arpTestRig's address on interface 0
	strangerIPTest = 0x0a020032 // 10.2.0.50: nobody the router has dealt with
	thirdIPTest    = 0x0a02003c // 10.2.0.60
)

func TestGratuitousArpForUnknownAddressCreatesNoEntry(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   uint16
	}{{"request form", arpOpRequest}, {"reply form", arpOpReply}} {
		t.Run(tc.name, func(t *testing.T) {
			dp, _ := arpTestRig(t)
			inject(t, dp, 0, mkArp(0, tc.op, otherMACTest, strangerIPTest, strangerIPTest, broadcastMAC))
			if nb, ok := dp.LookupNeighbor(0, strangerIPTest); ok {
				t.Fatalf("an announcement for an address the router never dealt with created an entry: %+v", nb)
			}
			if dp.Arp.Gratuitous != 0 {
				t.Fatalf("a gratuitous ARP that taught nothing was counted as learned: %+v", dp.Arp)
			}
		})
	}
}

func TestGratuitousArpStillMovesAKnownNeighbor(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   uint16
	}{{"request form", arpOpRequest}, {"reply form", arpOpReply}} {
		t.Run(tc.name, func(t *testing.T) {
			dp, _ := arpTestRig(t)
			inject(t, dp, 0, mkArp(0, arpOpRequest, peerMACTest, peerIPTest, ourIPTest, broadcastMAC))
			if nb, ok := dp.LookupNeighbor(0, peerIPTest); !ok || nb.MAC != peerMACTest {
				t.Fatalf("precondition: a request for our address did not teach its sender (%+v)", dp.Arp)
			}
			inject(t, dp, 0, mkArp(0, tc.op, otherMACTest, peerIPTest, peerIPTest, broadcastMAC))
			if nb, _ := dp.LookupNeighbor(0, peerIPTest); nb.MAC != otherMACTest {
				t.Fatalf("a gratuitous ARP did not move a known neighbor: MAC %x, want %x", nb.MAC, otherMACTest)
			}
			if dp.Arp.Gratuitous != 1 {
				t.Fatalf("gratuitous = %d, want 1 (%+v)", dp.Arp.Gratuitous, dp.Arp)
			}
		})
	}
}

func TestArpRequestForAThirdPartyCreatesNoEntry(t *testing.T) {
	dp, _ := arpTestRig(t)
	inject(t, dp, 0, mkArp(0, arpOpRequest, otherMACTest, strangerIPTest, thirdIPTest, broadcastMAC))
	if nb, ok := dp.LookupNeighbor(0, strangerIPTest); ok {
		t.Fatalf("a request for somebody else created an entry for its sender: %+v", nb)
	}
	if dp.Arp.RequestsLearned != 0 || dp.Arp.NotForUs != 1 {
		t.Fatalf("counters after one third-party request: %+v", dp.Arp)
	}

	// The same frame from a neighbor the router already knows keeps the
	// entry current: no new row, so nothing an outsider can grow.
	inject(t, dp, 0, mkArp(0, arpOpRequest, peerMACTest, peerIPTest, ourIPTest, broadcastMAC))
	inject(t, dp, 0, mkArp(0, arpOpRequest, otherMACTest, peerIPTest, thirdIPTest, broadcastMAC))
	if nb, _ := dp.LookupNeighbor(0, peerIPTest); nb.MAC != otherMACTest {
		t.Fatalf("a known neighbor's request for a third party did not refresh it: MAC %x", nb.MAC)
	}
}

// A reply creates an entry on whichever replica it lands on: with one table
// per worker, the reply to a request another worker sent is indistinguishable
// from an unsolicited one, and refusing it would leave that worker waiting.
func TestArpReplyOnAnotherWorkerStillResolves(t *testing.T) {
	w0, _ := arpTestRig(t)
	w1, _ := arpTestRig(t)
	var events []NeighborEvent
	w1.NeighborPublish = func(ev NeighborEvent) { events = append(events, ev) }

	// 1.0/16 via 10.2.0.2: the first packet parks and worker 0 asks.
	inject(t, w0, 0, mkVlanPacket(0, 0x01000001))
	if nb, ok := w0.LookupNeighbor(0, peerIPTest); !ok || nb.State != NeighborIncomplete {
		t.Fatalf("precondition: worker 0 holds no incomplete entry for the next hop (%+v)", w0.Arp)
	}
	inject(t, w1, 0, mkArp(0, arpOpReply, peerMACTest, peerIPTest, ourIPTest, ourMACTest))
	for _, ev := range events {
		w0.ApplyNeighborEvent(ev)
	}
	if nb, _ := w0.LookupNeighbor(0, peerIPTest); nb.State != NeighborReachable || nb.MAC != peerMACTest {
		t.Fatalf("worker 0 asked, worker 1 heard the answer, and worker 0 is still waiting: %+v", nb)
	}
}

func TestArpNeverLearnsOurOwnAddress(t *testing.T) {
	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		{"request for our address", mkArp(0, arpOpRequest, otherMACTest, ourIPTest, ourIPTest, broadcastMAC)},
		{"request for a third party", mkArp(0, arpOpRequest, otherMACTest, ourIPTest, thirdIPTest, broadcastMAC)},
		{"reply addressed to us", mkArp(0, arpOpReply, otherMACTest, ourIPTest, peerIPTest, ourMACTest)},
		{"gratuitous reply", mkArp(0, arpOpReply, otherMACTest, ourIPTest, ourIPTest, broadcastMAC)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp, _ := arpTestRig(t)
			inject(t, dp, 0, tc.pkt)
			if nb, ok := dp.LookupNeighbor(0, ourIPTest); ok {
				t.Fatalf("the router cached its own address at a foreign MAC: %+v", nb)
			}
			if dp.Arp.AddrConflict != 1 {
				t.Fatalf("address-conflict = %d, want 1 (%+v)", dp.Arp.AddrConflict, dp.Arp)
			}
			if dp.Arp.RequestsLearned+dp.Arp.RepliesLearned+dp.Arp.Gratuitous != 0 {
				t.Fatalf("a conflicting frame was counted as learned: %+v", dp.Arp)
			}
		})
	}

	// Our own announcement coming back (a reflecting switch, an anycast
	// gateway twin with the same MAC) is not a conflict and is not learned.
	dp, _ := arpTestRig(t)
	inject(t, dp, 0, mkArp(0, arpOpRequest, ourMACTest, ourIPTest, ourIPTest, broadcastMAC))
	if _, ok := dp.LookupNeighbor(0, ourIPTest); ok || dp.Arp.AddrConflict != 0 {
		t.Fatalf("our own gratuitous ARP reflected back: learned=%v, counters %+v", ok, dp.Arp)
	}
}

// The linux-cp branch gleans with the same rules: Linux owns the reply, the
// dataplane's table still only takes what was addressed to the router.
func TestArpGleanOnLinuxCPFollowsTheLearnRules(t *testing.T) {
	dp, _ := arpTestRig(t)
	rec := &puntRecorder{}
	dp.SetPuntSink(rec)
	dp.SetInterfaceLCP(0, true)

	inject(t, dp, 0, mkArp(0, arpOpRequest, otherMACTest, strangerIPTest, thirdIPTest, broadcastMAC))
	inject(t, dp, 0, mkArp(0, arpOpRequest, otherMACTest, strangerIPTest, strangerIPTest, broadcastMAC))
	if _, ok := dp.LookupNeighbor(0, strangerIPTest); ok {
		t.Fatal("a third-party request or a gratuitous ARP created an entry on a linux-cp interface")
	}
	inject(t, dp, 0, mkArp(0, arpOpRequest, peerMACTest, peerIPTest, ourIPTest, broadcastMAC))
	if nb, ok := dp.LookupNeighbor(0, peerIPTest); !ok || nb.MAC != peerMACTest {
		t.Fatal("a request for our address was not gleaned on a linux-cp interface")
	}
	if len(rec.frames) != 3 {
		t.Fatalf("%d frames punted, want 3: the kernel must see every ARP frame", len(rec.frames))
	}
}

var strangerV6 = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50)
var thirdV6 = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x60)

func TestSolicitationForAnotherTargetTeachesNothing(t *testing.T) {
	dp := v6Rig(t)
	inject(t, dp, 0, mkNS(0, strangerV6, thirdV6, otherMACTest))
	if nb, ok := dp.LookupNeighbor6(0, strangerV6); ok {
		t.Fatalf("a solicitation for somebody else created an entry for its sender: %+v", nb)
	}
	if dp.Nd.SolLearned != 0 || dp.Nd.NotForUs != 1 {
		t.Fatalf("counters after one third-party solicitation: %+v", dp.Nd)
	}

	// Nor does it move a neighbor the router already knows.
	inject(t, dp, 0, mkNS(0, peerV6, ourV6, peer6MAC))
	inject(t, dp, 0, mkNS(0, peerV6, thirdV6, otherMACTest))
	if nb, ok := dp.LookupNeighbor6(0, peerV6); !ok || nb.MAC != peer6MAC {
		t.Fatalf("a solicitation for somebody else moved a known neighbor: %+v", nb)
	}

	// On a linux-cp interface the glean applies the same rule.
	lcp := v6Rig(t)
	lcp.SetPuntSink(&puntRecorder{})
	lcp.SetInterfaceLCP(0, true)
	inject(t, lcp, 0, mkNS(0, strangerV6, thirdV6, otherMACTest))
	if _, ok := lcp.LookupNeighbor6(0, strangerV6); ok {
		t.Fatal("a solicitation for somebody else created an entry on a linux-cp interface")
	}
	inject(t, lcp, 0, mkNS(0, peerV6, ourV6, peer6MAC))
	if nb, ok := lcp.LookupNeighbor6(0, peerV6); !ok || nb.MAC != peer6MAC {
		t.Fatal("a solicitation for our address was not gleaned on a linux-cp interface")
	}
}

func TestNdNeverLearnsOurOwnAddress(t *testing.T) {
	dp := v6Rig(t)
	// A solicitation sent FROM our address.
	inject(t, dp, 0, mkNS(0, ourV6, ourV6, otherMACTest))
	if nb, ok := dp.LookupNeighbor6(0, ourV6); ok {
		t.Fatalf("the router cached its own address at a foreign MAC: %+v", nb)
	}
	if dp.Nd.AddrConflict != 1 || dp.Nd.SolLearned != 0 {
		t.Fatalf("after a solicitation from our own address: %+v", dp.Nd)
	}
	// An advertisement FOR our address.
	allNodes := ip6(0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	inject(t, dp, 0, mkNAFlags(0, ourV6, otherMACTest, allNodes, naFlagOverride))
	if _, ok := dp.LookupNeighbor6(0, ourV6); ok || dp.Nd.AddrConflict != 2 {
		t.Fatalf("after an advertisement for our own address: %+v", dp.Nd)
	}
	if dp.Nd.AdvNoEntry != 0 {
		t.Fatalf("an advertisement for our own address was counted as adverts-no-entry: %+v", dp.Nd)
	}
	// Our own advertisement reflected back is neither.
	inject(t, dp, 0, mkNAFlags(0, ourV6, ourMACTest, allNodes, naFlagOverride))
	if dp.Nd.AddrConflict != 2 {
		t.Fatalf("our own advertisement reflected back was counted as a conflict: %+v", dp.Nd)
	}
}

func TestAdvertisementWithoutOverrideKeepsTheCachedMAC(t *testing.T) {
	dp := v6Rig(t)
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	inject(t, dp, 0, mkNS(0, peerV6, ourV6, peer6MAC))
	nb, ok := dp.LookupNeighbor6(0, peerV6)
	if !ok || nb.MAC != peer6MAC || nb.State != NeighborReachable {
		t.Fatalf("precondition: peer not learned from its solicitation (%+v)", dp.Nd)
	}
	exp0 := nb.Expires

	// Override clear, different MAC: the entry stays as it is.
	now = now.Add(time.Minute)
	inject(t, dp, 0, mkNAFlags(0, peerV6, otherMACTest, ourV6, naFlagSolicited))
	nb, _ = dp.LookupNeighbor6(0, peerV6)
	if nb.MAC != peer6MAC {
		t.Fatalf("an advertisement without Override moved a reachable entry to %x", nb.MAC)
	}
	if !nb.Expires.Equal(exp0) {
		t.Fatal("an advertisement that was not applied extended the entry's lifetime")
	}
	if dp.Nd.AdvLearned != 0 || dp.Nd.AdvNoEntry != 0 || dp.Nd.AdvHandedOn != 0 {
		t.Fatalf("a refused advertisement was counted or handed on: %+v", dp.Nd)
	}

	// Override clear, same MAC: a plain confirmation, and it refreshes.
	inject(t, dp, 0, mkNAFlags(0, peerV6, peer6MAC, ourV6, naFlagSolicited))
	nb, _ = dp.LookupNeighbor6(0, peerV6)
	if !nb.Expires.After(exp0) || dp.Nd.AdvLearned != 1 {
		t.Fatalf("a confirming advertisement did not refresh the entry (%+v)", dp.Nd)
	}

	// Override set: the neighbor moved, and says so.
	inject(t, dp, 0, mkNAFlags(0, peerV6, otherMACTest, ourV6, naFlagOverride))
	if nb, _ = dp.LookupNeighbor6(0, peerV6); nb.MAC != otherMACTest {
		t.Fatalf("an advertisement with Override did not move the entry: MAC %x", nb.MAC)
	}
}

func TestAdvertisementWithoutOverrideCompletesAnIncompleteEntry(t *testing.T) {
	dp := v6Rig(t) // 3001::/16 via peerV6
	inject(t, dp, 0, mkV6(0, ourV6, dstV6, 17, make([]byte, 8), 64))
	if nb, ok := dp.LookupNeighbor6(0, peerV6); !ok || nb.State != NeighborIncomplete {
		t.Fatalf("precondition: no incomplete entry for the next hop (%+v)", dp.Nd)
	}
	inject(t, dp, 0, mkNAFlags(0, peerV6, peer6MAC, ourV6, naFlagSolicited))
	if nb, _ := dp.LookupNeighbor6(0, peerV6); nb.State != NeighborReachable || nb.MAC != peer6MAC {
		t.Fatalf("an advertisement without Override did not complete resolution: %+v", nb)
	}
}

// The rule holds for the node, not only for the replica that received the
// advertisement: handed on to a peer, it carries its Override flag with it.
func TestHandedOnAdvertisementKeepsItsOverrideFlag(t *testing.T) {
	// No route through the peer here: a route-backed next hop would give both
	// replicas an entry, and the case under test is the replica that has none.
	newRep := func() *Dataplane {
		dp := NewForwarder(Config{Routes: -1, Outputs: 1})
		now := time.Unix(1000, 0)
		dp.Clock = func() time.Time { return now }
		dp.SetPortMAC(0, ourMACTest)
		dp.SetInterfaceAddr6(0, ourV6)
		return dp
	}
	w0, w1 := newRep(), newRep()
	var events []NeighborEvent
	w1.NeighborPublish = func(ev NeighborEvent) { events = append(events, ev) }

	// Worker 0 knows the peer; worker 1 does not.
	inject(t, w0, 0, mkNS(0, peerV6, ourV6, peer6MAC))
	inject(t, w1, 0, mkNAFlags(0, peerV6, otherMACTest, ourV6, naFlagSolicited))
	if len(events) != 1 || !events[0].RefreshOnly {
		t.Fatalf("worker 1 handed on %d events, want one refresh-only: %+v", len(events), events)
	}
	w0.ApplyNeighborEvent(events[0])
	if nb, _ := w0.LookupNeighbor6(0, peerV6); nb.MAC != peer6MAC {
		t.Fatalf("an advertisement without Override, handed on by a peer, moved the entry to %x", nb.MAC)
	}

	events = nil
	inject(t, w1, 0, mkNAFlags(0, peerV6, otherMACTest, ourV6, naFlagSolicited|naFlagOverride))
	if len(events) != 1 {
		t.Fatalf("worker 1 handed on %d events, want 1", len(events))
	}
	w0.ApplyNeighborEvent(events[0])
	if nb, _ := w0.LookupNeighbor6(0, peerV6); nb.MAC != otherMACTest {
		t.Fatalf("an advertisement with Override, handed on by a peer, was not applied: MAC %x", nb.MAC)
	}
}
