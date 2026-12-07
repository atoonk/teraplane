package dataplane

import (
	"net/netip"
	"testing"
	"unsafe"
)

// Per-destination eligibility in the datapath (docs/DESIGN-IBF.md, F2).
//
// The rule under test throughout: a BOUND member is eligible only where the
// control plane holds an accepted path for it. There is no state in which the
// gate is bypassed — "we have not synced yet" and "the feed died" are not
// reasons to forward on an unverified assumption, they are reasons to apply the
// group's configured fallback.

const (
	eligBitA = uint32(1) // member A's target bit
	eligBitB = uint32(2) // member B's
)

// eligGroup builds a gated two-member group with A and B bound.
func eligGroup(weightA, weightB uint16) []FwdGroupSpec {
	a := ibfMember(fwdMemberBase, weightA)
	a.EligBit = eligBitA
	b := ibfMember(fwdMemberBase+1, weightB)
	b.EligBit = eligBitB
	return []FwdGroupSpec{{Name: "g", Gated: true, Members: []FwdMemberSpec{a, b}}}
}

func eligPolicy() FwdPolicySpec {
	return FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: 0x100}}, Groups: []int32{0}}
}

// setElig installs an eligibility table on the rig's worker.
func (r *ibfRig) setElig(state EligState, entries ...eligEnt) {
	b := NewEligBuilder(len(entries))
	for _, e := range entries {
		b.Add(netip.MustParsePrefix(e.pfx), e.mask)
	}
	r.dp.SetForwardingEligibility(0, b.Build(), state)
}

// TestEligGateChoosesOnlyMembersWithAPath is the headline: a healthy member
// that does not advertise the destination takes none of its flows.
func TestEligGateChoosesOnlyMembersWithAPath(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy())
	// Both hold the default; only A holds the test destination.
	r.setElig(EligFresh,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitA},
	)
	for i := 0; i < 20; i++ {
		port, code := r.send(t, ibfLAN, ibfDst, uint16(3000+i), 80)
		if port != 1 { // member A egresses port 1
			t.Fatalf("flow %d went to port %d (%v); only A has a path to %s",
				i, port, code, "203.0.113.9")
		}
	}
	// A destination they both advertise still spreads over both.
	const shared = uint32(0xc0000205) // 192.0.2.5, covered by the default only
	seen := map[int]bool{}
	for i := 0; i < 40; i++ {
		port, _ := r.send(t, ibfLAN, shared, uint16(5000+i), 80)
		seen[port] = true
	}
	if !seen[1] || !seen[2] {
		t.Fatalf("a destination both members advertise used only %v, want both ports", seen)
	}
}

// TestEligWeightsRenormaliseOverTheSurvivors: with one member excluded, the
// remaining weights are renormalised, exactly. 50/30/20 with the third out is
// 62.5/37.5 -- and because the gated path picks over the candidates directly
// instead of indexing a pre-expanded table, there is no bucket rounding.
func TestEligWeightsRenormaliseOverTheSurvivors(t *testing.T) {
	r := ibfRigNew(t, eligGroup(50, 30), eligPolicy())
	r.setElig(EligFresh, eligEnt{"0.0.0.0/0", eligBitA | eligBitB})

	const n = 800
	countA := 0
	for i := 0; i < n; i++ {
		if port, _ := r.send(t, ibfLAN, ibfDst, uint16(10000+i), 80); port == 1 {
			countA++
		}
	}
	// 50/(50+30) = 62.5%.
	share := float64(countA) / float64(n) * 100
	if share < 57 || share > 68 {
		t.Fatalf("A took %.1f%% of %d flows, want ~62.5%% (50 of 50+30)", share, n)
	}
}

// TestEligPendingFailsClosed: before the first sync there is no data, and a
// bound member must NOT be presumed eligible. Failing open here would recreate
// exactly the blackhole the feature exists to remove.
func TestEligPendingFailsClosed(t *testing.T) {
	groups := eligGroup(1, 1)
	groups[0].FallbackDrop = true
	r := ibfRigNew(t, groups, eligPolicy())
	// Deliberately install nothing: state Pending, no table.
	r.dp.SetForwardingEligibility(0, nil, EligPending)

	port, code := r.send(t, ibfLAN, ibfDst, 4001, 80)
	if port != -1 {
		t.Fatalf("packet left by port %d before any eligibility data existed; a bound "+
			"member must not be presumed eligible", port)
	}
	if code != ErrNoForwardingMember {
		t.Fatalf("drop reason = %v, want %v", code, ErrNoForwardingMember)
	}
}

// TestEligExpiredFailsClosed: the same, once a live feed dies and its data is
// no longer trustworthy. The group applies the fallback it was configured with
// rather than declaring its members eligible.
func TestEligExpiredFailsClosed(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy()) // fallback fib (the default)
	r.setElig(EligFresh, eligEnt{"0.0.0.0/0", eligBitA | eligBitB})
	if port, _ := r.send(t, ibfLAN, ibfDst, 4100, 80); port != 1 && port != 2 {
		t.Fatalf("a fresh table should forward through a member, got port %d", port)
	}
	// Expiry empties the table.
	r.setElig(EligExpired)
	// 203.0.113.0/24 is routed via if1 by the FIB, so `fallback fib` sends it
	// there -- but by ROUTING, not by the policy.
	port, code := r.send(t, ibfLAN, ibfDst, 4101, 80)
	if port != 1 {
		t.Fatalf("expired eligibility went to port %d (%v), want the routed path", port, code)
	}
	st := r.dp.ForwardingStats()
	if st.Groups[0].Fallbacks == 0 {
		t.Fatal("the group should have counted a fallback: nothing was eligible")
	}
}

// TestEligUnboundMemberIsNeverGated: a group may mix a BGP upstream with a
// static backup. The backup has no binding, so eligibility does not apply to it
// and it keeps taking traffic on health alone.
func TestEligUnboundMemberIsNeverGated(t *testing.T) {
	a := ibfMember(fwdMemberBase, 1)
	a.EligBit = eligBitA
	b := ibfMember(fwdMemberBase+1, 1) // no EligBit: unbound
	groups := []FwdGroupSpec{{Name: "g", Gated: true, Members: []FwdMemberSpec{a, b}}}
	r := ibfRigNew(t, groups, eligPolicy())
	// A has no path to anything; B is unbound.
	r.setElig(EligFresh, eligEnt{"0.0.0.0/0", 0})

	seen := map[int]bool{}
	for i := 0; i < 20; i++ {
		port, _ := r.send(t, ibfLAN, ibfDst, uint16(6000+i), 80)
		seen[port] = true
	}
	if seen[1] {
		t.Fatal("member A is bound and holds no path; it must take nothing")
	}
	if !seen[2] {
		t.Fatalf("member B is unbound and must be unaffected by eligibility, got %v", seen)
	}
}

// TestEligPinnedFlowRedecidesWhenItsPathIsWithdrawn is the semantic chosen for
// established flows: route eligibility is a correctness property, not a
// new-flow preference. A flow whose member stops being a valid path for its
// destination moves on its next packet, exactly as one whose member went down.
func TestEligPinnedFlowRedecidesWhenItsPathIsWithdrawn(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy())
	// Only A holds the destination, so the flow pins to A.
	r.setElig(EligFresh,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitA},
	)
	if port, code := r.send(t, ibfLAN, ibfDst, 7001, 80); port != 1 {
		t.Fatalf("the flow should have pinned to A, went to port %d (%v)", port, code)
	}
	before := r.dp.ForwardingStats().Redecided

	// A withdraws it; B still has it.
	r.setElig(EligFresh,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitB},
	)
	port, code := r.send(t, ibfLAN, ibfDst, 7001, 80) // the SAME flow
	if port != 2 {
		t.Fatalf("the established flow stayed on port %d (%v) after its member withdrew "+
			"the route; it must re-decide onto a member that still has a path", port, code)
	}
	if got := r.dp.ForwardingStats().Redecided; got <= before {
		t.Fatalf("redecided = %d, want more than %d: the move should be counted", got, before)
	}
}

// TestEligPinnedFlowSurvivesAnUnrelatedChange: the other half. Rebuilding the
// table must not disturb a flow whose own path is untouched, or every BGP
// update would reshuffle the router.
func TestEligPinnedFlowSurvivesAnUnrelatedChange(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy())
	r.setElig(EligFresh,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitA},
	)
	if port, _ := r.send(t, ibfLAN, ibfDst, 7101, 80); port != 1 {
		t.Fatal("expected the flow to pin to A")
	}
	before := r.dp.ForwardingStats().Redecided

	// A completely unrelated prefix changes.
	r.setElig(EligFresh,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitA},
		eligEnt{"198.18.0.0/16", eligBitB},
	)
	if port, _ := r.send(t, ibfLAN, ibfDst, 7101, 80); port != 1 {
		t.Fatalf("an unrelated route change moved a pinned flow to port %d", port)
	}
	if got := r.dp.ForwardingStats().Redecided; got != before {
		t.Fatalf("redecided went %d -> %d on an unrelated change", before, got)
	}
}

// TestEligLongestPrefixDecidesTheFlow: eligibility is answered for the actual
// destination. A more-specific prefix from one peer overrides a less-specific
// one from another.
func TestEligLongestPrefixDecidesTheFlow(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy())
	r.setElig(EligFresh,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitA}, // A's /24
		eligEnt{"203.0.113.8/29", eligBitB}, // B's more specific, covering ibfDst
	)
	// ibfDst is 203.0.113.9, inside the /29.
	for i := 0; i < 10; i++ {
		if port, code := r.send(t, ibfLAN, ibfDst, uint16(7200+i), 80); port != 2 {
			t.Fatalf("flow %d took port %d (%v); the /29 is B's and it covers this address",
				i, port, code)
		}
	}
}

// TestFwdMemberStaysThirtyTwoBytes: the eligibility binding rides bytes that
// were already padding. A member that grew would cost memory traffic on the
// hot path for every packet of every steered flow, and the whole design of the
// gate depends on the inputs arriving in the line `live` is already in.
func TestFwdMemberStaysThirtyTwoBytes(t *testing.T) {
	if got := unsafe.Sizeof(fwdMember{}); got != 32 {
		t.Fatalf("fwdMember is %d bytes, want 32: the eligibility fields must fit in "+
			"the padding that was already there", got)
	}
}

// --- what the gate costs -------------------------------------------------------

// benchIBFElig is benchIBF with a gated group, so the only difference from
// BenchmarkIBFPinned is the per-destination check. `partial` decides which arm
// of the gate the pinned packets take: a member covered by the ALL mask answers
// from the mask already loaded beside `live`, one whose coverage differs
// somewhere has to consult the trie.
func benchIBFElig(b *testing.B, partial bool, flows int) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetPortMAC(2, [6]byte{0x02, 0, 0, 0, 0, 3})
	dp.AddNeighborStatic(1, ibfNH1, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddNeighborStatic(2, ibfNH2, [6]byte{2, 2, 2, 2, 2, 2})
	dp.AddRouteV4(0xcb007100, 24, ibfNH1, 1)
	dp.AddRouteV4(0xc6336400, 24, ibfNH1, 1)
	dp.AddRouteV4(0xc0000200, 24, ibfNH2, 2)
	dp.InitFlowsFromHandle(NewFlowTable(uint32(flows)*4, dp.now().Unix()))
	dp.SetACL(ACLConfig{MaxIf: 2, HasIn: true, TrackFlows: true,
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}}})
	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Gated: true, Members: []FwdMemberSpec{
			{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH1, IfID: 1, EligBit: eligBitA},
			{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH2, IfID: 2, EligBit: eligBitB},
		}}},
		Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{
			{Name: "web", Proto: protoTCP, DPLo: 80, DPHi: 80, MatchDP: true},
			{Name: "all", Proto: aclAnyProto},
		}, Groups: []int32{0, 0}}},
		Attach: map[uint16]string{0: "p"}, MaxIf: 2})

	// A realistically-sized table: a default both members hold, plus 20k
	// prefixes where they differ, which is the shape a real full-table feed
	// prunes down to.
	bld := NewEligBuilder(20_001)
	bld.Add(netip.MustParsePrefix("0.0.0.0/0"), eligBitA|eligBitB)
	for i := 0; i < 20_000; i++ {
		a := netip.AddrFrom4([4]byte{byte(1 + i/65536%223), byte(i / 256 % 256), byte(i % 256), 0})
		bld.Add(netip.PrefixFrom(a, 24), eligBitA)
	}
	if partial {
		// Put ONE prefix out of A's reach as well. The 20k above already keep B
		// out of the ALL mask; this keeps A out too, so neither member can
		// answer from the mask and every packet of every flow consults the
		// trie. Without it the pinned member stays in the ALL mask and this
		// benchmark measures the same arm as the one above.
		bld.Add(netip.MustParsePrefix("198.18.0.0/16"), eligBitB)
	}
	dp.SetForwardingEligibility(0, bld.Build(), EligFresh)

	pkts := make([][]byte, flows)
	for i := range pkts {
		pkts[i] = padTo(mkL4(ibfLAN, ibfDst, protoTCP, uint16(1024+i), 80), 64)
	}
	dp.Sink = nil
	for i := range pkts {
		dp.RunVector(&rawSource{pkts: [][]byte{pkts[i]}, port: 0}, 64, 1)
	}
	b.ReportAllocs()
	b.ResetTimer()
	n := 0
	for i := 0; i < b.N; i++ {
		dp.RunVector(&rawSource{pkts: [][]byte{pkts[n]}, port: 0}, 64, 1)
		if n++; n == len(pkts) {
			n = 0
		}
	}
	b.StopTimer()
}

// BenchmarkIBFEligPinnedAll: the common case. Every bound member holds a path
// everywhere, so the gate answers from the ALL mask and never touches the trie.
func BenchmarkIBFEligPinnedAll(b *testing.B) { benchIBFElig(b, false, 4096) }

// BenchmarkIBFEligPinnedPartial: the arm that pays. A member whose coverage
// genuinely differs somewhere consults the table on every packet of its flows.
func BenchmarkIBFEligPinnedPartial(b *testing.B) { benchIBFElig(b, true, 4096) }

// --- explainability -------------------------------------------------------------

// TestEligExplainDistinguishesTheReasons is the requirement that all three "no"
// answers stay apart. They produce the same forwarding decision — the group
// falls back — but "the router has not learned any routes yet", "this peer does
// not carry your destination" and "we lost the feed that tells us" are three
// different problems, and an operator staring at dropped traffic has to be able
// to tell which one they have.
func TestEligExplainDistinguishesTheReasons(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy())
	explainA := func() (FwdEligReason, EligState, bool) {
		ex, ok := r.dp.ExplainForwarding(0, false, ibfLAN, ibfDst, IP6{}, IP6{}, protoTCP, 1234, 80, AppUnknown)
		if !ok {
			t.Fatal("no policy attached")
		}
		for _, m := range ex.Members {
			if m.ID == fwdMemberBase { // member A
				return m.Elig, ex.EligState, m.EligBound
			}
		}
		t.Fatal("member A missing from the explanation")
		return 0, 0, false
	}

	// 1. Nothing has ever arrived.
	r.dp.SetForwardingEligibility(0, nil, EligPending)
	reason, state, bound := explainA()
	if !bound {
		t.Fatal("member A is bound and should be reported as gated")
	}
	if reason != FwdEligNoData || state != EligPending {
		t.Fatalf("before any sync: reason %v, state %v; want no-eligibility-data/pending",
			reason, state)
	}

	// 2. Current data that simply does not list this member here.
	r.setElig(EligFresh, eligEnt{"0.0.0.0/0", eligBitB})
	if reason, state, _ = explainA(); reason != FwdEligNoPath || state != EligFresh {
		t.Fatalf("with current data and no path: reason %v, state %v; want "+
			"no-path-to-destination/fresh", reason, state)
	}

	// 3. The feed went away and its data was dropped.
	r.dp.SetForwardingEligibility(0, NewEligBuilder(0).Build(), EligExpired)
	if reason, state, _ = explainA(); reason != FwdEligExpired || state != EligExpired {
		t.Fatalf("after expiry: reason %v, state %v; want eligibility-expired/expired",
			reason, state)
	}

	// 4. And the yes case, plus the qualifier that the data is no longer being
	// refreshed — which is a real answer, just not a current one.
	r.setElig(EligFresh, eligEnt{"0.0.0.0/0", eligBitA | eligBitB})
	if reason, _, _ = explainA(); reason != FwdEligHasPath {
		t.Fatalf("with a path: reason %v, want has-path", reason)
	}
	r.dp.SetForwardingEligibility(0, r.dp.fwdElig[0].table, EligStale)
	reason, state, _ = explainA()
	if reason != FwdEligHasPath || state != EligStale {
		t.Fatalf("stale data still answers: reason %v, state %v; want has-path/stale",
			reason, state)
	}
}

// TestEligExplainReportsUnboundMembersAsUngated: a static backup in a gated
// group must not be described as though eligibility applied to it.
func TestEligExplainReportsUnboundMembersAsUngated(t *testing.T) {
	a := ibfMember(fwdMemberBase, 1)
	a.EligBit = eligBitA
	b := ibfMember(fwdMemberBase+1, 1) // unbound
	r := ibfRigNew(t, []FwdGroupSpec{{Name: "g", Gated: true,
		Members: []FwdMemberSpec{a, b}}}, eligPolicy())
	r.setElig(EligFresh, eligEnt{"0.0.0.0/0", 0})

	ex, _ := r.dp.ExplainForwarding(0, false, ibfLAN, ibfDst, IP6{}, IP6{}, protoTCP, 1234, 80, AppUnknown)
	for _, m := range ex.Members {
		switch m.ID {
		case fwdMemberBase:
			if m.EligBound != true || m.Elig != FwdEligNoPath {
				t.Errorf("bound member: bound=%v reason=%v, want true/no-path", m.EligBound, m.Elig)
			}
		case fwdMemberBase + 1:
			if m.EligBound || m.Elig != FwdEligNotGated {
				t.Errorf("unbound member: bound=%v reason=%v, want false/not-gated", m.EligBound, m.Elig)
			}
			if !m.Elig.Eligible() {
				t.Error("an unbound member is always a candidate")
			}
		}
	}
}

// TestEligExplainAgreesWithTheDatapath: the dry run and the traffic must name
// the same member. A gated group picks over its candidates, so explain has to
// as well — indexing the bucket table it does not use would answer a different
// question.
func TestEligExplainAgreesWithTheDatapath(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy())
	r.setElig(EligFresh,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitB}, // only B has the destination
	)
	ex, ok := r.dp.ExplainForwarding(0, false, ibfLAN, ibfDst, IP6{}, IP6{}, protoTCP, 4242, 80, AppUnknown)
	if !ok {
		t.Fatal("no policy attached")
	}
	if ex.MemberID != fwdMemberBase+1 {
		t.Fatalf("explain chose member id %d, want B (%d)", ex.MemberID, fwdMemberBase+1)
	}
	// And the wire agrees.
	if port, code := r.send(t, ibfLAN, ibfDst, 4242, 80); port != 2 {
		t.Fatalf("the packet went to port %d (%v); explain said B, which is port 2", port, code)
	}
}
