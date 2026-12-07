package dataplane

import (
	"fmt"
	"testing"
)

// Eligibility recovery: the direction the original suite never drove.
//
// Every test here takes a group INTO a degraded state and then back OUT of it,
// and asserts on what happens to a flow that was already open when the gap
// opened. Failing closed is only half a correctness property; a gate that never
// re-opens for an established flow is a blackhole with good intentions.

// eligRecoverRig builds a gated two-member group and returns a rig with
// eligibility deliberately unset (state PENDING, no table).
func eligRecoverRig(t *testing.T, drop bool) *ibfRig {
	t.Helper()
	groups := eligGroup(1, 1)
	groups[0].FallbackDrop = drop
	r := ibfRigNew(t, groups, eligPolicy())
	r.dp.SetForwardingEligibility(0, nil, EligPending)
	return r
}

// eligBoth makes both members eligible for the lab destination.
func (r *ibfRig) eligBoth(state EligState) {
	r.setElig(state,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitA | eligBitB},
	)
}

// TestEligRecoveryPendingToFresh, fallback drop. A flow opened before the first
// sync is dropped — correctly — and must start forwarding once the feed syncs.
// It must NOT stay blackholed for its whole life while new flows forward.
func TestEligRecoveryPendingToFreshDrop(t *testing.T) {
	r := eligRecoverRig(t, true)
	if port, _ := r.send(t, ibfLAN, ibfDst, 4501, 80); port != -1 {
		t.Fatalf("pending: port %d, want a drop (the gate must fail closed)", port)
	}
	r.eligBoth(EligFresh)
	if port, code := r.send(t, ibfLAN, ibfDst, 4502, 80); port < 0 {
		t.Fatalf("a NEW flow after sync was dropped (%v); the table is healthy", code)
	}
	port, code := r.send(t, ibfLAN, ibfDst, 4501, 80) // the SAME flow
	if port < 0 {
		t.Fatalf("the flow opened during the pending window is STILL dropped (%v) after "+
			"the feed synced, while a new flow forwards: fallback drop pinned it for life", code)
	}
}

// TestEligRecoveryPendingToFreshFIB: the same for `fallback fib`. The rig's FIB
// exits the same port as member A, so this asks the group's own counter — a
// recovered flow is a group hit — rather than the port.
func TestEligRecoveryPendingToFreshFIB(t *testing.T) {
	r := eligRecoverRig(t, false)
	r.send(t, ibfLAN, ibfDst, 4601, 80) // falls back to the FIB
	r.eligBoth(EligFresh)

	before := r.dp.ForwardingStats().Groups[0].Hits
	r.send(t, ibfLAN, ibfDst, 4602, 80) // a new flow: a group hit
	mid := r.dp.ForwardingStats().Groups[0].Hits
	r.send(t, ibfLAN, ibfDst, 4601, 80) // the SAME flow: must be one too
	after := r.dp.ForwardingStats().Groups[0].Hits

	if mid == before {
		t.Fatalf("rig: a new flow after sync was not a group hit (%d)", mid)
	}
	if after == mid {
		t.Fatalf("the flow that fell back to the FIB while nothing was eligible never "+
			"returned to the group after sync (hits stuck at %d)", after)
	}
}

// TestEligRecoveryExpiredToFresh: a feed that died, expired, and came back.
func TestEligRecoveryExpiredToFresh(t *testing.T) {
	r := eligRecoverRig(t, true)
	r.eligBoth(EligFresh)
	if port, _ := r.send(t, ibfLAN, ibfDst, 4701, 80); port < 0 {
		t.Fatal("the flow should have forwarded while the table was fresh")
	}
	// The feed dies and its data ages out: the table is emptied and every bound
	// member becomes ineligible.
	r.dp.SetForwardingEligibility(0, NewEligBuilder(0).Build(), EligExpired)
	if port, _ := r.send(t, ibfLAN, ibfDst, 4701, 80); port != -1 {
		t.Fatalf("expired: port %d, want a drop", port)
	}
	// It comes back.
	r.eligBoth(EligFresh)
	if port, code := r.send(t, ibfLAN, ibfDst, 4701, 80); port < 0 {
		t.Fatalf("the flow stayed dropped (%v) after the feed recovered from EXPIRED", code)
	}
}

// TestEligRecoveryStaleKeepsForwarding: STALE enforces the last complete table,
// so a flow must NOT be disturbed by the label changing.
func TestEligRecoveryStaleKeepsForwarding(t *testing.T) {
	r := eligRecoverRig(t, true)
	r.eligBoth(EligFresh)
	first, _ := r.send(t, ibfLAN, ibfDst, 4801, 80)
	if first < 0 {
		t.Fatal("expected the flow to forward while fresh")
	}
	before := r.dp.ForwardingStats().Redecided

	r.eligBoth(EligStale) // same table, feed gone
	if port, _ := r.send(t, ibfLAN, ibfDst, 4801, 80); port != first {
		t.Fatalf("a stale-but-complete table moved a pinned flow from port %d to %d",
			first, port)
	}
	if got := r.dp.ForwardingStats().Redecided; got != before {
		t.Fatalf("redecided went %d -> %d merely because the feed went stale", before, got)
	}
}

// TestEligRecoveryMemberWithdrawnThenRestored: withdrawn is tested elsewhere;
// this is the other half, restoring the member's own path.
func TestEligRecoveryMemberWithdrawnThenRestored(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy())
	onlyA := []eligEnt{{"0.0.0.0/0", eligBitA | eligBitB}, {"203.0.113.0/24", eligBitA}}
	onlyB := []eligEnt{{"0.0.0.0/0", eligBitA | eligBitB}, {"203.0.113.0/24", eligBitB}}
	r.setElig(EligFresh, onlyA...)
	if port, _ := r.send(t, ibfLAN, ibfDst, 4901, 80); port != 1 {
		t.Fatalf("expected the flow to pin to A, got port %d", port)
	}
	r.setElig(EligFresh, onlyB...) // A withdraws
	if port, _ := r.send(t, ibfLAN, ibfDst, 4901, 80); port != 2 {
		t.Fatalf("expected the flow to move to B, got port %d", port)
	}
	r.setElig(EligFresh, onlyA...) // A gets it back, B loses it
	if port, _ := r.send(t, ibfLAN, ibfDst, 4901, 80); port != 1 {
		t.Fatalf("expected the flow to move back to A once B withdrew, got port %d", port)
	}
}

// TestEligRecoveryNoneEligibleThenOne: nothing eligible for this destination at
// all (a complete, fresh table that simply does not cover it), then one member
// learns it.
func TestEligRecoveryNoneEligibleThenOne(t *testing.T) {
	r := eligRecoverRig(t, true)
	r.setElig(EligFresh, eligEnt{"198.18.0.0/16", eligBitA | eligBitB}) // not ibfDst
	if port, _ := r.send(t, ibfLAN, ibfDst, 5001, 80); port != -1 {
		t.Fatalf("no member has a path to the destination: port %d, want a drop", port)
	}
	r.setElig(EligFresh,
		eligEnt{"198.18.0.0/16", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitB},
	)
	if port, code := r.send(t, ibfLAN, ibfDst, 5001, 80); port != 2 {
		t.Fatalf("the flow went to port %d (%v) after B learned a path to its "+
			"destination; want port 2", port, code)
	}
}

// TestEligRecoveryPolicyFIBStaysPinned is the other side of the fix, and the
// reason a fallback needs its own decision value: a flow the POLICY routed
// normally must never re-walk, however the eligibility table churns. Without
// the split, making fallback-FIB provisional would have made every policy `fib`
// flow re-decide on every packet for ever.
func TestEligRecoveryPolicyFIBStaysPinned(t *testing.T) {
	// A term that matches everything and forwards to `fib`.
	pol := FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: 0x100}},
		Groups: []int32{-1}}
	r := ibfRigNew(t, eligGroup(1, 1), pol)
	r.eligBoth(EligFresh)
	if port, _ := r.send(t, ibfLAN, ibfDst, 5101, 80); port < 0 {
		t.Fatal("expected a policy `fib` flow to be routed")
	}
	before := r.dp.ForwardingStats().Redecided
	for i := 0; i < 20; i++ {
		r.eligBoth(EligFresh)
		if port, _ := r.send(t, ibfLAN, ibfDst, 5101, 80); port < 0 {
			t.Fatalf("the policy `fib` flow stopped being routed on rebuild %d", i)
		}
	}
	if got := r.dp.ForwardingStats().Redecided; got != before {
		t.Fatalf("a flow the policy routed to the FIB re-decided %d times across 20 "+
			"eligibility rebuilds; a policy `fib` is a final answer", got-before)
	}
}

// TestEligGatedGroupReportsItsShares: enabling bgp-eligibility must not blank
// the weight split. A gated group keeps candidates instead of a bucket table,
// and the stats path used to read share out of the (empty) bucket table -- so
// every member of every gated group reported 0% in the CLI, in explain, and on
// the share metric, while three published examples promise otherwise.
func TestEligGatedGroupReportsItsShares(t *testing.T) {
	r := ibfRigNew(t, eligGroup(50, 30), eligPolicy())
	r.eligBoth(EligFresh)

	g := r.dp.ForwardingStats().Groups[0]
	if g.Buckets == 0 {
		t.Fatal("a gated group reports a total share of 0, so every member reads 0%")
	}
	shares := map[uint16]int{}
	for _, m := range g.Members {
		shares[m.ID] = m.Buckets * 100 / g.Buckets
	}
	if got := shares[r.memberA]; got < 60 || got > 65 {
		t.Errorf("member A (weight 50 of 80) reports %d%%, want ~62%%", got)
	}
	if got := shares[r.memberB]; got < 35 || got > 40 {
		t.Errorf("member B (weight 30 of 80) reports %d%%, want ~37%%", got)
	}
}

// TestEligOffExplainsAsNoDataNotNoPath: between arming a gated group and the
// first push there is no table at all. Telling an operator their peer has no
// path to the destination sends them to debug a bgp-neighbor that is correct;
// the honest answer is that nothing has been learned yet.
func TestEligOffExplainsAsNoDataNotNoPath(t *testing.T) {
	r := ibfRigNew(t, eligGroup(1, 1), eligPolicy())
	// Deliberately install nothing at all: the table is EligOff, not Pending.
	st := r.dp.fwd
	m := &st.members[r.memberA]
	reason, gated := r.dp.explainEligibility(m, false, ibfDst, nil)
	if !gated {
		t.Fatal("a member with an eligibility bit is gated")
	}
	if reason != FwdEligNoData {
		t.Fatalf("reason = %v, want %v: with no table installed the router has not "+
			"been told anything, which is not the same as being told there is no path",
			reason, FwdEligNoData)
	}
}

// TestFwdReadersIgnoreInvalidMemberIDs: SetForwarding is a defensive boundary
// even though the runner allocates valid ids. Values below fwdMemberBase are
// reserved decisions (undecided/fib/drop/fallback-fib), and a value above
// fwdMemberMax overlaps the stored decision's app-bound flag. None may enter a
// bucket table or an operational-state view.
func TestFwdReadersIgnoreInvalidMemberIDs(t *testing.T) {
	for _, badID := range []uint16{0, 1, 2, 3, fwdMemberMax + 1} {
		t.Run(fmt.Sprintf("id-%d", badID), func(t *testing.T) {
			good := ibfMember(fwdMemberBase, 1)
			bad := ibfMember(badID, 1)
			bad.NextHop, bad.IfID = ibfNH2, 2 // make it otherwise fully usable
			r := ibfRigNew(t, []FwdGroupSpec{
				{Name: "g", Members: []FwdMemberSpec{good, bad}},
			}, eligPolicy())

			fs := r.dp.ForwardingStats()
			if len(fs.Groups) != 1 {
				t.Fatalf("got %d groups, want 1", len(fs.Groups))
			}
			members := fs.Groups[0].Members
			if len(members) != 1 || members[0].ID != fwdMemberBase {
				t.Fatalf("stats members = %+v, want only valid member %d", members, fwdMemberBase)
			}

			ex, ok := r.dp.ExplainForwarding(0, false, ibfLAN, ibfDst, IP6{}, IP6{},
				protoTCP, 1234, 80, AppUnknown)
			if !ok {
				t.Fatal("forwarding policy was not explainable")
			}
			if len(ex.Members) != 1 || ex.Members[0].ID != fwdMemberBase {
				t.Fatalf("explain members = %+v, want only valid member %d", ex.Members, fwdMemberBase)
			}
			if ex.Decision != "member" || ex.MemberID != fwdMemberBase {
				t.Fatalf("explain decision = %q member %d, want member %d",
					ex.Decision, ex.MemberID, fwdMemberBase)
			}
		})
	}
}

// TestEligExplainReportsPerDestinationShares: explain's SHARE for a gated group
// used to come out of the bucket table a gated group does not have, so it read
// 0% for every member -- including the one explain had just marked CHOSEN, and
// against three published examples that show real percentages. The honest
// answer is per-destination, because that is the question explain is asked:
// the eligible members' weights, renormalised over exactly them.
func TestEligExplainReportsPerDestinationShares(t *testing.T) {
	r := ibfRigNew(t, eligGroup(50, 30), eligPolicy())
	// Both hold the destination: shares are 50/30 renormalised = 62/37.
	r.eligBoth(EligFresh)
	ex, ok := r.dp.ExplainForwarding(0, false, ibfLAN, ibfDst, IP6{}, IP6{}, protoTCP, 40001, 80, 0)
	if !ok {
		t.Fatal("explain found no policy")
	}
	if ex.Buckets == 0 {
		t.Fatal("explain reports a total share of 0, so every member reads 0%")
	}
	share := map[uint16]int{}
	for _, m := range ex.Members {
		share[m.ID] = m.Buckets * 100 / ex.Buckets
	}
	if got := share[r.memberA]; got < 60 || got > 65 {
		t.Errorf("member A (weight 50 of 80) explains as %d%%, want ~62%%", got)
	}
	if got := share[r.memberB]; got < 35 || got > 40 {
		t.Errorf("member B (weight 30 of 80) explains as %d%%, want ~37%%", got)
	}

	// Now only A holds THIS destination. The share is per-destination, so A
	// takes all of it and B reports nothing -- which is the published
	// "share 100% / share 0%" shape.
	r.setElig(EligFresh,
		eligEnt{"0.0.0.0/0", eligBitA | eligBitB},
		eligEnt{"203.0.113.0/24", eligBitA},
	)
	ex, _ = r.dp.ExplainForwarding(0, false, ibfLAN, ibfDst, IP6{}, IP6{}, protoTCP, 40001, 80, 0)
	share = map[uint16]int{}
	for _, m := range ex.Members {
		if ex.Buckets > 0 {
			share[m.ID] = m.Buckets * 100 / ex.Buckets
		}
	}
	if got := share[r.memberA]; got != 100 {
		t.Errorf("member A is the only member with a path here, so it explains as "+
			"%d%%, want 100%%", got)
	}
	if got := share[r.memberB]; got != 0 {
		t.Errorf("member B has no path to this destination but explains as %d%%", got)
	}
}
