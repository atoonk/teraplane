package config

import "testing"

// TestRankIsExplicitForEveryKind pins every Kind to a rank.
//
// rank() used to have no case for KindACL, KindMTU, KindBGP or KindBMP; all
// four fell through to `default: return 10`. ACL's documented rank IS 10, so it
// was right by coincidence — but MTU's is 11, so MTU tied with ACL, and
// stableSortByRank breaks ties by emission order. MTU is emitted early
// (diffLogical) and ACL late, so MTU applied FIRST, the reverse of the declared
// dependency order.
//
// The default is now 99 rather than a plausible middle value, so a new kind
// sorts last instead of silently landing between two it has no relationship to.
func TestRankIsExplicitForEveryKind(t *testing.T) {
	// The documented order, from the Kind constant comments in diff.go.
	want := map[Kind]int{
		KindPort: 0, KindTable: 1, KindVLAN: 2, KindBinding: 3, KindBridge: 4,
		KindIRB: 5, KindAddress: 6, KindLinkFollow: 6, KindNeighbor: 7, KindRoute: 8, KindNAT: 9,
		KindACL: 10, KindMTU: 11, KindVXLAN: 12, KindTunnel: 13, KindLB: 14,
		KindBond: 15, KindWireguard: 16, KindVRRP: 16, KindDHCP: 16, KindBFD: 16, KindFlows: 17, KindGeo: 18,
		KindMPLS: 19, KindForwarding: 20,
		// Reconciled centrally, not via applyOne: rank only places them in the
		// rendered plan.
		KindBGP: 21, KindBMP: 21,
	}
	for k, wantRank := range want {
		if got := rank(k); got != wantRank {
			t.Errorf("rank(%s) = %d, want %d", k, got, wantRank)
		}
	}

	// No real kind may reach the fall-through.
	for k := range want {
		if rank(k) == 99 {
			t.Errorf("kind %s has no explicit case in rank()", k)
		}
	}

	// An unknown kind sorts last rather than into the middle of the plan.
	if got := rank(Kind("something-new")); got != 99 {
		t.Errorf("unknown kind ranked %d, want 99 (sort last, not silently mid-plan)", got)
	}
}

// TestMTUAppliesAfterACL is the ordering the tie actually broke: ACL is rank 10
// and MTU rank 11, so in one change-set the ACL push must be sequenced first.
func TestMTUAppliesAfterACL(t *testing.T) {
	cs := []Change{
		{Kind: KindMTU, Path: "mtu eno2"},
		{Kind: KindACL, Path: "acl"},
	}
	stableSortByRank(cs, false)
	if cs[0].Kind != KindACL {
		t.Fatalf("apply order is %s then %s; want acl before mtu (ranks 10, 11)",
			cs[0].Kind, cs[1].Kind)
	}
}
