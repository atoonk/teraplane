package runner

// The control-plane half of per-destination eligibility: which members are
// bound, what bit each target gets, and — the property that matters — that a bit
// does not move underneath a table the datapath is already using.

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

const eligTestConf = `
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; forwarding-policy p; }
    wan0 { driver afpacket; address 192.0.2.2/30; }
    wan1 { driver afpacket; address 198.51.100.2/30; }
    wan2 { driver afpacket; address 192.0.2.6/30; }
}
routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 192.0.2.1    { peer-as 64501; import all-in; }
        neighbor 198.51.100.1 { peer-as 64502; import all-in; }
    }
}
forwarding {
    group isp {
        bgp-eligibility;
        member a { next-hop 192.0.2.1; weight 3; }
        member b { next-hop 198.51.100.1; weight 1; }
    }
    policy p { term rest { forward isp; } }
}
`

// TestEligBindingsReachTheProgram: an opted-in group is marked gated and each of
// its bound members carries a distinct target bit into the datapath.
func TestEligBindingsReachTheProgram(t *testing.T) {
	r, _ := fwdTestRunner(t, eligTestConf)
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	if len(fc.Groups) != 1 || !fc.Groups[0].Gated {
		t.Fatalf("the group should be gated: %+v", fc.Groups)
	}
	bits := map[uint32]bool{}
	for _, m := range fc.Groups[0].Members {
		if m.EligBit == 0 {
			t.Fatalf("member id %d is bound by its next-hop and should have a bit", m.ID)
		}
		if bits[m.EligBit] {
			t.Fatalf("two members share bit %#b; they have different next-hops", m.EligBit)
		}
		bits[m.EligBit] = true
	}
	// And the speaker is told the same map.
	tg := r.ForwardingEligTargets()
	if len(tg) != 1 || tg[0].Table != "main" || len(tg[0].Bits) != 2 {
		t.Fatalf("target map = %+v, want two targets in table main", tg)
	}
	for _, m := range fc.Groups[0].Members {
		found := false
		for _, b := range tg[0].Bits {
			found = found || b == m.EligBit
		}
		if !found {
			t.Fatalf("member bit %#b is not in the map handed to the speaker", m.EligBit)
		}
	}
}

// TestEligUngatedGroupGetsNoBits: without the keyword nothing changes, and no
// bit is allocated that would have to be maintained.
func TestEligUngatedGroupGetsNoBits(t *testing.T) {
	r, _ := fwdTestRunner(t, fwdTestConf)
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	if fc.Groups[0].Gated {
		t.Fatal("a group that did not opt in must not be gated")
	}
	for _, m := range fc.Groups[0].Members {
		if m.EligBit != 0 {
			t.Fatalf("member id %d got bit %#b without opting in", m.ID, m.EligBit)
		}
	}
	if tg := r.ForwardingEligTargets(); len(tg) != 0 {
		t.Fatalf("target map = %+v, want empty", tg)
	}
}

// TestEligBitsAreStableAcrossEdits is the reason allocation is monotonic rather
// than derived from the sorted target set. A bit that moved would be gated
// against a table built for the old numbering, so an unrelated edit would make a
// working member ineligible until the next route change — which on a quiet peer
// could be minutes away.
func TestEligBitsAreStableAcrossEdits(t *testing.T) {
	r, cfg := fwdTestRunner(t, eligTestConf)
	first, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	before := map[uint16]uint32{}
	for _, m := range first.Groups[0].Members {
		before[m.ID] = m.EligBit
	}

	// Add a member that sorts FIRST, by both name and target address. Any
	// assignment derived from position — in the member list or in the sorted
	// target set — pushes everything above it up by one. A monotonic allocator
	// hands the newcomer the next free bit and leaves its elders alone.
	g := cfg.Forwarding.Groups["isp"]
	g.Members["aa"] = &config.ForwardingMember{NextHop: mustAddr(t, "192.0.2.5"), Weight: 1}
	r.fwdCfg = cfg

	second, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range second.Groups[0].Members {
		if want, ok := before[m.ID]; ok && m.EligBit != want {
			t.Fatalf("member id %d moved from bit %#b to %#b across an unrelated edit",
				m.ID, want, m.EligBit)
		}
	}
	if n := len(second.Groups[0].Members); n != 3 {
		t.Fatalf("%d members after the edit, want 3: the new member did not resolve", n)
	}
	if n := len(r.ForwardingEligTargets()[0].Bits); n != 3 {
		t.Fatalf("%d targets after adding a distinct next-hop, want 3", n)
	}
}

// TestEligMembersSharingANextHopShareABit: eligibility is a property of the
// path's identity, not of how many members reference it. This is what makes the
// 31-target budget generous rather than tight.
func TestEligMembersSharingANextHopShareABit(t *testing.T) {
	r, cfg := fwdTestRunner(t, eligTestConf)
	cfg.Forwarding.Groups["isp"].Members["c"] = &config.ForwardingMember{
		NextHop: mustAddr(t, "198.51.100.1"), Weight: 1, // the same target as b
	}
	r.fwdCfg = cfg
	fc, err := r.forwardingConfigFor()
	if err != nil {
		t.Fatal(err)
	}
	byBit := map[uint32]int{}
	for _, m := range fc.Groups[0].Members {
		byBit[m.EligBit]++
	}
	if len(byBit) != 2 {
		t.Fatalf("three members over two distinct next-hops used %d bits, want 2", len(byBit))
	}
	if n := len(r.ForwardingEligTargets()[0].Bits); n != 2 {
		t.Fatalf("target map holds %d targets, want 2: it should key on the address, "+
			"not on how many members name it", n)
	}
}

// TestEligTargetsArePruned: a target the config stops naming releases its bit,
// so the per-table space does not fill with corpses as members are re-bound.
func TestEligTargetsArePruned(t *testing.T) {
	r, cfg := fwdTestRunner(t, eligTestConf)
	if _, err := r.forwardingConfigFor(); err != nil {
		t.Fatal(err)
	}
	if n := len(r.ForwardingEligTargets()[0].Bits); n != 2 {
		t.Fatalf("%d targets, want 2", n)
	}
	delete(cfg.Forwarding.Groups["isp"].Members, "b")
	r.fwdCfg = cfg
	if _, err := r.forwardingConfigFor(); err != nil {
		t.Fatal(err)
	}
	if n := len(r.ForwardingEligTargets()[0].Bits); n != 1 {
		t.Fatalf("%d targets after removing a member, want 1", n)
	}
}

// TestEligStateIsReported: the freshness of each table's provenance is
// observable, because "no data yet", "this peer has no path here" and "we lost
// the feed" are three different operational situations that happen to produce
// the same forwarding decision.
func TestEligStateIsReported(t *testing.T) {
	r, _ := fwdTestRunner(t, eligTestConf)
	if got := r.ForwardingEligState(); len(got) != 0 {
		t.Fatalf("state = %+v before anything was pushed, want empty", got)
	}
	// SetForwardingEligibility needs workers to Exec against; record-keeping is
	// what is under test here, so drive it with none.
	r.SetForwardingEligibility("main", nil, dataplane.EligPending)
	if got := r.ForwardingEligState()["main"]; got != dataplane.EligPending {
		t.Fatalf("state = %v, want pending", got)
	}
	r.SetForwardingEligibility("main", dataplane.NewEligBuilder(0).Build(), dataplane.EligFresh)
	if got := r.ForwardingEligState()["main"]; got != dataplane.EligFresh {
		t.Fatalf("state = %v, want fresh", got)
	}
}
