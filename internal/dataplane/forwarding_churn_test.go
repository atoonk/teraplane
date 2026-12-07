package dataplane

// Intent-Based Forwarding lifecycle hardening: groups, members and policies
// churn (install, retune, replace, withdraw) WHILE traffic flows, and the
// object pools must stay balanced. Members hold adjacency references for as
// long as they exist, so a program swap that forgets to release the previous
// generation leaks one adjacency per commit, which nothing on the happy path
// would ever notice.

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// churnMembers builds a spec whose member set and weights vary with n, so
// successive generations genuinely differ.
func churnMembers(n int) []FwdMemberSpec {
	switch n % 4 {
	case 0:
		return []FwdMemberSpec{
			{ID: fwdMemberBase, NextHop: ibfNH1, IfID: 1, Weight: 1, Live: true, Eligible: true},
		}
	case 1:
		return []FwdMemberSpec{
			{ID: fwdMemberBase, NextHop: ibfNH1, IfID: 1, Weight: 3, Live: true, Eligible: true},
			{ID: fwdMemberBase + 1, NextHop: ibfNH2, IfID: 2, Weight: 1, Live: true, Eligible: true},
		}
	case 2: // one drained: live but not eligible
		return []FwdMemberSpec{
			{ID: fwdMemberBase, NextHop: ibfNH1, IfID: 1, Weight: 1, Live: true, Eligible: false},
			{ID: fwdMemberBase + 1, NextHop: ibfNH2, IfID: 2, Weight: 1, Live: true, Eligible: true},
		}
	default: // one down: neither
		return []FwdMemberSpec{
			{ID: fwdMemberBase, NextHop: ibfNH1, IfID: 1, Weight: 1, Live: false, Eligible: false},
			{ID: fwdMemberBase + 1, NextHop: ibfNH2, IfID: 2, Weight: 2, Live: true, Eligible: true},
		}
	}
}

func TestForwardingChurnObjectBalance(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)}}},
		FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}})
	dp := r.dp
	// Baseline with NO forwarding program installed, because that is the state
	// the loop is compared against at the end. Taking it with the rig's own
	// program in place would bake one member reference into the baseline and
	// then read its correct removal as an under-count.
	dp.SetForwarding(FwdConfig{})
	//
	// The interesting number is the REFCOUNT on the members' adjacencies, not
	// the number of allocated slots: a member shares its adjacency with the
	// route that uses the same next-hop, so a leaked reference never frees a
	// slot and a slot count can never see it. (This test passed with the
	// release deleted until it counted refs instead.)
	memberAdjs := []uint32{dp.adjacencyForNexthop(ibfNH1, 1), dp.adjacencyForNexthop(ibfNH2, 2)}
	refs := func() []uint32 {
		out := make([]uint32, len(memberAdjs))
		for i, h := range memberAdjs {
			if int(h) < len(dp.adjRefs) {
				out[i] = dp.adjRefs[h]
			}
		}
		return out
	}
	baseRefs := refs()
	baseAdj, _ := dp.AdjInUse()
	baseLB, _ := dp.LBInUse()
	basePool := dp.Pool.NumFree()

	for i := 0; i < 60; i++ {
		dp.SetForwarding(FwdConfig{
			Groups: []FwdGroupSpec{
				{Name: "g", Members: churnMembers(i)},
				{Name: fmt.Sprintf("g%d", i%3), FallbackDrop: i%2 == 0, Members: churnMembers(i + 1)},
			},
			Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{
				{Name: "web", Proto: protoTCP, DPLo: 80, DPHi: 80, MatchDP: true},
				{Name: "all", Proto: aclAnyProto},
			}, Groups: []int32{int32(i % 2), 0}}},
			Attach: map[uint16]string{0: "p"}, MaxIf: 2,
		})
		// Traffic through every generation, including the ones where the only
		// eligible member is drained or down.
		for j := 0; j < 8; j++ {
			r.send(t, ibfLAN, ibfDst, uint16(40000+i*8+j), uint16(80+j%2))
		}
	}

	// Withdraw everything and check the pools came back.
	dp.SetForwarding(FwdConfig{})
	if dp.fwd != nil {
		t.Fatal("an empty config must leave no state")
	}
	for i, got := range refs() {
		if got != baseRefs[i] {
			t.Errorf("adjacency %d reference leaked across churn: refcount %d, baseline %d",
				memberAdjs[i], got, baseRefs[i])
		}
	}
	if adj, _ := dp.AdjInUse(); adj != baseAdj {
		t.Errorf("adjacencies leaked: %d in use, baseline %d", adj, baseAdj)
	}
	if lb, _ := dp.LBInUse(); lb != baseLB {
		t.Errorf("load-balance objects leaked: %d in use, baseline %d", lb, baseLB)
	}
	if free := dp.Pool.NumFree(); free != basePool {
		t.Errorf("buffers leaked: %d free, baseline %d", free, basePool)
	}
	if dp.Panics != 0 {
		t.Errorf("%d panics during churn", dp.Panics)
	}
}

// Re-installing the SAME program repeatedly must not accumulate references
// either: this is the shape an operator produces by committing unrelated config
// while a policy is attached.
func TestForwardingRepeatedIdenticalPushIsStable(t *testing.T) {
	spec := []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
		ibfMember(fwdMemberBase, 1), ibfMember(fwdMemberBase+1, 1)}}}
	pol := FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}
	r := ibfRigNew(t, spec, pol)
	dp := r.dp
	adj1, _ := dp.AdjInUse()
	cfg := FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, NextHop: ibfNH1, IfID: 1, Weight: 1, Live: true, Eligible: true},
			{ID: fwdMemberBase + 1, NextHop: ibfNH2, IfID: 2, Weight: 1, Live: true, Eligible: true},
		}}},
		Policies: []FwdPolicySpec{pol},
		Attach:   map[uint16]string{0: "p"}, MaxIf: 2,
	}
	for i := 0; i < 50; i++ {
		dp.SetForwarding(cfg)
		r.send(t, ibfLAN, ibfDst, uint16(50000+i), 443)
	}
	if adj2, _ := dp.AdjInUse(); adj2 != adj1 {
		t.Fatalf("re-pushing the same program moved the adjacency count: %d -> %d", adj1, adj2)
	}
	// And the flows still forward: a re-push must not strand them.
	if port, _ := r.send(t, ibfLAN, ibfDst, 50000, 443); port != 1 && port != 2 {
		t.Fatalf("traffic stopped after repeated pushes (port %d)", port)
	}
}

// The decision is read and written under the flow table's shard lock, because
// the record is shared across workers and a sweeper on another worker can
// reclaim it. This drives the policy path from several workers over one shared
// table while a sweeper runs, which is where an unlocked read of a recycled
// record shows up under -race.
func TestForwardingConcurrentDecisions(t *testing.T) {
	const workers = 4
	h := NewFlowTable(2048, time.Now().Unix())
	dps := make([]*Dataplane, workers)
	for i := range dps {
		r := ibfRigNew(t,
			[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
				ibfMember(fwdMemberBase, 1), ibfMember(fwdMemberBase+1, 1)}}},
			FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}})
		// One SHARED table, the production shape: RSS is not symmetric, so the
		// two directions and successive packets of one flow land on different
		// workers.
		r.dp.InitFlowsFromHandle(h)
		dps[i] = r.dp
	}
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			dp := dps[w]
			for i := 0; i < 400; i++ {
				sp := uint16(1024 + (i*7+w)%600) // deliberate overlap between workers
				pkt := padTo(mkL4(ibfLAN, ibfDst, protoTCP, sp, 80), 64)
				dp.RunVector(&rawSource{pkts: [][]byte{pkt}, port: 0}, 64, 1)
				if i%64 == 0 {
					dp.FlowSweep()
				}
			}
		}(w)
	}
	wg.Wait()
	for _, dp := range dps {
		if dp.Panics != 0 {
			t.Fatalf("%d panics", dp.Panics)
		}
	}
	if err := h.Verify(); err != nil {
		t.Fatalf("flow table invariants broken: %v", err)
	}
}
