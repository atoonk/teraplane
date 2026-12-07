package dataplane

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

// Intent-Based Forwarding, dataplane (docs/DESIGN-IBF.md).
//
// The rig: if0 is the LAN a policy is attached to; if1 and if2 are two
// upstreams, each a member. 203.0.113.0/24 routes out if1 normally, so a test
// can tell "the policy chose if2" from "routing did its usual thing".

const (
	ibfLAN  = uint32(0x0a000005) // 10.0.0.5, a LAN host
	ibfDst  = uint32(0xcb007109) // 203.0.113.9, routed via if1 by default
	ibfNH1  = uint32(0xc6336401) // 198.51.100.1, member A next-hop on if1
	ibfNH2  = uint32(0xc0000201) // 192.0.2.1,    member B next-hop on if2
	ibfSelf = uint32(0x0a000001) // 10.0.0.1, the router's own LAN address
)

type ibfRig struct {
	dp       *Dataplane
	memberA  uint16
	memberB  uint16
	txPort   map[BufferID]uint16
	lastPort int
}

// ibfRigNew builds the rig with a policy attached to if0 and a group whose two
// members egress if1 and if2.
func ibfRigNew(t *testing.T, groups []FwdGroupSpec, policy FwdPolicySpec) *ibfRig {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetPortMAC(2, [6]byte{0x02, 0, 0, 0, 0, 3})
	dp.AddNeighborStatic(0, ibfLAN, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(1, ibfNH1, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddNeighborStatic(2, ibfNH2, [6]byte{2, 2, 2, 2, 2, 2})
	dp.AddRouteV4(0x0a000000, 24, ibfLAN, 0) // LAN
	dp.AddRouteV4(0xcb007100, 24, ibfNH1, 1) // 203.0.113.0/24 -> if1 (the routed answer)
	dp.AddRouteV4(0xc6336400, 24, ibfNH1, 1) // member A's subnet
	dp.AddRouteV4(0xc0000200, 24, ibfNH2, 2) // member B's subnet
	// A policy always tracks flows; both families, as the runner installs them.
	dp.InitFlowsFromHandle(NewFlowTable(4096, dp.now().Unix()))
	r := &ibfRig{dp: dp}
	r.memberA, r.memberB = fwdMemberBase, fwdMemberBase+1
	for i := range groups {
		for j := range groups[i].Members {
			m := &groups[i].Members[j]
			switch m.ID {
			case r.memberA:
				m.NextHop, m.IfID = ibfNH1, 1
			case r.memberB:
				m.NextHop, m.IfID = ibfNH2, 2
			}
		}
	}
	dp.SetForwarding(FwdConfig{Groups: groups, Policies: []FwdPolicySpec{policy},
		Attach: map[uint16]string{0: policy.Name}, MaxIf: 2})
	return r
}

func ibfMember(id uint16, weight uint16) FwdMemberSpec {
	return FwdMemberSpec{ID: id, Weight: weight, Live: true, Eligible: true}
}

// send pushes one packet in on if0 and returns the egress port (-1 = dropped)
// and the drop reason.
func (r *ibfRig) send(t *testing.T, src, dst uint32, sport, dport uint16) (port int, errCode ErrorCode) {
	t.Helper()
	return r.sendProto(t, src, dst, protoTCP, sport, dport)
}

func (r *ibfRig) sendProto(t *testing.T, src, dst uint32, proto uint8, sport, dport uint16) (int, ErrorCode) {
	t.Helper()
	dp := r.dp
	port := -1
	var code ErrorCode
	dp.TxHook = func(id BufferID, pb *PacketBuffer, b []byte) { port = int(pb.OutputIf) }
	before := dp.Drops
	pkt := padTo(mkL4(src, dst, proto, sport, dport), 64)
	dp.RunVector(&rawSource{pkts: [][]byte{pkt}, port: 0}, 64, 1)
	dp.TxHook = nil
	if port < 0 {
		for e := ErrorCode(0); e < NumErrors; e++ {
			if dp.Drops[e] != before[e] {
				code = e
			}
		}
	}
	return port, code
}

// A policy that matches sends the flow out the member's interface, not the
// one the FIB would have chosen.
func TestForwardingPolicySteersToMember(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}}},
		FwdPolicySpec{Name: "p",
			Rules:  []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}},
			Groups: []int32{0}})
	port, code := r.send(t, ibfLAN, ibfDst, 1000, 80)
	if port != 2 {
		t.Fatalf("policy did not steer to member B: egress port %d (err %v)", port, ErrorNames[code])
	}
	// Without the policy the same packet is routed out if1: prove the rig is
	// not simply always sending to if2.
	r.dp.SetForwarding(FwdConfig{})
	if port, _ := r.send(t, ibfLAN, ibfDst, 1001, 80); port != 1 {
		t.Fatalf("with no policy the packet must follow the FIB to if1, got %d", port)
	}
}

// `forward fib` and a no-match both mean normal routing.
func TestForwardingFibTermAndNoMatch(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}}},
		FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{
			// an explicit exemption above a broader term
			{Name: "exempt", Proto: protoTCP, DPLo: 22, DPHi: 22, MatchDP: true},
			{Name: "rest", Proto: aclAnyProto},
		}, Groups: []int32{-1, 0}})
	if port, _ := r.send(t, ibfLAN, ibfDst, 1000, 22); port != 1 {
		t.Fatalf("`forward fib` term must route normally (if1), got %d", port)
	}
	if port, _ := r.send(t, ibfLAN, ibfDst, 1000, 80); port != 2 {
		t.Fatalf("the broader term must steer to the member (if2), got %d", port)
	}
	// A policy that matches nothing leaves everything routed.
	r.dp.SetForwarding(FwdConfig{
		Groups:   []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH2, IfID: 2}}}},
		Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{{Name: "udp-only", Proto: protoUDP}}, Groups: []int32{0}}},
		Attach:   map[uint16]string{0: "p"}, MaxIf: 2})
	if port, _ := r.send(t, ibfLAN, ibfDst, 1002, 80); port != 1 {
		t.Fatalf("a non-matching flow must route normally, got %d", port)
	}
}

// The decision is taken once and held: the same flow keeps its member even
// after the group's bucket table changes, and a NEW flow gets the new answer.
func TestForwardingDecisionIsHeld(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}}},
		FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}})
	if port, _ := r.send(t, ibfLAN, ibfDst, 5000, 80); port != 2 {
		t.Fatalf("first packet should take member B (if2), got %d", port)
	}
	// Replace the group's membership entirely: member B stays LIVE (its flows
	// keep working) but is no longer eligible; new flows go to member A.
	r.dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH1, IfID: 1},
			{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: false, NextHop: ibfNH2, IfID: 2}, // drained
		}}},
		Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}},
		Attach:   map[uint16]string{0: "p"}, MaxIf: 2})
	if port, _ := r.send(t, ibfLAN, ibfDst, 5000, 80); port != 2 {
		t.Fatal("an established flow must keep its member across a config change (drain semantics)")
	}
	if port, _ := r.send(t, ibfLAN, ibfDst, 5001, 80); port != 1 {
		t.Fatal("a new flow must land on the only eligible member")
	}
}

// A member that goes DOWN takes its flows with it: they re-decide, once.
func TestForwardingRedecidesWhenMemberDies(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}}},
		FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}})
	if port, _ := r.send(t, ibfLAN, ibfDst, 6000, 80); port != 2 {
		t.Fatal("expected member B first")
	}
	r.dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH1, IfID: 1},
			{ID: fwdMemberBase + 1, Weight: 1, Live: false, Eligible: false, NextHop: ibfNH2, IfID: 2}, // down
		}}},
		Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}},
		Attach:   map[uint16]string{0: "p"}, MaxIf: 2})
	if port, _ := r.send(t, ibfLAN, ibfDst, 6000, 80); port != 1 {
		t.Fatal("a flow whose member went down must re-decide onto a live one")
	}
	if got := r.dp.fwd.redecided; got != 1 {
		t.Fatalf("re-decision should happen once and be counted, got %d", got)
	}
	// And it re-decided onto the surviving MEMBER, not onto normal routing.
	// The egress port alone cannot tell those apart in this rig (the FIB
	// reaches the destination through the same interface as member A), which
	// is how a regression once passed this test and was caught only on the
	// wire, in lab 410.
	if !r.flowHoldsMember(t, ibfLAN, ibfDst, 6000, 80, fwdMemberBase) {
		t.Fatal("the flow fell back to normal routing instead of re-deciding onto the live member")
	}
	// And it stays there: the next packet must not re-walk the policy.
	if port, _ := r.send(t, ibfLAN, ibfDst, 6000, 80); port != 1 {
		t.Fatal("the re-decided flow must stay on its new member")
	}
	if got := r.dp.fwd.redecided; got != 1 {
		t.Fatalf("re-decision counted again: %d", got)
	}
}

// Weighted selection splits new flows in proportion, and every packet of one
// flow lands on the same member (no reordering).
func TestForwardingWeightedSplitAndPinning(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			ibfMember(fwdMemberBase, 3), ibfMember(fwdMemberBase+1, 1)}}},
		FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}})
	counts := map[int]int{}
	first := map[uint16]int{}
	const flows = 400
	for i := 0; i < flows; i++ {
		sp := uint16(20000 + i)
		port, _ := r.send(t, ibfLAN, ibfDst, sp, 80)
		counts[port]++
		first[sp] = port
	}
	if counts[1]+counts[2] != flows {
		t.Fatalf("some flows were not forwarded: %+v", counts)
	}
	share := float64(counts[1]) / float64(flows)
	if share < 0.65 || share > 0.85 {
		t.Fatalf("3:1 weights should put ~75%% on member A, got %.2f (%+v)", share, counts)
	}
	// Every subsequent packet of each flow must take the same path.
	for sp, want := range first {
		for k := 0; k < 3; k++ {
			if got, _ := r.send(t, ibfLAN, ibfDst, sp, 80); got != want {
				t.Fatalf("flow %d moved from port %d to %d", sp, want, got)
			}
		}
	}
}

// With nothing eligible, the group either falls back to routing or drops,
// as configured — and never forwards into a hole.
func TestForwardingFallback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		drop     bool
		wantPort int
		wantErr  string
	}{
		{"fallback fib", false, 1, ""},
		{"fallback drop", true, -1, "no-forwarding-member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ibfRigNew(t,
				[]FwdGroupSpec{{Name: "g", FallbackDrop: tc.drop, Members: []FwdMemberSpec{
					{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: false}}}}, // drained: nothing eligible
				FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}})
			port, code := r.send(t, ibfLAN, ibfDst, 7000, 80)
			if port != tc.wantPort {
				t.Fatalf("egress port %d, want %d", port, tc.wantPort)
			}
			if tc.wantErr != "" && ErrorNames[code] != tc.wantErr {
				t.Fatalf("drop reason %q, want %q", ErrorNames[code], tc.wantErr)
			}
		})
	}
}

// Traffic addressed to the router itself must be delivered locally even when a
// policy matches it. Skipping the FIB lookup would send our own ping out an
// upstream.
func TestForwardingNeverHijacksLocalDelivery(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}}},
		FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}})
	r.dp.SetInterfaceAddr(0, ibfSelf) // the router owns 10.0.0.1 -> AdjLocal /32
	port, code := r.send(t, ibfLAN, ibfSelf, 8000, 80)
	if port == 2 {
		t.Fatal("a packet addressed to the router was forwarded out a policy member")
	}
	if port >= 0 && port != 0 {
		t.Fatalf("locally-addressed packet left on port %d", port)
	}
	_ = code
}

// A stale NextHop from a decapsulated packet must not be read as a member
// selection: only the typed tag counts.
func TestForwardingIgnoresStaleNextHop(t *testing.T) {
	r := ibfRigNew(t, nil, FwdPolicySpec{Name: "p"})
	r.dp.SetForwarding(FwdConfig{}) // feature off entirely
	dp := r.dp
	port := -1
	dp.TxHook = func(id BufferID, pb *PacketBuffer, b []byte) { port = int(pb.OutputIf) }
	pkt := padTo(mkL4(ibfLAN, ibfDst, protoTCP, 1, 80), 64)
	// What a GRE/VXLAN/BVI decapsulated packet carries: the OUTER adjacency
	// index, left in NextHop by the outer lookup. staleSource stamps it the
	// way those decap paths do, without touching the rest of the metadata.
	dp.RunVector(&staleSource{pkt: pkt, nextHop: 7}, 64, 1)
	if port != 1 {
		t.Fatalf("a decapsulated packet must be routed normally, went to port %d", port)
	}
}

// The untracked path (no flow table) must choose the same member the tracked
// path would, so a table-full or fragmented packet does not diverge.
func TestForwardingUntrackedMatchesTracked(t *testing.T) {
	spec := []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
		ibfMember(fwdMemberBase, 1), ibfMember(fwdMemberBase+1, 1)}}}
	pol := FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}
	tracked := ibfRigNew(t, spec, pol)
	untracked := ibfRigNew(t, spec, pol)
	untracked.dp.InitFlowsFromHandle(nil) // no table: every packet decides statelessly
	for i := 0; i < 40; i++ {
		sp := uint16(30000 + i)
		a, _ := tracked.send(t, ibfLAN, ibfDst, sp, 80)
		b, _ := untracked.send(t, ibfLAN, ibfDst, sp, 80)
		if a != b {
			t.Fatalf("flow %d: tracked chose port %d, untracked chose %d", sp, a, b)
		}
	}
}

// A flow that already existed before the policy was attached keeps being
// routed: it must not jump onto a member mid-life.
func TestForwardingLeavesExistingFlowsAlone(t *testing.T) {
	r := ibfRigNew(t, nil, FwdPolicySpec{Name: "p"})
	r.dp.SetForwarding(FwdConfig{}) // no policy yet, but flows are tracked
	// Give the flow an ACL that tracks it, so a record exists.
	r.dp.SetACL(ACLConfig{MaxIf: 2, HasIn: true, TrackFlows: true,
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}}})
	if port, _ := r.send(t, ibfLAN, ibfDst, 9000, 80); port != 1 {
		t.Fatalf("expected the routed path first, got %d", port)
	}
	r.dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH2, IfID: 2}}}},
		Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}},
		Attach:   map[uint16]string{0: "p"}, MaxIf: 2})
	if port, _ := r.send(t, ibfLAN, ibfDst, 9000, 80); port != 1 {
		t.Fatal("an established flow must not move onto a member when a policy appears")
	}
	if port, _ := r.send(t, ibfLAN, ibfDst, 9001, 80); port != 2 {
		t.Fatal("a new flow after the attach must take the member")
	}
}

// Bucket apportionment: weights decide the shares, and drained/down members are
// EXCLUDED rather than given weight zero (which would still buy them a bucket).
func TestForwardingBucketApportionment(t *testing.T) {
	b := fwdBuildBuckets([]uint16{10, 11}, []uint16{3, 1})
	var n10, n11 int
	for _, id := range b {
		switch id {
		case 10:
			n10++
		case 11:
			n11++
		}
	}
	if n10 == 0 || n11 == 0 || n10 <= n11*2 {
		t.Fatalf("3:1 apportionment looks wrong: %d vs %d (%d buckets)", n10, n11, len(b))
	}
	if got := fwdBuildBuckets(nil, nil); got != nil {
		t.Fatalf("no eligible members must produce no table, got %v", got)
	}
	single := fwdBuildBuckets([]uint16{5}, []uint16{1})
	if len(single) != 1 || single[0] != 5 {
		t.Fatalf("one member needs one bucket, got %v", single)
	}
	eq := fwdBuildBuckets([]uint16{7, 8}, []uint16{1, 1})
	var n7 int
	for _, id := range eq {
		if id == 7 {
			n7++
		}
	}
	if n7 != len(eq)/2 {
		t.Fatalf("equal weights must split evenly: %d of %d", n7, len(eq))
	}
}

// ICMP is not tracked by the flow table, so it takes the stateless path — and
// must still be steered.
func TestForwardingSteersUntrackableProtocols(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}}},
		FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}})
	// protocol 47 (GRE): no ports, never tracked.
	if port, _ := r.sendProto(t, ibfLAN, ibfDst, 47, 0, 0); port != 2 {
		t.Fatalf("an untrackable protocol must still follow the policy, got %d", port)
	}
}

// The whole feature must be invisible when it is not configured.
func TestForwardingOffChangesNothing(t *testing.T) {
	r := ibfRigNew(t, nil, FwdPolicySpec{Name: "p"})
	r.dp.SetForwarding(FwdConfig{})
	if r.dp.fwd != nil {
		t.Fatal("an empty config must leave no state behind")
	}
	if port, _ := r.send(t, ibfLAN, ibfDst, 1, 80); port != 1 {
		t.Fatalf("routing changed with the feature off: port %d", port)
	}
	if got := binary.BigEndian.Uint16([]byte{0, 0}); got != 0 {
		t.Fatal("unreachable")
	}
}

// staleSource injects one packet with a pre-set NextHop, imitating a packet
// that arrives at ip4-input straight out of a decapsulation node.
type staleSource struct {
	pkt     []byte
	nextHop uint32
	done    bool
}

func (s *staleSource) Read(dp *Dataplane, f *Frame, max int) int {
	if s.done || max == 0 {
		return 0
	}
	id, ok := dp.Pool.Alloc()
	if !ok {
		return 0
	}
	copy(dp.Pool.Data(id)[Headroom:], s.pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(s.pkt)), 0)
	m.NextHop = s.nextHop
	f.Buffers[f.N] = id
	f.N++
	s.done = true
	return 1
}

func (s *staleSource) Close() error { return nil }

// --- benchmarks -------------------------------------------------------------
//
// The gates (docs/DESIGN-IBF.md): with no policy configured the classify node
// and the lookup must be indistinguishable from before the feature existed; a
// packet of an already-decided flow must cost a few ns more than the tracked
// ACL node; and deciding a new flow must stay well inside the cost of creating
// one.

// benchIBF drives the ACL/forwarding node over a fixed set of flows, the shape
// benchACLNode uses so the two are comparable.
func benchIBF(b *testing.B, withPolicy bool, flows int) {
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
	// A stateful ACL, so the tracked cost is present in both arms and only the
	// policy differs.
	dp.SetACL(ACLConfig{MaxIf: 2, HasIn: true, TrackFlows: true,
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}}})
	if withPolicy {
		dp.SetForwarding(FwdConfig{
			Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
				{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH1, IfID: 1},
				{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH2, IfID: 2},
			}}},
			Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{
				{Name: "web", Proto: protoTCP, DPLo: 80, DPHi: 80, MatchDP: true},
				{Name: "all", Proto: aclAnyProto},
			}, Groups: []int32{0, 0}}},
			Attach: map[uint16]string{0: "p"}, MaxIf: 2})
	}
	pkts := make([][]byte, flows)
	for i := range pkts {
		pkts[i] = padTo(mkL4(ibfLAN, ibfDst, protoTCP, uint16(1024+i), 80), 64)
	}
	dp.Sink = nil // frames are freed at tx; no backend needed
	// Populate: every flow exists and has decided before the timed loop.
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

// BenchmarkIBFNoPolicy is the reference arm: flows tracked, no policy. It must
// match the tracked ACL node.
func BenchmarkIBFNoPolicy(b *testing.B) { benchIBF(b, false, 4096) }

// BenchmarkIBFPinned is the steady state: every packet belongs to a flow that
// already decided, so the cost is the decision read plus the lookup override.
func BenchmarkIBFPinned(b *testing.B) { benchIBF(b, true, 4096) }

// BenchmarkIBFDecide pays the policy walk on every packet: a table of one flow
// re-created constantly is not realistic, so this measures the walk itself.
func BenchmarkIBFDecide(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, ibfNH1, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddRouteV4(0xc6336400, 24, ibfNH1, 1)
	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH1, IfID: 1}}}},
		Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{
			{Name: "web", Proto: protoTCP, DPLo: 80, DPHi: 80, MatchDP: true},
			{Name: "all", Proto: aclAnyProto},
		}, Groups: []int32{0, 0}}},
		Attach: map[uint16]string{0: "p"}, MaxIf: 2})
	ps := dp.fwdPolicyFor(0)
	pf := pktFields{hasL4: true, sport: 1024, dport: 80}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dp.fwdWalk(ps, aclMatchIndex(ps.ca, ibfLAN, ibfDst, protoTCP, &pf), uint32(i), false, true, ibfDst, nil)
	}
}

// aclEvalTerms writes its match loop out rather than calling aclMatchIndex (the
// call costs ~1.2 ns/pkt on a node that runs for every packet). That leaves two
// copies of one decision, so this pins them together: over randomized rule sets
// and packets, the term the ACL walk applies must be the term aclMatchIndex
// finds. This is the linear-vs-TSS differential test's sibling.
func TestACLMatchIndexAgreesWithWalk(t *testing.T) {
	rnd := rand.New(rand.NewSource(20260820))
	for round := 0; round < 200; round++ {
		nRules := 1 + rnd.Intn(12)
		var rules []ACLRuleSpec
		for i := 0; i < nRules; i++ {
			r := ACLRuleSpec{Name: "t", Proto: aclAnyProto, Disp: ACLPermit}
			if rnd.Intn(2) == 0 {
				bits := rnd.Intn(33)
				r.SrcMask = m32(bits)
				r.SrcNet = uint32(rnd.Uint32()) & r.SrcMask
			}
			if rnd.Intn(2) == 0 {
				bits := rnd.Intn(33)
				r.DstMask = m32(bits)
				r.DstNet = uint32(rnd.Uint32()) & r.DstMask
			}
			if rnd.Intn(3) == 0 {
				r.Proto = uint16(protoTCP)
				lo := uint16(rnd.Intn(1024))
				r.DPLo, r.DPHi, r.MatchDP = lo, lo+uint16(rnd.Intn(64)), true
			}
			if rnd.Intn(4) == 0 {
				r.MatchLen, r.LenLo, r.LenHi = true, 0, uint16(rnd.Intn(200))
			}
			rules = append(rules, r)
		}
		ca := compileFilter(ACLSpec{Name: "f", Rules: rules}, false, nil)
		for p := 0; p < 40; p++ {
			src, dst := rnd.Uint32(), rnd.Uint32()
			proto := uint16(protoTCP)
			if rnd.Intn(3) == 0 {
				proto = protoUDP
			}
			pf := pktFields{hasL4: true, sport: uint16(rnd.Intn(65535)),
				dport: uint16(rnd.Intn(1200)), ipLen: uint16(rnd.Intn(300))}
			want := -1
			for i := range ca.rules {
				r := &ca.rules[i]
				if src&r.srcMask != r.srcNet || dst&r.dstMask != r.dstNet {
					continue
				}
				if r.proto != aclAnyProto && r.proto != proto {
					continue
				}
				if !aclRecheck(ca, r, &pf) {
					continue
				}
				want = i
				break
			}
			if got := aclMatchIndex(ca, src, dst, proto, &pf); got != want {
				t.Fatalf("round %d packet %d: aclMatchIndex=%d, the walk chose %d", round, p, got, want)
			}
		}
	}
}

// --- regressions from the review ------------------------------------------

// A policy written for internet egress must not also steal LAN-to-LAN traffic.
// The published page promises destinations on a connected subnet of the ingress
// table are routed normally; the compiler prepends those exemptions, and this
// is the dataplane half of that contract.
func TestForwardingConnectedDestinationIsNotStolen(t *testing.T) {
	r := ibfRigNew(t,
		[]FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}}},
		FwdPolicySpec{Name: "p", Rules: []ACLRuleSpec{
			// what the runner prepends for the LAN's own subnet
			{Name: "(connected 10.0.0.0/24)", Proto: aclAnyProto, DstNet: 0x0a000000, DstMask: 0xffffff00, Family: 4},
			{Name: "all", Proto: aclAnyProto},
		}, Groups: []int32{-1, 0}})
	r.dp.AddConnectedV4(0x0a000000, 24, 0)
	r.dp.AddNeighborStatic(0, 0x0a00000b, [6]byte{2, 2, 2, 2, 2, 11})
	port, code := r.send(t, ibfLAN, 0x0a00000b, 1234, 80) // 10.0.0.5 -> 10.0.0.11
	if port == 2 {
		t.Fatal("LAN-to-LAN traffic was steered out an upstream")
	}
	if port != 0 {
		t.Fatalf("expected delivery on the LAN (port 0), got %d (%s)", port, ErrorNames[code])
	}
}

// The reply of a policy-forwarded flow arrives travelling the other way. It must
// not inherit the flow's forward decision: sending it back out the member the
// flow leaves by points it away from the host waiting for it. Reachable when one
// policy is attached to both sides, which "apply this everywhere" produces.
func TestForwardingReverseDirectionKeepsRouting(t *testing.T) {
	r := ibfRigNew(t, nil, FwdPolicySpec{Name: "p"})
	dp := r.dp
	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase + 1, NextHop: ibfNH2, IfID: 2, Weight: 1, Live: true, Eligible: true}}}},
		Policies: []FwdPolicySpec{{Name: "p",
			Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}},
		Attach: map[uint16]string{0: "p", 2: "p"}, MaxIf: 2,
	})
	if port, _ := r.send(t, ibfLAN, ibfDst, 7777, 80); port != 2 {
		t.Fatalf("setup: the forward packet should take member B (if2), got %d", port)
	}
	dp.AddNeighborStatic(0, ibfLAN, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddRouteV4(0x0a000000, 24, ibfLAN, 0)
	port := -1
	dp.TxHook = func(id BufferID, pb *PacketBuffer, b []byte) { port = int(pb.OutputIf) }
	pkt := padTo(mkL4(ibfDst, ibfLAN, protoTCP, 80, 7777), 64)
	dp.RunVector(&rawSource{pkts: [][]byte{pkt}, port: 2}, 64, 1)
	dp.TxHook = nil
	if port == 2 {
		t.Fatal("the reply was steered back out the member it arrived on")
	}
	if port != 0 {
		t.Fatalf("the reply should be routed to the LAN (port 0), got %d", port)
	}
}

// An adjacency's prebuilt L2 carries its family's ethertype, so a member can
// only carry the family it was built for. A group with IPv4-only members must
// leave IPv6 traffic alone rather than emit an IPv6 packet with an IPv4
// ethertype.
func TestForwardingSkipsWrongFamilyMembers(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}},
		IPv6Features: []Feature{{Name: "acl6-input", Fn: AclInput6Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, ibfNH1, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddRouteV4(0xc6336400, 24, ibfNH1, 1)
	nh6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	dp.InitFlowsFromHandle(NewFlowTable(4096, dp.now().Unix()))
	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, NextHop: ibfNH1, IfID: 1, Weight: 1, Live: true, Eligible: true},
		}}},
		Policies: []FwdPolicySpec{{Name: "p",
			Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}},
		Attach: map[uint16]string{0: "p"}, MaxIf: 2,
	})
	// The v6 table must be empty: no member can carry IPv6.
	if got := len(dp.fwd.groups[0].buckets6); got != 0 {
		t.Fatalf("an IPv4-only group offered %d IPv6 buckets", got)
	}
	var outEth uint16
	var sawTx bool
	dp.TxHook = func(id BufferID, pb *PacketBuffer, b []byte) {
		sawTx = true
		if len(b) >= 14 {
			outEth = binary.BigEndian.Uint16(b[12:14])
		}
	}
	src6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a}
	dst6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05}
	dp.RunVector(&rawSource{pkts: [][]byte{mkV6L4(src6, dst6, 6, 1234, 443)}, port: 0}, 64, 1)
	dp.TxHook = nil
	if !sawTx {
		t.Fatal("the IPv6 packet was not forwarded at all")
	}
	if outEth != EtherTypeIPv6 {
		t.Fatalf("IPv6 packet left with ethertype 0x%04x: it took an IPv4 member's adjacency", outEth)
	}
}

// A tunnel member carries both families, each through its own adjacency.
func TestForwardingTunnelMemberServesBothFamilies(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	tun := dp.AddTunnelInterface([6]byte{0x02, 0, 0, 0, 0, 9})
	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, Tunnel: true, IfID: tun, Weight: 1, Live: true, Eligible: true},
		}}},
		Policies: []FwdPolicySpec{{Name: "p",
			Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}},
		Attach: map[uint16]string{0: "p"}, MaxIf: 2,
	})
	m := &dp.fwd.members[fwdMemberBase]
	if m.handle == 0 || m.handle6 == 0 || m.handle == m.handle6 {
		t.Fatalf("a tunnel member needs a distinct adjacency per family: v4=%d v6=%d", m.handle, m.handle6)
	}
	if len(dp.fwd.groups[0].buckets) == 0 || len(dp.fwd.groups[0].buckets6) == 0 {
		t.Fatal("a tunnel member must appear in both families' bucket tables")
	}
}

// flowHoldsMember reports whether the flow for this tuple carries exactly the
// given forwarding decision, which is the only way to tell "re-decided onto a
// member" from "fell back to routing" when both leave by the same interface.
func (r *ibfRig) flowHoldsMember(t *testing.T, src, dst uint32, sport, dport uint16, want uint16) bool {
	t.Helper()
	k := makeSessKey(flowProtoTCP, src, dst, sport, dport, 0)
	idx, _, sh, _, _, hit := r.dp.flows.lookupH(k)
	if !hit {
		t.Fatal("no flow for this tuple")
	}
	// Masked: the stored word carries the app-bound flag in its top bit
	// (forwarding.go). What this helper asks is which MEMBER the flow holds.
	dec := r.dp.flows.at(idx).fwdDecision().decision()
	r.dp.flows.release(sh)
	return dec == want
}
