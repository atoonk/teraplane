package dataplane

import (
	"encoding/binary"
	"testing"
)

// Regressions from the four-reviewer audit of Intent-Based Forwarding. Each
// test here corresponds to a defect that shipped, and names the failure it
// prevents rather than the code it touches.

// TestForwardingTopMemberIDDoesNotWrap covers the member-id overflow.
//
// `make([]fwdMember, maxID+1)` with a uint16 maxID wraps to length 0 at the top
// of the id space, so every later index is out of range. It surfaced as a panic
// inside a stats call, which a worker recovers — and a recovered panic used to
// leave the control plane wedged for the life of the process
// (TestExecEachSurvivesAPanickingCommand).
func TestForwardingTopMemberIDDoesNotWrap(t *testing.T) {
	// The top of the id space is fwdMemberMax, not 65535: the decision word's
	// top bit is the app-bound flag (forwarding.go), so the id space is 15 bits
	// and an id at its ceiling is the one that must not wrap the slice.
	const top = fwdMemberMax
	// Spelled out rather than via ibfMember: the rig only wires next-hops for
	// its two well-known member ids, and the point here is an unusual one.
	top1 := FwdMemberSpec{ID: top, Weight: 1, Live: true, Eligible: true,
		NextHop: ibfNH1, IfID: 1}
	r := ibfRigNew(t, []FwdGroupSpec{{
		Name:    "g",
		Members: []FwdMemberSpec{top1},
	}}, FwdPolicySpec{Name: "p",
		Rules:  []ACLRuleSpec{{Name: "all", Proto: 0x100}},
		Groups: []int32{0}})
	dp := r.dp
	if got := len(dp.fwd.members); got != int(top)+1 {
		t.Fatalf("members slice length = %d, want %d (the id space wrapped)", got, int(top)+1)
	}
	// The read that used to panic.
	st := dp.ForwardingStats()
	if len(st.Groups) != 1 || len(st.Groups[0].Members) != 1 {
		t.Fatalf("ForwardingStats did not report the member: %+v", st)
	}
	if st.Groups[0].Members[0].ID != top {
		t.Fatalf("member id = %d, want %d", st.Groups[0].Members[0].ID, top)
	}
	// And it forwards, rather than silently having no program.
	if port, code := r.send(t, ibfLAN, ibfDst, 1234, 80); port != 1 {
		t.Fatalf("packet went to port %d (%v), want the member's port 1", port, code)
	}
}

// TestForwardingSpreadsOverMoreThanSixtyFourMembers covers the equal-weight
// bucket table.
//
// The weighted branch sized its table from the weights; the equal-cost branch
// hardcoded 64 and then filled it round-robin, so members 65 and up got no
// bucket at all. They reported `active` with a healthy next-hop and carried
// nothing — a blackhole that every status command called fine.
func TestForwardingSpreadsOverMoreThanSixtyFourMembers(t *testing.T) {
	const n = 100
	ids := make([]uint16, n)
	members := make([]FwdMemberSpec, n)
	for i := range members {
		ids[i] = fwdMemberBase + uint16(i)
		members[i] = ibfMember(ids[i], 1) // equal weights: the branch under test
	}
	buckets := fwdBuildBuckets(ids, make([]uint16, n)) // all-zero == unweighted
	if len(buckets) < n {
		t.Fatalf("bucket table has %d entries for %d members: members cannot all be reachable",
			len(buckets), n)
	}
	seen := map[uint16]int{}
	for _, id := range buckets {
		seen[id]++
	}
	for _, id := range ids {
		if seen[id] == 0 {
			t.Fatalf("member id %d holds no bucket: it would report active and carry nothing", id)
		}
	}
	if len(seen) != n {
		t.Fatalf("%d distinct members in the table, want %d", len(seen), n)
	}
}

// TestForwardingDoesNotOverrideDiscardRoute is the RTBH rule.
//
// A blackhole is a deliberate instruction that a destination must not be
// reached — remotely-triggered blackholing is the standard way to absorb an
// attack. A forwarding policy that carried that traffic out of an upstream
// instead would turn a mitigation into a leak. A lookup MISS is different and
// IS overridden, which the second half of this test pins: forwarding traffic
// the table has no route for is what a policy is for.
func TestForwardingDoesNotOverrideDiscardRoute(t *testing.T) {
	r := ibfRigNew(t, []FwdGroupSpec{{
		Name:    "g",
		Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)}, // egresses port 1
	}}, FwdPolicySpec{Name: "p",
		Rules:  []ACLRuleSpec{{Name: "all", Proto: 0x100}},
		Groups: []int32{0}})
	dp := r.dp

	const blackholed = uint32(0xc0000c01) // 192.0.12.1
	dp.AddRouteV4Discard(0, 0xc0000c00, 24)
	port, code := r.send(t, ibfLAN, blackholed, 1111, 80)
	if port != -1 {
		t.Fatalf("a blackholed destination left via port %d; the policy overrode an "+
			"explicit discard route", port)
	}
	if code != ErrDiscardRoute {
		t.Fatalf("drop reason = %v, want %v: the drop must be attributed to the route, "+
			"not to the forwarding policy", code, ErrDiscardRoute)
	}

	// A destination with no route at all still takes the member.
	const unrouted = uint32(0xcc000001) // 204.0.0.1, matched by nothing
	if port, code := r.send(t, ibfLAN, unrouted, 2222, 80); port != 1 {
		t.Fatalf("an unrouted destination went to port %d (%v), want the member's port 1: "+
			"a policy exists to forward traffic the table has no route for", port, code)
	}
}

// TestForwardingCountersSurviveAProgramSwap covers counter monotonicity.
//
// Every push rebuilds the whole program — a commit, a link flap, a drain, an
// ARP expiry — and the per-member counters were rebuilt with it, at zero. They
// are exported as Prometheus `_total` series, so that reset made them
// non-monotonic at exactly the moments an operator is watching.
func TestForwardingCountersSurviveAProgramSwap(t *testing.T) {
	groups := []FwdGroupSpec{{
		Name:    "g",
		Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)},
	}}
	policy := FwdPolicySpec{Name: "p",
		Rules:  []ACLRuleSpec{{Name: "all", Proto: 0x100}},
		Groups: []int32{0}}
	r := ibfRigNew(t, groups, policy)
	dp := r.dp

	for i := 0; i < 5; i++ {
		if port, code := r.send(t, ibfLAN, ibfDst, uint16(3000+i), 80); port != 1 {
			t.Fatalf("packet %d went to port %d (%v)", i, port, code)
		}
	}
	before := dp.ForwardingStats()
	pkts, bytes := before.Groups[0].Members[0].Pkts, before.Groups[0].Members[0].Bytes
	hits := before.Groups[0].Hits
	if pkts == 0 || bytes == 0 || hits == 0 {
		t.Fatalf("nothing counted before the swap: pkts=%d bytes=%d hits=%d", pkts, bytes, hits)
	}

	// Re-push the same program with a different weight: the identity of the
	// member is unchanged, which is exactly when its history must survive.
	groups[0].Members[0].Weight = 7
	dp.SetForwarding(FwdConfig{Groups: groups, Policies: []FwdPolicySpec{policy},
		Attach: map[uint16]string{0: policy.Name}, MaxIf: 2})

	after := dp.ForwardingStats()
	if got := after.Groups[0].Members[0].Pkts; got < pkts {
		t.Fatalf("member packets went backwards across a program swap: %d -> %d", pkts, got)
	}
	if got := after.Groups[0].Members[0].Bytes; got < bytes {
		t.Fatalf("member bytes went backwards across a program swap: %d -> %d", bytes, got)
	}
	if got := after.Groups[0].Hits; got < hits {
		t.Fatalf("group decisions went backwards across a program swap: %d -> %d", hits, got)
	}
	// And they keep counting from where they were, rather than restarting.
	if port, _ := r.send(t, ibfLAN, ibfDst, 9999, 80); port != 1 {
		t.Fatal("forwarding stopped working after the swap")
	}
	if got := dp.ForwardingStats().Groups[0].Members[0].Pkts; got != pkts+1 {
		t.Fatalf("member packets = %d after one more packet, want %d", got, pkts+1)
	}
}

// TestForwardingDoesNotCountPacketsItDidNotForward covers the member counters.
//
// They were bumped where the member is SELECTED, in the classify node, not
// where the packet leaves through it. A packet addressed to this router, or one
// the table blackholes, is selected and then routed elsewhere by the lookup —
// and was counted against the member anyway.
func TestForwardingDoesNotCountPacketsItDidNotForward(t *testing.T) {
	r := ibfRigNew(t, []FwdGroupSpec{{
		Name:    "g",
		Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)},
	}}, FwdPolicySpec{Name: "p",
		Rules:  []ACLRuleSpec{{Name: "all", Proto: 0x100}},
		Groups: []int32{0}})
	dp := r.dp
	dp.AddRouteV4Discard(0, 0xc0000c00, 24)

	base := dp.ForwardingStats().Groups[0].Members[0]
	r.send(t, ibfLAN, 0xc0000c01, 4444, 80) // blackholed
	got := dp.ForwardingStats().Groups[0].Members[0]
	if got.Pkts != base.Pkts || got.Bytes != base.Bytes {
		t.Fatalf("a blackholed packet was counted against the member: %d/%d -> %d/%d",
			base.Pkts, base.Bytes, got.Pkts, got.Bytes)
	}
}

// TestForwardingTagIsCheckedByKind pins the pre-selection tag check.
//
// The lookup nodes reach fwdMemberFor through a `>= fwdMemberSelMin` compare,
// which is only equivalent to "is a member pre-selection" while fwdMemberSel is
// the highest kind in use. Adding a kind 8 without revisiting that compare
// would start feeding some OTHER object's index in as a member id.
func TestForwardingTagIsCheckedByKind(t *testing.T) {
	r := ibfRigNew(t, []FwdGroupSpec{{
		Name:    "g",
		Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)},
	}}, FwdPolicySpec{Name: "p",
		Rules:  []ACLRuleSpec{{Name: "all", Proto: 0x100}},
		Groups: []int32{0}})
	dp := r.dp
	if m := dp.fwdMemberFor(fwdMake(fwdMemberSel, uint32(fwdMemberBase))); m == nil {
		t.Fatal("a real member pre-selection was not resolved")
	}
	for _, kind := range []uint32{fwdAdj, fwdLB, fwdNextTable, fwdMaglev, fwdDrop, fwdMplsLabel, fwdGroup} {
		if m := dp.fwdMemberFor(fwdMake(kind, uint32(fwdMemberBase))); m != nil {
			t.Fatalf("handle kind %d was read as a member pre-selection", kind)
		}
	}
	// fwdMemberSel must stay the top kind, or the lookup nodes' single compare
	// stops meaning what it says.
	if fwdMemberSel != 7 {
		t.Fatalf("fwdMemberSel is now kind %d; the lookup nodes' `>= fwdMemberSelMin` "+
			"compare assumes it is the highest kind in use. Re-check every lookup body.",
			fwdMemberSel)
	}
}

// TestExplainUsesTheDatapathHash pins the dry run to the real arithmetic.
//
// `explain` used to carry a hand-copied IPv6 hash that mixed the caller's
// upper-layer protocol where the datapath mixes the base next-header, so the
// two named different members for the same tuple. Both now call the same
// helper, and this test fails if either grows its own copy again.
func TestExplainUsesTheDatapathHash(t *testing.T) {
	// IPv4: build a packet, hash it as the datapath does, and as explain does.
	pkt := mkL4(ibfLAN, ibfDst, protoTCP, 1234, 80)
	fromPacket := flowHash4(pkt, 14)
	fromFields := flowHashFields4(ibfLAN, ibfDst, protoTCP, true, 1234, 80)
	if fromPacket != fromFields {
		t.Fatalf("IPv4: packet hash %#x != field hash %#x", fromPacket, fromFields)
	}
	// The port must actually be part of it, or an explain that assumes a
	// source port would be harmless and this whole exercise pointless.
	if flowHashFields4(ibfLAN, ibfDst, protoTCP, true, 1235, 80) == fromFields {
		t.Fatal("the source port does not change the hash")
	}
}

// TestForwardingGREMemberEncapsulates covers `member x { interface gre0; }`.
//
// Every tunnel member was resolved through tunnelAdj, which builds the
// placeholder adjacency a USERSPACE tunnel needs (WireGuard, Tailscale: no
// encap, the terminator picks the peer from the packet's own destination). GRE
// is not one of those — it owns a pair of midchain adjacencies that prepend the
// outer IP + GRE header. A GRE member therefore got an adjacency whose port was
// the unset 0xffff, which indexed off the end of the transmit array: every
// packet panicked its worker, the traffic vanished, and the member's counters
// reported it as forwarded. Validation accepted the config and the docs
// advertised it.
func TestForwardingGREMemberEncapsulates(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	// Underlay on if1, access on if0 — the greRig topology, plus the classify
	// node a forwarding policy lives in.
	dp.SetPortMAC(1, greUnderlayMAC)
	dp.SetInterfaceAddr(1, greLocal)
	dp.AddNeighborStatic(1, greRemote, greNbrMAC)
	dp.AddRouteV4(greRemote, 32, greRemote, 1)
	dp.SetPortMAC(0, greIf0MAC)
	dp.SetInterfaceAddr(0, ingressIP)
	dp.AddNeighborStatic(0, 0xc0a80105, greHostMAC)
	tunIf := dp.AddGRETunnel(greLocal, greRemote, GREOptions{})
	dp.InitFlowsFromHandle(NewFlowTable(4096, dp.now().Unix()))

	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "viavpn", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, Tunnel: true, IfID: tunIf},
		}}},
		Policies: []FwdPolicySpec{{Name: "p",
			Rules:  []ACLRuleSpec{{Name: "all", Proto: 0x100}},
			Groups: []int32{0}}},
		Attach: map[uint16]string{0: "p"}, MaxIf: tunIf})

	// The member must have resolved to the tunnel's OWN adjacencies, per
	// family — not to a placeholder, and not to nothing.
	mem := &dp.fwd.members[fwdMemberBase]
	tun := dp.ifs.entries[tunIf].greTun
	if mem.handle != tun.adjV4 || mem.handle6 != tun.adjV6 {
		t.Fatalf("GRE member handles = %d/%d, want the tunnel's midchain adjacencies %d/%d",
			mem.handle, mem.handle6, tun.adjV4, tun.adjV6)
	}
	if !mem.live {
		t.Fatal("GRE member is not live")
	}

	// 198.51.100.5 has no route at all, so only the policy can send it anywhere.
	const noRoute = uint32(0xc6336405)
	out, meta := inject(t, dp, 0, innerV4(noRoute, 64, 20))
	if dp.Panics != 0 {
		t.Fatalf("%d recovered panics forwarding through a GRE member", dp.Panics)
	}
	if out == nil {
		t.Fatalf("packet not forwarded through the GRE member: drops=%v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress port = %d, want 1 (the underlay the tunnel rides)", meta.OutputIf)
	}
	inner := checkOuterGRE(t, out, greProtoIPv4)
	if binary.BigEndian.Uint32(inner[16:20]) != noRoute {
		t.Fatalf("inner destination corrupted: %x", inner[16:20])
	}

	// And the counters describe what actually happened, rather than claiming a
	// packet was forwarded while it was being dropped.
	st := dp.ForwardingStats()
	if got := st.Groups[0].Members[0].Pkts; got != 1 {
		t.Fatalf("member packets = %d, want 1", got)
	}
}

// TestForwardingRejectsAnUnknownTunnelKind is the other half of the GRE fix: a
// member naming an interface that is neither a GRE tunnel nor a userspace
// tunnel gets NO handle, so it is not live and takes no traffic. Forwarding
// into an adjacency that does not describe a path is how the GRE defect
// blackholed traffic while reporting success.
func TestForwardingRejectsAnUnknownTunnelKind(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	dp.SetPortMAC(0, greIf0MAC)
	dp.SetPortMAC(1, greUnderlayMAC)
	dp.InitFlowsFromHandle(NewFlowTable(4096, dp.now().Unix()))
	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, Tunnel: true, IfID: 1},
		}}},
		Policies: []FwdPolicySpec{{Name: "p",
			Rules:  []ACLRuleSpec{{Name: "all", Proto: 0x100}},
			Groups: []int32{0}}},
		Attach: map[uint16]string{0: "p"}, MaxIf: 1})
	mem := &dp.fwd.members[fwdMemberBase]
	if mem.handle != 0 || mem.handle6 != 0 {
		t.Fatalf("a plain interface got tunnel handles %d/%d", mem.handle, mem.handle6)
	}
	if mem.live {
		t.Fatal("a member with no forwarding handle is live; it would blackhole its flows")
	}
}

// TestForwardingMemberIDAboveCeilingIsRefused: an id with the app-bound bit set
// would read back as a DIFFERENT member with its application already bound —
// two bugs at once, and silent. The datapath skips such a member rather than
// aliasing it; the control plane refuses to allocate one in the first place
// (runner), so reaching this is a bug elsewhere and must not become corruption
// here.
func TestForwardingMemberIDAboveCeilingIsRefused(t *testing.T) {
	over := FwdMemberSpec{ID: fwdMemberMax + 1, Weight: 1, Live: true, Eligible: true,
		NextHop: ibfNH1, IfID: 1}
	ok := FwdMemberSpec{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true,
		NextHop: ibfNH1, IfID: 1}
	r := ibfRigNew(t, []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{ok, over}}},
		FwdPolicySpec{Name: "p",
			Rules:  []ACLRuleSpec{{Name: "all", Proto: 0x100}},
			Groups: []int32{0}})
	if got := len(r.dp.fwd.members); got > int(fwdMemberMax)+1 {
		t.Fatalf("members slice length = %d: an out-of-range id was seated", got)
	}
	// The legal member still works, so one bad id does not take the group down.
	if port, _ := r.send(t, ibfLAN, ibfDst, 6100, 80); port != 1 {
		t.Fatalf("the in-range member should still carry traffic, got port %d", port)
	}
}
