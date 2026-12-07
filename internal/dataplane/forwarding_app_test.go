package dataplane

import (
	"testing"
	"time"
)

// Late-bound application intent (docs/DESIGN-IBF.md): a flow follows the
// ordinary decision until the classifier settles, then re-decides EXACTLY ONCE
// and is pinned like any other.
//
// The word that matters is "once". A feature that eventually converges on the
// right member is not the same as one that decides once and holds, and only the
// second can be used on a router: the first re-walks the policy for every packet
// of every classified flow, and moves a conversation whenever anything about the
// answer changes. Every test here counts walks, not just outcomes.

// appFwdRig is the IBF rig with classification wired in: two members, a policy
// whose first term names an application, and the deterministic test classifier.
type appFwdRig struct {
	*ibfRig
	w   *dpiWorker
	reg *AppRegistry
}

// newAppFwdRig builds the motivating example in miniature: term "netflix"
// forwards to member B, term "rest" to member A.
func newAppFwdRig(t *testing.T, budget int) *appFwdRig {
	t.Helper()
	cls := NewTestClassifier(map[string]string{".netflix.test": "NetFlix"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 256, PacketBudget: budget, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 256, 0)

	id, ok := reg.Lookup("NetFlix")
	if !ok {
		t.Fatal("the test classifier did not register NetFlix")
	}
	r := ibfRigNew(t, []FwdGroupSpec{
		{Name: "cheap", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}},
		{Name: "primary", Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)}},
	}, FwdPolicySpec{Name: "egress",
		Rules: []ACLRuleSpec{
			{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
			{Name: "rest", Proto: aclAnyProto},
		},
		Groups: []int32{0, 1}, // netflix -> cheap (member B), rest -> primary (member A)
	})
	r.dp.InitFlowsFromHandle(NewFlowTable(4096, time.Now().Unix()))
	r.dp.InitDPI(w)
	return &appFwdRig{ibfRig: r, w: w, reg: reg}
}

// sendHost pushes one packet carrying a TLS ClientHello for host, so the
// classifier has something to read, and returns the egress port.
func (r *appFwdRig) sendHost(t *testing.T, sport uint16, host string) int {
	t.Helper()
	port := -1
	r.dp.TxHook = func(id BufferID, pb *PacketBuffer, b []byte) { port = int(pb.OutputIf) }
	pkt := mkPayloadPkt(ibfLAN, ibfDst, sport, 443, clientHelloBytes(host))
	r.dp.RunVector(&rawSource{pkts: [][]byte{pkt}, port: 0}, 64, 1)
	r.dp.TxHook = nil
	return port
}

// walks counts how many times the policy has been walked, across all terms —
// the number this feature must keep bounded.
func (r *appFwdRig) walks() uint64 {
	var n uint64
	ps := r.dp.fwd.byIf[0]
	for i := range ps.hits {
		n += ps.hits[i] + ps.upkts[i]
	}
	return n
}

func (r *appFwdRig) termHits(t *testing.T, name string) uint64 {
	t.Helper()
	ps := r.dp.fwd.byIf[0]
	for i, n := range ps.ca.names {
		if n == name {
			return ps.hits[i]
		}
	}
	t.Fatalf("no term %q", name)
	return 0
}

// TestAppSteeringBindsLateAndOnce is the whole feature in one test: default
// first, one move when the application is known, then nothing.
func TestAppSteeringBindsLateAndOnce(t *testing.T) {
	r := newAppFwdRig(t, 4)

	// Packet 1 opens the flow. Nothing is classified yet, so `netflix` cannot
	// match and the flow takes `rest` -> member A (port 1).
	if port := r.sendHost(t, 40001, "a.netflix.test"); port != 1 {
		t.Fatalf("an unclassified flow must take the default term, got port %d", port)
	}
	if !r.flowHoldsMember(t, ibfLAN, ibfDst, 40001, 443, r.memberA) {
		t.Fatal("the first packet should have pinned the flow to the default member")
	}
	if got := r.termHits(t, "rest"); got != 1 {
		t.Fatalf("the default term should have decided one flow, got %d", got)
	}

	// The ClientHello above was fed to the classifier AFTER the forwarding
	// decision, which is what makes this late binding: the packet that
	// identifies a flow has already left by the old path.
	if !r.classified(t, 40001) {
		t.Fatal("the classifier did not settle on the first payload packet")
	}

	// Packet 2: the application is known now. One more walk, and the flow
	// moves to member B (port 2).
	walksBefore := r.walks()
	if port := r.sendHost(t, 40001, "a.netflix.test"); port != 2 {
		t.Fatalf("an identified flow must move to the application's member, got port %d", port)
	}
	if got := r.walks() - walksBefore; got != 1 {
		t.Fatalf("binding the application should walk the policy exactly once, walked %d", got)
	}
	if !r.flowHoldsMember(t, ibfLAN, ibfDst, 40001, 443, r.memberB) {
		t.Fatal("the flow did not re-steer onto the application's member")
	}
	if got := r.termHits(t, "netflix"); got != 1 {
		t.Fatalf("the application term should have decided the flow once, got %d", got)
	}
	if got := r.dp.fwd.appResteered; got != 1 {
		t.Fatalf("the move should be counted as an application re-steer, got %d", got)
	}
	if got := r.dp.fwd.redecided; got != 0 {
		t.Fatalf("an application re-steer is not a failure and must not count as one, got %d", got)
	}

	// And now it is pinned. Not "converges", not "usually" — no further walk,
	// ever, for any number of packets.
	walksBefore = r.walks()
	for i := 0; i < 200; i++ {
		if port := r.sendHost(t, 40001, "a.netflix.test"); port != 2 {
			t.Fatalf("packet %d left by port %d: the flow did not stay pinned", i, port)
		}
	}
	if got := r.walks() - walksBefore; got != 0 {
		t.Fatalf("a bound flow must never walk the policy again, walked %d more times", got)
	}
	if got := r.dp.fwd.appResteered; got != 1 {
		t.Fatalf("re-steer must happen once, not per packet: %d", got)
	}
}

// TestAppSteeringUnnamedFlowStaysPut: the classifier settles on a carrying
// protocol but never on an application the policy names. The flow binds to the
// answer it already had, and stops walking.
func TestAppSteeringUnnamedFlowStaysPut(t *testing.T) {
	r := newAppFwdRig(t, 2)

	for i := 0; i < 4; i++ {
		if port := r.sendHost(t, 40002, "a.example.test"); port != 1 {
			t.Fatalf("packet %d: an unnamed flow belongs on the default member, got %d", i, port)
		}
	}
	if !r.appFinal(t, 40002) {
		t.Fatal("classification should have settled by now")
	}
	walksBefore := r.walks()
	for i := 0; i < 50; i++ {
		if port := r.sendHost(t, 40002, "a.example.test"); port != 1 {
			t.Fatalf("packet %d left by port %d", i, port)
		}
	}
	if got := r.walks() - walksBefore; got != 0 {
		t.Fatalf("a flow that finished as unknown must bind and stop walking, walked %d", got)
	}
	if got := r.dp.fwd.appResteered; got != 0 {
		t.Fatalf("nothing moved, so nothing should be counted as re-steered: %d", got)
	}
}

// TestAppSteeringGiveUpStaysPut is the other end of the same rule: the
// classifier never gets a hostname at all and hits its packet budget. That is
// FINAL too — "we are not going to find out" is an answer, and a flow that has
// it must bind and stop asking, or every unclassifiable flow on the box would
// walk the policy for ever.
func TestAppSteeringGiveUpStaysPut(t *testing.T) {
	r := newAppFwdRig(t, 2) // budget 2: give up on the second packet

	for i := 0; i < 4; i++ {
		if port := r.sendOpaque(t, 40007); port != 1 {
			t.Fatalf("packet %d: an unclassifiable flow belongs on the default member, got %d", i, port)
		}
	}
	if got := r.cstate(t, 40007); got != cstUnknown {
		t.Fatalf("classification state = %d, want cstUnknown (the budget ran out)", got)
	}
	walksBefore := r.walks()
	for i := 0; i < 50; i++ {
		if port := r.sendOpaque(t, 40007); port != 1 {
			t.Fatalf("packet %d left by port %d", i, port)
		}
	}
	if got := r.walks() - walksBefore; got != 0 {
		t.Fatalf("a flow that gave up must bind and stop walking, walked %d more times", got)
	}
	if got := r.dp.fwd.appResteered; got != 0 {
		t.Fatalf("nothing moved: %d", got)
	}
}

// TestAppSteeringSameMemberIsNotAResteer: the application resolves, the policy
// agrees with where the flow already was, and the counter stays still. The term
// still counts the flow — it did decide it — which is why the two numbers are
// separate.
func TestAppSteeringSameMemberIsNotAResteer(t *testing.T) {
	cls := NewTestClassifier(map[string]string{".netflix.test": "NetFlix"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 256, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 256, 0)
	id, _ := reg.Lookup("NetFlix")

	// Both terms forward to the SAME group, so identification changes nothing.
	r := ibfRigNew(t, []FwdGroupSpec{
		{Name: "one", Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)}},
	}, FwdPolicySpec{Name: "egress",
		Rules: []ACLRuleSpec{
			{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
			{Name: "rest", Proto: aclAnyProto},
		},
		Groups: []int32{0, 0},
	})
	r.dp.InitFlowsFromHandle(NewFlowTable(4096, time.Now().Unix()))
	r.dp.InitDPI(w)
	ar := &appFwdRig{ibfRig: r, w: w, reg: reg}

	ar.sendHost(t, 40003, "a.netflix.test")
	ar.sendHost(t, 40003, "a.netflix.test")
	if got := ar.termHits(t, "netflix"); got != 1 {
		t.Fatalf("the application term decided the flow and should say so, got %d", got)
	}
	if got := r.dp.fwd.appResteered; got != 0 {
		t.Fatalf("the flow never moved, so it was not re-steered: %d", got)
	}
	walksBefore := ar.walks()
	for i := 0; i < 20; i++ {
		ar.sendHost(t, 40003, "a.netflix.test")
	}
	if got := ar.walks() - walksBefore; got != 0 {
		t.Fatalf("the flow is bound and must not walk again, walked %d", got)
	}
}

// TestAppSteeringPolicyWithoutAppTermsNeverRebinds: the gate is off for a policy
// that asks no application question, so classification cannot disturb a flow —
// including a policy edited LATER to add an application term, which is the rule
// every other forwarding edit follows.
func TestAppSteeringPolicyWithoutAppTermsNeverRebinds(t *testing.T) {
	cls := NewTestClassifier(map[string]string{".netflix.test": "NetFlix"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 256, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 256, 0)
	id, _ := reg.Lookup("NetFlix")

	groups := []FwdGroupSpec{
		{Name: "cheap", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}},
		{Name: "primary", Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)}},
	}
	r := ibfRigNew(t, groups, FwdPolicySpec{Name: "egress",
		Rules:  []ACLRuleSpec{{Name: "rest", Proto: aclAnyProto}},
		Groups: []int32{1}})
	r.dp.InitFlowsFromHandle(NewFlowTable(4096, time.Now().Unix()))
	r.dp.InitDPI(w)
	ar := &appFwdRig{ibfRig: r, w: w, reg: reg}

	// A flow opens and classifies under the no-application policy.
	for i := 0; i < 3; i++ {
		if port := ar.sendHost(t, 40004, "a.netflix.test"); port != 1 {
			t.Fatalf("packet %d left by port %d", i, port)
		}
	}
	if !ar.classified(t, 40004) {
		t.Fatal("the flow should be classified by now")
	}

	// Now the operator adds an application term. The running flow keeps its
	// path; only new flows late-bind.
	r.dp.SetForwarding(FwdConfig{Groups: groups,
		Policies: []FwdPolicySpec{{Name: "egress",
			Rules: []ACLRuleSpec{
				{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
				{Name: "rest", Proto: aclAnyProto},
			},
			Groups: []int32{0, 1}}},
		Attach: map[uint16]string{0: "egress"}, MaxIf: 2})

	if port := ar.sendHost(t, 40004, "a.netflix.test"); port != 1 {
		t.Fatalf("editing a policy must not move a flow already running, it went to port %d", port)
	}
	if !r.flowHoldsMember(t, ibfLAN, ibfDst, 40004, 443, r.memberA) {
		t.Fatal("the established flow changed member on a policy edit")
	}
	// A NEW flow does bind, so the edit did take effect.
	ar.sendHost(t, 40005, "a.netflix.test")
	if port := ar.sendHost(t, 40005, "a.netflix.test"); port != 2 {
		t.Fatalf("a new flow should steer to the application's member, got port %d", port)
	}
}

// TestAppSteeringMemberDeathAfterBinding: the two re-decision causes stay
// distinguishable. After the application is bound, killing its member re-decides
// through the ordinary F2 path — the application is still known, so the term
// matches again and the group's other member takes it.
func TestAppSteeringMemberDeathAfterBinding(t *testing.T) {
	cls := NewTestClassifier(map[string]string{".netflix.test": "NetFlix"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 256, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 256, 0)
	id, _ := reg.Lookup("NetFlix")

	// One group, two members: the application term picks it, and inside it the
	// flow can survive a death.
	live := []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1), ibfMember(fwdMemberBase, 1)}
	r := ibfRigNew(t, []FwdGroupSpec{{Name: "cheap", Members: live}},
		FwdPolicySpec{Name: "egress",
			Rules: []ACLRuleSpec{
				{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
				{Name: "rest", Proto: aclAnyProto},
			},
			Groups: []int32{0, 0}})
	r.dp.InitFlowsFromHandle(NewFlowTable(4096, time.Now().Unix()))
	r.dp.InitDPI(w)
	ar := &appFwdRig{ibfRig: r, w: w, reg: reg}

	ar.sendHost(t, 40006, "a.netflix.test")
	port := ar.sendHost(t, 40006, "a.netflix.test") // bound by now
	held := r.memberB
	if port == 1 {
		held = r.memberA
	}
	resteerBefore := r.dp.fwd.appResteered

	// Kill whichever member it landed on.
	dead := make([]FwdMemberSpec, len(live))
	copy(dead, live)
	for i := range dead {
		if dead[i].ID == held {
			dead[i].Live, dead[i].Eligible = false, false
		}
	}
	r.dp.SetForwarding(FwdConfig{Groups: []FwdGroupSpec{{Name: "cheap", Members: dead}},
		Policies: []FwdPolicySpec{{Name: "egress",
			Rules: []ACLRuleSpec{
				{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
				{Name: "rest", Proto: aclAnyProto},
			},
			Groups: []int32{0, 0}}},
		Attach: map[uint16]string{0: "egress"}, MaxIf: 2})

	ar.sendHost(t, 40006, "a.netflix.test")
	if r.dp.fwd.redecided != 1 {
		t.Fatalf("a member death is a re-decision and must be counted as one, got %d", r.dp.fwd.redecided)
	}
	if got := r.dp.fwd.appResteered; got != resteerBefore {
		t.Fatalf("a member death is not an application re-steer, counter moved to %d", got)
	}
}

// --- helpers ------------------------------------------------------------------

// classified reports whether the flow's classification finished with a name.
func (r *appFwdRig) classified(t *testing.T, sport uint16) bool {
	t.Helper()
	return r.cstate(t, sport) == cstClassified
}

// appFinal reports whether classification has SETTLED, either way — which is
// the condition late binding actually turns on.
func (r *appFwdRig) appFinal(t *testing.T, sport uint16) bool {
	t.Helper()
	st := r.cstate(t, sport)
	return st == cstClassified || st == cstUnknown
}

// sendOpaque pushes a packet with a payload carrying no hostname at all, so the
// classifier makes no progress and eventually gives up.
func (r *appFwdRig) sendOpaque(t *testing.T, sport uint16) int {
	t.Helper()
	port := -1
	r.dp.TxHook = func(id BufferID, pb *PacketBuffer, b []byte) { port = int(pb.OutputIf) }
	pkt := mkPayloadPkt(ibfLAN, ibfDst, sport, 443, []byte("opaque-bytes-with-no-hostname-in-them"))
	r.dp.RunVector(&rawSource{pkts: [][]byte{pkt}, port: 0}, 64, 1)
	r.dp.TxHook = nil
	return port
}

func (r *appFwdRig) cstate(t *testing.T, sport uint16) uint8 {
	t.Helper()
	k := makeSessKey(flowProtoTCP, ibfLAN, ibfDst, sport, 443, 0)
	idx, _, sh, _, _, hit := r.dp.flows.lookupH(k)
	if !hit {
		t.Fatal("no flow for this tuple")
	}
	st := cstateOf(r.dp.flows.at(idx).app.Load())
	r.dp.flows.release(sh)
	return st
}

// TestAppSteeringIPv6BindsLateAndOnce: the v6 arm of the classify node is a
// second copy of the same rules, and copies drift. Everything the IPv4 test
// asserts, asserted again on the arm that would otherwise only be exercised in
// production.
func TestAppSteeringIPv6BindsLateAndOnce(t *testing.T) {
	cls := NewTestClassifier(map[string]string{".netflix.test": "NetFlix"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 128, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 128, 0)
	id, _ := reg.Lookup("NetFlix")

	src := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a}
	dst := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05}
	nhA := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	nhB := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}

	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv6Features: []Feature{{Name: "acl6-input", Fn: AclInput6Fn}}})
	for p := uint16(0); p < 3; p++ {
		dp.SetPortMAC(p, [6]byte{0x02, 0, 0, 0, 0, byte(p + 1)})
	}
	dp.AddNeighbor6Static(1, nhA, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddNeighbor6Static(2, nhB, [6]byte{2, 2, 2, 2, 2, 2})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nhA, 1) // the routed answer
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3}, 64, nhA, 1)
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 4}, 64, nhB, 2)
	dp.InitFlowsFromHandle(NewFlowTable(4096, time.Now().Unix()))
	dp.InitDPI(w)
	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{
			{Name: "cheap", Members: []FwdMemberSpec{
				{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: true, NextHop6: nhB, IfID: 2, V6: true}}},
			{Name: "primary", Members: []FwdMemberSpec{
				{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, NextHop6: nhA, IfID: 1, V6: true}}},
		},
		Policies: []FwdPolicySpec{{Name: "egress",
			Rules: []ACLRuleSpec{
				{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
				{Name: "rest", Proto: aclAnyProto},
			},
			Groups: []int32{0, 1}}},
		Attach: map[uint16]string{0: "egress"}, MaxIf: 2})

	send := func() int {
		port := -1
		dp.TxHook = func(id BufferID, pb *PacketBuffer, b []byte) { port = int(pb.OutputIf) }
		pkt := mkV6TCP(src, dst, 41000, 443, 0, clientHelloBytes("a.netflix.test"))
		dp.RunVector(&rawSource{pkts: [][]byte{pkt}, port: 0}, 64, 1)
		dp.TxHook = nil
		return port
	}
	walks := func() uint64 {
		var n uint64
		ps := dp.fwd.byIf[0]
		for i := range ps.hits {
			n += ps.hits[i] + ps.upkts[i]
		}
		return n
	}

	if port := send(); port != 1 {
		t.Fatalf("an unclassified IPv6 flow must take the default term, got port %d", port)
	}
	if port := send(); port != 2 {
		t.Fatalf("an identified IPv6 flow must move to the application's member, got port %d", port)
	}
	if got := dp.fwd.appResteered; got != 1 {
		t.Fatalf("the IPv6 move should be counted once, got %d", got)
	}
	before := walks()
	for i := 0; i < 100; i++ {
		if port := send(); port != 2 {
			t.Fatalf("IPv6 packet %d left by port %d: not pinned", i, port)
		}
	}
	if got := walks() - before; got != 0 {
		t.Fatalf("a bound IPv6 flow must never walk again, walked %d", got)
	}
}

// BenchmarkIBFAppPinned prices the arm that pays for late binding: a policy that
// DOES ask the application question, with every flow already bound.
//
// The point of the measurement is what a bound flow costs, not what binding
// costs. Binding happens once per flow; the packets after it are the router's
// whole life, and they must be indistinguishable from a policy with no
// application term at all — a flag test on a word the lookup already loaded.
func BenchmarkIBFAppPinned(b *testing.B) { benchAppPinned(b, true) }

// BenchmarkIBFAppPinnedNoAppTerm is the control, and the only honest comparison
// for the one above: the same rig, the same classification running, the same
// classified flows — with a port term where the application term was. The
// difference between the two is late binding and nothing else. (Comparing
// against BenchmarkIBFPinned instead would price DPI being enabled at all,
// which this feature did not introduce and does not pay for.)
func BenchmarkIBFAppPinnedNoAppTerm(b *testing.B) { benchAppPinned(b, false) }

func benchAppPinned(b *testing.B, withAppTerm bool) {
	const flows = 4096
	cls := NewTestClassifier(map[string]string{".netflix.test": "NetFlix"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: flows * 2, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, flows*2, 0)
	id, _ := reg.Lookup("NetFlix")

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
	dp.InitFlowsFromHandle(NewFlowTable(flows*4, dp.now().Unix()))
	dp.InitDPI(w)
	dp.SetACL(ACLConfig{MaxIf: 2, HasIn: true, TrackFlows: true,
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}}})
	first := ACLRuleSpec{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}}
	if !withAppTerm {
		first = ACLRuleSpec{Name: "web", Proto: protoTCP, DPLo: 80, DPHi: 80, MatchDP: true}
	}
	dp.SetForwarding(FwdConfig{
		Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
			{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH1, IfID: 1},
			{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: true, NextHop: ibfNH2, IfID: 2},
		}}},
		Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{
			first,
			{Name: "all", Proto: aclAnyProto},
		}, Groups: []int32{0, 0}}},
		Attach: map[uint16]string{0: "p"}, MaxIf: 2})

	// Open every flow with a ClientHello, so each one classifies and binds
	// BEFORE the timed loop: what is measured is the steady state.
	open := make([][]byte, flows)
	for i := range open {
		open[i] = mkPayloadPkt(ibfLAN, ibfDst, uint16(1024+i), 443, clientHelloBytes("a.netflix.test"))
	}
	dp.Sink = nil
	for round := 0; round < 3; round++ {
		for i := range open {
			dp.RunVector(&rawSource{pkts: [][]byte{open[i]}, port: 0}, 64, 1)
		}
	}
	pkts := make([][]byte, flows)
	for i := range pkts {
		pkts[i] = padTo(mkL4(ibfLAN, ibfDst, protoTCP, uint16(1024+i), 443), 64)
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
}

// TestAppSteeringTermFlowsReconcile is the accounting QA found wrong: the
// per-term FLOWS column counts a term again on the late-binding re-walk, for
// EVERY classified flow -- not only for the ones that moved. The note the CLI
// prints must therefore reconcile with appRewalks, not with appResteered.
func TestAppSteeringTermFlowsReconcile(t *testing.T) {
	cls := NewTestClassifier(map[string]string{".netflix.test": "NetFlix"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 256, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 256, 0)
	id, _ := reg.Lookup("NetFlix")

	// Two groups, so a Netflix flow genuinely moves and a plain one does not.
	r := ibfRigNew(t, []FwdGroupSpec{
		{Name: "cheap", Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)}},
		{Name: "primary", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}},
	}, FwdPolicySpec{Name: "egress",
		Rules: []ACLRuleSpec{
			{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
			{Name: "rest", Proto: aclAnyProto},
		},
		Groups: []int32{0, 1},
	})
	r.dp.InitFlowsFromHandle(NewFlowTable(4096, time.Now().Unix()))
	r.dp.InitDPI(w)
	ar := &appFwdRig{ibfRig: r, w: w, reg: reg}

	// One flow that moves, and three that do not.
	ar.sendHost(t, 41001, "a.netflix.test")
	ar.sendHost(t, 41001, "a.netflix.test")
	for i, host := range []string{"a.example.test", "b.example.test", "c.example.test"} {
		ar.sendHost(t, uint16(41002+i), host)
		ar.sendHost(t, uint16(41002+i), host)
	}

	fs := r.dp.ForwardingStats()
	termTotal := uint64(0)
	for _, p := range fs.Policies {
		for _, term := range p.Terms {
			termTotal += term.Hits
		}
	}
	const flows = 4
	if fs.AppRewalks == 0 {
		t.Fatal("no late-binding re-walks were counted at all")
	}
	if got := termTotal - flows; got != fs.AppRewalks {
		t.Errorf("summed per-term FLOWS is %d for %d flows, an excess of %d, but "+
			"appRewalks reports %d -- the note `show forwarding` prints would be wrong",
			termTotal, flows, got, fs.AppRewalks)
	}
	// And the excess is NOT appResteered, which is the bug: only one flow moved.
	if fs.AppResteered == fs.AppRewalks {
		t.Errorf("appResteered (%d) equals appRewalks (%d); they must differ here, "+
			"since three of the four flows were identified without moving",
			fs.AppResteered, fs.AppRewalks)
	}
}

// TestAppSteeringDeadMemberCountsAsAFailureNotAFeature: when a flow's member
// stops being a valid path on the very packet its classification settles, both
// roads lead to one policy walk -- but only one of them is the truth about WHY.
// The two counters exist so a path failure is never filed as an application
// term doing its job, and an operator is paged for exactly one of them.
func TestAppSteeringDeadMemberCountsAsAFailureNotAFeature(t *testing.T) {
	cls := NewTestClassifier(map[string]string{".netflix.test": "NetFlix"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 256, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 256, 0)
	id, _ := reg.Lookup("NetFlix")

	groups := []FwdGroupSpec{
		{Name: "cheap", Members: []FwdMemberSpec{ibfMember(fwdMemberBase, 1)}},
		{Name: "primary", Members: []FwdMemberSpec{ibfMember(fwdMemberBase+1, 1)}},
	}
	r := ibfRigNew(t, groups, FwdPolicySpec{Name: "egress",
		Rules: []ACLRuleSpec{
			{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
			{Name: "rest", Proto: aclAnyProto},
		},
		Groups: []int32{0, 1},
	})
	r.dp.InitFlowsFromHandle(NewFlowTable(4096, time.Now().Unix()))
	r.dp.InitDPI(w)
	ar := &appFwdRig{ibfRig: r, w: w, reg: reg}

	// One packet: the flow opens on `rest` -> primary, still classifying.
	ar.sendHost(t, 42001, "a.netflix.test")
	before := r.dp.ForwardingStats()

	// The member it landed on dies, on the same packet that settles the app.
	dead := groups
	dead[1].Members[0].Live = false
	r.dp.SetForwarding(FwdConfig{Groups: dead,
		Policies: []FwdPolicySpec{{Name: "egress",
			Rules: []ACLRuleSpec{
				{Name: "netflix", Proto: aclAnyProto, Apps: []AppID{id}},
				{Name: "rest", Proto: aclAnyProto},
			},
			Groups: []int32{0, 1}}},
		Attach: map[uint16]string{0: "egress"}, MaxIf: 2})

	ar.sendHost(t, 42001, "a.netflix.test")
	after := r.dp.ForwardingStats()

	if after.Redecided == before.Redecided {
		t.Errorf("the member stopped being a valid path and the flow moved, but "+
			"redecided did not move (%d): a path failure must be counted as one",
			after.Redecided)
	}
	if after.AppResteered != before.AppResteered {
		t.Errorf("appResteered moved (%d -> %d) for a flow that was moved by its "+
			"member dying; that counter means an application term worked",
			before.AppResteered, after.AppResteered)
	}
}
