package dataplane

import (
	"testing"
	"time"
)

// M4: `application` as an ordinary ACL match primitive, with the eligibility
// rule of DESIGN-DPI.md §5.1.1 — terms match only COMPLETED classification;
// pending classification skips the term and arms the provisional permit.
// All through the real node with the deterministic test classifier.

// appRig builds a worker with DPI on and the given filter attached at ingress.
func appRig(t *testing.T, spec ACLSpec) (*Dataplane, *FlowHandle, *dpiWorker, *AppRegistry) {
	t.Helper()
	cls := NewTestClassifier(map[string]string{
		".work.test":    "WorkApp",
		".torrent.test": "TorrentApp",
	})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 256, PacketBudget: 4, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 256, 0)

	cfg := ingress1([]ACLSpec{spec})
	dp := aclRig(t, cfg)
	h := NewFlowTable(4096, time.Now().Unix())
	dp.InitFlowsFromHandle(h)
	dp.InitDPI(w)
	return dp, h, w, reg
}

func appIDs(t *testing.T, reg *AppRegistry, names ...string) []AppID {
	t.Helper()
	out := make([]AppID, 0, len(names))
	for _, n := range names {
		id, ok := reg.Lookup(n)
		if !ok {
			t.Fatalf("app %q not in the test registry", n)
		}
		out = append(out, id)
	}
	return out
}

// The allow-list: permit a named application, default deny. The flow must be
// provisionally permitted while classifying, then permanently permitted.
func TestAppTermPermit(t *testing.T) {
	dp, _, w, reg := appRig(t, ACLSpec{
		Name: "f",
		Rules: []ACLRuleSpec{
			{Name: "allow-work", Proto: aclAnyProto, Apps: nil, Disp: ACLPermit},
		},
		HasDefault: true, DefaultPermit: false,
	})
	// Patch in the resolved set (appRig builds the registry after the spec).
	dp.acl.byName["f"].ruleSets = nil
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "allow-work", Proto: aclAnyProto, Apps: appIDs(t, reg, "WorkApp"), Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: false}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})

	// Packet 1: no flow yet — provisionally permitted (skip + conversion).
	syn := mkTCPFlagsPkt(0x0a000001, 0x0a000002, 50000, 443, tcpFlagSYN)
	if v := evalOne(dp, syn); v != aclContinue {
		t.Fatalf("first packet got %v, want provisional permit", v)
	}
	if w.ProvisionalPkts != 1 {
		t.Fatalf("ProvisionalPkts=%d", w.ProvisionalPkts)
	}
	// Packet 2: the ClientHello classifies the flow as WorkApp (final).
	ch := mkPayloadPkt(0x0a000001, 0x0a000002, 50000, 443, clientHelloBytes("a.work.test"))
	if v := evalOne(dp, ch); v != aclContinue {
		t.Fatalf("classifying packet got %v", v)
	}
	if w.Classified != 1 {
		t.Fatalf("Classified=%d", w.Classified)
	}
	// Packet 3: now matched by the application term itself, not provisionally.
	prov := w.ProvisionalPkts
	data := mkPayloadPkt(0x0a000001, 0x0a000002, 50000, 443, []byte("data"))
	if v := evalOne(dp, data); v != aclContinue {
		t.Fatalf("post-classification packet got %v, want permit via the app term", v)
	}
	if w.ProvisionalPkts != prov {
		t.Fatal("a classified flow was still provisionally permitted")
	}
}

// The block-list: deny a named application, default permit. Traffic flows
// until identification; the deny lands on the packet AFTER classification and
// the leak is counted exactly once.
func TestAppTermDenyWithLeakAccounting(t *testing.T) {
	dp, h, w, reg := appRig(t, ACLSpec{Name: "f", HasDefault: true, DefaultPermit: true})
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "block-torrent", Proto: aclAnyProto, Apps: appIDs(t, reg, "TorrentApp"), Disp: ACLDeny},
		}, HasDefault: true, DefaultPermit: true}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})

	syn := mkTCPFlagsPkt(0x0a000001, 0x0a000002, 51000, 6881, tcpFlagSYN)
	ch := mkPayloadPkt(0x0a000001, 0x0a000002, 51000, 6881, clientHelloBytes("x.torrent.test"))
	if v := evalOne(dp, syn); v != aclContinue {
		t.Fatalf("pre-identification packet got %v, want permit (default)", v)
	}
	if v := evalOne(dp, ch); v != aclContinue {
		t.Fatalf("classifying packet got %v, want permit (still pending at eval time)", v)
	}
	// Enforcement begins on the next packet, exactly.
	data := mkPayloadPkt(0x0a000001, 0x0a000002, 51000, 6881, []byte("piece"))
	if v := evalOne(dp, data); v != aclDrop {
		t.Fatalf("post-classification packet got %v, want deny", v)
	}
	if w.AppDenyFlows != 1 {
		t.Fatalf("AppDenyFlows=%d", w.AppDenyFlows)
	}
	// The leak is what the flow carried before the first deny: 2 packets.
	if w.LeakPkts != 2 {
		t.Fatalf("LeakPkts=%d, want 2 (SYN + ClientHello)", w.LeakPkts)
	}
	leak := w.LeakBytes
	if leak == 0 {
		t.Fatal("LeakBytes=0")
	}
	// Further denied packets do not re-count the leak.
	for i := 0; i < 10; i++ {
		if v := evalOne(dp, data); v != aclDrop {
			t.Fatalf("packet %d got %v", i, v)
		}
	}
	if w.AppDenyFlows != 1 || w.LeakPkts != 2 || w.LeakBytes != leak {
		t.Fatalf("leak re-counted: flows=%d pkts=%d bytes=%d", w.AppDenyFlows, w.LeakPkts, w.LeakBytes)
	}
	// G6 under enforcement: denied packets are never fed to the classifier.
	fed := w.Fed
	for i := 0; i < 50; i++ {
		evalOne(dp, data)
	}
	if w.Fed != fed {
		t.Fatalf("denied packets were fed to the classifier (+%d)", w.Fed-fed)
	}
	_ = h
}

// application + L3/L4 qualifiers on one term: both must hold.
func TestAppTermWithL4Qualifier(t *testing.T) {
	dp, _, _, reg := appRig(t, ACLSpec{Name: "f", HasDefault: true, DefaultPermit: false})
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "work-web", Proto: uint16(protoTCP),
				DstPortList: []ACLPortRange{{Lo: 80, Hi: 80}, {Lo: 443, Hi: 443}},
				Apps:        appIDs(t, reg, "WorkApp"), Disp: ACLPermit},
			{Name: "keep", Proto: aclAnyProto, StateMask: aclStateEstablished | aclStateNew, Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: false}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})

	classify := func(sport, dport uint16, host string) {
		evalOne(dp, mkTCPFlagsPkt(0x0a000001, 0x0a000002, sport, dport, tcpFlagSYN))
		evalOne(dp, mkPayloadPkt(0x0a000001, 0x0a000002, sport, dport, clientHelloBytes(host)))
	}
	hits := func(term string) uint64 {
		ca := dp.acl.byName["f"]
		for i, n := range ca.names {
			if n == term {
				return ca.hits[i]
			}
		}
		t.Fatalf("no term %q", term)
		return 0
	}
	// WorkApp on 443: the combined term matches.
	classify(52000, 443, "a.work.test")
	before := hits("work-web")
	evalOne(dp, mkPayloadPkt(0x0a000001, 0x0a000002, 52000, 443, []byte("x")))
	if hits("work-web") != before+1 {
		t.Fatal("WorkApp on 443 did not hit the combined term")
	}
	// WorkApp on 9999: right app, wrong port — must NOT hit work-web.
	classify(52001, 9999, "b.work.test")
	before = hits("work-web")
	evalOne(dp, mkPayloadPkt(0x0a000001, 0x0a000002, 52001, 9999, []byte("x")))
	if hits("work-web") != before {
		t.Fatal("wrong port matched the port-qualified app term")
	}
	// TorrentApp on 443: right port, wrong app.
	classify(52002, 443, "c.torrent.test")
	before = hits("work-web")
	evalOne(dp, mkPayloadPkt(0x0a000001, 0x0a000002, 52002, 443, []byte("x")))
	if hits("work-web") != before {
		t.Fatal("wrong application matched the app term")
	}
}

// application + rate-limit: the policer composes with the app match — charged
// only for classified matching traffic.
func TestAppTermWithPolicer(t *testing.T) {
	dp, _, _, reg := appRig(t, ACLSpec{Name: "f", HasDefault: true, DefaultPermit: true})
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "throttle", Proto: aclAnyProto, Apps: appIDs(t, reg, "WorkApp"),
				Disp: ACLPermit, Policers: []string{"cap"}},
		}, HasDefault: true, DefaultPermit: true}},
		Policers: []ACLPolicerSpec{{Name: "cap", Rate: 1, Burst: 3, PerPacket: true}},
		Attach:   map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:    1, HasIn: true,
	})
	evalOne(dp, mkTCPFlagsPkt(0x0a000001, 0x0a000002, 53000, 443, tcpFlagSYN))
	evalOne(dp, mkPayloadPkt(0x0a000001, 0x0a000002, 53000, 443, clientHelloBytes("d.work.test")))
	// Classified: the term matches, and its 3-packet bucket drains.
	data := mkPayloadPkt(0x0a000001, 0x0a000002, 53000, 443, []byte("x"))
	permits, drops := 0, 0
	for i := 0; i < 10; i++ {
		if evalOne(dp, data) == aclContinue {
			permits++
		} else {
			drops++
		}
	}
	if permits == 0 || drops == 0 {
		t.Fatalf("policer did not engage on the app term: permits=%d drops=%d", permits, drops)
	}
}

// UNKNOWN-final: app terms are a clean no-match; the default decides. Under an
// allow-list the flow dies once classification completes.
func TestAppTermUnknownFinal(t *testing.T) {
	dp, _, w, reg := appRig(t, ACLSpec{Name: "f", HasDefault: true, DefaultPermit: false})
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "allow-work", Proto: aclAnyProto, Apps: appIDs(t, reg, "WorkApp"), Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: false}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})
	// Budget is 4: four junk packets force a final unknown.
	junk := mkPayloadPkt(0x0a000001, 0x0a000002, 54000, 9999, []byte("gibberish"))
	for i := 0; i < 4; i++ {
		if v := evalOne(dp, junk); v != aclContinue {
			t.Fatalf("packet %d got %v, want provisional permit", i, v)
		}
	}
	if w.UnknownFinal != 1 {
		t.Fatalf("UnknownFinal=%d", w.UnknownFinal)
	}
	// Final unknown: the app term no-matches cleanly, the default denies.
	if v := evalOne(dp, junk); v != aclDrop {
		t.Fatalf("finally-unknown flow got %v, want default deny", v)
	}
	prov := w.ProvisionalPkts
	for i := 0; i < 10; i++ {
		evalOne(dp, junk)
	}
	if w.ProvisionalPkts != prov {
		t.Fatal("a finally-unknown flow kept its provisional bypass")
	}
}

// An explicit catch-all deny BELOW the app term must not starve
// classification (the deadlock case §5.2 exists for).
func TestAppTermExplicitDenyBelowIsDeferred(t *testing.T) {
	dp, _, w, reg := appRig(t, ACLSpec{Name: "f", HasDefault: true, DefaultPermit: false})
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "allow-work", Proto: aclAnyProto, Apps: appIDs(t, reg, "WorkApp"), Disp: ACLPermit},
			{Name: "deny-rest", Proto: aclAnyProto, Disp: ACLDeny},
		}, HasDefault: true, DefaultPermit: true}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})
	evalOne(dp, mkTCPFlagsPkt(0x0a000001, 0x0a000002, 55000, 443, tcpFlagSYN))
	if v := evalOne(dp, mkPayloadPkt(0x0a000001, 0x0a000002, 55000, 443, clientHelloBytes("e.work.test"))); v != aclContinue {
		t.Fatalf("classifying packet got %v against an explicit catch-all deny", v)
	}
	if w.Classified != 1 {
		t.Fatal("the flow never classified — the catch-all starved it")
	}
	if v := evalOne(dp, mkPayloadPkt(0x0a000001, 0x0a000002, 55000, 443, []byte("x"))); v != aclContinue {
		t.Fatal("classified WorkApp flow denied by the catch-all it shadows")
	}
}

// A deny ABOVE the first app term is unconditional — the operator's tool for
// hard pre-identification blocks.
func TestDenyAboveAppTermIsImmediate(t *testing.T) {
	dp, h, _, reg := appRig(t, ACLSpec{Name: "f", HasDefault: true, DefaultPermit: false})
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "hard-block", Proto: uint16(protoTCP), DPLo: 6881, DPHi: 6881, MatchDP: true, Disp: ACLDeny},
			{Name: "allow-work", Proto: aclAnyProto, Apps: appIDs(t, reg, "WorkApp"), Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: false}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	})
	if v := evalOne(dp, mkTCPFlagsPkt(0x0a000001, 0x0a000002, 56000, 6881, tcpFlagSYN)); v != aclDrop {
		t.Fatalf("packet to a hard-blocked port got %v on packet ONE", v)
	}
	if h.Stats().Active != 0 {
		t.Fatal("a hard-denied packet created a flow")
	}
}

// Policy commit mid-flow: removing the app rule changes the classified flow's
// fate on its next packet — no verdict cache, no stale policy.
func TestAppPolicyCommitAppliesNextPacket(t *testing.T) {
	dp, h, _, reg := appRig(t, ACLSpec{Name: "f", HasDefault: true, DefaultPermit: false})
	allow := ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "allow-work", Proto: aclAnyProto, Apps: appIDs(t, reg, "WorkApp"), Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: false}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true,
	}
	dp.SetACL(allow)
	evalOne(dp, mkTCPFlagsPkt(0x0a000001, 0x0a000002, 57000, 443, tcpFlagSYN))
	evalOne(dp, mkPayloadPkt(0x0a000001, 0x0a000002, 57000, 443, clientHelloBytes("f.work.test")))
	data := mkPayloadPkt(0x0a000001, 0x0a000002, 57000, 443, []byte("x"))
	if v := evalOne(dp, data); v != aclContinue {
		t.Fatalf("classified flow got %v under the allow rule", v)
	}
	// The commit: the app rule disappears; default deny remains.
	flowsBefore := h.Stats().Active
	empty := allow
	empty.Filters = []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: false}}
	dp.SetACL(empty)
	if h.Stats().Active != flowsBefore {
		t.Fatal("the ACL swap disturbed the flow table")
	}
	if v := evalOne(dp, data); v != aclDrop {
		t.Fatalf("next packet after the commit got %v, want deny", v)
	}
	// And the classification result survived (the table was untouched): put
	// the rule back and the flow is permitted again without reclassification.
	dp.SetACL(allow)
	if v := evalOne(dp, data); v != aclContinue {
		t.Fatal("restoring the rule did not restore the verdict")
	}
}

// Port lists, standalone: one term with [ 80 443 ] equals two single-port
// terms, by differential.
func TestPortListMatchesLikeSingles(t *testing.T) {
	mkCfg := func(rules []ACLRuleSpec) *Dataplane {
		dp, _ := flowRig(t, ingress1([]ACLSpec{{Name: "f", Rules: rules,
			HasDefault: true, DefaultPermit: false}}), false)
		return dp
	}
	list := mkCfg([]ACLRuleSpec{
		{Name: "web", Proto: uint16(protoTCP),
			DstPortList: []ACLPortRange{{Lo: 80, Hi: 80}, {Lo: 443, Hi: 443}, {Lo: 8000, Hi: 8099}},
			Disp:        ACLPermit},
	})
	singles := mkCfg([]ACLRuleSpec{
		dport("w1", protoTCP, 80, true),
		dport("w2", protoTCP, 443, true),
		{Name: "w3", Proto: uint16(protoTCP), DPLo: 8000, DPHi: 8099, MatchDP: true, Disp: ACLPermit},
	})
	for port := 0; port < 10000; port += 7 {
		pkt := mkL4(0x0a000001, 0x0b000001, protoTCP, 1234, uint16(port))
		a, b := evalOne(list, pkt), evalOne(singles, pkt)
		if a != b {
			t.Fatalf("port %d: list %v, singles %v", port, a, b)
		}
	}
}

// The TSS classifier and the linear scan agree on set-bearing terms. Two
// identical rigs — one with TSS, one forced linear — are fed the same packet
// TRAJECTORY and must produce the same verdict sequence. (Toggling ca.tss
// around a single packet would be wrong here: evaluation has side effects now
// — flow creation, classification — so the second evaluation of a packet sees
// different flow state than the first. The M2 state test got away with the
// toggle only because its flows were pre-established.)
func TestAppAndPortSetsTSSAgrees(t *testing.T) {
	mkRig := func() (*Dataplane, *AppRegistry) {
		dp, _, _, reg := appRig(t, ACLSpec{Name: "seed", HasDefault: true, DefaultPermit: false})
		rules := make([]ACLRuleSpec, 0, tssThreshold+10)
		for i := 0; i < tssThreshold+10; i++ {
			r := ACLRuleSpec{Name: "t", Proto: uint16(protoTCP),
				SrcNet: 0x0a000000 | uint32(i)<<8, SrcMask: 0xffffff00, Disp: ACLPermit}
			switch i % 3 {
			case 0:
				r.Apps = appIDs(t, reg, "WorkApp")
			case 1:
				r.DstPortList = []ACLPortRange{{Lo: 80, Hi: 80}, {Lo: 443, Hi: 443}}
			}
			rules = append(rules, r)
		}
		dp.SetACL(ACLConfig{
			Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: false}},
			Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
			MaxIf:   1, HasIn: true,
		})
		return dp, reg
	}
	tssRig, _ := mkRig()
	linRig, _ := mkRig()
	if tssRig.acl.ingress[0][0].tss == nil {
		t.Fatal("no TSS built")
	}
	linRig.acl.ingress[0][0].tss = nil // forced linear from the start

	trajectory := func(i int) []byte {
		switch i % 5 {
		case 0: // a classifying ClientHello on a matching source
			return mkPayloadPkt(0x0a000000|uint32(i%60)<<8|1, 0x0b000001,
				uint16(60000+i%100), 443, clientHelloBytes("g.work.test"))
		case 1: // junk that will finally go unknown
			return mkPayloadPkt(0x0a000000|uint32(i%60)<<8|2, 0x0b000001,
				uint16(61000+i%100), 9999, []byte("junk"))
		default:
			return mkPayloadPkt(0x0a000000|uint32(i%60)<<8|1, 0x0b000001,
				uint16(60000+i%100), uint16([]int{80, 443, 9999}[i%3]), []byte("x"))
		}
	}
	for i := 0; i < 500; i++ {
		pkt := trajectory(i)
		a, b := evalOne(tssRig, pkt), evalOne(linRig, pkt)
		if a != b {
			t.Fatalf("packet %d: TSS %v linear %v", i, a, b)
		}
	}
}
