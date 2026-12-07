package dataplane

import (
	"math/rand"
	"testing"
)

// M2: `state new | established | invalid` as ACL term qualifiers
// (docs/DESIGN-DPI.md §4.3). These tests drive the real node, so they cover
// the whole path — flow lookup fills pf.flowState, aclRecheck tests it, and
// flowCommit creates or touches the flow afterwards.

// stateTerm builds a term matching a state set with the given disposition.
func stateTerm(name string, mask uint8, permit bool) ACLRuleSpec {
	return ACLRuleSpec{Name: name, Proto: aclAnyProto, StateMask: mask, Disp: dispOf(permit)}
}

// The canonical stateful firewall: permit outbound connection openers and
// anything belonging to a known conversation, deny everything else.
func TestACLStateNewAndEstablished(t *testing.T) {
	cfg := ingress1([]ACLSpec{{
		Name: "fw",
		Rules: []ACLRuleSpec{
			{Name: "allow-web-out", Proto: uint16(protoTCP), DPLo: 443, DPHi: 443, MatchDP: true,
				StateMask: aclStateNew, Disp: ACLPermit},
			stateTerm("allow-return", aclStateEstablished, true),
		},
		HasDefault: true, DefaultPermit: false,
	}})
	dp, h := flowRig(t, cfg, false) // tracking comes from the state terms, not the switch
	if !dp.acl.ingress[0][0].needsFlow {
		t.Fatal("a filter with state terms did not compile needsFlow")
	}
	h = NewFlowTable(1024, 1_000_000)
	dp.InitFlowsFromHandle(h)

	// A new connection to :443 is permitted by allow-web-out and tracked.
	syn := mkTCPFlagsPkt(0x0a000001, 0x0a000002, 1234, 443, tcpFlagSYN)
	if v := evalOne(dp, syn); v != aclContinue {
		t.Fatalf("new TCP to :443 got %v, want permit", v)
	}
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("permitted opener produced %d flows, want 1", got)
	}
	// Its reply matches allow-return even though nothing else would permit it.
	reply := mkTCPFlagsPkt(0x0a000002, 0x0a000001, 443, 1234, tcpFlagSYN|tcpFlagACK)
	if v := evalOne(dp, reply); v != aclContinue {
		t.Fatalf("reply got %v, want permit via state established", v)
	}
	// A new connection to a port no term opens is denied by the default.
	other := mkTCPFlagsPkt(0x0a000009, 0x0a000002, 5555, 8080, tcpFlagSYN)
	if v := evalOne(dp, other); v != aclDrop {
		t.Fatalf("new TCP to :8080 got %v, want deny", v)
	}
	// ...and the denied packet left no flow behind, so its "reply" is denied too.
	otherReply := mkTCPFlagsPkt(0x0a000002, 0x0a000009, 8080, 5555, tcpFlagSYN|tcpFlagACK)
	if v := evalOne(dp, otherReply); v != aclDrop {
		t.Fatalf("reply to a denied connection got %v, want deny", v)
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("invariants: %s", v[0])
	}
}

// `state invalid` is opt-in and means exactly one thing: TCP that is not a SYN
// and belongs to no known flow.
func TestACLStateInvalid(t *testing.T) {
	cfg := ingress1([]ACLSpec{{
		Name: "fw",
		Rules: []ACLRuleSpec{
			stateTerm("drop-invalid", aclStateInvalid, false),
			stateTerm("allow-rest", aclStateNew|aclStateEstablished, true),
		},
		HasDefault: true, DefaultPermit: false,
	}})
	dp, _ := flowRig(t, cfg, false)
	dp.InitFlowsFromHandle(NewFlowTable(1024, 1_000_000))

	// An ACK out of nowhere: no flow, not a SYN.
	stray := mkTCPFlagsPkt(0x0a000001, 0x0a000002, 1234, 80, tcpFlagACK)
	if v := evalOne(dp, stray); v != aclDrop {
		t.Fatalf("stray ACK got %v, want deny via state invalid", v)
	}
	// A SYN is new, not invalid.
	syn := mkTCPFlagsPkt(0x0a000001, 0x0a000002, 1234, 80, tcpFlagSYN)
	if v := evalOne(dp, syn); v != aclContinue {
		t.Fatalf("SYN got %v, want permit via state new", v)
	}
	// Now that the flow exists, the same stray ACK is established, not invalid.
	ack := mkTCPFlagsPkt(0x0a000001, 0x0a000002, 1234, 80, tcpFlagACK)
	if v := evalOne(dp, ack); v != aclContinue {
		t.Fatalf("ACK on a known flow got %v, want permit via state established", v)
	}
	// UDP has no notion of invalid: an unknown UDP packet is new.
	udp := mkL4(0x0a000003, 0x0a000002, protoUDP, 5000, 53)
	if v := evalOne(dp, udp); v != aclContinue {
		t.Fatalf("unknown UDP got %v, want permit via state new", v)
	}
}

// UDP and ICMP get established from their reply, which is what makes a
// stateful rule work for them at all.
func TestACLStateNonTCPEstablished(t *testing.T) {
	cfg := ingress1([]ACLSpec{{
		Name: "fw",
		Rules: []ACLRuleSpec{
			{Name: "dns-out", Proto: uint16(protoUDP), DPLo: 53, DPHi: 53, MatchDP: true,
				StateMask: aclStateNew, Disp: ACLPermit},
			stateTerm("allow-return", aclStateEstablished, true),
		},
		HasDefault: true, DefaultPermit: false,
	}})
	dp, _ := flowRig(t, cfg, false)
	dp.InitFlowsFromHandle(NewFlowTable(1024, 1_000_000))

	if v := evalOne(dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53)); v != aclContinue {
		t.Fatal("DNS query denied")
	}
	// The response comes from :53 back to :5000 — no term permits that shape
	// except `state established`.
	if v := evalOne(dp, mkL4(0x0a000002, 0x0a000001, protoUDP, 53, 5000)); v != aclContinue {
		t.Fatal("DNS response denied: the reverse lookup did not report established")
	}
	// An unsolicited packet from the same server to a different port is denied.
	if v := evalOne(dp, mkL4(0x0a000002, 0x0a000001, protoUDP, 53, 5001)); v != aclDrop {
		t.Fatal("unsolicited UDP permitted")
	}
}

// A term matching ALL states must behave exactly like a wildcard term: the
// state machinery is a filter on top of the existing match, never a change to
// it. Randomized rulesets, one carrying `state [ new established invalid ]`
// and one carrying no state constraint at all, must agree on every packet —
// the classifier_test.go differential method applied to M2.
func TestACLStateFullMaskEqualsWildcard(t *testing.T) {
	for seed := int64(1); seed <= 15; seed++ {
		r := rand.New(rand.NewSource(seed))
		base := make([]ACLRuleSpec, 0, 8)
		for i := 0; i < 1+r.Intn(8); i++ {
			s := ACLRuleSpec{Name: "t", Proto: aclAnyProto, Disp: uint8(r.Intn(2))}
			if r.Intn(2) == 0 {
				p := uint16(r.Intn(1024))
				s.DPLo, s.DPHi, s.MatchDP = p, p+32, true
			}
			base = append(base, s)
		}
		defPermit := r.Intn(2) == 0
		mk := func(rules []ACLRuleSpec) *Dataplane {
			dp, _ := flowRig(t, ingress1([]ACLSpec{{Name: "f", Rules: rules,
				HasDefault: true, DefaultPermit: defPermit}}), false)
			dp.InitFlowsFromHandle(NewFlowTable(4096, 1_000_000))
			return dp
		}
		tail := ACLRuleSpec{Name: "tail", Proto: aclAnyProto, Disp: uint8(r.Intn(2))}
		stateful := tail
		stateful.StateMask = aclStateNew | aclStateEstablished | aclStateInvalid
		plain := mk(append(append([]ACLRuleSpec{}, base...), tail))
		withState := mk(append(append([]ACLRuleSpec{}, base...), stateful))

		for p := 0; p < 120; p++ {
			pkt := mkL4(0x0a000000|uint32(r.Intn(64)), 0x0b000000|uint32(r.Intn(64)),
				protoTCP, uint16(r.Intn(2048)), uint16(r.Intn(2048)))
			if a, b := evalOne(plain, pkt), evalOne(withState, pkt); a != b {
				t.Fatalf("seed %d packet %d: %v vs %v", seed, p, a, b)
			}
		}
	}
}

// The TSS classifier and the linear scan must agree on state terms too: state
// is a re-check field, never part of the tuple key, so a filter above the
// threshold must produce identical verdicts.
func TestACLStateClassifierAgrees(t *testing.T) {
	rules := make([]ACLRuleSpec, 0, tssThreshold+8)
	for i := 0; i < tssThreshold+8; i++ {
		s := ACLRuleSpec{
			Name:   "t",
			Proto:  uint16(protoTCP),
			SrcNet: 0x0a000000 | uint32(i)<<8, SrcMask: 0xffffff00,
			Disp: ACLPermit,
		}
		if i%3 == 0 {
			s.StateMask = aclStateEstablished
		}
		rules = append(rules, s)
	}
	cfg := ingress1([]ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: false}})
	dp, _ := flowRig(t, cfg, false)
	dp.InitFlowsFromHandle(NewFlowTable(4096, 1_000_000))
	ca := dp.acl.ingress[0][0]
	if ca.tss == nil {
		t.Fatalf("filter of %d terms did not build a TSS classifier", len(rules))
	}
	r := rand.New(rand.NewSource(99))
	for i := 0; i < 400; i++ {
		pkt := mkTCPFlagsPkt(0x0a000000|uint32(r.Intn(tssThreshold+8))<<8|uint32(r.Intn(200)),
			0x0b000001, uint16(r.Intn(4096)), uint16(r.Intn(1024)), tcpFlagSYN)
		tss := evalOne(dp, pkt)
		saved := ca.tss
		ca.tss = nil
		linear := evalOne(dp, pkt)
		ca.tss = saved
		if tss != linear {
			t.Fatalf("packet %d: TSS %v, linear %v", i, tss, linear)
		}
	}
}

// mkTCPFlagsPkt is mkL4 with the TCP flags byte set.
func mkTCPFlagsPkt(src, dst uint32, sport, dport uint16, flags uint8) []byte {
	p := mkL4(src, dst, protoTCP, sport, dport)
	// mkL4 leaves 8 L4 bytes; TCP flags live at offset 13, so extend.
	if len(p) < EthHeaderLen+IPv4HeaderLen+20 {
		grown := make([]byte, EthHeaderLen+IPv4HeaderLen+20)
		copy(grown, p)
		p = grown
		// fix IP total length
		l3 := EthHeaderLen
		n := uint16(IPv4HeaderLen + 20)
		p[l3+2], p[l3+3] = byte(n>>8), byte(n)
		p[l3+10], p[l3+11] = 0, 0
		ck := ChecksumIPv4(p[l3 : l3+IPv4HeaderLen])
		p[l3+10], p[l3+11] = byte(ck>>8), byte(ck)
	}
	p[EthHeaderLen+IPv4HeaderLen+13] = flags
	return p
}

// The rule array is held for the whole ruleset, so at a million DDoS terms
// every byte is a megabyte (docs/DESIGN-DDOS-FILTER.md). M2's state match and
// the widened match-flags word were both placed in existing tail padding;
// this is what keeps a future field from silently growing the array.
func TestACLRuleStaysSmall(t *testing.T) {
	if got := sizeofACLRule(); got != 44 {
		t.Fatalf("aclRule is %d bytes, want 44 — a new field grew the hot array", got)
	}
}
