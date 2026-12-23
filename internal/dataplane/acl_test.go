package dataplane

import (
	"encoding/binary"
	"fmt"
	"sort"
	"testing"
	"time"
)

// TestACLPolicer: a term with a policer meters matching traffic to the configured
// rate — conforming packets take the term's disposition, exceeding packets drop —
// and refills from the (controllable) clock over time.
func TestACLPolicer(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	var clk int64 = 1_000_000_000 // start at t=1s (0 is the "uninitialised" sentinel)
	dp.Clock = func() time.Time { return time.Unix(0, clk) }
	// 8000 bytes/s, burst 1500 bytes; permit UDP through it, default permit.
	dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
		Attach:   map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Policers: []ACLPolicerSpec{{Name: "p", Rate: 8000, Burst: 1500}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "lim", Proto: protoUDP, Disp: ACLPermit, Policers: []string{"p"}}}}}})
	chain := dp.acl.ingress[0]
	id, _ := dp.Pool.Alloc()
	send := func() aclVerdict {
		pkt := padTo(mkL4(0x0a000005, 0x0a000009, protoUDP, 1, 1), 100) // 100-byte UDP frame
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		m := dp.Pool.Meta(id)
		m.Reset(Headroom, 100, 0)
		m.L3Off = EthHeaderLen
		dp.stampPolicerClock(dp.acl) // the ACL node does this once per frame
		return dp.aclEval(chain, nil, m, dp.Pool.Bytes(id, m), aclIngress)
	}
	count := func(n int) (permit int) {
		for i := 0; i < n; i++ {
			if send() == aclContinue {
				permit++
			}
		}
		return
	}

	// clock frozen: burst 1500 / 100-byte packets = exactly 15 conform, rest drop.
	if p := count(20); p != 15 {
		t.Fatalf("frozen (burst): %d/20 permitted, want 15", p)
	}
	// bucket drained; advance 0.1s → refill 0.1×8000 = 800 bytes = 8 packets (the
	// sustained rate, below the 1500 burst cap). The next 8 conform, rest drop.
	clk += 100_000_000
	if p := count(20); p != 8 {
		t.Fatalf("0.1s refill (rate): %d/20 permitted, want 8", p)
	}
	// no time passes → bucket stays empty → all drop (rate is enforced).
	if p := count(10); p != 0 {
		t.Fatalf("drained: %d/10 permitted, want 0 (over-rate)", p)
	}
	// observability: conform/exceed tallies are exposed.
	ps := dp.ACLPolicers()
	if len(ps) != 1 || ps[0].Name != "p" || ps[0].Conform == 0 || ps[0].Exceed == 0 {
		t.Fatalf("policer stats wrong: %+v", ps)
	}
}

// TestACLPolicerShared: one named policer referenced by a filter attached to TWO
// interfaces is a single shared bucket — the two interfaces' COMBINED traffic is
// capped at the policer's rate, not 2× (the shared-bucket semantics).
func TestACLPolicerShared(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	var clk int64 = 1_000_000_000
	dp.Clock = func() time.Time { return time.Unix(0, clk) }
	// filter "f" (policer p, burst 1500 B) attached ingress on ifID 0 AND 1.
	dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
		Attach:   map[uint16]ACLAttach{0: {Ingress: []string{"f"}}, 1: {Ingress: []string{"f"}}},
		Policers: []ACLPolicerSpec{{Name: "p", Rate: 8000, Burst: 1500}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "lim", Proto: protoUDP, Disp: ACLPermit, Policers: []string{"p"}}}}}})
	chains := [][]*compiledACL{dp.acl.ingress[0], dp.acl.ingress[1]}
	id, _ := dp.Pool.Alloc()
	send := func(chain []*compiledACL) aclVerdict {
		pkt := padTo(mkL4(0x0a000005, 0x0a000009, protoUDP, 1, 1), 100)
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		m := dp.Pool.Meta(id)
		m.Reset(Headroom, 100, 0)
		m.L3Off = EthHeaderLen
		dp.stampPolicerClock(dp.acl)
		return dp.aclEval(chain, nil, m, dp.Pool.Bytes(id, m), aclIngress)
	}
	// frozen clock, alternate interfaces: burst 1500/100 = 15 conform TOTAL (shared),
	// not 15 per interface. If the bucket weren't shared this would be 30.
	permit := 0
	for i := 0; i < 40; i++ {
		if send(chains[i%2]) == aclContinue {
			permit++
		}
	}
	if permit != 15 {
		t.Fatalf("shared policer: %d/40 permitted across 2 ifaces, want 15 (one shared bucket)", permit)
	}
	if ps := dp.ACLPolicers(); len(ps) != 1 || ps[0].Conform != 15 {
		t.Fatalf("shared policer stats wrong: %+v", ps)
	}
}

// TestACLPolicerMultiCap: a term metered through TWO buckets (a bit-rate and a
// packet-rate) must conform to BOTH — the tighter one binds, regardless of the order
// the buckets are listed (both are charged every packet).
func TestACLPolicerMultiCap(t *testing.T) {
	run := func(order []string) int {
		dp := NewForwarder(Config{Routes: -1, Outputs: 2,
			IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
		var clk int64 = 1_000_000_000
		dp.Clock = func() time.Time { return time.Unix(0, clk) }
		// "bw": 8000 B/s burst 1500 → 15 conform of 100 B packets (the loose cap).
		// "pps": 5 pps burst 5 → 5 conform (the TIGHT cap). Both charged every packet.
		dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
			Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
			Policers: []ACLPolicerSpec{
				{Name: "bw", Rate: 8000, Burst: 1500},
				{Name: "pps", Rate: 5, Burst: 5, PerPacket: true}},
			Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
				Rules: []ACLRuleSpec{{Name: "lim", Proto: protoUDP, Disp: ACLPermit, Policers: order}}}}})
		chain := dp.acl.ingress[0]
		id, _ := dp.Pool.Alloc()
		permit := 0
		for i := 0; i < 20; i++ { // frozen clock
			pkt := padTo(mkL4(0x0a000005, 0x0a000009, protoUDP, 1, 1), 100)
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			m := dp.Pool.Meta(id)
			m.Reset(Headroom, 100, 0)
			m.L3Off = EthHeaderLen
			dp.stampPolicerClock(dp.acl)
			if dp.aclEval(chain, nil, m, dp.Pool.Bytes(id, m), aclIngress) == aclContinue {
				permit++
			}
		}
		return permit
	}
	// the tighter (5 pps) cap binds either way — order-independent.
	if p := run([]string{"bw", "pps"}); p != 5 {
		t.Fatalf("[bw,pps]: %d permitted, want 5 (tighter pps cap binds)", p)
	}
	if p := run([]string{"pps", "bw"}); p != 5 {
		t.Fatalf("[pps,bw]: %d permitted, want 5 (order must not matter)", p)
	}
}

// TestACLPolicerPPS: a packet-rate (pps) policer charges 1 token/packet regardless
// of size — the DDoS-critical mode. 100 pps, burst 10 packets.
func TestACLPolicerPPS(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	var clk int64 = 1_000_000_000
	dp.Clock = func() time.Time { return time.Unix(0, clk) }
	dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
		Attach:   map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Policers: []ACLPolicerSpec{{Name: "pps", Rate: 100, Burst: 10, PerPacket: true}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "lim", Proto: protoUDP, Disp: ACLPermit, Policers: []string{"pps"}}}}}})
	chain := dp.acl.ingress[0]
	id, _ := dp.Pool.Alloc()
	send := func() aclVerdict {
		pkt := padTo(mkL4(0x0a000005, 0x0a000009, protoUDP, 1, 1), 1400) // big frame — size irrelevant in pps mode
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		m := dp.Pool.Meta(id)
		m.Reset(Headroom, 1400, 0)
		m.L3Off = EthHeaderLen
		dp.stampPolicerClock(dp.acl)
		return dp.aclEval(chain, nil, m, dp.Pool.Bytes(id, m), aclIngress)
	}
	count := func(n int) (permit int) {
		for i := 0; i < n; i++ {
			if send() == aclContinue {
				permit++
			}
		}
		return
	}
	if p := count(30); p != 10 { // burst = 10 packets, then drop (size doesn't matter)
		t.Fatalf("pps burst: %d/30 permitted, want 10", p)
	}
	clk += 100_000_000 // 0.1s → refill 0.1×100 = 10 packets
	if p := count(30); p != 10 {
		t.Fatalf("pps 0.1s refill: %d/30 permitted, want 10", p)
	}
}

// mkL4 builds an Ethernet+IPv4 frame for the given L4 protocol with a correct
// IP checksum. For TCP/UDP the src/dst ports are written; for other protocols
// they are ignored. TTL is 64 so the packet survives ip4-rewrite.
func mkL4(src, dst uint32, proto uint8, sport, dport uint16) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+8)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+8))
	h[8], h[9] = 64, proto
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	if proto == protoTCP || proto == protoUDP {
		l4 := p[EthHeaderLen+IPv4HeaderLen:]
		binary.BigEndian.PutUint16(l4[0:2], sport)
		binary.BigEndian.PutUint16(l4[2:4], dport)
	}
	return p
}

// aclRig: if0 (10.0.0.0/24) and if1 (203.0.113.0/24), acl-input on ingress and
// acl-output on egress, routes so packets forward.
func aclRig(t *testing.T, c ACLConfig) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features:       []Feature{{Name: "acl-input", Fn: AclInputFn}},
		IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(0, 0x0a000005, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0a000000, 24, 0x0a000005, 0) // 10.0.0.0/24 via if0
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1) // 203.0.113.0/24 via if1
	dp.SetACL(c)
	return dp
}

// mask helper: /n → host-order mask.
func m32(n int) uint32 {
	if n == 0 {
		return 0
	}
	return ^uint32(0) << (32 - n)
}

// dispOf maps a permit bool to a disposition code.
func dispOf(permit bool) uint8 {
	if permit {
		return ACLPermit
	}
	return ACLDeny
}

// anyRule builds a wildcard rule with the given action (all fields any).
func anyRule(name string, permit bool) ACLRuleSpec {
	return ACLRuleSpec{Name: name, Proto: aclAnyProto, Disp: dispOf(permit)}
}

// dport builds a rule matching a destination port (single) for a protocol.
func dport(name string, proto uint8, p uint16, permit bool) ACLRuleSpec {
	return ACLRuleSpec{Name: name, Proto: uint16(proto), DPLo: p, DPHi: p, MatchDP: true, Disp: dispOf(permit)}
}

const (
	aLan = 0x0a000005 // 10.0.0.5
	aWan = 0xcb007109 // 203.0.113.9
)

// attach a single ingress filter to if0.
func ingress1(filters []ACLSpec) ACLConfig {
	return ACLConfig{Filters: filters, MaxIf: 1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{filters[0].Name}}}}
}

// TestACLIngressMatchFields exercises each match field independently.
func TestACLIngressMatchFields(t *testing.T) {
	cases := []struct {
		name   string
		rule   ACLRuleSpec
		pkt    []byte
		permit bool // expect forwarded
	}{
		{"src-prefix hit", ACLRuleSpec{Name: "r", SrcNet: 0x0a000000, SrcMask: m32(24), Proto: aclAnyProto, Disp: ACLDeny},
			mkL4(aLan, aWan, protoTCP, 1, 2), false},
		{"src-prefix miss", ACLRuleSpec{Name: "r", SrcNet: 0x0b000000, SrcMask: m32(24), Proto: aclAnyProto, Disp: ACLDeny},
			mkL4(aLan, aWan, protoTCP, 1, 2), true}, // miss → filter default permit
		{"dst-prefix hit", ACLRuleSpec{Name: "r", DstNet: 0xcb007100, DstMask: m32(24), Proto: aclAnyProto, Disp: ACLDeny},
			mkL4(aLan, aWan, protoTCP, 1, 2), false},
		{"proto hit", ACLRuleSpec{Name: "r", Proto: protoUDP, Disp: ACLDeny},
			mkL4(aLan, aWan, protoUDP, 1, 2), false},
		{"proto miss", ACLRuleSpec{Name: "r", Proto: protoUDP, Disp: ACLDeny},
			mkL4(aLan, aWan, protoTCP, 1, 2), true},
		{"dport hit", dport("r", protoTCP, 22, false),
			mkL4(aLan, aWan, protoTCP, 5000, 22), false},
		{"dport miss", dport("r", protoTCP, 22, false),
			mkL4(aLan, aWan, protoTCP, 5000, 23), true},
		{"sport hit", ACLRuleSpec{Name: "r", Proto: protoTCP, SPLo: 5000, SPHi: 5000, MatchSP: true, Disp: ACLDeny},
			mkL4(aLan, aWan, protoTCP, 5000, 22), false},
		{"port rule vs icmp (no L4) misses", ACLRuleSpec{Name: "r", DPLo: 22, DPHi: 22, MatchDP: true, Proto: aclAnyProto, Disp: ACLDeny},
			mkL4(aLan, aWan, 1, 0, 0), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// filter with default-action permit, so a MISS forwards and only an
			// explicit deny term drops — isolates the match under test.
			dp := aclRig(t, ingress1([]ACLSpec{{Name: "f", Rules: []ACLRuleSpec{tc.rule},
				HasDefault: true, DefaultPermit: true}}))
			out, _ := inject(t, dp, 0, tc.pkt)
			if tc.permit && out == nil {
				t.Fatalf("expected forward, got drop (%v)", dp.Drops)
			}
			if !tc.permit && out != nil {
				t.Fatal("expected drop, got forward")
			}
		})
	}
}

// TestACLPortRange: a destination-port range matches inside, misses outside.
func TestACLPortRange(t *testing.T) {
	dp := aclRig(t, ingress1([]ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
		Rules: []ACLRuleSpec{{Name: "hi-ports", Proto: protoTCP, DPLo: 8000, DPHi: 8100, MatchDP: true, Disp: ACLDeny}}}}))
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 8050)); out != nil {
		t.Fatal("port 8050 should be in range → deny")
	}
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 8200)); out == nil {
		t.Fatal("port 8200 out of range → permit")
	}
}

// TestACLOrderingFirstMatch: earlier term wins over a later contradicting one.
func TestACLOrderingFirstMatch(t *testing.T) {
	dp := aclRig(t, ingress1([]ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
		dport("permit-22", protoTCP, 22, true),
		anyRule("deny-rest", false),
	}}}))
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 22)); out == nil {
		t.Fatal("dport 22 should hit the first (permit) term")
	}
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 80)); out != nil {
		t.Fatal("dport 80 should fall to the deny-rest term")
	}
}

// TestACLDefaultAndImplicitDeny: a filter with no matching term applies its
// default; with no default, an unmatched chain is implicitly denied.
func TestACLDefaultAndImplicitDeny(t *testing.T) {
	// default-action deny, one permit term
	dp := aclRig(t, ingress1([]ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: false,
		Rules: []ACLRuleSpec{{Name: "ok", Proto: protoUDP, Disp: ACLPermit}}}}))
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoUDP, 1, 2)); out == nil {
		t.Fatal("udp should be permitted by the term")
	}
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 2)); out != nil {
		t.Fatal("tcp should hit default-action deny")
	}

	// no default, no matching term → implicit final deny + counter
	dp2 := aclRig(t, ingress1([]ACLSpec{{Name: "f",
		Rules: []ACLRuleSpec{{Name: "ok", Proto: protoUDP, Disp: ACLPermit}}}}))
	if out, _ := inject(t, dp2, 0, mkL4(aLan, aWan, protoTCP, 1, 2)); out != nil {
		t.Fatal("tcp with no matching term should be implicitly denied")
	}
	if _, denies := dp2.ACLStats(); denies != 1 {
		t.Fatalf("implicit-deny counter = %d, want 1", denies)
	}
	if dp2.Drops[ErrACLDeny] != 1 {
		t.Fatalf("acl-deny drop counter = %d", dp2.Drops[ErrACLDeny])
	}
}

// TestACLMultiFilterFallthrough: a filter with no default and no match falls
// through to the next attached filter.
func TestACLMultiFilterFallthrough(t *testing.T) {
	dp := aclRig(t, ACLConfig{MaxIf: 1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"first", "second"}}},
		Filters: []ACLSpec{
			// first: only concerns UDP; TCP falls through (no default)
			{Name: "first", Rules: []ACLRuleSpec{{Name: "udp-ok", Proto: protoUDP, Disp: ACLPermit}}},
			// second: permit TCP 80, default deny
			{Name: "second", HasDefault: true, DefaultPermit: false,
				Rules: []ACLRuleSpec{dport("web", protoTCP, 80, true)}},
		}})
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 80)); out == nil {
		t.Fatal("tcp/80 should fall through first → permitted by second")
	}
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 81)); out != nil {
		t.Fatal("tcp/81 should fall through first → second's default deny")
	}
}

// TestACLEgress: an egress filter on the outbound interface (if1) drops matched
// traffic; ingress on if0 is untouched.
func TestACLEgress(t *testing.T) {
	dp := aclRig(t, ACLConfig{MaxIf: 2, HasOut: true,
		Attach: map[uint16]ACLAttach{1: {Egress: []string{"eout"}}},
		Filters: []ACLSpec{{Name: "eout", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{dport("block-telnet", protoTCP, 23, false)}}}})
	// telnet out → dropped at egress (routed to if1)
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 23)); out != nil {
		t.Fatal("telnet should be denied on egress")
	}
	// http out → permitted
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 80)); out == nil {
		t.Fatalf("http should egress fine (%v)", dp.Drops)
	}
}

// TestACLDisabledFastPath: with no ACL config, nodes pass everything and the
// state pointer stays nil.
func TestACLDisabledFastPath(t *testing.T) {
	dp := aclRig(t, ACLConfig{}) // empty → acl == nil
	if dp.acl != nil {
		t.Fatal("empty ACL config produced state")
	}
	if out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 22)); out == nil {
		t.Fatalf("packet dropped with no ACL configured: %v", dp.Drops)
	}
}

// TestACLMatchAllocFree asserts the matcher itself allocates nothing.
func TestACLMatchAllocFree(t *testing.T) {
	dp := aclRig(t, ingress1([]ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
		{Name: "a", SrcNet: 0x0a000000, SrcMask: m32(24), Proto: protoTCP, DPLo: 22, DPHi: 22, MatchDP: true, Disp: ACLPermit},
		anyRule("deny", false),
	}}}))
	chain := dp.acl.ingress[0]
	pkt := mkL4(aLan, aWan, protoTCP, 1, 80)
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	m.L3Off = EthHeaderLen
	data := dp.Pool.Bytes(id, m)
	if n := testing.AllocsPerRun(1000, func() { dp.aclPass(chain, m, data) }); n != 0 {
		t.Fatalf("aclPass allocates %v/op, want 0", n)
	}
}

// TestACLCount: a `count` action bumps a named counter on every match,
// independent of the term's permit/deny disposition (docs/DESIGN-ACL-ACTIONS.md).
func TestACLCount(t *testing.T) {
	dp := aclRig(t, ingress1([]ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
		Rules: []ACLRuleSpec{{Name: "web", Proto: protoTCP, DPLo: 80, DPHi: 80, MatchDP: true,
			Disp: ACLPermit, Counters: []string{"web-hits"}}}}}))
	inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 80)) // match → count + permit
	inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 80)) // match → count
	inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 22)) // no match → no count

	counters, _ := dp.ACLNamedCounters()
	var web *ACLCounterStat
	for i := range counters {
		if counters[i].Name == "web-hits" {
			web = &counters[i]
		}
	}
	if web == nil || web.Hits != 2 {
		t.Fatalf("web-hits counter = %v, want 2 hits", web)
	}
}

// TestACLReject: an ingress `reject` drops the packet AND sends an ICMP
// admin-prohibited (type 3, code 13) back to the sender, sourced from the
// interface address — rate-limited to one per second.
func TestACLReject(t *testing.T) {
	dp := aclRig(t, ingress1([]ACLSpec{{Name: "block", HasDefault: true, DefaultPermit: true,
		Rules: []ACLRuleSpec{{Name: "no-telnet", Proto: protoTCP, DPLo: 23, DPHi: 23, MatchDP: true,
			Disp: ACLReject}}}}))
	dp.SetInterfaceAddr(0, 0x0a000001) // 10.0.0.1 on the ingress if, to source the error

	out, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 23))
	if out == nil {
		t.Fatal("reject should emit an ICMP unreachable")
	}
	ip := out[EthHeaderLen:]
	if ip[9] != protoICMP {
		t.Fatalf("reject reply proto = %d, want ICMP", ip[9])
	}
	if beU32(ip[12:16]) != 0x0a000001 || beU32(ip[16:20]) != aLan {
		t.Fatalf("reject reply IPs = %08x->%08x, want 0a000001->%08x", beU32(ip[12:16]), beU32(ip[16:20]), aLan)
	}
	icmp := ip[IPv4HeaderLen:]
	if icmp[0] != 3 || icmp[1] != 13 {
		t.Fatalf("ICMP type/code = %d/%d, want 3/13 (admin prohibited)", icmp[0], icmp[1])
	}
	// the payload quotes the offending packet's IP header
	if beU32(icmp[8+12:8+16]) != aLan {
		t.Fatal("ICMP payload should quote the original IP header")
	}

	// a second reject within a second is rate-limited: dropped, no new ICMP
	out2, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, 23))
	if out2 != nil {
		t.Fatal("second reject within 1s should be rate-limited (no ICMP)")
	}
	if _, rejects := dp.ACLNamedCounters(); rejects != 1 {
		t.Fatalf("rejects sent = %d, want 1 (rate-limited)", rejects)
	}
}

func beU32(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// mkV4TCPFull builds a non-fragmented IPv4 TCP packet with a full 20-byte TCP
// header, so the flags byte (transport offset 13) is present.
func mkV4TCPFull(src, dst uint32, sport, dport uint16, flags uint8) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+20)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+20))
	h[8], h[9] = 64, protoTCP
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	l4 := p[EthHeaderLen+IPv4HeaderLen:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	l4[12] = 0x50 // data offset = 5 (20 bytes)
	l4[13] = flags
	return p
}

// mkV4TCPTinyFirstFrag builds the RFC 1858 evasion first fragment: a fragmented
// (MF set, offset 0) IPv4 TCP packet carrying only 8 bytes of TCP (both ports +
// sequence) — NOT the flags byte at offset 13.
func mkV4TCPTinyFirstFrag(src, dst uint32, sport, dport uint16) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+8)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+8))
	binary.BigEndian.PutUint16(h[6:8], 0x2000) // More-Fragments set, offset 0
	h[8], h[9] = 64, protoTCP
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	l4 := p[EthHeaderLen+IPv4HeaderLen:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	return p
}

// aclDenySynByFlags: ingress filter denying TCP/22 with the SYN flag set,
// default permit — the classic stateless "block inbound connects" rule.
func aclDenySynByFlags() ACLConfig {
	return ACLConfig{MaxIf: 1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "no-syn", Family: 4, Proto: protoTCP,
				DPLo: 22, DPHi: 22, MatchDP: true,
				MatchFlags: true, TCPFlagsMask: 0x02, TCPFlagsVal: 0x02, Disp: ACLDeny}}}}}
}

// TestACLTinyFragmentSynEvasionFailsClosed: RFC 1858 — a tcp-flags deny term must
// not be evadable by fragmenting the TCP header so the flags land in a later
// fragment. A whole SYN is denied; a non-SYN passes; and the tiny FIRST fragment
// (no flags byte) must now FAIL CLOSED (dropped, tiny-fragment) rather than be
// forwarded to reassemble the blocked SYN at the host.
func TestACLTinyFragmentSynEvasionFailsClosed(t *testing.T) {
	dp := aclRig(t, aclDenySynByFlags())
	const s, d = 0x0a000005, 0xcb007109

	if out, _ := inject(t, dp, 0, mkV4TCPFull(s, d, 1234, 22, 0x02)); out != nil {
		t.Fatal("a whole SYN to :22 must be denied by the tcp-flags term")
	}
	if out, _ := inject(t, dp, 0, mkV4TCPFull(s, d, 1234, 22, 0x10)); out == nil {
		t.Fatal("a non-SYN (ACK) to :22 must be permitted (flags visible, not SYN)")
	}
	before := dp.Drops[ErrTinyFragment]
	if out, _ := inject(t, dp, 0, mkV4TCPTinyFirstFrag(s, d, 1234, 22)); out != nil {
		t.Fatal("the tiny-fragment SYN must FAIL CLOSED (RFC 1858), not be forwarded")
	}
	if dp.Drops[ErrTinyFragment] != before+1 {
		t.Fatalf("tiny-fragment drop not counted under tiny-fragment (%d -> %d)", before, dp.Drops[ErrTinyFragment])
	}
	// a fragmented TCP first fragment that IS long enough to hold the flags is
	// classified normally (control: not over-dropped).
	full := mkV4TCPFull(s, d, 1234, 80, 0x10) // ACK to :80, then mark it MF-fragmented
	binary.BigEndian.PutUint16(full[EthHeaderLen+6:EthHeaderLen+8], 0x2000)
	binary.BigEndian.PutUint16(full[EthHeaderLen+10:EthHeaderLen+12], 0) // clear csum (not validated at ACL)
	h := full[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	if out, _ := inject(t, dp, 0, full); out == nil {
		t.Fatal("a first fragment long enough to hold the flags must classify normally (permit), not be dropped")
	}
}

// A filter with stateless terms only, on an interface nothing tracks, ends at
// the verdict of its terms. Nothing that comes after it for other packets is
// for this one, and what the operator can see is the same with a mark waiting
// somewhere in the pool, which sends it the long way.
func TestStatelessFilterIsTheSameWhileAPacketWaits(t *testing.T) {
	filters := []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{dport("web", protoTCP, 80, true), dport("ssh", protoTCP, 22, false)}},
		{Name: "g", Rules: []ACLRuleSpec{dport("dns", protoTCP, 53, true)}},
		{Name: "h", HasDefault: true, DefaultPermit: true}}
	var got [2]string
	for i, longWay := range []bool{false, true} {
		dp := aclRig(t, ACLConfig{MaxIf: 1, HasIn: true, HasOut: true, Filters: filters, Attach: map[uint16]ACLAttach{
			0: {Ingress: []string{"f", "g"}}, 1: {Egress: []string{"h"}}}})
		h := NewFlowTable(64, 1_000_000)
		dp.InitFlowsFromHandle(h)
		if longWay {
			dp.Pool.setWaits(BufferID(dp.Pool.Cap()-1), waitsV4) // not a buffer these packets get
		}
		verdicts := ""
		for _, port := range []uint16{80, 22, 53, 443} {
			o, _ := inject(t, dp, 0, mkL4(aLan, aWan, protoTCP, 1, port))
			verdicts += fmt.Sprint(o != nil, " ")
		}
		stats, denies := dp.ACLStats()
		sort.Slice(stats, func(a, b int) bool { return stats[a].Filter+stats[a].Term < stats[b].Filter+stats[b].Term })
		got[i] = fmt.Sprint(verdicts, stats, denies, dp.Drops, h.Stats().Active, dp.TxPackets)
	}
	if got[0] != got[1] {
		t.Fatalf("the two ways differ:\n%s\n%s", got[0], got[1])
	}
	if want := "true false true false "; got[0][:len(want)] != want {
		t.Fatalf("verdicts and counters: %s", got[0])
	}
}
