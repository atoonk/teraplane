package dataplane

import "testing"

// aclBenchDP builds a forwarder with an ingress ACL of nterms deny terms
// (default-action permit) and a packet that misses every one — the worst case,
// a full linear scan of the chain before the default.
func aclBenchDP(nterms int) (*Dataplane, []*compiledACL, *PacketBuffer, []byte) {
	rules := make([]ACLRuleSpec, nterms)
	for i := range rules {
		rules[i] = ACLRuleSpec{Name: "t", SrcNet: uint32(0x01000000 + (i << 8)),
			SrcMask: 0xffffff00, Proto: aclAnyProto, Disp: ACLDeny}
	}
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: true}},
		MaxIf:   1, HasIn: true,
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}}})
	chain := dp.acl.ingress[0]
	pkt := mkL4(0x0a000005, 0xcb007109, protoTCP, 1234, 443) // misses every 1.x/24 deny
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	m.L3Off = EthHeaderLen
	return dp, chain, m, dp.Pool.Bytes(id, m)
}

// BenchmarkACLMatch measures the per-packet cost of scanning a 16-term filter.
func BenchmarkACLMatch(b *testing.B) {
	dp, chain, m, data := aclBenchDP(16)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = dp.aclPass(chain, m, data)
	}
}

// policerBenchDP builds a forwarder with a single permit-all ingress term,
// optionally metered through N policer caps at a rate high enough that every
// packet conforms — so the benchmark measures the token-bucket CHARGE cost, not
// the drop path. caps: 0 = no policer (baseline), 1 = one bit-rate cap, 2 = a
// bit-rate + a packet-rate cap.
func policerBenchDP(caps int) (*Dataplane, []*compiledACL, *PacketBuffer, []byte) {
	var policers []ACLPolicerSpec
	var names []string
	if caps >= 1 {
		policers = append(policers, ACLPolicerSpec{Name: "bw", Rate: 1e12, Burst: 1e9})
		names = append(names, "bw")
	}
	if caps >= 2 {
		policers = append(policers, ACLPolicerSpec{Name: "pps", Rate: 1e9, Burst: 1e6, PerPacket: true})
		names = append(names, "pps")
	}
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
	dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
		Attach:   map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		Policers: policers,
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "p", Proto: aclAnyProto, Disp: ACLPermit, Policers: names}}}}})
	chain := dp.acl.ingress[0]
	pkt := padTo(mkL4(0x0a000005, 0xcb007109, protoUDP, 1234, 443), 100)
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, 100, 0)
	m.L3Off = EthHeaderLen
	return dp, chain, m, dp.Pool.Bytes(id, m)
}

// BenchmarkPolicerOverhead: the per-packet cost of the ACL node with 0, 1, or 2
// policer caps — the delta over caps=0 is the token-bucket charge cost.
func BenchmarkPolicerOverhead(b *testing.B) {
	for _, caps := range []int{0, 1, 2} {
		dp, chain, m, data := policerBenchDP(caps)
		dp.stampPolicerClock(dp.acl) // stamp once; the loop reuses the cached clock
		b.Run([]string{"no-policer", "1cap", "2cap"}[caps], func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = dp.aclEval(chain, nil, m, data, aclIngress)
			}
		})
	}
}
