package dataplane

// Differential correctness for the tuple-space-search classifier (classifier.go):
// on large filters (> tssThreshold terms, so the classifier is built) the TSS
// verdict must EQUAL the trusted linear-scan verdict for every packet — exact
// ordered first-match, default-action, and chain-fallthrough semantics. The test
// evaluates each packet twice through the same aclEval, toggling ca.tss, and
// requires the two agree. Rulesets and packets are randomized over many seeds and
// include a crafted matching packet per rule (to hit every term index, exercising
// first-match shadowing and per-key collision lists).

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"
)

// padTo lengthens a packet (zero fill) so TCP-flag / ICMP bytes fall inside it.
func padTo(pkt []byte, n int) []byte {
	for len(pkt) < n {
		pkt = append(pkt, 0)
	}
	return pkt
}

// randFlags builds a random (mask,val) TCP-flags constraint.
func randFlags(r *rand.Rand) (mask, val uint8) {
	bits := []uint8{0x01, 0x02, 0x04, 0x08, 0x10}
	for i := 0; i <= r.Intn(2); i++ {
		b := bits[r.Intn(len(bits))]
		mask |= b
		if r.Intn(2) == 0 {
			val |= b
		}
	}
	return mask, val & mask
}

// mutateV4/mutateV6 randomize the DDoS-relevant header bytes so re-checks vary
// (both engines read the same bytes, so the differential holds regardless).
func mutateV4(pkt []byte, r *rand.Rand) {
	l3 := EthHeaderLen
	binary.BigEndian.PutUint16(pkt[l3+2:], uint16(r.Intn(1600))) // IP total length field
	if r.Intn(3) == 0 {
		binary.BigEndian.PutUint16(pkt[l3+6:], uint16(r.Intn(0x4000))) // fragment field
	}
	ihl := int(pkt[l3]&0x0f) * 4
	l4 := l3 + ihl
	switch pkt[l3+9] {
	case protoTCP:
		if len(pkt) >= l4+14 {
			pkt[l4+13] = byte(r.Intn(256))
		}
	case protoICMP:
		if len(pkt) >= l4+2 {
			pkt[l4], pkt[l4+1] = byte(r.Intn(256)), byte(r.Intn(256))
		}
	}
}

func mutateV6(pkt []byte, r *rand.Rand) {
	l3 := EthHeaderLen
	binary.BigEndian.PutUint16(pkt[l3+4:], uint16(r.Intn(1600))) // payload length field
	l4 := l3 + IPv6HeaderLen
	switch pkt[l3+6] {
	case protoTCP:
		if len(pkt) >= l4+14 {
			pkt[l4+13] = byte(r.Intn(256))
		}
	case protoICMPv6:
		if len(pkt) >= l4+2 {
			pkt[l4], pkt[l4+1] = byte(r.Intn(256)), byte(r.Intn(256))
		}
	}
}

func mask128(plen int) (m IP6) {
	for i := 0; i < 16 && plen > 0; i++ {
		if plen >= 8 {
			m[i] = 0xff
			plen -= 8
		} else {
			m[i] = byte(0xff << (8 - plen))
			plen = 0
		}
	}
	return
}

func randV6(r *rand.Rand) (a IP6) {
	for i := range a {
		a[i] = byte(r.Intn(256))
	}
	return
}

func hostIn6(net, mask IP6, r *rand.Rand) (a IP6) {
	for i := range a {
		a[i] = net[i] | (byte(r.Intn(256)) &^ mask[i])
	}
	return
}

// genRuleset builds a random large ACL: varied families, address prefix lengths,
// protocols, and port ranges — so several distinct mask shapes and per-key
// collisions arise, with random permit/deny/reject dispositions.
func genRuleset(r *rand.Rand, n int) []ACLRuleSpec {
	protos := []uint16{aclAnyProto, protoTCP, protoUDP, 47, protoICMP, protoICMPv6}
	disps := []uint8{ACLPermit, ACLDeny, ACLReject}
	v4pl := []int{8, 16, 24, 32}
	v6pl := []int{32, 48, 64, 128}
	rules := make([]ACLRuleSpec, n)
	for i := range rules {
		s := ACLRuleSpec{Name: fmt.Sprintf("t%d", i), Proto: protos[r.Intn(len(protos))], Disp: disps[r.Intn(3)]}
		switch r.Intn(3) {
		case 0: // v4
			s.Family = aclFamV4
			if r.Intn(2) == 0 {
				s.SrcMask = m32(v4pl[r.Intn(4)])
				s.SrcNet = r.Uint32() & s.SrcMask
			}
			if r.Intn(2) == 0 {
				s.DstMask = m32(v4pl[r.Intn(4)])
				s.DstNet = r.Uint32() & s.DstMask
			}
			if s.SrcMask == 0 && s.DstMask == 0 { // ensure a v4 address exists
				s.SrcMask = m32(24)
				s.SrcNet = r.Uint32() & s.SrcMask
			}
		case 1: // v6
			s.Family = aclFamV6
			if r.Intn(2) == 0 {
				s.SrcMask6 = mask128(v6pl[r.Intn(4)])
				s.Src6 = ip6And(randV6(r), s.SrcMask6)
			}
			if r.Intn(2) == 0 {
				s.DstMask6 = mask128(v6pl[r.Intn(4)])
				s.Dst6 = ip6And(randV6(r), s.DstMask6)
			}
			if s.SrcMask6 == (IP6{}) && s.DstMask6 == (IP6{}) {
				s.SrcMask6 = mask128(64)
				s.Src6 = ip6And(randV6(r), s.SrcMask6)
			}
		default: // any (address-less): matches both families
			s.Family = aclFamAny
		}
		// port constraints only for TCP/UDP/any terms (ranges are re-checked on hit)
		if (s.Proto == protoTCP || s.Proto == protoUDP || s.Proto == aclAnyProto) && r.Intn(2) == 0 {
			lo := uint16(r.Intn(65536))
			hi := lo + uint16(r.Intn(1024))
			if r.Intn(2) == 0 {
				s.MatchDP, s.DPLo, s.DPHi = true, lo, hi
			} else {
				s.MatchSP, s.SPLo, s.SPHi = true, lo, hi
			}
		}
		// DDoS match fields (all re-checked on hit)
		if s.Proto == protoTCP && r.Intn(3) == 0 {
			s.TCPFlagsMask, s.TCPFlagsVal = randFlags(r)
			s.MatchFlags = s.TCPFlagsMask != 0
		}
		if r.Intn(4) == 0 {
			lo := uint16(r.Intn(1600))
			s.LenLo, s.LenHi, s.MatchLen = lo, lo+uint16(r.Intn(200)), true
		}
		if r.Intn(5) == 0 {
			s.MatchFrag, s.WantFrag = true, r.Intn(2) == 0
		}
		if s.Proto == protoICMP || s.Proto == protoICMPv6 {
			if r.Intn(2) == 0 {
				s.ICMPType, s.MatchIType = uint8(r.Intn(256)), true
			}
			if r.Intn(2) == 0 {
				s.ICMPCode, s.MatchICode = uint8(r.Intn(256)), true
			}
		}
		rules[i] = s
	}
	return rules
}

// craftMatch builds a packet that satisfies rule s's own criteria (an earlier
// rule may still shadow it — which is exactly the first-match case under test).
func craftMatch(s ACLRuleSpec, r *rand.Rand) (pkt []byte, v6 bool) {
	proto := s.Proto
	if proto == aclAnyProto {
		proto = protoTCP
	}
	sport, dport := uint16(r.Intn(65536)), uint16(r.Intn(65536))
	if s.MatchSP {
		sport = s.SPLo + uint16(r.Intn(int(s.SPHi-s.SPLo)+1))
	}
	if s.MatchDP {
		dport = s.DPLo + uint16(r.Intn(int(s.DPHi-s.DPLo)+1))
	}
	v6 = s.Family == aclFamV6
	if v6 {
		src := hostIn6(ip6And(s.Src6, s.SrcMask6), s.SrcMask6, r)
		dst := hostIn6(ip6And(s.Dst6, s.DstMask6), s.DstMask6, r)
		pkt = padTo(mkV6L4(src, dst, byte(proto), sport, dport), 80)
	} else {
		src := (s.SrcNet & s.SrcMask) | (r.Uint32() &^ s.SrcMask)
		dst := (s.DstNet & s.DstMask) | (r.Uint32() &^ s.DstMask)
		pkt = padTo(mkL4(src, dst, byte(proto), sport, dport), 80)
	}
	// set the DDoS-field header bytes so the crafted packet SATISFIES rule s (an
	// earlier rule may still shadow it — the first-match case under test).
	l3 := EthHeaderLen
	l4 := l3 + IPv6HeaderLen
	if !v6 {
		l4 = l3 + int(pkt[l3]&0x0f)*4
	}
	if s.MatchLen { // put the IP length field inside [lo,hi]
		ln := s.LenLo + uint16(r.Intn(int(s.LenHi-s.LenLo)+1))
		if v6 {
			binary.BigEndian.PutUint16(pkt[l3+4:], ln-IPv6HeaderLen)
		} else {
			binary.BigEndian.PutUint16(pkt[l3+2:], ln)
		}
	}
	if s.MatchFlags && proto == protoTCP {
		pkt[l4+13] = s.TCPFlagsVal | (byte(r.Intn(256)) &^ s.TCPFlagsMask)
	}
	if s.MatchIType && (proto == protoICMP || proto == protoICMPv6) {
		pkt[l4] = s.ICMPType
	}
	if s.MatchICode && (proto == protoICMP || proto == protoICMPv6) {
		pkt[l4+1] = s.ICMPCode
	}
	if s.MatchFrag && !v6 { // v4 fragment bit; v6 fragment needs a frag header (skip)
		if s.WantFrag {
			binary.BigEndian.PutUint16(pkt[l3+6:], 0x2000) // MF set
		} else {
			binary.BigEndian.PutUint16(pkt[l3+6:], 0)
		}
	}
	return pkt, v6
}

// randPkt is a fully random packet (mostly misses; exercises defaults/fallthrough),
// with the DDoS-relevant header bytes randomized so re-checks vary.
func randPkt(r *rand.Rand) (pkt []byte, v6 bool) {
	protos := []byte{protoTCP, protoUDP, 47, protoICMP, protoICMPv6}
	proto := protos[r.Intn(len(protos))]
	sp, dp := uint16(r.Intn(65536)), uint16(r.Intn(65536))
	if r.Intn(2) == 0 {
		pkt = padTo(mkV6L4(randV6(r), randV6(r), proto, sp, dp), 80)
		mutateV6(pkt, r)
		return pkt, true
	}
	pkt = padTo(mkL4(r.Uint32(), r.Uint32(), proto, sp, dp), 80)
	mutateV4(pkt, r)
	return pkt, false
}

// BenchmarkACLScaling contrasts the linear scan and the TSS classifier at growing
// rule counts on a worst-case full-scan miss (aclBenchDP: N deny /24 terms sharing
// one mask shape — the DDoS case). Linear is O(N); TSS is one probe regardless of N.
func BenchmarkACLScaling(b *testing.B) {
	for _, n := range []int{100, 1000, 5000} {
		dp, chain, m, data := aclBenchDP(n)
		ca := dp.acl.byName["f"]
		full := ca.tss
		b.Run(fmt.Sprintf("linear-%d", n), func(b *testing.B) {
			ca.tss = nil
			for i := 0; i < b.N; i++ {
				_ = dp.aclEval(chain, nil, m, data, aclIngress)
			}
			ca.tss = full
		})
		b.Run(fmt.Sprintf("tss-%d", n), func(b *testing.B) {
			if full == nil {
				b.Skipf("no classifier at %d rules", n)
			}
			ca.tss = full
			for i := 0; i < b.N; i++ {
				_ = dp.aclEval(chain, nil, m, data, aclIngress)
			}
		})
	}
}

// TestACLDDoSFieldSemantics checks each new DDoS match field matches what it
// should — through BOTH the TSS classifier and the linear scan. The filter has one
// real term + 55 non-matching dummies (so the classifier is built), default permit.
func TestACLDDoSFieldSemantics(t *testing.T) {
	build := func(real ACLRuleSpec) (*Dataplane, []*compiledACL, *compiledACL) {
		rules := []ACLRuleSpec{real}
		for i := 0; i < 55; i++ { // dummies: 240.0.0.0/8 never matches the 10.x test packets
			rules = append(rules, ACLRuleSpec{Name: fmt.Sprintf("d%d", i), Family: aclFamV4,
				SrcNet: 0xf0000000, SrcMask: 0xff000000, Proto: aclAnyProto, Disp: ACLDeny})
		}
		dp := NewForwarder(Config{Routes: -1, Outputs: 2,
			IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}}})
		dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
			Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
			Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: true, DefaultPermit: true}}})
		ca := dp.acl.byName["f"]
		if ca.tss == nil {
			t.Fatal("classifier not built")
		}
		return dp, dp.acl.ingress[0], ca
	}
	l4v4 := EthHeaderLen + 20
	mk := func(proto byte, mut func(pkt []byte)) []byte {
		pkt := padTo(mkL4(0x0a000005, 0x0a000009, proto, 1234, 80), 80)
		mut(pkt)
		return pkt
	}
	setFlags := func(f byte) func([]byte) { return func(p []byte) { p[l4v4+13] = f } }
	setLen := func(n uint16) func([]byte) {
		return func(p []byte) { binary.BigEndian.PutUint16(p[EthHeaderLen+2:], n) }
	}
	setFrag := func(f uint16) func([]byte) {
		return func(p []byte) { binary.BigEndian.PutUint16(p[EthHeaderLen+6:], f) }
	}
	setICMP := func(ty, co byte) func([]byte) { return func(p []byte) { p[l4v4], p[l4v4+1] = ty, co } }

	cases := []struct {
		name      string
		real      ACLRuleSpec
		hit, miss []byte
	}{
		{"tcp-syn", ACLRuleSpec{Name: "syn", Family: aclFamV4, Proto: protoTCP, MatchFlags: true, TCPFlagsMask: 0x02, TCPFlagsVal: 0x02, Disp: ACLDeny},
			mk(protoTCP, setFlags(0x02)), mk(protoTCP, setFlags(0x10))}, // SYN vs ACK
		{"syn-not-ack", ACLRuleSpec{Name: "s!a", Family: aclFamV4, Proto: protoTCP, MatchFlags: true, TCPFlagsMask: 0x12, TCPFlagsVal: 0x02, Disp: ACLDeny},
			mk(protoTCP, setFlags(0x02)), mk(protoTCP, setFlags(0x12))}, // SYN vs SYN+ACK
		{"pkt-len", ACLRuleSpec{Name: "len", Family: aclFamV4, Proto: aclAnyProto, MatchLen: true, LenLo: 100, LenHi: 200, Disp: ACLDeny},
			mk(protoUDP, setLen(150)), mk(protoUDP, setLen(50))},
		{"fragment", ACLRuleSpec{Name: "frag", Family: aclFamV4, Proto: aclAnyProto, MatchFrag: true, WantFrag: true, Disp: ACLDeny},
			mk(protoUDP, setFrag(0x2000)), mk(protoUDP, setFrag(0))}, // MF set vs none
		{"icmp-type-code", ACLRuleSpec{Name: "icmp", Family: aclFamV4, Proto: protoICMP, MatchIType: true, ICMPType: 3, MatchICode: true, ICMPCode: 13, Disp: ACLDeny},
			mk(protoICMP, setICMP(3, 13)), mk(protoICMP, setICMP(8, 0))},
	}

	for _, c := range cases {
		dp, chain, ca := build(c.real)
		id, _ := dp.Pool.Alloc()
		eval := func(pkt []byte, useTSS bool) aclVerdict {
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			m := dp.Pool.Meta(id)
			m.Reset(Headroom, uint16(len(pkt)), 0)
			m.L3Off = EthHeaderLen
			save := ca.tss
			if !useTSS {
				ca.tss = nil
			}
			v := dp.aclEval(chain, nil, m, dp.Pool.Bytes(id, m), aclIngress)
			ca.tss = save
			return v
		}
		for _, useTSS := range []bool{true, false} {
			if got := eval(c.hit, useTSS); got != aclDrop {
				t.Errorf("%s (tss=%v): matching packet got %d, want deny", c.name, useTSS, got)
			}
			if got := eval(c.miss, useTSS); got != aclContinue {
				t.Errorf("%s (tss=%v): non-matching packet got %d, want permit(default)", c.name, useTSS, got)
			}
		}
	}
}

func TestClassifierDifferential(t *testing.T) {
	for _, def := range []struct {
		hasDefault, permit bool
		name               string
	}{{true, true, "default-permit"}, {true, false, "default-deny"}, {false, false, "no-default"}} {
		for seed := int64(1); seed <= 6; seed++ {
			r := rand.New(rand.NewSource(seed))
			rules := genRuleset(r, 400) // > tssThreshold, so the classifier is built
			dp := NewForwarder(Config{Routes: -1, Outputs: 2,
				IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}},
				IPv6Features: []Feature{{Name: "acl6-input", Fn: AclInput6Fn}}})
			dp.SetACL(ACLConfig{MaxIf: 1, HasIn: true,
				Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
				Filters: []ACLSpec{{Name: "f", Rules: rules, HasDefault: def.hasDefault, DefaultPermit: def.permit}}})
			ca := dp.acl.byName["f"]
			if ca.tss == nil {
				t.Fatalf("%s seed %d: classifier not built (%d rules)", def.name, seed, len(rules))
			}
			chain := dp.acl.ingress[0]
			id, _ := dp.Pool.Alloc()

			eval := func(pkt []byte, v6, useTSS bool) aclVerdict {
				copy(dp.Pool.Data(id)[Headroom:], pkt)
				m := dp.Pool.Meta(id)
				m.Reset(Headroom, uint16(len(pkt)), 0)
				m.L3Off = EthHeaderLen
				data := dp.Pool.Bytes(id, m)
				save := ca.tss
				if !useTSS {
					ca.tss = nil
				}
				var v aclVerdict
				if v6 {
					v = dp.aclEval6(chain, nil, m, data, aclIngress)
				} else {
					v = dp.aclEval(chain, nil, m, data, aclIngress)
				}
				ca.tss = save
				return v
			}

			check := func(pkt []byte, v6 bool, what string) {
				gotTSS := eval(pkt, v6, true)
				gotLin := eval(pkt, v6, false)
				if gotTSS != gotLin {
					t.Fatalf("%s seed %d %s: TSS=%d linear=%d (v6=%v)", def.name, seed, what, gotTSS, gotLin, v6)
				}
			}

			for i := range rules { // a crafted hit per rule (first-match shadowing)
				pkt, v6 := craftMatch(rules[i], r)
				check(pkt, v6, fmt.Sprintf("craft-rule-%d", i))
			}
			for k := 0; k < 2000; k++ { // random packets (misses, defaults, fallthrough)
				pkt, v6 := randPkt(r)
				check(pkt, v6, fmt.Sprintf("rand-%d", k))
			}
		}
	}
}
