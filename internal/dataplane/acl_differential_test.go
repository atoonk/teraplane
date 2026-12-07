package dataplane

// A differential test of the ACL classifier: random IPv4 rule sets and random packets, three
// evaluators that must agree on every packet:
//   1. the product path as SetACL compiled it (tuple-space search above
//      tssThreshold terms, the linear walk below),
//   2. the same compiled filter with the TSS backend removed (linear walk),
//   3. an independent first-match oracle written here from ACLRuleSpec and the
//      raw packet bytes, sharing no code with acl.go.
//
// Run: go test ./internal/dataplane -run TestACLDifferential -v
// Positive control: ACL_DIFF_MUTATE=1 makes the oracle wrong on purpose (a port
// range upper bound off by one) and the test must then FAIL.

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"testing"
)

type lpPkt struct {
	src, dst         uint32
	proto            uint8
	ipLen            uint16
	isFrag, offZero  bool
	offOne           bool // IPv6 only: fragment offset 1
	hasL4            bool
	sport, dport     uint16
	hasTCP           bool
	tcpFlags         uint8
	hasICMP          bool
	icmpType, icmpCd uint8
	tiny             bool
}

// lpParse reads the packet the way RFC 791 says, not the way acl.go does.
func lpParse(frame []byte) lpPkt {
	ip := frame[14:]
	var p lpPkt
	ihl := int(ip[0]&0x0f) * 4
	p.ipLen = binary.BigEndian.Uint16(ip[2:])
	ff := binary.BigEndian.Uint16(ip[6:])
	mf := ff&0x2000 != 0
	off := ff & 0x1fff
	p.isFrag = mf || off != 0
	p.offZero = off == 0
	p.proto = ip[9]
	p.src = binary.BigEndian.Uint32(ip[12:])
	p.dst = binary.BigEndian.Uint32(ip[16:])
	l4 := ip[ihl:]
	if p.offZero {
		switch p.proto {
		case 6, 17:
			if len(l4) >= 4 {
				p.hasL4 = true
				p.sport = binary.BigEndian.Uint16(l4[0:])
				p.dport = binary.BigEndian.Uint16(l4[2:])
			}
			if p.proto == 6 && len(l4) >= 14 {
				p.hasTCP, p.tcpFlags = true, l4[13]
			}
		case 1:
			if len(l4) >= 2 {
				p.hasICMP, p.icmpType, p.icmpCd = true, l4[0], l4[1]
			}
		}
	}
	p.tiny = p.proto == 6 && (p.offZero && p.isFrag && !p.hasTCP || off == 1)
	return p
}

func lpInList(l []ACLPortRange, v uint16) bool {
	for _, r := range l {
		if v >= r.Lo && v <= r.Hi {
			return true
		}
	}
	return false
}

// lpOracle is the plain first-match evaluator.
func lpOracle(f ACLSpec, p lpPkt, mutate bool) aclVerdict {
	if p.tiny {
		return aclDropMalformed
	}
	for i := range f.Rules {
		r := &f.Rules[i]
		if r.Family == 6 {
			continue // a v6-only term never matches an IPv4 packet
		}
		if p.src&r.SrcMask != r.SrcNet || p.dst&r.DstMask != r.DstNet {
			continue
		}
		if r.Proto != aclAnyProto && r.Proto != uint16(p.proto) {
			continue
		}
		if r.MatchSP {
			if !p.hasL4 || p.sport < r.SPLo || p.sport > r.SPHi {
				continue
			}
		}
		if r.MatchDP {
			hi := r.DPHi
			if mutate && hi < 65535 {
				hi++
			}
			if !p.hasL4 || p.dport < r.DPLo || p.dport > hi {
				continue
			}
		}
		if r.SrcPortList != nil && (!p.hasL4 || !lpInList(r.SrcPortList, p.sport)) {
			continue
		}
		if r.DstPortList != nil && (!p.hasL4 || !lpInList(r.DstPortList, p.dport)) {
			continue
		}
		if r.MatchFlags && (!p.hasTCP || p.tcpFlags&r.TCPFlagsMask != r.TCPFlagsVal) {
			continue
		}
		if r.MatchLen && (p.ipLen < r.LenLo || p.ipLen > r.LenHi) {
			continue
		}
		if r.MatchFrag && p.isFrag != r.WantFrag {
			continue
		}
		if r.MatchIType && (!p.hasICMP || p.icmpType != r.ICMPType) {
			continue
		}
		if r.MatchICode && (!p.hasICMP || p.icmpCd != r.ICMPCode) {
			continue
		}
		return aclVerdict(r.Disp)
	}
	if f.HasDefault && f.DefaultPermit {
		return aclContinue
	}
	return aclDrop
}

var (
	lpNets   = []uint32{0x0a000000, 0x0a010000, 0x0a010200, 0xc0a80000, 0xc6336400, 0xcb007100, 0x64400000, 0xac100000}
	lpPorts  = []uint16{0, 1, 22, 53, 80, 443, 1023, 1024, 8080, 32768, 65000, 65534, 65535}
	lpProtos = []uint8{6, 17, 1, 47, 50, 2}
	lpLens   = []int{0, 8, 16, 21, 22, 23, 24, 25, 32}
)

func lpAddr(rng *rand.Rand) uint32 {
	a := lpNets[rng.Intn(len(lpNets))]
	switch rng.Intn(4) {
	case 0:
		return a | uint32(rng.Intn(256))
	case 1:
		return a | uint32(rng.Intn(65536))
	case 2:
		return a ^ (1 << uint(rng.Intn(32))) // one bit off a rule prefix
	}
	return rng.Uint32()
}

func lpPort(rng *rand.Rand) uint16 {
	if rng.Intn(5) == 0 {
		return uint16(rng.Intn(65536))
	}
	p := lpPorts[rng.Intn(len(lpPorts))]
	switch rng.Intn(6) {
	case 0:
		p++
	case 1:
		p--
	}
	return p
}

func lpRange(rng *rand.Rand) (uint16, uint16) {
	a, b := lpPort(rng), lpPort(rng)
	switch rng.Intn(3) {
	case 0:
		return a, a
	}
	if a > b {
		a, b = b, a
	}
	return a, b
}

func lpRule(rng *rand.Rand, i int) ACLRuleSpec {
	r := ACLRuleSpec{Name: fmt.Sprintf("t%d", i), Proto: aclAnyProto}
	if rng.Intn(3) != 0 {
		l := lpLens[rng.Intn(len(lpLens))]
		r.SrcMask = m32(l)
		r.SrcNet = lpAddr(rng) & r.SrcMask
	}
	if rng.Intn(3) != 0 {
		l := lpLens[rng.Intn(len(lpLens))]
		r.DstMask = m32(l)
		r.DstNet = lpAddr(rng) & r.DstMask
	}
	if r.SrcMask != 0 || r.DstMask != 0 {
		r.Family = 4
	}
	if rng.Intn(4) != 0 {
		r.Proto = uint16(lpProtos[rng.Intn(len(lpProtos))])
	}
	if rng.Intn(3) == 0 {
		if rng.Intn(4) == 0 {
			n := 1 + rng.Intn(4)
			for k := 0; k < n; k++ {
				lo, hi := lpRange(rng)
				r.SrcPortList = append(r.SrcPortList, ACLPortRange{Lo: lo, Hi: hi})
			}
		} else {
			r.SPLo, r.SPHi = lpRange(rng)
			r.MatchSP = true
		}
	}
	if rng.Intn(2) == 0 {
		if rng.Intn(4) == 0 {
			n := 1 + rng.Intn(4)
			for k := 0; k < n; k++ {
				lo, hi := lpRange(rng)
				r.DstPortList = append(r.DstPortList, ACLPortRange{Lo: lo, Hi: hi})
			}
		} else {
			r.DPLo, r.DPHi = lpRange(rng)
			r.MatchDP = true
		}
	}
	if rng.Intn(8) == 0 {
		r.MatchFlags = true
		r.TCPFlagsMask = []uint8{0x02, 0x12, 0x17, 0x3f, 0x04}[rng.Intn(5)]
		r.TCPFlagsVal = uint8(rng.Intn(64)) & r.TCPFlagsMask
	}
	if rng.Intn(10) == 0 {
		r.MatchLen = true
		a, b := uint16(20+rng.Intn(120)), uint16(20+rng.Intn(120))
		if a > b {
			a, b = b, a
		}
		r.LenLo, r.LenHi = a, b
	}
	if rng.Intn(8) == 0 {
		r.MatchFrag, r.WantFrag = true, rng.Intn(2) == 0
	}
	if rng.Intn(12) == 0 {
		r.MatchIType, r.ICMPType = true, []uint8{0, 3, 8, 11}[rng.Intn(4)]
		if rng.Intn(2) == 0 {
			r.MatchICode, r.ICMPCode = true, uint8(rng.Intn(5))
		}
	}
	r.Disp = []uint8{ACLPermit, ACLDeny, ACLReject}[rng.Intn(3)]
	return r
}

func lpFrame(rng *rand.Rand) []byte {
	ihl := 20
	if rng.Intn(10) == 0 {
		ihl = 24
	}
	proto := lpProtos[rng.Intn(len(lpProtos))]
	var l4len int
	switch rng.Intn(8) {
	case 0:
		l4len = rng.Intn(14) // truncated transport header
	default:
		l4len = 20 + rng.Intn(60)
	}
	f := make([]byte, 14+ihl+l4len)
	copy(f[0:6], []byte{2, 2, 2, 2, 2, 5})
	copy(f[6:12], []byte{2, 2, 2, 2, 2, 1})
	f[12], f[13] = 0x08, 0x00
	ip := f[14:]
	ip[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(ip[2:], uint16(ihl+l4len))
	var ff uint16
	switch rng.Intn(8) {
	case 0:
		ff = 0x2000 // first fragment
	case 1:
		ff = uint16(1 + rng.Intn(100)) // non-first, last
	case 2:
		ff = 0x2000 | uint16(1+rng.Intn(100)) // middle
	case 3:
		ff = 0x4000 // DF
	}
	binary.BigEndian.PutUint16(ip[6:], ff)
	ip[8], ip[9] = 64, proto
	binary.BigEndian.PutUint32(ip[12:], lpAddr(rng))
	binary.BigEndian.PutUint32(ip[16:], lpAddr(rng))
	if ihl == 24 {
		ip[20], ip[21], ip[22], ip[23] = 1, 1, 1, 0
	}
	ck := ChecksumIPv4(ip[:ihl])
	ip[10], ip[11] = byte(ck>>8), byte(ck)
	l4 := ip[ihl:]
	switch proto {
	case 6, 17:
		if len(l4) >= 2 {
			binary.BigEndian.PutUint16(l4[0:], lpPort(rng))
		}
		if len(l4) >= 4 {
			binary.BigEndian.PutUint16(l4[2:], lpPort(rng))
		}
		if proto == 6 && len(l4) >= 14 {
			l4[12] = 0x50
			l4[13] = uint8(rng.Intn(64))
		}
	case 1:
		if len(l4) >= 2 {
			l4[0], l4[1] = []uint8{0, 3, 8, 11, 5}[rng.Intn(5)], uint8(rng.Intn(5))
		}
	default:
		for i := range l4 {
			l4[i] = byte(rng.Intn(256))
		}
	}
	return f
}

func TestACLDifferential(t *testing.T) {
	mutate := os.Getenv("ACL_DIFF_MUTATE") == "1"
	sets, pkts := 400, 3000
	if testing.Short() {
		sets, pkts = 40, 500
	}
	var nTSS, nLin, total int
	var hist [5]int
	var matched, defaulted int
	for seed := int64(1); seed <= int64(sets); seed++ {
		rng := rand.New(rand.NewSource(seed))
		var n int
		switch seed % 4 {
		case 0:
			n = 1 + rng.Intn(tssThreshold-1) // linear
		case 1:
			n = tssThreshold + rng.Intn(4) // the boundary
		case 2:
			n = tssThreshold + 1 + rng.Intn(200)
		default:
			n = 300 + rng.Intn(700)
		}
		f := ACLSpec{Name: "f"}
		for i := 0; i < n; i++ {
			f.Rules = append(f.Rules, lpRule(rng, i))
		}
		switch rng.Intn(3) {
		case 0:
			f.HasDefault, f.DefaultPermit = true, true
		case 1:
			f.HasDefault = true
		}
		prod := aclRig(t, ingress1([]ACLSpec{f}))
		lin := aclRig(t, ingress1([]ACLSpec{f}))
		if prod.acl.ingress[0][0].tss != nil {
			nTSS++
		} else {
			nLin++
		}
		lin.acl.ingress[0][0].tss = nil
		for k := 0; k < pkts; k++ {
			frame := lpFrame(rng)
			p := lpParse(frame)
			want := lpOracle(f, p, mutate)
			a := evalOne(prod, frame)
			b := evalOne(lin, frame)
			total++
			hist[want]++
			if want != aclDropMalformed {
				// did a term match, or the default?
				if lpOracle(ACLSpec{Rules: f.Rules, HasDefault: true, DefaultPermit: true}, p, false) !=
					lpOracle(ACLSpec{Rules: f.Rules, HasDefault: true}, p, false) {
					defaulted++
				} else {
					matched++
				}
			}
			if a != want || b != want {
				t.Fatalf("seed %d (%d terms, tss=%v) packet %d: product %v, forced-linear %v, oracle %v\nparsed %+v\nframe %x",
					seed, n, prod.acl.ingress[0][0].tss != nil, k, a, b, want, p, frame)
			}
		}
	}
	if nTSS == 0 || nLin == 0 {
		t.Fatalf("coverage: %d TSS filters, %d linear filters; both must be exercised", nTSS, nLin)
	}
	if matched < total/20 || defaulted < total/20 {
		t.Fatalf("coverage: %d of %d packets matched a term, %d fell to the default; the generator is not exercising the matcher", matched, total, defaulted)
	}
	t.Logf("%d packets over %d rule sets (%d TSS, %d linear): three evaluators agree. term-matched %d, default %d; verdicts continue=%d drop=%d reject=%d malformed=%d",
		total, sets, nTSS, nLin, matched, defaulted, hist[aclContinue], hist[aclDrop], hist[aclReject], hist[aclDropMalformed])
}

// ---- mixed-family variant: one filter with v4-only, v6-only and family-less
// terms, IPv4 and IPv6 packets through it. Run:
//   go test ./internal/dataplane -run TestACLDifferentialMixed -v

type lpPkt6 struct {
	src, dst IP6
	lpPkt
}

// lpParse6 walks hop-by-hop (0), routing (43), destination options (60) and
// fragment (44) headers per RFC 8200.
func lpParse6(frame []byte) lpPkt6 {
	ip := frame[14:]
	var p lpPkt6
	copy(p.src[:], ip[8:24])
	copy(p.dst[:], ip[24:40])
	p.ipLen = 40 + binary.BigEndian.Uint16(ip[4:])
	nh := ip[6]
	off := 40
	p.offZero = true
	for {
		switch nh {
		case 0, 43, 60:
			n := (int(ip[off+1]) + 1) * 8
			nh = ip[off]
			off += n
			continue
		case 44:
			ff := binary.BigEndian.Uint16(ip[off+2:])
			p.isFrag = true
			p.offZero = ff>>3 == 0
			p.offOne = ff>>3 == 1
			nh = ip[off]
			off += 8
			if !p.offZero {
				break
			}
			continue
		}
		break
	}
	p.proto = nh
	l4 := ip[off:]
	if p.offZero {
		switch nh {
		case 6, 17:
			if len(l4) >= 4 {
				p.hasL4 = true
				p.sport = binary.BigEndian.Uint16(l4[0:])
				p.dport = binary.BigEndian.Uint16(l4[2:])
			}
			if nh == 6 && len(l4) >= 14 {
				p.hasTCP, p.tcpFlags = true, l4[13]
			}
		case 58:
			if len(l4) >= 2 {
				p.hasICMP, p.icmpType, p.icmpCd = true, l4[0], l4[1]
			}
		}
	}
	p.tiny = nh == 6 && (p.offZero && p.isFrag && !p.hasTCP || p.offOne)
	return p
}

func lpMatch6(a, n, m IP6) bool {
	for i := 0; i < 16; i++ {
		if a[i]&m[i] != n[i] {
			return false
		}
	}
	return true
}

func lpOracle6(f ACLSpec, p lpPkt6) aclVerdict {
	if p.tiny {
		return aclDropMalformed
	}
	for i := range f.Rules {
		r := &f.Rules[i]
		if r.Family == 4 {
			continue
		}
		if r.Family == 6 && (!lpMatch6(p.src, r.Src6, r.SrcMask6) || !lpMatch6(p.dst, r.Dst6, r.DstMask6)) {
			continue
		}
		if r.Proto != aclAnyProto && r.Proto != uint16(p.proto) {
			continue
		}
		if r.MatchSP && (!p.hasL4 || p.sport < r.SPLo || p.sport > r.SPHi) {
			continue
		}
		if r.MatchDP && (!p.hasL4 || p.dport < r.DPLo || p.dport > r.DPHi) {
			continue
		}
		if r.SrcPortList != nil && (!p.hasL4 || !lpInList(r.SrcPortList, p.sport)) {
			continue
		}
		if r.DstPortList != nil && (!p.hasL4 || !lpInList(r.DstPortList, p.dport)) {
			continue
		}
		if r.MatchFlags && (!p.hasTCP || p.tcpFlags&r.TCPFlagsMask != r.TCPFlagsVal) {
			continue
		}
		if r.MatchLen && (p.ipLen < r.LenLo || p.ipLen > r.LenHi) {
			continue
		}
		if r.MatchFrag && p.isFrag != r.WantFrag {
			continue
		}
		if r.MatchIType && (!p.hasICMP || p.icmpType != r.ICMPType) {
			continue
		}
		if r.MatchICode && (!p.hasICMP || p.icmpCd != r.ICMPCode) {
			continue
		}
		return aclVerdict(r.Disp)
	}
	if f.HasDefault && f.DefaultPermit {
		return aclContinue
	}
	return aclDrop
}

var lpNets6 = []IP6{
	{0x20, 0x01, 0x0d, 0xb8, 0, 1},
	{0x20, 0x01, 0x0d, 0xb8, 0, 2},
	{0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0, 1},
	{0xfd, 0x00, 0, 0, 0, 0, 0, 7},
	{0x26, 0x07, 0xf8, 0xb0},
}
var lpLens6 = []int{0, 16, 32, 47, 48, 49, 64, 65, 96, 127, 128}

func lpMask6(n int) IP6 {
	var m IP6
	for i := 0; i < 16 && n > 0; i++ {
		if n >= 8 {
			m[i] = 0xff
			n -= 8
		} else {
			m[i] = byte(0xff << uint(8-n))
			n = 0
		}
	}
	return m
}

func lpAddr6(rng *rand.Rand) IP6 {
	a := lpNets6[rng.Intn(len(lpNets6))]
	switch rng.Intn(4) {
	case 0:
		a[15] = byte(rng.Intn(256))
	case 1:
		for i := 8; i < 16; i++ {
			a[i] = byte(rng.Intn(256))
		}
	case 2:
		b := rng.Intn(128)
		a[b/8] ^= 1 << uint(7-b%8)
	default:
		for i := 4; i < 16; i++ {
			a[i] = byte(rng.Intn(256))
		}
	}
	return a
}

func lpRuleMixed(rng *rand.Rand, i int) ACLRuleSpec {
	r := lpRule(rng, i)
	switch rng.Intn(3) {
	case 0: // keep what lpRule made (v4-only or family-less)
	case 1: // family-less
		r.SrcNet, r.SrcMask, r.DstNet, r.DstMask, r.Family = 0, 0, 0, 0, 0
	default: // v6-only
		r.SrcNet, r.SrcMask, r.DstNet, r.DstMask = 0, 0, 0, 0
		r.Family = 6
		if rng.Intn(4) != 0 {
			r.SrcMask6 = lpMask6(lpLens6[rng.Intn(len(lpLens6))])
			r.Src6 = ip6And(lpAddr6(rng), r.SrcMask6)
		}
		if rng.Intn(3) != 0 {
			r.DstMask6 = lpMask6(lpLens6[rng.Intn(len(lpLens6))])
			r.Dst6 = ip6And(lpAddr6(rng), r.DstMask6)
		}
	}
	if r.Proto == 1 && rng.Intn(2) == 0 {
		r.Proto = 58
	}
	return r
}

func lpFrame6(rng *rand.Rand) []byte {
	proto := []uint8{6, 17, 58, 47, 50, 6, 17}[rng.Intn(7)]
	var l4 []byte
	if rng.Intn(8) == 0 && proto != 58 { // mkV6 checksums a bare ICMPv6 body and needs 8 bytes
		l4 = make([]byte, rng.Intn(14))
	} else {
		l4 = make([]byte, 20+rng.Intn(40))
	}
	switch proto {
	case 6, 17:
		if len(l4) >= 2 {
			binary.BigEndian.PutUint16(l4[0:], lpPort(rng))
		}
		if len(l4) >= 4 {
			binary.BigEndian.PutUint16(l4[2:], lpPort(rng))
		}
		if proto == 6 && len(l4) >= 14 {
			l4[12], l4[13] = 0x50, uint8(rng.Intn(64))
		}
	case 58:
		if len(l4) >= 2 {
			l4[0], l4[1] = []uint8{1, 3, 128, 129, 135}[rng.Intn(5)], uint8(rng.Intn(5))
		}
	}
	// chain, built back to front: [hbh] [dst-opt] [routing] [fragment] l4
	body := l4
	nh := proto
	switch rng.Intn(8) {
	case 0: // first fragment
		fh := []byte{nh, 0, 0, 1, 0xde, 0xad, 0xbe, 0xef}
		body, nh = append(fh, body...), 44
	case 1: // non-first fragment: opaque payload
		fh := []byte{nh, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef}
		binary.BigEndian.PutUint16(fh[2:], uint16(1+rng.Intn(100))<<3|uint16(rng.Intn(2)))
		body, nh = append(fh, body...), 44
	}
	for _, t := range []uint8{43, 60, 0} {
		if rng.Intn(5) != 0 {
			continue
		}
		eh := make([]byte, 8)
		eh[0] = nh
		if t == 43 {
			eh[2] = 2 // routing type 2, segments left 0
		} else {
			eh[2], eh[3] = 1, 4 // PadN
		}
		body, nh = append(eh, body...), t
	}
	return mkV6(0, lpAddr6(rng), lpAddr6(rng), nh, body, 64)
}

func TestACLDifferentialMixed(t *testing.T) {
	sets, pkts := 300, 3000
	var nTSS, nLin, total, matched6, default6, malformed6, matched4, default4 int
	for seed := int64(1001); seed < 1001+int64(sets); seed++ {
		rng := rand.New(rand.NewSource(seed))
		var n int
		switch seed % 3 {
		case 0:
			n = 1 + rng.Intn(tssThreshold-1)
		case 1:
			n = tssThreshold + rng.Intn(150)
		default:
			n = 300 + rng.Intn(500)
		}
		f := ACLSpec{Name: "f"}
		for i := 0; i < n; i++ {
			f.Rules = append(f.Rules, lpRuleMixed(rng, i))
		}
		switch rng.Intn(3) {
		case 0:
			f.HasDefault, f.DefaultPermit = true, true
		case 1:
			f.HasDefault = true
		}
		prod := aclRigDual(t, ingress1([]ACLSpec{f}))
		lin := aclRigDual(t, ingress1([]ACLSpec{f}))
		if prod.acl.ingress[0][0].tss != nil {
			nTSS++
		} else {
			nLin++
		}
		lin.acl.ingress[0][0].tss = nil
		fp, fd := f, f
		fp.HasDefault, fp.DefaultPermit = true, true
		fd.HasDefault, fd.DefaultPermit = true, false
		for k := 0; k < pkts; k++ {
			total++
			if k%2 == 0 {
				frame := lpFrame6(rng)
				p := lpParse6(frame)
				want := lpOracle6(f, p)
				a, b := eval6(prod, frame), eval6(lin, frame)
				switch {
				case want == aclDropMalformed:
					malformed6++
				case lpOracle6(fp, p) != lpOracle6(fd, p):
					default6++
				default:
					matched6++
				}
				if a != want || b != want {
					t.Fatalf("seed %d (%d terms, tss=%v) v6 packet %d: product %v, forced-linear %v, oracle %v\nparsed %+v\nframe %x",
						seed, n, prod.acl.ingress[0][0].tss != nil, k, a, b, want, p, frame)
				}
			} else {
				frame := lpFrame(rng)
				p := lpParse(frame)
				want := lpOracle(f, p, false)
				a, b := evalOne(prod, frame), evalOne(lin, frame)
				if want != aclDropMalformed {
					if lpOracle(fp, p, false) != lpOracle(fd, p, false) {
						default4++
					} else {
						matched4++
					}
				}
				if a != want || b != want {
					t.Fatalf("seed %d (%d terms, tss=%v) v4 packet %d: product %v, forced-linear %v, oracle %v\nparsed %+v\nframe %x",
						seed, n, prod.acl.ingress[0][0].tss != nil, k, a, b, want, p, frame)
				}
			}
		}
	}
	if nTSS == 0 || nLin == 0 || matched6 < total/40 || default6 < total/40 || matched4 < total/40 || default4 < total/40 {
		t.Fatalf("coverage too thin: tss %d linear %d; v6 matched %d default %d; v4 matched %d default %d of %d",
			nTSS, nLin, matched6, default6, matched4, default4, total)
	}
	t.Logf("%d packets over %d mixed-family rule sets (%d TSS, %d linear): three evaluators agree. v6: term-matched %d, default %d, tiny-fragment %d; v4: term-matched %d, default %d",
		total, sets, nTSS, nLin, matched6, default6, malformed6, matched4, default4)
}
