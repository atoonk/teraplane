package dataplane

import (
	"fmt"
	"math/rand"
	"sort"
	"testing"
)

// Without a 1:1 rule or a port forward, natTranslate does not search their
// tables (natTable.hasStatic). These tests keep that a saving and nothing else.

func staticTableConfigs() []NATConfig {
	base := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}}}
	oneToOne, forward, both, alone := base, base, base, base
	oneToOne.Static = []NATStaticRule{{Name: "srv", Internal: 0x0a000003, External: natExt + 1}}
	forward.PortForward = []NATPortForwardRule{{Name: "web", Proto: protoTCP, ExtAddr: natExt, ExtPort: 8080, IntAddr: 0x0a000004, IntPort: 80}}
	both.Static, both.PortForward = oneToOne.Static, forward.PortForward
	alone.Static, alone.Masquerade = oneToOne.Static, nil
	return []NATConfig{base, oneToOne, base, forward, base, both, alone, forward, oneToOne, base}
}

// A commit adds the first static rule and a later one takes the last away: the
// very next packet is treated by the new rules, in every place that searches a
// table.
func TestNATStaticTablesFollowCommits(t *testing.T) {
	h := NewCGStore(1024, wholeRange(natExt), nil)
	var dp *Dataplane
	for i, c := range staticTableConfigs() {
		c.SetCGStore(h)
		if dp == nil {
			dp = natRig(t, c)
		} else {
			dp.SetNAT(c)
		}
		oneToOne, forward, masq := len(c.Static) != 0, len(c.PortForward) != 0, len(c.Masquerade) != 0
		if got := dp.nat.hasStatic; got != (oneToOne || forward) {
			t.Fatalf("step %d: hasStatic %v", i, got)
		}
		check := func(what string, port uint16, src, dst uint32, sp, dport uint16, wantSrc, wantDst uint32, wantDport uint16, ok bool) {
			t.Helper()
			out, _ := natInject(t, dp, port, mkTCP(src, dst, sp, dport))
			if out == nil {
				if ok {
					t.Fatalf("step %d, %s: dropped", i, what)
				}
				return
			}
			s, d, _, dp := tuple(out)
			if got := s == wantSrc && d == wantDst && dp == wantDport; got != ok {
				t.Fatalf("step %d, %s: %08x -> %08x:%d, translated by the rule %v, want %v", i, what, s, d, dp, got, ok)
			}
		}
		masqAs := uint32(natExt)
		if !masq {
			masqAs = 0x0a000005
		}
		// the ports differ from step to step, so that no session of an earlier one answers
		p := uint16(20000 + i)
		check("1:1 from inside", 0, 0x0a000003, wanHost, p, 443, natExt+1, wanHost, 443, oneToOne)
		check("1:1 from outside", 1, wanHost, natExt+1, p, 22, wanHost, 0x0a000003, 22, oneToOne)
		check("1:1 from another inside host", 0, 0x0a000005, natExt+1, p, 22, masqAs, 0x0a000003, 22, oneToOne)
		check("port forward", 1, wanHost, natExt, p, 8080, wanHost, 0x0a000004, 80, forward)
		check("port forward from another inside host", 0, 0x0a000005, natExt, p, 8080, natExt, 0x0a000004, 80, forward)
		out, _ := natInject(t, dp, 0, mkTCP(0x0a000004, wanHost, 80, p))
		if s, _, sp, _ := tuple(out); (s == natExt && sp == 8080) != forward {
			t.Fatalf("step %d, answer of the forwarded server: from %08x:%d", i, s, sp)
		}
		check("masquerade", 0, 0x0a000005, wanHost, p, 443, natExt, wanHost, 443, masq)
	}
}

// Random packets under changing rules, against a twin that always searches the
// tables: the same packets have to come out, with the same counters and
// sessions.
func TestNATStaticTablesSameAsSearching(t *testing.T) {
	type side struct {
		dp  *Dataplane
		h   *CGStoreHandle
		out []string
	}
	sides := [2]*side{}
	configs := staticTableConfigs()
	for i := range sides {
		s := &side{h: NewCGStore(1024, wholeRange(natExt), nil)}
		s.dp = natRig(t, NATConfig{})
		s.dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
			s.out = append(s.out, fmt.Sprintf("%d>%d %x", m.InputIf, m.OutputIf, b))
		}
		sides[i] = s
	}
	state := func(s *side) string {
		var l []string
		for _, i := range liveIndices(s.h.st) {
			e := s.h.st.sessions.at(i)
			l = append(l, fmt.Sprintf("%x:%d>%x:%d as %x:%d state %x pkts %d", e.inAddr, e.inPort, e.remAddr, e.remPort, e.extAddr, e.extPort, e.state.Load(), e.pkts.Load()))
		}
		sort.Strings(l)
		return fmt.Sprintf("%+v %+v drops %v free %d %q", s.dp.Nat, s.dp.nat.rules, s.dp.Drops, len(s.dp.Pool.free), l)
	}
	rng := rand.New(rand.NewSource(1))
	addrs := []uint32{0x0a000003, 0x0a000004, 0x0a000005, 0x0a000006, wanHost, wanHost + 1, natExt, natExt + 1, routerIP}
	ports := []uint16{80, 8080, 443, 3000, 1024, 1025, 1026, 1027}
	translated := 0
	for round := range 3000 {
		if round%50 == 0 {
			c := configs[round/50%len(configs)]
			for i, s := range sides {
				c.SetCGStore(s.h)
				s.dp.SetNAT(c)
				if i == 0 {
					s.dp.nat.hasStatic = true
				}
			}
		}
		for i := range 8 {
			src, dst := addrs[rng.Intn(6)], addrs[rng.Intn(len(addrs))]
			port := uint16(0)
			if src >= wanHost {
				port = 1
			}
			if rng.Intn(20) == 0 {
				port ^= 1
			}
			sp, dp := ports[rng.Intn(len(ports))], ports[rng.Intn(len(ports))]
			var pkt []byte
			switch k := rng.Intn(20); {
			case k < 8:
				pkt = mkTCP(src, dst, sp, dp)
			case k < 14:
				pkt = mkUDPPol(src, dst, sp, dp)
			case k < 18:
				pkt = mkICMP(src, dst, uint8(8*rng.Intn(2)), sp, uint16(i))
			default:
				pkt = mkGRE(src, dst)
			}
			for _, s := range sides {
				s.out = s.out[:0]
				if !soakInject(s.dp, port, pkt) {
					t.Fatal("no buffer")
				}
			}
			if a, b := fmt.Sprint(sides[0].out), fmt.Sprint(sides[1].out); a != b {
				t.Fatalf("round %d, port %d, packet %x\nsearching %s\nskipping  %s", round, port, pkt, a, b)
			}
			translated += len(sides[1].out)
		}
		if a, b := state(sides[0]), state(sides[1]); a != b {
			t.Fatalf("round %d\nsearching %s\nskipping  %s", round, a, b)
		}
	}
	if translated < 10000 {
		t.Fatalf("only %d packets came out", translated)
	}
}
