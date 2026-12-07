package dataplane

// M0 (docs/DESIGN-CGNAT.md): the operability layer over the session store —
// per-protocol timeouts that can be retuned live, a way to clear sessions, and
// summaries/filters that answer an operator's question without walking a
// million records. Exercised at the dataplane level (natInject through the full
// node) against the CGNAT store a standalone Dataplane builds.
//
// Per-protocol timeout AGING is proven at the store level with explicit clocks
// in TestCGStoreExpiry (nat_cgstore_test.go); these tests cover the operator
// surface that sits on top of it.

import (
	"encoding/binary"
	"testing"
)

// cgHandleOf wraps a standalone Dataplane's CGNAT store in the control-plane
// handle the runner and tests read through.
func cgHandleOf(dp *Dataplane) *CGStoreHandle { return &CGStoreHandle{dp.cgStoreOf()} }

// cgSessionsOf lists a standalone Dataplane's live sessions (what dp.NATSessions
// did before the NAT-4 store was retired).
func cgSessionsOf(dp *Dataplane) []NATSessionInfo {
	out, _ := cgHandleOf(dp).SnapshotFiltered(NATSessionFilter{}, noRuleNames)
	return out
}

// TestNATSetTimeoutsKeepsSessions: retuning timeouts is a live operation. An
// operator who lowers the UDP timeout under load must not lose every
// established connection to find out whether it helped.
func TestNATSetTimeoutsKeepsSessions(t *testing.T) {
	dp := masqRig(t, 0, 0)
	h := cgHandleOf(dp)
	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	extPort := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

	h.SetTimeouts(NATTimeoutSet{TCPEstablished: 120, UDP: 60, ICMP: 30})
	if h.Active() != 1 {
		t.Fatalf("retuning timeouts dropped sessions: %d active", h.Active())
	}
	to := h.Timeouts()
	if to.UDP != 60 || to.TCPEstablished != 120 || to.ICMP != 30 {
		t.Fatalf("timeouts not applied: %+v", to)
	}
	// The session still translates to the same port it did before.
	out2, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if p := binary.BigEndian.Uint16(out2[EthHeaderLen+IPv4HeaderLen:]); p != extPort {
		t.Fatalf("session identity changed across a timeout retune: %d -> %d", extPort, p)
	}
}

// TestNATSetTimeoutsZeroKeepsDefaults: a config that sets one timeout leaves the
// others at their defaults rather than zeroing them (a zero timeout would reap
// every session on the next sweep).
func TestNATSetTimeoutsZeroKeepsDefaults(t *testing.T) {
	h := NewCGStore(1024, wholeRange(natExt), nil)
	h.SetTimeouts(NATTimeoutSet{TCPEstablished: 42})
	to := h.Timeouts()
	def := cgTimeouts{}
	def.setDefaults()
	if to.UDP != def.udp.Load() || to.ICMP != def.icmp.Load() {
		t.Fatalf("zero values did not fall back to defaults: %+v", to)
	}
	if to.TCPEstablished != 42 {
		t.Fatalf("explicit tcp timeout lost: %d", to.TCPEstablished)
	}
}

// TestNATClearSessions: clearing by inside address removes exactly that host's
// sessions and returns their ports, leaving everyone else connected.
func TestNATClearSessions(t *testing.T) {
	dp := masqRig(t, 0, 0)
	h := cgHandleOf(dp)
	st := h.st
	const otherHost = 0x0a000006 // 10.0.0.6

	natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1111, 80))
	natInject(t, dp, 0, mkTCP(lanHost, wanHost, 2222, 80))
	natInject(t, dp, 0, mkTCP(otherHost, wanHost, 3333, 80))
	if h.Active() != 3 {
		t.Fatalf("setup: expected 3 sessions, got %d", h.Active())
	}
	if st.ports.used()[natExt].Used != 3 {
		t.Fatalf("setup: expected 3 ports in use, got %d", st.ports.used()[natExt].Used)
	}

	if n := h.Clear(lanHost, nil); n != 2 {
		t.Fatalf("clearing one host: expected 2 sessions cleared, got %d", n)
	}
	if h.Active() != 1 {
		t.Fatalf("other hosts' sessions were collateral damage: %d left", h.Active())
	}
	if used := st.ports.used()[natExt].Used; used != 1 {
		t.Fatalf("cleared sessions did not return their ports: %d still in use", used)
	}
	// The surviving session is the other host's.
	if _, matched := h.SnapshotFiltered(NATSessionFilter{Inside: otherHost}, noRuleNames); matched != 1 {
		t.Fatalf("surviving session not found: matched %d", matched)
	}
	if n := h.Clear(0, nil); n != 1 {
		t.Fatalf("clearing everything: expected 1, got %d", n)
	}
	if h.Active() != 0 {
		t.Fatalf("table not empty after full clear: %d", h.Active())
	}
}

// TestNATSessionFilter: the filters an operator actually types — which sessions
// belong to this subscriber, who is behind this external port.
func TestNATSessionFilter(t *testing.T) {
	dp := masqRig(t, 0, 0)
	h := cgHandleOf(dp)
	const otherHost = 0x0a000006

	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1111, 80))
	natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5353, 53))
	natInject(t, dp, 0, mkTCP(otherHost, wanHost, 3333, 80))
	extPort := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

	cases := []struct {
		name string
		f    NATSessionFilter
		want int
	}{
		{"all", NATSessionFilter{}, 3},
		{"by inside", NATSessionFilter{Inside: lanHost}, 2},
		{"by proto tcp", NATSessionFilter{Proto: protoTCP, HasProto: true}, 2},
		{"by proto udp", NATSessionFilter{Proto: protoUDP, HasProto: true}, 1},
		{"by inside+proto", NATSessionFilter{Inside: lanHost, Proto: protoUDP, HasProto: true}, 1},
		{"by external addr", NATSessionFilter{External: natExt}, 3},
		{"by external port", NATSessionFilter{External: natExt, ExtPort: extPort}, 1},
		{"by remote", NATSessionFilter{Remote: wanHost}, 3},
		{"no match", NATSessionFilter{Inside: 0x0a0000ff}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			list, matched := h.SnapshotFiltered(tc.f, noRuleNames)
			if matched != tc.want || len(list) != tc.want {
				t.Fatalf("matched=%d returned=%d, want %d", matched, len(list), tc.want)
			}
		})
	}

	// A limit caps what is copied out but not what is counted: an operator
	// asking for 1 of 3 still needs to know there are 3.
	list, matched := h.SnapshotFiltered(NATSessionFilter{Limit: 1}, noRuleNames)
	if len(list) != 1 || matched != 3 {
		t.Fatalf("limit 1 of 3: returned %d, matched %d", len(list), matched)
	}
}

// TestNATStoreStats: the summary is accurate and does not depend on listing the
// table (this is what /metrics and `show nat` read).
func TestNATStoreStats(t *testing.T) {
	dp := masqRig(t, 0, 0)
	h := cgHandleOf(dp)

	natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1111, 80))
	natInject(t, dp, 0, mkTCP(lanHost, wanHost, 2222, 80))
	natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5353, 53))
	natInject(t, dp, 0, mkICMP(lanHost, wanHost, 8, 0x4142, 1))

	s := h.Stats()
	if s.Active != 4 || s.TCP != 2 || s.UDP != 1 || s.ICMP != 1 {
		t.Fatalf("stats mismatch: %+v", s)
	}
	if s.Ports[natExt].Used != 4 {
		t.Fatalf("expected 4 ports allocated on %08x, got %d", natExt, s.Ports[natExt].Used)
	}
	if s.Ports[natExt].Cap != cgPortsPerAddr {
		t.Fatalf("port capacity %d", s.Ports[natExt].Cap)
	}
}

func noRuleNames(uint32, uint32) string { return "" }
