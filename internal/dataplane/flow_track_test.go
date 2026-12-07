package dataplane

import (
	"math/rand"
	"testing"
)

// flowRig builds a forwarder with an ingress ACL and, optionally, flow
// tracking enabled — the shape `system flows { enable; }` programs.
func flowRig(t *testing.T, c ACLConfig, track bool) (*Dataplane, *FlowHandle) {
	t.Helper()
	c.TrackFlows = track
	dp := aclRig(t, c)
	var h *FlowHandle
	if track {
		h = NewFlowTable(4096, 1_000_000)
		dp.InitFlowsFromHandle(h)
	}
	return dp, h
}

func permitAll() ACLConfig {
	return ingress1([]ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}})
}

// A permitted packet creates a flow; its reply finds the same flow from the
// other direction and marks it established.
func TestFlowTrackCreatesAndMatchesReply(t *testing.T) {
	dp, h := flowRig(t, permitAll(), true)
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoTCP, 1234, 80))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("after one packet: %d flows, want 1", got)
	}
	sendPkt(t, dp, mkL4(0x0a000002, 0x0a000001, protoTCP, 80, 1234))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("reply created a second flow: %d active", got)
	}
	flows, matched := h.Snapshot(FlowFilter{}, 1_000_000)
	if matched != 1 || len(flows) != 1 {
		t.Fatalf("snapshot: %d matched, %d returned", matched, len(flows))
	}
	f := flows[0]
	if f.Packets != 2 || !f.SeenReply {
		t.Fatalf("flow: pkts=%d seenReply=%v, want 2 and true", f.Packets, f.SeenReply)
	}
	if f.Src.String() != "10.0.0.1" || f.SrcPort != 1234 || f.DstPort != 80 {
		t.Fatalf("flow orientation wrong: %s:%d -> %s:%d", f.Src, f.SrcPort, f.Dst, f.DstPort)
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("invariants: %s", v[0])
	}
}

// A forwarding decision and its app-bound flag share one stored word. The
// operational flow API must expose the member id, not the packed word (whose
// top bit would name a member that cannot exist).
func TestFlowSnapshotStripsForwardingFlags(t *testing.T) {
	h := NewFlowTable(16, 1_000_000)
	idx := mustCreate(t, h.ft,
		fk(flowProtoTCP, 0x0a000001, 0x0a000002, 1234, 443), 1)
	want := fwdMemberBase + 7
	if !h.ft.at(idx).casDecision(fwdWord(fwdUndecided), fwdWordOf(want, true)) {
		t.Fatal("could not install forwarding decision")
	}

	flows, matched := h.Snapshot(FlowFilter{}, 1_000_001)
	if matched != 1 || len(flows) != 1 {
		t.Fatalf("snapshot: %d matched, %d returned", matched, len(flows))
	}
	if got := flows[0]; got.Path != "member" || got.PathMemb != want {
		t.Fatalf("snapshot path = %q member %d, want member %d", got.Path, got.PathMemb, want)
	}
}

// A denied packet must not create a flow — policy decides what the table ever
// learns, which is what keeps a flood at a deny rule off the table.
func TestFlowTrackDeniedPacketCreatesNoFlow(t *testing.T) {
	c := ingress1([]ACLSpec{{
		Name:       "f",
		Rules:      []ACLRuleSpec{dport("deny-80", protoTCP, 80, false)},
		HasDefault: true, DefaultPermit: true,
	}})
	dp, h := flowRig(t, c, true)
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoTCP, 1234, 80)) // denied
	if got := h.Stats().Active; got != 0 {
		t.Fatalf("denied packet created %d flows", got)
	}
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoTCP, 1234, 443)) // permitted
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("permitted packet created %d flows, want 1", got)
	}
}

// ICMP echo request and reply are one flow (the query id keys both slots);
// other ICMP types are not tracked at all.
func TestFlowTrackICMPEcho(t *testing.T) {
	dp, h := flowRig(t, permitAll(), true)
	sendPkt(t, dp, mkICMPEchoID(0x0a000001, 0x0a000002, 8, 0x1234))
	sendPkt(t, dp, mkICMPEchoID(0x0a000002, 0x0a000001, 0, 0x1234))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("echo pair produced %d flows, want 1", got)
	}
	if got := h.Stats().ICMP; got != 1 {
		t.Fatalf("icmp gauge %d", got)
	}
	sendPkt(t, dp, mkICMPEchoID(0x0a000003, 0x0a000004, 3, 0x9999)) // dest-unreachable
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("a non-echo ICMP was tracked: %d flows", got)
	}
}

// UDP both ways is one flow, and a different tuple is a different flow.
func TestFlowTrackUDPBidirectional(t *testing.T) {
	dp, h := flowRig(t, permitAll(), true)
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53))
	sendPkt(t, dp, mkL4(0x0a000002, 0x0a000001, protoUDP, 53, 5000))
	sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoUDP, 5001, 53))
	if got := h.Stats().Active; got != 2 {
		t.Fatalf("%d flows, want 2", got)
	}
	if got := h.Stats().UDP; got != 2 {
		t.Fatalf("udp gauge %d", got)
	}
}

// With tracking off, nothing is tracked and the datapath is the old one.
func TestFlowTrackDisabledTracksNothing(t *testing.T) {
	dp, _ := flowRig(t, permitAll(), false)
	h := NewFlowTable(1024, 1_000_000)
	dp.InitFlowsFromHandle(h) // table present, but chains compiled needsFlow=false
	for i := 0; i < 10; i++ {
		sendPkt(t, dp, mkL4(0x0a000001, 0x0a000002, protoTCP, uint16(1000+i), 80))
	}
	if got := h.Stats().Active; got != 0 {
		t.Fatalf("untracked chain created %d flows", got)
	}
}

// The differential guarantee: enabling flow tracking must not change a single
// verdict. Randomized rulesets and packets, evaluated through the real node
// with tracking on and off, must agree on every packet — the classifier_test.go
// method, applied to the new dimension.
func TestFlowTrackVerdictsUnchanged(t *testing.T) {
	for seed := int64(1); seed <= 20; seed++ {
		r := rand.New(rand.NewSource(seed))
		specs := make([]ACLRuleSpec, 0, 12)
		for i := 0; i < 1+r.Intn(12); i++ {
			s := ACLRuleSpec{Name: "t", Disp: uint8(r.Intn(2))} // permit or deny
			switch r.Intn(4) {
			case 0:
				s.Proto = uint16(protoTCP)
			case 1:
				s.Proto = uint16(protoUDP)
			case 2:
				s.Proto = uint16(protoICMP)
			default:
				s.Proto = aclAnyProto
			}
			if r.Intn(2) == 0 {
				p := uint16(r.Intn(1024))
				s.DPLo, s.DPHi, s.MatchDP = p, p+64, true
			}
			if r.Intn(2) == 0 {
				s.SrcNet, s.SrcMask = 0x0a000000, 0xff000000
			}
			specs = append(specs, s)
		}
		defPermit := r.Intn(2) == 0
		cfg := func() ACLConfig {
			return ingress1([]ACLSpec{{Name: "f", Rules: specs,
				HasDefault: true, DefaultPermit: defPermit}})
		}
		plain, _ := flowRig(t, cfg(), false)
		tracked, _ := flowRig(t, cfg(), true)

		for p := 0; p < 200; p++ {
			proto := []uint8{protoTCP, protoUDP, protoICMP}[r.Intn(3)]
			pkt := mkL4(0x0a000000|uint32(r.Intn(256)), 0x0b000000|uint32(r.Intn(256)),
				proto, uint16(r.Intn(2048)), uint16(r.Intn(2048)))
			a := evalOne(plain, pkt)
			b := evalOne(tracked, pkt)
			if a != b {
				t.Fatalf("seed %d packet %d: stateless verdict %v, tracked verdict %v", seed, p, a, b)
			}
		}
	}
}

// evalOne runs one packet through the ingress ACL chain and reports the verdict.
func evalOne(dp *Dataplane, pkt []byte) aclVerdict {
	id, _ := dp.Pool.Alloc()
	m := &dp.Pool.meta[id]
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	m.L3Off = EthHeaderLen
	v := dp.aclEval(dp.acl.ingress[0], nil, m, dp.Pool.Bytes(id, m), aclIngress)
	dp.Pool.Free(id)
	return v
}

// mkICMPEchoID builds an ICMP echo of the given type with a query identifier.
func mkICMPEchoID(src, dst uint32, icmpType uint8, id uint16) []byte {
	p := mkL4(src, dst, protoICMP, 0, 0)
	l4 := EthHeaderLen + IPv4HeaderLen
	p[l4] = icmpType
	p[l4+1] = 0
	p[l4+4] = byte(id >> 8)
	p[l4+5] = byte(id)
	return p
}

// sendPkt injects one packet through the graph, ignoring the forwarding result
// — these tests assert on the flow table, not on where the packet went.
func sendPkt(t *testing.T, dp *Dataplane, pkt []byte) {
	t.Helper()
	inject(t, dp, 0, pkt)
}
