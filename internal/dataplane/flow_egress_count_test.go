package dataplane

import (
	"testing"
	"time"
)

// A packet can meet the flow table twice on its way through the router: at the
// ingress evaluation of the interface it arrives on, and again at a stateful
// egress filter on the interface it leaves by. Both find the same record. The
// record's counters are what `show flows` prints and what flow export reports,
// so a packet has to be counted in them once, wherever it is evaluated, and
// the classifier has to see it once.

// countRig is acl-input and acl-output over a flow table: if0 is 10.0.0.0/24,
// if1 is 203.0.113.0/24.
func countRig(t *testing.T, c ACLConfig) (*Dataplane, *FlowHandle) {
	t.Helper()
	c.MaxIf = 2
	dp := aclRig(t, c)
	h := NewFlowTable(4096, 1_000_000)
	dp.InitFlowsFromHandle(h)
	return dp, h
}

// The four filters a two-sided stateful policy uses.
var countFilters = []ACLSpec{
	{Name: "lan-in", Rules: []ACLRuleSpec{
		stateTerm("opens", aclStateNew, true),
		stateTerm("established", aclStateEstablished, true)}},
	{Name: "wan-in", Rules: []ACLRuleSpec{
		stateTerm("returns", aclStateEstablished, true)}},
	{Name: "wan-out", Rules: []ACLRuleSpec{
		stateTerm("out-est", aclStateEstablished, true),
		stateTerm("out-new", aclStateNew, true)}},
	{Name: "lan-out", Rules: []ACLRuleSpec{
		stateTerm("back-est", aclStateEstablished, true)}},
}

// countCases are the ways the two evaluations can combine. In each, a
// conversation of fwd packets out and rev packets back is one flow record.
var countCases = []struct {
	name string
	cfg  ACLConfig
}{
	{"ingress filters only", ACLConfig{HasIn: true, Filters: countFilters,
		Attach: map[uint16]ACLAttach{
			0: {Ingress: []string{"lan-in"}},
			1: {Ingress: []string{"wan-in"}}}}},
	{"egress filters only", ACLConfig{HasOut: true, Filters: countFilters,
		Attach: map[uint16]ACLAttach{
			0: {Egress: []string{"lan-out"}},
			1: {Egress: []string{"wan-out"}}}}},
	{"ingress and egress filters", ACLConfig{HasIn: true, HasOut: true, Filters: countFilters,
		Attach: map[uint16]ACLAttach{
			0: {Ingress: []string{"lan-in"}, Egress: []string{"lan-out"}},
			1: {Ingress: []string{"wan-in"}, Egress: []string{"wan-out"}}}}},
	{"tracking on every interface and egress filters", ACLConfig{HasOut: true, Filters: countFilters,
		TrackAll: map[uint16]bool{0: true, 1: true},
		Attach: map[uint16]ACLAttach{
			0: {Egress: []string{"lan-out"}},
			1: {Egress: []string{"wan-out"}}}}},
	// Out: evaluated at if0's ingress and at if1's egress. Back: if1 has no
	// ingress evaluation, so the reply is first seen at if0's egress.
	{"one direction seen twice, the other once", ACLConfig{HasIn: true, HasOut: true, Filters: countFilters,
		Attach: map[uint16]ACLAttach{
			0: {Ingress: []string{"lan-in"}, Egress: []string{"lan-out"}},
			1: {Egress: []string{"wan-out"}}}}},
	// The mirror: the opening direction is first seen at egress.
	{"the opening direction seen once, the reply twice", ACLConfig{HasIn: true, HasOut: true, Filters: countFilters,
		Attach: map[uint16]ACLAttach{
			0: {Egress: []string{"lan-out"}},
			1: {Ingress: []string{"wan-in"}, Egress: []string{"wan-out"}}}}},
}

func oneFlow(t *testing.T, h *FlowHandle) FlowInfo {
	t.Helper()
	flows, _ := h.Snapshot(FlowFilter{}, 1_000_000)
	if len(flows) != 1 {
		t.Fatalf("%d flow records, want 1: %+v", len(flows), flows)
	}
	return flows[0]
}

func TestFlowCountedOncePerPacket(t *testing.T) {
	const fwd, rev = 3, 2
	out := mkUDPPol(aLan, aWan, 7000, 53)
	back := mkUDPPol(aWan, aLan, 53, 7000)
	octets := uint64(len(out) - EthHeaderLen)
	for _, tc := range countCases {
		t.Run(tc.name, func(t *testing.T) {
			dp, h := countRig(t, tc.cfg)
			exp := NewFlowExporter(256)
			h.SetExporter(exp)
			for i := 0; i < fwd; i++ {
				if o, _ := inject(t, dp, 0, out); o == nil {
					t.Fatalf("outbound packet %d was not forwarded", i+1)
				}
				if got := oneFlow(t, h).Packets; got != uint32(i+1) {
					t.Fatalf("after %d outbound packets the flow counts %d", i+1, got)
				}
			}
			for i := 0; i < rev; i++ {
				if o, _ := inject(t, dp, 1, back); o == nil {
					t.Fatalf("return packet %d was not forwarded", i+1)
				}
			}
			f := oneFlow(t, h)
			if f.Packets != fwd+rev || f.Bytes != (fwd+rev)*octets {
				t.Fatalf("flow counts %d packets, %d bytes; want %d and %d",
					f.Packets, f.Bytes, fwd+rev, (fwd+rev)*octets)
			}
			if !f.SeenReply {
				t.Fatal("the reply was not recorded")
			}
			// What flow export reports, per direction.
			h.Clear(FlowFilter{}, 1_000_000)
			recs := exp.Drain(nil)
			if len(recs) != 1 {
				t.Fatalf("%d export records, want 1", len(recs))
			}
			if recs[0].Packets != fwd || recs[0].RevPackets != rev ||
				recs[0].Bytes != fwd*octets || recs[0].RevBytes != rev*octets {
				t.Fatalf("export: %d/%d packets, %d/%d bytes forward/reverse; want %d/%d and %d/%d",
					recs[0].Packets, recs[0].RevPackets, recs[0].Bytes, recs[0].RevBytes,
					fwd, rev, fwd*octets, rev*octets)
			}
			if v := h.Verify(); len(v) != 0 {
				t.Fatalf("flow table: %+v", v)
			}
		})
	}
}

// The egress evaluation keeps a flow alive even where it does not count: a
// flow whose ingress evaluation went away with a commit must not expire under
// live traffic, or an established-only egress filter starts dropping a
// conversation it had admitted.
func TestFlowEgressKeepsTheFlowAlive(t *testing.T) {
	both := countCases[2].cfg
	dp, h := countRig(t, both)
	now := h.ft.epoch + 10
	dp.Clock = func() time.Time { return time.Unix(now, 0) }
	h.SetTimeouts(FlowTimeoutSpec{TCPEstablished: 300, TCPTransitory: 30, TCPClosed: 10, UDP: 30, ICMP: 30})
	out := mkUDPPol(aLan, aWan, 7000, 53)
	back := mkUDPPol(aWan, aLan, 53, 7000)
	inject(t, dp, 0, out)
	inject(t, dp, 1, back)
	if oneFlow(t, h).Packets != 2 {
		t.Fatal("setup: the conversation is not one flow of two packets")
	}

	// The ingress filters go; the egress ones stay.
	egressOnly := countCases[1].cfg
	egressOnly.MaxIf = 2
	dp.SetACL(egressOnly)
	// Only replies from here on. lan-out permits nothing but an established
	// flow, so the first reply after the flow expired would be dropped. Each
	// is 10 s after the last, against a 30 s timeout, for two minutes.
	wait := func(sec int) {
		for i := 0; i < sec; i++ {
			now++
			h.SweepControlPlane(now)
		}
	}
	for i := 0; i < 12; i++ {
		wait(10)
		if o, _ := inject(t, dp, 1, back); o == nil {
			t.Fatalf("%d s after the commit the egress filter dropped a live conversation", (i+1)*10)
		}
	}
	if n := h.Stats().Active; n != 1 {
		t.Fatalf("%d flows, want the one that was there", n)
	}
	// And the instrument: left alone for longer than the timeout, it does go.
	wait(90)
	if n := h.Stats().Active; n != 0 {
		t.Fatalf("%d flows 90 s after the last packet: nothing expires in this rig", n)
	}
	if o, _ := inject(t, dp, 1, back); o != nil {
		t.Fatal("a reply to an expired flow was forwarded")
	}
}

// A TCP connection through both evaluations: every segment counted once, and
// the state machine sees each FIN once and ends closed.
func TestFlowTCPTrackedOncePerPacket(t *testing.T) {
	for _, tc := range countCases {
		t.Run(tc.name, func(t *testing.T) {
			dp, h := countRig(t, tc.cfg)
			steps := []struct {
				port  uint16
				flags uint8
				state string
			}{
				{0, tcpFlagSYN, "syn-sent"},
				{1, tcpFlagSYN | tcpFlagACK, "established"},
				{0, tcpFlagACK, "established"},
				{0, tcpFlagFIN | tcpFlagACK, "closing"},
				{1, tcpFlagFIN | tcpFlagACK, "closed"},
				{0, tcpFlagACK, "closed"},
			}
			for i, s := range steps {
				pkt := mkV4TCPFull(aLan, aWan, 40000, 443, s.flags)
				if s.port == 1 {
					pkt = mkV4TCPFull(aWan, aLan, 443, 40000, s.flags)
				}
				if o, _ := inject(t, dp, s.port, pkt); o == nil {
					t.Fatalf("segment %d was not forwarded", i+1)
				}
				f := oneFlow(t, h)
				if int(f.Packets) != i+1 || f.State != s.state {
					t.Fatalf("after segment %d the flow counts %d and is %q, want %d and %q",
						i+1, f.Packets, f.State, i+1, s.state)
				}
			}
			if v := h.Verify(); len(v) != 0 {
				t.Fatalf("flow table: %+v", v)
			}
		})
	}
}

// IPv6 goes through its own evaluation (aclEval6) and the same commit.
func TestFlowCountedOncePerPacketV6(t *testing.T) {
	c := ACLConfig{MaxIf: 2, HasIn: true, HasOut: true, Filters: countFilters,
		Attach: map[uint16]ACLAttach{
			0: {Ingress: []string{"lan-in"}},
			1: {Egress: []string{"wan-out"}}}}
	dp := aclRig6(t, c)
	h := NewFlowTable(4096, 1_000_000)
	dp.InitFlowsFromHandle(h)
	for i := 0; i < 3; i++ {
		if o, _ := inject(t, dp, 0, mkV6UDP(lanSrc6, wanDst6, 7000, 53, nil)); o == nil {
			t.Fatalf("packet %d was not forwarded", i+1)
		}
		if f := oneFlow(t, h); int(f.Packets) != i+1 {
			t.Fatalf("after %d packets the flow counts %d", i+1, f.Packets)
		}
	}
	if got := termHits(t, dp, "wan-out", "out-new"); got != 1 {
		t.Fatalf("the egress filter matched %d packets as new, want 1", got)
	}
	if got := termHits(t, dp, "wan-out", "out-est"); got != 2 {
		t.Fatalf("the egress filter matched %d packets as established, want 2", got)
	}
}

// The classifier is fed each packet once.
func TestFlowEgressFeedsTheClassifierOnce(t *testing.T) {
	for _, tc := range countCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DPIConfig{PacketBudget: 8, TimeoutSec: dpiDefaultTimeoutSec, MaxClassifying: 64}
			cls := NewTestClassifier(map[string]string{".bench.test": "TeraplaneBench"})
			reg := NewAppRegistry(cls.Catalog())
			cls.Bind(reg)
			w := newDPIWorker(cls, &dpiShared{reg: reg, cfg: cfg}, cfg.MaxClassifying, 0)
			dp := aclRig(t, func() ACLConfig { c := tc.cfg; c.MaxIf = 2; return c }())
			h := NewFlowTable(4096, time.Now().Unix())
			dp.InitFlowsFromHandle(h)
			dp.InitDPI(w)

			// Nothing the classifier recognises, so the flow stays in
			// classification and every packet evaluated against it is fed.
			for i := 0; i < 3; i++ {
				if o, _ := inject(t, dp, 0, mkUDPPol(aLan, aWan, 7000, 53)); o == nil {
					t.Fatalf("packet %d was not forwarded", i+1)
				}
			}
			if n := h.Stats().Active; n != 1 {
				t.Fatalf("%d flows, want 1", n)
			}
			if w.Fed != 3 {
				t.Fatalf("the classifier was fed %d times for 3 packets", w.Fed)
			}
		})
	}
}

func TestFlowEgressRequiresPriorPermit(t *testing.T) {
	dp, _ := countRig(t, ACLConfig{HasOut: true, Filters: countFilters, TrackAll: map[uint16]bool{0: true, 1: true},
		Attach: map[uint16]ACLAttach{0: {Egress: []string{"lan-out"}}, 1: {Egress: []string{"wan-out"}}}})
	for i := 0; i < 2; i++ {
		if out, _ := inject(t, dp, 1, mkUDPPol(aWan, aLan, 1000, 53)); out != nil {
			t.Fatalf("attempt %d: ingress observation counted as output permit", i+1)
		}
	}
	if out, _ := inject(t, dp, 0, mkUDPPol(aLan, aWan, 2000, 53)); out == nil {
		t.Fatal("permitted request dropped")
	}
	if out, _ := inject(t, dp, 1, mkUDPPol(aWan, aLan, 53, 2000)); out == nil {
		t.Fatal("reply dropped")
	}
}
