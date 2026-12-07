package dataplane

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// IPv6 as a completion of the flow foundation, not a twin: these tests assert
// the SAME semantics M1–M4 established for IPv4, on the same code, and that
// both families coexist in one running dataplane.

var (
	v6A = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}
	v6B = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20}
)

// flowRig6 builds a v6 forwarder with tracking on, optionally with DPI.
func flowRig6(t *testing.T, spec ACLSpec, withDPI bool) (*Dataplane, *FlowHandle, *dpiWorker, *AppRegistry) {
	t.Helper()
	cfg := ACLConfig{
		Filters: []ACLSpec{spec},
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{spec.Name}}},
		MaxIf:   1, HasIn: true, TrackFlows: true,
	}
	dp := aclRig6(t, cfg)
	h := NewFlowTable(4096, time.Now().Unix())
	dp.InitFlowsFromHandle(h)
	var w *dpiWorker
	var reg *AppRegistry
	if withDPI {
		cls := NewTestClassifier(map[string]string{".work.test": "WorkApp", ".bad.test": "BadApp"})
		reg = NewAppRegistry(cls.Catalog())
		cls.Bind(reg)
		sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 128, PacketBudget: 4, TimeoutSec: 3600}}
		w = newDPIWorker(cls, sh, 128, 0)
		dp.InitDPI(w)
	}
	return dp, h, w, reg
}

func permitAll6() ACLSpec { return ACLSpec{Name: "f", HasDefault: true, DefaultPermit: true} }

// mkV6TCP builds an IPv6 TCP packet with flags and optional payload.
func mkV6TCP(src, dst IP6, sport, dport uint16, flags uint8, payload []byte) []byte {
	body := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(body[0:2], sport)
	binary.BigEndian.PutUint16(body[2:4], dport)
	body[12] = 0x50
	body[13] = flags
	copy(body[20:], payload)
	return mkV6(0, src, dst, protoTCP, body, 64)
}

func mkV6UDP(src, dst IP6, sport, dport uint16, payload []byte) []byte {
	body := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(body[0:2], sport)
	binary.BigEndian.PutUint16(body[2:4], dport)
	copy(body[8:], payload)
	return mkV6(0, src, dst, protoUDP, body, 64)
}

// mkV6Echo builds an ICMPv6 echo with a query identifier.
func mkV6Echo(src, dst IP6, typ uint8, id uint16) []byte {
	body := make([]byte, 8)
	body[0] = typ
	binary.BigEndian.PutUint16(body[4:6], id)
	return mkV6(0, src, dst, protoICMPv6, body, 64)
}

func eval6(dp *Dataplane, pkt []byte) aclVerdict {
	id, _ := dp.Pool.Alloc()
	m := &dp.Pool.meta[id]
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	m.L3Off = EthHeaderLen
	v := dp.aclEval6(dp.acl.ingress[0], nil, m, dp.Pool.Bytes(id, m), aclIngress)
	dp.Pool.Free(id)
	return v
}

// A v6 conversation is ONE flow, found from both directions.
func TestFlow6ForwardAndReverse(t *testing.T) {
	dp, h, _, _ := flowRig6(t, permitAll6(), false)
	eval6(dp, mkV6TCP(v6A, v6B, 1234, 443, tcpFlagSYN, nil))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("%d flows after one packet", got)
	}
	eval6(dp, mkV6TCP(v6B, v6A, 443, 1234, tcpFlagSYN|tcpFlagACK, nil))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("the reply created a second flow: %d active", got)
	}
	flows, matched := h.Snapshot(FlowFilter{}, time.Now().Unix())
	if matched != 1 {
		t.Fatalf("snapshot matched %d", matched)
	}
	f := flows[0]
	if !f.Src.Is6() || f.Src.String() != "2001:db8:1::10" {
		t.Fatalf("source rendered as %s", f.Src)
	}
	if f.Packets != 2 || !f.SeenReply {
		t.Fatalf("pkts=%d seenReply=%v", f.Packets, f.SeenReply)
	}
	if f.State != "established" {
		t.Fatalf("state %q — the reply ACK should establish", f.State)
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("invariants: %s", v[0])
	}
}

// UDP and ICMPv6 echo track with the same rules as their v4 counterparts.
func TestFlow6UDPAndICMPv6(t *testing.T) {
	dp, h, _, _ := flowRig6(t, permitAll6(), false)
	eval6(dp, mkV6UDP(v6A, v6B, 5000, 53, []byte("q")))
	eval6(dp, mkV6UDP(v6B, v6A, 53, 5000, []byte("a")))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("UDP pair produced %d flows", got)
	}
	// Echo request/reply share a flow via the query id in both port slots.
	eval6(dp, mkV6Echo(v6A, v6B, 128, 0x4242))
	eval6(dp, mkV6Echo(v6B, v6A, 129, 0x4242))
	if got := h.Stats().Active; got != 2 {
		t.Fatalf("echo pair should add exactly one flow: %d active", got)
	}
	// A non-echo ICMPv6 (e.g. packet-too-big, type 2) is not tracked.
	eval6(dp, mkV6Echo(v6A, v6B, 2, 0x9999))
	if got := h.Stats().Active; got != 2 {
		t.Fatalf("a non-echo ICMPv6 was tracked: %d active", got)
	}
	if got := h.Stats().ICMP; got != 1 {
		t.Fatalf("icmp gauge %d", got)
	}
}

// The stateful firewall, IPv6: permit openers, let replies back by state.
func TestFlow6StatefulFirewall(t *testing.T) {
	dp, _, _, _ := flowRig6(t, ACLSpec{
		Name: "f",
		Rules: []ACLRuleSpec{
			{Name: "open-web", Proto: uint16(protoTCP), DPLo: 443, DPHi: 443, MatchDP: true,
				StateMask: aclStateNew, Disp: ACLPermit},
			{Name: "keep", Proto: aclAnyProto, StateMask: aclStateEstablished, Disp: ACLPermit},
			{Name: "drop-invalid", Proto: uint16(protoTCP), StateMask: aclStateInvalid, Disp: ACLDeny},
		},
		HasDefault: true, DefaultPermit: false,
	}, false)

	if v := eval6(dp, mkV6TCP(v6A, v6B, 1234, 443, tcpFlagSYN, nil)); v != aclContinue {
		t.Fatalf("v6 opener got %v", v)
	}
	// The reply matches only `state established`.
	if v := eval6(dp, mkV6TCP(v6B, v6A, 443, 1234, tcpFlagSYN|tcpFlagACK, nil)); v != aclContinue {
		t.Fatalf("v6 reply got %v, want permit via state established", v)
	}
	// An unsolicited inbound connection is denied.
	if v := eval6(dp, mkV6TCP(v6B, v6A, 8080, 9999, tcpFlagSYN, nil)); v != aclDrop {
		t.Fatalf("unsolicited v6 inbound got %v, want deny", v)
	}
	// A stray non-SYN with no flow is invalid.
	if v := eval6(dp, mkV6TCP(v6B, v6A, 7777, 6666, tcpFlagACK, nil)); v != aclDrop {
		t.Fatalf("stray v6 ACK got %v, want deny via state invalid", v)
	}
}

// Application classification and policy, IPv6.
func TestFlow6ApplicationPolicy(t *testing.T) {
	dp, _, w, reg := flowRig6(t, permitAll6(), true)
	// Rebuild the filter now that the registry exists.
	bad, _ := reg.Lookup("BadApp")
	work, _ := reg.Lookup("WorkApp")
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "block-bad", Proto: aclAnyProto, Apps: []AppID{bad}, Disp: ACLDeny},
			{Name: "allow-work", Proto: aclAnyProto, Apps: []AppID{work}, Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: true}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true, TrackFlows: true,
	})

	// A v6 TLS flow naming BadApp: permitted while classifying, then denied.
	if v := eval6(dp, mkV6TCP(v6A, v6B, 40000, 443, tcpFlagSYN, nil)); v != aclContinue {
		t.Fatalf("first v6 packet got %v, want provisional permit", v)
	}
	if v := eval6(dp, mkV6TCP(v6A, v6B, 40000, 443, 0x18, clientHelloBytes("x.bad.test"))); v != aclContinue {
		t.Fatalf("classifying v6 packet got %v", v)
	}
	if w.Classified != 1 {
		t.Fatalf("v6 flow not classified (Classified=%d)", w.Classified)
	}
	if v := eval6(dp, mkV6TCP(v6A, v6B, 40000, 443, 0x18, []byte("data"))); v != aclDrop {
		t.Fatalf("classified BadApp over v6 got %v, want deny", v)
	}
	if w.AppDenyFlows != 1 || w.LeakPkts != 2 {
		t.Fatalf("v6 leak accounting: flows=%d pkts=%d", w.AppDenyFlows, w.LeakPkts)
	}
	// A v6 WorkApp flow is permitted by its term.
	eval6(dp, mkV6TCP(v6A, v6B, 40001, 443, tcpFlagSYN, nil))
	eval6(dp, mkV6TCP(v6A, v6B, 40001, 443, 0x18, clientHelloBytes("y.work.test")))
	if v := eval6(dp, mkV6TCP(v6A, v6B, 40001, 443, 0x18, []byte("data"))); v != aclContinue {
		t.Fatalf("classified WorkApp over v6 got %v, want permit", v)
	}
	// G6 over v6: a classified flow is never fed again.
	fed := w.Fed
	for i := 0; i < 50; i++ {
		eval6(dp, mkV6TCP(v6A, v6B, 40001, 443, 0x18, []byte("more")))
	}
	if w.Fed != fed {
		t.Fatalf("v6 classified flow fed %d more packets", w.Fed-fed)
	}
}

// A policy commit changes a classified v6 flow's fate on its next packet.
func TestFlow6PolicyCommitNextPacket(t *testing.T) {
	dp, h, _, reg := flowRig6(t, permitAll6(), true)
	work, _ := reg.Lookup("WorkApp")
	allow := ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "allow-work", Proto: aclAnyProto, Apps: []AppID{work}, Disp: ACLPermit},
		}, HasDefault: true, DefaultPermit: false}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true, TrackFlows: true,
	}
	dp.SetACL(allow)
	eval6(dp, mkV6TCP(v6A, v6B, 41000, 443, tcpFlagSYN, nil))
	eval6(dp, mkV6TCP(v6A, v6B, 41000, 443, 0x18, clientHelloBytes("z.work.test")))
	data := mkV6TCP(v6A, v6B, 41000, 443, 0x18, []byte("d"))
	if v := eval6(dp, data); v != aclContinue {
		t.Fatalf("classified v6 flow got %v under the allow rule", v)
	}
	before := h.Stats().Active
	empty := allow
	empty.Filters = []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: false}}
	dp.SetACL(empty)
	if h.Stats().Active != before {
		t.Fatal("the ACL swap disturbed the v6 flow table")
	}
	if v := eval6(dp, data); v != aclDrop {
		t.Fatalf("v6 flow after the commit got %v, want deny", v)
	}
}

// Expiry and clear, IPv6 — including classifier state cleanup.
func TestFlow6ExpiryClearAndClassifierCleanup(t *testing.T) {
	dp, h, w, _ := flowRig6(t, permitAll6(), true)
	eval6(dp, mkV6UDP(v6A, v6B, 5000, 9999, []byte("start")))
	if h.Stats().Active != 1 || w.inFlight() != 1 {
		t.Fatalf("active=%d inflight=%d", h.Stats().Active, w.inFlight())
	}
	// Clear takes the v6 flow with it; the classifier state follows on sweep.
	if n := h.Clear(FlowFilter{}, time.Now().Unix()); n != 1 {
		t.Fatalf("cleared %d", n)
	}
	for i := 0; i < len(w.slots)/dpiSweepBudget+2; i++ {
		dp.dpiSweep()
	}
	if w.inFlight() != 0 {
		t.Fatalf("%d classifier slots leaked after a v6 clear", w.inFlight())
	}
	if w.Orphaned != 1 {
		t.Fatalf("Orphaned=%d", w.Orphaned)
	}
	// Expiry: a fresh v6 flow, clock advanced past the UDP timeout.
	eval6(dp, mkV6UDP(v6A, v6B, 5001, 9999, []byte("x")))
	base := h.ft6.epoch
	for s := int64(1); s <= 400; s++ {
		h.SweepControlPlane(base + s)
	}
	if got := h.Stats().Active; got != 0 {
		t.Fatalf("%d v6 flows survived the drain", got)
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("invariants after drain: %s", v[0])
	}
}

// Crossing first packets of one v6 conversation: exactly one record, or a
// clean mutual backout — never two, never a corrupt table.
func TestFlow6CreateRaceSameTuple(t *testing.T) {
	for round := 0; round < 30; round++ {
		ft := newFlowTable6(256, time.Now().Unix())
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				var k sessKey6
				if i%2 == 0 {
					k = makeSessKey6(flowProtoTCP, v6A, v6B, 1234, 443, 0)
				} else {
					k = makeSessKey6(flowProtoTCP, v6B, v6A, 443, 1234, 0)
				}
				if idx, _, sh, ok := ft.lookup(k); ok {
					ft.touch(ft.at(idx), idx, 5, 64, false)
					ft.release(sh)
					return
				}
				ft.create(k, 1, 5, tcpFlagSYN, true)
			}(i)
		}
		wg.Wait()
		if n := ft.active(); n > 1 {
			t.Fatalf("round %d: %d records for one v6 conversation", round, n)
		}
		if v := ft.Verify(); len(v) != 0 {
			t.Fatalf("round %d: %s", round, v[0])
		}
	}
}

// BOTH families in ONE dataplane: the point of the exercise. v4 and v6 flows
// coexist, are counted separately and together, and neither disturbs the other.
func TestFlowMixedFamiliesCoexist(t *testing.T) {
	// A rig with both nodes attached to if0.
	cfg := ACLConfig{
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}},
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:   1, HasIn: true, TrackFlows: true,
	}
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}},
		IPv6Features: []Feature{{Name: "acl6-input", Fn: AclInput6Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.AddNeighborStatic(1, 0x0b000001, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0b000000, 24, 0x0b000001, 1)
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	dp.SetACL(cfg)
	h := NewFlowTable(4096, time.Now().Unix())
	dp.InitFlowsFromHandle(h)

	cls := NewTestClassifier(map[string]string{".work.test": "WorkApp"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 128, PacketBudget: 8, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 128, 0)
	dp.InitDPI(w)

	// Interleave the two families, including a classified flow in each.
	for i := 0; i < 20; i++ {
		evalOne(dp, mkL4(0x0a000001+uint32(i), 0x0b000001, protoTCP, uint16(2000+i), 443))
		v6src := v6A
		v6src[15] = byte(0x10 + i)
		eval6(dp, mkV6TCP(v6src, v6B, uint16(3000+i), 443, tcpFlagSYN, nil))
	}
	evalOne(dp, mkPayloadPkt(0x0a000001, 0x0b000001, 2000, 443, clientHelloBytes("v4.work.test")))
	eval6(dp, mkV6TCP(v6A, v6B, 3000, 443, 0x18, clientHelloBytes("v6.work.test")))

	st := h.Stats()
	if st.V4Active != 20 || st.V6Active != 20 {
		t.Fatalf("per-family counts: v4=%d v6=%d (want 20 each)", st.V4Active, st.V6Active)
	}
	if st.Active != 40 {
		t.Fatalf("combined active = %d, want 40", st.Active)
	}
	if w.Classified != 2 {
		t.Fatalf("Classified=%d, want 2 (one per family)", w.Classified)
	}
	// One listing shows both families.
	flows, matched := h.Snapshot(FlowFilter{}, time.Now().Unix())
	if matched != 40 {
		t.Fatalf("snapshot matched %d", matched)
	}
	v4, v6 := 0, 0
	for _, f := range flows {
		if f.Src.Is4() {
			v4++
		} else {
			v6++
		}
	}
	if v4 != 20 || v6 != 20 {
		t.Fatalf("listing: %d v4, %d v6", v4, v6)
	}
	// An application view spanning both families.
	byApp, _, _ := h.Applications()
	work, _ := reg.Lookup("WorkApp")
	if c := byApp[work]; c == nil || c.Flows != 2 {
		t.Fatalf("WorkApp flows across families: %+v", c)
	}
	// A v4-addressed filter must not disturb the v6 table, and vice versa.
	_, m4 := h.Snapshot(FlowFilter{Src: mustAddr("10.0.0.1")}, time.Now().Unix())
	if m4 != 1 {
		t.Fatalf("v4 filter matched %d", m4)
	}
	_, m6 := h.Snapshot(FlowFilter{Src: mustAddr("2001:db8:1::10")}, time.Now().Unix())
	if m6 != 1 {
		t.Fatalf("v6 filter matched %d", m6)
	}
	// Clearing one family's flows leaves the other's alone.
	if n := h.Clear(FlowFilter{Src: mustAddr("2001:db8:1::10")}, time.Now().Unix()); n != 1 {
		t.Fatalf("scoped v6 clear removed %d", n)
	}
	if got := h.Stats().V4Active; got != 20 {
		t.Fatalf("the v6 clear disturbed v4: %d active", got)
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("invariants: %s", v[0])
	}
}

func mustAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

// Flow export from the REAL reclaim path, both families: a record per ended
// flow, carrying what the flow actually was. The unit tests above drive the
// exporter directly; this one proves the table calls it, once, with the right
// contents — including the classification and the deny.
func TestFlowExportFromReclaim(t *testing.T) {
	dp, h, _, reg := flowRig6(t, permitAll6(), true)
	exp := NewFlowExporter(256)
	h.SetExporter(exp)

	// A classified, application-denied v6 flow.
	bad, _ := reg.Lookup("BadApp")
	dp.SetACL(ACLConfig{
		Filters: []ACLSpec{{Name: "f", Rules: []ACLRuleSpec{
			{Name: "block", Proto: aclAnyProto, Apps: []AppID{bad}, Disp: ACLDeny},
		}, HasDefault: true, DefaultPermit: true}},
		Attach: map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:  1, HasIn: true, TrackFlows: true,
	})
	eval6(dp, mkV6TCP(v6A, v6B, 40000, 443, tcpFlagSYN, nil))
	eval6(dp, mkV6TCP(v6A, v6B, 40000, 443, 0x18, clientHelloBytes("x.bad.test")))
	eval6(dp, mkV6TCP(v6A, v6B, 40000, 443, 0x18, []byte("d"))) // denied

	// Nothing is exported while the flow lives.
	if got := exp.Stats().Emitted; got != 0 {
		t.Fatalf("%d records exported for a live flow", got)
	}
	// Clearing ends it: exactly one record, marked forced and denied.
	h.Clear(FlowFilter{}, time.Now().Unix())
	recs := exp.Drain(nil)
	if len(recs) != 1 {
		t.Fatalf("%d records for one ended flow", len(recs))
	}
	r := recs[0]
	if !r.V6 {
		t.Fatal("a v6 flow exported as v4")
	}
	if r.SrcPort != 40000 || r.DstPort != 443 || r.Proto != flowProtoTCP {
		t.Fatalf("tuple wrong: %d -> %d proto %d", r.SrcPort, r.DstPort, r.Proto)
	}
	if r.App != bad {
		t.Fatalf("application = %d (%s), want BadApp", r.App, reg.Name(r.App))
	}
	if !r.Denied {
		t.Fatal("an application-denied flow exported without the deny mark")
	}
	if r.Reason != FlowEndForced {
		t.Fatalf("end reason = %d, want forced (a clear)", r.Reason)
	}
	if r.Packets == 0 || r.Bytes == 0 {
		t.Fatalf("counters not carried: %d pkts %d bytes", r.Packets, r.Bytes)
	}
	if r.EndMilli < r.StartMilli {
		t.Fatalf("end %d before start %d", r.EndMilli, r.StartMilli)
	}

	// An idle-expired v4 flow reports idle, not forced — the two reasons an
	// operator uses to tell a timeout from an intervention.
	dp4 := aclRig(t, func() ACLConfig {
		c := ingress1([]ACLSpec{{Name: "g", HasDefault: true, DefaultPermit: true}})
		c.TrackFlows = true
		return c
	}())
	h4 := NewFlowTable(1024, time.Now().Unix())
	dp4.InitFlowsFromHandle(h4)
	exp4 := NewFlowExporter(64)
	h4.SetExporter(exp4)
	sendPkt(t, dp4, mkL4(0x0a000001, 0x0a000002, protoUDP, 5000, 53))
	base := h4.Table().epoch
	for s := int64(1); s <= 400; s++ {
		h4.SweepControlPlane(base + s)
	}
	r4 := exp4.Drain(nil)
	if len(r4) != 1 {
		t.Fatalf("%d records for one expired flow", len(r4))
	}
	if r4[0].Reason != FlowEndIdle {
		t.Fatalf("expired flow reason = %d, want idle", r4[0].Reason)
	}
	if r4[0].V6 {
		t.Fatal("a v4 flow exported as v6")
	}
}

// The v6 table has the same wheel and the same expedite: a flow the reply
// side closes is reclaimed at the closed timeout, not the established one.
func TestFlow6ReplyCloseIsReclaimedAtClosedTimeout(t *testing.T) {
	dp, h, _, _ := flowRig6(t, permitAll6(), false)
	now := h.ft6.epoch + 10
	dp.Clock = func() time.Time { return time.Unix(now, 0) }
	eval6(dp, mkV6TCP(v6A, v6B, 40000, 5201, tcpFlagSYN, nil))
	eval6(dp, mkV6TCP(v6B, v6A, 5201, 40000, tcpFlagSYN|tcpFlagACK, nil))
	eval6(dp, mkV6TCP(v6A, v6B, 40000, 5201, tcpFlagACK|tcpFlagPSH, []byte("data")))
	eval6(dp, mkV6TCP(v6B, v6A, 5201, 40000, tcpFlagRST|tcpFlagACK, nil))
	if got := h.Stats().Active; got != 1 {
		t.Fatalf("%d active flows after the handshake, want 1", got)
	}
	closedAt := now
	for s := int64(1); s <= 60 && h.Stats().Active != 0; s++ {
		now = closedAt + s
		h.SweepControlPlane(now)
	}
	if got := h.Stats().Active; got != 0 {
		t.Fatalf("a v6 flow reset by the reply side is still live 60 s later (tcpClosed timeout is %d s)", h.ft6.timeouts.tcpClosed)
	}
	if lived := now - closedAt; lived > int64(h.ft6.timeouts.tcpClosed)+2*flowTickSec {
		t.Fatalf("reclaimed %d s after the reset, want about the closed timeout (%d s)", lived, h.ft6.timeouts.tcpClosed)
	}
}

// TestFlow6NodeStampsFlowClock drives a v6 packet through the graph (not
// aclEval6 directly) on a worker whose last v4 vector is 30 s old. The flow
// clock is per worker and stamped by the ingress node; a v6 node that does
// not stamp it times every v6 flow by the last v4 vector the worker saw, so
// the new flow would be born 30 s idle. Seen on an afpacket lab whose v6
// traffic landed on a worker with no v4: no interim records, no idle expiry.
func TestFlow6NodeStampsFlowClock(t *testing.T) {
	cfg := ACLConfig{
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}},
		Attach:  map[uint16]ACLAttach{0: {Ingress: []string{"f"}}},
		MaxIf:   1, HasIn: true, TrackFlows: true,
	}
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "acl-input", Fn: AclInputFn}},
		IPv6Features: []Feature{{Name: "acl6-input", Fn: AclInput6Fn}}})
	portMAC := [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01} // mkV6's destination
	dp.SetPortMAC(0, portMAC)
	dp.AddNeighborStatic(1, 0x0b000001, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0b000000, 24, 0x0b000001, 1)
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	dp.SetACL(cfg)
	now := time.Now().Unix()
	h := NewFlowTable(4096, now)
	dp.InitFlowsFromHandle(h)
	dp.Clock = func() time.Time { return time.Unix(now, 0) }

	// A v4 vector at T stamps the worker's clock.
	v4 := mkL4(0x0a000001, 0x0b000001, protoTCP, 2000, 443)
	copy(v4[0:6], portMAC[:])
	if out, _ := inject(t, dp, 0, v4); out == nil {
		t.Fatal("v4 packet was not forwarded")
	}
	// 30 s later the only traffic is v6.
	now += 30
	if out, _ := inject(t, dp, 0, mkV6TCP(v6A, v6B, 3000, 443, tcpFlagSYN, nil)); out == nil {
		t.Fatal("v6 packet was not forwarded")
	}
	flows, _ := h.Snapshot(FlowFilter{Src: netip.AddrFrom16(v6A)}, now)
	if len(flows) != 1 {
		t.Fatalf("v6 flows = %d, want 1", len(flows))
	}
	if f := flows[0]; f.AgeSec != 0 || f.IdleSec != 0 {
		t.Fatalf("v6 flow born age=%ds idle=%ds: the v6 node timed it by the worker's last v4 vector", f.AgeSec, f.IdleSec)
	}
}
