package dataplane

import (
	"bytes"
	"testing"

	"github.com/atoonk/teraplane/internal/lacp"
)

// slowLog records what the dataplane hands to the LACP side.
type slowLog struct {
	ports  []uint16
	frames [][]byte
}

func (s *slowLog) SlowFrame(port uint16, frame []byte) {
	s.ports = append(s.ports, port)
	s.frames = append(s.frames, append([]byte(nil), frame...))
}

func mkLACPDU(src [6]byte) []byte {
	return lacp.PDU{Actor: lacp.Info{SystemPriority: 32768, System: src, Key: 1, Port: 1,
		State: lacp.Activity | lacp.Aggregation}}.AppendFrame(nil, src)
}

var lacpTestBondMAC = [6]byte{2, 0xb0, 0xbd, 0, 0, 1}

// echoVia sends an echo request for the bond's address in on a member and
// reports whether the bond answered.
func echoVia(t *testing.T, dp *Dataplane, member uint16) bool {
	t.Helper()
	out, _ := inject(t, dp, member, mkEchoReq(lacpTestBondMAC, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0, 0x0a000902, 0x0a000901))
	return out != nil
}

// An LACP bond accepts frames only on the members LACP is collecting on. It
// starts closed, each member opens on its own, and the frames turned away are
// counted under their own reason and on the member they arrived on.
func TestLACPBondReceiveGate(t *testing.T) {
	dp, bondIf, _ := bondRig(t, 3)
	if !dp.SetBondLACP(bondIf, true, nil) {
		t.Fatal("SetBondLACP refused a bond")
	}
	for m := uint16(0); m < 3; m++ {
		if echoVia(t, dp, m) {
			t.Fatalf("member %d answered before LACP placed it in the bundle", m)
		}
	}
	if got := dp.Drops[ErrLACPNotCollecting]; got != 3 {
		t.Fatalf("lacp-not-collecting = %d, want 3 (drops: %v)", got, dropNames(dp))
	}
	for m := uint16(0); m < 3; m++ {
		if dp.RxPerPort[m] != 1 {
			t.Errorf("member %d: %d frames counted on the port, want 1 (a refused frame is still a received one)", m, dp.RxPerPort[m])
		}
	}
	if dp.RxPerIf[bondIf] != 0 {
		t.Errorf("the bond counted %d received frames while closed", dp.RxPerIf[bondIf])
	}

	dp.SetBondLACP(bondIf, true, []uint16{1})
	if got := dp.BondCollecting(bondIf); len(got) != 1 || got[0] != 1 {
		t.Fatalf("collecting = %v, want [1]", got)
	}
	if !echoVia(t, dp, 1) {
		t.Fatalf("member 1 is collecting but the bond did not answer (drops: %v)", dropNames(dp))
	}
	if echoVia(t, dp, 0) || echoVia(t, dp, 2) {
		t.Fatal("a member outside the bundle delivered a frame")
	}

	// A member that is not one of the bond's cannot be named into it.
	dp.SetBondLACP(bondIf, true, []uint16{1, 3})
	if got := dp.BondCollecting(bondIf); len(got) != 1 || got[0] != 1 {
		t.Fatalf("collecting = %v after naming a non-member, want [1]", got)
	}

	// Back to a static bond: every member accepts again.
	dp.SetBondLACP(bondIf, false, nil)
	for m := uint16(0); m < 3; m++ {
		if !echoVia(t, dp, m) {
			t.Fatalf("member %d refused a frame after LACP was turned off", m)
		}
	}
	if dp.BondCollecting(bondIf) != nil {
		t.Error("a static bond reports collecting members")
	}
	if dp.SetBondLACP(3, true, nil) {
		t.Error("SetBondLACP accepted an interface that is not a bond")
	}
}

// A static bond is untouched by all of this: any member accepts, and nothing
// is gated when another bond on the same router runs LACP.
func TestStaticBondHasNoGate(t *testing.T) {
	dp, _, _ := bondRig(t, 2)
	for m := uint16(0); m < 2; m++ {
		if !echoVia(t, dp, m) {
			t.Fatalf("static bond: member %d refused a frame (drops: %v)", m, dropNames(dp))
		}
	}
	if len(dp.lacpRx) != 0 {
		t.Errorf("a static bond allocated the LACP table (%d entries)", len(dp.lacpRx))
	}
}

// Slow-protocol frames on an LACP member go to the sink with the physical
// port, whether or not the member is collecting, and nowhere else.
func TestLACPSlowFramesReachTheSink(t *testing.T) {
	dp, bondIf, ingress := bondRig(t, 2)
	var log slowLog
	dp.SetSlowSink(&log)
	pdu := mkLACPDU([6]byte{2, 0xcc, 0, 0, 0, 1})

	// Static bond, and a port that is in no bond: not ours to consume.
	inject(t, dp, 0, pdu)
	inject(t, dp, ingress, pdu)
	if len(log.frames) != 0 {
		t.Fatalf("%d slow frames delivered from a static bond or a plain port", len(log.frames))
	}
	if dp.Drops[ErrLocalConsumed] != 0 {
		t.Fatalf("a slow frame on a static bond was counted as consumed (drops: %v)", dropNames(dp))
	}

	dp.SetBondLACP(bondIf, true, nil)
	inject(t, dp, 1, pdu) // blocked member: LACP is the one thing it accepts
	dp.SetBondLACP(bondIf, true, []uint16{0, 1})
	inject(t, dp, 0, pdu)
	if len(log.frames) != 2 || log.ports[0] != 1 || log.ports[1] != 0 {
		t.Fatalf("delivered from ports %v, want [1 0]", log.ports)
	}
	for i, f := range log.frames {
		if !bytes.Equal(f, pdu) {
			t.Errorf("frame %d reached the sink changed", i)
		}
	}
	if dp.Drops[ErrLocalConsumed] != 2 || dp.Drops[ErrLACPNotCollecting] != 0 {
		t.Errorf("drops = %v, want two local-consumed and nothing else", dropNames(dp))
	}
	// A plain port stays a plain port.
	inject(t, dp, ingress, pdu)
	if len(log.frames) != 2 {
		t.Error("a slow frame on a port outside the bond reached the sink")
	}

	// With nobody listening the frame is not consumed, and not delivered.
	dp.SetSlowSink(nil)
	inject(t, dp, 0, pdu)
	if dp.Drops[ErrLocalConsumed] != 2 {
		t.Errorf("a slow frame was consumed with no sink attached")
	}
}

// A bond that is a bridge port must not switch LACPDUs into the domain, and a
// member outside the bundle must neither be learned from nor flooded from.
func TestLACPBridgedBond(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	for i := 0; i < 3; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
	}
	acc := dp.AddInterface(2, 0)
	bondIf := dp.AddBond(lacpTestBondMAC, []uint16{0, 1})
	dp.SetInterfaceL2Bridge(bondIf, 1)
	dp.SetInterfaceL2Bridge(acc, 1)
	var log slowLog
	dp.SetSlowSink(&log)
	dp.SetBondLACP(bondIf, true, []uint16{0})
	dp.SetBondActive(bondIf, []uint16{0})

	outs, _ := injectAll(t, dp, 0, mkLACPDU([6]byte{2, 0xcc, 0, 0, 0, 1}))
	if len(outs) != 0 {
		t.Fatalf("an LACPDU was bridged out %d ports", len(outs))
	}
	if len(log.frames) != 1 {
		t.Fatalf("%d LACPDUs reached the sink, want 1", len(log.frames))
	}

	bcast := mkV4Flow(0x0a000520, 0x0a000510, 1, 9, 17)
	copy(bcast[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(bcast[6:12], []byte{0x0a, 0, 0, 0, 0, 0x10})
	if outs, _ := injectAll(t, dp, 1, bcast); len(outs) != 0 {
		t.Fatalf("a broadcast on a member outside the bundle was flooded out %d ports", len(outs))
	}
	if dp.Drops[ErrLACPNotCollecting] != 1 {
		t.Fatalf("drops = %v, want one lacp-not-collecting", dropNames(dp))
	}
	outs, metas := injectAll(t, dp, 0, bcast)
	if len(outs) != 1 || metas[0].OutputIf != 2 {
		t.Fatalf("a broadcast on the collecting member went out %d ports, want the access port only", len(outs))
	}
}

// Tagged frames for a bond subinterface are gated on the member like any
// other frame.
func TestLACPBondSubinterface(t *testing.T) {
	dp, bondIf, _ := bondRig(t, 2)
	sub := dp.AddBondSubif(bondIf, 100)
	dp.SetInterfaceAddr(sub, 0x0a000701)
	dp.SetBondLACP(bondIf, true, []uint16{0})
	dp.SetBondActive(bondIf, []uint16{0})
	echo := mkEchoReq(lacpTestBondMAC, [6]byte{2, 0, 0, 0, 0, 0x55}, 100, 0x0a000705, 0x0a000701)
	if out, _ := inject(t, dp, 1, echo); out != nil {
		t.Fatal("a tagged frame on a member outside the bundle was answered")
	}
	out, meta := inject(t, dp, 0, echo)
	if out == nil {
		t.Fatalf("a tagged frame on the collecting member was not answered (drops: %v)", dropNames(dp))
	}
	if meta.OutputIf != 0 {
		t.Errorf("the reply left on port %d, want the one distributing member 0", meta.OutputIf)
	}
}

// A member change on an LACP bond: the member that stays keeps its place, the
// one that joins waits for its own negotiation, and the one that leaves is an
// ordinary port again.
func TestLACPMemberChange(t *testing.T) {
	dp, bondIf, _ := bondRig(t, 3) // members 0,1,2; port 3 is the routed ingress
	dp.SetBondLACP(bondIf, true, []uint16{0, 1})
	dp.SetBondActive(bondIf, []uint16{0, 1})

	// 1 leaves, 2 stays (it was never collecting), 0 stays.
	if !dp.SetBondMembers(bondIf, []uint16{0, 2}) {
		t.Fatal("SetBondMembers failed")
	}
	if got := dp.BondCollecting(bondIf); len(got) != 1 || got[0] != 0 {
		t.Fatalf("collecting = %v after the change, want [0]", got)
	}
	if got := dp.BondActive(bondIf); len(got) != 1 || got[0] != 0 {
		t.Fatalf("active = %v after the change, want [0]: a member change must not put an un-negotiated link in the bundle", got)
	}
	if !echoVia(t, dp, 0) {
		t.Fatal("the member that stayed lost its place")
	}
	if echoVia(t, dp, 2) {
		t.Fatal("a member that has not negotiated delivered a frame")
	}
	if dp.lacpRx[1] != lacpRxOff {
		t.Fatalf("the member that left still carries the LACP gate (%d)", dp.lacpRx[1])
	}
	// The removed port no longer hands its slow frames to the bond's LACP.
	var log slowLog
	dp.SetSlowSink(&log)
	inject(t, dp, 1, mkLACPDU([6]byte{2, 0xcc, 0, 0, 0, 1}))
	if len(log.frames) != 0 {
		t.Error("an LACPDU on the removed member reached the sink")
	}

	// A new member joins closed.
	dp.SetBondMembers(bondIf, []uint16{0, 1, 2})
	if dp.lacpRx[1] != lacpRxBlocked {
		t.Fatalf("a member that joined an LACP bond starts in state %d, want blocked", dp.lacpRx[1])
	}
	if echoVia(t, dp, 1) {
		t.Fatal("a member that just joined delivered a frame")
	}

	// A static bond keeps its rule: all members active after a change.
	sdp, sbond, _ := bondRig(t, 3)
	sdp.SetBondMembers(sbond, []uint16{0, 1})
	if got := sdp.BondActive(sbond); len(got) != 2 {
		t.Fatalf("static bond: active = %v after a member change, want both", got)
	}
}

// The scalar pipeline makes the same decisions.
func TestLACPScalarPath(t *testing.T) {
	dp, bondIf, _ := bondRig(t, 2)
	var log slowLog
	dp.SetSlowSink(&log)
	dp.SetBondLACP(bondIf, true, []uint16{0})
	dp.SetBondActive(bondIf, []uint16{0})
	run := func(port uint16, pkt []byte) {
		t.Helper()
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), port)
		dp.forwardOne(id, nil)
	}
	free := dp.Pool.NumFree()
	echo := mkEchoReq(lacpTestBondMAC, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0, 0x0a000902, 0x0a000901)
	pdu := mkLACPDU([6]byte{2, 0xcc, 0, 0, 0, 1})

	run(1, echo)
	if dp.Drops[ErrLACPNotCollecting] != 1 || dp.RxPerPort[1] != 1 {
		t.Fatalf("blocked member: drops %v, port count %d; want one lacp-not-collecting, counted on the port", dropNames(dp), dp.RxPerPort[1])
	}
	run(1, pdu)
	run(0, pdu)
	if len(log.ports) != 2 || log.ports[0] != 1 || log.ports[1] != 0 {
		t.Fatalf("slow frames delivered from %v, want [1 0]", log.ports)
	}
	if dp.Drops[ErrLocalConsumed] != 2 {
		t.Fatalf("drops = %v, want two local-consumed", dropNames(dp))
	}
	before := dp.Drops[ErrLACPNotCollecting]
	run(0, echo)
	if dp.Drops[ErrLACPNotCollecting] != before {
		t.Fatal("the collecting member was gated")
	}
	if got := dp.Pool.NumFree(); got != free {
		t.Errorf("%d buffers free, started with %d: a path leaked", got, free)
	}
}

// The router's own LACPDUs go out the member they name, and an armed capture
// on the bond shows them: they are the first thing to look at when a bundle
// will not form.
func TestTxSlowIsSentAndCaptured(t *testing.T) {
	dp, _, _ := bondRig(t, 2)
	sink := &portSink{}
	dp.Sink = sink
	a, b := mkLACPDU([6]byte{2, 0, 0, 0, 0, 1}), mkLACPDU([6]byte{2, 0, 0, 0, 0, 2})
	frames := []RawFrame{{Port: 0, Data: a}, {Port: 1, Data: b}}

	dp.TxSlow(frames) // no capture armed
	if len(sink.writes) != 1 || len(sink.writes[0]) != 2 || sink.writes[0][0] != 0 || sink.writes[0][1] != 1 {
		t.Fatalf("sink writes %v, want one write to ports [0 1]", sink.writes)
	}
	if got := dp.DrainCapture(); len(got) != 0 {
		t.Fatalf("%d frames captured with no capture armed", len(got))
	}
	if dp.TxPerIf[0] != 1 || dp.TxPerIf[1] != 1 {
		t.Errorf("per-port tx %v, want one frame on each member", dp.TxPerIf)
	}

	dp.ArmCapture(CaptureTargets{Ports: []uint16{1}}, CaptureFilter{}, 10)
	dp.TxSlow(frames)
	got := dp.DrainCapture()
	if len(got) != 1 || !bytes.Equal(got[0].Data, b) {
		t.Fatalf("captured %d frames on member 1, want its LACPDU and only it", len(got))
	}
	dp.ArmCapture(CaptureTargets{Ports: []uint16{0, 1}}, CaptureFilter{Dir: CapIn}, 10)
	dp.TxSlow(frames)
	if got := dp.DrainCapture(); len(got) != 0 {
		t.Fatalf("an inbound-only capture took %d transmitted frames", len(got))
	}
	dp.DisarmCapture()
}

// An LACP bond with no member in the bundle sends nothing of its own: not
// the ARP request it would use to resolve a neighbor, not a gratuitous ARP,
// not an unsolicited neighbor advertisement, not a control-plane frame. Each
// is addressed to a member port (the first member when none is active), and
// that member has no LACP agreement. LACP itself still goes out.
func TestLACPBondSendsNothingOutsideTheBundle(t *testing.T) {
	dp, bondIf, ingress := bondRig(t, 2)
	sink := &portSink{}
	dp.Sink = sink
	sent := func() (n int) {
		for _, w := range sink.writes {
			n += len(w)
		}
		sink.writes = nil
		return n
	}
	own := func() {
		dp.sendArpRequest(bondIf, 0x0a000963)
		dp.SendGratuitousArp(bondIf)
		dp.RunPending()
		ip := make([]byte, 60)
		ip[12], ip[13] = 0x08, 0x00
		dp.TxRaw(0, ip) // what the Linux control plane would send for the bond
		dp.TxRaw(1, ip)
	}

	// Static: the bond's own frames go out whatever the members' state, but
	// for the announcement of its addresses: a bond with no member to send on
	// has nobody to tell, and says it when it comes up.
	dp.SetBondActive(bondIf, nil)
	own()
	if n := sent(); n != 3 {
		t.Fatalf("static bond, no member up: %d of its own frames sent, want 3 (drops: %v)", n, dropNames(dp))
	}
	if dp.Drops[ErrLACPNotDistributing] != 0 {
		t.Fatalf("a static bond counted lacp-not-distributing: %v", dropNames(dp))
	}

	// LACP, nobody in the bundle.
	dp.SetBondLACP(bondIf, true, nil)
	dp.SetBondActive(bondIf, nil)
	free := dp.Pool.NumFree()
	own()
	if n := sent(); n != 0 {
		t.Fatalf("LACP bond with no bundle: %d of its own frames reached the wire", n)
	}
	if got := dp.Drops[ErrLACPNotDistributing]; got != 3 {
		t.Fatalf("lacp-not-distributing = %d, want 3: the announcement is not made at all (drops: %v)", got, dropNames(dp))
	}
	if dp.Pool.NumFree() != free {
		t.Fatalf("buffers leaked: %d free, was %d", dp.Pool.NumFree(), free)
	}
	// A routed packet for the bond is counted under the same reason (a
	// static bond with every member down counts it as no-interface).
	noIf := dp.Drops[ErrNoInterface]
	if out, _ := inject(t, dp, ingress, mkV4Flow(0x01020304, flowSrc(1), 1024, 80, 6)); out != nil {
		t.Fatal("a routed packet left an LACP bond with no bundle")
	}
	dp.Sink = sink
	if got := dp.Drops[ErrLACPNotDistributing]; got != 4 || dp.Drops[ErrNoInterface] != noIf {
		t.Fatalf("routed packet: lacp-not-distributing = %d, want 4; no-interface +%d, want +0", got, dp.Drops[ErrNoInterface]-noIf)
	}
	// LACP's own frames pass, on both members.
	pdu := mkLACPDU([6]byte{2, 0, 0, 0, 0, 1})
	dp.TxSlow([]RawFrame{{Port: 0, Data: pdu}, {Port: 1, Data: pdu}})
	if n := sent(); n != 2 {
		t.Fatalf("%d LACPDUs sent on members outside the bundle, want 2", n)
	}

	// A member that collects but does not distribute yet receives, and the
	// answer has no member to leave by: dropped under the same reason, not
	// handed to the sink with the bond's ID for a port.
	dp.SetBondLACP(bondIf, true, []uint16{1})
	before := dp.Drops[ErrLACPNotDistributing]
	if echoVia(t, dp, 1) {
		t.Fatal("an echo was answered with no member distributing")
	}
	dp.Sink = sink // inject's TxHook path leaves the sink in place; be explicit
	if n := sent(); n != 0 || dp.Drops[ErrLACPNotDistributing] != before+1 {
		t.Fatalf("the reply: %d frames to the sink, lacp-not-distributing +%d; want 0 and +1", n, dp.Drops[ErrLACPNotDistributing]-before)
	}

	// Member 1 joins the bundle: the bond's own frames leave by it, and
	// member 0 stays shut.
	dp.SetBondActive(bondIf, []uint16{1})
	before = dp.Drops[ErrLACPNotDistributing]
	own()
	var ports []uint16
	for _, w := range sink.writes {
		ports = append(ports, w...)
	}
	sink.writes = nil
	if len(ports) != 3 {
		t.Fatalf("one member distributing: frames left on ports %v, want three on port 1", ports)
	}
	for _, p := range ports {
		if p != 1 {
			t.Fatalf("a frame left on port %d, which is not in the bundle (%v)", p, ports)
		}
	}
	if got := dp.Drops[ErrLACPNotDistributing] - before; got != 1 {
		t.Fatalf("lacp-not-distributing +%d, want +1 (the control-plane frame for member 0)", got)
	}

	// LACP off: no gate left behind.
	dp.SetBondLACP(bondIf, false, nil)
	dp.SetBondActive(bondIf, nil)
	own()
	if n := sent(); n != 3 {
		t.Fatalf("after LACP was turned off: %d frames sent, want 3 (no announcement without a member to send on)", n)
	}

	// A member that leaves an LACP bond is an ordinary port again.
	dp.SetBondLACP(bondIf, true, nil)
	dp.SetBondActive(bondIf, nil)
	dp.SetBondMembers(bondIf, []uint16{0})
	if dp.lacpTx[1] {
		t.Fatal("the member that left still carries the transmit gate")
	}
	if !dp.lacpTx[0] {
		t.Fatal("the member that stayed lost the transmit gate")
	}
}

// TestBondTwinFramesHashToAMember: a frame the Linux control plane sends for
// a bond names the bond, not a port. It leaves on the member its flow hashes
// to (one member per flow, tagged or not), only on members in the bundle, and
// with no member to send on it is dropped under the bond's own reason.
func TestBondTwinFramesHashToAMember(t *testing.T) {
	dp, bondIf, _ := bondRig(t, 2)
	sink := &portSink{}
	dp.Sink = sink
	// The member each frame was sent on, in order; none means not sent.
	sentOn := func() (ports []uint16) {
		for _, w := range sink.writes {
			ports = append(ports, w...)
		}
		sink.writes = nil
		return ports
	}
	tagged := func(f []byte, vid uint16) []byte {
		out := append(append([]byte(nil), f[:12]...), 0x81, 0x00, byte(vid>>8), byte(vid))
		return append(out, f[12:]...)
	}

	byPort := map[uint16]int{}
	for i := 0; i < 64; i++ {
		f := mkV4Flow(0x0a000902, 0x0a000901, uint16(20000+i), 179, 6)
		dp.TxRaw(bondIf, f)
		dp.TxRaw(bondIf, f)
		dp.TxRaw(bondIf, tagged(f, 100))
		got := sentOn()
		if len(got) != 3 || got[0] > 1 || got[1] != got[0] || got[2] != got[0] {
			t.Fatalf("flow %d: sent on %v, want one member three times", i, got)
		}
		byPort[got[0]]++
	}
	if byPort[0] == 0 || byPort[1] == 0 {
		t.Fatalf("64 flows from the twin all left on one member: %v", byPort)
	}
	if dp.TxPerIf[0]+dp.TxPerIf[1] != 192 {
		t.Fatalf("tx counted on the members: %d + %d, want 192", dp.TxPerIf[0], dp.TxPerIf[1])
	}
	// What is not IP (the twin's ARP) has no flow: it goes out, on a member.
	arp := make([]byte, 60)
	arp[12], arp[13] = 0x08, 0x06
	dp.TxRaw(bondIf, arp)
	if got := sentOn(); len(got) != 1 || got[0] > 1 {
		t.Fatalf("the twin's ARP was sent on %v, want one member", got)
	}

	// A static bond with one member down: everything on the other.
	dp.SetBondActive(bondIf, []uint16{1})
	for i := 0; i < 64; i++ {
		dp.TxRaw(bondIf, mkV4Flow(0x0a000902, 0x0a000901, uint16(20000+i), 179, 6))
	}
	for _, p := range sentOn() {
		if p != 1 {
			t.Fatalf("a twin frame left on member %d, which is down", p)
		}
	}
	// No member at all: dropped as a routed packet would be.
	dp.SetBondActive(bondIf, nil)
	free := dp.Pool.NumFree()
	dp.TxRaw(bondIf, arp)
	if got := sentOn(); len(got) != 0 || dp.Drops[ErrNoInterface] != 1 || dp.Drops[ErrLACPNotDistributing] != 0 {
		t.Fatalf("static bond, no member: sent on %v, drops %v; want no-interface 1", got, dropNames(dp))
	}

	// LACP: nothing while no member is in the bundle, counted as LACP's.
	dp.SetBondLACP(bondIf, true, nil)
	dp.SetBondActive(bondIf, nil)
	dp.TxRaw(bondIf, arp)
	dp.TxRaw(bondIf, mkV4Flow(0x0a000902, 0x0a000901, 20000, 179, 6))
	if got := sentOn(); len(got) != 0 || dp.Drops[ErrLACPNotDistributing] != 2 || dp.Drops[ErrNoInterface] != 1 {
		t.Fatalf("LACP bond, no bundle: sent on %v, drops %v; want lacp-not-distributing 2", got, dropNames(dp))
	}
	if dp.Pool.NumFree() != free {
		t.Fatalf("buffers leaked: %d free, was %d", dp.Pool.NumFree(), free)
	}
	// Member 0 joins the bundle: the twin's frames use it and only it.
	dp.SetBondLACP(bondIf, true, []uint16{0})
	dp.SetBondActive(bondIf, []uint16{0})
	for i := 0; i < 64; i++ {
		dp.TxRaw(bondIf, mkV4Flow(0x0a000902, 0x0a000901, uint16(20000+i), 179, 6))
	}
	got := sentOn()
	for _, p := range got {
		if p != 0 {
			t.Fatalf("a twin frame left on member %d, which is not in the bundle", p)
		}
	}
	if len(got) != 64 {
		t.Fatalf("%d of 64 twin frames sent on the one bundled member (drops: %v)", len(got), dropNames(dp))
	}
}
