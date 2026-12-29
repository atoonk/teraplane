package dataplane

import (
	"testing"
	"time"
)

// A PCP pin is a mapping reference that belongs to no session. These tests
// are about the accounting that has to survive that: the port is held past
// every idle timeout, returned exactly once on unpin, charged to the
// subscriber's quotas like any other mapping, and Verify agrees at every step.

func pinRig(t *testing.T) (*Dataplane, *CGStoreHandle) {
	t.Helper()
	h := NewCGStore(1024, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "subs",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: 0, Pool: []NATExtRange{{Lo: natExt, Hi: natExt}}}},
	}
	cfg.SetCGStore(h)
	return natRig(t, cfg), h
}

func pinVerify(t *testing.T, h *CGStoreHandle, when string) {
	t.Helper()
	if v := h.verifyAtRest(); len(v) != 0 {
		t.Fatalf("%s: store invariants broken: %v", when, v)
	}
}

func TestPCPPinHoldsPortPastIdle(t *testing.T) {
	dp, h := pinRig(t)
	res, st := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 5000, PreferPort: 40000})
	if st != CGPinOK {
		t.Fatalf("pin refused: %v", st)
	}
	if res.ExtAddr != natExt || res.ExtPort != 40000 || !res.Created {
		t.Fatalf("pin granted %08x:%d created=%v, want %08x:40000 created", res.ExtAddr, res.ExtPort, res.Created, natExt)
	}
	if h.PinnedMappings() != 1 {
		t.Fatalf("pinned gauge %d, want 1", h.PinnedMappings())
	}
	pinVerify(t, h, "after pin")

	// The point of the mapping: an unsolicited inbound packet to the pinned
	// external port reaches the inside host through endpoint-independent
	// filtering, and that creates an ordinary session on the mapping.
	back, _ := natInject(t, dp, 1, mkUDPPol(wanHost, natExt, 9999, 40000))
	if back == nil {
		t.Fatalf("inbound to the pinned port was dropped: %v", dp.Drops)
	}
	if h.Active() != 1 {
		t.Fatalf("inbound created %d sessions, want 1", h.Active())
	}
	pinVerify(t, h, "after inbound")

	// Every idle timeout the store has is under an hour. Long after that the
	// session is gone and the mapping, with its port, is still here.
	now := h.st.nowSec(time.Now().UnixNano())
	settle(h, now, 2*3600)
	if h.Active() != 0 {
		t.Fatalf("session did not expire: %d live", h.Active())
	}
	if n := h.st.mappings.live(); n != 1 {
		t.Fatalf("pinned mapping was freed with its last session: %d live mappings", n)
	}
	if used := h.st.ports.used()[natExt].Used; used != 1 {
		t.Fatalf("pinned port not held: %d ports in use, want 1", used)
	}
	subs, _ := h.Subscribers(10)
	if len(subs) != 1 || subs[0].Ports != 1 || subs[0].Sessions != 1 {
		t.Fatalf("subscriber accounting with a pin and no sessions: %+v, want ports=1 sessions=1 (the pin)", subs)
	}
	pinVerify(t, h, "after expiry")

	// Inbound still works on the pinned mapping after its sessions expired.
	if back, _ := natInject(t, dp, 1, mkUDPPol(wanHost, natExt, 9999, 40000)); back == nil {
		t.Fatalf("inbound to the pinned port dropped after idle: %v", dp.Drops)
	}
	settle(h, now+2*3600, 2*3600)

	h.UnpinMapping(res.MapIdx, res.SubIdx)
	if n := h.st.mappings.live(); n != 0 {
		t.Fatalf("mapping still live after unpin: %d", n)
	}
	if used := h.st.ports.used()[natExt].Used; used != 0 {
		t.Fatalf("port not returned on unpin: %d in use", used)
	}
	if h.PinnedMappings() != 0 {
		t.Fatalf("pinned gauge %d after unpin, want 0", h.PinnedMappings())
	}
	if _, total := h.Subscribers(10); total != 0 {
		t.Fatalf("subscriber record not reaped after unpin: %d", total)
	}
	pinVerify(t, h, "after unpin")

	// A second unpin of the same lease is a no-op, not a double free.
	h.UnpinMapping(res.MapIdx, res.SubIdx)
	pinVerify(t, h, "after double unpin")
}

func TestPCPPinAdoptsDynamicMapping(t *testing.T) {
	dp, h := pinRig(t)
	ext := extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 6000, 53))

	res, st := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 6000, PreferPort: 41000})
	if st != CGPinOK {
		t.Fatalf("pin refused: %v", st)
	}
	if res.ExtPort != ext || res.Created {
		t.Fatalf("pin on an existing mapping got port %d created=%v, want the flow's %d, not created", res.ExtPort, res.Created, ext)
	}
	if used := h.st.ports.used()[natExt].Used; used != 1 {
		t.Fatalf("adopting a mapping consumed a port: %d in use", used)
	}
	pinVerify(t, h, "after adopt")

	// A second lease on the same socket is refused and leaves the count alone.
	if _, st := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 6000}); st != CGPinAlreadyPinned {
		t.Fatalf("second pin on the same socket: %v, want already-pinned", st)
	}
	pinVerify(t, h, "after refused second pin")

	now := h.st.nowSec(time.Now().UnixNano())
	settle(h, now, 2*3600)
	if h.st.mappings.live() != 1 {
		t.Fatal("adopted mapping freed when the flow that created it expired")
	}
	h.UnpinMapping(res.MapIdx, res.SubIdx)
	if h.st.mappings.live() != 0 || h.st.ports.used()[natExt].Used != 0 {
		t.Fatal("unpin of an adopted mapping did not free it")
	}
	pinVerify(t, h, "after unpin")
}

func TestPCPPinQuotas(t *testing.T) {
	_, h := pinRig(t)
	h.SetLimits(0, 1)
	a, st := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 1})
	if st != CGPinOK {
		t.Fatalf("first pin: %v", st)
	}
	if _, st := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 2}); st != CGPinPortQuota {
		t.Fatalf("pin over the port quota: %v, want port-quota", st)
	}
	pinVerify(t, h, "after port-quota refusal")
	h.UnpinMapping(a.MapIdx, a.SubIdx)

	h.SetLimits(1, 0)
	a, st = h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 1})
	if st != CGPinOK {
		t.Fatalf("first pin: %v", st)
	}
	if _, st := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 2}); st != CGPinSessionQuota {
		t.Fatalf("pin over the session quota: %v, want session-quota", st)
	}
	pinVerify(t, h, "after session-quota refusal")
	h.UnpinMapping(a.MapIdx, a.SubIdx)
	pinVerify(t, h, "after unpin")
}

// clear nat sessions drops sessions; a pinned mapping is not a session and
// survives it. The runner drops leases first when the operator means both.
func TestPCPPinSurvivesClear(t *testing.T) {
	dp, h := pinRig(t)
	res, st := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 5000, PreferPort: 40000})
	if st != CGPinOK {
		t.Fatalf("pin refused: %v", st)
	}
	if back, _ := natInject(t, dp, 1, mkUDPPol(wanHost, natExt, 9999, 40000)); back == nil {
		t.Fatalf("inbound dropped: %v", dp.Drops)
	}
	if n := h.Clear(0, nil); n != 1 {
		t.Fatalf("clear removed %d sessions, want 1", n)
	}
	if h.st.mappings.live() != 1 {
		t.Fatal("clear freed the pinned mapping")
	}
	pinVerify(t, h, "after clear")
	h.UnpinMapping(res.MapIdx, res.SubIdx)
	if h.st.mappings.live() != 0 {
		t.Fatal("unpin after clear did not free the mapping")
	}
	pinVerify(t, h, "after unpin")
}

// With dynamic port blocks the pin lands inside the subscriber's block, and
// with deterministic mode inside the subscriber's computed range, so a PCP
// port is attributable exactly like a dynamic one.
func TestPCPPinInsideBlockAndDetRange(t *testing.T) {
	_, h := pinRig(t)
	h.SetPortBlocks(128, 10, 512, nil)
	res, st := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 5000, PreferPort: 40000})
	if st != CGPinOK {
		t.Fatalf("pin with blocks: %v", st)
	}
	blk := h.st.subs.at(res.SubIdx)
	if blk.blkAddr.Load() != natExt {
		t.Fatalf("subscriber holds no block on %08x after a pin", natExt)
	}
	pinVerify(t, h, "block pin")
	h.UnpinMapping(res.MapIdx, res.SubIdx)
	pinVerify(t, h, "block unpin")

	_, h2 := pinRig(t)
	if err := h2.SetDeterministic(DetSpec{
		From: []NATExtRange{{Lo: 0x0a000000, Hi: 0x0a0000ff}}, Addrs: []uint32{natExt},
		PortLo: 1024, PortHi: 65535, BlocksPerAddr: 256, PortsPerSub: 252,
	}); err != nil {
		t.Fatalf("SetDeterministic: %v", err)
	}
	_, lo, hi, ok := h2.DetForward(lanHost)
	if !ok {
		t.Fatal("no deterministic range for the subscriber")
	}
	res, st = h2.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 5000, PreferPort: 40000})
	if st != CGPinOK {
		t.Fatalf("deterministic pin: %v", st)
	}
	if res.ExtPort < lo || res.ExtPort > hi {
		t.Fatalf("deterministic pin got port %d outside the subscriber's range %d-%d", res.ExtPort, lo, hi)
	}
	pinVerify(t, h2, "det pin")
	h2.UnpinMapping(res.MapIdx, res.SubIdx)
	pinVerify(t, h2, "det unpin")
}

func TestMasqRuleFor(t *testing.T) {
	rules := []NATMasqRule{
		{Name: "vpc", Prefix: 0x0a000000, Mask: 0xffffff00, Table: 7, Scoped: true},
		{Name: "any", Prefix: 0x0a000000, Mask: 0xff000000},
	}
	if r := MasqRuleFor(rules, 0x0a000005, 7); r == nil || r.Name != "vpc" {
		t.Fatalf("scoped match: %+v", r)
	}
	if r := MasqRuleFor(rules, 0x0a000005, 0); r == nil || r.Name != "any" {
		t.Fatalf("unscoped fallback: %+v", r)
	}
	if r := MasqRuleFor(rules, 0x0b000005, 0); r != nil {
		t.Fatalf("non-subscriber matched %+v", r)
	}
}
