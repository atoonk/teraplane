package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

// A range taken out of a masquerade rule (the store is kept: same external)
// leaves its sessions in the table until the commit that removed it has
// succeeded. Meanwhile a packet to one of them is not translated back, from
// the remote the session was for or any other, and the store is not changed;
// then ClearUncovered ends them. A range still in the rule keeps its mapping.
func TestNATRemovedPrefixClosesItsSessions(t *testing.T) {
	h := NewCGStore(4096, wholeRange(natExt), nil)
	two := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{
			{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}, // 10.0.0.0/24 (lanHost)
			{Name: "lan", Prefix: 0x0a010000, Mask: 0xffff0000, ExtAddr: natExt}, // 10.1.0.0/16
		}}
	two.SetCGStore(h)
	dp := natRig(t, two)
	kept := uint32(0x0a010005) // 10.1.0.5, in the range that stays
	dp.AddNeighborStatic(0, kept, [6]byte{2, 2, 2, 2, 2, 6})
	dp.AddRouteV4(0x0a010000, 16, kept, 0)
	mapOut := func(src uint32) (uint32, uint16) {
		out, _ := natInject(t, dp, 0, mkUDPPol(src, wanHost, 4000, 53))
		if out == nil {
			t.Fatalf("%08x: forward dropped", src)
		}
		ip := out[EthHeaderLen:]
		return binary.BigEndian.Uint32(ip[12:16]), binary.BigEndian.Uint16(ip[20:22])
	}
	ext, gone := mapOut(lanHost)
	_, stay := mapOut(kept)

	one := NATConfig{Roles: two.Roles, Masquerade: two.Masquerade[1:]} // delete nat masquerade lan from 10.0.0.0/24
	one.SetCGStore(h)
	dp.SetNAT(one)
	for _, rem := range []uint32{wanHost + 1, wanHost} { // another remote (EIF), then the session's own
		dp.AddNeighborStatic(1, rem, [6]byte{2, 2, 2, 2, 2, 10})
		if in, _ := natInject(t, dp, 1, mkUDPPol(rem, ext, 53, gone)); in != nil &&
			binary.BigEndian.Uint32(in[EthHeaderLen+16:]) == lanHost {
			t.Fatalf("remote %08x reached the removed range's host through %08x:%d", rem, ext, gone)
		}
	}
	if dp.Nat.StaleReturn == 0 {
		t.Fatal("not counted")
	}
	// The packet path changed nothing (a worker may be a configuration behind
	// another); no session was opened for the other remote either.
	if n := h.st.Active(); n != 2 {
		t.Fatalf("%d sessions, want 2: the refused packets made or ended sessions", n)
	}
	// Once the commit has succeeded, the control plane ends what the rules no
	// longer cover (Runner.EndUncoveredNAT): slot and port, before any idle
	// timeout.
	if n := h.ClearUncovered(NATCovers(one), nil); n != 1 {
		t.Fatalf("ClearUncovered ended %d sessions, want 1", n)
	}
	if n := h.st.Active(); n != 1 {
		t.Fatalf("%d sessions after, want 1", n)
	}
	in, _ := natInject(t, dp, 1, mkUDPPol(wanHost, ext, 53, stay))
	if in == nil || binary.BigEndian.Uint32(in[EthHeaderLen+16:]) != kept {
		t.Fatal("the range that stays lost its mapping")
	}
	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 4000, 53))
	if out == nil || binary.BigEndian.Uint32(out[EthHeaderLen+12:]) != lanHost {
		t.Fatal("the removed range's host is still translated")
	}
}

// A range put back before anything ended its sessions (a quick rollback, or a
// worker a configuration behind): the refused packet changed nothing, so the
// host's next packet keeps its session, and the answer gets back.
func TestNATRestoredPrefixKeepsTheSession(t *testing.T) {
	h := NewCGStore(4096, wholeRange(natExt), nil)
	full := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}}}
	full.SetCGStore(h)
	dp := natRig(t, full)
	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 4000, 53))
	if out == nil {
		t.Fatal("forward dropped")
	}
	ip := out[EthHeaderLen:]
	ext, port := binary.BigEndian.Uint32(ip[12:16]), binary.BigEndian.Uint16(ip[20:22])
	none := NATConfig{Roles: full.Roles, Masquerade: []NATMasqRule{{Name: "other", Prefix: 0x0b000000, Mask: 0xff000000, ExtAddr: natExt}}}
	none.SetCGStore(h)
	dp.SetNAT(none)                                       // the range removed
	natInject(t, dp, 1, mkUDPPol(wanHost, ext, 53, port)) // refused; nothing in the store changes
	dp.SetNAT(full)                                       // and put back
	if out, _ = natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 4000, 53)); out == nil ||
		binary.BigEndian.Uint16(out[EthHeaderLen+20:]) != port {
		t.Fatal("the host's packet after the range came back did not reuse its mapping")
	}
	sweepAll(h.st, h.st.nowSec(time.Now().UnixNano()))
	if in, _ := natInject(t, dp, 1, mkUDPPol(wanHost, ext, 53, port)); in == nil ||
		binary.BigEndian.Uint32(in[EthHeaderLen+16:]) != lanHost {
		t.Fatal("the answer was lost: a session the host was using again did not survive")
	}
}

// Ending uncovered sessions releases the port blocks of the subscribers it
// uncovered, not those of a covered subscriber in its block hold-down.
func TestClearUncoveredKeepsCoveredHoldDown(t *testing.T) {
	st := blockRig(t, 128, 512)
	const covered = 0x64400001
	idx, sub, _ := st.subscriberAcquire(covered, 0, 1)
	st.reservePort(sub, 1)
	if _, _, ok := st.allocPort(sub, 0, covered, 0, true, 1000); !ok {
		t.Fatal("alloc")
	}
	sub.ports.Add(-1)
	st.subscriberRelease(idx)
	if sub.nblocks.Load() != 1 {
		t.Fatal("setup: no hold-down")
	}
	now := st.nowSec(time.Now().UnixNano())
	if se, _ := st.create(mkReq(protoUDP, 0x0a000001, 1111, 0x08080808, 53, now)); se == nil {
		t.Fatal("create")
	}
	h := &CGStoreHandle{st: st}
	if n := h.ClearUncovered(func(in, _, _ uint32) bool { return in == covered }, nil); n != 1 {
		t.Fatalf("cleared %d, want the uncovered session", n)
	}
	if sub.nblocks.Load() != 1 {
		t.Fatalf("the covered subscriber in hold-down lost its block: nblocks=%d", sub.nblocks.Load())
	}
}

// Ending one range's sessions does not move another's idle deadline: the
// session it keeps expires when it would have, and its subscriber (limited to
// one session) can open a new one then.
func TestClearUncoveredKeepsOthersDeadlines(t *testing.T) {
	h := NewCGStore(4096, wholeRange(natExt), nil)
	h.SetLimits(1, 0)
	h.SetTimeouts(NATTimeoutSet{UDP: 120})
	st := h.st
	open := func(src uint32, port uint16, now uint32) bool {
		se, _ := st.create(cgCreateReq{Proto: protoUDP, InAddr: src, InPort: port, RemAddr: wanHost, RemPort: 53, ExtAddr: natExt, NowSec: now})
		return se != nil
	}
	if !open(lanHost, 5000, 0) || !open(0x0a010005, 5000, 0) {
		t.Fatal("seed")
	}
	keep := NATCovers(NATConfig{Masquerade: []NATMasqRule{{Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}}})
	for i := uint32(1); i <= 130; i++ {
		h.SweepSessionsAt(i)
		if i == 112 { // 10.1.0.0/16 removed, with the store's clock at 112 s
			st.epoch = time.Now().Add(-112 * time.Second).UnixNano()
			if n := h.ClearUncovered(keep, nil); n != 1 {
				t.Fatalf("cleared %d, want 1", n)
			}
		}
	}
	if !open(lanHost, 5001, 130) {
		t.Fatal("at 130 s the kept subscriber is still at its quota: the clear moved its idle session's deadline")
	}
}

// A range moved to a rule with another external: its hosts' sessions behind
// the old external are ended, so their next flows take the new one.
func TestClearUncoveredMovedRange(t *testing.T) {
	const other = natExt + 1
	h := NewCGStore(4096, wholeRange(natExt, other), nil)
	st := h.st
	now := st.nowSec(time.Now().UnixNano())
	if se, _ := st.create(cgCreateReq{Proto: protoUDP, InAddr: lanHost, InPort: 4000, RemAddr: wanHost, RemPort: 53, ExtAddr: natExt, NowSec: now}); se == nil {
		t.Fatal("create")
	}
	moved := NATCovers(NATConfig{Masquerade: []NATMasqRule{{Prefix: 0x0a000000, Mask: 0xffff0000, ExtAddr: other}}})
	if n := h.ClearUncovered(moved, nil); n != 1 {
		t.Fatalf("cleared %d, want the session behind the old external", n)
	}
	stay := NATCovers(NATConfig{Masquerade: []NATMasqRule{{Prefix: 0x0a000000, Mask: 0xffff0000, ExtAddr: natExt}}})
	if se, _ := st.create(cgCreateReq{Proto: protoUDP, InAddr: lanHost, InPort: 4001, RemAddr: wanHost, RemPort: 53, ExtAddr: natExt, NowSec: now}); se == nil {
		t.Fatal("create")
	}
	if n := h.ClearUncovered(stay, nil); n != 0 {
		t.Fatalf("cleared %d sessions the rules still translate as they are", n)
	}
}

// A subscriber whose last session expired before its range moved to another
// pool still holds its old block in hold-down; the clear releases it even
// though it ends no session, so its next block comes from the new pool.
func TestClearUncoveredReleasesDrainedMovedBlock(t *testing.T) {
	st := blockRig(t, 128, 512)
	const host = 0x64400001
	idx, sub, _ := st.subscriberAcquire(host, 0, 1)
	st.reservePort(sub, 1)
	if _, _, ok := st.allocPort(sub, 0, host, 0, true, 1000); !ok {
		t.Fatal("alloc")
	}
	sub.ports.Add(-1)
	st.subscriberRelease(idx)
	if sub.nblocks.Load() != 1 {
		t.Fatal("setup: no hold-down")
	}
	h := &CGStoreHandle{st: st}
	if n := h.ClearUncovered(func(_, _, _ uint32) bool { return false }, nil); n != 0 {
		t.Fatalf("cleared %d sessions, want none", n)
	}
	if sub.nblocks.Load() != 0 {
		t.Fatal("the drained subscriber kept its block from the pool its range left")
	}
}
