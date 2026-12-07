package dataplane

import (
	"fmt"
	"testing"
)

// Test helpers. The store is time-driven by an explicit unix second so expiry
// is deterministic — no sleeping, ever.

func newTestFlowTable(t testing.TB, capacity uint32) *flowTable {
	t.Helper()
	return newFlowTable(capacity, 1_000_000)
}

func fk(proto uint8, srcA, dstA uint32, srcP, dstP uint16) sessKey {
	return makeSessKey(proto, srcA, dstA, srcP, dstP, 0)
}

// mustCreate creates a flow and fails the test if the table refused.
func mustCreate(t testing.TB, ft *flowTable, k sessKey, nowSec uint32) uint32 {
	t.Helper()
	idx := ft.create(k, 1, nowSec, tcpFlagSYN, k.proto() == flowProtoTCP)
	if idx == idxNil {
		t.Fatalf("create(%v) refused", k)
	}
	return idx
}

func verifyClean(t testing.TB, ft *flowTable, when string) {
	t.Helper()
	if v := ft.Verify(); len(v) != 0 {
		t.Fatalf("%s: %d invariant violations, first: %s", when, len(v), v[0])
	}
}

// A flow is found from both directions, with the direction reported, and the
// same record backs both.
func TestFlowForwardAndReverseLookup(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	k := fk(flowProtoTCP, 0x0a000001, 0x0a000002, 1234, 443)
	idx := mustCreate(t, ft, k, 10)

	got, rev, sh, ok := ft.lookup(k)
	if !ok {
		t.Fatal("forward lookup missed")
	}
	if rev {
		t.Fatal("forward lookup reported reverse")
	}
	if got != idx {
		t.Fatalf("forward lookup found %d, want %d", got, idx)
	}
	ft.release(sh)

	rk := fk(flowProtoTCP, 0x0a000002, 0x0a000001, 443, 1234)
	got, rev, sh, ok = ft.lookup(rk)
	if !ok {
		t.Fatal("reverse lookup missed")
	}
	if !rev {
		t.Fatal("reverse lookup did not report reverse")
	}
	if got != idx {
		t.Fatalf("reverse lookup found %d, want %d", got, idx)
	}
	ft.release(sh)
	verifyClean(t, ft, "after create")
}

// Different scopes (VRFs) are different flows, in both directions.
func TestFlowScopeIsolation(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	a := makeSessKey(flowProtoUDP, 0x0a000001, 0x0a000002, 53, 53, 0)
	b := makeSessKey(flowProtoUDP, 0x0a000001, 0x0a000002, 53, 53, 7)
	ia := mustCreate(t, ft, a, 10)
	ib := mustCreate(t, ft, b, 10)
	if ia == ib {
		t.Fatal("same record served two scopes")
	}
	got, _, sh, ok := ft.lookup(b)
	if !ok || got != ib {
		t.Fatalf("scoped lookup got %d ok=%v, want %d", got, ok, ib)
	}
	ft.release(sh)
	verifyClean(t, ft, "two scopes")
}

// Protocol is part of identity: TCP and UDP on the same tuple are two flows.
func TestFlowProtoIsolation(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	tcp := mustCreate(t, ft, fk(flowProtoTCP, 1, 2, 100, 200), 10)
	udp := mustCreate(t, ft, fk(flowProtoUDP, 1, 2, 100, 200), 10)
	if tcp == udp {
		t.Fatal("TCP and UDP shared a record")
	}
	if ft.tcpN.Load() != 1 || ft.udpN.Load() != 1 {
		t.Fatalf("proto gauges: tcp=%d udp=%d", ft.tcpN.Load(), ft.udpN.Load())
	}
	verifyClean(t, ft, "two protos")
}

// The coarse TCP state machine: SYN -> established on the reply ACK, closing on
// a FIN, closed on both FINs or an RST.
func TestFlowTCPLifecycle(t *testing.T) {
	steps := []struct {
		name   string
		flags  uint8
		rev    bool
		want   uint32
		closed bool
	}{
		{"reply ack establishes", tcpFlagACK, true, flowTCPEstablished, false},
		{"first fin closes half", tcpFlagFIN | tcpFlagACK, false, flowTCPClosing, false},
		{"second fin closes", tcpFlagFIN | tcpFlagACK, true, flowTCPClosed, true},
	}
	ft := newTestFlowTable(t, 1024)
	k := fk(flowProtoTCP, 1, 2, 1000, 80)
	idx := mustCreate(t, ft, k, 10)
	f := ft.at(idx)
	if got := f.state.Load() & 7; got != flowTCPSynSent {
		t.Fatalf("new TCP flow state %d, want SynSent", got)
	}
	for _, s := range steps {
		closed := ft.trackTCP(f, s.flags, s.rev)
		if got := f.state.Load() & 7; got != s.want {
			t.Fatalf("%s: state %d, want %d", s.name, got, s.want)
		}
		if closed != s.closed {
			t.Fatalf("%s: closed=%v, want %v", s.name, closed, s.closed)
		}
	}
	// RST from any state closes immediately.
	ft2 := newTestFlowTable(t, 1024)
	i2 := mustCreate(t, ft2, k, 10)
	if !ft2.trackTCP(ft2.at(i2), tcpFlagRST, false) {
		t.Fatal("RST did not report closed")
	}
	if got := ft2.at(i2).state.Load() & 7; got != flowTCPClosed {
		t.Fatalf("after RST state %d", got)
	}
	// Closed is final: a FIN after the reset is recorded and nothing else.
	if ft2.trackTCP(ft2.at(i2), tcpFlagFIN|tcpFlagACK, true) {
		t.Fatal("a FIN after an RST reported the flow closed a second time")
	}
	if st := ft2.at(i2).state.Load(); st&7 != flowTCPClosed || st&flowStFinRev == 0 {
		t.Fatalf("a FIN after an RST left state %d (fin-rev recorded: %v), want closed and recorded",
			st&7, st&flowStFinRev != 0)
	}
	// So is a retransmitted FIN after both sides closed.
	if ft.trackTCP(f, tcpFlagFIN|tcpFlagACK, false) {
		t.Fatal("a retransmitted FIN reported the flow closed a second time")
	}
	if got := f.state.Load() & 7; got != flowTCPClosed {
		t.Fatalf("a retransmitted FIN left state %d, want closed", got)
	}
	verifyClean(t, ft, "tcp lifecycle")
}

// Timeout class follows protocol and TCP state.
func TestFlowTimeoutClasses(t *testing.T) {
	to := defaultFlowTimeouts()
	cases := []struct {
		name  string
		state uint32
		want  uint32
	}{
		{"tcp syn-sent", uint32(flowProtoTCP)<<flowStProtoSh | flowTCPSynSent, to.tcpTransitory},
		{"tcp established", uint32(flowProtoTCP)<<flowStProtoSh | flowTCPEstablished, to.tcpEstablished},
		{"tcp closing", uint32(flowProtoTCP)<<flowStProtoSh | flowTCPClosing, to.tcpTransitory},
		{"tcp closed", uint32(flowProtoTCP)<<flowStProtoSh | flowTCPClosed, to.tcpClosed},
		{"udp", uint32(flowProtoUDP) << flowStProtoSh, to.udp},
		{"icmp", uint32(flowProtoICMP) << flowStProtoSh, to.icmp},
		{"icmpv6", uint32(flowProtoICMP6) << flowStProtoSh, to.icmp},
		{"gre", uint32(47) << flowStProtoSh, to.other},
	}
	for _, c := range cases {
		if got := to.forState(c.state); got != c.want {
			t.Errorf("%s: timeout %d, want %d", c.name, got, c.want)
		}
	}
}

// Idle flows expire; touched flows do not.
func TestFlowExpiry(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	base := int64(1_000_000)
	mustCreate(t, ft, fk(flowProtoUDP, 1, 2, 100, 200), 0) // idle: never touched
	busy := mustCreate(t, ft, fk(flowProtoUDP, 3, 4, 100, 200), 0)
	if ft.active() != 2 {
		t.Fatalf("active=%d", ft.active())
	}

	// Walk the clock past the UDP idle timeout, touching one flow as we go.
	for s := int64(1); s <= 400; s++ {
		now := base + s
		ft.touch(ft.at(busy), busy, ft.nowSec(now), 64, false)
		ft.sweepControlPlane(now)
	}
	if ft.active() != 1 {
		t.Fatalf("after 400s: active=%d, want 1 (the touched flow)", ft.active())
	}
	if _, _, sh, ok := ft.lookup(fk(flowProtoUDP, 3, 4, 100, 200)); !ok {
		t.Fatal("touched flow was expired")
	} else {
		ft.release(sh)
	}
	if _, _, _, ok := ft.lookup(fk(flowProtoUDP, 1, 2, 100, 200)); ok {
		t.Fatal("idle flow survived")
	}
	if ft.expired.Load() != 1 {
		t.Fatalf("expired counter = %d", ft.expired.Load())
	}
	verifyClean(t, ft, "after expiry")
}

// A closed TCP flow takes the short timeout, so a port is reclaimable long
// before the established idle timeout would have fired.
func TestFlowClosedTakesShortTimeout(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	base := int64(1_000_000)
	k := fk(flowProtoTCP, 1, 2, 5000, 80)
	idx := mustCreate(t, ft, k, 0)
	f := ft.at(idx)
	ft.trackTCP(f, tcpFlagACK, true) // established
	ft.trackTCP(f, tcpFlagRST, false)
	ft.expedite(idx, ft.nowSec(base+1), k)

	for s := int64(1); s <= 60; s++ {
		ft.sweepControlPlane(base + s)
	}
	if ft.active() != 0 {
		t.Fatalf("closed flow still live after 60s (tcpClosed timeout is %ds)", ft.timeouts.tcpClosed)
	}
	verifyClean(t, ft, "after close expiry")
}

// Table-full is refused cleanly and counted; the table stays consistent.
func TestFlowTableFull(t *testing.T) {
	ft := newTestFlowTable(t, 64)
	made := 0
	for i := 0; i < 200; i++ {
		if ft.create(fk(flowProtoUDP, uint32(i)+1, 0x0b000001, 1000, 53), 1, 5, 0, false) != idxNil {
			made++
		}
	}
	if made != 64 {
		t.Fatalf("created %d flows in a 64-flow table", made)
	}
	if ft.full.Load() == 0 {
		t.Fatal("table-full counter never incremented")
	}
	verifyClean(t, ft, "at capacity")
}

// Clear reclaims through the ordinary sweep path, and can be scoped.
func TestFlowClear(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	for i := 0; i < 50; i++ {
		mustCreate(t, ft, fk(flowProtoUDP, 0x0a000000+uint32(i), 0x0b000001, 1000, 53), 5)
	}
	for i := 0; i < 20; i++ {
		mustCreate(t, ft, fk(flowProtoTCP, 0x0c000000+uint32(i), 0x0b000001, 1000, 80), 5)
	}
	if ft.active() != 70 {
		t.Fatalf("active=%d", ft.active())
	}
	n := ft.clear(1_000_010, func(f *flowRec) bool { return f.proto() == flowProtoUDP })
	if n != 50 {
		t.Fatalf("scoped clear reclaimed %d, want 50", n)
	}
	if ft.active() != 20 || ft.udpN.Load() != 0 || ft.tcpN.Load() != 20 {
		t.Fatalf("after scoped clear: active=%d udp=%d tcp=%d", ft.active(), ft.udpN.Load(), ft.tcpN.Load())
	}
	verifyClean(t, ft, "after scoped clear")

	if n := ft.clear(1_000_010, func(*flowRec) bool { return true }); n != 20 {
		t.Fatalf("clear-all reclaimed %d, want 20", n)
	}
	if ft.active() != 0 {
		t.Fatalf("active=%d after clear-all", ft.active())
	}
	verifyClean(t, ft, "after clear-all")

	// The table must be reusable afterwards — records go back to the slab.
	mustCreate(t, ft, fk(flowProtoUDP, 1, 2, 1, 2), 20)
	verifyClean(t, ft, "after reuse")
}

// Records are recycled through the free list rather than growing the slab.
func TestFlowSlabRecycles(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	for round := 0; round < 5; round++ {
		for i := 0; i < 100; i++ {
			mustCreate(t, ft, fk(flowProtoUDP, uint32(i)+1, 0x0b000001, uint16(round+1), 53), 5)
		}
		ft.clear(1_000_010, func(*flowRec) bool { return true })
	}
	if hw := ft.slab.highWater(); hw > 100 {
		t.Fatalf("slab grew to %d for a workload that never held more than 100 flows", hw)
	}
	verifyClean(t, ft, "after recycling")
}

// The expedite-after-free race (CGNAT commit f6d20d1): expediting a record
// that a sweeper already reclaimed must not re-file it. The key check is what
// makes this safe once the index has been reused.
func TestFlowExpediteAfterReclaimIsNoop(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	k := fk(flowProtoTCP, 1, 2, 1000, 80)
	idx := mustCreate(t, ft, k, 5)
	if !ft.claim(idx) {
		t.Fatal("claim failed")
	}
	ft.reclaim(idx)
	// The index is now free. Expediting it must do nothing at all.
	ft.expedite(idx, 6, k)
	verifyClean(t, ft, "expedite after reclaim")

	// Reuse the index for a different flow, then expedite with the OLD key:
	// the key check must reject it rather than re-filing the new flow.
	k2 := fk(flowProtoTCP, 9, 9, 9, 9)
	idx2 := mustCreate(t, ft, k2, 7)
	if idx2 != idx {
		t.Skip("slab did not reuse the index; the race this covers cannot occur")
	}
	ft.expedite(idx2, 8, k)
	verifyClean(t, ft, "expedite with a stale key")
	if _, _, sh, ok := ft.lookup(k2); !ok {
		t.Fatal("the reused flow was disturbed")
	} else {
		ft.release(sh)
	}
}

// Claim is exclusive: exactly one caller may reclaim a record.
func TestFlowClaimIsExclusive(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	idx := mustCreate(t, ft, fk(flowProtoUDP, 1, 2, 3, 4), 5)
	if !ft.claim(idx) {
		t.Fatal("first claim failed")
	}
	if ft.claim(idx) {
		t.Fatal("second claim succeeded — the dying bit is not exclusive")
	}
	ft.reclaim(idx)
	verifyClean(t, ft, "after exclusive claim")
}

// Verify must actually catch the CGNAT wheel bug shape: a record filed in two
// chains. The acceptance rule from nat_verify.go — the instrument has to fail
// on the broken state, unaided.
func TestFlowVerifyCatchesDoubleFiling(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	idx := mustCreate(t, ft, fk(flowProtoUDP, 1, 2, 3, 4), 5)
	verifyClean(t, ft, "before corruption")

	// Corrupt exactly the way be4aec0 did: push onto a second chain without
	// unlinking from the first.
	f := ft.at(idx)
	ws := ft.wheel.shardOf(ft, idx)
	other := (f.wheelSlot + 1) % flowWheelSlots
	f.wheelNext = ws.slots[other]
	ws.slots[other] = idx

	v := ft.Verify()
	if len(v) == 0 {
		t.Fatal("Verify passed a record filed in two wheel chains")
	}
	found := false
	for _, x := range v {
		if x.Check == "wheel-duplicate" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Verify reported %v, but not wheel-duplicate", v)
	}
}

// Verify must catch a record reachable through the index after being freed.
func TestFlowVerifyCatchesFreedButIndexed(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	k := fk(flowProtoUDP, 1, 2, 3, 4)
	idx := mustCreate(t, ft, k, 5)
	f := ft.at(idx)
	// Free the record without removing its index entries.
	ft.wheel.unlinkLockedUnsafeForTest(ft, idx)
	f.state.Store(0)

	v := ft.Verify()
	if len(v) == 0 {
		t.Fatal("Verify passed a freed-but-indexed record")
	}
	found := false
	for _, x := range v {
		if x.Check == "index-freed" || x.Check == "free-reachable" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Verify reported %v, expected index-freed/free-reachable", v)
	}
}

// A flow whose reply arrives is marked, which is what M2's `state established`
// and flow export both read.
func TestFlowSeenReply(t *testing.T) {
	ft := newTestFlowTable(t, 1024)
	k := fk(flowProtoUDP, 1, 2, 3, 4)
	idx := mustCreate(t, ft, k, 5)
	f := ft.at(idx)
	ft.touch(f, idx, 5, 100, false)
	if f.state.Load()&flowStSeenReply != 0 {
		t.Fatal("forward traffic set seenReply")
	}
	ft.touch(f, idx, 6, 100, true)
	if f.state.Load()&flowStSeenReply == 0 {
		t.Fatal("reverse traffic did not set seenReply")
	}
	if f.pkts.Load() != 2 || f.bytes.Load() != 200 {
		t.Fatalf("counters: pkts=%d bytes=%d", f.pkts.Load(), f.bytes.Load())
	}
}

// Sizes are load-bearing: the record must stay one cache line.
func TestFlowRecordSize(t *testing.T) {
	if got := sizeofFlowRec(); got != 64 {
		t.Fatalf("flowRec is %d bytes, want 64 (one cache line)", got)
	}
	if got := sizeofIdxSlot(); got != 8 {
		t.Fatalf("idxSlot is %d bytes, want 8", got)
	}
}

// A large-ish population stays consistent through create/touch/expire churn.
func TestFlowChurnStaysConsistent(t *testing.T) {
	ft := newTestFlowTable(t, 8192)
	base := int64(1_000_000)
	for s := int64(0); s < 120; s++ {
		now := base + s
		for i := 0; i < 40; i++ {
			k := fk(flowProtoUDP, uint32(s*40+int64(i))+1, 0x0b000001, uint16(1000+i), 53)
			if idx := ft.create(k, 1, ft.nowSec(now), 0, false); idx != idxNil {
				ft.touch(ft.at(idx), idx, ft.nowSec(now), 64, false)
			}
		}
		ft.sweepBudget(now)
		ft.sweepControlPlane(now)
		if s%20 == 0 {
			verifyClean(t, ft, fmt.Sprintf("churn at t+%ds", s))
		}
	}
	verifyClean(t, ft, "after churn")
	// Everything must eventually drain.
	for s := int64(120); s < 600; s++ {
		ft.sweepControlPlane(base + s)
	}
	if ft.active() != 0 {
		t.Fatalf("%d flows survived the drain", ft.active())
	}
	verifyClean(t, ft, "after drain")
	if ft.tcpN.Load() != 0 || ft.udpN.Load() != 0 || ft.icmpN.Load() != 0 || ft.otherN.Load() != 0 {
		t.Fatalf("gauges did not drain to zero: tcp=%d udp=%d icmp=%d other=%d",
			ft.tcpN.Load(), ft.udpN.Load(), ft.icmpN.Load(), ft.otherN.Load())
	}
}
