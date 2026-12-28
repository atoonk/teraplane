package dataplane

// Verify() has to FAIL on the damage we have actually shipped, or it is
// decoration. Each test below breaks one invariant by hand, in exactly the way
// a real defect broke it, and asserts the check names it.

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

func verifyRig(t *testing.T) (*CGStoreHandle, *Dataplane) {
	t.Helper()
	h := NewCGStore(1<<14, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	return h, natRig(t, cfg)
}

func hasCheck(v []CGViolation, name string) bool {
	for _, x := range v {
		if x.Check == name {
			return true
		}
	}
	return false
}

func dumpViolations(t *testing.T, v []CGViolation) {
	t.Helper()
	for i, x := range v {
		if i == 8 {
			t.Logf("  ... and %d more", len(v)-8)
			break
		}
		t.Logf("  %s", x)
	}
}

// A healthy store must be silent. Without this, every test below could pass by
// reporting violations that are always there.
func TestCGNATVerifyCleanStoreIsSilent(t *testing.T) {
	h, dp := verifyRig(t)
	for i := 0; i < 200; i++ {
		src := uint32(0x0a000001 + i%16)
		proto := uint8(protoTCP)
		switch i % 3 {
		case 1:
			proto = protoUDP
		case 2:
			proto = protoICMP
		}
		soakInject(dp, 0, mkL4(src, wanHost, proto, uint16(3000+i), 80))
	}
	if h.st.Active() == 0 {
		t.Fatal("setup: no sessions were created")
	}
	if v := h.verifyAtRest(); len(v) != 0 {
		dumpViolations(t, v)
		t.Fatalf("a healthy store reported %d violations; every test below would be "+
			"meaningless", len(v))
	}

	// And still silent after the table has churned all the way out.
	now := uint32(time.Now().Unix())
	settle(h, now, 3600)
	if v := h.verifyAtRest(); len(v) != 0 {
		dumpViolations(t, v)
		t.Fatalf("a fully drained store reported %d violations", len(v))
	}
}

// The defect fixed in be4aec0, reproduced by hand: push a session onto a second
// wheel chain without unlinking it from the first. This is exactly what the old
// expedite did.
func TestCGNATVerifyCatchesDuplicateWheelLink(t *testing.T) {
	h, dp := verifyRig(t)
	for i := 0; i < 32; i++ {
		soakInject(dp, 0, mkL4(0x0a000001, wanHost, protoTCP, uint16(3000+i), 80))
	}
	st := h.st
	if v := h.verifyAtRest(); len(v) != 0 {
		dumpViolations(t, v)
		t.Fatalf("setup is already inconsistent: %d violations", len(v))
	}

	victim := liveIndices(st)[0]
	se := st.sessions.at(victim)
	shard := (se.keyOf(cgFwd).hash() >> 24) & (cgIndexShards - 1)
	sh := &st.index.shards[shard]

	// The old code, verbatim: link into a slot, leave the previous link alone.
	sh.mu.Lock()
	target := (se.wheelSlot + 7) & cgWheelMask
	w := &st.wheels[shard]
	se.wheelNext = w.slots[target]
	w.slots[target] = victim
	sh.mu.Unlock()

	v := h.verifyAtRest()
	dumpViolations(t, v)
	if !hasCheck(v, "wheel-duplicate") && !hasCheck(v, "wheel-slot-mismatch") {
		t.Fatalf("Verify() did not notice a session linked into two chains; it would "+
			"not have caught be4aec0 either. Got %d violations", len(v))
	}
}

// The same function's other failure mode: the two slots coincide, so the
// session becomes its own successor and the sweeper laps it forever.
func TestCGNATVerifyCatchesWheelCycle(t *testing.T) {
	h, dp := verifyRig(t)
	for i := 0; i < 32; i++ {
		soakInject(dp, 0, mkL4(0x0a000001, wanHost, protoTCP, uint16(3000+i), 80))
	}
	st := h.st
	victim := liveIndices(st)[0]
	se := st.sessions.at(victim)
	shard := (se.keyOf(cgFwd).hash() >> 24) & (cgIndexShards - 1)
	sh := &st.index.shards[shard]

	sh.mu.Lock()
	slot := se.wheelSlot
	w := &st.wheels[shard]
	se.wheelNext = w.slots[slot] // which is, or leads back to, this session
	w.slots[slot] = victim
	sh.mu.Unlock()

	v := h.verifyAtRest()
	dumpViolations(t, v)
	if !hasCheck(v, "wheel-cycle") && !hasCheck(v, "wheel-duplicate") {
		t.Fatalf("Verify() did not notice a self-referencing chain. Got %d violations", len(v))
	}
}

// A live session in no chain at all. This is the OTHER half of what the old
// expedite did: overwriting wheelNext severed the chain behind it, and every
// session past that point was never swept again.
func TestCGNATVerifyCatchesSessionLostFromTheWheel(t *testing.T) {
	h, dp := verifyRig(t)
	for i := 0; i < 32; i++ {
		soakInject(dp, 0, mkL4(0x0a000001, wanHost, protoTCP, uint16(3000+i), 80))
	}
	st := h.st
	victim := liveIndices(st)[0]
	se := st.sessions.at(victim)
	shard := (se.keyOf(cgFwd).hash() >> 24) & (cgIndexShards - 1)
	sh := &st.index.shards[shard]

	// Unlink it but leave wheelSlot pointing at the slot it thinks it is in.
	// That is what the real defect looked like: overwriting a session's
	// wheelNext severed the chain behind it, and those sessions still recorded
	// the slot they had been filed in. It is also the only form of loss that is
	// distinguishable from a session that is merely mid-creation, which has not
	// been filed anywhere yet and legitimately records cgNil.
	sh.mu.Lock()
	slot := se.wheelSlot
	w := &st.wheels[shard]
	if w.slots[slot] == victim {
		w.slots[slot] = se.wheelNext
	} else {
		for p := w.slots[slot]; p != cgNil; p = st.sessions.at(p).wheelNext {
			if st.sessions.at(p).wheelNext == victim {
				st.sessions.at(p).wheelNext = se.wheelNext
				break
			}
		}
	}
	se.wheelSlot = slot // still believes it is filed
	sh.mu.Unlock()

	v := h.verifyAtRest()
	dumpViolations(t, v)
	if !hasCheck(v, "wheel-orphan") {
		t.Fatalf("Verify() did not notice a live session that is in no wheel chain; its "+
			"port would be held forever. Got %d violations", len(v))
	}
}

// A double free, caught at the free rather than four billion sessions later.
func TestCGNATVerifyCatchesDoubleFree(t *testing.T) {
	h, dp := verifyRig(t)
	for i := 0; i < 32; i++ {
		soakInject(dp, 0, mkL4(0x0a000001, wanHost, protoUDP, uint16(3000+i), 80))
	}
	st := h.st
	victim := liveIndices(st)[0]
	se := st.sessions.at(victim)
	shard := (se.keyOf(cgFwd).hash() >> 24) & (cgIndexShards - 1)
	st.index.shards[shard].mu.Lock()
	st.wheelUnlinkLocked(shard, victim)
	st.index.shards[shard].mu.Unlock()
	st.sessions.free(victim)
	st.sessions.free(victim) // the same index, twice

	v := h.verifyAtRest()
	dumpViolations(t, v)
	if !hasCheck(v, "free-list-cycle") && !hasCheck(v, "free-list-count") &&
		!hasCheck(v, "live-count") {
		t.Fatalf("Verify() did not notice the same index freed twice, which is what "+
			"drives sessions.live() past four billion. Got %d violations", len(v))
	}
}

// Gauge drift. The negative `other` counter was the visible tip of be4aec0, and
// a gauge that disagrees with the table is a bug even when nothing has wrapped.
func TestCGNATVerifyCatchesGaugeDrift(t *testing.T) {
	h, dp := verifyRig(t)
	for i := 0; i < 16; i++ {
		soakInject(dp, 0, mkL4(0x0a000001, wanHost, protoTCP, uint16(3000+i), 80))
	}
	h.st.tcpN.Add(-3)
	v := h.verifyAtRest()
	dumpViolations(t, v)
	if !hasCheck(v, "gauge-tcp") {
		t.Fatalf("Verify() did not notice tcpN disagreeing with the table. Got %d", len(v))
	}
	if len(v) > 0 && !strings.Contains(v[0].Detail, "walking the table finds") {
		t.Errorf("the violation does not say what it compared: %q", v[0].Detail)
	}
}

// Subscriber port accounting, where two defects have already lived. A count
// that drifts upward locks a subscriber out of ports it is not using.
func TestCGNATVerifyCatchesSubscriberPortDrift(t *testing.T) {
	h, dp := verifyRig(t)
	for i := 0; i < 16; i++ {
		soakInject(dp, 0, mkL4(0x0a000001, wanHost, protoTCP, uint16(3000+i), 80))
	}
	st := h.st
	var target uint32 = cgNil
	for i := uint32(0); i < st.subs.next; i++ {
		if st.subs.at(i).inAddr.Load() != 0 {
			target = i
			break
		}
	}
	if target == cgNil {
		t.Fatal("setup: no subscriber record was created")
	}
	st.subs.at(target).ports.Add(5)

	v := h.verifyAtRest()
	dumpViolations(t, v)
	if !hasCheck(v, "subscriber-ports") {
		t.Fatalf("Verify() did not notice a subscriber's port count drifting. Got %d", len(v))
	}
}

// The walk holds every shard lock, so its cost IS a forwarding stall. The first
// implementation allocated maps proportional to the table and took 1,538 ms at
// 1.9M sessions on the 100 GbE rig, which cost about fifty million packets.
// This measures the cost so a regression in it is visible rather than
// discovered on a customer's box.
func TestCGNATVerifyCostAtScale(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a large table")
	}
	h := NewCGStore(1<<20, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xff000000, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)

	// Sessions per mapping, not one each: a single external address only has
	// 64,512 ports, so reaching a large table means many conversations sharing
	// one inside socket. That is also what a real subscriber looks like.
	const want = 200000
	for i := 0; i < want; i++ {
		src := uint32(0x0a000001 + uint32(i%16))
		sport := uint16(1024 + (i/16)%4000)
		dport := uint16(80 + (i / 64000))
		soakInject(dp, 0, mkL4(src, wanHost, protoUDP, sport, dport))
	}
	n := h.st.Active()
	if n < want/2 {
		t.Fatalf("setup: only %d sessions, wanted about %d", n, want)
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	v := h.verifyAtRest()
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	t.Logf("Verify() over %d sessions took %v (%.1f ns/session)",
		n, took, float64(took.Nanoseconds())/float64(n))
	if len(v) != 0 {
		dumpViolations(t, v)
		t.Fatalf("%d violations in a healthy store", len(v))
	}
	// Allocation per session made it 20x slower than this.
	if got := after.Mallocs - before.Mallocs; got > uint64(n)/100 {
		t.Errorf("Verify() allocated %d times for %d sessions; at a two-million-session "+
			"table that is a forwarding outage", got, n)
	}
	// Generous, because CI hardware varies. The race detector's cost for each atomic
	// load says nothing about a router.
	if perSession := took.Nanoseconds() / int64(n); perSession > 2000 && !raceEnabled {
		t.Errorf("Verify() costs %d ns/session", perSession)
	}
}
