package dataplane

// A session must be linked into exactly one wheel chain, and expedite must not
// be able to break that.
//
// The store's own lifetime invariant says the wheel IS the ownership registry:
// "every live session is linked into exactly one (shard, slot) chain, and a
// session is CLAIMED by unlinking it from that chain while holding the shard
// lock". The claim is what makes double reclaim impossible.
//
// expedite did not honour it. It pushed a session onto a second chain without
// removing it from the first, which broke the invariant twice over. The old
// chain's head still pointed at the session while its wheelNext now pointed
// into the new chain, so sweeping the old slot walked straight into the new
// slot's sessions and re-filed ones the new slot still held. And when the two
// slots happened to be the same, the push made the session its own successor:
// the sweeper then walked that self-reference until its budget ran out,
// reclaiming and freeing the same index every lap.
//
// This is what a 10,000-flow load test saw within forty seconds of starting.
// The table went from 10,026 sessions to a reported 4,294,944,527, the `other`
// protocol counter fell to -9,804,792, and `clear nat sessions -all` reclaimed
// 5,973,235 sessions from a table that really held ten thousand.
//
// The two tests below check the invariant directly rather than the symptom,
// because the symptom is a wrapped counter and the invariant is the thing that
// has to be true.

import (
	"testing"
	"time"
)

// wheelCensus walks every chain in every shard and reports how many times each
// slab index is reachable, plus the slots whose chain does not terminate.
//
// The walk is bounded per slot. A corrupted chain is usually a cycle, and a
// census that hangs is not a test result.
func wheelCensus(st *cgStore) (seen map[uint32]int, cyclic []uint32) {
	seen = make(map[uint32]int)
	const bound = 1 << 16
	for shard := range st.wheels {
		w := &st.wheels[shard]
		for slot := 0; slot < cgWheelSlots; slot++ {
			idx := w.slots[slot]
			n := 0
			local := make(map[uint32]bool)
			for idx != cgNil && n < bound {
				seen[idx]++
				if local[idx] {
					cyclic = append(cyclic, uint32(shard*cgWheelSlots+slot))
					break
				}
				local[idx] = true
				idx = st.sessions.at(idx).wheelNext
				n++
			}
			if idx != cgNil && n >= bound {
				cyclic = append(cyclic, uint32(shard*cgWheelSlots+slot))
			}
		}
	}
	return seen, cyclic
}

// liveIndices returns the slab indices currently holding a session.
func liveIndices(st *cgStore) []uint32 {
	var out []uint32
	st.sessions.mu.Lock()
	next := st.sessions.next
	st.sessions.mu.Unlock()
	for i := uint32(0); i < next; i++ {
		if st.sessions.at(i).inAddr != 0 {
			out = append(out, i)
		}
	}
	return out
}

func TestCGNATExpediteKeepsOneSessionInOneChain(t *testing.T) {
	h := NewCGStore(1<<14, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	st := h.st

	// TCP, because expedite is only reachable from a RST or the second FIN.
	for i := 0; i < 64; i++ {
		src := uint32(0x0a000001 + i%8)
		if !soakInject(dp, 0, mkL4(src, wanHost, protoTCP, uint16(3000+i), 80)) {
			t.Fatal("injection failed")
		}
	}
	live := liveIndices(st)
	if len(live) == 0 {
		t.Fatal("setup: no sessions were created")
	}

	// Before anything is expedited, the invariant must already hold. If it does
	// not, nothing below would be attributable to expedite.
	seen, cyclic := wheelCensus(st)
	if len(cyclic) != 0 {
		t.Fatalf("setup: %d wheel chains do not terminate", len(cyclic))
	}
	for _, idx := range live {
		if seen[idx] != 1 {
			t.Fatalf("setup: session %d is reachable %d times, not once", idx, seen[idx])
		}
	}

	// Expedite every live session TWICE. The second call is the deterministic
	// one: the first moved the session to the slot the clock is about to reach,
	// so the second computes that same slot and, without an unlink, sets the
	// session's own index as its successor.
	now := uint32(time.Now().Unix())
	for _, idx := range live {
		closeAndExpedite(st, idx, now)
		closeAndExpedite(st, idx, now)
	}

	// Verify() is the general form of this test, and it has to see the same
	// thing the hand-written census sees. If it does not, it would not catch
	// this defect on a running box either.
	if v := h.verifyAtRest(); len(v) != 0 {
		for i, x := range v {
			if i == 6 {
				t.Logf("  ... and %d more", len(v)-6)
				break
			}
			t.Logf("  %s", x)
		}
		t.Errorf("Verify() reports %d violations after expedite", len(v))
	}

	seen, cyclic = wheelCensus(st)
	if len(cyclic) != 0 {
		t.Errorf("after expedite, %d wheel chains do not terminate: a session is "+
			"its own successor, and the sweeper will reclaim it once per lap", len(cyclic))
	}
	for _, idx := range live {
		switch n := seen[idx]; {
		case n == 0:
			t.Errorf("session %d fell out of the wheel entirely: nothing will ever "+
				"expire it", idx)
		case n > 1:
			t.Errorf("session %d is reachable from %d chains: two sweepers can claim "+
				"it, and it will be freed twice", idx, n)
		}
	}
	if t.Failed() {
		t.FailNow() // the drain below would only restate the same damage
	}

	// The invariant holding means the accounting holds too. Prove it.
	settle(h, now, 3600)
	created, expired, _, _ := h.Counters()
	if expired > created {
		t.Errorf("sessExpired %d exceeds sessCreated %d: something was reclaimed twice",
			expired, created)
	}
	if got := st.Active(); got != 0 {
		t.Errorf("sessions did not drain to zero: %d", got)
	}
	if got := st.otherN.Load(); got < 0 {
		t.Errorf("other-protocol count went negative (%d): a zeroed session was reclaimed", got)
	}
	if got := st.mappings.live(); got != 0 {
		t.Errorf("mappings did not drain to zero: %d", got)
	}
	if got := st.subs.live(); got != 0 {
		t.Errorf("subscribers did not drain to zero: %d", got)
	}
	blkN, pop, ports, _ := gridState(st, natExt)
	if blkN != 0 || pop != 0 || ports != 0 {
		t.Errorf("capacity stranded: blkN=%d popcount=%d ports=%d", blkN, pop, ports)
	}
}

// The same property under the traffic pattern that found it: many sessions,
// repeated expedites interleaved with sweeps, and a census at the end. This is
// the shape of a curl loop next to a flood, which is the only mix that ever
// reproduced the wrap on a real box.
func TestCGNATExpediteUnderSweepKeepsAccountingSane(t *testing.T) {
	h := NewCGStore(1<<15, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	st := h.st

	now := uint32(time.Now().Unix())
	for round := 0; round < 8; round++ {
		for i := 0; i < 128; i++ {
			src := uint32(0x0a000001 + i%16)
			soakInject(dp, 0, mkL4(src, wanHost, protoTCP, uint16(4000+round*128+i), 80))
		}
		for _, idx := range liveIndices(st) {
			closeAndExpedite(st, idx, now)
		}
		now++
		h.SweepSessionsAt(now)

		created, _, _, _ := h.Counters()
		if active := st.Active(); active < 0 || uint64(active) > created {
			t.Fatalf("round %d: sessActive is %d against %d created: the counter "+
				"has wrapped", round, active, created)
		}
		if other := st.otherN.Load(); other < 0 {
			t.Fatalf("round %d: other-protocol count is %d: a zeroed session was "+
				"reclaimed", round, other)
		}
	}

	seen, cyclic := wheelCensus(st)
	if len(cyclic) != 0 {
		t.Errorf("%d wheel chains do not terminate", len(cyclic))
	}
	for _, idx := range liveIndices(st) {
		if seen[idx] != 1 {
			t.Errorf("session %d is reachable %d times, not once", idx, seen[idx])
		}
	}

	settle(h, now, 3600)
	if got := st.Active(); got != 0 {
		t.Errorf("sessions did not drain to zero: %d", got)
	}
	if got := st.otherN.Load(); got < 0 {
		t.Errorf("other-protocol count went negative (%d)", got)
	}
}
