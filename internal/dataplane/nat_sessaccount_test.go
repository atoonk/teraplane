package dataplane

// A session claimed by the sweeper must never be re-filed into the wheel.
//
// Found on a running box. After `clear nat sessions -all` with TCP traffic in
// flight, a gateway that had created 36 sessions reported:
//
//	sessActive  = 2,670,745,952        sessExpired = 81,926
//	subscribers = 1,710,570,040        other proto = -18,804,090,532
//
// and `show nat sessions` listed a phantom `proto-0 0.0.0.0:0` row whose age
// kept climbing. One session was being reclaimed over and over, forever.
//
// The cause is a TOCTOU in expedite. It tested cgStateDying, THEN took the
// shard lock, so a sweeper could claim the session (mark dying, unlink, drop
// the lock) and free it inside that window. expedite then linked the freed,
// zeroed slab entry back into the wheel, where every later sweep found it and
// reclaimed it again: countProto(other, -1) per pass, subscriberRelease on a
// stale index per pass, and sessions.free pushing the same index onto the free
// list per pass until next-free wrapped.
//
// expedite is reachable only from a TCP RST or the second FIN, which is why a
// UDP soak and a UDP pressure suite both missed it entirely.

import (
	"testing"
	"time"
)

func TestCGNATClaimedSessionNeverRefiled(t *testing.T) {
	h := NewCGStore(1<<14, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	st := h.st

	// TCP, because expedite is only reachable from the TCP close path.
	for i := 0; i < 64; i++ {
		src := uint32(0x0a000001 + i%8)
		if !soakInject(dp, 0, mkL4(src, wanHost, protoTCP, uint16(3000+i), 80)) {
			t.Fatal("injection failed")
		}
	}
	if st.Active() == 0 {
		t.Fatal("setup: no sessions were created")
	}

	// Pick a live session to race against.
	victim := uint32(0)
	if se := st.sessions.at(victim); se == nil || se.inAddr == 0 {
		t.Fatal("setup: slab index 0 is not a live session")
	}

	// The race, opened deliberately. The caller has given the shard's lock
	// back and expedite has not taken it yet; in between the sweeper claims and
	// frees the session. Without a re-check under that lock, expedite links a freed,
	// zeroed slab entry back into the wheel.
	now := uint32(time.Now().Unix())
	cleared, fired := 0, 0
	testHookExpediteWindow = func() {
		if fired > 0 {
			return
		}
		fired++
		cleared = h.Clear(0, nil)
	}
	defer func() { testHookExpediteWindow = nil }()

	closeAndExpedite(st, victim, now)

	if fired == 0 {
		t.Fatal("the seam never ran; the race window was not reached")
	}
	if cleared == 0 {
		t.Fatal("clear reclaimed nothing; this test would prove nothing")
	}
	t.Logf("cleared %d sessions inside expedite's window", cleared)

	// Sweep the wheel repeatedly. A re-filed dead session shows up here as
	// reclaim running again and again on an index nobody owns.
	for i := 0; i < 40; i++ {
		now++
		h.SweepSessionsAt(now)
	}

	created, expired, _, _ := h.Counters()
	if expired > created {
		t.Errorf("sessExpired %d exceeds sessCreated %d: a session was reclaimed "+
			"more than once", expired, created)
	}

	// Active() is sessions.live(), which is next-free over uint32. Freeing one
	// index repeatedly drives free past next and the count wraps, which is how
	// a box that created 36 sessions reported 2,670,745,952 of them.
	if active := st.Active(); active < 0 || uint64(active) > created {
		t.Errorf("sessActive is %d after creating %d sessions: the counter has "+
			"wrapped or drifted from reality", active, created)
	}

	// Every reclaim of a zeroed session charges the `other` protocol bucket,
	// because cgProtoOf(0) is not tcp, udp or icmp.
	if other := st.otherN.Load(); other < 0 {
		t.Errorf("other-protocol session count went negative (%d): a zeroed "+
			"session was reclaimed", other)
	}

	// And it all drains.
	settle(h, now, 3600)
	if got := st.Active(); got != 0 {
		t.Errorf("sessions did not drain to zero: %d", got)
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
