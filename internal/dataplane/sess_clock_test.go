package dataplane

import (
	"testing"
	"time"
)

// TestSessionClockNeverZeroAndNeverBack: a reading is positive, it counts
// from the start of the process and not from 1970, and no reading is before
// the one before it.
func TestSessionClockNeverZeroAndNeverBack(t *testing.T) {
	last := SessionNowNS()
	if last <= 0 || last > int64(24*time.Hour) {
		t.Fatalf("the first reading is %d, want the time since this process started", last)
	}
	for i := 0; i < 100000; i++ {
		now := SessionNowNS()
		if now < last {
			t.Fatalf("reading %d is %d, before the %d it follows", i, now, last)
		}
		last = now
	}
}

// sweepBoth runs the expiry of both tables at the session clock's now, as
// the runner's timer does.
func (r *svcRig) sweepBoth() {
	now := r.dp.sessionNow()
	r.dnat.sweep(now)
	r.ct.sweep(now)
}

// TestSessionsAgeByTheSessionClockWhateverTheWallClockDoes: packets through
// the nodes in both directions, and the expiry beside them, while the
// dataplane's wall clock is set back an hour and then forward three. A
// session is as old as the session clock says: one that is refreshed stays,
// one that has been idle past its limit goes, nothing goes because the wall
// clock leapt, and a full table makes room by ages measured on the session
// clock.
func TestSessionsAgeByTheSessionClockWhateverTheWallClockDoes(t *testing.T) {
	r := newSvcRig(t)
	wall := r.now
	r.dp.Clock = func() time.Time { return wall }
	const est, unans = svcCliPort, svcCliPort + 1
	r.handshake(est)
	r.toVIP(unans, tcpFlagSYN)

	// The wall clock goes back an hour. A hundred seconds later the SYN is
	// sent again, and a hundred after that the timer looks.
	wall = wall.Add(-time.Hour)
	r.wait(100 * time.Second)
	r.toVIP(unans, tcpFlagSYN)
	if e, ok := r.dnatState(unans); !ok || e.lastSeen != r.now.UnixNano() {
		t.Fatalf("the DNAT session was last seen at %d, want the session clock's %d", e.lastSeen, r.now.UnixNano())
	}
	r.wait(100 * time.Second)
	r.sweepBoth()
	r.wantSessions(2, 2) // 100 s since its last packet, inside the 120 s of an unanswered DNAT session
	r.wait(21 * time.Second)
	r.sweepBoth()
	if _, ok := r.dnatState(unans); ok {
		t.Fatal("an unanswered DNAT session idle for 121 s by the session clock is still there")
	}
	r.wantSessions(1, 2) // the policy table keeps an unanswered session ten minutes

	// The wall clock goes forward three hours, a second passes: nothing
	// expires, and the established connection carries on.
	wall = wall.Add(3 * time.Hour)
	r.wait(time.Second)
	r.sweepBoth()
	r.wantSessions(1, 2)
	r.toVIP(est, tcpFlagACK|tcpFlagPSH)
	r.fromBackend(est, tcpFlagACK|tcpFlagPSH)

	// A full table: the unanswered session makes way when it is a second
	// old by the session clock, not before.
	const first, second = svcCliPort + 2, svcCliPort + 3
	r.dnat.SetLimit(2)
	r.toVIP(first, tcpFlagSYN)
	r.wait(time.Second - time.Nanosecond)
	if w := r.send(0, mkTCPFlags(svcClient, svcVIP, second, svcPort, tcpFlagSYN)); w != nil {
		t.Fatal("an unanswered session made way a nanosecond before it was a second old")
	}
	r.wait(time.Nanosecond)
	r.toVIP(second, tcpFlagSYN)
	if _, ok := r.dnatState(first); ok {
		t.Fatal("the session that made way is still in the DNAT store")
	}
	if _, ok := r.dnatState(est); !ok {
		t.Fatal("the established connection made way")
	}
}

// TestSessionAgesAtTheirBoundariesThroughTheNodes: the ages the rule and the
// expiry go by, with the packets going through the nodes and the session
// clock moved a nanosecond at a time around each boundary.
func TestSessionAgesAtTheirBoundariesThroughTheNodes(t *testing.T) {
	// A half-open connection makes way five seconds after its first answer.
	{
		r := newSvcRig(t)
		const est, half, next = svcCliPort, svcCliPort + 1, svcCliPort + 2
		r.handshake(est)
		r.toVIP(half, tcpFlagSYN)
		r.wait(3 * time.Second)
		r.fromBackend(half, tcpFlagSYN|tcpFlagACK)
		r.dnat.SetLimit(2)
		r.wait(5*time.Second - time.Nanosecond)
		if w := r.send(0, mkTCPFlags(svcClient, svcVIP, next, svcPort, tcpFlagSYN)); w != nil {
			t.Fatal("a half-open connection made way a nanosecond before five seconds after its answer")
		}
		r.wait(time.Nanosecond)
		r.toVIP(next, tcpFlagSYN)
		if _, ok := r.dnatState(half); ok {
			t.Fatal("the half-open connection is still in the DNAT store")
		}
	}
	// An answered UDP flow makes way thirty seconds after its last packet.
	// (Two tables: a search that found nothing leaves a note, and the next
	// one is not a nanosecond later.)
	for _, early := range []bool{true, false} {
		r := newIdleRig(t, protoUDP)
		query := func(port uint16) bool {
			out, _ := inject(t, r.dp, 0, mkL4(lbClient, lbVIP4, protoUDP, port, idleSvcPort))
			return out != nil
		}
		if !query(idleCliPort) || !r.fromVIP(mkL4(idleBackend, lbClient, protoUDP, idleTgtPort, idleCliPort)) {
			t.Fatal("the first flow did not pass both ways")
		}
		r.store.SetLimit(1)
		if early {
			r.now += sessDatagramIdleNs - 1
			if query(idleCliPort + 1) {
				t.Fatal("an answered UDP flow made way a nanosecond before thirty seconds of silence")
			}
			continue
		}
		r.now += sessDatagramIdleNs
		if !query(idleCliPort + 1) {
			t.Fatalf("an answered UDP flow silent for thirty seconds did not make way: %+v", r.store.Stats())
		}
		// And the idle limit of the one that took its place: 120 s to the
		// nanosecond, counted from its only packet.
		r.idle(time.Duration(lbDNATIdleNs))
		if n := r.store.Active(); n != 1 {
			t.Fatalf("a UDP session at its idle limit exactly: %d sessions, want it kept", n)
		}
		r.idle(time.Nanosecond)
		if n := r.store.Active(); n != 0 {
			t.Fatalf("a UDP session a nanosecond past its idle limit: %d sessions, want none", n)
		}
	}
	// An established connection's idle limit, in both tables.
	{
		r := newSvcRig(t)
		r.handshake(svcCliPort)
		r.wait(time.Duration(lbDNATTCPIdleNs))
		r.sweepBoth()
		r.wantSessions(1, 1)
		r.wait(time.Nanosecond)
		r.sweepBoth()
		if d, p := r.dnat.Active(), r.ct.Active(); d != 0 || p != 0 {
			t.Fatalf("a nanosecond past the limit: %d DNAT and %d policy sessions, want none", d, p)
		}
	}
}

// TestPolicySnapshotAgesAreOnTheSessionClock: a session's age in a snapshot
// is the session clock's time since its last packet, with a clock a test
// moves and with the real one.
func TestPolicySnapshotAgesAreOnTheSessionClock(t *testing.T) {
	r := newSvcRig(t)
	r.handshake(svcCliPort)
	r.wait(7 * time.Second)
	if snap := r.ct.Snapshot(r.dp.sessionNow()); len(snap) != 1 || snap[0].AgeNs != int64(7*time.Second) {
		t.Fatalf("snapshot %+v, want one session seven seconds old", snap)
	}
	// Asked with a time before the session's last packet: no negative age.
	if snap := r.ct.Snapshot(r.dp.sessionNow() - int64(time.Hour)); len(snap) != 1 || snap[0].AgeNs != 0 {
		t.Fatalf("snapshot %+v, want an age of zero for a time before the last packet", snap)
	}

	dp := svcChainDP()
	if out, _ := inject(t, dp, 0, mkTCPFlags(svcClient, svcVIP, svcCliPort, svcPort, tcpFlagSYN)); out == nil {
		t.Fatalf("the SYN was dropped: %v", dp.Drops)
	}
	snap := dp.pol.ct.Snapshot(SessionNowNS())
	if len(snap) != 1 || snap[0].AgeNs < 0 || snap[0].AgeNs > int64(time.Minute) {
		t.Fatalf("snapshot %+v, want one session made a moment ago", snap)
	}
}
