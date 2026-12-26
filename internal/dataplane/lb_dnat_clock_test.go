package dataplane

import (
	"testing"
	"time"
)

// TestLBDNATSessionsAreStampedWithTheSessionClock: the load balancer's nodes
// take the time from the session clock, as the policy node beside them does,
// so one clock decides how old a session is in both tables, and a test can
// move it. The dataplane's wall clock has no say.
func TestLBDNATSessionsAreStampedWithTheSessionClock(t *testing.T) {
	r := newIdleRig(t, protoTCP)
	at := time.Unix(1_800_000_000, 0)
	r.dp.SessionClock = func() int64 { return at.UnixNano() }
	r.dp.Clock = func() time.Time { return at.Add(-time.Hour) }
	k := natSessKey{proto: protoTCP, srcA: idleBackend, dstA: lbClient, srcP: idleTgtPort, dstP: idleCliPort}
	seen := func() int64 {
		e, _ := r.store.lookup(k)
		return e.lastSeen
	}

	r.client(tcpFlagSYN)
	if got := seen(); got != at.UnixNano() {
		t.Fatalf("after the client's packet the session was last seen at %d, want the session clock's %d", got, at.UnixNano())
	}
	at = at.Add(3 * time.Second)
	if !r.backend(tcpFlagSYN | tcpFlagACK) {
		t.Fatal("SYN-ACK not translated back to the VIP")
	}
	if got := seen(); got != at.UnixNano() {
		t.Fatalf("after the backend's packet the session was last seen at %d, want the session clock's %d", got, at.UnixNano())
	}
}
