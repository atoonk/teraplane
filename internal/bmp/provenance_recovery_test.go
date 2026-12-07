package bmp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// Provenance recovery: the transitions the original suite never drove.
//
// The existing tests take the lifecycle INTO each failure and assert the table
// in force is right. These drive it back OUT again, and across the interleaving
// that broke it: an incremental update in flight when the feed dies.

const (
	rcSettle = 50 * time.Millisecond
	rcExpiry = 10 * time.Second
)

// rcSync drives one complete dump: connect, a peer comes up, some routes, then
// silence long enough to be judged complete.
func rcSync(t *testing.T, tr *Tracker, at time.Time, pfxs ...string) time.Time {
	t.Helper()
	tr.Connected(at)
	tr.PeerUp(at)
	for _, p := range pfxs {
		tr.Route(netip.MustParsePrefix(p), 1, false, at)
	}
	done := at.Add(rcSettle + time.Millisecond)
	if !tr.Tick(done) {
		t.Fatalf("a complete dump at %v did not publish", at)
	}
	if got := tr.State(); got != dataplane.EligFresh {
		t.Fatalf("after a complete dump: state=%v, want fresh", got)
	}
	return done
}

func rcNew() *Tracker { return NewTracker(rcSettle, rcExpiry) }

// mask4 asks the table for an address exactly the way the datapath does.
func mask4(tab *dataplane.EligTable, addr string) uint32 {
	b := netip.MustParseAddr(addr).As4()
	return tab.Lookup4(uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]))
}

// TestProvRecoveryPendingToFresh: the ordinary first sync.
func TestProvRecoveryPendingToFresh(t *testing.T) {
	tr := rcNew()
	if got := tr.State(); got != dataplane.EligPending {
		t.Fatalf("a new tracker is %v, want pending", got)
	}
	if tr.Table() != nil {
		t.Fatal("a pending tracker must publish no table")
	}
	rcSync(t, tr, time.Unix(0, 0), "10.0.0.0/8")
}

// TestProvRecoveryFreshStaleFresh: a feed dies and comes back with a complete
// view. Only a complete view may return a source to FRESH.
func TestProvRecoveryFreshStaleFresh(t *testing.T) {
	tr := rcNew()
	t0 := time.Unix(0, 0)
	done := rcSync(t, tr, t0, "10.0.0.0/8")

	tr.Disconnected(done.Add(time.Second))
	if got := tr.State(); got != dataplane.EligStale {
		t.Fatalf("after disconnect: state=%v, want stale", got)
	}
	if tr.Table() == nil {
		t.Fatal("a stale table must stay in force, not vanish")
	}
	rcSync(t, tr, done.Add(2*time.Second), "10.0.0.0/8", "192.0.2.0/24")
}

// TestProvRecoveryDeadFeedStaysStale is the defect: an incremental update that
// arrived just before the feed died must not be recompiled and republished
// afterwards, which would relabel a dead feed FRESH and reset its expiry clock.
func TestProvRecoveryDeadFeedStaysStale(t *testing.T) {
	tr := rcNew()
	t0 := time.Unix(0, 0)
	done := rcSync(t, tr, t0, "10.0.0.0/8")

	// An ordinary incremental update on the live feed...
	t1 := done.Add(time.Second)
	tr.Route(netip.MustParsePrefix("192.0.2.0/24"), 1, true, t1)
	// ...and the feed dies before the settle timer fires.
	tr.Disconnected(t1)

	// Well inside the expiry window: the clock runs from the last COMPLETE
	// table, and `t1` is already a second into it.
	for _, d := range []time.Duration{0, time.Second, 5 * time.Second} {
		tr.Tick(t1.Add(d))
		if got := tr.State(); got != dataplane.EligStale {
			t.Fatalf("%v after a disconnect that raced an incremental update: "+
				"state=%v, want stale (a dead feed cannot make itself current)", d, got)
		}
	}
	// And the clock must still be running.
	tr.Tick(t1.Add(rcExpiry + time.Second))
	if got := tr.State(); got != dataplane.EligExpired {
		t.Fatalf("state=%v after the expiry window, want expired", got)
	}
}

// TestProvRecoveryStaleToExpired: the clock runs from the last COMPLETE table.
func TestProvRecoveryStaleToExpired(t *testing.T) {
	tr := rcNew()
	done := rcSync(t, tr, time.Unix(0, 0), "10.0.0.0/8")
	tr.Disconnected(done)

	tr.Tick(done.Add(rcExpiry - time.Second))
	if got := tr.State(); got != dataplane.EligStale {
		t.Fatalf("state=%v just before expiry, want stale", got)
	}
	tr.Tick(done.Add(rcExpiry + time.Second))
	if got := tr.State(); got != dataplane.EligExpired {
		t.Fatalf("state=%v past expiry, want expired", got)
	}
	if n := tr.Table().Nets4; n != 0 {
		t.Fatalf("an expired table still carries %d v4 nets; it must be emptied so "+
			"every bound member becomes ineligible and the group falls back", n)
	}
}

// TestProvRecoveryExpiredToFresh: a source that expired and then came back.
func TestProvRecoveryExpiredToFresh(t *testing.T) {
	tr := rcNew()
	done := rcSync(t, tr, time.Unix(0, 0), "10.0.0.0/8")
	tr.Disconnected(done)
	tr.Tick(done.Add(rcExpiry + time.Second))
	if got := tr.State(); got != dataplane.EligExpired {
		t.Fatalf("state=%v, want expired", got)
	}
	rcSync(t, tr, done.Add(rcExpiry+2*time.Second), "10.0.0.0/8")
	if tr.Table().Nets4 == 0 {
		t.Fatal("the recovered table carries nothing")
	}
}

// TestProvRecoveryRepeatedPartialRebuilds: a feed that reconnects and dies
// repeatedly without ever completing must neither publish a fraction of the
// truth nor keep pushing its expiry out.
func TestProvRecoveryRepeatedPartialRebuilds(t *testing.T) {
	tr := rcNew()
	t0 := time.Unix(0, 0)
	done := rcSync(t, tr, t0, "10.0.0.0/8")
	before := tr.Table()

	at := done
	for i := 0; i < 5; i++ {
		at = at.Add(time.Second)
		tr.Connected(at)
		tr.PeerUp(at)
		tr.Route(netip.MustParsePrefix("198.18.0.0/16"), 1, false, at) // partial
		tr.Disconnected(at.Add(10 * time.Millisecond))                 // died mid-dump
		tr.Tick(at.Add(time.Second))
		if tr.Table() != before {
			t.Fatalf("reconnect %d published a partial rebuild", i)
		}
		if got := tr.State(); got != dataplane.EligStale {
			t.Fatalf("reconnect %d: state=%v, want stale", i, got)
		}
	}
	// Expiry is measured from the last COMPLETE table, so five reconnects have
	// not bought the table any extra life.
	tr.Tick(done.Add(rcExpiry + time.Second))
	if got := tr.State(); got != dataplane.EligExpired {
		t.Fatalf("state=%v: repeated reconnects extended the expiry window", got)
	}
}

// TestProvRecoveryAdoptKeepsTheClockRunning is the config-edit case. Restarting
// the receiver does not un-install the table it published, so the replacement
// has to inherit its age or that table is enforced for ever.
func TestProvRecoveryAdoptKeepsTheClockRunning(t *testing.T) {
	old := rcNew()
	done := rcSync(t, old, time.Unix(0, 0), "10.0.0.0/8")
	snap := old.Snapshot()

	// The operator edits `bmp { ... }`; the receiver restarts.
	fresh := rcNew()
	fresh.Adopt(snap.Table, snap.CompletedAt)
	if got := fresh.State(); got != dataplane.EligStale {
		t.Fatalf("an adopted table is %v, want stale: it is real, but nothing is "+
			"feeding it yet", got)
	}
	if fresh.Table() == nil {
		t.Fatal("the adopted table must stay in force; the dataplane still has it")
	}
	// And it still expires on time, measured from the ORIGINAL completion.
	fresh.Tick(done.Add(rcExpiry - time.Second))
	if got := fresh.State(); got != dataplane.EligStale {
		t.Fatalf("state=%v before the window, want stale", got)
	}
	fresh.Tick(done.Add(rcExpiry + time.Second))
	if got := fresh.State(); got != dataplane.EligExpired {
		t.Fatalf("state=%v: a receiver restart disarmed the expiry timer, so the "+
			"table would be enforced for ever with no feed behind it", got)
	}
}

// TestProvRecoveryAdoptThenRealFeed: a reconnect after an adoption still works.
func TestProvRecoveryAdoptThenRealFeed(t *testing.T) {
	old := rcNew()
	done := rcSync(t, old, time.Unix(0, 0), "10.0.0.0/8")
	snap := old.Snapshot()

	fresh := rcNew()
	fresh.Adopt(snap.Table, snap.CompletedAt)
	rcSync(t, fresh, done.Add(time.Second), "10.0.0.0/8", "203.0.113.0/24")
	if got := fresh.Table().Nets4; got != 2 {
		t.Fatalf("the rebuilt table carries %d v4 nets, want 2: the adopted table's "+
			"store belonged to a feed we no longer have and must not be reused", got)
	}
}

// TestProvRecoverySessionDownThenUp: one monitored session drops and comes
// back on a feed that stays connected throughout. The peer's contributions go
// and return; the feed itself never stops being FRESH, because nothing about
// the FEED changed -- which is the distinction `show bmp` exists to draw.
func TestProvRecoverySessionDownThenUp(t *testing.T) {
	tr := rcNew()
	t0 := time.Unix(0, 0)

	// Two peers, two bits, each with its own prefix plus a shared one.
	tr.Connected(t0)
	tr.PeerUp(t0)
	tr.Route(netip.MustParsePrefix("10.0.0.0/8"), 1, false, t0)
	tr.Route(netip.MustParsePrefix("10.0.0.0/8"), 2, false, t0)
	tr.Route(netip.MustParsePrefix("192.0.2.0/24"), 2, false, t0)
	done := t0.Add(rcSettle + time.Millisecond)
	if !tr.Tick(done) {
		t.Fatal("the initial dump did not publish")
	}
	const shared, only2 = "10.1.2.3", "192.0.2.7"
	if got := mask4(tr.Table(), shared); got != 3 {
		t.Fatalf("both peers hold 10/8: mask=%d, want 3", got)
	}

	// Peer 2's session drops. Its routes go with it, on a feed that is fine.
	t1 := done.Add(time.Second)
	tr.PeerDown(2, t1)
	tr.Tick(t1.Add(rcSettle + time.Millisecond))
	if got := tr.State(); got != dataplane.EligFresh {
		t.Fatalf("state=%v after ONE session dropped; the FEED is healthy and a "+
			"session going down is an ordinary incremental change", got)
	}
	if got := mask4(tr.Table(), shared); got != 1 {
		t.Fatalf("after peer 2 went down, 10/8 mask=%d, want 1 (peer 1 only)", got)
	}
	if got := mask4(tr.Table(), only2); got != 0 {
		t.Fatalf("peer 2's own prefix still resolves to mask %d after it went down", got)
	}

	// And it comes back.
	t2 := t1.Add(time.Second)
	tr.PeerUp(t2)
	tr.Route(netip.MustParsePrefix("10.0.0.0/8"), 2, false, t2)
	tr.Route(netip.MustParsePrefix("192.0.2.0/24"), 2, false, t2)
	tr.Tick(t2.Add(rcSettle + time.Millisecond))
	if got := mask4(tr.Table(), shared); got != 3 {
		t.Fatalf("after peer 2 recovered, 10/8 mask=%d, want 3", got)
	}
	if got := mask4(tr.Table(), only2); got != 2 {
		t.Fatalf("after peer 2 recovered, its own prefix mask=%d, want 2", got)
	}
	if got := tr.State(); got != dataplane.EligFresh {
		t.Fatalf("state=%v, want fresh", got)
	}
}
