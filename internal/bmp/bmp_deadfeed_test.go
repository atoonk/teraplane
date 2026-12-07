package bmp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// A feed that took an incremental update and then died must not come back to
// FRESH on its own.
func TestZZDeadFeedMustNotReturnToFresh(t *testing.T) {
	tr := NewTracker(50*time.Millisecond, 10*time.Second)
	t0 := time.Unix(0, 0)

	// A complete initial view.
	tr.Connected(t0)
	tr.PeerUp(t0)
	tr.Route(netip.MustParsePrefix("10.0.0.0/8"), 1, false, t0)
	tr.Tick(t0.Add(time.Second))
	if got := tr.State(); got != dataplane.EligFresh {
		t.Fatalf("after initial sync: state=%v want fresh", got)
	}

	// An ordinary incremental update on the live feed...
	t1 := t0.Add(2 * time.Second)
	tr.Route(netip.MustParsePrefix("192.0.2.0/24"), 1, true, t1)

	// ...and then the feed dies before the settle timer fires.
	tr.Disconnected(t1)
	if got := tr.State(); got != dataplane.EligStale {
		t.Fatalf("after disconnect: state=%v want stale", got)
	}

	// Time passes with no feed at all.
	tr.Tick(t1.Add(time.Second))
	if got := tr.State(); got != dataplane.EligStale {
		t.Errorf("BUG: dead feed reported %v, want stale", got)
	}

	// And it must still expire.
	tr.Tick(t1.Add(time.Hour))
	if got := tr.State(); got != dataplane.EligExpired {
		t.Errorf("BUG: dead feed reported %v after an hour, want expired", got)
	}
}
