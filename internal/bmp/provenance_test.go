package bmp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// The lifecycle, driven directly. Everything here is about one invariant:
// a partially rebuilt table is never published.

const (
	bitA = uint32(1)
	bitB = uint32(2)
)

var t0 = time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// has reports whether the table in force says a target holds a path to an
// address. It asks the table exactly the way the datapath does.
func has(tab *dataplane.EligTable, addr string, bit uint32) bool {
	a := netip.MustParseAddr(addr)
	var v uint32
	if a.Is4() {
		b := a.As4()
		v = tab.Lookup4(uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]))
	} else {
		var ip dataplane.IP6
		copy(ip[:], a.AsSlice())
		v = tab.Lookup6(&ip)
	}
	return v&bit != 0
}

// completeFeed connects, sends routes, and lets the settle timer fire.
func completeFeed(tr *Tracker, at time.Time, routes func(now time.Time)) time.Time {
	tr.Connected(at)
	tr.PeerUp(at)
	routes(at)
	at = at.Add(DefaultSettle + time.Second)
	tr.Tick(at)
	return at
}

// TestStartsPending: before anything is learned there is no table, and no bound
// member is eligible. The gate is not bypassed just because the router is new.
func TestStartsPending(t *testing.T) {
	tr := NewTracker(0, 0)
	if tr.State() != dataplane.EligPending {
		t.Fatalf("state = %v, want pending", tr.State())
	}
	if tr.Table() != nil {
		t.Fatal("there is no table before a feed completes")
	}
	// A nil table answers 0 for everything, which is what makes this fail
	// closed rather than open.
	if has(tr.Table(), "203.0.113.1", bitA) {
		t.Fatal("a nil table granted eligibility")
	}
}

// TestCompleteFeedPublishes: the ordinary path.
func TestCompleteFeedPublishes(t *testing.T) {
	tr := NewTracker(0, 0)
	at := completeFeed(tr, t0, func(now time.Time) {
		tr.Route(pfx("203.0.113.0/24"), bitA, false, now)
		tr.Route(pfx("198.51.100.0/24"), bitA|bitB, false, now)
	})
	_ = at
	if tr.State() != dataplane.EligFresh {
		t.Fatalf("state = %v, want fresh", tr.State())
	}
	if !has(tr.Table(), "203.0.113.9", bitA) {
		t.Error("A should hold 203.0.113.0/24")
	}
	if has(tr.Table(), "203.0.113.9", bitB) {
		t.Error("B was never sent 203.0.113.0/24")
	}
}

// TestNothingPublishedBeforeSettle: a rebuild in progress is invisible. This is
// the invariant at its simplest — halfway through a dump is not an answer.
func TestNothingPublishedBeforeSettle(t *testing.T) {
	tr := NewTracker(0, 0)
	tr.Connected(t0)
	tr.PeerUp(t0)
	tr.Route(pfx("203.0.113.0/24"), bitA, false, t0)
	tr.Tick(t0.Add(100 * time.Millisecond))
	if tr.Table() != nil || tr.State() != dataplane.EligPending {
		t.Fatalf("a rebuild in progress was published: state=%v table=%v", tr.State(), tr.Table())
	}
}

// TestQuietWithoutAPeerIsNotComplete: silence before any session came up means
// the feed has not started, not that it has finished. Treating it as complete
// would publish an empty table and take every member out of service.
func TestQuietWithoutAPeerIsNotComplete(t *testing.T) {
	tr := NewTracker(0, 0)
	tr.Connected(t0)
	tr.Tick(t0.Add(10 * DefaultSettle))
	if tr.State() != dataplane.EligPending || tr.Table() != nil {
		t.Fatalf("an empty, silent feed was treated as a complete table: %v", tr.State())
	}
}

// TestPartialRebuildNeverReplacesAComplete is the scenario specified for this
// feature, start to finish:
//
//	complete table A is active
//	BMP disconnects
//	reconnect begins building table B
//	only part of B arrives
//	BMP disconnects again
//	partial B must never replace A
//	A eventually expires if provenance does not recover
//	the configured fallback then applies
func TestPartialRebuildNeverReplacesAComplete(t *testing.T) {
	const expiry = 30 * time.Second
	tr := NewTracker(0, expiry)

	// Table A: both targets carry both prefixes.
	at := completeFeed(tr, t0, func(now time.Time) {
		tr.Route(pfx("203.0.113.0/24"), bitA|bitB, false, now)
		tr.Route(pfx("198.51.100.0/24"), bitA|bitB, false, now)
	})
	if tr.State() != dataplane.EligFresh {
		t.Fatalf("table A did not publish: %v", tr.State())
	}
	tableA := tr.Table()

	// The feed drops. A stays in force, and says so.
	at = at.Add(time.Second)
	tr.Disconnected(at)
	if tr.State() != dataplane.EligStale {
		t.Fatalf("state = %v after a disconnect, want stale", tr.State())
	}
	if tr.Table() != tableA {
		t.Fatal("the table in force changed when the feed merely went away")
	}
	if !has(tr.Table(), "203.0.113.9", bitB) {
		t.Fatal("a stale table must keep answering: it was accurate when it was built")
	}

	// Reconnect, and only PART of B arrives: one prefix, and only from A.
	at = at.Add(time.Second)
	tr.Connected(at)
	tr.PeerUp(at)
	tr.Route(pfx("203.0.113.0/24"), bitA, false, at)
	// ...and the feed dies again before the settle timer could ever fire.
	at = at.Add(DefaultSettle / 4)
	tr.Disconnected(at)
	tr.Tick(at)

	if tr.Table() != tableA {
		t.Fatal("a PARTIAL rebuild replaced a complete table")
	}
	if !has(tr.Table(), "203.0.113.9", bitB) {
		t.Fatal("the partial rebuild leaked into the table in force: B lost a prefix " +
			"it holds, because the half-finished feed had not mentioned it yet")
	}
	if !has(tr.Table(), "198.51.100.9", bitA) {
		t.Fatal("the partial rebuild leaked: a prefix it had not reached yet vanished")
	}
	if tr.State() != dataplane.EligStale {
		t.Fatalf("state = %v, want stale", tr.State())
	}

	// Provenance never recovers. Expiry is measured from when A was last known
	// current, so repeated failed reconnects do not keep resetting the clock.
	at = at.Add(expiry)
	if !tr.Tick(at) {
		t.Fatal("the table should have expired")
	}
	if tr.State() != dataplane.EligExpired {
		t.Fatalf("state = %v, want expired", tr.State())
	}
	// Expired means an EMPTY table, not a bypassed gate: every bound member is
	// ineligible and the group applies its configured fallback.
	if tr.Table() == nil {
		t.Fatal("expiry must publish an empty table, not nil")
	}
	if has(tr.Table(), "203.0.113.9", bitA) || has(tr.Table(), "203.0.113.9", bitB) {
		t.Fatal("an expired table still grants eligibility")
	}
}

// TestFailedReconnectsDoNotPostponeExpiry: the clock runs from the last known-
// good table, so a feed that flaps without ever completing still expires on
// time. Restarting it on every reconnect would let a permanently broken feed
// keep a stale table alive for ever.
func TestFailedReconnectsDoNotPostponeExpiry(t *testing.T) {
	const expiry = 30 * time.Second
	tr := NewTracker(0, expiry)
	at := completeFeed(tr, t0, func(now time.Time) {
		tr.Route(pfx("203.0.113.0/24"), bitA, false, now)
	})
	tr.Disconnected(at)
	// Five reconnects that never complete, spread over the expiry window.
	for i := 0; i < 5; i++ {
		at = at.Add(expiry / 6)
		tr.Connected(at)
		tr.PeerUp(at)
		tr.Route(pfx("203.0.113.0/24"), bitA, false, at)
		tr.Disconnected(at.Add(time.Millisecond))
		tr.Tick(at.Add(time.Millisecond))
	}
	at = at.Add(expiry)
	tr.Tick(at)
	if tr.State() != dataplane.EligExpired {
		t.Fatalf("state = %v after %s of never completing, want expired", tr.State(), expiry)
	}
}

// TestRecoveryPublishesTheNewTable: a feed that comes back and completes
// replaces the stale table wholesale, including forgetting what is gone.
func TestRecoveryPublishesTheNewTable(t *testing.T) {
	tr := NewTracker(0, 0)
	at := completeFeed(tr, t0, func(now time.Time) {
		tr.Route(pfx("203.0.113.0/24"), bitA|bitB, false, now)
	})
	tr.Disconnected(at.Add(time.Second))

	// It comes back, and this time B does not carry the prefix.
	at = at.Add(2 * time.Second)
	at = completeFeed(tr, at, func(now time.Time) {
		tr.Route(pfx("203.0.113.0/24"), bitA, false, now)
	})
	if tr.State() != dataplane.EligFresh {
		t.Fatalf("state = %v after recovery, want fresh", tr.State())
	}
	if !has(tr.Table(), "203.0.113.9", bitA) {
		t.Error("A still holds it")
	}
	if has(tr.Table(), "203.0.113.9", bitB) {
		t.Error("B no longer holds it, and a completed rebuild replaces the table wholesale")
	}
}

// TestPeerDownOnALiveFeed: an ordinary incremental change, not a rebuild.
func TestPeerDownOnALiveFeed(t *testing.T) {
	tr := NewTracker(0, 0)
	at := completeFeed(tr, t0, func(now time.Time) {
		tr.Route(pfx("203.0.113.0/24"), bitA|bitB, false, now)
		tr.Route(pfx("198.51.100.0/24"), bitB, false, now)
	})
	tr.PeerDown(bitB, at)
	at = at.Add(DefaultSettle + time.Second)
	if !tr.Tick(at) {
		t.Fatal("a peer going down should republish")
	}
	if !has(tr.Table(), "203.0.113.9", bitA) {
		t.Error("A is unaffected by B's session dropping")
	}
	if has(tr.Table(), "203.0.113.9", bitB) {
		t.Error("B's paths are all gone")
	}
	if has(tr.Table(), "198.51.100.9", bitB) {
		t.Error("the prefix only B held should be gone entirely")
	}
	if tr.State() != dataplane.EligFresh {
		t.Fatalf("state = %v; a peer going down is not a provenance failure", tr.State())
	}
}

// TestWithdrawOnALiveFeed: one prefix from one peer, which is the fine-grained
// case the whole feature exists for.
func TestWithdrawOnALiveFeed(t *testing.T) {
	tr := NewTracker(0, 0)
	at := completeFeed(tr, t0, func(now time.Time) {
		tr.Route(pfx("203.0.113.0/24"), bitA|bitB, false, now)
		tr.Route(pfx("198.51.100.0/24"), bitA|bitB, false, now)
	})
	tr.Route(pfx("203.0.113.0/24"), bitB, true, at) // B withdraws one
	at = at.Add(DefaultSettle + time.Second)
	tr.Tick(at)
	if has(tr.Table(), "203.0.113.9", bitB) {
		t.Error("B withdrew this prefix")
	}
	if !has(tr.Table(), "198.51.100.9", bitB) {
		t.Error("B still holds the other one; a withdrawal is per prefix")
	}
}

// TestIPv6Parity: the same lifecycle, the same store, the other family.
func TestIPv6Parity(t *testing.T) {
	tr := NewTracker(0, 0)
	at := completeFeed(tr, t0, func(now time.Time) {
		tr.Route(pfx("2001:db8::/32"), bitA|bitB, false, now)
		tr.Route(pfx("2001:db8:1::/48"), bitA, false, now)
	})
	_ = at
	if !has(tr.Table(), "2001:db8:1::5", bitA) {
		t.Error("A holds the /48")
	}
	if has(tr.Table(), "2001:db8:1::5", bitB) {
		t.Error("B holds only the /32, and the /48 is more specific")
	}
	if !has(tr.Table(), "2001:db8:2::5", bitB) {
		t.Error("B holds the /32, which covers this")
	}
}

// TestStaleKeepsEnforcing is the semantic that was explicitly approved: a feed
// going away does NOT make members ineligible. The last complete answer was
// accurate when it was given, and it keeps being enforced until it is too old
// to trust. Only its label changes.
func TestStaleKeepsEnforcing(t *testing.T) {
	tr := NewTracker(0, time.Hour)
	at := completeFeed(tr, t0, func(now time.Time) {
		tr.Route(pfx("203.0.113.0/24"), bitA, false, now)
	})
	tr.Disconnected(at.Add(time.Second))
	for _, d := range []time.Duration{time.Second, time.Minute, 30 * time.Minute} {
		tr.Tick(at.Add(d))
		if tr.State() != dataplane.EligStale {
			t.Fatalf("after %s: state = %v, want stale", d, tr.State())
		}
		if !has(tr.Table(), "203.0.113.9", bitA) {
			t.Fatalf("after %s: a stale table stopped answering", d)
		}
		if has(tr.Table(), "203.0.113.9", bitB) {
			t.Fatalf("after %s: a stale table started answering something new", d)
		}
	}
}
