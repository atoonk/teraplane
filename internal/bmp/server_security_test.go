package bmp

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// The receiver is an unauthenticated network input that decides forwarding.
// These tests are about what an unauthorised sender must NOT be able to do.

// secServer is testServer with an allow list.
func secServer(t *testing.T, allow []netip.Prefix, settle time.Duration) (*Server,
	func() (*dataplane.EligTable, dataplane.EligState)) {
	t.Helper()
	var mu sync.Mutex
	var tab *dataplane.EligTable
	state := dataplane.EligPending
	srv, err := Listen(Config{
		Listen: "127.0.0.1:0", Table: "main", Settle: settle, Expiry: time.Hour,
		Allow: allow,
		Targets: map[netip.Addr]uint32{
			netip.MustParseAddr(peerA): bitA,
			netip.MustParseAddr(peerB): bitB,
		},
		Publish: func(tt *dataplane.EligTable, st dataplane.EligState) {
			mu.Lock()
			defer mu.Unlock()
			tab, state = tt, st
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv, func() (*dataplane.EligTable, dataplane.EligState) {
		mu.Lock()
		defer mu.Unlock()
		return tab, state
	}
}

// TestSecurityUnauthorizedSenderCannotPublish is the headline: a sender whose
// address is not allowed must not be able to move eligibility at all. Without
// the check, ONE Peer Up and a settle window publishes an empty table labelled
// FRESH -- and an empty table makes every bound member ineligible, so every
// gated group falls back or drops.
func TestSecurityUnauthorizedSenderCannotPublish(t *testing.T) {
	// The test dials from 127.0.0.1, so allowing only documentation space
	// makes this connection unauthorised.
	srv, get := secServer(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		30*time.Millisecond)

	c, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Write a well-formed Peer Up anyway -- one is all it would take. Errors are
	// ignored on purpose: the receiver closing on us IS the expected outcome,
	// and a broken pipe here is the feature working.
	hdr := []byte{bmpVersion, 0, 0, 0, byte(commonHeaderLen + perPeerHeaderLen), TypePeerUp}
	_, _ = c.Write(append(hdr, perPeer(t, peerA, 64500, true)...))
	time.Sleep(400 * time.Millisecond) // several settle windows

	if got := srv.State(); got != dataplane.EligPending {
		t.Fatalf("an unauthorised sender moved the receiver to %v; it must stay pending", got)
	}
	if tab, st := get(); tab != nil || st != dataplane.EligPending {
		t.Fatalf("an unauthorised sender caused a publish: table=%v state=%v", tab != nil, st)
	}
	if n := srv.Stats().Rejected; n == 0 {
		t.Fatal("the refusal was not counted, so an operator cannot see it happening")
	}
	if n := srv.Stats().Messages; n != 0 {
		t.Fatalf("%d messages were parsed from an unauthorised sender; the connection "+
			"must be closed without being read", n)
	}
}

// TestSecurityUnauthorizedSenderCannotDisturbALiveTable: the same, once a
// legitimate feed is established. An outsider must not be able to knock the
// real table out or relabel it.
//
// The good feed dials from 127.0.0.2 (loopback is a whole /8 on Linux) so that
// the allow list can name it and exclude the default 127.0.0.1 source an
// ordinary dial uses.
func TestSecurityUnauthorizedSenderCannotDisturbALiveTable(t *testing.T) {
	srv, get := secServer(t, []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")},
		30*time.Millisecond)

	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	c, err := d.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Skipf("cannot source from 127.0.0.2 here: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	good := &sender{t: t, conn: c}
	good.peerUp(peerA)
	good.route(peerA, "10.0.0.0/8", false)
	waitState(t, srv, dataplane.EligFresh, 2*time.Second)
	before := waitHas(t, get, "10.0.0.1", bitA, "the allowed feed published nothing")

	// An outsider, from 127.0.0.1, which the allow list excludes.
	bad, err := net.Dial("tcp", srv.Addr().String())
	if err == nil {
		defer bad.Close()
		bad.Write([]byte{bmpVersion, 0, 0, 0, 6, TypePeerUp})
	}
	time.Sleep(300 * time.Millisecond)

	if got := srv.State(); got != dataplane.EligFresh {
		t.Fatalf("state went to %v after a refused connection; the live feed is untouched", got)
	}
	if now, _ := get(); now != before {
		t.Fatal("a refused connection replaced the table in force")
	}
	// Deliberately NOT asserting Rejected here: connections are served one at a
	// time, so while a feed holds the slot an outsider waits in the listen
	// backlog and is never accepted, let alone read. Being refused on accept is
	// the other test; being unable to disturb a live table is this one.
}

// TestSecurityAllowListAcceptsTheRealFeed: the check must not break the thing
// it protects.
func TestSecurityAllowListAcceptsTheRealFeed(t *testing.T) {
	srv, get := secServer(t, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		30*time.Millisecond)
	s := dial(t, srv)
	s.peerUp(peerA)
	s.route(peerA, "10.0.0.0/8", false)
	waitState(t, srv, dataplane.EligFresh, 2*time.Second)
	if tab := waitHas(t, get, "10.0.0.1", bitA, "the allowed feed published an empty table"); tab.Nets4 == 0 {
		t.Fatal("the published table counts no IPv4 prefix")
	}
}

// TestSecuritySilentSenderCannotHoldTheSlot: connections are served one at a
// time, so a sender that connects and says nothing would lock the real feed out
// for ever -- leaving every gated group in its fallback -- if nothing bounded
// how long it may make no progress.
func TestSecuritySilentSenderCannotHoldTheSlot(t *testing.T) {
	var mu sync.Mutex
	state := dataplane.EligPending
	srv, err := Listen(Config{
		Listen: "127.0.0.1:0", Table: "main", Settle: 30 * time.Millisecond,
		Expiry: time.Hour, Idle: 150 * time.Millisecond,
		Targets: map[netip.Addr]uint32{netip.MustParseAddr(peerA): bitA},
		Publish: func(_ *dataplane.EligTable, st dataplane.EligState) {
			mu.Lock()
			defer mu.Unlock()
			state = st
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })

	// A sender that connects and never says anything.
	quiet, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()

	// The real feed queues behind it and must still get served.
	real := dial(t, srv)
	real.peerUp(peerA)
	real.route(peerA, "10.0.0.0/8", false)

	waitState(t, srv, dataplane.EligFresh, 3*time.Second)
	// State() turns fresh a moment before the publish that says so.
	published := func() dataplane.EligState {
		mu.Lock()
		defer mu.Unlock()
		return state
	}
	got := published()
	for deadline := time.Now().Add(3 * time.Second); got != dataplane.EligFresh && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
		got = published()
	}
	if got != dataplane.EligFresh {
		t.Fatalf("published state %v; the real feed never got the connection slot", got)
	}
	if n := srv.Stats().IdleDrops; n == 0 {
		t.Fatal("the silent connection was not dropped for idleness")
	}
}

// TestSecurityQuietFeedIsNotDropped is the other half, and the reason the idle
// deadline stops applying once a view is complete: BMP sends route monitoring
// on change, so a stable table is legitimately silent for a long time.
func TestSecurityQuietFeedIsNotDropped(t *testing.T) {
	srv, err := Listen(Config{
		Listen: "127.0.0.1:0", Table: "main", Settle: 30 * time.Millisecond,
		Expiry: time.Hour, Idle: 100 * time.Millisecond,
		Targets: map[netip.Addr]uint32{netip.MustParseAddr(peerA): bitA},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })

	s := dial(t, srv)
	s.peerUp(peerA)
	s.route(peerA, "10.0.0.0/8", false)
	waitState(t, srv, dataplane.EligFresh, 2*time.Second)

	// Say nothing for many idle windows.
	time.Sleep(600 * time.Millisecond)

	if got := srv.State(); got != dataplane.EligFresh {
		t.Fatalf("state=%v: a legitimately quiet feed was dropped after it had "+
			"already published a complete view", got)
	}
	if n := srv.Stats().IdleDrops; n != 0 {
		t.Fatalf("a settled feed was idle-dropped %d times", n)
	}
}

// TestSecurityPeerTableIsBounded: the peer address is chosen by the sender and
// entries are never removed, so an unbounded map is memory the feed controls
// and one exported metric series per entry.
func TestSecurityPeerTableIsBounded(t *testing.T) {
	srv, _ := secServer(t, nil, time.Hour) // settle long: never completes
	s := dial(t, srv)
	for i := 0; i < maxPeers+200; i++ {
		s.peerUp(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String())
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && srv.Stats().PeersDropped == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(srv.Peers()); n > maxPeers {
		t.Fatalf("the peer table grew to %d, past the %d cap", n, maxPeers)
	}
	if srv.Stats().PeersDropped == 0 {
		t.Fatal("peers were dropped without being counted")
	}
}

// TestSecurityRejectionIsVisibleToTheOperator: the counters exist so that
// somebody probing this port is visible. A refusal nobody can see is a refusal
// that gets discovered during an outage, and the published documentation
// promises `rejected` in `show bmp`.
func TestSecurityRejectionIsVisibleToTheOperator(t *testing.T) {
	srv, _ := secServer(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")},
		30*time.Millisecond)
	for i := 0; i < 3; i++ {
		c, err := net.Dial("tcp", srv.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.Stats().Rejected < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	if n := srv.Stats().Rejected; n != 3 {
		t.Fatalf("Stats().Rejected = %d after three refused connections, want 3", n)
	}
}
