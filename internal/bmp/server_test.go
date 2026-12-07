package bmp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// The receiver over a real socket: transport, dispatch and lifecycle together.

// sender is a test BMP sender — it plays the part FRR plays.
type sender struct {
	t    *testing.T
	conn net.Conn
}

func dial(t *testing.T, s *Server) *sender {
	t.Helper()
	c, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &sender{t: t, conn: c}
}

func (s *sender) send(msgType uint8, body []byte) {
	s.t.Helper()
	hdr := make([]byte, commonHeaderLen)
	hdr[0] = bmpVersion
	binary.BigEndian.PutUint32(hdr[1:5], uint32(commonHeaderLen+len(body)))
	hdr[5] = msgType
	if _, err := s.conn.Write(append(hdr, body...)); err != nil {
		s.t.Fatalf("send: %v", err)
	}
}

func (s *sender) peerUp(peer string) { s.send(TypePeerUp, perPeer(s.t, peer, 64500, true)) }

// route sends a post-policy Route Monitoring message for one prefix.
func (s *sender) route(peer, prefix string, withdraw bool) {
	s.t.Helper()
	p := netip.MustParsePrefix(prefix)
	var upd *bgp.BGPMessage
	if p.Addr().Is4() {
		nlri := []*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(uint8(p.Bits()), p.Addr().String())}
		if withdraw {
			upd = bgp.NewBGPUpdateMessage(nlri, nil, nil)
		} else {
			upd = bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
				bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeNextHop(peer),
			}, nlri)
		}
	} else {
		v6 := []bgp.AddrPrefixInterface{bgp.NewIPv6AddrPrefix(uint8(p.Bits()), p.Addr().String())}
		var attr bgp.PathAttributeInterface = bgp.NewPathAttributeMpReachNLRI(peer, v6)
		if withdraw {
			attr = bgp.NewPathAttributeMpUnreachNLRI(v6)
		}
		upd = bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0), attr}, nil)
	}
	raw, err := upd.Serialize()
	if err != nil {
		s.t.Fatal(err)
	}
	s.send(TypeRouteMonitoring, append(perPeer(s.t, peer, 64500, true), raw...))
}

const (
	peerA = "198.51.100.2"
	peerB = "198.51.100.3"
)

// testServer starts a receiver binding an ephemeral port, with A and B bound to
// their bits and every publish recorded.
func testServer(t *testing.T, settle, expiry time.Duration) (*Server, func() (*dataplane.EligTable, dataplane.EligState)) {
	t.Helper()
	var mu sync.Mutex
	var tab *dataplane.EligTable
	state := dataplane.EligPending
	srv, err := Listen(Config{
		Listen: "127.0.0.1:0", Table: "main", Settle: settle, Expiry: expiry,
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

// waitState blocks until the receiver reaches a state, or fails.
func waitState(t *testing.T, srv *Server, want dataplane.EligState, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if srv.State() == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("state = %v, want %v within %s", srv.State(), want, timeout)
}

// waitHas blocks until the published table holds addr for bit, and returns
// that table. Reading the table the moment waitState returns times two gaps
// that a loaded machine stretches. The receiver changes state and then
// publishes, so for a moment State() is ahead of the table in force. And the
// fresh state says the settle window closed once, not that every route the
// test wrote was inside it: a write that lands after the window arrives with
// the next publish.
func waitHas(t *testing.T, published func() (*dataplane.EligTable, dataplane.EligState), addr string, bit uint32, what string) *dataplane.EligTable {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		tab, _ := published()
		if has(tab, addr, bit) {
			return tab
		}
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestServerPublishesACompleteFeed: the ordinary path over a real socket.
func TestServerPublishesACompleteFeed(t *testing.T) {
	srv, published := testServer(t, 150*time.Millisecond, time.Hour)
	s := dial(t, srv)
	s.peerUp(peerA)
	s.route(peerA, "203.0.113.0/24", false)
	s.route(peerA, "2001:db8::/32", false)
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)

	waitHas(t, published, "203.0.113.9", bitA, "A's IPv4 prefix did not arrive")
	waitHas(t, published, "2001:db8::1", bitA, "A's IPv6 prefix did not arrive")
	tab, state := published()
	if state != dataplane.EligFresh || tab == nil {
		t.Fatalf("published %v / %v", state, tab)
	}
	if has(tab, "203.0.113.9", bitB) {
		t.Error("B sent nothing and must hold nothing")
	}
}

// TestServerIgnoresPrePolicy: pre-policy is what a peer SENT, not what this
// router accepted, and eligibility means accepted. It is counted and ignored,
// so a misconfigured monitor mode is visible rather than silently equivalent.
func TestServerIgnoresPrePolicy(t *testing.T) {
	srv, _ := testServer(t, 150*time.Millisecond, time.Hour)
	s := dial(t, srv)
	s.peerUp(peerA)
	// Hand-built with the L flag CLEAR.
	nlri := []*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(24, "203.0.113.0")}
	upd := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeNextHop(peerA)}, nlri)
	raw, err := upd.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	s.send(TypeRouteMonitoring, append(perPeer(t, peerA, 64500, false), raw...))
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)

	if st := srv.Stats(); st.PrePolicy == 0 {
		t.Error("the pre-policy message should be counted so an operator can see it")
	}
	if st := srv.Stats(); st.Routes != 0 {
		t.Errorf("%d routes were taken from a pre-policy feed", st.Routes)
	}

	// An EMPTY pre-policy message is not a misconfiguration. FRR sends
	// pre-policy end-of-RIB markers whatever the target's monitor mode, and
	// counting those as operator error would light the warning on every
	// correctly configured router.
	before := srv.Stats().PrePolicy
	eor, err := bgp.NewBGPUpdateMessage(nil, nil, nil).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	s.send(TypeRouteMonitoring, append(perPeer(t, peerA, 64500, false), eor...))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.Stats().PrePolicyEmpty == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	st := srv.Stats()
	if st.PrePolicyEmpty == 0 {
		t.Error("the pre-policy end-of-RIB marker was not counted at all")
	}
	if st.PrePolicy != before {
		t.Error("an empty pre-policy message was counted as a misconfiguration")
	}
}

// TestServerDiscardsAPartialRebuild is the specified scenario, over a socket:
// a complete table, a disconnect, a reconnect that delivers only part of the
// replacement, and a second disconnect. The partial view must never be
// published.
func TestServerDiscardsAPartialRebuild(t *testing.T) {
	const settle = 200 * time.Millisecond
	srv, published := testServer(t, settle, time.Hour)

	// Table A: both peers, two prefixes each.
	s1 := dial(t, srv)
	s1.peerUp(peerA)
	s1.peerUp(peerB)
	for _, p := range []string{"203.0.113.0/24", "198.51.100.0/24"} {
		s1.route(peerA, p, false)
		s1.route(peerB, p, false)
	}
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)
	waitHas(t, published, "198.51.100.9", bitB, "table A should have B's last prefix")
	tableA, _ := published()
	if !has(tableA, "203.0.113.9", bitB) {
		t.Fatal("table A should have B's prefix")
	}

	// The feed drops.
	s1.conn.Close()
	waitState(t, srv, dataplane.EligStale, 5*time.Second)
	if tab, _ := published(); tab != tableA {
		t.Fatal("the table changed when the feed merely went away")
	}

	// Reconnect, deliver PART of the replacement, and drop again before the
	// settle timer could ever fire.
	s2 := dial(t, srv)
	s2.peerUp(peerA)
	s2.route(peerA, "203.0.113.0/24", false) // only A, only one prefix
	time.Sleep(settle / 4)
	s2.conn.Close()
	time.Sleep(2 * settle)

	tab, state := published()
	if tab != tableA {
		t.Fatal("a PARTIAL rebuild was published")
	}
	if !has(tab, "203.0.113.9", bitB) || !has(tab, "198.51.100.9", bitB) {
		t.Fatal("the partial rebuild leaked into the table in force: B lost prefixes " +
			"the half-finished feed had not mentioned yet")
	}
	if state != dataplane.EligStale {
		t.Fatalf("state = %v, want stale", state)
	}
}

// TestServerExpiresWhenProvenanceNeverReturns: and then the fallback applies.
func TestServerExpiresWhenProvenanceNeverReturns(t *testing.T) {
	srv, published := testServer(t, 100*time.Millisecond, 600*time.Millisecond)
	s := dial(t, srv)
	s.peerUp(peerA)
	s.route(peerA, "203.0.113.0/24", false)
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)
	s.conn.Close()
	waitState(t, srv, dataplane.EligExpired, 10*time.Second)

	tab, state := published()
	for deadline := time.Now().Add(5 * time.Second); state != dataplane.EligExpired && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
		tab, state = published()
	}
	if state != dataplane.EligExpired {
		t.Fatalf("state = %v", state)
	}
	if tab == nil {
		t.Fatal("expiry publishes an EMPTY table, not nil: the gate is not bypassed")
	}
	if has(tab, "203.0.113.9", bitA) {
		t.Fatal("an expired table still grants eligibility")
	}
}

// TestServerPeerDownRemovesThatPeerOnly.
func TestServerPeerDownRemovesThatPeerOnly(t *testing.T) {
	srv, published := testServer(t, 150*time.Millisecond, time.Hour)
	s := dial(t, srv)
	s.peerUp(peerA)
	s.peerUp(peerB)
	s.route(peerA, "203.0.113.0/24", false)
	s.route(peerB, "203.0.113.0/24", false)
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)

	s.send(TypePeerDown, append(perPeer(t, peerB, 64500, true), 1))
	time.Sleep(500 * time.Millisecond)

	tab, _ := published()
	if !has(tab, "203.0.113.9", bitA) {
		t.Error("A is unaffected by B's session going down")
	}
	if has(tab, "203.0.113.9", bitB) {
		t.Error("B's paths are gone")
	}
}

// TestServerSurvivesGarbage: a sender that goes wrong must cost us the
// connection and nothing else. In particular the table in force must survive,
// because a broken feed is not evidence about anyone's routes.
func TestServerSurvivesGarbage(t *testing.T) {
	srv, published := testServer(t, 100*time.Millisecond, time.Hour)
	s := dial(t, srv)
	s.peerUp(peerA)
	s.route(peerA, "203.0.113.0/24", false)
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)
	before := waitHas(t, published, "203.0.113.9", bitA, "the feed published nothing")

	// A header claiming a version we do not speak.
	s.conn.Write([]byte{9, 0, 0, 0, 20, 0})
	waitState(t, srv, dataplane.EligStale, 5*time.Second)

	tab, _ := published()
	if tab != before {
		t.Fatal("a garbage message replaced the table in force")
	}
	if !has(tab, "203.0.113.9", bitA) {
		t.Fatal("the table stopped answering after a bad message")
	}
	// And the receiver is still listening: the next sender is served.
	s2 := dial(t, srv)
	s2.peerUp(peerA)
	s2.route(peerA, "198.51.100.0/24", false)
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)
}

// TestSetTargetsClearsARemovedBit: unbinding a member must erase every trace of
// its bit, because the runner hands freed bits out again. A leftover entry would
// make a completely unrelated member eligible for prefixes it has no path to —
// the exact fail-open this feature exists to prevent.
func TestSetTargetsClearsARemovedBit(t *testing.T) {
	srv, published := testServer(t, 100*time.Millisecond, time.Hour)
	s := dial(t, srv)
	s.peerUp(peerA)
	s.peerUp(peerB)
	s.route(peerA, "203.0.113.0/24", false)
	s.route(peerB, "203.0.113.0/24", false)
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)
	waitHas(t, published, "203.0.113.1", bitB, "B should hold a path before it is unbound")

	// B's member is removed from the config. A keeps its binding.
	srv.SetTargets(map[netip.Addr]uint32{netip.MustParseAddr(peerA): bitA})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tab, _ := published()
		if !has(tab, "203.0.113.1", bitB) {
			if !has(tab, "203.0.113.1", bitA) {
				t.Fatal("clearing B's bit must not disturb A")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("B's bit was still set after its binding was removed")
}

// TestSetTargetsForcesARedump: a newly bound member's bit has no entries, and
// BMP never repeats what it has already sent. The receiver must therefore drop
// the connection so the sender starts again — and the table already in force
// must stay in force while that happens.
func TestSetTargetsForcesARedump(t *testing.T) {
	srv, published := testServer(t, 100*time.Millisecond, time.Hour)
	// Start with only A bound.
	srv.SetTargets(map[netip.Addr]uint32{netip.MustParseAddr(peerA): bitA})
	s := dial(t, srv)
	s.peerUp(peerA)
	s.peerUp(peerB)
	s.route(peerA, "203.0.113.0/24", false)
	s.route(peerB, "203.0.113.0/24", false) // unbound: counted, not recorded
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)
	before := waitHas(t, published, "203.0.113.1", bitA, "A's route was not published")
	if has(before, "203.0.113.1", bitB) {
		t.Fatal("an unbound peer must not set a bit")
	}

	// Now bind B, as a commit adding a member would.
	srv.SetTargets(map[netip.Addr]uint32{
		netip.MustParseAddr(peerA): bitA,
		netip.MustParseAddr(peerB): bitB,
	})
	// The sender is disconnected...
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && srv.Stats().Connected {
		time.Sleep(10 * time.Millisecond)
	}
	if srv.Stats().Connected {
		t.Fatal("binding a new member should have forced the sender to reconnect")
	}
	// ...and A's eligibility is still enforced from the previous complete table
	// while the redump runs. Poll: the disconnect marks the stats before it
	// publishes the relabelled table, so reading immediately would race the
	// publish rather than test it.
	var tab *dataplane.EligTable
	var state dataplane.EligState
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if tab, state = published(); state == dataplane.EligStale {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if state != dataplane.EligStale {
		t.Fatalf("state = %v, want stale while the feed rebuilds", state)
	}
	if !has(tab, "203.0.113.1", bitA) {
		t.Fatal("the previous complete table must stay in force during a redump")
	}

	// The redump, as FRR would replay it.
	s2 := dial(t, srv)
	s2.peerUp(peerA)
	s2.peerUp(peerB)
	s2.route(peerA, "203.0.113.0/24", false)
	s2.route(peerB, "203.0.113.0/24", false)
	waitState(t, srv, dataplane.EligFresh, 5*time.Second)
	waitHas(t, published, "203.0.113.1", bitB, "after the redump B should hold a path")
	if tab, _ = published(); !has(tab, "203.0.113.1", bitA) {
		t.Fatal("after the redump both members should hold a path")
	}
}

// TestCloseDoesNotWaitForTheSender: the accept goroutine serves a feed inline,
// and serving it means blocking in a read a quiet sender need never end. Closing
// only the listener would leave Close() waiting on that read — and daemon
// shutdown waiting on Close(), which is where this would have been noticed: as a
// router that would not stop.
func TestCloseDoesNotWaitForTheSender(t *testing.T) {
	srv, _ := testServer(t, 100*time.Millisecond, time.Hour)
	// A connected sender that then says nothing at all, which is what a healthy
	// feed looks like between updates.
	c, err := net.Dial("tcp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !srv.Stats().Connected {
		time.Sleep(5 * time.Millisecond)
	}
	if !srv.Stats().Connected {
		t.Fatal("the sender never connected")
	}

	done := make(chan struct{})
	go func() { srv.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked on a silent sender")
	}
}
