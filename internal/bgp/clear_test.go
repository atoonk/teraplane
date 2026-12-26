package bgp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v3/pkg/server"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/hoststack"
)

// clearRig is a speaker (10.0.0.1) with two neighbors: peer (10.0.0.2), played
// by hand one connection at a time, which waits for the speaker to connect,
// and other (10.0.0.3), a speaker of its own that announces clearOtherRoute.
type clearRig struct {
	m         *Manager
	stk       *hoststack.Stack
	conns     chan net.Conn           // what the speaker opened to peer
	routes    atomic.Pointer[[]Route] // the last push
	otherLost atomic.Bool             // a push without other's route, after one with it
}

var (
	clearPeer       = netip.MustParseAddr("10.0.0.2")
	clearOther      = netip.MustParseAddr("10.0.0.3")
	clearPeerRoute  = netip.MustParsePrefix("203.0.113.0/24")
	clearOtherRoute = netip.MustParsePrefix("198.51.100.0/24")
	clearOwnRoute   = netip.MustParsePrefix("192.0.2.0/24")
)

// clearReconnect bounds a fresh connection attempt: the speaker makes one a
// second or two after it is given the neighbor. What a clear must not leave the
// neighbor to is longer: 30 s after a reset, two minutes between two attempts,
// four for an OPEN.
const clearReconnect = 10 * time.Second

// clearStart starts the rig. peer is on the stack from the start unless absent
// is given, which is told of every packet to it until (*clearRig).listen.
func clearStart(t *testing.T, absent func(ip []byte), opts ...StartOption) *clearRig {
	t.Helper()
	r := &clearRig{conns: make(chan net.Conn, 16)}
	addrs := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("10.0.0.3/24")}
	var err error
	r.stk, err = hoststack.New(addrs, 1500, false, func(ip []byte, _ hoststack.GSOInfo) {
		if absent != nil {
			absent(ip)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.stk.Close() })
	if absent == nil {
		r.listen(t)
	}
	start := func(local string, as uint32, neighbors map[netip.Addr]*config.BGPNeighbor, onBest func([]Route), opts ...StartOption) *Manager {
		m, err := Start(&config.BGPConfig{LocalAS: as, RouterID: netip.MustParseAddr(local),
			Filters: map[string]*config.BGPFilter{"all": {Rules: permitAllRules}}, Neighbors: neighbors},
			[]netip.Prefix{netip.MustParsePrefix(local + "/24")}, r.stk, slog.Default(), onBest, opts...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Stop)
		return m
	}
	all := []string{"all"}
	r.m = start("10.0.0.1", 65001, map[netip.Addr]*config.BGPNeighbor{
		clearPeer:  {PeerAS: 65002, Import: all, Export: all},
		clearOther: {PeerAS: 65003, Import: all}, // sent nothing, so it is never stopped as it takes an UPDATE (below)
	}, func(rs []Route) {
		had := r.has(clearOtherRoute)
		r.routes.Store(&rs)
		if had && !r.has(clearOtherRoute) {
			r.otherLost.Store(true)
		}
	}, opts...)
	other := start("10.0.0.3", 65003, map[netip.Addr]*config.BGPNeighbor{
		netip.MustParseAddr("10.0.0.1"): {PeerAS: 65001, Import: all, Export: all}}, func([]Route) {})
	if err := other.SetOriginated([]Route{{Prefix: clearOtherRoute, NextHop: netip.IPv4Unspecified()}}); err != nil {
		t.Fatal(err)
	}
	// gobgp's StopBgp races with an UPDATE that is being received: the speaker
	// is stopped only once it has other's.
	t.Cleanup(func() {
		if !t.Failed() {
			clearWait(t, "other's route", 60*time.Second, func() bool { return r.has(clearOtherRoute) })
		}
	})
	return r
}

// listen puts peer on the stack and takes what the speaker opens to it.
func (r *clearRig) listen(t *testing.T) {
	t.Helper()
	if err := r.stk.AddAddress(netip.PrefixFrom(clearPeer, 24)); err != nil {
		t.Fatal(err)
	}
	l, err := r.stk.ListenTCP(netip.AddrPortFrom(clearPeer, 179))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r.conns <- c
		}
	}()
}

// has says whether the last push has prefix.
func (r *clearRig) has(prefix netip.Prefix) bool {
	rs := r.routes.Load()
	return rs != nil && slices.ContainsFunc(*rs, func(rt Route) bool { return rt.Prefix == prefix })
}

func (r *clearRig) state(ip netip.Addr) string { return holdListed(r.m, ip).SessionState }

func clearWait(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not within %v", what, d)
		}
	}
}

// clear clears peer and wants note for an answer.
func (r *clearRig) clear(t *testing.T, note string) {
	t.Helper()
	if got, err := r.m.ClearPeer(clearPeer, false); err != nil || got != note {
		t.Fatalf("clear in %s: %q, %v, want %q", r.state(clearPeer), got, err, note)
	}
}

// clearConn is one connection of the speaker to peer.
type clearConn struct {
	net.Conn
	t *testing.T
}

// accept is the next connection the speaker opens, within d.
func (r *clearRig) accept(t *testing.T, d time.Duration) clearConn {
	t.Helper()
	select {
	case c := <-r.conns:
		t.Cleanup(func() { c.Close() })
		return clearConn{c, t}
	case <-time.After(d):
		t.Fatalf("no new connection within %v: %s", d, r.state(clearPeer))
		return clearConn{}
	}
}

func (c clearConn) send(m *gobgp.BGPMessage) {
	c.t.Helper()
	b, err := m.Serialize()
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.Write(b); err != nil {
		c.t.Fatal(err)
	}
}

// until is the next message of type want, or the error that ended the
// connection before it.
func (c clearConn) until(want uint8) (*gobgp.BGPMessage, error) {
	c.SetReadDeadline(time.Now().Add(clearReconnect))
	for {
		b := make([]byte, gobgp.BGP_HEADER_LENGTH)
		if _, err := io.ReadFull(c, b); err != nil {
			return nil, err
		}
		b = append(b, make([]byte, int(binary.BigEndian.Uint16(b[16:18]))-len(b))...)
		if _, err := io.ReadFull(c, b[gobgp.BGP_HEADER_LENGTH:]); err != nil {
			return nil, err
		}
		if b[18] == want {
			return gobgp.ParseBGPMessage(b)
		}
	}
}

func (c clearConn) mustUntil(want uint8) *gobgp.BGPMessage {
	c.t.Helper()
	m, err := c.until(want)
	if err != nil {
		c.t.Fatalf("waiting for a BGP message of type %d: %v", want, err)
	}
	return m
}

// wantClosed wants the speaker to end the connection.
func (c clearConn) wantClosed() {
	c.t.Helper()
	_, err := c.until(0) // no message has type 0
	if ne := net.Error(nil); err == nil || errors.As(err, &ne) && ne.Timeout() {
		c.t.Fatalf("the old connection is still open: %v", err)
	}
}

// open answers the speaker's OPEN, and returns when the speaker is in
// OPENCONFIRM: it has sent its KEEPALIVE and waits for peer's.
func (c clearConn) open() {
	c.t.Helper()
	c.mustUntil(gobgp.BGP_MSG_OPEN)
	c.send(gobgp.NewBGPOpenMessage(65002, 90, clearPeer.String(), []gobgp.OptionParameterInterface{
		gobgp.NewOptionParameterCapability([]gobgp.ParameterCapabilityInterface{
			gobgp.NewCapMultiProtocol(gobgp.RF_IPv4_UC), gobgp.NewCapFourOctetASNumber(65002)})}))
	c.mustUntil(gobgp.BGP_MSG_KEEPALIVE)
}

// establish completes the session and announces prefix on it.
func (c clearConn) establish(prefix netip.Prefix) {
	c.t.Helper()
	c.open()
	c.send(gobgp.NewBGPKeepAliveMessage())
	c.announce(prefix)
}

func (c clearConn) announce(prefix netip.Prefix) {
	c.t.Helper()
	c.send(gobgp.NewBGPUpdateMessage(nil, []gobgp.PathAttributeInterface{
		gobgp.NewPathAttributeOrigin(0),
		gobgp.NewPathAttributeAsPath([]gobgp.AsPathParamInterface{gobgp.NewAs4PathParam(gobgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65002})}),
		gobgp.NewPathAttributeNextHop(clearPeer.String()),
	}, []*gobgp.IPAddrPrefix{gobgp.NewIPAddrPrefix(uint8(prefix.Bits()), prefix.Addr().String())}))
}

// up establishes peer's session on the speaker's next connection, and waits for
// its route.
func (r *clearRig) up(t *testing.T, d time.Duration) clearConn {
	t.Helper()
	c := r.accept(t, d)
	c.establish(clearPeerRoute)
	clearWait(t, "peer's route", clearReconnect, func() bool { return r.has(clearPeerRoute) })
	return c
}

// An established session: the neighbor is told Administrative Reset with the
// reason, its route is withdrawn, and the speaker connects again by itself and
// has the route back. The other neighbor's session and route stay throughout.
func TestClearEstablished(t *testing.T) {
	r := clearStart(t, nil)
	c := r.up(t, clearReconnect)
	clearWait(t, "other's route", 60*time.Second, func() bool { return r.has(clearOtherRoute) })

	start := time.Now()
	r.clear(t, noteReset)
	n := c.mustUntil(gobgp.BGP_MSG_NOTIFICATION).Body.(*gobgp.BGPNotification)
	if n.ErrorCode != gobgp.BGP_ERROR_CEASE || n.ErrorSubcode != gobgp.BGP_ERROR_SUB_ADMINISTRATIVE_RESET ||
		!strings.Contains(string(n.Data), "cleared by the operator") {
		t.Fatalf("notification %d/%d %q", n.ErrorCode, n.ErrorSubcode, n.Data)
	}
	c.wantClosed()
	clearWait(t, "peer's route withdrawn", clearReconnect, func() bool { return !r.has(clearPeerRoute) })
	r.up(t, 45*time.Second)
	t.Logf("established again %v after the clear", time.Since(start))
	if o := holdListed(r.m, clearOther); o.SessionState != "ESTABLISHED" || o.UptimeSecs < int64(time.Since(start).Seconds()) || r.otherLost.Load() {
		t.Fatalf("the other neighbor: %+v, its route lost: %v", o, r.otherLost.Load())
	}
}

// A session that is not established starts over at once, whatever it waits for.
func TestClearConnecting(t *testing.T) {
	t.Run("OPENSENT", func(t *testing.T) {
		r := clearStart(t, nil)
		c := r.accept(t, clearReconnect)
		c.mustUntil(gobgp.BGP_MSG_OPEN) // and no answer
		clearWait(t, "OPENSENT", clearReconnect, func() bool { return r.state(clearPeer) == "OPENSENT" })
		clearStartsOver(t, r, c)
	})
	t.Run("OPENCONFIRM", func(t *testing.T) {
		r := clearStart(t, nil)
		c := r.accept(t, clearReconnect)
		c.open() // and no KEEPALIVE
		clearWait(t, "OPENCONFIRM", clearReconnect, func() bool { return r.state(clearPeer) == "OPENCONFIRM" })
		clearStartsOver(t, r, c)
	})
	t.Run("ACTIVE", func(t *testing.T) {
		// The attempt goes nowhere: peer is not on the stack yet, and answers
		// only a connection that is opened after it is.
		syn := make(chan struct{}, 1)
		r := clearStart(t, func(ip []byte) {
			if len(ip) >= 20 && netip.AddrFrom4([4]byte(ip[16:20])) == clearPeer {
				select {
				case syn <- struct{}{}:
				default:
				}
			}
		})
		select {
		case <-syn:
		case <-time.After(clearReconnect):
			t.Fatal("the speaker made no attempt")
		}
		if s := r.state(clearPeer); s != "ACTIVE" {
			t.Fatalf("state %s, want ACTIVE", s)
		}
		r.listen(t)
		start := time.Now()
		r.clear(t, noteRestarted)
		r.up(t, clearReconnect)
		t.Logf("established %v after the clear", time.Since(start))
	})
	t.Run("IDLE", func(t *testing.T) {
		// The 30 s after a reset: a second clear does not wait for them.
		r := clearStart(t, nil)
		c := r.up(t, clearReconnect)
		r.clear(t, noteReset)
		c.wantClosed()
		clearWait(t, "IDLE", clearReconnect, func() bool { return r.state(clearPeer) == "IDLE" })
		start := time.Now()
		r.clear(t, noteRestarted)
		r.up(t, clearReconnect)
		t.Logf("established %v after the clear", time.Since(start))
	})
}

// clearStartsOver clears peer, and wants c closed and a session on a new
// connection.
func clearStartsOver(t *testing.T, r *clearRig, c clearConn) {
	t.Helper()
	start := time.Now()
	r.clear(t, noteRestarted)
	c.wantClosed()
	r.up(t, clearReconnect)
	t.Logf("established %v after the clear", time.Since(start))
}

// A soft clear leaves the session as it is: the speaker sends its route again,
// on the same connection, and still takes what peer sends on it.
func TestClearSoftKeepsTheSession(t *testing.T) {
	r := clearStart(t, nil)
	if err := r.m.SetOriginated([]Route{{Prefix: clearOwnRoute, NextHop: netip.IPv4Unspecified()}}); err != nil {
		t.Fatal(err)
	}
	// Before there is a session there is nothing to re-run policy on, and the
	// clear must not say that it did.
	if note, err := r.m.ClearPeer(clearPeer, true); err == nil || !strings.Contains(err.Error(), "no session") {
		t.Fatalf("soft clear without a session: %q, %v", note, err)
	}
	c := r.up(t, clearReconnect)
	own := func() {
		t.Helper()
		for {
			u := c.mustUntil(gobgp.BGP_MSG_UPDATE).Body.(*gobgp.BGPUpdate)
			if slices.ContainsFunc(u.NLRI, func(p *gobgp.IPAddrPrefix) bool { return p.String() == clearOwnRoute.String() }) {
				return
			}
		}
	}
	own()
	if note, err := r.m.ClearPeer(clearPeer, true); err != nil || note != "" {
		t.Fatalf("soft clear: %q, %v", note, err)
	}
	own()
	second := netip.MustParsePrefix("203.0.114.0/24")
	c.announce(second)
	clearWait(t, "a route sent after the soft clear", clearReconnect, func() bool { return r.has(second) && r.has(clearPeerRoute) })
	if len(r.conns) != 0 {
		t.Fatal("the soft clear made a new connection")
	}
}

// The session changes state just as it is cleared: whichever state the clear
// finds, the old connection ends, and the neighbor is in the speaker once and
// connects again. A clear that found it established is followed by a second one,
// so as not to wait the 30 s after a reset.
func TestClearDuringATransition(t *testing.T) {
	r := clearStart(t, nil)
	restart := func(c clearConn, change func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { change(); close(done) }()
		note, err := r.m.ClearPeer(clearPeer, false)
		<-done
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("cleared: %s", note)
		if note == noteRestarted {
			return
		}
		clearWait(t, "the reset session down", clearReconnect, func() bool { return r.state(clearPeer) != "ESTABLISHED" })
		r.clear(t, noteRestarted)
	}
	for range 4 {
		c := r.accept(t, clearReconnect)
		c.open()
		restart(c, func() { // the handshake completes
			b, _ := gobgp.NewBGPKeepAliveMessage().Serialize()
			c.Write(b) // fails if the clear was first
		})
		c.wantClosed()
		c = r.up(t, clearReconnect)
		restart(c, func() { c.Close() }) // the session is lost
		n := 0
		for _, s := range r.m.Sessions() {
			if s.Address == clearPeer.String() {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("the neighbor is listed %d times", n)
		}
	}
	// The speaker still follows the session: its loss withdraws its route.
	c := r.up(t, clearReconnect)
	c.Close()
	clearWait(t, "peer's route withdrawn", clearReconnect, func() bool { return !r.has(clearPeerRoute) })
	if r.state(clearOther) != "ESTABLISHED" {
		t.Fatalf("the other neighbor is %s", r.state(clearOther))
	}
}

// The add after the delete is refused: the clear says that the neighbor is out
// of the speaker, and the add is owed.
func TestClearWithItsReaddRefused(t *testing.T) {
	refuse := false
	m, _ := holdSpeaker(t, WithTestAddPeer(func(ip netip.Addr) error {
		if refuse && ip == holdKept {
			return errors.New("refused")
		}
		return nil
	}))
	refuse = true
	_, err := m.ClearPeer(holdKept, false)
	if err == nil || !strings.Contains(err.Error(), "was removed but could not be added again") || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("clear: %v", err)
	}
	if owed, retried := m.AddOwed(holdKept); !owed || !retried || m.configuredPeers()[holdKept] {
		t.Fatalf("owed %v, retried %v, in the speaker %v", owed, retried, m.configuredPeers()[holdKept])
	}
	refuse = false
	if note, err := m.ClearPeer(holdKept, false); err != nil || note != noteStarted || !m.configuredPeers()[holdKept] {
		t.Fatalf("the next clear did not add it: %q, %v", note, err)
	}
}

// The filters could not be built when the speaker started, so it may not be
// given a neighbor: a clear leaves the one it has alone, and says why.
func TestClearWithoutFilters(t *testing.T) {
	FailNextPolicyBuild()
	m, cfg := holdSpeaker(t)
	if m.assigned != nil || !m.configuredPeers()[holdKept] {
		t.Fatalf("filters %v, neighbors %v", m.assigned, m.configuredPeers())
	}
	_, err := m.ClearPeer(holdKept, false)
	if err == nil || !strings.Contains(err.Error(), "was not cleared") || !strings.Contains(err.Error(), "the running filters do not cover this neighbor") {
		t.Fatalf("clear: %v", err)
	}
	if owed, _ := m.AddOwed(holdKept); owed || !m.configuredPeers()[holdKept] {
		t.Fatalf("owed %v, in the speaker %v", owed, m.configuredPeers()[holdKept])
	}
	if err := m.Reconcile(cfg, cfg); err != nil {
		t.Fatal(err)
	}
	if note, err := m.ClearPeer(holdKept, false); err != nil || note != noteRestarted {
		t.Fatalf("clear with the filters in place: %q, %v", note, err)
	}
}

// clearTrip is two speakers, a with a limit on b's prefixes, which b has just
// exceeded.
func clearTrip(t *testing.T) (a *Manager, announce func(n int), tripped func() bool) {
	t.Helper()
	const limit = 3
	a, b, _, _ := twoSpeakersOpts(t, speakerOpts{maxPrefixA: limit})
	announce = func(n int) {
		t.Helper()
		var routes []Route
		for i := range n {
			routes = append(routes, Route{Prefix: netip.MustParsePrefix(fmt.Sprintf("10.92.%d.0/24", i)), NextHop: netip.IPv4Unspecified()})
		}
		if err := b.SetOriginated(routes); err != nil {
			t.Fatal(err)
		}
	}
	tripped = func() bool {
		return a.ShutdownReason(clearPeer) == shutdownPrefixLimit && holdListed(a, clearPeer).SessionState == "IDLE"
	}
	announce(limit * 2)
	clearWait(t, "the limit to shut the session down", 60*time.Second, tripped)
	return a, announce, tripped
}

// A clear lifts the shutdown for the prefix limit and not the limit: the
// session returns with fewer prefixes, and is shut down again over the limit.
func TestClearLiftsTheShutdownAndKeepsTheLimit(t *testing.T) {
	a, announce, tripped := clearTrip(t)
	announce(2)
	start := time.Now()
	if note, err := a.ClearPeer(clearPeer, false); err != nil || note != noteLimitLift {
		t.Fatalf("clear: %q, %v", note, err)
	}
	clearWait(t, "the session back under its limit", 60*time.Second, func() bool {
		n := holdListed(a, clearPeer)
		return n.SessionState == "ESTABLISHED" && n.Received == 2
	})
	t.Logf("established %v after the clear", time.Since(start))
	announce(6)
	clearWait(t, "the limit to shut the session down again", 60*time.Second, tripped)
}

// clearGated is a connection of the speaker's whose NOTIFICATION waits, as one
// does for a peer that has stopped reading: the write says that it has begun,
// and goes on when the gate opens.
type clearGated struct {
	net.Conn
	begun, gate chan struct{}
}

func (c clearGated) Write(b []byte) (int, error) {
	if len(b) >= gobgp.BGP_HEADER_LENGTH && b[18] == gobgp.BGP_MSG_NOTIFICATION {
		c.begun <- struct{}{}
		<-c.gate
	}
	return c.Conn.Write(b)
}

// A session shut down for its limit reads as established until its NOTIFICATION
// is sent. A clear then lifts the shutdown: a reset would leave it, and the
// session would not return.
func TestClearWhileTheLimitShutsTheSessionDown(t *testing.T) {
	r := &clearRig{conns: make(chan net.Conn, 16)}
	var err error
	r.stk, err = hoststack.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.stk.Close() })
	r.listen(t)

	UseHostStack(r.stk)
	begun, gate := make(chan struct{}, 16), make(chan struct{})
	dial := gobgpsrv.HostDial
	gobgpsrv.HostDial = func(ctx context.Context, laddr, raddr string) (net.Conn, error) {
		c, err := dial(ctx, laddr, raddr)
		if err != nil {
			return nil, err
		}
		return clearGated{c, begun, gate}, nil
	}
	t.Cleanup(func() { gobgpsrv.HostDial = dial })
	r.m, err = Start(&config.BGPConfig{LocalAS: 65001, RouterID: netip.MustParseAddr("10.0.0.1"),
		Filters:   map[string]*config.BGPFilter{"all": {Rules: permitAllRules}},
		Neighbors: map[netip.Addr]*config.BGPNeighbor{clearPeer: {PeerAS: 65002, Import: []string{"all"}, MaxPrefix: 1}}},
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, r.stk, slog.Default(), func(rs []Route) { r.routes.Store(&rs) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.m.Stop)
	open := sync.OnceFunc(func() { close(gate) })
	t.Cleanup(open) // before the speaker stops

	c := r.up(t, clearReconnect)
	c.announce(netip.MustParsePrefix("203.0.114.0/24"))
	select {
	case <-begun:
	case <-time.After(clearReconnect):
		t.Fatal("the limit did not shut the session down")
	}
	st, err := r.m.speakerState(clearPeer)
	if err != nil || st.AdminState != api.PeerState_PFX_CT || st.SessionState != api.PeerState_ESTABLISHED {
		t.Fatalf("not both shut down for the limit and established: %v, %v", st, err)
	}
	r.clear(t, noteLimitLift)
	open()
	c.wantClosed()
	clearWait(t, "peer's route withdrawn", clearReconnect, func() bool { return !r.has(clearPeerRoute) })
	r.up(t, 15*time.Second)
	if st, err := r.m.speakerState(clearPeer); err != nil || st.AdminState != api.PeerState_UP {
		t.Fatalf("still shut down: %v, %v", st, err)
	}
}

// A neighbor that is held and still in the speaker, shut down for its limit: the
// clear takes it out and does not start it, and its release does.
func TestClearOfHeldNeighborInTheSpeaker(t *testing.T) {
	a, announce, _ := clearTrip(t)
	announce(2)
	a.PlanHeld(map[netip.Addr]string{clearPeer: holdWhy})
	if !a.configuredPeers()[clearPeer] {
		t.Fatal("PlanHeld took the neighbor out of the speaker")
	}
	if note, err := a.ClearPeer(clearPeer, false); err != nil || !strings.Contains(note, holdWhy) {
		t.Fatalf("clear: %q, %v", note, err)
	}
	if a.configuredPeers()[clearPeer] {
		t.Fatal("a held neighbor is in the speaker after a clear")
	}
	if err := a.SetHeld(nil); err != nil || !a.configuredPeers()[clearPeer] {
		t.Fatalf("released after the clear: %v, in the speaker %v", err, a.configuredPeers()[clearPeer])
	}
}

// A neighbor that is administratively down is enabled.
func TestClearEnablesAShutDownNeighbor(t *testing.T) {
	m, _ := holdSpeaker(t)
	if err := m.s.DisablePeer(m.ctx, &api.DisablePeerRequest{Address: holdKept.String()}); err != nil {
		t.Fatal(err)
	}
	clearWait(t, "the neighbor down", clearReconnect, func() bool { return m.ShutdownReason(holdKept) != "" })
	if note, err := m.ClearPeer(holdKept, false); err != nil || note != noteAdminStart {
		t.Fatalf("clear: %q, %v", note, err)
	}
	clearWait(t, "the neighbor enabled", clearReconnect, func() bool { return m.ShutdownReason(holdKept) == "" })
}
