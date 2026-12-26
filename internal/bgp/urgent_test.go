package bgp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/server"
)

// pushTimes records when each call to fn starts and ends.
type pushTimes struct {
	mu     sync.Mutex
	starts []time.Time
	ends   []time.Time
}

func (p *pushTimes) fn(work time.Duration) func() time.Duration {
	return timed(func() {
		p.mu.Lock()
		p.starts = append(p.starts, time.Now())
		p.mu.Unlock()
		time.Sleep(work)
		p.mu.Lock()
		p.ends = append(p.ends, time.Now())
		p.mu.Unlock()
	})
}

func (p *pushTimes) waitStarts(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		got := len(p.starts)
		p.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("push %d never started", n)
}

// A session lost during a slow push is answered by the next push as soon as
// that one ends: the rest that bounds bulk pushes does not delay it.
func TestCoalescerUrgentEndsTheRest(t *testing.T) {
	const work = 200 * time.Millisecond
	var p pushTimes
	c := newCoalescer(bgpQuietWindow, bgpMaxPushDelay, p.fn(work))
	c.rest = bgpPushRest
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.run(ctx)
	c.signal()
	p.waitStarts(t, 1)
	time.Sleep(work / 4) // the push read the table; now the session drops
	c.signal()
	c.urgent()
	p.waitStarts(t, 2)
	p.mu.Lock()
	gap := p.starts[1].Sub(p.ends[0])
	p.mu.Unlock()
	if gap > work/2 { // a rest would be 2*work
		t.Fatalf("urgent push started %v after the previous push ended; want no rest", gap)
	}
}

// An urgent push from idle skips the quiet window.
func TestCoalescerUrgentSkipsTheQuietWindow(t *testing.T) {
	const quiet = time.Second
	var p pushTimes
	c := newCoalescer(quiet, 2*quiet, p.fn(0))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.run(ctx)
	at := time.Now()
	c.signal()
	c.urgent()
	p.waitStarts(t, 1)
	p.mu.Lock()
	d := p.starts[0].Sub(at)
	p.mu.Unlock()
	if d > quiet/2 {
		t.Fatalf("urgent push started after %v; want without the %v quiet window", d, quiet)
	}
}

func peerEvent(addr string, st api.PeerState_SessionState) *api.WatchEventResponse {
	return &api.WatchEventResponse{Event: &api.WatchEventResponse_Peer{Peer: &api.WatchEventResponse_PeerEvent{
		Type: api.WatchEventResponse_PeerEvent_STATE,
		Peer: &api.Peer{State: &api.PeerState{NeighborAddress: addr, SessionState: st}},
	}}}
}

func peerInit(addr string, st api.PeerState_SessionState) *api.WatchEventResponse {
	ev := peerEvent(addr, st)
	ev.GetPeer().Type = api.WatchEventResponse_PeerEvent_INIT
	return ev
}

// Only a session leaving ESTABLISHED is urgent. The states gobgp reports when
// the watch begins (INIT) are learned without a push, so a session up before
// the watch is known; a peer added later reports IDLE first, which is not a
// loss, and connection attempts are not either. Table events signal.
func TestWatchEventUrgentOnlyWhenASessionGoesDown(t *testing.T) {
	c := newCoalescer(time.Hour, time.Hour, timed(func() {}))
	m := &Manager{pushes: c, peerUp: map[string]bool{}}
	took := func(ch chan struct{}) bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
	steps := []struct {
		ev          *api.WatchEventResponse
		urgent, sig bool
	}{
		{peerInit("192.0.2.1", api.PeerState_ESTABLISHED), false, false}, // up before the watch
		{peerInit("192.0.2.9", api.PeerState_ACTIVE), false, false},
		{peerEvent("192.0.2.1", api.PeerState_IDLE), true, false}, // lost
		{peerEvent("192.0.2.1", api.PeerState_ACTIVE), false, false},
		{peerEvent("192.0.2.1", api.PeerState_CONNECT), false, false},
		{peerEvent("192.0.2.1", api.PeerState_ESTABLISHED), false, false},
		{peerEvent("192.0.2.1", api.PeerState_ACTIVE), true, false},     // lost again
		{peerEvent("2001:db8::2", api.PeerState_IDLE), false, false},    // added after the watch began
		{peerEvent("2001:db8::2", api.PeerState_CONNECT), false, false}, // never up
		{peerEvent("192.0.2.9", api.PeerState_IDLE), false, false},      // never up
		{&api.WatchEventResponse{Event: &api.WatchEventResponse_Table{Table: &api.WatchEventResponse_TableEvent{}}}, false, true},
	}
	for i, s := range steps {
		m.onWatchEvent(s.ev)
		if u := took(c.hurry); u != s.urgent {
			t.Errorf("step %d: urgent=%v, want %v", i, u, s.urgent)
		}
		if g := took(c.sig); g != s.sig {
			t.Errorf("step %d: signal=%v, want %v", i, g, s.sig)
		}
	}
}

// A peer's IPv4 address held in 4 bytes and in 16 is one peer: its prefixes
// count together, as the API's address string counted them.
func TestCountByPeerOneKeyPerPeer(t *testing.T) {
	by := map[netip.Addr]uint64{}
	four := net.ParseIP("192.0.2.2").To4()
	sixteen := net.ParseIP("192.0.2.2") // 16-byte form
	countByPeer(by, []server.PathView{{Neighbor: four}})
	countByPeer(by, []server.PathView{{Neighbor: sixteen}})
	countByPeer(by, []server.PathView{{Neighbor: four}, {Neighbor: sixteen}}) // one prefix, one peer
	countByPeer(by, []server.PathView{{Neighbor: nil}})                       // originated here
	if len(by) != 1 || by[netip.MustParseAddr("192.0.2.2")] != 3 {
		t.Fatalf("counts %v, want 192.0.2.2: 3", by)
	}
}

// A peer that flaps over and over cannot make pushes run back to back: after
// the burst, an urgent push waits the rest out like any other.
func TestCoalescerUrgentIsBounded(t *testing.T) {
	const work = 50 * time.Millisecond
	var p pushTimes
	c := newCoalescer(time.Millisecond, 5*time.Millisecond, p.fn(work))
	c.rest = 2
	c.budget = newUrgentBudget(2, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.run(ctx)
	c.urgent()
	const pushes = 6
	for i := 1; i < pushes; i++ {
		p.waitStarts(t, i)
		time.Sleep(work / 5) // a session drops during every push
		c.urgent()
	}
	p.waitStarts(t, pushes)
	p.mu.Lock()
	defer p.mu.Unlock()
	rested := 0
	for i := 1; i < pushes; i++ {
		gap := p.starts[i].Sub(p.ends[i-1])
		if gap >= 2*work-work/5 {
			rested++
		} else if gap > work/2 {
			t.Errorf("push %d started %v after the last: neither at once nor after a rest of %v", i, gap, 2*work)
		}
	}
	// Five follow-up pushes, two early ends allowed: three must have rested.
	if rested != 3 {
		t.Fatalf("%d of 5 urgent pushes waited the rest out, want 3 (burst of 2)", rested)
	}
}

// The early ends come back with time: one per refill, up to the burst.
// (Each spend is followed by a full rest here, so only the rate decides.)
func TestCoalescerUrgentBudgetRefills(t *testing.T) {
	b := newUrgentBudget(2, time.Second)
	t0 := time.Unix(1000, 0)
	for i, s := range []struct {
		at   time.Duration
		want bool
	}{
		{0, true}, {10 * time.Millisecond, true}, {20 * time.Millisecond, false},
		{900 * time.Millisecond, false}, {1100 * time.Millisecond, true}, {1200 * time.Millisecond, false},
		{10 * time.Second, true}, {10 * time.Second, true}, {10 * time.Second, false}, // refills to the burst, no further
	} {
		got := b.allow(t0.Add(s.at))
		b.rested()
		if got != s.want {
			t.Fatalf("step %d at %v: early end %v, want %v", i, s.at, got, s.want)
		}
	}
}

// No more than burst early ends in a row, whatever the tokens say; a full
// rest starts a new run.
func TestUrgentBudgetInARow(t *testing.T) {
	b := newUrgentBudget(2, time.Nanosecond) // tokens come back at once
	t0 := time.Unix(1000, 0)
	got := []bool{}
	for i := 0; i < 3; i++ {
		got = append(got, b.allow(t0.Add(time.Duration(i)*time.Second)))
	}
	b.rested()
	got = append(got, b.allow(t0.Add(10*time.Second)))
	if fmt.Sprint(got) != "[true true false true]" {
		t.Fatalf("early ends %v, want [true true false true]", got)
	}
}

// A rest is in proportion to the work the push reports, not the time it took:
// a push that waited on the engine lock for long does not make the next one
// wait twice as long.
func TestCoalescerRestFollowsReportedWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		start := time.Now()
		var starts []time.Duration
		c := newCoalescer(bgpQuietWindow, bgpMaxPushDelay, func() time.Duration {
			starts = append(starts, time.Since(start))
			time.Sleep(2 * time.Second)   // waiting for a commit
			return 100 * time.Millisecond // reading the table
		})
		c.rest = bgpPushRest
		c.signal()
		go c.run(ctx)
		synctest.Wait()
		time.Sleep(2100 * time.Millisecond) // the first push is done
		c.signal()
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if len(starts) != 2 {
			t.Fatalf("pushes at %v, want two", starts)
		}
		// first push ends at quiet+2s; rest 200ms; then the quiet window.
		if gap := starts[1] - starts[0]; gap > 2*time.Second+300*time.Millisecond+2*bgpQuietWindow {
			t.Errorf("second push %v after the first: the rest counted the wait", gap)
		}
	})
}

// A rest never exceeds bgpMaxRest, whatever the push reported.
func TestCoalescerRestIsCapped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var ends, starts []time.Time
		c := newCoalescer(bgpQuietWindow, bgpMaxPushDelay, func() time.Duration {
			starts = append(starts, time.Now())
			ends = append(ends, time.Now())
			return time.Minute
		})
		c.rest = bgpPushRest
		c.signal()
		go c.run(ctx)
		time.Sleep(time.Second) // the first push has run; the coalescer rests
		synctest.Wait()
		c.signal()
		time.Sleep(time.Hour)
		synctest.Wait()
		if len(starts) != 2 {
			t.Fatalf("%d pushes, want two", len(starts))
		}
		if gap := starts[1].Sub(ends[0]); gap > bgpMaxRest+bgpMaxPushDelay {
			t.Errorf("rested %v after a push that reported a minute of work; the cap is %v", gap, bgpMaxRest)
		}
	})
}

// Removing a neighbor drops its routes with no state change reported, so the
// removal itself must ask for the urgent push; added again, the neighbor
// reports IDLE first, which is not a second loss.
func TestDeletePeerIsUrgent(t *testing.T) {
	a, _, _, _ := twoSpeakers(t, permitAllRules)
	// The case that matters is a session the watch knows to be up.
	up := func() bool {
		a.peerMu.Lock()
		defer a.peerMu.Unlock()
		return a.peerUp["10.0.0.2"]
	}
	for deadline := time.Now().Add(30 * time.Second); !up(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the session never came up")
		}
	}
	before := a.pushes.urgents.Load()
	if err := a.deletePeer(netip.MustParseAddr("10.0.0.2")); err != nil {
		t.Fatalf("delete peer: %v", err)
	}
	if got := a.pushes.urgents.Load() - before; got != 1 {
		t.Fatalf("removing a neighbor asked for %d urgent pushes, want 1", got)
	}
	a.onWatchEvent(peerEvent("10.0.0.2", api.PeerState_IDLE))
	if got := a.pushes.urgents.Load() - before; got != 1 {
		t.Fatal("the re-added neighbor's IDLE was taken for a lost session")
	}
}

// An IPv4 peer is one session however its address is written.
func TestPeerKeyUnmaps(t *testing.T) {
	c := newCoalescer(time.Hour, time.Hour, timed(func() {}))
	m := &Manager{pushes: c, peerUp: map[string]bool{}}
	m.onWatchEvent(peerInit("10.0.0.2", api.PeerState_ESTABLISHED))
	m.onWatchEvent(peerEvent("::ffff:10.0.0.2", api.PeerState_IDLE))
	if c.urgents.Load() != 1 {
		t.Fatal("the same IPv4 peer under its mapped spelling was not one session")
	}
	m.forgetPeer("::ffff:10.0.0.2")
	m.peerMu.Lock()
	n := len(m.peerUp)
	m.peerMu.Unlock()
	if n != 0 {
		t.Fatalf("forgetting the mapped spelling left %d entries", n)
	}
}

// The source of a session that came up is the address of its connection, as the
// event has it: what the neighbor is added with may be another one by the time
// the event is handled.
func TestSessionUpIsFromTheAddressOfItsConnection(t *testing.T) {
	peer := netip.MustParseAddr("10.0.0.2")
	for local, want := range map[string]string{"10.0.0.5": "10.0.0.5", "::ffff:10.0.0.5": "10.0.0.5", "": "10.0.0.3", "0.0.0.0": "10.0.0.3", "<nil>": "10.0.0.3"} {
		var got []string
		m := &Manager{pushes: newCoalescer(time.Hour, time.Hour, timed(func() {})), peerUp: map[string]bool{}, peerGone: map[string]peerTomb{},
			peerSource:    map[netip.Addr]netip.Addr{peer: netip.MustParseAddr("10.0.0.3")},
			onEstablished: func(ip, src netip.Addr) { got = append(got, ip.String()+" from "+src.String()) }}
		ev := peerEvent("10.0.0.2", api.PeerState_ESTABLISHED)
		ev.GetPeer().Peer.Transport = &api.Transport{LocalAddress: local}
		m.onWatchEvent(ev)
		if len(got) != 1 || got[0] != "10.0.0.2 from "+want {
			t.Errorf("a connection from %q: told of %q, want from %s", local, got, want)
		}
	}
}

// A removed peer's old events can still be queued on the watch when the
// config goroutine forgets it. A late ESTABLISHED must not bring it back, or
// the IDLE gobgp reports when it is added again reads as a lost session.
func TestForgottenPeerIgnoresItsQueuedEvents(t *testing.T) {
	c := newCoalescer(time.Hour, time.Hour, timed(func() {}))
	m := &Manager{pushes: c, peerUp: map[string]bool{}, peerGone: map[string]peerTomb{}}
	m.onWatchEvent(peerInit("10.0.0.2", api.PeerState_ESTABLISHED))
	m.forgetPeer("10.0.0.2")
	m.readdPeer("10.0.0.2")
	// Queued before the delete, processed after the re-add.
	m.onWatchEvent(peerEvent("10.0.0.2", api.PeerState_OPENCONFIRM))
	m.onWatchEvent(peerEvent("10.0.0.2", api.PeerState_ESTABLISHED))
	m.onWatchEvent(peerEvent("10.0.0.2", api.PeerState_IDLE)) // the re-add's own IDLE
	if n := c.urgents.Load(); n != 0 {
		t.Fatalf("a re-added peer's IDLE asked for %d urgent pushes after a stale ESTABLISHED", n)
	}
	// The new session lives normally: up, then lost.
	m.onWatchEvent(peerEvent("10.0.0.2", api.PeerState_ESTABLISHED))
	m.onWatchEvent(peerEvent("10.0.0.2", api.PeerState_IDLE))
	if n := c.urgents.Load(); n != 1 {
		t.Fatalf("the re-added peer's lost session asked for %d urgent pushes, want 1", n)
	}
	m.peerMu.Lock()
	tombs := len(m.peerGone)
	m.peerMu.Unlock()
	if tombs != 0 {
		t.Fatalf("%d tombstones left after the peer came back", tombs)
	}
}
