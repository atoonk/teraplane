package bgp

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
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

func (p *pushTimes) fn(work time.Duration) func() {
	return func() {
		p.mu.Lock()
		p.starts = append(p.starts, time.Now())
		p.mu.Unlock()
		time.Sleep(work)
		p.mu.Lock()
		p.ends = append(p.ends, time.Now())
		p.mu.Unlock()
	}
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

// Only a session leaving ESTABLISHED is urgent; a peer cycling through
// connection attempts is not, beyond its first report (it may have been up
// before the watch began). Table events signal as before.
func TestWatchEventUrgentOnlyWhenASessionGoesDown(t *testing.T) {
	c := newCoalescer(time.Hour, time.Hour, func() {})
	on := (&Manager{}).onWatchEvent(c)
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
		{peerEvent("192.0.2.1", api.PeerState_ESTABLISHED), false, false},
		{peerEvent("192.0.2.1", api.PeerState_IDLE), true, false},
		{peerEvent("192.0.2.1", api.PeerState_ACTIVE), false, false},
		{peerEvent("192.0.2.1", api.PeerState_CONNECT), false, false},
		{peerEvent("192.0.2.1", api.PeerState_ESTABLISHED), false, false},
		{peerEvent("192.0.2.1", api.PeerState_ACTIVE), true, false},
		{peerEvent("2001:db8::2", api.PeerState_ACTIVE), true, false}, // first seen
		{peerEvent("2001:db8::2", api.PeerState_CONNECT), false, false},
		{&api.WatchEventResponse{Event: &api.WatchEventResponse_Table{Table: &api.WatchEventResponse_TableEvent{}}}, false, true},
	}
	for i, s := range steps {
		on(s.ev)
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
	c.burst, c.skips, c.refill = 2, 2, time.Hour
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

// The early ends come back with time.
func TestCoalescerUrgentBudgetRefills(t *testing.T) {
	c := newCoalescer(0, 0, func() {})
	c.burst, c.skips, c.refill = 2, 2, time.Second
	t0 := time.Unix(1000, 0)
	for i, s := range []struct {
		at   time.Duration
		want bool
	}{
		{0, true}, {10 * time.Millisecond, true}, {20 * time.Millisecond, false},
		{900 * time.Millisecond, false}, {1100 * time.Millisecond, true}, {1200 * time.Millisecond, false},
		{10 * time.Second, true}, {10 * time.Second, true}, {10 * time.Second, false}, // refills to the burst, no further
	} {
		if got := c.takeSkip(t0.Add(s.at)); got != s.want {
			t.Fatalf("step %d at %v: early end %v, want %v", i, s.at, got, s.want)
		}
	}
}

// Removing a neighbor drops its routes with no state change reported, so the
// removal itself must ask for the urgent push.
func TestDeletePeerIsUrgent(t *testing.T) {
	a, _, _, _ := twoSpeakers(t, permitAllRules)
	// A coalescer that is not running: what deletePeer queues stays visible.
	c := newCoalescer(time.Hour, time.Hour, func() {})
	a.pushes = c
	if err := a.deletePeer(netip.MustParseAddr("10.0.0.2")); err != nil {
		t.Fatalf("delete peer: %v", err)
	}
	select {
	case <-c.hurry:
	default:
		t.Fatal("removing a neighbor queued no urgent push")
	}
}
