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
