package bgp

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/hoststack"
)

// TestWatchIsRegisteredBeforeStartReturns covers a race that lost route
// updates outright.
//
// WatchEvent registers the watcher and returns, leaving its own goroutine to
// deliver events. Start used to call it with `go`, so there was a window
// between Start returning and the watcher existing — and gobgp's best-path
// events are edge-triggered with no replay, so a change inside that window was
// delivered to nobody and never re-sent. Nothing would push it until some
// later, unrelated update happened to fire.
//
// It hid because the window is only wide when the caller is FAST, and the first
// AddPath in a process pays protobuf's lazy global registry initialisation.
// Warm the registry first, as any real daemon has by the time it announces
// anything, and the announce beats the watcher every time. That is what this
// test does deliberately.
func TestWatchIsRegisteredBeforeStartReturns(t *testing.T) {
	// Warm protobuf, so Announce below is as fast as it is in a running daemon.
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeNextHop("192.0.2.1"),
		bgp.NewPathAttributeLocalPref(100),
	}
	if _, err := apiutil.MarshalPathAttributes(attrs); err != nil {
		t.Fatal(err)
	}

	stk, err := hoststack.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stk.Close()

	got := make(chan []Route, 16)
	cfg := &config.BGPConfig{
		LocalAS:  65001,
		RouterID: netip.MustParseAddr("10.0.0.1"),
		Neighbors: map[netip.Addr]*config.BGPNeighbor{
			netip.MustParseAddr("10.0.0.2"): {PeerAS: 65002},
		},
	}
	m, err := Start(cfg, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, stk,
		slog.Default(), func(r []Route) { got <- r })
	if err != nil {
		t.Fatalf("start bgp: %v", err)
	}
	defer m.Stop()

	// Immediately: this is the window.
	if err := m.Announce(netip.MustParsePrefix("10.99.0.0/24"), netip.MustParseAddr("10.0.0.9")); err != nil {
		t.Fatalf("announce: %v", err)
	}

	// The observable is the PUSH, not the route in it. The announce above is
	// self-originated, and self-originated paths are deliberately excluded from
	// the learned-route push (collectDest) -- so what a lost event costs here is
	// the whole push, which is exactly what this asserts: a table change inside
	// the Start window still drives pushBest.
	select {
	case rs := <-got:
		for _, rt := range rs {
			if rt.Prefix.String() == "10.99.0.0/24" {
				t.Fatalf("the speaker pushed its OWN announced route %s via %s: a "+
					"self-originated path is not a learned route", rt.Prefix, rt.NextHop)
			}
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a route announced immediately after Start never drove a push: the " +
			"best-path watch was registered too late and the event, which gobgp does " +
			"not replay, was lost")
	}
}
