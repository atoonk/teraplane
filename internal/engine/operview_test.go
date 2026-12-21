package engine

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
)

// routeEventsFrom is the route events published from event id from on.
func (g *acRig) routeEventsFrom(from uint64) []api.RouteEvent {
	h := g.e.events
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []api.RouteEvent
	for _, ev := range h.replay {
		if ev.ID < from || ev.Type != api.EventRoute {
			continue
		}
		var re api.RouteEvent
		if err := json.Unmarshal(ev.Data, &re); err != nil {
			g.t.Fatal(err)
		}
		out = append(out, re)
	}
	return out
}

// A link that takes a subnet away publishes one route event: source
// connected, cause link, the interface, and the connected networks it
// withdrew ahead of the routes that moved with them. The same when no
// ordinary route moved at all: the subnet alone is the change.
func TestOperRouteEventCarriesTheConnectedNetworks(t *testing.T) {
	a := config.LogicalIf{Device: "a"}
	t.Run("with routes through it", func(t *testing.T) {
		g := acBoot(t, operText)
		from := g.operNextEvent()
		g.operSet(a)
		evs := g.routeEventsFrom(from)
		if len(evs) != 1 {
			t.Fatalf("got %d route events, want 1: %+v", len(evs), evs)
		}
		ev := evs[0]
		if ev.Source != "connected" || ev.Cause != "link" || !slices.Equal(ev.Interfaces, []string{"a"}) {
			t.Fatalf("event %+v, want source connected, cause link, interfaces [a]", ev)
		}
		want := []string{"del main 10.0.0.0/24 (connected a)", "del main 2001:db8::/64 (connected a)"}
		if len(ev.Ops) < 3 || !slices.Equal(ev.Ops[:2], want) {
			t.Fatalf("ops %q, want them to open with %q and go on with the routes", ev.Ops, want)
		}
		if ev.Total != len(ev.Ops) {
			t.Fatalf("total %d, ops %d", ev.Total, len(ev.Ops))
		}
		if !slices.ContainsFunc(ev.Ops, func(s string) bool { return strings.HasPrefix(s, "del main 198.18.5.0/24") }) {
			t.Fatalf("ops %q: the route through a is not withdrawn", ev.Ops)
		}
		from = g.operNextEvent()
		g.operSet()
		evs = g.routeEventsFrom(from)
		if len(evs) != 1 || !slices.Equal(evs[0].Ops[:2], []string{"add main 10.0.0.0/24 dev a (connected)", "add main 2001:db8::/64 dev a (connected)"}) {
			t.Fatalf("link back: %+v", evs)
		}
	})
	t.Run("with no route through it", func(t *testing.T) {
		g := acBoot(t, acText("address 198.51.100.1/24;", ""))
		from := g.operNextEvent()
		g.operSet(a)
		evs := g.routeEventsFrom(from)
		if len(evs) != 1 || !slices.Equal(evs[0].Ops, []string{"del main 198.51.100.0/24 (connected a)"}) || evs[0].Total != 1 {
			t.Fatalf("got %+v, want one event withdrawing a's subnet, with no other op", evs)
		}
		from = g.operNextEvent()
		g.operSet(a) // no change
		if evs := g.routeEventsFrom(from); len(evs) != 0 {
			t.Fatalf("a sync that changed nothing published %+v", evs)
		}
	})
}

// The connected networks a second owner carries move rather than leave.
func TestConnectedChangesMove(t *testing.T) {
	text := strings.Replace(operText, "b { driver afpacket;", "b { driver afpacket; address 10.0.0.3/24;", 1)
	g := acBoot(t, text)
	from := g.operNextEvent()
	g.operSet(config.LogicalIf{Device: "a"})
	evs := g.routeEventsFrom(from)
	if len(evs) != 1 || !slices.Contains(evs[0].Ops, "add main 10.0.0.0/24 dev b (connected, was a)") ||
		!slices.Contains(evs[0].Ops, "del main 2001:db8::/64 (connected a)") {
		t.Fatalf("got %+v", evs)
	}
}

// Each change of eligibility is queued for the log, the port once and not
// each of its VLAN units, and nothing when the sync changed nothing.
func TestOperSyncQueuesEligibilityLog(t *testing.T) {
	const base = "address 198.51.100.1/24; vlan 270 { address 192.0.2.1/24; }"
	g := acBoot(t, acText("address 198.51.100.1/24;", ""))
	if err := g.commit(acText(base, "")); err != nil {
		t.Fatal(err)
	}
	take := func() []operLogItem {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		d := g.e.operLogDue
		g.e.operLogDue = nil
		return d
	}
	take()
	a, b := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"}
	g.operSet(a)
	if got := take(); !slices.Equal(got, []operLogItem{{a, false}}) {
		t.Fatalf("a down: %+v", got)
	}
	g.operSet(a)
	if got := take(); len(got) != 0 {
		t.Fatalf("no change: %+v", got)
	}
	g.operSet(b)
	if got := take(); !slices.Equal(got, []operLogItem{{a, true}, {b, false}}) {
		t.Fatalf("a up, b down: %+v", got)
	}
}

// At most one line per interface per window, and the last line is the state
// the interface was left in.
func TestOperLoggerCoalesces(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	l := newOperLogger(func(config.LogicalIf) (string, uint8) { return "carrier", 2 })
	l.every = 200 * time.Millisecond
	l.out = func(name string, eligible bool, reason string, damp uint8, n int) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf("%s %v %s %d %d", name, eligible, reason, damp, n))
	}
	got := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(lines)
	}
	a, b := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b", VLAN: 7}
	now := time.Now()
	l.changed(a, false, now)
	l.changed(b, false, now) // another interface has its own window
	l.changed(a, true, now.Add(10*time.Millisecond))
	l.changed(a, false, now.Add(20*time.Millisecond))
	l.changed(a, true, now.Add(30*time.Millisecond))
	if g := got(); !slices.Equal(g, []string{"a false carrier 2 0", "b.7 false carrier 2 0"}) {
		t.Fatalf("inside the window: %q", g)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(got()) < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // and nothing more after it
	if g := got(); !slices.Equal(g, []string{"a false carrier 2 0", "b.7 false carrier 2 0", "a true carrier 2 2"}) {
		t.Fatalf("after the window: %q, want the state a was left in, with the two changes not logged", g)
	}
}
