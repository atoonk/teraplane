package engine

// What the worker learned of its neighbors on a port is forgotten after the
// port loses its link, however the loss reaches it: the station that answers
// when the link is back may be another one, with another MAC.

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// onArp is an ARP reply from 10.0.0.2 at 02:01:02:03:04:05 to the router's
// 10.0.0.1 on a (operText): the next hop of 198.18.5.0/24.
var onArp = []byte{
	2, 13, 87, 0, 0, 1, 2, 1, 2, 3, 4, 5, 8, 6, // Ethernet
	0, 1, 8, 0, 6, 4, 0, 2, 2, 1, 2, 3, 4, 5, 10, 0, 0, 2, 2, 13, 87, 0, 0, 1, 10, 0, 0, 1,
}

const onDest uint32 = 0xc6120501 // 198.18.5.1, through 10.0.0.2 on a

// onLearn has the worker learn the next hop on a from its ARP reply, and
// returns the event it published for its peers.
func onLearn(t *testing.T, g *acRig) dataplane.NeighborEvent {
	t.Helper()
	var ev dataplane.NeighborEvent
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.NeighborPublish = func(v dataplane.NeighborEvent) { ev = v } })
	dhInject(g, 0, onArp)
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.NeighborPublish = nil })
	if ev.IP4 != 0x0a000002 {
		t.Fatalf("rig: the ARP reply was not learned: %+v", ev)
	}
	return ev
}

func onLookup(g *acRig) (l dataplane.LookupExplain) {
	g.r.Exec(func(dp *dataplane.Dataplane) { l = dp.ExplainLookup4(0, onDest) })
	return l
}

// The link is lost and back while a commit holds the lock: the reader the
// runner's bell started sees only the view after the recovery, in which a is
// up as it was before. The loss stamp says it was lost in between, and the
// route that is back through a asks for the next hop again.
func TestOperLossAndRecoveryInOneViewForgetsNeighbors(t *testing.T) {
	g := acBoot(t, operText)
	e := g.e
	a := config.LogicalIf{Device: "a"}
	onLearn(t, g)
	if l := onLookup(g); !l.Resolved || l.IfID != 0 {
		t.Fatalf("rig: the route through a is not resolved: %+v", l)
	}

	sync := func() {
		e.operBell()
		vrWait(t, "the bell's reader done", func() bool { return !e.operPending.Load() })
		e.mu.Lock() // the reader clears the flag under the lock, and syncs before it lets go
		e.mu.Unlock()
	}
	e.mu.Lock()
	e.operLinksOf = operLossView(map[string]uint64{"a": 1}, a) // lost: the runner rings
	e.operBell()
	e.operLinksOf = operLossView(map[string]uint64{"a": 1}) // and back before anyone has read it
	e.mu.Unlock()
	sync()

	l := onLookup(g)
	if l.Plen != 24 || l.IfID != 0 {
		t.Fatalf("the route is not back through a: %+v", l)
	}
	if l.Resolved {
		t.Fatalf("the route through a still resolves to %x, learned before the link was lost", l.NeighborMAC)
	}

	// What it learns after the loss stays: the same stamp is no new loss.
	onLearn(t, g)
	sync()
	if l := onLookup(g); !l.Resolved {
		t.Fatalf("a neighbor learned after the loss was forgotten by a view with the same stamp: %+v", l)
	}
	// A second loss, read the same way, is forgotten too.
	e.mu.Lock()
	e.operLinksOf = operLossView(map[string]uint64{"a": 2})
	e.mu.Unlock()
	sync()
	if l := onLookup(g); l.Resolved {
		t.Fatalf("a second loss in one view: still resolved to %x", l.NeighborMAC)
	}
}

// A neighbor event a peer published before the loss and that the fan-out
// delivers after the cleanup is refused, whether it arrives while the link is
// down or once it is back: the route that is back through a asks again. One
// learned after the loss is taken.
func TestOperLateNeighborEventAfterALoss(t *testing.T) {
	for _, when := range []string{"while down", "once back"} {
		t.Run(when, func(t *testing.T) {
			g := acBoot(t, operText)
			a := config.LogicalIf{Device: "a"}
			apply := func(ev dataplane.NeighborEvent) {
				g.r.Exec(func(dp *dataplane.Dataplane) { dp.ApplyNeighborEvent(ev) })
			}
			stale := onLearn(t, g) // learned, and its fan-out still queued
			g.operSet(a)
			if when == "while down" {
				apply(stale)
			}
			g.operSet()
			if when == "once back" {
				apply(stale)
			}
			l := onLookup(g)
			if l.Plen != 24 || l.IfID != 0 {
				t.Fatalf("the route is not back through a: %+v", l)
			}
			if l.Resolved {
				t.Fatalf("the route through a resolves to %x, from an event learned before the loss", l.NeighborMAC)
			}

			fresh := onLearn(t, g)
			if fresh.LossRev <= stale.LossRev {
				t.Fatalf("an event learned after the loss has stamp %d, the one before %d", fresh.LossRev, stale.LossRev)
			}
			fresh.MAC = [6]byte{2, 9, 9, 9, 9, 9} // a peer's word, after the learner's own
			apply(fresh)
			if l := onLookup(g); !l.Resolved || l.NeighborMAC != fresh.MAC {
				t.Fatalf("an event learned after the loss was refused: %+v", l)
			}
		})
	}
}
