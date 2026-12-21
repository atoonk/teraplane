package runner

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
)

var (
	cpNet  = netip.MustParsePrefix("10.2.0.0/24")
	cpLan  = config.LogicalIf{Device: "lan"}
	cpWan  = config.LogicalIf{Device: "wan"}
	cpUnit = config.LogicalIf{Device: "wan", VLAN: 7} // no address
	cpGone = config.LogicalIf{Device: "gone"}         // not on this runner
)

func cpRunner(workers ...*Worker) *Runner {
	return &Runner{Workers: workers,
		IfIDs:  map[config.LogicalIf]uint16{cpLan: 0, cpWan: 1, cpUnit: 2},
		FibIDs: map[string]dataplane.FibID{"main": 0, "red": 5}}
}

// The plan names, by id, every interface routing may not use, addressed or
// not, and the owner of every connected prefix.
func TestConnectedPlanContent(t *testing.T) {
	r := cpRunner()
	links := rib.Links{cpLan: {Table: "main", Eligible: true}, cpWan: {Table: "main"},
		cpUnit: {Table: "red"}, cpGone: {Table: "main"}}
	net6 := netip.MustParsePrefix("2001:db8::/64")
	plan := r.connectedPlan(links, []rib.ConnectedSlot{
		{Table: "main", Prefix: cpNet, Owner: cpLan, Active: true},
		{Table: "red", Prefix: net6}, // unavailable
		{Table: "", Prefix: netip.MustParsePrefix("10.3.0.0/24"), Owner: cpGone, Active: true},
		{Table: "main", Prefix: netip.MustParsePrefix("10.2.0.1/32"), Owner: cpLan, Active: true}, // a local route
		{Table: "nowhere", Prefix: cpNet, Owner: cpLan, Active: true},
	})
	if len(plan.Down) != 2 || !plan.Down[1] || !plan.Down[2] {
		t.Errorf("Down %v, want the two ineligible interfaces of this runner (1 and 2)", plan.Down)
	}
	want := map[dataplane.ConnectedKey]dataplane.ConnectedOwner{
		{Table: 0, Prefix: cpNet}:                                {IfID: 0, Active: true},
		{Table: 5, Prefix: net6}:                                 {},
		{Table: 0, Prefix: netip.MustParsePrefix("10.3.0.0/24")}: {}, // its owner is not here
	}
	if len(plan.Slots) != len(want) {
		t.Errorf("Slots %v, want %v", plan.Slots, want)
	}
	for k, o := range want {
		if got, ok := plan.Slots[k]; !ok || got != o {
			t.Errorf("slot %v: %+v (present %v), want %+v", k, got, ok, o)
		}
	}
	if plan.Rev != 0 {
		t.Errorf("an unpublished plan carries revision %d", plan.Rev)
	}
}

// cpWorker is a running worker whose interface 0 holds 10.2.0.1/24.
func cpWorker(t *testing.T) *Worker {
	t.Helper()
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetInterfaceAddr(0, be32(netip.MustParseAddr("10.2.0.1")))
	dp.AddConnectedV4(be32(cpNet.Addr()), 24, 0)
	w, stop := runWorker(dp, &spinIO{})
	t.Cleanup(stop)
	return w
}

// cpSlot says what the worker's 10.2.0.0/24 slot holds.
func cpSlot(w *Worker) (origin string) {
	origin = "nothing"
	ask(w, func(dp *dataplane.Dataplane) {
		dp.WalkRoutesV4(0, func(ri dataplane.RouteInfo) {
			if ri.Prefix4 == be32(cpNet.Addr()) && ri.Plen == 24 {
				if origin = ri.Origin; ri.Discard {
					origin = "discard"
				}
			}
		})
	})
	return origin
}

// cpOverwrite puts a route of another writer in the slot. A walk of a plan
// whose owner is up takes the slot back, so the slot says whether one ran.
func cpOverwrite(t *testing.T, w *Worker) {
	t.Helper()
	ask(w, func(dp *dataplane.Dataplane) { dp.AddRouteV4Discard(0, be32(cpNet.Addr()), 24) })
	if got := cpSlot(w); got != "discard" {
		t.Fatalf("rig: slot holds %s", got)
	}
}

// The engine publishes the plan on every sync. The workers walk it when its
// content is new to them, and only then.
func TestReconcileConnectedWalksNewContentOnce(t *testing.T) {
	w := cpWorker(t)
	r := cpRunner(w)
	slots := []rib.ConnectedSlot{{Table: "main", Prefix: cpNet, Owner: cpLan, Active: true}}
	links := rib.Links{cpLan: {Table: "main", Eligible: true}, cpWan: {Table: "main", Eligible: true}}

	cpOverwrite(t, w)
	r.ReconcileConnected(links, slots)
	if got := cpSlot(w); got != "connected" {
		t.Fatalf("the first plan was not walked: slot holds %s", got)
	}
	first := r.connected.last.Rev
	if first == 0 {
		t.Fatal("a published plan carries no revision")
	}

	cpOverwrite(t, w)
	r.ReconcileConnected(rib.Links{cpLan: links[cpLan], cpWan: links[cpWan]}, append([]rib.ConnectedSlot(nil), slots...))
	if got := cpSlot(w); got != "discard" || r.connected.last.Rev != first {
		t.Fatalf("the same content was walked again: slot holds %s, revision %d -> %d", got, first, r.connected.last.Rev)
	}

	// An interface that owns nothing goes down: other content.
	links[cpWan] = rib.Link{Table: "main"}
	r.ReconcileConnected(links, slots)
	if got := cpSlot(w); got != "connected" || r.connected.last.Rev <= first {
		t.Fatalf("new content was not walked: slot holds %s, revision %d -> %d", got, first, r.connected.last.Rev)
	}
	// ... so is one more prefix, with the same interfaces down.
	second := r.connected.last.Rev
	cpOverwrite(t, w)
	more := append([]rib.ConnectedSlot{{Table: "main", Prefix: netip.MustParsePrefix("10.3.0.0/24"), Owner: cpLan, Active: true}}, slots...)
	r.ReconcileConnected(links, more)
	if got := cpSlot(w); got != "connected" || r.connected.last.Rev <= second {
		t.Fatalf("a plan with one more prefix was not walked: slot holds %s, revision %d -> %d", got, second, r.connected.last.Rev)
	}
	// ... and so is the owner going down with its prefix.
	second = r.connected.last.Rev
	links[cpLan] = rib.Link{Table: "main"}
	r.ReconcileConnected(links, []rib.ConnectedSlot{{Table: "main", Prefix: cpNet}})
	if got := cpSlot(w); got != "nothing" || r.connected.last.Rev <= second {
		t.Fatalf("the owner went down: slot holds %s, revision %d -> %d", got, second, r.connected.last.Rev)
	}
}

// A loss stamp is in the plan for every interface of this runner that has
// one, up or down, and a stamp that grows is new content even when nothing
// else changed: the loss and its recovery reached the engine as one view.
func TestConnectedPlanCarriesLossStamps(t *testing.T) {
	w := cpWorker(t)
	r := cpRunner(w)
	slots := []rib.ConnectedSlot{{Table: "main", Prefix: cpNet, Owner: cpLan, Active: true}}
	links := rib.Links{cpLan: {Table: "main", Eligible: true, LossRev: 4}, cpWan: {Table: "main", LossRev: 9},
		cpUnit: {Table: "main", Eligible: true}, cpGone: {Table: "main", Eligible: true, LossRev: 5}}
	plan := r.connectedPlan(links, slots)
	if len(plan.LossRev) != 2 || plan.LossRev[0] != 4 || plan.LossRev[1] != 9 {
		t.Fatalf("LossRev %v, want 0:4 and 1:9 (the stamped interfaces of this runner)", plan.LossRev)
	}
	if len(plan.Down) != 1 || !plan.Down[1] {
		t.Fatalf("Down %v, want only 1", plan.Down)
	}

	r.ReconcileConnected(links, slots)
	first := r.connected.last.Rev
	r.ReconcileConnected(links, slots)
	if r.connected.last.Rev != first {
		t.Fatalf("the same stamps took a new revision: %d -> %d", first, r.connected.last.Rev)
	}
	links[cpLan] = rib.Link{Table: "main", Eligible: true, LossRev: 10}
	r.ReconcileConnected(links, slots)
	if r.connected.last.Rev == first || r.connected.last.LossRev[0] != 10 {
		t.Fatalf("a greater stamp, all else the same: revision %d -> %d, stamps %v", first, r.connected.last.Rev, r.connected.last.LossRev)
	}
}

// A runner's first plan reaches its workers whatever they applied before:
// new workers (a port restart builds a new runner with new workers) and, were
// one ever handed on, a worker that walked another runner's plans.
func TestReconcileConnectedFirstPlanOfARunner(t *testing.T) {
	slots := []rib.ConnectedSlot{{Table: "main", Prefix: cpNet, Owner: cpLan, Active: true}}
	links := rib.Links{cpLan: {Table: "main", Eligible: true}}
	w := cpWorker(t)
	cpRunner(w).ReconcileConnected(links, slots)

	fresh := cpWorker(t)
	cpOverwrite(t, fresh)
	cpRunner(fresh).ReconcileConnected(links, slots)
	if got := cpSlot(fresh); got != "connected" {
		t.Fatalf("a new runner's new worker did not walk the first plan: slot holds %s", got)
	}

	cpOverwrite(t, w)
	cpRunner(w).ReconcileConnected(links, slots) // the same worker, another runner
	if got := cpSlot(w); got != "connected" {
		t.Fatalf("a worker took a new runner's first plan for one it had walked: slot holds %s", got)
	}
}
