package runner

import (
	"maps"
	"sync"
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
)

// connectedRevs numbers the published plans across every runner of the
// process, so one number never names two contents, whichever runner a worker
// hears it from.
var connectedRevs atomic.Uint64

// connectedPub is the plan a runner last published.
type connectedPub struct {
	mu   sync.Mutex
	last dataplane.ConnectedPlan
}

// ReconcileConnected publishes one immutable selection to all workers,
// including those with no ordinary RIB edits. Resolve names in the caller,
// never in a mailbox while the worker is running.
//
// The engine calls this on every sync, nearly always with what it sent
// before. The plan takes a new revision only when its content differs from
// the last one, and a worker that has applied a revision does not walk it
// again. It is still sent: a worker that has applied nothing takes any.
func (r *Runner) ReconcileConnected(links rib.Links, slots []rib.ConnectedSlot) {
	plan := r.connectedPlan(links, slots)
	p := &r.connected
	p.mu.Lock()
	if p.last.Rev != 0 && maps.Equal(p.last.Slots, plan.Slots) && maps.Equal(p.last.Down, plan.Down) &&
		maps.Equal(p.last.LossRev, plan.LossRev) {
		plan = p.last
	} else {
		plan.Rev = connectedRevs.Add(1)
		p.last = plan
	}
	p.mu.Unlock()
	r.Exec(func(dp *dataplane.Dataplane) { dp.ReconcileConnected(plan) })
}

// connectedPlan puts the engine's selection in the workers' terms: interface
// and table ids. Every interface routing may not use is Down, with or without
// an address. Every interface whose link was ever lost has its stamp in
// LossRev, up or down.
func (r *Runner) connectedPlan(links rib.Links, slots []rib.ConnectedSlot) dataplane.ConnectedPlan {
	plan := dataplane.ConnectedPlan{
		Slots:   make(map[dataplane.ConnectedKey]dataplane.ConnectedOwner, len(slots)),
		Down:    make(map[uint16]bool),
		LossRev: make(map[uint16]uint64),
	}
	for lif, link := range links {
		if link.Eligible && link.LossRev == 0 {
			continue
		}
		id, ok := r.IfID(lif)
		if !ok {
			continue
		}
		if !link.Eligible {
			plan.Down[id] = true
		}
		if link.LossRev != 0 {
			plan.LossRev[id] = link.LossRev
		}
	}
	for _, slot := range slots {
		if slot.Prefix.IsSingleIP() {
			continue // a local route, never a glean
		}
		fib, ok := r.FibID(slot.Table)
		if !ok {
			continue
		}
		var owner dataplane.ConnectedOwner
		if slot.Active {
			owner.IfID, owner.Active = r.IfID(slot.Owner)
		}
		plan.Slots[dataplane.ConnectedKey{Table: fib, Prefix: slot.Prefix}] = owner
	}
	return plan
}
