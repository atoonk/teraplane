package runner

// Ownership and lifecycle of the generic flow table (docs/DESIGN-DPI.md §4.2).
//
// One table per daemon, shared by every worker — the NAT store's shape, and
// for the same reason: RSS is not symmetric, so a flow's two directions land
// on different workers and per-worker ownership cannot work.
//
// The table survives commits. Like buildNATStore, it is rebuilt only when its
// SHAPE changes (capacity), not when policy does — which is what keeps an
// unrelated config change from dropping every tracked conversation on the box.
// Timeouts retune live.

import (
	"sync"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// flowSweepInterval is the control-plane expiry tick. The datapath's
// opportunistic sweep supplies 2 slot visits per vector against a schedule
// that demands 32/s, so below ~16 vectors/s it falls behind permanently and a
// quiet box never expires anything — the natsweep.go lesson, which cost a
// 2.7-hour reclaim time before it was understood.
const flowSweepInterval = time.Second

type flowSweeper struct {
	stop chan struct{}
	wg   sync.WaitGroup
}

// flowShape is the part of the config that forces a new table rather than a
// live retune.
type flowShape struct {
	enabled  bool
	capacity uint32
}

func flowShapeOf(cfg *config.Config) flowShape {
	f := cfg.System.Flows
	// A `state` or `application` term needs the table whether or not `system
	// flows` says so. The alternative — requiring both — means a correct-looking
	// rule that matches nothing, which is the kind of silence an operator
	// discovers during an incident. An attached forwarding policy needs it too:
	// the flow's chosen path is remembered on the flow record and nowhere else
	// (docs/DESIGN-IBF.md).
	//
	// The rule is config.FlowTableNeeded and nothing else. The differ plans a
	// port restart from that same function, and when the two were written out
	// separately they drifted: this one forgot `application`, so a deny term on
	// an application was accepted with classification enabled, never saw a
	// flow, and denied nothing.
	on := cfg.FlowTableNeeded()
	if !on {
		return flowShape{}
	}
	var capacity uint32
	if f != nil {
		capacity = uint32(f.MaxFlows)
	}
	return flowShape{enabled: true, capacity: capacity}
}

func flowTimeoutsOf(cfg *config.Config) dataplane.FlowTimeoutSpec {
	f := cfg.System.Flows
	if f == nil {
		return dataplane.FlowTimeoutSpec{}
	}
	return dataplane.FlowTimeoutSpec{
		TCPEstablished: uint32(f.TCPEstablished),
		TCPTransitory:  uint32(f.TCPTransitory),
		TCPClosed:      uint32(f.TCPClosed),
		UDP:            uint32(f.UDP),
		ICMP:           uint32(f.ICMP),
	}
}

// buildFlowTable returns the table to program for this config, reusing the
// running one whenever the shape is unchanged. This is what keeps a commit
// from clearing the flow table: editing an ACL term, adding an interface or
// retuning a timeout all leave tracked flows alone.
func (r *Runner) buildFlowTable(cfg *config.Config) *dataplane.FlowHandle {
	shape := flowShapeOf(cfg)
	if !shape.enabled {
		r.stopFlowSweep()
		r.flows, r.flowShape = nil, flowShape{}
		return nil
	}
	if r.flows != nil && r.flowShape == shape {
		r.flows.SetTimeouts(flowTimeoutsOf(cfg))
		return r.flows
	}
	r.stopFlowSweep()
	ft := dataplane.NewFlowTable(shape.capacity, time.Now().Unix())
	ft.SetTimeouts(flowTimeoutsOf(cfg))
	r.flows, r.flowShape = ft, shape
	return ft
}

// startFlowSweep runs the guaranteed-progress expiry tick against the current
// table, replacing any sweeper already running.
func (r *Runner) startFlowSweep() {
	r.stopFlowSweep()
	ft := r.flows
	if ft == nil {
		return
	}
	sw := &flowSweeper{stop: make(chan struct{})}
	r.mu.Lock()
	r.flowSweep = sw
	r.mu.Unlock()

	sw.wg.Add(1)
	go func() {
		defer sw.wg.Done()
		t := time.NewTicker(flowSweepInterval)
		defer t.Stop()
		for {
			select {
			case <-sw.stop:
				return
			case <-t.C:
				// On a loaded box the workers have usually already satisfied
				// the schedule and this returns on one atomic load.
				ft.SweepControlPlane(time.Now().Unix())
				// Classification state needs the same backstop, and for the
				// same reason: its per-vector sweep only advances while
				// packets arrive, so a box that just had its flows cleared
				// would hold classifier memory until traffic resumed. Driven
				// through the mailbox so each worker sweeps its OWN slab.
				r.sweepDPI()
			}
		}
	}()
}

// stopFlowSweep joins the sweeper, so a table is never swept after retirement.
func (r *Runner) stopFlowSweep() {
	r.mu.Lock()
	sw := r.flowSweep
	r.flowSweep = nil
	r.mu.Unlock()
	if sw == nil {
		return
	}
	close(sw.stop)
	sw.wg.Wait()
}

// Flows exposes the running table to the control plane (show flows, clear).
func (r *Runner) Flows() *dataplane.FlowHandle { return r.flows }

// sweepDPI asks every worker to walk its own classification slab. One mailbox
// round-trip per second; it returns immediately on workers with nothing to do.
func (r *Runner) sweepDPI() {
	if r.dpi == nil {
		return
	}
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.DPISweepFull() })
}
