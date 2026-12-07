package runner

// Ownership and lifecycle of the generic flow table (docs/DESIGN-DPI.md §4.2).
//
// One table per daemon, shared by every worker — the NAT store's shape, and
// for the same reason: RSS is not symmetric, so a flow's two directions land
// on different workers and per-worker ownership cannot work.
//
// The table exists exactly when the config needs one (config.FlowTableNeeded),
// whichever way the config was reached. Start builds it for a config that
// needs it; a live commit that is the first to need it builds it and hands it
// to the running workers, and the commit that removes the last need takes it
// away again (execWithFlows). Neither touches a port. A commit that leaves the
// need as it was keeps the table and every flow in it, and timeouts retune
// live. Only a new CAPACITY rebuilds a table that is in use, and that is a
// port restart (diffFlows).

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

// buildFlowTable builds the table Start programs the workers with, or none
// when the config does not need one.
func (r *Runner) buildFlowTable(cfg *config.Config) *dataplane.FlowHandle {
	shape := flowShapeOf(cfg)
	if !shape.enabled {
		r.stopFlowSweep()
		r.flows.Store(nil)
		r.flowShape = flowShape{}
		return nil
	}
	if cur := r.flows.Load(); cur != nil && r.flowShape == shape {
		cur.SetTimeouts(flowTimeoutsOf(cfg))
		return cur
	}
	r.stopFlowSweep()
	ft := dataplane.NewFlowTable(shape.capacity, time.Now().Unix())
	ft.SetTimeouts(flowTimeoutsOf(cfg))
	r.flows.Store(ft)
	r.flowShape = shape
	return ft
}

// execWithFlows runs a live program push on every worker, and in the same
// worker command gives the workers the flow table cfg needs or takes away
// the one it no longer needs.
//
// The same command, because the program and the table are read together by
// the packet path: a `state` term or a forwarding policy pushed one vector
// before its table would match nothing (or steer statelessly) for that
// vector, and a table handed over one vector early would be tracked by the
// old program. Between two vectors there is no such moment.
//
// The table is built before any worker is asked for anything and its sweeper
// starts after every worker holds it; a table being retired is detached from
// every worker first and its sweeper joined after. API readers that loaded
// the old handle keep a table nobody writes to until they return: it is
// ordinary Go memory.
//
// Callers are the config-carrying live entry points (SetACL, SetForwarding),
// which the engine serialises under its commit lock.
func (r *Runner) execWithFlows(cfg *config.Config, program Command) {
	shape := flowShapeOf(cfg)
	cur := r.flows.Load()
	next := cur
	switch {
	case shape.enabled && cur == nil:
		next = dataplane.NewFlowTable(shape.capacity, time.Now().Unix())
		next.SetTimeouts(flowTimeoutsOf(cfg))
	case !shape.enabled && cur != nil && r.flowExport == nil:
		// An exporter holds the table for as long as it runs. Export implies
		// tracking, so a config with one always needs the table and this
		// guard never decides anything; it is here so that a mistake in that
		// reasoning keeps a table rather than pulling it from under a drain.
		next = nil
	}
	if next == cur {
		r.Exec(program)
		return
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.InitFlowsFromHandle(next)
		program(dp)
	})
	r.flows.Store(next)
	r.flowShape = flowShape{}
	if next != nil {
		r.flowShape = shape
	}
	r.startFlowSweep() // on the new table; with none, this only joins the old one
}

// startFlowSweep runs the guaranteed-progress expiry tick against the current
// table, replacing any sweeper already running.
func (r *Runner) startFlowSweep() {
	r.stopFlowSweep()
	ft := r.flows.Load()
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
// nil when the config needs none. A live commit can replace or remove it, so
// a caller loads it once per request and works on that.
func (r *Runner) Flows() *dataplane.FlowHandle { return r.flows.Load() }

// sweepDPI asks every worker to walk its own classification slab. One mailbox
// round-trip per second; it returns immediately on workers with nothing to do.
func (r *Runner) sweepDPI() {
	if r.dpi == nil {
		return
	}
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.DPISweepFull() })
}
