package engine

// Intent-Based Forwarding runtime state (docs/DESIGN-IBF.md).
//
// Configuration says what the operator wants; this file holds what is true
// right now, and the two are never mixed. Nothing here is ever written back
// into the config, and no config statement claims to know whether a path is up.
//
// The runtime state has two independent dimensions:
//
//	administrative   what the operator asked for: enabled, drain, disabled
//	health           what the router measured: healthy, down
//
// They are kept apart because they are different facts with different
// lifetimes. An operator draining ISP B for maintenance and ISP B's link
// failing are not the same event, they do not clear at the same time, and an
// operator looking at `show forwarding-group` needs to see which one is
// happening. The effective state the datapath acts on is derived from the pair
// (runner.FwdMemberRuntime.Effective), never stored.
//
// Health in v1 uses only facts the router can be sure of: the egress
// interface's link state, and whether the member's next-hop has resolved.
// Deliberately NOT used: "some route exists via this next-hop", which says
// nothing about whether the path works and would make a member's eligibility
// depend on the very routes the policy is there to override; and WireGuard
// handshake age, because an idle healthy peer legitimately has an old
// handshake. Anything that needs active measurement waits for path probing.

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"sync"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// fwdAdminEntry is one operator-set administrative state. Memory-only, like
// load-balancer backends: it survives commits and port restarts but not a
// daemon restart, which is exactly the difference between it and the config's
// `drain` keyword.
type fwdAdminEntry struct {
	Admin runner.FwdAdmin
	// Degraded is the operator ASSERTING that this path is weak: it keeps
	// taking new flows, but only degraded-weight% of its configured weight.
	// Health is otherwise measured and never asked for — but nothing produces
	// `degraded` automatically until path probing lands, and an operator who
	// can see a path is bad needs a way to say so. It is a separate field from
	// Admin, not another Admin value, because it is a different dimension:
	// draining and degrading compose, and one does not imply the other.
	Degraded bool
	Since    time.Time
	// Note and DegradedNote are per DIMENSION. One shared note would have made
	// `drain "maintenance window"` and `degrade "packet loss"` overwrite each
	// other, and then print whichever survived as the reason for BOTH the admin
	// and the health column — two different facts explained by one sentence
	// that is wrong about at least one of them.
	Note         string
	DegradedNote string
}

// ErrForwardingConfigDrain is returned when a runtime request cannot take
// effect because the configuration drains the member. Reporting success here
// would tell an operator in a maintenance window that traffic had come back
// when it had not.
type ErrForwardingConfigDrain struct {
	Group, Member string
	Cleared       bool // an operator state was lifted, the config drain remains
}

func (e ErrForwardingConfigDrain) Error() string {
	lead := ""
	if e.Cleared {
		lead = "operator state cleared, but "
	}
	return fmt.Sprintf("%sforwarding group %s member %s is still draining: `drain` is set in its "+
		"configuration, which the runtime cannot lift. Remove `drain` from "+
		"`forwarding group %s member %s` and commit to bring it back into service.",
		lead, e.Group, e.Member, e.Group, e.Member)
}

// fwdMonitor polls member health and pushes the merged runtime state.
type fwdMonitor struct {
	stop chan struct{}
	wg   sync.WaitGroup
}

// SetForwardingAdmin sets (or with FwdAdminEnabled and no note, clears) the
// operator's administrative state for one member. It fails if the member is not
// in the committed config: an operator draining a name that does not exist has
// made a mistake, and silently accepting it would leave them believing traffic
// had moved.
func (e *Engine) SetForwardingAdmin(group, member string, admin runner.FwdAdmin, note string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg := e.active.Load().Effective
	g := cfg.Forwarding.Groups[group]
	if g == nil {
		return fmt.Errorf("no forwarding group %q", group)
	}
	if _, ok := g.Members[member]; !ok {
		return fmt.Errorf("forwarding group %s has no member %q", group, member)
	}
	if e.fwdAdmin == nil {
		e.fwdAdmin = map[runner.FwdMemberRef]fwdAdminEntry{}
	}
	ref := runner.FwdMemberRef{Group: group, Member: member}
	cur, had := e.fwdAdmin[ref]
	prevAdmin := cur.Admin // read before the mutation below, for the report
	if admin == runner.FwdAdminEnabled {
		// Enabled is the absence of an operator admin state, but it must not
		// discard an operator-set `degraded`: those are separate dimensions.
		if cur.Degraded {
			cur.Admin, cur.Since = runner.FwdAdminEnabled, time.Now()
			e.fwdAdmin[ref] = cur
		} else {
			delete(e.fwdAdmin, ref)
		}
	} else {
		cur.Admin, cur.Since, cur.Note = admin, time.Now(), note
		e.fwdAdmin[ref] = cur
	}
	if err := e.fwdPushLocked(); err != nil {
		return err
	}
	// The config's `drain` is a floor. Everything above already happened — a
	// stale operator disable really was lifted — but the member still takes no
	// new flows, and saying "enabled" would be a lie at the exact moment an
	// operator is relying on the answer.
	if admin == runner.FwdAdminEnabled && g.Members[member].Drain {
		return ErrForwardingConfigDrain{Group: group, Member: member,
			Cleared: had && prevAdmin != runner.FwdAdminEnabled}
	}
	return nil
}

// SetForwardingDegraded marks (or clears) the operator's assertion that a
// member's path is weak. A degraded member keeps taking new flows at
// degraded-weight% of its configured weight — the knob exists, is validated and
// has a default, and until F3's probing there is nothing else to drive it.
//
// Measured health still wins: asserting `degraded` on a member whose link is
// down does not make it usable, and the assertion simply has no effect while
// the measurement says down.
func (e *Engine) SetForwardingDegraded(group, member string, degraded bool, note string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg := e.active.Load().Effective
	g := cfg.Forwarding.Groups[group]
	if g == nil {
		return fmt.Errorf("no forwarding group %q", group)
	}
	if _, ok := g.Members[member]; !ok {
		return fmt.Errorf("forwarding group %s has no member %q", group, member)
	}
	if e.fwdAdmin == nil {
		e.fwdAdmin = map[runner.FwdMemberRef]fwdAdminEntry{}
	}
	ref := runner.FwdMemberRef{Group: group, Member: member}
	cur := e.fwdAdmin[ref]
	cur.Degraded, cur.Since, cur.DegradedNote = degraded, time.Now(), note
	if !cur.Degraded && cur.Admin == runner.FwdAdminEnabled {
		delete(e.fwdAdmin, ref)
	} else {
		e.fwdAdmin[ref] = cur
	}
	return e.fwdPushLocked()
}

// ForwardingAdmin returns the operator-set states, for observability.
func (e *Engine) ForwardingAdmin() map[runner.FwdMemberRef]runner.FwdAdmin {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[runner.FwdMemberRef]runner.FwdAdmin{}
	for k, v := range e.fwdAdmin {
		out[k] = v.Admin
	}
	return out
}

// syncEligTargetsLocked hands each speaker the target-to-bit map for its own
// routing table, and asks it to re-push.
//
// The re-push is not optional. A newly allocated bit means nothing to the table
// currently installed, so the member holding it is ineligible everywhere until a
// table built with the new numbering arrives. That is the safe direction — a
// member is never presumed to have paths it has not been shown to have — but it
// is a brief hole in an otherwise working group, so it is closed immediately
// rather than left to the next route change, which on a quiet peer could be
// minutes away.
func (e *Engine) syncEligTargetsLocked() {
	run := e.run.Load()
	if run == nil {
		return
	}
	byTable := map[string]map[netip.Addr]uint32{}
	for _, t := range run.ForwardingEligTargets() {
		byTable[t.Table] = t.Bits
	}
	for table, mgr := range e.bgpMgrs {
		mgr.SetEligTargets(byTable[table])
		mgr.Resync()
	}
}

// fwdPushLocked recomputes the whole runtime state (admin merged with measured
// health) and hands it to the runner as one set, the way LB backends are
// synced: a full replacement is simpler to reason about than a delta, and it
// makes the restart replay a single call.
func (e *Engine) fwdPushLocked() error {
	run := e.run.Load()
	if run == nil {
		return nil
	}
	cfg := e.active.Load().Effective
	if cfg.Forwarding.Empty() {
		return e.fwdSetLocked(run, nil)
	}
	rt, probes := e.fwdRuntimeLocked(run, cfg)
	run.ProbeForwardingNextHops(probes)
	return e.fwdSetLocked(run, rt)
}

// fwdSetLocked pushes a runtime state and records it as the current one.
//
// The record has to be updated HERE, by every push, not only by the monitor.
// The monitor skips a push when nothing has changed since the LAST PUSH — and
// commits push too. When those two disagreed, a state a commit had pushed was
// invisible to the monitor's comparison, so if the world then returned to what
// the monitor last saw, the monitor decided nothing had changed and never
// corrected the workers. A member that was momentarily down at commit time
// stayed down in the runtime state for ever, however healthy it became.
func (e *Engine) fwdSetLocked(run *runner.Runner, rt map[runner.FwdMemberRef]runner.FwdMemberRuntime) error {
	e.fwdLastRT = rt
	return run.SetForwardingRuntime(rt)
}

// fwdRuntimeLocked builds the runtime state for every configured member, and
// returns the resolution requests that pass has decided are due.
func (e *Engine) fwdRuntimeLocked(run *runner.Runner, cfg *config.Config) (
	map[runner.FwdMemberRef]runner.FwdMemberRuntime, []runner.FwdProbeTarget) {
	out := map[runner.FwdMemberRef]runner.FwdMemberRuntime{}
	h := newFwdHealthProbe(run, e.IRBOper())
	for gname, g := range cfg.Forwarding.Groups {
		for mname, m := range g.Members {
			if m.Inactive {
				continue
			}
			ref := runner.FwdMemberRef{Group: gname, Member: mname}
			rt := runner.FwdMemberRuntime{}
			a := e.fwdAdmin[ref]
			switch {
			case a.Admin != runner.FwdAdminEnabled:
				rt.Admin, rt.AdminReason = a.Admin, "operator"
				if a.Note != "" {
					rt.AdminReason = "operator: " + a.Note
				}
			case m.Drain:
				// The config drain is a floor the runtime cannot lift, so it
				// applies whenever the operator has not asked for something
				// stricter.
				rt.Admin, rt.AdminReason = runner.FwdAdminDrain, "config drain"
			}
			rt.Health, rt.HealthReason = h.check(cfg, g, m)
			if a.Degraded && rt.Health == runner.FwdHealthy {
				// Measured health wins: a member that is actually down stays
				// down whatever was asserted about its quality.
				rt.Health, rt.HealthReason = runner.FwdDegraded, "operator"
				if a.DegradedNote != "" {
					rt.HealthReason = "operator: " + a.DegradedNote
				}
			}
			out[ref] = rt
		}
	}
	return out, e.fwdProbesDue(h.want)
}

// fwdProbesDue rate-limits the resolution requests a health pass asked for. The
// monitor ticks four times a second; a member's next-hop must not be ARPed at
// that rate, and a resolved one must not be refreshed at all until it is close
// to lapsing.
func (e *Engine) fwdProbesDue(want []fwdProbeWant) []runner.FwdProbeTarget {
	if len(want) == 0 {
		e.fwdProbedAt = nil
		return nil
	}
	now := time.Now()
	if e.fwdProbedAt == nil {
		e.fwdProbedAt = map[fwdNeighKey]time.Time{}
	}
	var out []runner.FwdProbeTarget
	live := make(map[fwdNeighKey]bool, len(want))
	for _, w := range want {
		live[w.key] = true
		if last, ok := e.fwdProbedAt[w.key]; ok && now.Sub(last) < w.every {
			continue
		}
		e.fwdProbedAt[w.key] = now
		out = append(out, w.target)
	}
	// Forget members that no longer want probing, so the map tracks the config
	// rather than growing with every next-hop the router has ever had.
	for k := range e.fwdProbedAt {
		if !live[k] {
			delete(e.fwdProbedAt, k)
		}
	}
	return out
}

// fwdHealthProbe answers the health question for a member from one snapshot of
// the router's own state, so a whole evaluation pass is consistent and costs
// one neighbor dump rather than one per member.
type fwdHealthProbe struct {
	run   *runner.Runner
	neigh map[fwdNeighKey]neighState
	// irb is each irb unit's eligibility as the engine's last sync derived it
	// from its bridge domain (Engine.IRBOper): the runner has no link for an
	// irb unit, and says every one is eligible.
	irb map[config.LogicalIf]IRBOper
	// want collects the next-hops this pass would like resolved. The health
	// check is the only place that knows which member needs what, so it
	// records the request; the engine decides how often to honour it.
	want []fwdProbeWant
}

// neighState is what the router currently knows about one neighbor.
type neighState struct {
	state   uint8
	expires time.Time
}

// fwdProbeWant is one resolution request, with how often it may be repeated.
type fwdProbeWant struct {
	key    fwdNeighKey
	target runner.FwdProbeTarget
	every  time.Duration
}

const (
	// fwdProbeEvery bounds how often an UNRESOLVED member next-hop is asked
	// for. The same interval the datapath uses for its own per-adjacency ARP
	// retry, so a member being brought up and a packet-driven resolution look
	// the same on the wire.
	fwdProbeEvery = time.Second
	// fwdRefreshEvery bounds how often a RESOLVED member next-hop is
	// refreshed once it is close to expiring.
	fwdRefreshEvery = 15 * time.Second
	// fwdRefreshBefore is how far ahead of a dynamic entry's expiry the
	// refresh starts. Neighbor entries live five minutes and are otherwise
	// only renewed by traffic, so without this every member of an idle group
	// goes down together at the five-minute mark and — being down, and so
	// excluded from every bucket table — has no traffic left to bring it back.
	fwdRefreshBefore = 60 * time.Second
)

type fwdNeighKey struct {
	v6   bool
	ip4  uint32
	ip6  dataplane.IP6
	ifID uint16
}

func newFwdHealthProbe(run *runner.Runner, irb map[config.LogicalIf]IRBOper) *fwdHealthProbe {
	p := &fwdHealthProbe{run: run, neigh: map[fwdNeighKey]neighState{}, irb: irb}
	for _, n := range run.Neighbors() {
		p.neigh[fwdNeighKey{v6: n.V6, ip4: n.IP4, ip6: n.IP6, ifID: n.IfID}] =
			neighState{state: n.State, expires: n.Expires}
	}
	return p
}

// eligible is whether routing may use lif: an irb unit as the engine derived
// it, before its first sync as the runner says, anything else as the runner
// says.
func (p *fwdHealthProbe) eligible(lif config.LogicalIf) bool {
	if lif.Device == config.IRBDevice {
		if o, ok := p.irb[lif]; ok {
			return o.Eligible
		}
	}
	return p.run.OperEligible(lif)
}

func (p *fwdHealthProbe) check(cfg *config.Config, g *config.ForwardingGroup,
	m *config.ForwardingMember) (runner.FwdHealth, string) {
	// Which interface does this member leave by?
	var lif config.LogicalIf
	switch {
	case m.Interface != "":
		lif = config.LogicalIf{Device: m.Interface}
	case m.NextHop.IsValid():
		resolved, err := config.ResolveNextHop(cfg, config.GroupTable(g), m.NextHop)
		if err != nil {
			return runner.FwdDown, "next-hop not on any connected subnet"
		}
		lif = resolved
	default:
		return runner.FwdDown, "no next-hop or interface"
	}
	ifc := cfg.Interfaces[lif.Device]
	if ifc != nil && ifc.Inactive {
		return runner.FwdDown, "interface deactivated"
	}
	// Whether routing may use the interface (Runner.OperEligible): the link
	// follower's damped answer, the one the RIB takes, whatever reads the
	// link under it (a netdev, a dpdk PMD, a memif or vhost-user peer). A
	// link that goes down is out at once, and one that comes back is used
	// again after its up hold. An interface with no link to follow (a tunnel,
	// a loopback) is always eligible, and so is one with `link-follow
	// disable`, as for routing. An irb unit is its bridge domain's answer
	// (operirb.go), as the RIB has it.
	if (ifc == nil || !ifc.LinkFollowDisable) && !p.eligible(lif) {
		return runner.FwdDown, "link down"
	}
	// A next-hop that has never resolved has no path, whatever the link says.
	// Tunnel members have no next-hop to resolve.
	if m.NextHop.IsValid() {
		id, ok := p.run.IfID(lif)
		if !ok {
			return runner.FwdDown, "egress interface not programmed"
		}
		k := fwdNeighKey{ifID: id}
		if m.NextHop.Is4() {
			k.ip4 = fwdBe32(m.NextHop)
		} else {
			k.v6, k.ip6 = true, m.NextHop.As16()
		}
		tgt := runner.FwdProbeTarget{IfID: id, V6: k.v6, IP4: k.ip4, IP6: k.ip6}
		st, seen := p.neigh[k]
		if !seen || st.state == dataplane.NeighborIncomplete {
			// Ask for it. Nothing else will: this member takes no traffic
			// precisely BECAUSE it is unresolved, so the packet-driven
			// resolution the datapath relies on can never fire for it.
			p.want = append(p.want, fwdProbeWant{key: k, target: tgt, every: fwdProbeEvery})
			return runner.FwdDown, "next-hop unresolved"
		}
		// Resolved, but a dynamic entry ages out and is otherwise renewed only
		// by traffic. Refresh before it lapses rather than after.
		if !st.expires.IsZero() && time.Until(st.expires) < fwdRefreshBefore {
			p.want = append(p.want, fwdProbeWant{key: k, target: tgt, every: fwdRefreshEvery})
		}
	}
	return runner.FwdHealthy, ""
}

func fwdBe32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// startForwardingMonitor begins polling member health, at the cadence the bond
// link monitor uses. It pushes only when something changed, so a healthy
// steady state costs one neighbor dump per tick and nothing else.
func (e *Engine) startForwardingMonitor() {
	if e.fwdMon != nil {
		return
	}
	m := &fwdMonitor{stop: make(chan struct{})}
	e.fwdMon = m
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-m.stop:
				return
			case <-t.C:
				e.mu.Lock()
				// Re-check under the lock: Close may have signalled while this
				// tick was waiting for it, and doing work after Close returned
				// would touch a runner that is being torn down.
				select {
				case <-m.stop:
					e.mu.Unlock()
					return
				default:
				}
				// Before the forwarding work and its early return: a BMP
				// receiver that failed to bind is retried whether or not any
				// forwarding group is configured yet.
				e.retryBMPLocked(time.Now())
				cfg := e.active.Load().Effective
				run := e.run.Load()
				if run == nil || cfg.Forwarding.Empty() {
					e.mu.Unlock()
					continue
				}
				e.fwdTickLocked(run, cfg)
				e.mu.Unlock()
			}
		}
	}()
}

// fwdTickLocked is one poll: measure health, emit whatever resolution requests
// are due, and push the result only if it differs from what the workers are
// already running.
func (e *Engine) fwdTickLocked(run *runner.Runner, cfg *config.Config) {
	rt, probes := e.fwdRuntimeLocked(run, cfg)
	// Resolution requests go out every tick they are due, independently of
	// whether anything changed: they are what MAKES the state change when a
	// member is waiting on ARP or ND.
	run.ProbeForwardingNextHops(probes)
	// Compared against the last state ANY push installed — see fwdSetLocked.
	if maps.Equal(rt, e.fwdLastRT) {
		return
	}
	if err := e.fwdSetLocked(run, rt); err != nil {
		// Nothing to retry against and no caller to return it to, but member
		// state that failed to reach the workers is exactly the kind of
		// silence that makes a forwarding problem unexplainable later.
		slog.Error("could not push forwarding runtime state", "err", err)
	}
}

// takeForwardingMonitor signals the monitor to stop and hands it back so the
// caller can wait for it OUTSIDE e.mu — the monitor takes that lock every tick,
// so waiting while holding it deadlocks shutdown.
func (e *Engine) takeForwardingMonitor() *fwdMonitor {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.fwdMon
	if m == nil {
		return nil
	}
	close(m.stop)
	e.fwdMon = nil
	return m
}
