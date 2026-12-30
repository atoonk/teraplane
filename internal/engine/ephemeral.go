package engine

// Ephemeral route sources — the protocol seat (docs/DESIGN-RIB.md).
// External agents register a named source, push routes incrementally or
// declaratively, and optionally hold a lease: if the source isn't
// refreshed within its TTL, everything it installed is withdrawn. RIB
// contents are memory-only by design — a daemon restart forgets them and
// agents re-inject.

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

type ephemeralSource struct {
	distance uint8
	ttl      time.Duration // 0 = no lease
	deadline time.Time     // zero when no lease
}

var reservedSources = map[string]bool{
	rib.SourceStatic: true, rib.SourceConnected: true, rib.SourceLocal: true,
	sourceTailscale: true, sourceDHCP: true,
}

// RegisterEphemeral creates or updates a dynamic source. Re-registering
// refreshes the lease and may change distance (which reselects).
func (e *Engine) RegisterEphemeral(name string, distance uint8, ttlSeconds int) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.registerEphemeralLocked(name, distance, ttlSeconds)
}

// registerEphemeralLocked is RegisterEphemeral's body; the caller holds e.mu.
// Used directly from the commit path (which already holds the lock).
func (e *Engine) registerEphemeralLocked(name string, distance uint8, ttlSeconds int) error {
	if reservedSources[name] || name == "" {
		return fmt.Errorf("source name %q is reserved", name)
	}
	if distance == 0 {
		distance = rib.DistanceEphemeral
	}
	if e.eph == nil {
		e.eph = map[string]*ephemeralSource{}
	}
	s := e.eph[name]
	if s == nil {
		s = &ephemeralSource{}
		e.eph[name] = s
	}
	s.distance = distance
	s.ttl = time.Duration(ttlSeconds) * time.Second
	e.touchLocked(s)
	e.run.Load().ApplyRoutes(e.rib.RegisterSource(name, distance))
	e.requestOriginCheck() // a new distance can hand a static route's prefix to another source
	e.ensureLeaseLoopLocked()
	return nil
}

// UnregisterEphemeral withdraws everything a source installed.
func (e *Engine) UnregisterEphemeral(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.unregisterEphemeralLocked(name)
}

// unregisterEphemeralLocked is UnregisterEphemeral's body; the caller holds e.mu.
func (e *Engine) unregisterEphemeralLocked(name string) error {
	if e.eph[name] == nil {
		return fmt.Errorf("no ephemeral source %q", name)
	}
	delete(e.eph, name)
	e.flushSourceLocked(name, "unregistered")
	return nil
}

// EphemeralRoute is one route from an agent.
type EphemeralRoute struct {
	Table   string
	Prefix  netip.Prefix
	NextHop netip.Addr
	Metric  uint32
	// NextHopIf scopes a link-local next-hop to an egress interface (a netlink
	// `via fe80::… dev X`, as OSPFv3 and other IPv6 IGPs install). Empty for
	// ordinary global-next-hop routes.
	NextHopIf config.LogicalIf
	// Labels is an MPLS stack to impose on this route's traffic, outermost
	// first (a netlink `encap mpls`, or an agent's labelled route). nil =
	// unlabelled.
	Labels []uint32
	// NextHops and Weights carry a MULTIPATH route: several next-hops for one
	// prefix, as a kernel RTA_MULTIPATH route or a BGP speaker's equal-best
	// path set. NextHop is the first of them, so every existing single-path
	// consumer keeps working unchanged. Weights is optional and parallel;
	// absent or all-equal means equal-cost.
	//
	// Before this existed, every dynamic source could express exactly one
	// next-hop per prefix, so an FRR ECMP route did not reach the dataplane at
	// all and a multi-homed router forwarded over one upstream whatever its
	// routing said.
	NextHops []netip.Addr
	Weights  []uint16
	// Discard makes the route drop what matches it, and takes no next hop: a
	// kernel `blackhole`, `unreachable` or `prohibit` route (lcp.go).
	Discard bool
}

// ephEntry validates one agent route and builds its RIB entry. Both apply paths
// go through it: they had a copy each, and the copies drifted the moment
// multipath arrived (one carried the extra next-hops, the other dropped them
// silently, so BGP multipath reached the engine and died there).
func ephEntry(r EphemeralRoute, table, source string, distance uint8) (rib.Entry, error) {
	if r.Discard {
		if !r.Prefix.IsValid() {
			return rib.Entry{}, fmt.Errorf("route %s: prefix is required", r.Prefix)
		}
		if r.NextHop.IsValid() || len(r.NextHops) > 0 || len(r.Labels) > 0 {
			return rib.Entry{}, fmt.Errorf("route %s: a discard route takes no next hop and no labels", r.Prefix)
		}
		return rib.Entry{Table: table, Prefix: r.Prefix, Kind: rib.KindDiscard,
			Source: source, Distance: distance, Metric: r.Metric}, nil
	}
	if !r.Prefix.IsValid() || !r.NextHop.IsValid() {
		return rib.Entry{}, fmt.Errorf("route %s: prefix and nextHop are required", r.Prefix)
	}
	if r.NextHop.IsUnspecified() {
		// An unspecified next-hop (0.0.0.0 / ::) is not a gateway. Left accepted, it
		// recursively resolves down to a covering route (e.g. the default), silently
		// forwarding the prefix via the default gateway and masking operator error.
		return rib.Entry{}, fmt.Errorf("route %s: next-hop must not be the unspecified address", r.Prefix)
	}
	if r.Prefix.Addr().Is4() != r.NextHop.Is4() {
		return rib.Entry{}, fmt.Errorf("route %s: next-hop %s family mismatch", r.Prefix, r.NextHop)
	}
	for _, l := range r.Labels {
		if l > 0xfffff {
			return rib.Entry{}, fmt.Errorf("route %s: label %d out of range (0..1048575)", r.Prefix, l)
		}
	}
	ent := rib.Entry{Table: table, Prefix: r.Prefix, NextHop: r.NextHop,
		NextHopIf: r.NextHopIf, Source: source, Distance: distance, Metric: r.Metric}
	if len(r.NextHops) > 1 {
		// Multipath: every hop is validated the way the first one was, so a
		// bad second next-hop cannot slip in behind a good first one.
		for _, nh := range r.NextHops {
			if !nh.IsValid() || nh.IsUnspecified() {
				return rib.Entry{}, fmt.Errorf("route %s: multipath next-hop must be a real address", r.Prefix)
			}
			if r.Prefix.Addr().Is4() != nh.Is4() {
				return rib.Entry{}, fmt.Errorf("route %s: next-hop %s family mismatch", r.Prefix, nh)
			}
		}
		if len(r.Weights) != 0 && len(r.Weights) != len(r.NextHops) {
			return rib.Entry{}, fmt.Errorf("route %s: %d weights for %d next-hops", r.Prefix, len(r.Weights), len(r.NextHops))
		}
		ent.NextHops = append([]netip.Addr(nil), r.NextHops...)
		ent.Weights = append([]uint16(nil), r.Weights...)
	}
	if len(r.Labels) > 0 {
		ent.Labels = [][]uint32{r.Labels}
	}
	return ent, nil
}

// errStaleWriter is returned to a writer whose batch was superseded before it
// got the lock (see ephemeralApplyTableGuarded). Not an error the operator needs
// to see: dropping the batch is the correct outcome, not a failure.
var errStaleWriter = errors.New("the writer of this batch was replaced while it waited")

// EphemeralApply installs/replaces routes for a source; sync=true treats
// the batch as the source's complete desired set (declarative,
// level-triggered). Any write refreshes the lease. All-or-nothing:
// validation errors reject the whole batch.
func (e *Engine) EphemeralApply(name string, routes []EphemeralRoute, sync bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ephemeralApplyLocked(name, routes, sync)
}

// ephemeralApplyLocked is EphemeralApply's body; the caller holds e.mu.
func (e *Engine) ephemeralApplyLocked(name string, routes []EphemeralRoute, sync bool) error {
	s := e.eph[name]
	if s == nil {
		return fmt.Errorf("no ephemeral source %q (register it first)", name)
	}
	entries := make([]rib.Entry, 0, len(routes))
	activeTables := e.active.Load().Effective.Routing.Tables
	for _, r := range routes {
		table := r.Table
		if table == "" {
			table = "main"
		}
		if activeTables[table] == nil {
			return fmt.Errorf("route %s: table %q does not exist", r.Prefix, table)
		}
		ent, err := ephEntry(r, table, name, s.distance)
		if err != nil {
			return err
		}
		entries = append(entries, ent)
	}
	var ops []rib.Op
	var err error
	if sync {
		ops, err = e.rib.SyncSource(name, entries)
	} else {
		for _, en := range entries {
			var o []rib.Op
			if o, err = e.rib.Set(en); err != nil {
				break
			}
			ops = append(ops, o...)
		}
	}
	if err != nil {
		return err
	}
	e.touchLocked(s)
	e.run.Load().ApplyRoutes(ops)
	e.publishRouteEvent(name, ops)
	e.primeRefreshActiveLocked()
	return nil
}

// EphemeralApplyTable is EphemeralApply scoped to ONE routing table: it replaces
// the source's routes IN THAT TABLE ONLY (declarative), leaving the same source's
// routes in other tables untouched. Per-table protocol instances (per-VRF BGP) use
// this so several instances can feed the shared "bgp"/"bgp-ibgp" sources without
// clobbering each other. All routes are placed in `table` regardless of their own
// Table field.
func (e *Engine) EphemeralApplyTable(name, table string, routes []EphemeralRoute) error {
	return e.ephemeralApplyTableGuarded(name, table, routes, nil)
}

// ephemeralApplyTableGuarded is EphemeralApplyTable with a precondition that is
// evaluated WHILE e.mu is held, so a caller can withdraw a batch it queued before
// the lock became available.
//
// A protocol instance's push runs on its own goroutine and blocks here for the
// length of a commit. The commit it is waiting behind may be the one that stopped
// that instance and cleared its table, and a check made before taking the lock
// would still have been true when it was made. guard returning false drops the
// batch (errStaleWriter), which is the only way for a writer to lose a race it
// cannot see it has lost.
func (e *Engine) ephemeralApplyTableGuarded(name, table string, routes []EphemeralRoute, guard func() bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ephemeralApplyTableGuardedLocked(name, table, routes, guard)
}

// ephemeralApplyTableGuardedLocked is ephemeralApplyTableGuarded for a caller
// that holds e.mu across more than one update (a BGP push's two halves,
// bgpOnBest).
func (e *Engine) ephemeralApplyTableGuardedLocked(name, table string, routes []EphemeralRoute, guard func() bool) error {
	if guard != nil && !guard() {
		return errStaleWriter
	}
	s := e.eph[name]
	if s == nil {
		return fmt.Errorf("no ephemeral source %q (register it first)", name)
	}
	if table == "" {
		table = "main"
	}
	if e.active.Load().Effective.Routing.Tables[table] == nil {
		return fmt.Errorf("table %q does not exist", table)
	}
	entries := make([]rib.Entry, 0, len(routes))
	for _, r := range routes {
		ent, err := ephEntry(r, table, name, s.distance)
		if err != nil {
			return err
		}
		entries = append(entries, ent)
	}
	ops, err := e.rib.SyncSourceTable(name, table, entries)
	if err != nil {
		return err
	}
	e.touchLocked(s)
	e.run.Load().ApplyRoutes(ops)
	e.publishRouteEvent(name, ops)
	e.primeRefreshActiveLocked()
	return nil
}

// EphemeralDelete withdraws one route.
func (e *Engine) EphemeralDelete(name, table string, pfx netip.Prefix) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ephemeralDeleteLocked(name, table, pfx)
}

// ephemeralDeleteLocked is EphemeralDelete's body; the caller holds e.mu.
func (e *Engine) ephemeralDeleteLocked(name, table string, pfx netip.Prefix) error {
	s := e.eph[name]
	if s == nil {
		return fmt.Errorf("no ephemeral source %q", name)
	}
	if table == "" {
		table = "main"
	}
	e.touchLocked(s)
	ops := e.rib.Delete(table, pfx, name)
	e.run.Load().ApplyRoutes(ops)
	e.publishRouteEvent(name, ops)
	return nil
}

// ephChange is one edit for ephemeralBatchLocked: a set of route, or (del) the
// withdrawal of prefix, by source in table ("" = main). route.Table is ignored.
type ephChange struct {
	source string
	table  string
	del    bool
	prefix netip.Prefix
	route  EphemeralRoute
}

// ephemeralBatchLocked applies a batch of ephemeral edits, from one source or
// several, with ONE RIB settle: one FIB delta, one dataplane exec, one route
// event. errs[i] is changes[i]'s error; a failed edit does not stop the rest.
//
// It is ephemeralApplyLocked and ephemeralDeleteLocked for callers that hold
// many edits at once. Those two settle the whole RIB per call, so a source that
// streams routes one by one through them -- linux-cp importing a daemon's
// table from netlink -- does work proportional to the table per route
// (rib.Apply has the measurements).
func (e *Engine) ephemeralBatchLocked(changes []ephChange) []error {
	errs := make([]error, len(changes))
	rc := make([]rib.Change, 0, len(changes))
	idx := make([]int, 0, len(changes)) // rc[k] is changes[idx[k]]
	activeTables := e.active.Load().Effective.Routing.Tables
	touched := map[string]*ephemeralSource{}
	for i, c := range changes {
		s := e.eph[c.source]
		if s == nil {
			errs[i] = fmt.Errorf("no ephemeral source %q", c.source)
			continue
		}
		table := c.table
		if table == "" {
			table = "main"
		}
		if c.del {
			rc = append(rc, rib.Change{Delete: true, Entry: rib.Entry{Table: table, Prefix: c.prefix, Source: c.source}})
		} else {
			if activeTables[table] == nil {
				errs[i] = fmt.Errorf("route %s: table %q does not exist", c.route.Prefix, table)
				continue
			}
			ent, err := ephEntry(c.route, table, c.source, s.distance)
			if err != nil {
				errs[i] = err
				continue
			}
			rc = append(rc, rib.Change{Entry: ent})
		}
		idx = append(idx, i)
		touched[c.source] = s
	}
	if len(rc) == 0 {
		return errs
	}
	ops, rerrs := e.rib.Apply(rc)
	for k, err := range rerrs {
		if err != nil {
			errs[idx[k]] = err
		}
	}
	names := make([]string, 0, len(touched))
	for name, s := range touched {
		e.touchLocked(s)
		names = append(names, name)
	}
	sort.Strings(names)
	e.run.Load().ApplyRoutes(ops)
	e.publishRouteEvent(strings.Join(names, ","), ops)
	e.primeRefreshActiveLocked()
	return errs
}

// EphemeralSources snapshots the registry for the API.
func (e *Engine) EphemeralSources() []api.RibSource {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]api.RibSource, 0, len(e.eph))
	for name, s := range e.eph {
		src := api.RibSource{Name: name, Distance: s.distance,
			TTLSeconds: int(s.ttl.Seconds())}
		if !s.deadline.IsZero() {
			src.ExpiresAt = s.deadline.Format(time.RFC3339)
		}
		for _, en := range e.ribCandidatesAllTablesLocked() {
			if en.Source == name {
				src.Routes++
			}
		}
		out = append(out, src)
	}
	return out
}

func (e *Engine) ribCandidatesAllTablesLocked() []rib.Entry {
	var out []rib.Entry
	for tname := range e.active.Load().Effective.Routing.Tables {
		out = append(out, e.rib.Candidates(tname)...)
	}
	return out
}

// --- lease machinery ----------------------------------------------------------

func (e *Engine) touchLocked(s *ephemeralSource) {
	if s.ttl > 0 {
		s.deadline = time.Now().Add(s.ttl)
	} else {
		s.deadline = time.Time{}
	}
}

// ensureLeaseLoopLocked starts the expiry checker once.
func (e *Engine) ensureLeaseLoopLocked() {
	if e.leaseStop != nil {
		return
	}
	e.leaseStop = make(chan struct{})
	go func(stop chan struct{}) {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				e.expireLeases()
			}
		}
	}(e.leaseStop)
}

func (e *Engine) expireLeases() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for name, s := range e.eph {
		if !s.deadline.IsZero() && now.After(s.deadline) {
			delete(e.eph, name)
			e.flushSourceLocked(name, "lease expired")
		}
	}
	if e.expireLBAgentsLocked(now) { // load-balancer health agents share the tick
		e.lbRecomputeLocked()
	}
}

func (e *Engine) flushSourceLocked(name, why string) {
	ops := e.rib.FlushSource(name)
	e.run.Load().ApplyRoutes(ops)
	e.publishRouteEvent(name, ops)
	_ = why // carried in the event below if ops exist
}

func (e *Engine) publishRouteEvent(source string, ops []rib.Op) {
	if len(ops) == 0 {
		return
	}
	// A redistributed static route may have won or lost its prefix. A BGP
	// push rings after both of its halves (bgpOnBest).
	if source != ebgpSource && source != ibgpSource {
		e.requestOriginCheck()
	}
	ev := api.RouteEvent{Source: source, Total: len(ops)}
	for _, o := range ops[:min(len(ops), api.RouteEventMaxOps)] {
		ev.Ops = append(ev.Ops, o.String())
	}
	e.events.publish(api.EventRoute, ev)
}

// Close stops background work (the lease loop). Safe to call once at
// shutdown.
func (e *Engine) Close() {
	// The forwarding health monitor takes e.mu every tick, so it is stopped
	// and waited for before the lock is taken (forwarding.go).
	if m := e.takeForwardingMonitor(); m != nil {
		m.wg.Wait()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.vrrpClosed = true // a runner that stops after this rings for nobody
	if e.dhcpSave != nil {
		e.dhcpSave.close() // the writing ends; the stop that follows has the last word (dhcpSaver.last)
	}
	if e.originRetry != nil {
		e.originRetry.Stop() // the speakers stop below: nothing to retry
		e.originRetry = nil
	}
	e.owed = nil // and nothing is announced into a link that comes up later
	e.bgpHoldCloseLocked()
	if e.leaseStop != nil {
		close(e.leaseStop)
		e.leaseStop = nil
	}
	// Through the same helper as every other stop, so a push already queued
	// cannot land during shutdown -- the one stop site that used to bypass the
	// epoch guard. Speakers go before their transport (the host stack) below.
	for t := range e.bgpMgrs {
		e.bgpStopSpeakerLocked(t)
	}
	e.stopBMPLocked()       // BMP receiver: close the listener and the feed
	e.stopTailscaleLocked() // tailnet nodes: stop tsnet + the tun devices
	e.stopWireguardLocked() // wireguard nodes: stop the devices + release port claims
	e.stopLinuxCPLocked()   // Linux Control Plane: netlink listener + TAP goroutines
	// Give the afpacket ports back to the host kernel (lcp_kernelcopy.go).
	e.kernelDropReconcileLocked(nil, e.lcpLog)
	for _, ln := range e.hostLns {
		ln.Close()
	}
	e.hostLns = nil
	if e.host != nil {
		if r := e.run.Load(); r != nil {
			r.SetLocalStack(nil) // stop workers punting into a closing stack
		}
		// Stop the egress pump, and wait for it: it sends the closing
		// packets of the sessions stopped above first, and the process may
		// exit as soon as this returns. It closes its own wire socket.
		close(e.hostDone)
		<-e.hostPumped
		e.host.Close()
		e.host, e.hostAddrs = nil, nil
	}
}
