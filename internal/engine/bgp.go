package engine

// Wiring of the embedded BGP speaker(s) (internal/bgp, GoBGP over the host stack).
// Off unless the config carries a routing { bgp { ... } } block AND the host stack
// is up (BGP sessions bind the router's own dataplane IP, which only the host stack
// can terminate).
//
// VRF isolation is achieved by running ONE GoBGP speaker PER ROUTING TABLE that has
// neighbors. Each speaker rides the shared host stack, listens only on its table's
// addresses, sees only its table's neighbors, and therefore imports, selects, and
// re-advertises only that table's routes -- gobgp has no VRF for plain unicast, so
// the isolation lives here, in one instance per table. Each speaker's best paths
// sync into ITS table of the RIB via the shared "bgp"/"bgp-ibgp" ephemeral sources
// (table-scoped, so instances never clobber each other), at eBGP/iBGP distance.
//
// StartBGP wires it at boot; reconcileBGPLocked keeps the set of speakers in sync on
// every commit. See docs/DESIGN-BGP.md.

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
)

// Administrative distances and RIB source names for learned BGP routes. eBGP
// routes (from a peer in another AS) are preferred over iBGP (from a peer in our
// own AS) by the usual Cisco values, so an eBGP path wins over an iBGP path — and
// over an IGP — for the same prefix, while iBGP loses to a lower-distance IGP.
const (
	bgpDistance  = 20  // eBGP
	ibgpDistance = 200 // iBGP
)

const (
	ebgpSource = "bgp"      // RIB source for eBGP-learned routes
	ibgpSource = "bgp-ibgp" // RIB source for iBGP-learned routes
)

// tableKey normalises a table name for map keying and RIB placement: the empty
// name (an interface/neighbor with no explicit table) is the "main" table.
func tableKey(t string) string {
	if t == "" {
		return "main"
	}
	return t
}

// StartBGP brings up the embedded speakers from the active config's BGP block and
// wires their best-path tables into the RIB. No-op if there is no bgp block. Requires
// EnableHostStack to have run first (the sessions ride the host stack). Boot-time,
// idempotent (a second call is a no-op). Captures the logger for later reconciles.
func (e *Engine) StartBGP(log *slog.Logger) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bgpLog, e.bgpStarted = log, true
	if len(e.bgpMgrs) > 0 {
		return nil
	}
	full := e.active.Load().Effective
	if full.Routing.BGP == nil {
		return nil
	}
	if e.host == nil {
		err := fmt.Errorf("bgp: host stack must be enabled (bgp sessions bind the router's own IP)")
		e.BootProblem(fmt.Sprintf("the BGP speaker did not start: %v", err))
		return err
	}
	// Boot: there is no commit result to carry a filter that did not install,
	// so it goes where a commit also puts it, the degraded list (and
	// PolicyHealth and the log, as before).
	for _, p := range e.applyBGPLocked(nil, full) {
		e.BootProblem(p)
	}
	e.originCheckLocked(full) // what the speakers originate, watched from boot
	return nil
}

// bgpInstance is the per-table slice of the BGP config one speaker is started from.
type bgpInstance struct {
	cfg        *config.BGPConfig // only this table's neighbors + listens; shared local-as/router-id/filters
	listenNets []netip.Prefix    // this table's listen addresses with their interface subnets
	// sources is the address each neighbor's session is planned to be
	// sourced from (plannedSources); none for a multihop neighbor without
	// a local-address.
	sources map[netip.Addr]netip.Addr
}

// bgpPlan partitions the single bgp{} block into one instance per table that has
// neighbors. Neighbors are grouped by their `table`; each listen address goes to the
// instance of the table owning its interface; local-as, router-id, filters and the
// redistribute set are shared. nil if BGP is off or has no neighbors.
func bgpPlan(full *config.Config) map[string]bgpInstance {
	if full == nil {
		return nil
	}
	bg := full.Routing.BGP.Expanded()
	if bg == nil {
		return nil
	}

	// A table's interface address -> its subnet prefix. By table: two tables
	// may own one address, each with a subnet of its own. An address two
	// interfaces of a table have is the first one's, in the order every plan
	// walks them (sortedUnits): the same plan every time. The units are put
	// in that order once per plan, not once per neighbor.
	units := sortedUnits(full)
	type owned struct {
		table string
		addr  netip.Addr
	}
	ownerPfx := map[owned]netip.Prefix{}
	for _, u := range units {
		for _, a := range u.addrs {
			if k := (owned{u.table, a.Addr()}); !ownerPfx[k].IsValid() {
				ownerPfx[k] = a
			}
		}
	}
	listenPfx := func(table string, l netip.Addr) netip.Prefix {
		if p, ok := ownerPfx[owned{table, l}]; ok {
			return p
		}
		return netip.PrefixFrom(l, l.BitLen())
	}

	type acc struct {
		neighbors map[netip.Addr]*config.BGPNeighbor
		own       map[netip.Addr]netip.Addr // the source each neighbor brings to the listens
		srcSeen   map[netip.Addr]bool
		listens   []netip.Addr
	}
	byTable := map[string]*acc{}
	get := func(t string) *acc {
		a := byTable[t]
		if a == nil {
			a = &acc{neighbors: map[netip.Addr]*config.BGPNeighbor{}, own: map[netip.Addr]netip.Addr{}, srcSeen: map[netip.Addr]bool{}}
			byTable[t] = a
		}
		return a
	}
	for ip, n := range bg.Neighbors {
		t := tableKey(n.Table)
		a := get(t)
		a.neighbors[ip] = n
		// The session's source address: an explicit local-address, else the router's
		// address on the peer's own connected link (auto). It is also the table's
		// listen/bind address.
		src := n.LocalAddress
		if !src.IsValid() {
			if s, ok := connectedSourceIn(units, ip, t); ok {
				src = s
			}
		}
		if src.IsValid() {
			a.own[ip] = src
		}
		if src.IsValid() && !a.srcSeen[src] {
			a.srcSeen[src] = true
			a.listens = append(a.listens, src)
		}
	}

	for _, name := range slices.Sorted(maps.Keys(bg.Groups)) {
		for _, src := range rangeListens(units, bg.Groups[name]) {
			if a := get(tableKey("")); !a.srcSeen[src] {
				a.srcSeen[src] = true
				a.listens = append(a.listens, src)
			}
		}
	}
	if len(byTable) == 0 {
		return nil
	}

	out := map[string]bgpInstance{}
	for t, a := range byTable {
		sort.Slice(a.listens, func(i, j int) bool { return a.listens[i].Less(a.listens[j]) })
		nets := make([]netip.Prefix, len(a.listens))
		for i, l := range a.listens {
			nets[i] = listenPfx(t, l)
		}
		// The whole block with this table's neighbors. It was copied field by
		// field, and a global setting left out was silently lost: that is how
		// multipath first shipped configured-but-inert.
		cfg := *bg
		cfg.Neighbors = a.neighbors
		sources := plannedSources(a.neighbors, a.own, nets)
		for ip, n := range a.neighbors {
			if n.OtherFamily(ip) {
				nn := *n // the configuration's own is not written
				nn.OtherNextHop = otherFamilyAddr(units, t, sources[ip])
				a.neighbors[ip] = &nn
			}
		}
		out[t] = bgpInstance{cfg: &cfg, listenNets: nets, sources: sources}
	}
	return out
}

// otherFamilyAddr is the address of the other family on the interface of table
// that has src: what a peer of a session from src can be told as the next hop of
// that family's routes. None when the interface has none, link-local ones not
// counted.
func otherFamilyAddr(units []unitAddrs, table string, src netip.Addr) netip.Addr {
	for _, u := range units {
		if u.table != table || !slices.ContainsFunc(u.addrs, func(p netip.Prefix) bool { return p.Addr() == src }) {
			continue
		}
		for _, p := range u.addrs {
			if a := p.Addr(); a.Is4() != src.Is4() && !a.IsLinkLocalUnicast() {
				return a
			}
		}
	}
	return netip.Addr{}
}

// plannedSources is the address each neighbor's session is sourced from when
// its speaker, listening on listens (sorted), is given it: its local-address,
// or the first listen whose subnet has the neighbor in it, or else the address
// it brought to the listens (own), which is listened on with another subnet
// when an interface before its own has the address too. It is where the
// rule is decided, for the hold and for the speaker, which is told the answer
// (bgp.Manager.SetSources): a configuration keeps the source it has always
// had. Two other functions hold a part of the same rule, and agree with it:
// connectedSourceFor finds the interface address on a neighbor's subnet,
// which is how that address comes to be among listens at all; and
// bgp.Manager.listenFor is what the speaker falls back on for a neighbor with
// no planned source (multihop without a local-address: no listen's subnet
// has it), its first step being the rule here. The planned source is not
// always the address the neighbor brought to the listens itself: with
// 10.0.0.5/24 and 10.0.0.3/24 on one interface and another neighbor sourced
// from .3, every neighbor of that subnet is sourced from .3, the lower
// listen, and its peer is configured for that.
func plannedSources(neighbors map[netip.Addr]*config.BGPNeighbor, own map[netip.Addr]netip.Addr, listens []netip.Prefix) map[netip.Addr]netip.Addr {
	out := make(map[netip.Addr]netip.Addr, len(neighbors))
	for ip, n := range neighbors {
		if n.LocalAddress.IsValid() {
			out[ip] = n.LocalAddress
			continue
		}
		if own[ip].IsValid() {
			out[ip] = own[ip]
		}
		for _, l := range listens {
			if l.Addr().Is4() == ip.Is4() && l.Contains(ip) {
				out[ip] = l.Addr()
				break
			}
		}
	}
	return out
}

// samePrefixes reports whether two source-address sets are equal (both are sorted).
func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// connectedSourceFor returns the router's interface address on a directly-connected
// neighbor's subnet within its table (its natural BGP source), or false if the
// neighbor is not directly connected there (multihop -- then a `listen` is required).
func connectedSourceFor(full *config.Config, ip netip.Addr, table string) (netip.Addr, bool) {
	return connectedSourceIn(sortedUnits(full), ip, table)
}

// connectedSourceIn is connectedSourceFor over units already in their order
// (sortedUnits), for a caller that asks for many neighbors.
func connectedSourceIn(units []unitAddrs, ip netip.Addr, table string) (netip.Addr, bool) {
	for _, u := range units {
		if u.table != table {
			continue
		}
		for _, a := range u.addrs {
			if a.Addr().Is4() == ip.Is4() && a.Contains(ip) {
				return a.Addr(), true
			}
		}
	}
	return netip.Addr{}, false
}

// unitAddrs is the table (as tableKey names it) and the addresses of one
// interface or VLAN unit.
type unitAddrs struct {
	table string
	addrs []netip.Prefix
}

// sortedUnits is every interface and VLAN unit of full, in one order every
// time: interfaces by name, each before its VLAN units, those by id. The
// automatic source of a neighbor on a subnet two interfaces carry is the
// first one's in that order, and must be the same at every plan: a map's own
// order gave another interface now and then, and with it another answer to
// whether the neighbor's link is down.
func sortedUnits(full *config.Config) []unitAddrs {
	out := make([]unitAddrs, 0, len(full.Interfaces))
	for _, dev := range slices.Sorted(maps.Keys(full.Interfaces)) {
		ifc := full.Interfaces[dev]
		out = append(out, unitAddrs{tableKey(ifc.Table), ifc.Addrs})
		for _, vid := range slices.Sorted(maps.Keys(ifc.VLANs)) {
			out = append(out, unitAddrs{tableKey(ifc.VLANs[vid].Table), ifc.VLANs[vid].Addrs})
		}
	}
	return out
}

// applyBGPLocked brings the running set of speakers in line with new (the just-
// committed config), diffing against old (nil at boot). The caller holds e.mu.
// Non-fatal: it logs warnings and never aborts the commit.
func (e *Engine) applyBGPLocked(old, new *config.Config) []string {
	var problems []string
	reported := map[string]bool{} // tables that already contributed a problem
	old = bgpWithDynamic(old, e.bgpDynWas)
	e.bgpDynamicKeepLocked(new)
	new = e.bgpEffLocked(new)
	e.bgpDynWas = maps.Clone(e.bgpDyn)
	newPlan := bgpPlan(new)
	var oldPlan map[string]bgpInstance
	if old != nil {
		oldPlan = bgpPlan(old)
	}
	// The link holds, against new: decided before a speaker is started or
	// reconciled, so that none is given a held neighbor, with each
	// neighbor's session sourced as this commit leaves it
	// (bgpSourceAfterLocked); and enforced once the speakers are in line with
	// new, which is also when a neighbor whose source is another one now is
	// taken out and added again (bgp.Manager.SetHeld).
	up := map[peerKey]bool{}
	for t, m := range e.bgpMgrs {
		for ip := range m.NoteRunning() {
			up[peerKey{Table: t, Peer: ip}] = true
		}
	}
	srcs, planned := e.bgpSrcs, e.bgpPlanned
	e.bgpDecideLocked(new, oldPlan, newPlan, nil)
	problems = append(problems, e.bgpSourceWarningsLocked(addrOwnersOf(new), srcs, planned, up, oldPlan, newPlan)...)
	defer e.bgpHoldSyncLocked(new)
	e.buildPeerTableLocked(new.Routing.BGP) // host-stack egress map covers ALL peers

	if len(newPlan) == 0 { // BGP off (or removed): stop everything, flush the sources
		e.stopAllBGPLocked()
		return nil
	}
	if e.host == nil {
		if e.bgpLog != nil {
			e.bgpLog.Warn("bgp: configured but the host stack is off; not started")
		}
		return []string{"bgp is configured but the host stack is off, so no speaker started"}
	}
	// Register the shared RIB sources before any path arrives (idempotent; flushed
	// only when BGP goes fully off). eBGP/iBGP are separate sources for distance.
	_ = e.registerEphemeralLocked(ebgpSource, bgpDistance, 0)
	_ = e.registerEphemeralLocked(ibgpSource, ibgpDistance, 0)
	if e.bgpMgrs == nil {
		e.bgpMgrs = map[string]*bgp.Manager{}
	}

	// Stop speakers for tables that no longer have BGP, and clear their routes.
	for t := range e.bgpMgrs {
		if _, ok := newPlan[t]; !ok {
			e.bgpStopSpeakerLocked(t)
			e.clearBGPTableLocked(t)
		}
	}
	// Then every address a speaker that stays is to stop listening on is
	// released, before any speaker binds one: an interface that moves to
	// another table takes its address from one speaker to another, whichever
	// of the two comes first below. A speaker that is
	// to be restarted is stopped here for the same reason, and started
	// below as a new one.
	for t, m := range e.bgpMgrs {
		inst := newPlan[t]
		oldInst, hadOld := oldPlan[t]
		if !hadOld || bgp.NeedsRestart(oldInst.cfg, inst.cfg) {
			e.bgpStopSpeakerLocked(t)
			e.clearBGPTableLocked(t)
			continue
		}
		// By address: one whose subnet alone changed (a /24 made a /25)
		// stays, and its listener is not closed and opened again.
		var keep []netip.Prefix
		now, next := m.Listens(), e.bgpListensLocked(t, inst)
		for _, l := range now {
			if slices.ContainsFunc(next, func(n netip.Prefix) bool { return n.Addr() == l.Addr() }) {
				keep = append(keep, l)
			}
		}
		if len(keep) == len(now) {
			continue
		}
		if err := m.SetListens(keep); err != nil {
			if e.bgpLog != nil {
				e.bgpLog.Warn("bgp: listen addresses", "table", t, "err", err)
			}
			problems = append(problems, fmt.Sprintf("bgp table %s: %v", t, err))
		}
	}
	// Create / reconcile / restart each table's speaker, in the same order
	// every time: when two tables ask for one address, the one that gets it
	// is the same after every restart.
	for _, t := range bgpTables(newPlan) {
		inst := newPlan[t]
		m := e.bgpMgrs[t]
		oldInst := oldPlan[t]
		switch {
		case m == nil: // a new table, or one whose speaker a global parameter restarts (stopped above)
			if err := e.startInstanceLocked(t, inst, new); err != nil {
				problems = append(problems, err.Error())
			}
		default:
			// A speaker that stays, with no global parameter changed (one
			// that needs a restart was stopped above): reconcile neighbors/filters live when the
			// block changed, and always re-sync redistribution (statics/connected can
			// change even when the bgp block does not). The per-neighbor source set
			// can shift as neighbors come and go; refresh it before reconciling so a
			// new peer on a freshly-connected subnet is auto-sourced correctly. No
			// restart is needed -- sources are applied per peer at add time.
			// PeersInSync is the third condition on purpose: a reconcile that
			// half-failed (a peer deleted, its re-add refused) leaves the
			// speaker missing a neighbor the config still lists, and every
			// later commit compares config to config, sees no change, and
			// leaves it missing. Comparing against what the speaker HOLDS is
			// what makes the next commit repair it.
			// The holds as just decided, first: the reconcile adds no
			// neighbor that is held, one this commit configures included.
			m.PlanHeld(e.bgpHeldLocked(t))
			m.SetSources(e.bgpSourcesLocked(t))
			// The listeners likewise: against what the speaker has open, not
			// what it was last asked to.
			listens := e.bgpListensLocked(t, inst)
			if !reflect.DeepEqual(oldInst.cfg, inst.cfg) || !m.ListensInSync(listens) || !m.PeersInSync(inst.cfg) {
				// What no longer qualifies leaves first, under the policies
				// the peers were told it with: a relaxed export would
				// otherwise announce it before the origination below
				// withdraws it (origin.go). If the speaker refuses, the
				// origination is retried (originStale) and the policies
				// change all the same: a peer can then see such a route for
				// a moment, as it can when a filter fails to install.
				if err := e.withdrawObsoleteLocked(t, m, e.originRoutesLocked(new, t, inst.listenNets)); err != nil && e.bgpLog != nil {
					e.bgpLog.Warn("bgp: obsolete routes could not be withdrawn before the policies changed", "table", t, "err", err)
				}
				if err := m.SetListens(listens); err != nil {
					if e.bgpLog != nil {
						e.bgpLog.Warn("bgp: listen addresses", "table", t, "err", err)
					}
					problems = append(problems, fmt.Sprintf("bgp table %s: %v", t, err))
				}
				if err := m.Reconcile(oldInst.cfg, inst.cfg); err != nil {
					if e.bgpLog != nil {
						e.bgpLog.Warn("bgp: reconcile", "table", t, "err", err)
					}
					// A filter that did not install is the one BGP fault an
					// operator must not have to infer from missing routes, so
					// it rides the commit result rather than only the log.
					problems = append(problems, fmt.Sprintf("bgp table %s: %v", t, err))
					reported[t] = true
				}
			}
			_ = e.originateLocked(new, t, m, inst.listenNets)
		}
	}
	// An address that is another table's: a speaker that did not start has said
	// so already.
	for _, t := range slices.Sorted(maps.Keys(e.bgpMgrs)) {
		for _, why := range e.bgpTakenListensLocked(t, newPlan[t]) {
			problems = append(problems, fmt.Sprintf("bgp table %s: %s; the neighbors sourced from it are held", t, why))
		}
	}
	// Report any speaker whose filters are not enforcing what the config says --
	// including one that STARTED that way, which no reconcile error would cover.
	// Skipping tables that already contributed a problem keeps one fault to one
	// line: Reconcile's error and this health state are the same event seen from
	// two places.
	for _, t := range slices.Sorted(maps.Keys(e.bgpMgrs)) {
		if reported[t] {
			continue
		}
		if h := e.bgpMgrs[t].PolicyHealth(); h.State != "" && h.State != bgp.PolicyEnforced {
			problems = append(problems, fmt.Sprintf("bgp table %s: filters are %s: %s",
				t, h.State, h.Err))
		}
	}
	return problems
}

// BGPPolicyHealth reports each speaker's filtering state, for `show bgp` and
// the metrics: the running policy either is what the config asked for or it is
// not, and an operator should not have to infer which from missing routes.
func (e *Engine) BGPPolicyHealth() map[string]bgp.PolicyHealth {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.bgpMgrs) == 0 {
		return nil
	}
	out := make(map[string]bgp.PolicyHealth, len(e.bgpMgrs))
	for t, m := range e.bgpMgrs {
		out[t] = m.PolicyHealth()
	}
	return out
}

// bgpListensLocked is the addresses the speaker of table is to listen on,
// sorted: those of its plan inst, each with its interface's subnet, and those
// the plan would not choose but a session has as its source, or had it last and
// can have again (bgpSourceAfterLocked): its peer connects to that address when it
// reconnects. Not only those whose link is up: a link that comes up changes the
// source of a neighbor, and opens no listener.
// Only addresses the router has, and that are this table's (bgpOwnersLocked): a
// listener on another one cannot open, and at the start of a speaker that
// would be the end of it. The neighbors they are missing for are held, and say
// so. Caller holds e.mu, with the sources decided for the plan
// (bgpHoldDecideLocked).
func (e *Engine) bgpListensLocked(table string, inst bgpInstance) []netip.Prefix {
	var out []netip.Prefix
	for _, l := range inst.listenNets {
		if e.hostHasLocked(l.Addr()) && e.bgpTakenLocked(table, l.Addr()) == "" {
			out = append(out, l)
		}
	}
	extra := slices.Collect(maps.Values(e.bgpSourcesLocked(table)))
	for k, src := range e.bgpNotes.worked {
		if k.Table == table {
			extra = append(extra, src)
		}
	}
	for _, src := range extra {
		if !e.hostHasLocked(src) || e.bgpTakenLocked(table, src) != "" || slices.ContainsFunc(out, func(l netip.Prefix) bool { return l.Addr() == src }) {
			continue
		}
		out = append(out, netip.PrefixFrom(src, src.BitLen()))
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// bgpTables is the tables of a plan in the order their speakers are started:
// main, then the others by name.
func bgpTables(plan map[string]bgpInstance) []string {
	return slices.SortedFunc(maps.Keys(plan), func(a, b string) int {
		if (a == "main") != (b == "main") {
			if a == "main" {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
}

// bgpTakenListensLocked says which addresses the speaker of table is planned to
// listen on and does not get, another table having them. Caller holds e.mu.
func (e *Engine) bgpTakenListensLocked(table string, inst bgpInstance) (why []string) {
	for _, l := range inst.listenNets {
		if t := e.bgpTakenLocked(table, l.Addr()); t != "" {
			why = append(why, bgpTakenWhy(t, l.Addr()))
		}
	}
	return why
}

// bgpListeningLocked says whether every table with neighbors under eff has a
// speaker, and each listens where it should. Caller holds e.mu.
func (e *Engine) bgpListeningLocked(eff *config.Config) bool {
	for t, inst := range bgpPlan(e.bgpEffLocked(eff)) {
		if m := e.bgpMgrs[t]; m == nil || !m.ListensInSync(e.bgpListensLocked(t, inst)) {
			return false
		}
	}
	return true
}

// startInstanceLocked starts one table's speaker and seeds its redistribution.
// What kept it from starting is remembered for the views of its neighbors
// (bgpNotUp), without the words the commit's warning puts before it.
func (e *Engine) startInstanceLocked(table string, inst bgpInstance, full *config.Config) (err error) {
	defer func() {
		delete(e.bgpNotUp, table)
		if err != nil {
			if e.bgpNotUp == nil {
				e.bgpNotUp = map[string]string{}
			}
			e.bgpNotUp[table] = strings.TrimPrefix(err.Error(), "bgp table "+table+": the speaker did not start: ")
		}
	}()
	listens := e.bgpListensLocked(table, inst)
	if len(listens) == 0 {
		// Never started without one: GoBGP takes an empty list for every
		// address of the router. Either the router has none of those that are
		// planned, or none is: every neighbor is multihop with no
		// local-address.
		missing := make([]string, len(inst.listenNets))
		for i, l := range inst.listenNets {
			missing[i] = l.Addr().String()
		}
		why := "no neighbor gives it an address to listen on"
		if taken := e.bgpTakenListensLocked(table, inst); len(taken) > 0 {
			why = strings.Join(taken, "; ")
		} else if len(missing) > 0 {
			why = "source address not available: " + strings.Join(missing, ", ")
		}
		if e.bgpLog != nil {
			e.bgpLog.Warn("bgp: start", "table", table, "err", why)
		}
		return fmt.Errorf("bgp table %s: the speaker did not start: %s", table, why)
	}
	bgp.SetUnknownPeer(e.bgpUnknownPeer)
	m, err := bgp.Start(inst.cfg, listens, e.host, e.bgpLog, e.bgpOnBest(table, e.bgpEpoch[table]),
		append([]bgp.StartOption{bgp.WithHeld(e.bgpHeldLocked(table)), bgp.WithSources(e.bgpSourcesLocked(table)),
			bgp.WithEstablished(e.bgpNoteWorked(table)), bgp.WithLost(e.bgpLost)}, e.bgpStartOpts...)...)
	if err != nil {
		if e.bgpLog != nil {
			e.bgpLog.Warn("bgp: start", "table", table, "err", err)
		}
		return fmt.Errorf("bgp table %s: the speaker did not start: %w", table, err)
	}
	e.bgpMgrs[table] = m
	// Its eligibility targets, from the moment it starts. The first paths
	// arrive within milliseconds of a session coming up, and a table built
	// without the targets says no member has a path to anything — which,
	// because the gate is never bypassed, means every bound member is
	// ineligible and the whole group falls back. Setting this only on the
	// commit path left a router that BOOTED with a policy in exactly that
	// state until someone happened to commit something.
	if run := e.run.Load(); run != nil {
		for _, t := range run.ForwardingEligTargets() {
			if t.Table == table {
				m.SetEligTargets(t.Bits)
			}
		}
	}
	_ = e.originateLocked(full, table, m, inst.listenNets)
	if e.bgpLog != nil {
		e.bgpLog.Info("bgp up", "table", table, "local-as", inst.cfg.LocalAS,
			"router-id", inst.cfg.RouterID, "neighbors", len(inst.cfg.Neighbors))
	}
	return nil
}

// bgpStopSpeakerLocked stops one table's speaker and retires its generation, so a
// push that speaker had already queued cannot land after this returns. Every stop
// goes through here for that reason. What the speaker was last handed goes
// with it (e.originated): a speaker started again has nothing yet. The caller
// holds e.mu.
func (e *Engine) bgpStopSpeakerLocked(table string) {
	if m := e.bgpMgrs[table]; m != nil {
		m.Stop()
		delete(e.bgpMgrs, table)
	}
	delete(e.originated, tableKey(table))
	delete(e.originTried, tableKey(table))
	e.originFreshLocked(tableKey(table))
	// Initialised here and not only where the speakers are, because this is
	// reached on shutdown and from the lease loop for engines that never applied
	// a BGP config at all -- and a nil map write is a panic on a goroutine that
	// takes the whole daemon down with it.
	if e.bgpEpoch == nil {
		e.bgpEpoch = map[string]uint64{}
	}
	e.bgpEpoch[table]++
}

// stopAllBGPLocked stops every speaker and unregisters the shared sources (which
// flushes all learned routes from the RIB). The caller holds e.mu.
func (e *Engine) stopAllBGPLocked() {
	if len(e.bgpMgrs) == 0 {
		return
	}
	for t := range e.bgpMgrs {
		e.bgpStopSpeakerLocked(t)
	}
	_ = e.unregisterEphemeralLocked(ebgpSource)
	_ = e.unregisterEphemeralLocked(ibgpSource)
}

// clearBGPTableLocked withdraws one table's learned routes from both shared sources
// (used when a table's speaker stops but BGP stays up elsewhere, so the sources
// cannot be flushed wholesale). The caller holds e.mu.
func (e *Engine) clearBGPTableLocked(table string) {
	var ops []rib.Op
	for _, src := range []string{ebgpSource, ibgpSource} {
		o, _ := e.rib.SyncSourceTable(src, table, nil)
		ops = append(ops, o...)
	}
	if r := e.run.Load(); r != nil {
		r.ApplyRoutes(ops)
	}
	e.requestOriginCheck() // a static route the learned routes shadowed may win now
}

// redistributeRoutes computes the routes a table's speaker originates into BGP,
// per `redistribute static|connected`, dual-stack. Static = that table's configured
// routes with a next-hop, and its discard routes; connected = that table's
// interface/VLAN subnets, and held, the subnets this router has for now because
// a following virtual router of that table is Active (Engine.vrrpSubnets). A
// prefix whose family has no listen in this table is skipped.
//
// Discard routes count because a null-routed aggregate is how an ISP
// originates its address space (Junos `route ... discard` exported as static,
// IOS `ip route ... Null0` plus `network`): the more-specifics inside it
// forward, and the aggregate is what the world is told. Leaving them out made
// that pattern announce nothing. Routes that continue in another table or
// enter a tunnel are not originated.
//
// The next-hop is deliberately left UNSPECIFIED. The speaker fills in each
// session's own local address, which is the only correct answer when one table
// peers with the same router over more than one link: pinning the table's first
// listen address advertised, over the backup session, a next-hop reachable only
// across the primary link, so the "standby" path pointed at the link that had
// just failed.
//
// A static route with bfd is announced while it has a usable next-hop
// (usable, Engine.bfdUsable; nil: every one is), as it is installed
// (staticEntry): announced with none, it would draw traffic this router
// drops. bfdSyncLocked announces again when that changes.
//
// What the configuration allows is announced only while the RIB has it
// (origin.go): a static route, discard included, while it wins its prefix
// (static, Engine.staticActiveLocked), and a connected network, held ones
// included, while an interface routing may use owns it (connected,
// Engine.connectedOwnedLocked). nil: the configuration alone. Neither adds
// a prefix the configuration does not name: a leased subnet is not
// announced.
func redistributeRoutes(full *config.Config, table string, listenNets, held []netip.Prefix,
	usable func(table string, nh netip.Addr) bool,
	static, connected func(table string, pfx netip.Prefix) bool) []bgp.Route {
	bg := full.Routing.BGP
	if bg == nil || len(bg.Redistribute) == 0 {
		return nil
	}
	var v4, v6 netip.Addr
	for _, l := range listenNets {
		if l.Addr().Is4() {
			if !v4.IsValid() {
				v4 = l.Addr()
			}
		} else if !v6.IsValid() {
			v6 = l.Addr()
		}
	}
	// A neighbor can exchange the family its session is not of.
	for ip, n := range bg.Expanded().Neighbors {
		if tableKey(n.Table) == table {
			f4, f6 := n.Families(ip)
			if f4 && !v4.IsValid() {
				v4 = netip.IPv4Unspecified()
			}
			if f6 && !v6.IsValid() {
				v6 = netip.IPv6Unspecified()
			}
		}
	}
	kinds := map[string]bool{}
	for _, k := range bg.Redistribute {
		kinds[k] = true
	}
	// Sized for the table's routes: the origin check computes this on every
	// change of the RIB, and growing them was most of its cost.
	n := len(held)
	if t := full.Routing.Tables[table]; t != nil && kinds["static"] {
		n += len(t.Routes)
	}
	seen := make(map[netip.Prefix]bool, n)
	out := make([]bgp.Route, 0, n)
	add := func(p netip.Prefix) {
		p = p.Masked()
		if seen[p] {
			return
		}
		if p.Addr().IsLinkLocalUnicast() {
			// fe80::/10 and 169.254.0.0/16 are scoped to a link: never
			// advertised. 169.254.0.0/16 on an interface is a subnet like
			// any other inside the router (a connected route, next hops in
			// it resolve), and a route through it is advertised; the
			// subnet itself means nothing beyond its link and every peer
			// filters it.
			return
		}
		listen, unspec := v4, netip.IPv4Unspecified()
		if p.Addr().Is6() {
			listen, unspec = v6, netip.IPv6Unspecified()
		}
		if !listen.IsValid() {
			// The listen address is no longer the next-hop, but it still
			// answers a question worth asking: whether this table peers in
			// this family at all. Nothing to advertise it over, nothing to
			// advertise.
			return
		}
		seen[p] = true
		out = append(out, bgp.Route{Prefix: p, NextHop: unspec})
	}
	if kinds["static"] {
		if t := full.Routing.Tables[table]; t != nil {
			away := vrrpAway(full, table, held)
			for pfx, rt := range t.Routes {
				if rt.NextHop.IsValid() || len(rt.NextHops) > 0 || rt.Discard {
					if !rt.Discard && away(rt) {
						continue
					}
					if rt.BFD != nil && usable != nil {
						if _, ok := bfdFilter(table, rt, usable); !ok {
							continue
						}
					}
					// Only while it wins its prefix (origin.go).
					if static != nil && !static(table, pfx) {
						continue
					}
					add(pfx)
				}
			}
		}
	}
	if kinds["connected"] {
		// Only while an interface that is up owns it (origin.go).
		addOwned := func(p netip.Prefix) {
			if connected == nil || connected(table, p) {
				add(p)
			}
		}
		for _, ifc := range full.Interfaces {
			if tableKey(ifc.Table) == table {
				for _, a := range ifc.Addrs {
					addOwned(a)
				}
			}
			for _, sub := range ifc.VLANs {
				if tableKey(sub.Table) == table {
					for _, a := range sub.Addrs {
						addOwned(a)
					}
				}
			}
		}
		for _, p := range held {
			addOwned(p)
		}
	}
	return out
}

// vrrpAway reports, for a static route of table, whether every next hop it
// has lies in a subnet that a following virtual router brings and this router
// does not hold now (held, Engine.vrrpSubnets): the route of a Backup, which
// has no way to that next hop. Announced, it would draw the traffic to the
// router that cannot forward it. The Active Router announces it, and the two
// change places when the virtual router does (requestOriginCheck).
func vrrpAway(full *config.Config, table string, held []netip.Prefix) func(config.Route) bool {
	var brought []netip.Prefix
	groups := func(tbl string, vr map[uint8]*config.VRRPGroup) {
		if tableKey(tbl) != table {
			return
		}
		for _, g := range vr {
			if g.Follow == nil {
				continue
			}
			for _, a := range g.Addrs {
				if p, ok := g.Prefix(a); ok && p.Bits() < a.BitLen() && !slices.Contains(held, p.Masked()) {
					brought = append(brought, p.Masked())
				}
			}
		}
	}
	for _, ifc := range full.Interfaces {
		if ifc.Inactive {
			continue
		}
		groups(ifc.Table, ifc.VRRP)
		for _, sub := range ifc.VLANs {
			if !sub.Inactive {
				groups(sub.Table, sub.VRRP)
			}
		}
	}
	in := func(nh netip.Addr) bool {
		for _, p := range brought {
			if p.Contains(nh) {
				return true
			}
		}
		return false
	}
	return func(rt config.Route) bool {
		if len(brought) == 0 {
			return false
		}
		n := 0
		if rt.NextHop.IsValid() {
			if !in(rt.NextHop) {
				return false
			}
			n++
		}
		for _, nh := range rt.NextHops {
			if !in(nh) {
				return false
			}
			n++
		}
		return n > 0
	}
}

// bgpOnBest is one table's best-path callback: it maps that table's learned routes
// into ITS table of the RIB declaratively (table-scoped, so it never disturbs other
// tables' entries in the shared sources). Runs on the speaker's watch goroutine, so
// EphemeralApplyTable correctly blocks (not deadlocks) on e.mu during a commit.
//
// epoch is the generation of the speaker this callback belongs to. Blocking on
// e.mu means the commit it waits behind may be the one that STOPPED that speaker
// and cleared its table -- and then this push would write a dead speaker's routes
// back in, with no speaker left to ever withdraw them again. The write is
// therefore conditional on the epoch still being current, checked under the same
// lock that the stop takes (bgpStopSpeakerLocked).
func (e *Engine) bgpOnBest(table string, epoch uint64) func([]bgp.Route) {
	current := func() bool { return e.bgpEpoch[table] == epoch }
	return func(routes []bgp.Route) {
		// Split by peer type: eBGP and iBGP land in separate sources so they carry
		// distance 20 vs 200. With multipath off a prefix carries one best path;
		// with it on, every equal-best path rides along as a multipath route.
		nIBGP := 0
		for i := range routes {
			if routes[i].IsIBGP {
				nIBGP++
			}
		}
		ebgp := make([]EphemeralRoute, 0, len(routes)-nIBGP)
		ibgp := make([]EphemeralRoute, 0, nIBGP)
		for _, r := range routes {
			er := EphemeralRoute{Prefix: r.Prefix, NextHop: r.NextHop}
			if len(r.NextHops) > 1 {
				er.NextHops = r.NextHops
			}
			if r.IsIBGP {
				ibgp = append(ibgp, er)
			} else {
				ebgp = append(ebgp, er)
			}
		}
		// Both halves under one hold of e.mu: a push is one change of the
		// RIB. Between them a prefix moving from eBGP to iBGP had neither,
		// and an origin check that got the lock there originated the static
		// route standing behind them, to withdraw it again at once.
		if !e.applyBGPHalves(table, ebgp, ibgp, current) {
			return // this speaker was stopped while we waited; its table is not ours
		}
		e.pushEligibility(table, routes)
		e.requestOriginCheck() // after both halves: a static route may have won or lost
	}
}

// applyBGPHalves writes one push of table's speaker into the eBGP and iBGP
// sources, both under one hold of e.mu, while current says the speaker is
// still the table's. false: it is not (errStaleWriter), and nothing was
// written.
func (e *Engine) applyBGPHalves(table string, ebgp, ibgp []EphemeralRoute, current func() bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range []struct {
		name   string
		routes []EphemeralRoute
	}{{ebgpSource, ebgp}, {ibgpSource, ibgp}} {
		err := e.ephemeralApplyTableGuardedLocked(s.name, table, s.routes, current)
		if errors.Is(err, errStaleWriter) {
			return false
		}
		if err != nil && e.bgpLog != nil {
			e.bgpLog.Warn("bgp: could not install learned routes into the RIB",
				"table", table, "source", s.name, "routes", len(s.routes), "err", err)
		}
	}
	return true
}

// pushEligibility compiles this table's per-destination forwarding eligibility
// from the same route set the RIB just took, and installs it on the workers
// (docs/DESIGN-IBF.md, F2).
//
// It rides the best-path push rather than watching separately because the mask
// is already computed there, over every ACCEPTED path and not merely the ones
// that won selection. A prefix carrying mask 0 is offered too: "no bound target
// has a path here" is an answer, and leaving it out would let a covering prefix
// speak for it.
func (e *Engine) pushEligibility(table string, routes []bgp.Route) {
	run := e.run.Load()
	if run == nil {
		return
	}
	// Only tables with an opted-in group have targets, and without targets the
	// mask is 0 everywhere and there is nothing to say.
	bound := false
	for _, t := range run.ForwardingEligTargets() {
		if t.Table == table && len(t.Bits) > 0 {
			bound = true
			break
		}
	}
	if !bound {
		return
	}
	b := dataplane.NewEligBuilder(len(routes))
	for _, r := range routes {
		if tableKey(r.Table) != table {
			// One manager serves one table, but collectDest emits a route per
			// (destination, table) -- and a path from a peer this manager has
			// no table for lands under "". Letting those through would file one
			// table's prefixes in another's trie, and -- since the counting
			// sort is stable -- let a mask of 0 win outright over the real one,
			// silently making a member ineligible.
			//
			// tableKey on BOTH sides: the callback is registered with the
			// normalised name ("main") while a Route carries the raw config
			// value (""), so comparing them directly discards every route in
			// the default table.
			continue
		}
		b.Add(r.Prefix, r.EligMask)
	}
	// PENDING until this speaker has actually delivered something.
	//
	// The push that runs at commit time carries ZERO routes, because no session
	// has come up yet. Labelling that FRESH tells an operator that an empty
	// view is current -- so `show forwarding` reports every member as covering
	// nothing and `explain` says "no accepted BGP path to this destination",
	// which reads as a wrong `bgp-neighbor` rather than as a router that has
	// not finished booting. PENDING is the state that says "nothing has been
	// learned for this table yet", and it is what the fallback documentation,
	// the CLI's NO DATA YET branch and the eligibility metric all describe.
	//
	// The latch is deliberately NOT read from e.mu: this runs on the speaker's
	// watch goroutine, which a commit can drive synchronously through
	// Resync/pushBest while already holding that lock.
	state := dataplane.EligPending
	if len(routes) > 0 {
		e.eligPrimed.Store(table, struct{}{})
	}
	if _, primed := e.eligPrimed.Load(table); primed {
		state = dataplane.EligFresh
	}
	run.SetForwardingEligibility(table, b.Build(), state)
}

// reconcileBGPLocked brings the set of speakers in line with the just-committed
// config, comparing against old. The caller holds e.mu. Non-fatal.
//
// If the commit introduces a bgp block and the host stack is not up yet, the stack
// is auto-enabled here (the sessions bind the router's own IP, which only the host
// stack terminates) -- so adding BGP via `config load`+commit or `set` just works,
// no flag and no restart. Suppressed only by --no-host-stack (hostStackAllowed).
func (e *Engine) reconcileBGPLocked(old, new *config.Config) []string {
	if new.Routing.BGP != nil && e.host == nil && e.hostStackAllowed {
		if err := e.enableHostStackLocked(e.hostStackMTU, e.bgpLog, false); err != nil {
			if e.bgpLog != nil {
				e.bgpLog.Warn("bgp: auto-enable host stack", "err", err)
			}
		} else if e.bgpLog != nil {
			e.bgpLog.Info("host stack auto-enabled (a bgp block was committed)")
		}
	}
	if e.host == nil {
		return e.applyBGPLocked(old, new)
	}
	// The addresses first and last (hostaddrs.go), whether or not the bgp
	// block changed: an interface added or renumbered is reason enough.
	missing, _ := e.markHostAddressesLocked(new)
	problems := e.addHostAddressesLocked(missing)
	problems = append(problems, e.applyBGPLocked(old, new)...)
	return append(problems, e.removeHostAddressesLocked()...)
}

// buildPeerTableLocked publishes the peer-IP -> routing-table map the host-stack
// egress consults to resolve a BGP session in the right VRF. Covers ALL peers across
// all tables. "" = main. The caller holds e.mu.
func (e *Engine) buildPeerTableLocked(cfg *config.BGPConfig) {
	m := map[netip.Addr]string{}
	if cfg != nil {
		for ip, n := range cfg.Neighbors {
			m[ip] = n.Table
		}
	}
	e.peerTable.Store(&m)
	e.bgpSecureLocked(cfg)
}

// BGPListens returns the addresses the speakers listen on, which are the ones
// their sessions are sourced from, for `show bgp`.
func (e *Engine) BGPListens() []netip.Addr {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []netip.Addr
	for _, m := range e.bgpMgrs {
		for _, l := range m.Listens() {
			out = append(out, l.Addr())
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// BGPServers is what a table's speaker talks to besides its peers.
type BGPServers struct {
	Caches   []bgp.CacheState
	Stations []bgp.StationState
}

// BGPServers lists each speaker's RPKI caches and BMP stations, for `show bgp`.
func (e *Engine) BGPServers() map[string]BGPServers {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]BGPServers{}
	for t, m := range e.bgpMgrs {
		out[t] = BGPServers{Caches: m.Caches(), Stations: m.Stations()}
	}
	return out
}

// BGPEnabled reports whether any BGP speaker is running, or should be: a
// neighbor is configured (for show bgp / metrics).
func (e *Engine) BGPEnabled() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.bgpMgrs) > 0 || len(e.bgpWaitingLocked()) > 0
}

// bgpWaitingLocked is the configured neighbors whose table has no speaker, as
// the views list them: IDLE, and held for want of their source, or not started
// for what kept the speaker from starting. Caller holds e.mu.
func (e *Engine) bgpWaitingLocked() (out []bgp.NeighborState) {
	bg := e.bgpEffLocked(e.active.Load().Effective).Routing.BGP.Expanded()
	if bg == nil {
		return nil
	}
	for ip, n := range bg.Neighbors {
		t := tableKey(n.Table)
		if e.bgpMgrs[t] != nil {
			continue
		}
		ns := bgp.NeighborState{Address: ip.String(), PeerAS: n.PeerAS, SessionState: "IDLE",
			Table: n.Table, Import: n.Import, Export: n.Export}
		if h := e.bgpHolds[peerKey{Table: t, Peer: ip}]; h != nil && h.held {
			ns.Held, ns.HeldSince, ns.HeldIfs = h.why, h.since, e.bgpHeldIfsLocked(peerKey{Table: t, Peer: ip})
		} else if ns.NotStarted = e.bgpNotUp[t]; ns.NotStarted == "" {
			ns.NotStarted = "no BGP speaker runs in table " + t
		}
		out = append(out, ns)
	}
	return out
}

// speakerForPeerLocked resolves a neighbor address to the speaker that owns it.
// The caller holds e.mu.
func (e *Engine) speakerForPeerLocked(peer string) (*bgp.Manager, netip.Addr, error) {
	ip, err := netip.ParseAddr(peer)
	if err != nil {
		return nil, netip.Addr{}, fmt.Errorf("bad neighbor address %q", peer)
	}
	pt := e.peerTable.Load()
	if pt == nil || len(*pt) == 0 {
		return nil, ip, fmt.Errorf("bgp not configured")
	}
	tbl, ok := (*pt)[ip]
	if !ok {
		return nil, ip, fmt.Errorf("no bgp neighbor %s", peer)
	}
	m := e.bgpMgrs[tableKey(tbl)]
	if m == nil {
		for _, n := range e.bgpWaitingLocked() {
			if n.Address == ip.String() {
				return nil, ip, waitingError(n)
			}
		}
		return nil, ip, fmt.Errorf("no bgp speaker for neighbor %s", peer)
	}
	return m, ip, nil
}

// waitingError is what is said of a neighbor whose table has no speaker.
type waitingError bgp.NeighborState

func (w waitingError) Error() string {
	why := w.NotStarted
	if w.Held != "" {
		why = "held, " + w.Held
	}
	return fmt.Sprintf("bgp neighbor %s has no session yet: %s", w.Address, why)
}

// BGPPeerRoutes returns a peer's received (advertised=false) or advertised
// (advertised=true) routes, from that peer's table's speaker.
func (e *Engine) BGPPeerRoutes(peer string, advertised bool) ([]bgp.AdjRoute, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, _, err := e.speakerForPeerLocked(peer)
	if err != nil {
		return nil, err
	}
	return m.AdjRIB(peer, advertised), nil
}

// BGPPeerFilters returns the filter chain the speaker is ACTUALLY running for a
// peer, in both directions, read back out of gobgp. What `show config` shows is
// what was asked for; this is what is enforcing.
func (e *Engine) BGPPeerFilters(peer string) ([]bgp.InstalledPolicy, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, ip, err := e.speakerForPeerLocked(peer)
	if err != nil {
		return nil, err
	}
	return m.InstalledPolicies(ip)
}

// ClearBGPPeer resets a neighbor's session: an established one is torn down and
// reconnects, one that is still connecting starts over, and one that is shut
// down (its prefix limit) is let back in. soft re-runs policy on what was
// already exchanged instead, and leaves the session up. note says what was
// asked for; the clear does not wait for the session.
//
// A neighbor held out of its speaker (bgphold.go) is not started by it: note
// says so, and why.
//
// It is about this one neighbor, and does not change the address its session
// is sourced from: a session that is down is tried from each it can use in
// turn, cleared or not (bgpSourceAfterLocked).
//
// A clear that could not add the neighbor it was asked for says that the add
// is tried again, when it is: the hold's retry is set for it here. What
// another neighbor is owed is not this clear's, and has its own retry.
func (e *Engine) ClearBGPPeer(peer string, soft bool) (note string, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	m, ip, err := e.speakerForPeerLocked(peer)
	if w := (waitingError{}); errors.As(err, &w) && w.Held != "" && !soft {
		return bgp.HeldNote(w.Held), nil // as for one that is held in a speaker that runs
	}
	if err != nil {
		return "", err
	}
	note, err = m.ClearPeer(ip, soft)
	if owed, retried := m.AddOwed(ip); err != nil && owed && !soft {
		// The add of the cleared neighbor is what was refused: the hold's
		// retry is set here and asks again, as after any refusal.
		e.bgpHoldRetryLocked(fmt.Sprintf("after a clear of %s: %v", ip, err))
		if retried {
			return "", fmt.Errorf("%w; the add is tried again", err)
		}
	}
	if err != nil {
		return "", err
	}
	e.bgpTurnArmLocked() // one that was shut down for its prefix limit takes turns again
	k := peerKey{Table: tableKey((*e.peerTable.Load())[ip]), Peer: ip}
	if h, next := e.bgpHolds[k], e.bgpNextLocked(k); h != nil && h.held && next.IsValid() {
		note += fmt.Sprintf("; after about a minute it is tried from %s", next)
	}
	return note, nil
}

// BGPSessions is every peer's address and session state, without route
// counts. It never walks a RIB, so a caller on a timer can afford it at any
// table size (BGPNeighbors walks the RIB, under e.mu).
func (e *Engine) BGPSessions() []bgp.Session {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []bgp.Session
	for _, m := range e.bgpMgrs {
		out = append(out, m.Sessions()...)
	}
	for _, n := range e.bgpWaitingLocked() {
		out = append(out, bgp.Session{Address: n.Address, State: n.SessionState, Down: n.HeldSince})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

// BGPNeighbors aggregates per-neighbor session state across every table's speaker,
// sorted by address for stable output (for show bgp / metrics).
func (e *Engine) BGPNeighbors() []bgp.NeighborState {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []bgp.NeighborState
	for t, m := range e.bgpMgrs {
		for _, n := range m.Neighbors() {
			if n.Held != "" {
				if peer, err := netip.ParseAddr(n.Address); err == nil {
					n.HeldIfs = e.bgpHeldIfsLocked(peerKey{Table: t, Peer: peer})
				}
			}
			out = append(out, n)
		}
	}
	out = append(out, e.bgpWaitingLocked()...)
	for i := range out {
		peer, err := netip.ParseAddr(out[i].Address)
		if err != nil {
			continue
		}
		k := peerKey{Table: tableKey(out[i].Table), Peer: peer}
		out[i].Source, out[i].PlannedSource, out[i].LastSource = e.bgpSrcs[k], e.bgpPlanned[k], e.bgpWorkedFrom(k)
		if out[i].SessionState != "ESTABLISHED" && out[i].ShutdownReason == "" {
			out[i].NextSource = e.bgpNextLocked(k)
		}
		if m := e.bgpMgrs[k.Table]; m != nil && !out[i].Source.IsValid() {
			out[i].Source, _ = m.AddedSource(peer) // multihop: the speaker's own choice (listenFor)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}
