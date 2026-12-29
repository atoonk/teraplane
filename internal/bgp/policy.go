package bgp

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	api "github.com/osrg/gobgp/v3/api"

	"github.com/atoonk/teraplane/internal/config"
)

// Filter policy: turning the config's named filters into what the speaker
// enforces, and reporting what it is actually enforcing.
//
// Filters are DEFAULT-DENY and they are a safety boundary, so everything here is
// built around never being accidentally permissive: policies are built as
// numbered GENERATIONS alongside the running one and swapped in atomically, a
// failure keeps the last good generation rather than falling back to accept-all,
// and what is installed can be read back out of the speaker rather than trusted
// from the config. See docs-site/configuration/bgp.mdx.

// Policy health states, reported by PolicyHealth and surfaced in `show bgp`.
// A filter that is not enforcing what the config says is the one BGP fault an
// operator must never have to infer from missing routes.
// PolicyState is what a speaker's filtering is doing. A named type rather than
// bare strings because the same vocabulary is spoken in three places -- here, the
// api package, and the CLI that renders it -- and a rename that silently missed
// one of them would take out the line that tells an operator the router is
// running unfiltered.
type PolicyState string

// PolicyHealth is what the speaker's filtering is actually doing, as opposed to
// what the configuration says it should be doing.
type PolicyHealth struct {
	State PolicyState `json:"state"`
	Err   string      `json:"error,omitempty"`
	When  time.Time   `json:"when,omitzero"`
}

// PolicyHealth reports the filtering state of this speaker.
func (m *Manager) PolicyHealth() PolicyHealth {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.policyHealth
}

// setPolicyHealth records what the filtering is doing now. Called from
// Start/Reconcile, which the engine commit lock serializes.
//
// PolicyUnfiltered LATCHES. Every other state describes the present, but "this
// speaker ran without filters" is a fact about the past that a later success
// does not undo: routes were accepted and advertised while nothing was
// filtering, and an operator needs to know that happened even once. It clears
// only when the speaker is rebuilt.
func (m *Manager) setPolicyHealth(state PolicyState, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if state == PolicyUnfiltered {
		m.policyUnfiltered = true
	}
	if m.policyUnfiltered && state == PolicyEnforced {
		state = PolicyWasUnfiltered
	}
	m.policyHealth = PolicyHealth{State: state, When: time.Now()}
	if err != nil {
		m.policyHealth.Err = err.Error()
	}
}

func policyName(base string, gen uint64) string { return fmt.Sprintf("%s-g%d", base, gen) }

// generation is one complete, self-consistent set of filter objects in gobgp:
// both directions' policies and every defined set they reference, all named for
// this generation alone.
type generation struct {
	gen uint64
	// The policies this generation installed, "" when it has none (a config
	// with no neighbors). Remembered rather than recomputed: the generation
	// built these names, so it should not have to derive them again to find out
	// what it did.
	importPol, exportPol string
	sets                 []*api.DefinedSet // every set the policies reference
	// covered maps each peer this generation carries statements for to the
	// fragment its object names are built from. The fragment is the peer's
	// INDEX, not its address: addresses are not injective through a gobgp object
	// name -- "::ffff:1.2.3.4" and "::ffff:1:2:3:4" both sanitize to
	// "__ffff_1_2_3_4" -- and a collision there would have one peer's
	// neighbor-set REPLACE another's, leaving the loser matching no statement at
	// all and falling through to the global accept. Unique by construction
	// instead of unique by luck.
	covered map[netip.Addr]string
}

// syncPolicies brings the running filters in line with cfg WITHOUT ever passing
// through a state that accepts more than either the old or the new filter does.
//
// The old shape was tear-down-then-rebuild: reset both directions to accept-all,
// delete everything, install the new policy. Each of those is a separate gobgp
// management call, and gobgp services peer UPDATEs between calls on the same
// goroutine -- so for the length of a rebuild (dozens of calls, more with many
// neighbors) the router accepted and ADVERTISED everything. On the export side
// that is a route leak with nothing to withdraw it afterwards, triggered by any
// commit that touched a filter or a neighbor.
//
// So: build the next generation alongside the running one, swap each direction's
// assignment to it in a single call (SetPolicyAssignment validates the whole
// policy list before mutating anything, so the swap either happens or does not),
// and only then retire the old generation. At every instant each direction is
// enforcing one complete filter -- the old one or the new one.
//
// old is the previously-committed config (nil at Start) and is used only to
// decide which peers need a soft reset.
func (m *Manager) syncPolicies(old, cfg *config.BGPConfig) error {
	m.polGen++
	next, err := m.buildGeneration(cfg, m.polGen)
	if err == nil {
		err = policyBuildFault()
	}
	if err != nil {
		// Nothing was assigned, so nothing changed: the previously committed
		// filters are still enforcing. That is the best available outcome --
		// a stale but complete default-deny filter -- and the operator is told.
		m.retireGeneration(next) // the half-built one; inert either way
		if m.assigned != nil {
			m.setPolicyHealth(PolicyStale, err)
			return fmt.Errorf("the new filters could not be built, so the speaker is "+
				"still enforcing the previously committed ones: %w", err)
		}
		// Boot, with no previous generation to fall back on. Deny outright:
		// the alternative is gobgp's default of accepting everything.
		derr := m.denyBothDirections()
		state := PolicyDenyAll
		if derr != nil {
			state = PolicyUnfiltered
		}
		m.setPolicyHealth(state, errors.Join(err, derr))
		return errors.Join(err, derr)
	}

	if err := m.swapGeneration(next); err != nil {
		// swapGeneration rolls back, so both directions are back on whatever was
		// enforcing before and next is referenced by nothing.
		if m.assigned != nil {
			m.retireGeneration(next)
			m.setPolicyHealth(PolicyStale, err)
			return err
		}
		// Nothing was enforcing to roll back TO -- boot, or a speaker whose
		// first generation never landed. Deny FIRST and clean up afterwards:
		// retirement is O(neighbors x rules) separate round trips, and every one
		// of them hands the gobgp goroutine back to UPDATE processing.
		derr := m.denyBothDirections()
		state := PolicyDenyAll
		if derr != nil {
			state = PolicyUnfiltered
		}
		joined := errors.Join(err, derr)
		m.setPolicyHealth(state, joined)
		m.retireGeneration(next)
		return joined
	}
	if m.assigned != nil {
		m.retireGeneration(m.assigned)
	}
	m.assigned = next
	m.retryRetired()
	m.setPolicyHealth(PolicyEnforced, nil)

	// A policy change does not re-evaluate routes already in the RIB; a soft
	// reset re-runs import (and re-advertises for export) on each established
	// session so a tightened/relaxed filter takes effect on existing routes.
	//
	// Scoped to the peers whose own chain actually changed. A blanket reset made
	// every commit re-run every peer's whole table, and once export withdrawals
	// ride the reset (see softResetOutWithdrawsFiltered) that is real traffic on
	// the wire for peers nothing changed for. Best-effort: a not-yet-established
	// peer just errors and is skipped.
	for ip := range cfg.Neighbors {
		in, out := chainChanged(old, cfg, ip)
		dir := api.ResetPeerRequest_BOTH
		switch {
		case in && out:
		case in:
			dir = api.ResetPeerRequest_IN
		case out:
			dir = api.ResetPeerRequest_OUT
		default:
			continue
		}
		_ = m.s.ResetPeer(m.ctx, &api.ResetPeerRequest{
			Address: ip.String(), Soft: true, Direction: dir})
	}
	return nil
}

// chainChanged reports whether a peer's effective import/export rule chain
// differs between two configs. old == nil (Start) means everything is new, but
// there are no sessions yet, so nothing needs resetting.
func chainChanged(old, cfg *config.BGPConfig, ip netip.Addr) (in, out bool) {
	if old == nil {
		return false, false
	}
	oldN, newN := old.Neighbors[ip], cfg.Neighbors[ip]
	if oldN == nil || newN == nil {
		return true, true // added (or re-added): treat as changed
	}
	in = !slices.Equal(filterRules(old, oldN.Import), filterRules(cfg, newN.Import))
	out = !slices.Equal(filterRules(old, oldN.Export), filterRules(cfg, newN.Export)) ||
		oldN.OtherNextHop != newN.OtherNextHop
	return in, out
}

// buildGeneration installs generation gen's objects WITHOUT assigning them: the
// running generation keeps enforcing throughout. A partial build is returned
// alongside the error so the caller can retire what did get created.
func (m *Manager) buildGeneration(cfg *config.BGPConfig, gen uint64) (*generation, error) {
	g := &generation{gen: gen, covered: map[netip.Addr]string{}}
	// One neighbor-set per peer, shared by both directions.
	ns := map[netip.Addr]string{}
	for i, ip := range sortedNeighborIPs(cfg.Neighbors) {
		g.covered[ip] = fmt.Sprintf("n%d", i)
		name := fmt.Sprintf("ns-g%d-%s", gen, g.covered[ip])
		cidr := "/32"
		if ip.Is6() {
			cidr = "/128"
		}
		set := &api.DefinedSet{DefinedType: api.DefinedType_NEIGHBOR, Name: name,
			List: []string{ip.String() + cidr}}
		if err := m.addSet(set); err != nil {
			return g, fmt.Errorf("neighbor-set for %s: %w", ip, err)
		}
		g.sets = append(g.sets, set)
		ns[ip] = name
	}
	for _, dir := range []api.PolicyDirection{api.PolicyDirection_IMPORT, api.PolicyDirection_EXPORT} {
		name, err := m.buildDirection(g, cfg, dir, ns)
		if err != nil {
			return g, err
		}
		if dir == api.PolicyDirection_EXPORT {
			g.exportPol = name
		} else {
			g.importPol = name
		}
	}
	return g, nil
}

// addSet installs one defined set, replacing any same-named one rather than
// APPENDING to it (gobgp's default). Generation naming means a collision should
// be impossible; replace makes it harmless if it ever happens anyway, since the
// append behaviour would silently widen a filter with a previous generation's
// prefixes.
func (m *Manager) addSet(set *api.DefinedSet) error {
	return m.s.AddDefinedSet(m.ctx, &api.AddDefinedSetRequest{DefinedSet: set, Replace: true})
}

// swapGeneration points both directions at g. Each SetPolicyAssignment is one
// atomic gobgp operation that validates the policy list before mutating
// anything, so a direction is only ever enforcing a complete generation.
//
// The two directions swap in separate calls, so briefly import may be on the new
// generation while export is still on the old. Both are complete filters, which
// is what matters; there is no ordering that avoids this and no state in between
// that accepts more than either filter allows.
func (m *Manager) swapGeneration(g *generation) error {
	var done []api.PolicyDirection
	for _, dir := range []api.PolicyDirection{api.PolicyDirection_IMPORT, api.PolicyDirection_EXPORT} {
		if err := m.assignGeneration(dir, g); err != nil {
			// ROLL BACK what already moved. Leaving import on the new generation
			// and export on the old is not unsafe -- both are complete filters --
			// but it is a state nothing else models: `assigned` can only name one
			// generation, so the covered gate and the retirement bookkeeping
			// would both be describing a speaker that does not exist. Worse, the
			// health would report "still enforcing the previously committed
			// filters" while half of them are the new ones.
			for _, d := range done {
				if rerr := m.assignGeneration(d, m.assigned); rerr != nil {
					// Cannot get back to a coherent state; the caller's fallback
					// (deny both directions) is the only safe answer left.
					return errors.Join(err, rerr)
				}
			}
			return fmt.Errorf("assigning the %s filters failed; the speaker is still "+
				"enforcing the filters it had: %w", dirTag(dir), err)
		}
		done = append(done, dir)
	}
	return nil
}

// assignGeneration points one direction at g, or at no policy at all when g is
// nil (nothing has ever been assigned) or carries no policy for that direction
// (a config with no neighbors).
func (m *Manager) assignGeneration(dir api.PolicyDirection, g *generation) error {
	// The GLOBAL default is ACCEPT in the normal case: peer routes are caught by
	// the per-neighbor trailing deny, and locally-originated paths (which match
	// no neighbor-set at all) must survive.
	//
	// A NIL generation is the exception, and it is not the same thing as "a
	// generation with no neighbors". Nil means there is nothing to enforce and
	// nothing to fall back to -- only the rollback path reaches it, having
	// failed to install a generation with none already assigned. Assigning
	// accept-all there would open the direction outright, and only briefly by
	// luck: the caller's deny is several O(neighbors x rules) cleanup round
	// trips away, and gobgp yields to UPDATE processing between every one.
	def, pols := api.RouteAction_ACCEPT, []*api.Policy(nil)
	if g == nil {
		def = api.RouteAction_REJECT
	} else if name := g.policyFor(dir); name != "" {
		pols = []*api.Policy{{Name: name}}
	}
	return m.s.SetPolicyAssignment(m.ctx, &api.SetPolicyAssignmentRequest{
		Assignment: &api.PolicyAssignment{Name: "global", Direction: dir,
			Policies: pols, DefaultAction: def}})
}

// policyFor returns this generation's policy name for a direction, or "" when it
// has none (a config with no neighbors).
func (g *generation) policyFor(dir api.PolicyDirection) string {
	if dir == api.PolicyDirection_EXPORT {
		return g.exportPol
	}
	return g.importPol
}

// setPolicy records a policy name on a generation record, used when collecting
// the objects a retirement could not delete.
func (g *generation) setPolicy(name string) {
	if g.importPol == "" {
		g.importPol = name
		return
	}
	g.exportPol = name
}

// policies lists the policy names this generation installed, for retirement.
func (g *generation) policies() []string {
	var out []string
	for _, p := range []string{g.importPol, g.exportPol} {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// retireGeneration deletes a generation's objects: policies first (which frees
// their statements), then the sets those statements referenced -- gobgp refuses
// to delete either while it is still in use.
//
// Anything that will not delete is kept for a later retry. It is inert: its
// names belong to a generation that will never be built again, so a leaked
// object cannot affect what is enforcing. That is the whole point of numbering.
func (m *Manager) retireGeneration(g *generation) {
	if g == nil {
		return
	}
	var stuck generation
	stuck.gen = g.gen
	for _, p := range g.policies() {
		if err := m.s.DeletePolicy(m.ctx, &api.DeletePolicyRequest{
			Policy: &api.Policy{Name: p}, All: true}); err != nil {
			stuck.setPolicy(p)
		}
	}
	for _, ds := range g.sets {
		if err := m.s.DeleteDefinedSet(m.ctx, &api.DeleteDefinedSetRequest{
			DefinedSet: ds, All: true}); err != nil {
			stuck.sets = append(stuck.sets, ds)
		}
	}
	if len(stuck.policies()) > 0 || len(stuck.sets) > 0 {
		m.log.Warn("bgp: could not fully retire a filter generation; it is inert and "+
			"will be retried", "generation", g.gen,
			"policies", len(stuck.policies()), "sets", len(stuck.sets))
		m.retired = append(m.retired, &stuck)
	}
}

// retryRetired has another go at generations whose cleanup failed earlier.
func (m *Manager) retryRetired() {
	pending := m.retired
	m.retired = nil
	for _, g := range pending {
		m.retireGeneration(g)
	}
}

// denyBothDirections is the fallback when there is no good generation to run:
// refuse every route in both directions rather than let gobgp's accept-all
// default stand. Used at boot only -- once a generation is enforcing, keeping it
// is strictly better than denying everything.
func (m *Manager) denyBothDirections() error {
	var errs []error
	for _, dir := range []api.PolicyDirection{api.PolicyDirection_IMPORT, api.PolicyDirection_EXPORT} {
		if err := m.s.SetPolicyAssignment(m.ctx, &api.SetPolicyAssignmentRequest{
			Assignment: &api.PolicyAssignment{Name: "global", Direction: dir,
				DefaultAction: api.RouteAction_REJECT}}); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		m.mu.Lock()
		m.policyUnfiltered = true
		m.mu.Unlock()
		m.log.Error("bgp: the filters could not be installed AND the fallback deny " +
			"failed; this speaker is running UNFILTERED")
		return errors.Join(errs...)
	}
	m.log.Error("bgp: the filters could not be installed; both directions are denying " +
		"every route until a commit fixes them")
	return nil
}

// filterRules resolves a neighbor's ordered list of filter names into a single
// rule chain (filters applied in order; first match wins).
func filterRules(cfg *config.BGPConfig, names []string) []config.BGPFilterRule {
	var rules []config.BGPFilterRule
	for _, name := range names {
		if f := cfg.Filters[name]; f != nil {
			rules = append(rules, f.Rules...)
		}
	}
	return rules
}

// buildDirection creates one direction's policy for a generation, WITHOUT
// assigning it. For EVERY neighbor it emits that neighbor's rule statements (in
// order) followed by a trailing reject conditioned on the neighbor-set -- so a
// route from/to a peer that matches none of its rules (or a peer with no filter
// at all) is dropped. This is DEFAULT-DENY: nothing is accepted or advertised
// unless a filter explicitly permits it.
//
// Returns "" (and no error) when there are no neighbors: there is nothing to
// filter, and the direction is assigned an empty policy list.
//
// Any failure aborts the whole generation rather than skipping the offending
// rule. A half-built default-deny is an ACCEPT: the statements carrying the
// denies are exactly the ones that would go missing, and the global default is
// accept-all so that self-originated routes survive. Skipping one rule and
// installing the rest would answer a `deny` with the `permit` behind it.
func (m *Manager) buildDirection(g *generation, cfg *config.BGPConfig,
	dir api.PolicyDirection, ns map[netip.Addr]string) (string, error) {

	gen := g.gen
	base, namesOf := bgpImportPolicy, func(n *config.BGPNeighbor) []string { return n.Import }
	if dir == api.PolicyDirection_EXPORT {
		base, namesOf = bgpExportPolicy, func(n *config.BGPNeighbor) []string { return n.Export }
	}
	var stmts []*api.Statement
	for _, ip := range sortedNeighborIPs(cfg.Neighbors) {
		nsName := ns[ip]
		for i, r := range filterRules(cfg, namesOf(cfg.Neighbors[ip])) {
			id := fmt.Sprintf("g%d-%s-%s-%d", gen, dirTag(dir), g.covered[ip], i)
			conds := &api.Conditions{NeighborSet: &api.MatchSet{Name: nsName, Type: api.MatchSet_ANY}}
			// Match: a prefix set, an AS-path regex set, community sets, and
			// any combination of them (all must hold).
			if r.AsPath != "" {
				asName := "as-" + id
				ds := &api.DefinedSet{DefinedType: api.DefinedType_AS_PATH, Name: asName, List: []string{r.AsPath}}
				if err := m.addSet(ds); err != nil {
					return "", fmt.Errorf("as-path %q for %s: %w", r.AsPath, ip, err)
				}
				g.sets = append(g.sets, ds)
				conds.AsPathSet = &api.MatchSet{Name: asName, Type: api.MatchSet_ANY}
			}
			if r.Community != "" {
				ds := &api.DefinedSet{DefinedType: api.DefinedType_COMMUNITY, Name: "co-" + id,
					List: []string{"^" + config.BGPCommunityValue(r.Community) + "$"}}
				if err := m.addSet(ds); err != nil {
					return "", fmt.Errorf("community %s for %s: %w", r.Community, ip, err)
				}
				g.sets = append(g.sets, ds)
				conds.CommunitySet = &api.MatchSet{Name: ds.Name, Type: api.MatchSet_ANY}
			}
			if r.LargeCommunity != "" {
				ds := &api.DefinedSet{DefinedType: api.DefinedType_LARGE_COMMUNITY, Name: "lc-" + id,
					List: []string{"^" + r.LargeCommunity + "$"}}
				if err := m.addSet(ds); err != nil {
					return "", fmt.Errorf("large-community %s for %s: %w", r.LargeCommunity, ip, err)
				}
				g.sets = append(g.sets, ds)
				conds.LargeCommunitySet = &api.MatchSet{Name: ds.Name, Type: api.MatchSet_ANY}
			}
			conds.RpkiResult = rpkiResult(r.RPKI)
			if r.Prefix.IsValid() {
				psName := "ps-" + id
				lo, hi := r.LenBounds()
				ps := &api.DefinedSet{DefinedType: api.DefinedType_PREFIX, Name: psName,
					Prefixes: []*api.Prefix{{IpPrefix: r.Prefix.String(), MaskLengthMin: uint32(lo), MaskLengthMax: uint32(hi)}}}
				if err := m.addSet(ps); err != nil {
					return "", fmt.Errorf("prefix %s for %s: %w", r.Prefix, ip, err)
				}
				g.sets = append(g.sets, ps)
				conds.PrefixSet = &api.MatchSet{Name: psName, Type: api.MatchSet_ANY}
			}
			// Action: accept/reject, plus optional set actions on permit.
			actions := &api.Actions{RouteAction: api.RouteAction_ACCEPT}
			if r.Action == "deny" {
				actions.RouteAction = api.RouteAction_REJECT
			}
			if r.HasLocalPref {
				actions.LocalPref = &api.LocalPrefAction{Value: r.LocalPref}
			}
			if r.PrependN > 0 {
				actions.AsPrepend = &api.AsPrependAction{Asn: r.PrependAS, Repeat: uint32(r.PrependN)}
			}
			if r.HasMED {
				actions.Med = &api.MedAction{Type: api.MedAction_REPLACE, Value: int64(r.MED)}
			}
			actions.Community = communityAction(r.SetCommunity)
			actions.LargeCommunity = communityAction(r.SetLargeCommunity)
			actions.Nexthop = nextHopAction(r.NextHop)
			st := &api.Statement{Name: "st-" + id, Conditions: conds, Actions: actions}
			if dir == api.PolicyDirection_EXPORT {
				n := cfg.Neighbors[ip]
				if o := otherFamilyStatement(st, r, ip, n, cfg.IsIBGP(n)); o != nil {
					stmts = append(stmts, o)
				}
			}
			stmts = append(stmts, st)
		}

		// Trailing default-deny for this neighbor.
		stmts = append(stmts, &api.Statement{
			Name:       fmt.Sprintf("deny-g%d-%s-%s", gen, dirTag(dir), g.covered[ip]),
			Conditions: &api.Conditions{NeighborSet: &api.MatchSet{Name: nsName, Type: api.MatchSet_ANY}},
			Actions:    &api.Actions{RouteAction: api.RouteAction_REJECT},
		})
	}
	if len(stmts) == 0 {
		return "", nil // no neighbors
	}
	name := policyName(base, gen)
	if err := m.s.AddPolicy(m.ctx, &api.AddPolicyRequest{
		Policy: &api.Policy{Name: name, Statements: stmts}}); err != nil {
		return "", fmt.Errorf("building the %s policy: %w", dirTag(dir), err)
	}
	return name, nil
}

// communityAction is a rule's community edit as the speaker takes it, nil for
// none. The communities to delete are regular expressions to it.
func communityAction(edit string) *api.CommunityAction {
	e, ok := config.ParseBGPCommunityEdit(edit)
	if !ok {
		return nil
	}
	a := &api.CommunityAction{Type: api.CommunityAction_ADD}
	switch e.Op {
	case "set":
		a.Type = api.CommunityAction_REPLACE
	case "delete":
		a.Type = api.CommunityAction_REMOVE
	}
	for _, c := range e.List {
		c = config.BGPCommunityValue(c)
		if e.Op == "delete" {
			c = "^" + c + "$"
		}
		a.Communities = append(a.Communities, c)
	}
	return a
}

// nextHopAction is a rule's next-hop action as the speaker takes it, nil for
// none.
func nextHopAction(nh string) *api.NexthopAction {
	switch nh {
	case "":
		return nil
	case config.BGPNextHopSelf:
		return &api.NexthopAction{Self: true}
	case config.BGPNextHopUnchanged:
		return &api.NexthopAction{Unchanged: true}
	case config.BGPNextHopPeer:
		return &api.NexthopAction{PeerAddress: true}
	}
	return &api.NexthopAction{Address: nh}
}

func dirTag(d api.PolicyDirection) string {
	if d == api.PolicyDirection_EXPORT {
		return "exp"
	}
	return "imp"
}

// InstalledRule is one statement of the policy the speaker is ACTUALLY running,
// read back out of gobgp rather than rendered from the configuration.
//
// The distinction is the whole point: a rule that failed to install, a rule that
// installed with a different match than the one written, or a policy that was
// never assigned all look identical in `show config`. This is the view that can
// disagree with the config, which is the only kind worth having.
type InstalledRule struct {
	Statement string `json:"statement"`
	Action    string `json:"action"`          // accept | reject
	Match     string `json:"match,omitempty"` // the prefix or as-path condition, rendered
	SetAction string `json:"setAction,omitempty"`
}

// InstalledPolicy is one neighbor's effective filter chain per direction, plus
// whether the direction's policy is assigned at all and what the fall-through
// action is.
type InstalledPolicy struct {
	Direction     string          `json:"direction"` // import | export
	Assigned      bool            `json:"assigned"`
	DefaultAction string          `json:"defaultAction,omitempty"`
	Rules         []InstalledRule `json:"rules,omitempty"`
}

// InstalledPolicies reads back the filter chain gobgp is running for one peer,
// in both directions. Statements are returned in evaluation order (first match
// wins), including the trailing per-neighbor deny that implements default-deny.
func (m *Manager) InstalledPolicies(peer netip.Addr) ([]InstalledPolicy, error) {
	// The fragment this peer's object names are built from, per the generation
	// that is enforcing. Empty means no generation covers this peer -- which is
	// itself the answer worth reporting (nothing is filtering it), so the
	// assignment is still read and only the statement walk is skipped.
	var frag string
	if m.assigned != nil {
		frag = m.assigned.covered[peer]
	}
	// Per TYPE: ListDefinedSet filters by DefinedType, and the zero value is
	// PREFIX -- so a single call silently returns only the prefix sets and every
	// as-path rule renders as missing.
	// Read errors are RETURNED, not swallowed. This view exists to be believed:
	// if the sets cannot be listed every rule renders "(MISSING)", and if the
	// assignment cannot be listed the view reports NO POLICY ASSIGNED -- both
	// indistinguishable from the real fault they describe. A diagnostic that
	// fabricates its own worst-case output from an I/O failure is worse than one
	// that says it could not look.
	var errs []error
	sets := map[string]*api.DefinedSet{}
	for _, dt := range []api.DefinedType{api.DefinedType_PREFIX, api.DefinedType_AS_PATH,
		api.DefinedType_COMMUNITY, api.DefinedType_LARGE_COMMUNITY} {
		if err := m.s.ListDefinedSet(m.ctx, &api.ListDefinedSetRequest{DefinedType: dt},
			func(d *api.DefinedSet) { sets[d.Name] = d }); err != nil {
			errs = append(errs, fmt.Errorf("listing the %v sets: %w", dt, err))
		}
	}
	out := make([]InstalledPolicy, 0, 2)
	for _, dir := range []api.PolicyDirection{api.PolicyDirection_IMPORT, api.PolicyDirection_EXPORT} {
		ip := InstalledPolicy{Direction: dirName(dir)}
		// Whatever is ASSIGNED right now, which after a failed rebuild is the
		// previous generation and after a failed boot is nothing at all.
		var assignedNames []string
		if err := m.s.ListPolicyAssignment(m.ctx, &api.ListPolicyAssignmentRequest{
			Name: "global", Direction: dir}, func(a *api.PolicyAssignment) {
			ip.DefaultAction = strings.ToLower(a.DefaultAction.String())
			for _, p := range a.Policies {
				assignedNames = append(assignedNames, p.Name)
			}
		}); err != nil {
			errs = append(errs, fmt.Errorf("listing the %s assignment: %w", dirName(dir), err))
		}
		ip.Assigned = len(assignedNames) > 0
		// The statements themselves, filtered to the ones scoped to this peer.
		// Matched precisely: a suffix test alone would let neighbour 10.0.0.2
		// pick up 10.0.0.20's statements.
		id := "-" + dirTag(dir) + "-" + frag
		for _, name := range assignedNames {
			if frag == "" {
				break // no statements can belong to a peer no generation covers
			}
			if err := m.s.ListPolicy(m.ctx, &api.ListPolicyRequest{Name: name}, func(p *api.Policy) {
				for _, st := range p.Statements {
					if !scopedTo(st.Name, id) {
						continue
					}
					ip.Rules = append(ip.Rules, installedRule(st, sets))
				}
			}); err != nil {
				errs = append(errs, fmt.Errorf("listing policy %s: %w", name, err))
			}
		}
		out = append(out, ip)
	}
	return out, errors.Join(errs...)
}

// scopedTo reports whether a statement name belongs to one peer's chain. Names
// are "st-g<N>-<dir>-<ip>-<i>" (an index follows) or "deny-g<N>-<dir>-<ip>" (the
// name ends there), so the peer part must be followed by "-" or by nothing.
func scopedTo(stmt, id string) bool {
	i := strings.Index(stmt, id)
	if i < 0 {
		return false
	}
	rest := stmt[i+len(id):]
	return rest == "" || strings.HasPrefix(rest, "-")
}

// installedRule renders one gobgp statement the way an operator wrote it.
func installedRule(st *api.Statement, sets map[string]*api.DefinedSet) InstalledRule {
	r := InstalledRule{Statement: st.Name, Action: "accept"}
	if st.Actions != nil {
		if st.Actions.RouteAction == api.RouteAction_REJECT {
			r.Action = "reject"
		}
		var sa []string
		if lp := st.Actions.LocalPref; lp != nil {
			sa = append(sa, fmt.Sprintf("local-pref %d", lp.Value))
		}
		if ap := st.Actions.AsPrepend; ap != nil {
			sa = append(sa, fmt.Sprintf("as-prepend %d x%d", ap.Asn, ap.Repeat))
		}
		if med := st.Actions.Med; med != nil {
			sa = append(sa, fmt.Sprintf("med %d", med.Value))
		}
		if s := communityActionStr("community", st.Actions.Community); s != "" {
			sa = append(sa, s)
		}
		if s := communityActionStr("large-community", st.Actions.LargeCommunity); s != "" {
			sa = append(sa, s)
		}
		if nh := st.Actions.Nexthop; nh != nil {
			switch {
			case nh.Self:
				sa = append(sa, "next-hop self")
			case nh.Unchanged:
				sa = append(sa, "next-hop unchanged")
			case nh.PeerAddress:
				sa = append(sa, "next-hop peer-address")
			case nh.Address != "":
				sa = append(sa, "next-hop "+nh.Address)
			}
		}
		r.SetAction = strings.Join(sa, ", ")
	}
	if st.Conditions == nil {
		return r
	}
	if ps := st.Conditions.PrefixSet; ps != nil {
		if d := sets[ps.Name]; d != nil && len(d.Prefixes) > 0 {
			p := d.Prefixes[0]
			r.Match = p.IpPrefix
			// Render the length window only when it widens the prefix itself,
			// which is what `exact` vs the length keywords come down to. An
			// unparseable prefix (bits < 0) always renders it: better a window
			// that looks odd than one silently suppressed by a -1 that became
			// 4294967295 on its way through a uint32.
			bits := prefixBits(p.IpPrefix)
			if bits < 0 || uint32(bits) != p.MaskLengthMin || uint32(bits) != p.MaskLengthMax {
				r.Match += fmt.Sprintf(" length %d-%d", p.MaskLengthMin, p.MaskLengthMax)
			}
		} else {
			r.Match = "prefix-set " + ps.Name + " (MISSING)"
		}
	}
	if as := st.Conditions.AsPathSet; as != nil {
		if d := sets[as.Name]; d != nil && len(d.List) > 0 {
			r.and(fmt.Sprintf("as-path %q", d.List[0]))
		} else {
			r.and("as-path-set " + as.Name + " (MISSING)")
		}
	}
	for _, c := range []struct {
		kw string
		ms *api.MatchSet
	}{{"community", st.Conditions.CommunitySet}, {"large-community", st.Conditions.LargeCommunitySet}} {
		if c.ms == nil {
			continue
		}
		if d := sets[c.ms.Name]; d != nil && len(d.List) > 0 {
			r.and(c.kw + " " + strings.Trim(d.List[0], "^$"))
		} else {
			r.and(c.kw + "-set " + c.ms.Name + " (MISSING)")
		}
	}
	if v := st.Conditions.RpkiResult; v != 0 {
		for _, state := range []string{"valid", "invalid", "not-found"} {
			if rpkiResult(state) == v {
				r.and("rpki " + state)
			}
		}
	}
	for _, f := range st.Conditions.AfiSafiIn {
		if f.Afi == api.Family_AFI_IP6 {
			r.and("family ipv6")
		} else {
			r.and("family ipv4")
		}
	}
	if st.Conditions.RouteType == api.Conditions_ROUTE_TYPE_LOCAL {
		r.and("originated here")
	}
	if r.Match == "" {
		r.Match = "any" // the trailing per-neighbor deny: neighbor-set only
	}
	return r
}

// and adds a condition to the rendered match.
func (r *InstalledRule) and(cond string) {
	if r.Match != "" {
		r.Match += " "
	}
	r.Match += cond
}

// communityActionStr renders a community action, "" for none.
func communityActionStr(kw string, a *api.CommunityAction) string {
	if a == nil || len(a.Communities) == 0 {
		return ""
	}
	op := map[api.CommunityAction_Type]string{api.CommunityAction_ADD: "add",
		api.CommunityAction_REPLACE: "set", api.CommunityAction_REMOVE: "delete"}[a.Type]
	list := make([]string, len(a.Communities))
	for i, c := range a.Communities {
		list[i] = strings.Trim(c, "^$")
	}
	return op + "-" + kw + " " + strings.Join(list, " ")
}

func prefixBits(s string) int {
	if pfx, err := netip.ParsePrefix(s); err == nil {
		return pfx.Bits()
	}
	return -1
}

func dirName(d api.PolicyDirection) string {
	if d == api.PolicyDirection_EXPORT {
		return "export"
	}
	return "import"
}
