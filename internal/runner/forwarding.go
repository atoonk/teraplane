package runner

// Intent-Based Forwarding plumbing (docs/DESIGN-IBF.md): resolve the config's
// groups and policies into the dataplane's identifier space, merge in the
// runtime member state the engine computes, and push the program to workers.
//
// The one piece of state that lives here rather than in the config or the
// dataplane is the member id allocator. A flow records the id of the member it
// was assigned, so an id must mean the same thing for as long as that member
// exists: it is allocated the first time a (group, member, target) is seen and
// kept across commits. Editing a weight, or adding or removing some OTHER
// member, therefore moves no existing flow. Changing what a member points at
// IS a new identity, and the old id retires — those flows, and only those,
// decide again.

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// FwdMemberRef names one member for the runtime-state API.
type FwdMemberRef struct {
	Group  string
	Member string
}

// FwdAdmin is the operator's intent for a member, independent of its health.
type FwdAdmin uint8

const (
	FwdAdminEnabled  FwdAdmin = iota // normal participation
	FwdAdminDrain                    // no new flows; existing ones stay
	FwdAdminDisabled                 // no new flows; existing ones move away
)

// FwdHealth is what the router has measured about a member, independent of
// what the operator asked for.
type FwdHealth uint8

const (
	FwdHealthy  FwdHealth = iota
	FwdDegraded           // reserved: nothing sets it until path probing exists
	FwdDown
)

// FwdMemberRuntime is the pair of independent facts about a member, plus why.
// The effective state the dataplane acts on is derived from them, never stored.
type FwdMemberRuntime struct {
	Admin        FwdAdmin
	Health       FwdHealth
	AdminReason  string // "config drain", "operator", ""
	HealthReason string // "link down", "next-hop unresolved", ""
}

// FwdState is the effective state shown to an operator: the two dimensions
// collapsed the way the datapath sees them.
type FwdState uint8

const (
	FwdStateActive FwdState = iota
	FwdStateDegraded
	FwdStateDraining
	FwdStateDown
)

func (s FwdState) String() string {
	switch s {
	case FwdStateActive:
		return "active"
	case FwdStateDegraded:
		return "degraded"
	case FwdStateDraining:
		return "draining"
	}
	return "down"
}

// Effective collapses admin and health into the state the datapath acts on.
// Down beats everything (an unusable path is unusable however it was
// configured); disabled reads as down because that is what the operator asked
// for; drain outranks degraded because taking no new flows is stricter than
// taking fewer.
func (rt FwdMemberRuntime) Effective() FwdState {
	switch {
	case rt.Health == FwdDown || rt.Admin == FwdAdminDisabled:
		return FwdStateDown
	case rt.Admin == FwdAdminDrain:
		return FwdStateDraining
	case rt.Health == FwdDegraded:
		return FwdStateDegraded
	}
	return FwdStateActive
}

// fwdMemberIdentity is what makes a member the same member across commits.
// Deliberately NOT the weight, the group's other members, or anything else an
// operator can retune without changing where traffic goes.
type fwdMemberIdentity struct {
	group  string
	member string
	target string // "nh:<addr>" or "if:<name>"
}

func fwdIdentity(group, member string, m *config.ForwardingMember) fwdMemberIdentity {
	target := "if:" + m.Interface
	if m.NextHop.IsValid() {
		target = "nh:" + m.NextHop.String()
	}
	return fwdMemberIdentity{group: group, member: member, target: target}
}

// fwdMemberID returns the stable id for a member identity, allocating one on
// first sight. Ids are handed out monotonically and never reused for a
// different identity while the daemon runs, so a flow that names a retired
// member fails its liveness check rather than landing on a stranger.
func (r *Runner) fwdMemberID(id fwdMemberIdentity) uint16 {
	if r.fwdIDs == nil {
		r.fwdIDs = map[fwdMemberIdentity]uint16{}
		r.fwdNextID = dataplane.FwdMemberBase
	}
	if v, ok := r.fwdIDs[id]; ok {
		return v
	}
	// Skip anything still in use. The counter only ever moves forward, so a
	// long-lived router that keeps re-targeting members will eventually wrap;
	// handing out an id a live member already holds would point established
	// flows at a member they never chose. Retired ids are pruned after each
	// build (fwdPruneIDs), so there is always something free long before the
	// space is genuinely exhausted.
	//
	// The space is 15 bits, not 16: the decision word's top bit is the
	// app-bound flag (docs/DESIGN-IBF.md), so FwdMemberMax is the ceiling and
	// an id above it would read back as another member with its application
	// already bound.
	inUse := make(map[uint16]bool, len(r.fwdIDs))
	for _, v := range r.fwdIDs {
		inUse[v] = true
	}
	for i := 0; i < 1<<15; i++ {
		if r.fwdNextID < dataplane.FwdMemberBase || r.fwdNextID > dataplane.FwdMemberMax {
			r.fwdNextID = dataplane.FwdMemberBase
		}
		v := r.fwdNextID
		r.fwdNextID++
		if !inUse[v] {
			r.fwdIDs[id] = v
			return v
		}
	}
	return 0 // every id is taken: the caller drops the member rather than aliasing one
}

// fwdPruneIDs forgets identities the config no longer names, so the allocator
// does not grow without bound as members are re-targeted (and so the 16-bit id
// space cannot fill with corpses). A member that comes back later gets a new
// id, which is right: while it was gone, flows pinned to it had to re-decide.
func (r *Runner) fwdPruneIDs(cfg *config.Config) {
	if len(r.fwdIDs) == 0 {
		return
	}
	live := make(map[fwdMemberIdentity]bool, len(r.fwdIDs))
	for gname, g := range cfg.Forwarding.Groups {
		for mname, m := range g.Members {
			live[fwdIdentity(gname, mname, m)] = true
		}
	}
	for id := range r.fwdIDs {
		if !live[id] {
			delete(r.fwdIDs, id)
		}
	}
}

// SetForwarding caches the config and pushes the program. A forwarding
// policy is evaluated in the ingress ACL node, so the first policy attached
// where no filter is puts that node on its arc, and the last one removed
// takes it off (switchACLFeatures), in the same worker command as the
// program. A policy remembers each flow's path on the flow record, so the
// first one also brings the flow table (execWithFlows).
func (r *Runner) SetForwarding(cfg *config.Config) error {
	r.mapMu.Lock()
	r.fwdCfg = cfg
	r.mapMu.Unlock()
	fc, err := r.forwardingConfigFor()
	if err != nil {
		return err
	}
	r.execWithFlows(cfg, func(dp *dataplane.Dataplane) {
		dp.SetForwarding(fc)
		switchACLFeatures(dp, cfg)
	})
	return nil
}

// SetForwardingRuntime replaces the whole runtime member-state map (the engine
// recomputes it as a set, the way LB backends are synced) and re-pushes.
func (r *Runner) SetForwardingRuntime(rt map[FwdMemberRef]FwdMemberRuntime) error {
	r.mapMu.Lock()
	r.fwdRuntime = rt
	r.mapMu.Unlock()
	return r.pushForwarding()
}

// ForwardingRuntime returns a copy of the runtime state, for observability.
func (r *Runner) ForwardingRuntime() map[FwdMemberRef]FwdMemberRuntime {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	out := make(map[FwdMemberRef]FwdMemberRuntime, len(r.fwdRuntime))
	for k, v := range r.fwdRuntime {
		out[k] = v
	}
	return out
}

func (r *Runner) pushForwarding() error {
	fc, err := r.forwardingConfigFor()
	if err != nil {
		return err
	}
	r.Exec(func(dp *dataplane.Dataplane) { dp.SetForwarding(fc) })
	return nil
}

// forwardingConfigFor resolves config + runtime state into the worker program.
func (r *Runner) forwardingConfigFor() (dataplane.FwdConfig, error) {
	r.mapMu.Lock()
	cfg, runtime := r.fwdCfg, r.fwdRuntime
	if cfg == nil || cfg.Forwarding.Empty() {
		r.mapMu.Unlock()
		return dataplane.FwdConfig{}, nil
	}
	r.fwdPruneIDs(cfg)
	r.eligPruneTargets(cfg)
	fc := dataplane.FwdConfig{Attach: map[uint16]string{}}
	groupIdx := map[string]int32{}
	names := make([]string, 0, len(cfg.Forwarding.Groups))
	for n := range cfg.Forwarding.Groups {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, gname := range names {
		g := cfg.Forwarding.Groups[gname]
		spec := dataplane.FwdGroupSpec{Name: gname, FallbackDrop: g.FallbackOrDefault() == "drop",
			Gated: g.BGPEligibility}
		mnames := make([]string, 0, len(g.Members))
		for n := range g.Members {
			mnames = append(mnames, n)
		}
		sort.Strings(mnames) // deterministic bucket order across workers
		isDegraded := make([]bool, 0, len(mnames))
		for _, mname := range mnames {
			m := g.Members[mname]
			if m.Inactive {
				continue
			}
			ms, degraded, ok := r.fwdMemberSpec(cfg, gname, mname, g, m, runtime)
			if !ok {
				continue
			}
			spec.Members = append(spec.Members, ms)
			isDegraded = append(isDegraded, degraded)
		}
		fwdScaleDegraded(spec.Members, isDegraded, g.DegradedWeightOrDefault())
		groupIdx[gname] = int32(len(fc.Groups))
		fc.Groups = append(fc.Groups, spec)
	}
	r.mapMu.Unlock()

	// Attachments first: a policy's implicit connected-prefix exemptions depend
	// on which tables it is attached in.
	attach := func(lif config.LogicalIf, policy string) {
		if policy == "" {
			return
		}
		id, ok := r.IfID(lif)
		if !ok {
			return
		}
		fc.Attach[id] = policy
		if id > fc.MaxIf {
			fc.MaxIf = id
		}
	}
	policyTables := map[string]map[string]bool{} // policy -> tables it is attached in
	noteTable := func(policy, table string) {
		if policy == "" {
			return
		}
		if policyTables[policy] == nil {
			policyTables[policy] = map[string]bool{}
		}
		policyTables[policy][tableOrMain(table)] = true
	}
	for name, ifc := range cfg.Interfaces {
		attach(config.LogicalIf{Device: name}, ifc.ForwardingPolicy)
		noteTable(ifc.ForwardingPolicy, ifc.Table)
		for vid, sub := range ifc.VLANs {
			attach(config.LogicalIf{Device: name, VLAN: vid}, sub.ForwardingPolicy)
			noteTable(sub.ForwardingPolicy, sub.Table)
		}
	}

	pnames := make([]string, 0, len(cfg.Forwarding.Policies))
	for n := range cfg.Forwarding.Policies {
		pnames = append(pnames, n)
	}
	sort.Strings(pnames)
	for _, pname := range pnames {
		pl := cfg.Forwarding.Policies[pname]
		ps := dataplane.FwdPolicySpec{Name: pname}
		// Implicit exemptions, FIRST so nothing below can steal them: a
		// destination on a connected subnet of a table this policy is attached
		// in is routed normally. Without these, a policy written for internet
		// egress ("term rest { forward upstreams; }") also steers LAN-to-LAN
		// traffic out of an upstream, which is never what it meant.
		// The same for destinations no member can carry: link-local and
		// multicast in both families, and the limited broadcast. A host sends
		// these unasked (MLD reports, router solicitations, mDNS), so a
		// `match any` term counted them as flows, and the group counted them
		// as fallbacks, or as drops under `fallback drop`, on a router that
		// had forwarded nothing.
		exempt := connectedPrefixes(cfg, policyTables[pname])
		names := make([]string, len(exempt), len(exempt)+len(fwdNeverSteered))
		for i, pfx := range exempt {
			names[i] = "(connected " + pfx.String() + ")"
		}
		for _, pfx := range fwdNeverSteered {
			exempt = append(exempt, pfx)
			names = append(names, "(not forwarded "+pfx.String()+")")
		}
		for i, pfx := range exempt {
			rs := dataplane.ACLRuleSpec{Name: names[i], Proto: 0x100}
			if pfx.Addr().Is4() {
				rs.DstNet, rs.DstMask, rs.Family = be32(pfx.Addr()), mask32(pfx.Bits()), 4
			} else {
				rs.Dst6, rs.DstMask6, rs.Family = pfx.Addr().As16(), mask128Bits(pfx.Bits()), 6
			}
			ps.Rules = append(ps.Rules, rs)
			ps.Groups = append(ps.Groups, -1) // forward fib
		}
		for _, t := range pl.Terms {
			if bad := t.UnsupportedFields(config.MatchScopeForwarding); len(bad) > 0 {
				// Validation refuses these at commit; reaching here means a
				// path bypassed it, and matching on them would be worse than
				// failing loudly.
				return dataplane.FwdConfig{}, fmt.Errorf("forwarding policy %s term %s: %v cannot be matched here",
					pname, t.Name, bad)
			}
			rs := ruleSpecFromMatch(t.Name, t.ACLMatch, "")
			// Application names resolve against the RUNNING classifier's
			// catalog, which only exists here — the same call, and therefore
			// the same three refusals, an ACL application term gets: no
			// classifier, an unknown name, or the pseudo-name "unknown".
			// Failing here aborts the push before any worker is touched.
			if len(t.Application) > 0 {
				apps, err := r.resolveApps(
					fmt.Sprintf("forwarding policy %s term %s", pname, t.Name), t.Application)
				if err != nil {
					return dataplane.FwdConfig{}, err
				}
				rs.Apps = apps
			}
			ps.Rules = append(ps.Rules, rs)
			gi := int32(-1)
			if t.Forward != config.ForwardFIB {
				if idx, ok := groupIdx[t.Forward]; ok {
					gi = idx
				} else {
					return dataplane.FwdConfig{}, fmt.Errorf("forwarding policy %s term %s: unknown group %q",
						pname, t.Name, t.Forward)
				}
			}
			ps.Groups = append(ps.Groups, gi)
		}
		fc.Policies = append(fc.Policies, ps)
	}

	return fc, nil
}

// tableOrMain normalises an empty table name.
func tableOrMain(t string) string {
	if t == "" {
		return "main"
	}
	return t
}

// fwdNeverSteered is what a forwarding policy leaves to the routing table
// whatever its terms say: destinations a next hop cannot carry.
var fwdNeverSteered = []netip.Prefix{
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// connectedPrefixes returns every on-link prefix of the given tables, both
// families, sorted for a deterministic program. These become a policy's
// implicit "route this normally" terms.
func connectedPrefixes(cfg *config.Config, tables map[string]bool) []netip.Prefix {
	if len(tables) == 0 {
		return nil
	}
	seen := map[netip.Prefix]bool{}
	add := func(table string, addrs []netip.Prefix) {
		if !tables[tableOrMain(table)] {
			return
		}
		for _, a := range addrs {
			seen[a.Masked()] = true
		}
	}
	for _, ifc := range cfg.Interfaces {
		add(ifc.Table, ifc.Addrs)
		for _, sub := range ifc.VLANs {
			add(sub.Table, sub.Addrs)
		}
	}
	out := make([]netip.Prefix, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// fwdMemberSpec resolves one member: its stable id, where it egresses, and
// whether it may take new flows. Called with mapMu held.
func (r *Runner) fwdMemberSpec(cfg *config.Config, gname, mname string, g *config.ForwardingGroup,
	m *config.ForwardingMember, runtime map[FwdMemberRef]FwdMemberRuntime) (spec dataplane.FwdMemberSpec, degraded, ok bool) {
	spec = dataplane.FwdMemberSpec{
		ID:     r.fwdMemberID(fwdIdentity(gname, mname, m)),
		Weight: m.WeightOrDefault(),
	}
	// The per-destination binding. Only a member of an opted-in group gets one;
	// everything else keeps bit 0 and is never gated on a destination, which is
	// what lets a group mix a BGP upstream with a static backup.
	if g.BGPEligibility {
		tbl := config.GroupTable(g)
		tab, ok := r.eligTabFor(tbl)
		if !ok {
			// The eligibility index space is full. A member that cannot be
			// gated in a group that asked for gating must not quietly become
			// ungated -- that is failing OPEN, which is the blackhole this
			// feature removes. Drop it, as an unallocatable id is dropped.
			return spec, false, false
		}
		spec.EligTab = tab
		if a, bound := config.EligBoundTarget(cfg, m); bound {
			spec.EligBit = r.eligBitFor(eligTargetKey{tbl, a})
		}
	}
	if spec.ID < dataplane.FwdMemberBase {
		return spec, false, false // no id available: better absent than aliased onto another member
	}
	switch {
	case m.Interface != "":
		id, ok := r.IfIDs[config.LogicalIf{Device: m.Interface}]
		if !ok {
			return spec, false, false // the interface is not up yet: the member simply has no path
		}
		spec.Tunnel, spec.IfID = true, id
	case m.NextHop.IsValid():
		lif, err := config.ResolveNextHop(cfg, config.GroupTable(g), m.NextHop)
		if err != nil {
			return spec, false, false
		}
		id, ok := r.IfIDs[lif]
		if !ok {
			return spec, false, false
		}
		spec.IfID = id
		if m.NextHop.Is4() {
			spec.NextHop = be32(m.NextHop)
		} else {
			spec.V6, spec.NextHop6 = true, m.NextHop.As16()
		}
	default:
		return spec, false, false
	}
	// Two independent facts decide participation. Config `drain` is a floor the
	// runtime cannot lift.
	rt := runtime[FwdMemberRef{Group: gname, Member: mname}]
	if m.Drain && rt.Admin == FwdAdminEnabled {
		rt.Admin = FwdAdminDrain
	}
	switch rt.Effective() {
	case FwdStateDown:
		spec.Live, spec.Eligible = false, false
	case FwdStateDraining:
		spec.Live, spec.Eligible = true, false
	case FwdStateDegraded:
		// The weight is cut by the caller, across the whole group: see
		// fwdScaleDegraded for why it cannot be done here.
		spec.Live, spec.Eligible = true, true
		degraded = true
	default:
		spec.Live, spec.Eligible = true, true
	}
	return spec, degraded, true
}

// fwdScaleDegraded applies a group's degraded-weight. A degraded member keeps
// pct percent of its configured weight RELATIVE to the healthy members, so the
// cut is taken on the ratio: a healthy member counts weight*100, a degraded one
// weight*pct, and the lot is divided by its greatest common divisor.
//
// Cutting each member on its own (weight*pct/100, floored at 1) cannot express
// a fraction of a small weight: 3 at 25% became 1, a third instead of a
// quarter, and 1 at any percentage stayed 1, which is no cut at all.
//
// Only members that take new flows are scaled; a draining or down member holds
// no bucket and its weight is not read. With every eligible member degraded the
// configured ratio comes back, which is the right answer: there is nobody
// healthier to prefer.
func fwdScaleDegraded(members []dataplane.FwdMemberSpec, degraded []bool, pct int) {
	any := false
	for i := range members {
		if degraded[i] && members[i].Eligible {
			any = true
			break
		}
	}
	if !any {
		return
	}
	scaled := make([]int, len(members))
	div := 0
	for i := range members {
		if !members[i].Eligible {
			continue
		}
		w := int(members[i].Weight)
		if w == 0 {
			w = 1
		}
		if degraded[i] {
			scaled[i] = w * pct
		} else {
			scaled[i] = w * 100
		}
		a, b := div, scaled[i]
		for b != 0 {
			a, b = b, a%b
		}
		div = a
	}
	top := 0
	for i := range scaled {
		scaled[i] /= div
		if scaled[i] > top {
			top = scaled[i]
		}
	}
	for i := range members {
		if !members[i].Eligible {
			continue
		}
		w := scaled[i]
		if top > 0xffff {
			// Only reachable with weights in the tens of thousands. Round into
			// the field and keep the floor of one, as the bucket table does.
			if w = (w*0xffff + top/2) / top; w < 1 {
				w = 1
			}
		}
		members[i].Weight = uint16(w)
	}
}

// FwdProbeTarget names one member next-hop to resolve.
type FwdProbeTarget struct {
	IfID uint16
	V6   bool
	IP4  uint32
	IP6  dataplane.IP6
}

// ProbeForwardingNextHops emits one resolution request per target.
//
// On ONE worker, not all of them: this puts a packet on the wire, and a
// fan-out would send an identical ARP request or neighbor solicitation once
// per worker. Every replica holds the same neighbor table anyway — a reply
// learned on whichever queue receives it is published to all of them.
func (r *Runner) ProbeForwardingNextHops(targets []FwdProbeTarget) {
	if len(targets) == 0 {
		return
	}
	r.ExecOne(func(dp *dataplane.Dataplane) {
		for _, t := range targets {
			if t.V6 {
				dp.ProbeNeighbor6(t.IfID, t.IP6)
			} else {
				dp.ProbeNeighbor4(t.IfID, t.IP4)
			}
		}
	})
}

// --- observability ----------------------------------------------------------

// FwdMemberSnap is one member as an operator sees it: what the config asked
// for, what is measured, what the two add up to, and what it is carrying.
type FwdMemberSnap struct {
	Group        string
	Name         string
	NextHop      string
	Interface    string
	Weight       uint16
	Admin        FwdAdmin
	AdminReason  string
	Health       FwdHealth
	HealthReason string
	State        FwdState
	SharePct     int // share of new IPv4 flows, from the bucket table
	SharePct6    int // share of new IPv6 flows (a group may mix families)
	// Buckets / Buckets6 are the RAW counts behind those percentages. A
	// display needs them for two things the percentage cannot express: telling
	// "takes a sliver of the traffic" apart from "takes none" when the share
	// rounds down to 0, and knowing a group has an IPv6 table at all even
	// while every member of it is down.
	Buckets  int
	Buckets6 int
	// The BGP-eligibility dimensions, kept separate from Admin and Health on
	// purpose: freshness is a property of the CONTROL PLANE FEED, not of the
	// member, and a provenance hiccup must never read as a member being
	// unhealthy. See docs/DESIGN-IBF.md.
	EligBound    bool                   // gated at all
	EligExplicit bool                   // bound by `bgp-neighbor`, not inferred
	EligTarget   string                 // the address the binding matches on
	EligPeerName string                 // that peer's operator-facing name, if it has one
	Coverage     dataplane.EligCoverage // aggregate: all / partial / none
	Coverage6    dataplane.EligCoverage //
	EligState    dataplane.EligState    // the feed's freshness for this table
	Packets      uint64
	Bytes        uint64
}

// FwdGroupSnap is one group, aggregated across workers.
type FwdGroupSnap struct {
	Name      string
	Table     string
	Fallback  string
	Members   []FwdMemberSnap
	Fallbacks uint64
	Drops     uint64
	Decisions uint64 // FLOWS assigned to a member
	Untracked uint64 // packets steered with no flow behind them
}

// FwdTermSnap is one policy term.
type FwdTermSnap struct {
	Policy    string
	Term      string
	Group     string // "" = forward fib
	Match     string
	Hits      uint64 // flows decided by this term
	Untracked uint64 // packets steered by it with no flow behind them
}

// FwdSnapshot is the whole feature's runtime view.
type FwdSnapshot struct {
	Groups      []FwdGroupSnap
	Terms       []FwdTermSnap
	Attachments map[string]string // logical interface name -> policy
	Redecided   uint64
	// AppResteered counts flows MOVED by late-bound application intent. Kept
	// apart from Redecided: that one is a path failing, this one is the policy
	// doing what it was written to do, and they are read for opposite reasons.
	AppResteered uint64
	// AppRewalks counts every late-binding re-walk, moved or not: the number
	// that reconciles summed per-term FLOWS with unique flows.
	AppRewalks uint64
	NoMember   uint64
}

// ForwardingStats aggregates every worker's counters into one view. Per-member
// packet and byte counts are per-worker and summed; the bucket share is
// identical on every worker (the tables are built from the same inputs), so it
// is taken from the first worker that has it rather than summed.
func (r *Runner) ForwardingStats() FwdSnapshot {
	per := make([]dataplane.FwdStats, len(r.Workers))
	cov := make([]map[uint16][2]dataplane.EligCoverage, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		per[i] = dp.ForwardingStats()
		cov[i], _ = dp.ForwardingEligCoverage()
	})
	// Every worker holds the same eligibility tables, so the first that
	// answered is the router's answer — the rule the bucket share already
	// follows.
	coverage := map[uint16][2]dataplane.EligCoverage{}
	for _, c := range cov {
		for k, v := range c {
			if _, seen := coverage[k]; !seen {
				coverage[k] = v
			}
		}
	}

	r.mapMu.RLock()
	cfg, runtime := r.fwdCfg, r.fwdRuntime
	idByRef := map[FwdMemberRef]uint16{}
	for id, v := range r.fwdIDs {
		idByRef[FwdMemberRef{Group: id.group, Member: id.member}] = v
	}
	r.mapMu.RUnlock()

	eligStates := r.ForwardingEligState()
	out := FwdSnapshot{Attachments: map[string]string{}}
	if cfg == nil || cfg.Forwarding.Empty() {
		return out
	}
	// Sum the per-worker counters by member id and group name.
	type gagg struct {
		buckets   int
		buckets6  int
		fallbacks uint64
		drops     uint64
		hits      uint64
		upkts     uint64
	}
	groups := map[string]*gagg{}
	memPkts := map[uint16]uint64{}
	memBytes := map[uint16]uint64{}
	memBuckets := map[uint16]int{}
	memBuckets6 := map[uint16]int{}
	termHits := map[[2]string]uint64{}
	termUpkts := map[[2]string]uint64{}
	termGroup := map[[2]string]string{}
	for _, w := range per {
		out.Redecided += w.Redecided
		out.AppResteered += w.AppResteered
		out.AppRewalks += w.AppRewalks
		out.NoMember += w.NoMember
		for _, g := range w.Groups {
			a := groups[g.Name]
			if a == nil {
				a = &gagg{}
				groups[g.Name] = a
			}
			a.fallbacks += g.Fallbacks
			a.drops += g.Drops
			a.hits += g.Hits
			a.upkts += g.Upkts
			if g.Buckets > a.buckets {
				a.buckets = g.Buckets
			}
			if g.Buckets6 > a.buckets6 {
				a.buckets6 = g.Buckets6
			}
			for _, m := range g.Members {
				memPkts[m.ID] += m.Pkts
				memBytes[m.ID] += m.Bytes
				if m.Buckets > memBuckets[m.ID] {
					memBuckets[m.ID] = m.Buckets
				}
				if m.Buckets6 > memBuckets6[m.ID] {
					memBuckets6[m.ID] = m.Buckets6
				}
			}
		}
		for _, p := range w.Policies {
			for _, t := range p.Terms {
				k := [2]string{p.Name, t.Name}
				termHits[k] += t.Hits
				termUpkts[k] += t.Upkts
				termGroup[k] = t.Group
			}
		}
	}

	gnames := make([]string, 0, len(cfg.Forwarding.Groups))
	for n := range cfg.Forwarding.Groups {
		gnames = append(gnames, n)
	}
	sort.Strings(gnames)
	for _, gname := range gnames {
		g := cfg.Forwarding.Groups[gname]
		a := groups[gname]
		if a == nil {
			a = &gagg{}
		}
		snap := FwdGroupSnap{Name: gname, Table: config.GroupTable(g),
			Fallback: g.FallbackOrDefault(), Fallbacks: a.fallbacks, Drops: a.drops,
			Decisions: a.hits, Untracked: a.upkts}
		mnames := make([]string, 0, len(g.Members))
		for n := range g.Members {
			mnames = append(mnames, n)
		}
		sort.Strings(mnames)
		for _, mname := range mnames {
			m := g.Members[mname]
			ref := FwdMemberRef{Group: gname, Member: mname}
			rt := runtime[ref]
			if m.Drain && rt.Admin == FwdAdminEnabled {
				rt.Admin, rt.AdminReason = FwdAdminDrain, "config drain"
			}
			ms := FwdMemberSnap{Group: gname, Name: mname, Interface: m.Interface,
				Weight: m.WeightOrDefault(), Admin: rt.Admin, AdminReason: rt.AdminReason,
				Health: rt.Health, HealthReason: rt.HealthReason, State: rt.Effective()}
			// Eligibility is a THIRD dimension, beside admin and health, and its
			// freshness belongs to the control-plane feed rather than to the
			// member: a provenance hiccup must never read as a member being
			// unhealthy.
			if g.BGPEligibility {
				if a, bound := config.EligBoundTarget(cfg, m); bound {
					ms.EligBound, ms.EligTarget = true, a.String()
					ms.EligExplicit = m.BGPNeighbor.IsValid() || m.BGPNeighborName != ""
					ms.EligPeerName = config.BGPNeighborName(cfg, a)
				}
				ms.EligState = eligStates[config.GroupTable(g)]
			}
			if m.NextHop.IsValid() {
				ms.NextHop = m.NextHop.String()
			}
			if m.Inactive {
				ms.State, ms.AdminReason = FwdStateDown, "inactive in config"
			}
			if id, ok := idByRef[ref]; ok {
				ms.Packets, ms.Bytes = memPkts[id], memBytes[id]
				if c, ok := coverage[id]; ok {
					ms.Coverage, ms.Coverage6 = c[0], c[1]
				}
				ms.Buckets, ms.Buckets6 = memBuckets[id], memBuckets6[id]
				if a.buckets > 0 {
					ms.SharePct = memBuckets[id] * 100 / a.buckets
				}
				if a.buckets6 > 0 {
					ms.SharePct6 = memBuckets6[id] * 100 / a.buckets6
				}
			}
			snap.Members = append(snap.Members, ms)
		}
		out.Groups = append(out.Groups, snap)
	}

	pnames := make([]string, 0, len(cfg.Forwarding.Policies))
	for n := range cfg.Forwarding.Policies {
		pnames = append(pnames, n)
	}
	sort.Strings(pnames)
	for _, pname := range pnames {
		for _, t := range cfg.Forwarding.Policies[pname].Terms {
			k := [2]string{pname, t.Name}
			fwd := t.Forward
			if fwd == config.ForwardFIB {
				fwd = ""
			}
			out.Terms = append(out.Terms, FwdTermSnap{Policy: pname, Term: t.Name,
				Group: fwd, Match: fwdMatchSummary(t.ACLMatch),
				Hits: termHits[k], Untracked: termUpkts[k]})
		}
	}
	for name, ifc := range cfg.Interfaces {
		if ifc.ForwardingPolicy != "" {
			out.Attachments[name] = ifc.ForwardingPolicy
		}
		for vid, sub := range ifc.VLANs {
			if sub.ForwardingPolicy != "" {
				out.Attachments[fmt.Sprintf("%s.%d", name, vid)] = sub.ForwardingPolicy
			}
		}
	}
	return out
}

// fwdMatchSummary renders a term's match for a one-line display, the way
// `show acl` renders an ACL term's.
func fwdMatchSummary(m config.ACLMatch) string {
	var parts []string
	if m.Family != "" {
		parts = append(parts, m.Family)
	}
	if m.Source != nil {
		parts = append(parts, "src "+m.Source.String())
	}
	if m.Destination != nil {
		parts = append(parts, "dst "+m.Destination.String())
	}
	if m.Protocol != "" {
		parts = append(parts, "proto "+m.Protocol)
	}
	if m.SrcPort != nil {
		parts = append(parts, "sport "+m.SrcPort.String())
	}
	if m.DstPort != nil {
		parts = append(parts, "dport "+m.DstPort.String())
	}
	for _, pr := range m.DstPorts {
		parts = append(parts, "dport "+pr.String())
	}
	if len(m.SrcCountry) > 0 {
		parts = append(parts, "src-cc "+strings.Join(m.SrcCountry, ","))
	}
	if len(m.DstCountry) > 0 {
		parts = append(parts, "dst-cc "+strings.Join(m.DstCountry, ","))
	}
	for _, a := range m.SrcASN {
		parts = append(parts, fmt.Sprintf("src-as %d", a))
	}
	for _, a := range m.DstASN {
		parts = append(parts, fmt.Sprintf("dst-as %d", a))
	}
	// The application, rendered like `show acl` renders it. Without this line a
	// term steering Netflix showed a MATCH of "any" — indistinguishable from
	// the catch-all below it, on the one screen an operator looks at to see
	// whether the feature is configured at all.
	if len(m.Application) > 0 {
		parts = append(parts, "app "+strings.Join(m.Application, ","))
	}
	if len(parts) == 0 {
		return "any"
	}
	return strings.Join(parts, " ")
}

// ExplainForwarding dry-runs the policy attached to an interface for one tuple,
// on worker 0: every worker holds the same program.
func (r *Runner) ExplainForwarding(lif config.LogicalIf, v6 bool, src, dst netip.Addr,
	proto uint8, sport, dport uint16, appName string) (dataplane.FwdExplain, bool, error) {
	id, ok := r.IfID(lif)
	if !ok {
		return dataplane.FwdExplain{}, false, fmt.Errorf("no interface %s", lif.Device)
	}
	// Resolved here, against the running classifier, so an operator asking
	// about an application this box cannot identify is told so rather than
	// shown the unclassified answer as if it were the classified one.
	app := dataplane.AppUnknown
	if appName != "" {
		reg := r.dpi.Registry()
		if reg == nil {
			return dataplane.FwdExplain{}, false, fmt.Errorf(
				"explaining an application needs system dpi { enable; } (and a binary built with NDPI=static|shared)")
		}
		a, ok := reg.Lookup(appName)
		switch {
		case !ok:
			return dataplane.FwdExplain{}, false, fmt.Errorf(
				"unknown application %q (the classifier knows %d applications; "+
					"teractl show applications -known)", appName, reg.Nameable())
		case a == dataplane.AppUnknown:
			// The same distinction the commit path draws, in the same words.
			// Collapsing the two into "unknown application" told an operator
			// asking about `unknown` that the name was not recognised, when the
			// truth is that it IS recognised and is not an application.
			return dataplane.FwdExplain{}, false, fmt.Errorf(
				"%q is not an application, it is the absence of one, and an application "+
					"term never matches unidentified traffic. To model an unidentified "+
					"flow, leave -application off: that is exactly what a dry run "+
					"already is", appName)
		}
		app = a
	}
	// ExecEach runs the closure on every worker CONCURRENTLY, so each writes
	// its own slot and the answer is read afterwards (the LBStats contract).
	type res struct {
		ex    dataplane.FwdExplain
		found bool
	}
	per := make([]res, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		var s4, d4 uint32
		var s6, d6 dataplane.IP6
		if v6 {
			s6, d6 = src.As16(), dst.As16()
		} else {
			s4, d4 = be32(src), be32(dst)
		}
		per[i].ex, per[i].found = dp.ExplainForwarding(id, v6, s4, d4, s6, d6, proto, sport, dport, app)
	})
	for _, p := range per {
		if p.found {
			return p.ex, true, nil
		}
	}
	return dataplane.FwdExplain{}, false, nil
}

// ForwardingMemberNames maps member ids to "group/member", so a flow listing
// can say which path a flow is holding instead of printing a number nobody can
// look up.
func (r *Runner) ForwardingMemberNames() map[uint16]string {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	if len(r.fwdIDs) == 0 {
		return nil
	}
	out := make(map[uint16]string, len(r.fwdIDs))
	for id, v := range r.fwdIDs {
		out[v] = id.group + "/" + id.member
	}
	return out
}
