package server

// Intent-Based Forwarding endpoints (docs/DESIGN-IBF.md): the runtime view of
// groups and policies, the operator's administrative state for a member, and
// the dry run that answers "where would this flow go".

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

func fwdAdminName(a runner.FwdAdmin) string {
	switch a {
	case runner.FwdAdminDrain:
		return "drain"
	case runner.FwdAdminDisabled:
		return "disabled"
	}
	return "enabled"
}

func fwdHealthName(h runner.FwdHealth) string {
	switch h {
	case runner.FwdDegraded:
		return "degraded"
	case runner.FwdDown:
		return "down"
	}
	return "healthy"
}

// GET /v1/state/forwarding
func (s *Server) stateForwarding(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherForwarding())
}

// gatherForwarding builds the runtime view, shared by the state endpoint and
// the metrics exposition so the two can never disagree.
func (s *Server) gatherForwarding() api.ForwardingState {
	snap := s.engine.Runner().ForwardingStats()
	// Where each table's eligibility comes from, and what the sessions behind
	// it are doing. Two facts, kept apart: see engine.FwdProvenance.
	prov := s.engine.ForwardingProvenance()
	out := api.ForwardingState{
		Attachments: snap.Attachments, Redecided: snap.Redecided,
		AppResteered: snap.AppResteered, AppRewalks: snap.AppRewalks, NoMember: snap.NoMember,
	}
	for _, g := range snap.Groups {
		out.Enabled = true
		gi := api.ForwardingGroupInfo{Name: g.Name, Table: g.Table, Fallback: g.Fallback,
			Fallbacks: g.Fallbacks, Drops: g.Drops, Decisions: g.Decisions,
			UntrackedPackets: g.Untracked}
		pv, hasProv := prov[g.Table]
		if hasProv {
			gi.EligSource, gi.EligDetail = pv.Source, pv.Detail
		}
		for _, m := range g.Members {
			gi.Members = append(gi.Members, api.ForwardingMemberInfo{
				Name: m.Name, NextHop: m.NextHop, Interface: m.Interface, Weight: m.Weight,
				Admin: fwdAdminName(m.Admin), AdminReason: m.AdminReason,
				Health: fwdHealthName(m.Health), HealthReason: m.HealthReason,
				State: m.State.String(), SharePct: m.SharePct, SharePct6: m.SharePct6,
				Buckets: m.Buckets, Buckets6: m.Buckets6,
				Packets: m.Packets, Bytes: m.Bytes,
				EligBound: m.EligBound, EligTarget: m.EligTarget,
				EligPeer:    peerLabel(m.EligPeerName, m.EligTarget),
				EligBinding: eligBindingName(m.EligBound, m.EligExplicit),
				Coverage:    eligCoverageName(m.EligBound, m.Coverage),
				Coverage6:   eligCoverageName(m.EligBound, m.Coverage6),
				EligState:   eligStateName(m.EligBound, m.EligState),
				EligSession: eligSessionName(m.EligBound, pv, m.EligTarget),
			})
		}
		out.Groups = append(out.Groups, gi)
	}
	for _, t := range snap.Terms {
		out.Enabled = true
		out.Terms = append(out.Terms, api.ForwardingTermInfo{Policy: t.Policy, Term: t.Term,
			Match: t.Match, Group: t.Group, Hits: t.Hits, UntrackedPackets: t.Untracked})
	}
	return out
}

// PUT /v1/forwarding/groups/{group}/members/{member}/admin — set the
// operator's administrative state. Memory-only: it survives commits and port
// restarts but not a daemon restart, which is what the config's `drain`
// keyword is for.
func (s *Server) forwardingAdminPut(w http.ResponseWriter, r *http.Request) {
	var req api.ForwardingAdminRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	group, member := r.PathValue("group"), r.PathValue("member")
	// The two dimensions are set independently. An empty field leaves its
	// dimension alone, except that a request naming neither means "back to
	// normal service", which is what the bare PUT has always meant.
	var degraded, setDegraded bool
	switch req.Health {
	case "degraded", "degrade":
		degraded, setDegraded = true, true
	case "healthy", "undegrade", "clear":
		degraded, setDegraded = false, true
	case "":
	default:
		fail(w, 400, api.KindValidation, "health must be degraded or healthy", nil)
		return
	}
	// A request that names only `health` leaves the admin dimension alone.
	// Anything else sets it, and a bare PUT means "enabled" as it always has.
	admin, setAdmin := runner.FwdAdminEnabled, req.Admin != "" || !setDegraded
	switch req.Admin {
	case "enabled", "":
		// "Back to normal service" is what an operator means by enable, so it
		// also withdraws an operator-set degraded — unless this same request
		// said something explicit about health.
		if setAdmin && !setDegraded {
			degraded, setDegraded = false, true
		}
	case "drain":
		admin = runner.FwdAdminDrain
	case "disabled", "down":
		admin = runner.FwdAdminDisabled
	default:
		fail(w, 400, api.KindValidation, "admin must be enabled, drain, or disabled", nil)
		return
	}
	if setDegraded {
		if err := s.engine.SetForwardingDegraded(group, member, degraded, req.Note); err != nil {
			fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
			return
		}
	}
	if setAdmin {
		if err := s.engine.SetForwardingAdmin(group, member, admin, req.Note); err != nil {
			// A request that cannot take effect because the CONFIG drains this
			// member is not a missing member and not a bad request: it is a
			// conflict with committed state, and the operator has to change
			// the config to resolve it. Saying "enabled" instead would be a
			// lie at the moment it matters most.
			var drain engine.ErrForwardingConfigDrain
			if errors.As(err, &drain) {
				fail(w, http.StatusConflict, api.KindConflict, drain.Error(), nil)
				return
			}
			fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
			return
		}
	}
	state := req.Admin
	if state == "" {
		state = "enabled"
	}
	if req.Health != "" {
		state = fwdStateWord(degraded)
	}
	respond(w, 200, map[string]string{"status": "member " + state})
}

// fwdStateWord names the operator's health assertion for the status line.
func fwdStateWord(degraded bool) string {
	if degraded {
		return "degraded"
	}
	return "healthy"
}

// DELETE /v1/forwarding/groups/{group}/members/{member}/admin — back to
// enabled (the config's own `drain` still applies).
func (s *Server) forwardingAdminDelete(w http.ResponseWriter, r *http.Request) {
	group, member := r.PathValue("group"), r.PathValue("member")
	if err := s.engine.SetForwardingDegraded(group, member, false, ""); err != nil {
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	if err := s.engine.SetForwardingAdmin(group, member, runner.FwdAdminEnabled, ""); err != nil {
		var drain engine.ErrForwardingConfigDrain
		if errors.As(err, &drain) {
			fail(w, http.StatusConflict, api.KindConflict, drain.Error(), nil)
			return
		}
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "member enabled"})
}

// POST /v1/forwarding/explain?interface=&src=&dst=&proto=&sport=&dport=
func (s *Server) forwardingExplain(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	dev := q.Get("interface")
	if dev == "" {
		fail(w, 400, api.KindValidation, "interface is required", nil)
		return
	}
	src, err1 := netip.ParseAddr(q.Get("src"))
	dst, err2 := netip.ParseAddr(q.Get("dst"))
	if err1 != nil || err2 != nil {
		fail(w, 400, api.KindValidation, "src and dst must be IP addresses", nil)
		return
	}
	if src.Is4() != dst.Is4() {
		fail(w, 400, api.KindValidation, "src and dst must be the same family", nil)
		return
	}
	proto := uint8(6)
	if p := q.Get("proto"); p != "" {
		n, ok := config.ACLProtoNum(p)
		if !ok {
			fail(w, 400, api.KindValidation, "bad protocol "+p, nil)
			return
		}
		proto = uint8(n)
	}
	// The source port is part of the hash the datapath runs, so without it
	// there is no single answer. Rather than invent one (this used to assume
	// 12345 and then state the result as fact), model a representative port,
	// report the candidate SET, and say the port decides. A protocol with no
	// ports at all — ICMP, anything not TCP/UDP — has a complete tuple already.
	var sport, dport uint16 = 12345, 443
	hasPorts := proto == 6 || proto == 17
	sportGiven := false
	if v, err := strconv.Atoi(q.Get("sport")); err == nil && v > 0 && v < 65536 {
		sport, sportGiven = uint16(v), true
	}
	if v, err := strconv.Atoi(q.Get("dport")); err == nil && v > 0 && v < 65536 {
		dport = uint16(v)
	}
	definite := !hasPorts || sportGiven

	appName := q.Get("application")
	ex, found, err := s.engine.Runner().ExplainForwarding(config.LogicalIf{Device: dev},
		!src.Is4(), src, dst, proto, sport, dport, appName)
	if err != nil {
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	out := api.ForwardingExplain{Interface: dev, Decision: "fib", Definite: definite}
	if sportGiven {
		out.SourcePort = int(sport)
	}
	if !found {
		out.Note = "no forwarding policy is attached to this interface: traffic is routed normally"
		respond(w, 200, out)
		return
	}
	// Name the members the dry run reported, using the same runtime view the
	// show command uses, so the two never disagree about a member's state.
	//
	// Joined by member ID, never by position: the dataplane's list holds the
	// members that made it into the program, while the config view holds every
	// member, and a member the runner could not resolve (its interface is not
	// up, its next-hop is not on-link in the group's table) is missing from the
	// first. Pairing them positionally reports the chosen member under a
	// neighbour's name, which is worse than saying nothing.
	snap := s.engine.Runner().ForwardingStats()
	names := s.engine.Runner().ForwardingMemberNames()
	byName := map[string]runner.FwdMemberSnap{}
	for _, g := range snap.Groups {
		for _, m := range g.Members {
			byName[m.Group+"/"+m.Name] = m
		}
	}
	out.Policy, out.Term, out.Group, out.Decision = ex.Policy, ex.Term, ex.Group, ex.Decision
	prov := s.engine.ForwardingProvenance()
	pv := prov[groupTableOf(s.engine.ActiveConfig().Effective, ex.Group)]
	if ex.EligState != dataplane.EligOff {
		out.EligState = ex.EligState.String()
		out.EligSource, out.EligDetail = pv.Source, pv.Detail
	}
	for _, m := range ex.Members {
		mi := api.ForwardingExplainMember{Chosen: definite && m.Chosen,
			EligBound: m.EligBound, EligReason: m.Elig.String()}
		if full, ok := byName[names[m.ID]]; ok && m.EligBound {
			mi.EligPeer = peerLabel(full.EligPeerName, full.EligTarget)
			mi.EligSession = eligSessionName(true, pv, full.EligTarget)
		}
		// A gated group has no bucket table, so candidacy comes from the gate.
		mi.Candidate = m.Buckets > 0 || (m.EligBound && m.Elig.Eligible() && m.Live)
		// The share comes from THIS query's family (ex.Buckets is that
		// family's table), not from the snapshot's IPv4-only column.
		if ex.Buckets > 0 {
			mi.SharePct = m.Buckets * 100 / ex.Buckets
		}
		if full, ok := byName[names[m.ID]]; ok {
			mi.Name = full.Name
			mi.State = full.State.String()
			if full.State != runner.FwdStateActive {
				mi.Why = full.HealthReason
				if mi.Why == "" {
					mi.Why = full.AdminReason
				}
				if mi.Why == "" {
					mi.Why = full.State.String()
				}
			}
		}
		if mi.Name == "" {
			mi.Name = fmt.Sprintf("member-%d", m.ID) // unnamed rather than misnamed
		}
		if !m.Live && mi.Why == "" {
			mi.Why = "cannot carry this address family"
		}
		// The eligibility answer outranks a stale health string when it is the
		// reason this member is not a candidate: it is the more specific fact,
		// and it names the destination the operator asked about.
		if m.EligBound && !m.Elig.Eligible() {
			mi.Why = eligWhy(m.Elig)
		}
		if mi.Chosen {
			out.Member = mi.Name
		}
		out.Members = append(out.Members, mi)
	}
	if out.Term == "" {
		out.Note = "no term matched: this flow is routed normally"
	}
	if !definite && out.Decision == "member" {
		var cands []string
		for i := range out.Members {
			if out.Members[i].Candidate {
				cands = append(cands, out.Members[i].Name)
			}
		}
		if len(cands) == 1 {
			// One candidate: the source port cannot change the answer, so the
			// tuple being incomplete does not make the result uncertain.
			out.Definite, out.Member = true, cands[0]
			for i := range out.Members {
				out.Members[i].Chosen = out.Members[i].Candidate
			}
		} else {
			out.Note = "no source port given, and the source port is part of the hash: " +
				"this flow takes one of " + strings.Join(cands, ", ") +
				" in proportion to the shares below. Pass sport for a single concrete answer."
		}
	}
	respond(w, 200, out)
}

// eligWhy turns a per-destination eligibility refusal into the sentence an
// operator needs. The three are kept apart deliberately: they look identical in
// traffic terms and have completely different causes.
func eligWhy(r dataplane.FwdEligReason) string {
	switch r {
	case dataplane.FwdEligNoPath:
		return "no accepted BGP path to this destination from this member"
	case dataplane.FwdEligNoData:
		return "no eligibility data yet: nothing has been learned for this table"
	case dataplane.FwdEligExpired:
		return "eligibility data expired: the route provenance feed was lost"
	}
	return ""
}

// eligBindingName says HOW a member is bound, which an operator needs when a
// binding is not matching: an inferred one is a guess from the next-hop that a
// route server or a multihop peer can defeat, and the fix is an explicit
// bgp-neighbor.
func eligBindingName(bound, explicit bool) string {
	switch {
	case !bound:
		return ""
	case explicit:
		return "explicit"
	}
	return "inferred"
}

func eligCoverageName(bound bool, c dataplane.EligCoverage) string {
	if !bound {
		return ""
	}
	return c.String()
}

// eligSessionName is the bound peer's SESSION state, which the provenance
// source reports and which is not the provenance's own freshness.
func eligSessionName(bound bool, pv engine.FwdProvenance, target string) string {
	if !bound || target == "" {
		return ""
	}
	a, err := netip.ParseAddr(target)
	if err != nil {
		return ""
	}
	return pv.Sessions[a]
}

func eligStateName(bound bool, s dataplane.EligState) string {
	if !bound {
		return ""
	}
	return s.String()
}

// groupTableOf is the routing table a forwarding group resolves in, "" for no
// such group.
func groupTableOf(cfg *config.Config, group string) string {
	if group == "" || cfg == nil {
		return ""
	}
	if g := cfg.Forwarding.Groups[group]; g != nil {
		return config.GroupTable(g)
	}
	return ""
}

// peerLabel renders a BGP peer the way an operator wrote it: the name they gave
// it, with the address it resolves to, so the label is never something they have
// to look up separately.
func peerLabel(name, addr string) string {
	switch {
	case addr == "":
		return ""
	case name == "":
		return addr
	}
	return name + " (" + addr + ")"
}
