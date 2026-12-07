package dataplane

// Intent-Based Forwarding: the dataplane half (docs/DESIGN-IBF.md).
//
// A forwarding policy is a compiled term list attached to an ingress logical
// interface. Its terms use the same matcher as an ACL (aclMatchIndex), but its
// action is a forwarding GROUP rather than a verdict. A group is a set of
// members — an egress next-hop, tunnel, ECMP set or labelled path, each a
// forwarding handle — plus a bucket table that spreads new flows over the
// eligible ones in proportion to their weights.
//
// Three properties carry the design:
//
//   - The decision is COMPLETE and it is HELD. A tracked flow's decision (normal
//     FIB, drop, or a member) is taken once, on its first packet, and stored on
//     its flow record. It is revisited only when the chosen member stops being
//     usable. A flow never drifts between routed and policy-forwarded because a
//     later packet would have matched differently.
//   - Member IDENTITY is stable. An id belongs to a (group, member name) with a
//     given target for as long as it exists, so changing a weight, or adding or
//     removing some OTHER member, moves nothing. Ids are never recycled onto a
//     different target, so a stale decision fails its liveness check and
//     re-decides instead of forwarding somewhere new.
//   - The selection is carried to the lookup node as a TYPED handle
//     (fwdMemberSel), never as "NextHop happens to be non-zero": decapsulated
//     packets re-enter ip4-input with a stale adjacency index in that field.

// Reserved decision values. Everything from fwdMemberBase up is a member id.
//
// The split between fwdUseFIB and fwdUseFallbackFIB is load-bearing, and both
// render identically on the wire. It records WHY the packet is being routed
// normally:
//
//   - fwdUseFIB is a POLICY decision — no term matched, or one matched and said
//     `forward fib`. It is the right answer for as long as the policy stands,
//     so the flow is pinned to it and never asks again.
//   - fwdUseFallbackFIB and fwdUseDrop are what a group did when it had nothing
//     eligible to offer. That is a statement about a MOMENT, not about the
//     flow: the moment a member becomes eligible, the honest answer changes.
//     Both are therefore PROVISIONAL (fwdDecProvisional) and re-decide.
//
// Collapsing the two would pin a flow to the fallback for its whole life —
// with `fallback drop`, blackholing every flow opened before the first
// provenance sync, for ever, while new flows forward fine.
const (
	fwdUndecided      uint16 = 0
	fwdUseFIB         uint16 = 1 // routed normally BY POLICY: matched nothing, or a term said so
	fwdUseDrop        uint16 = 2 // `fallback drop` with no eligible member (provisional)
	fwdUseFallbackFIB uint16 = 3 // `fallback fib` with no eligible member (provisional)
	fwdMemberBase     uint16 = 4
)

// fwdDecProvisional reports whether a decision was a group's fallback taken for
// want of an eligible member, rather than an answer the policy actually gave.
// Such a decision is re-evaluated on the flow's next packet, so that a flow
// which opened during a gap recovers the moment the gap closes.
//
// The cost is bounded to exactly the flows that are already not being steered:
// while the group stays empty they re-walk the policy per packet, which is what
// an undecided flow costs anyway, and they pin the instant a member appears.
func fwdDecProvisional(dec uint16) bool {
	return dec == fwdUseDrop || dec == fwdUseFallbackFIB
}

// FwdMemberBase is the first id the control plane may hand out; everything
// below it is a reserved decision value.
const FwdMemberBase = fwdMemberBase

// fwdDecAppBound rides the TOP BIT of a stored decision and means: this
// decision was taken with the application question SETTLED — either the flow's
// classification is final, or the policy asks no application question at all.
//
// It is what makes application steering bind LATE and exactly ONCE
// (docs/DESIGN-IBF.md). A flow decided before its application was known carries
// the bit clear; the first forward packet after the classifier settles walks the
// policy one more time, and the walk's result is stored WITH the bit, after
// which the flow is pinned like any other.
//
// In the decision's top bit rather than anywhere else because there was nowhere
// else: pktFields is 36 bytes with no padding and one more field costs four
// bytes and a zeroing store on every packet, and the flow record has no spare
// word either. The decision is a uint16 holding 0, 1, 2 or a member id bounded
// by the configured member count, so bit 15 was free — and living in the same
// word means the flag and the decision it qualifies are written by one CAS and
// can never be read out of step.
//
// FwdMemberMax is the ceiling that keeps it true.
const (
	fwdDecAppBound uint16 = 0x8000
	fwdMemberMax   uint16 = fwdDecAppBound - 1
)

// FwdMemberMax is the highest member id the control plane may hand out.
const FwdMemberMax = fwdMemberMax

// validFwdMemberID reports whether id can be stored as a forwarding-member
// decision. Values below fwdMemberBase are reserved decisions, while values
// above fwdMemberMax overlap the app-bound flag in a stored fwdWord.
func validFwdMemberID(id uint16) bool {
	return id >= fwdMemberBase && id <= fwdMemberMax
}

// fwdWord is a STORED forwarding decision: the decision itself in the low bits
// and the app-bound flag in the top one, as they live in the flow record and
// travel through the CAS together.
//
// It is a distinct type on purpose. The flag shares a uint16 with member ids,
// so a word read as a decision without stripping it is a member that does not
// exist -- and the only thing standing between that and a wrong forwarding
// decision used to be four call sites remembering to call a helper. Now the
// compiler will not let a word be used where a decision is wanted: every
// interpreting site has to say .decision() or .appBound(), and the ones that
// merely CARRY the word (the commit's CAS, the lookup's read) pass it whole.
type fwdWord uint16

// decision is the forwarding decision without the flag: fwdUndecided,
// fwdUseFIB, fwdUseDrop, fwdUseFallbackFIB, or a member id.
func (w fwdWord) decision() uint16 { return uint16(w) &^ fwdDecAppBound }

// appBound reports whether this decision was taken with the application
// question settled, which is what stops it being asked again.
func (w fwdWord) appBound() bool { return uint16(w)&fwdDecAppBound != 0 }

// undecided reports whether nothing has been decided for this flow yet.
func (w fwdWord) undecided() bool { return w.decision() == fwdUndecided }

// fwdWordOf packs a decision and the flag into a storable word.
func fwdWordOf(dec uint16, appBound bool) fwdWord {
	if appBound {
		dec |= fwdDecAppBound
	}
	return fwdWord(dec)
}

// fwdMember is one egress member as the datapath sees it. The control plane
// owns the id space and hands over the whole set on every change.
type fwdMember struct {
	// handle / handle6 are this member's forwarding handles PER FAMILY: an
	// adjacency, a load-balance, or an MPLS label object. A next-hop member
	// fills only its own family and leaves the other 0; a tunnel member fills
	// both, because a tunnel carries either.
	//
	// One handle for both families is not enough: an adjacency's prebuilt L2
	// carries the family's ethertype, so forwarding an IPv6 packet through an
	// IPv4 member's adjacency puts 0x0800 on an IPv6 frame and corrupts it on
	// the wire.
	handle  uint32
	handle6 uint32
	ifID    uint16 // egress logical interface, for observability
	// live is the check-on-use bit: false means a flow decided onto this
	// member must re-decide on its next packet (the member went down, or was
	// removed). Draining members stay live — they keep their flows and only
	// leave the bucket table.
	live bool
	// eligTab selects this member's per-destination eligibility view
	// (fwd_elig.go); eligBit is its target bit within that view, or 0 when the
	// member is not bound and is therefore never gated.
	//
	// Both fit in what was already padding: the struct closes at 32 bytes
	// either way, so the field fwdMemberLive already loads brings the gate's
	// inputs with it and the common case costs no extra memory traffic at all.
	eligTab     uint8
	eligBit     uint32
	pkts, bytes uint64
}

// eligibleFor reports whether this member may carry a destination. An unbound
// member (eligBit 0) always may; a bound one must have an accepted path.
func (dp *Dataplane) memberEligible(m *fwdMember, v6 bool, dst4 uint32, dst6 *IP6) bool {
	if m.eligBit == 0 {
		return true
	}
	return dp.eligView(m.eligTab).eligibleFor(m.eligBit, v6, dst4, dst6)
}

// handleFor returns the member's handle for a packet family, or 0 when the
// member cannot carry it.
func (m *fwdMember) handleFor(v6 bool) uint32 {
	if v6 {
		return m.handle6
	}
	return m.handle
}

// fwdGroupState is a group's per-worker selection state.
type fwdGroupState struct {
	name string
	// members is every member of the group in config order, eligible or not:
	// an operator asking why traffic is not using ISP B needs to see B listed
	// as drained, not to find it missing from the output.
	members []uint16
	// buckets / buckets6 hold member ids, apportioned over the members that
	// are ELIGIBLE and can carry that family, by weight. Draining, disabled
	// and down members are EXCLUDED rather than given weight 0: the
	// apportionment floors every member at one bucket, so a zero weight would
	// still take one bucket's worth of new flows.
	//
	// The tables are per family because a group may legitimately mix an IPv4
	// member with an IPv6 one; a v6 packet must never be offered a v4-only
	// member. An empty table for a family means this group has nothing to
	// carry it, and the fallback applies.
	buckets  []uint16
	buckets6 []uint16
	// fallbackDrop chooses what happens when no member is eligible: drop, or
	// (the default) fall back to normal routing.
	fallbackDrop bool
	// gated marks a group whose selection is filtered per destination
	// (`bgp-eligibility`). Its bucket tables are not used: which members are
	// candidates depends on where the packet is going, which a pre-expanded
	// table has already thrown away.
	gated bool
	// sel / selW (and the v6 pair) are the admin- and health-eligible members
	// and their weights — the candidate set the per-destination filter selects
	// from. Populated only for a gated group.
	sel, sel6   []uint16
	selW, selW6 []uint16
	// counters, per worker
	fallbacks uint64 // matched here, no member eligible, routed normally
	drops     uint64 // matched here, no member eligible, dropped
	hits      uint64 // FLOWS decided onto a member of this group
	upkts     uint64 // packets steered with no flow behind them (untracked path)
}

// fwdPolicyState is one compiled policy. rules is an ordinary compiled ACL so
// the matcher, the TSS backend and the re-check fields are literally the same
// code; decisions[i] is what term i does.
type fwdPolicyState struct {
	name   string
	ca     *compiledACL
	groups []int32 // parallel to ca.rules: group index, or -1 for `forward fib`
	// hits counts DECISIONS: one per flow that this term routed. upkts counts
	// packets steered by this term with no flow behind them (the flow table is
	// off, or the packet is a later fragment). They are separate because an
	// operator reading a column headed FLOWS must not be shown packets.
	hits  []uint64
	upkts []uint64
	// hasApps is true when some term of this policy matches on application
	// identity. It gates late binding (fwdPre): a policy that asks no
	// application question never re-walks a decided flow, and pays one test.
	hasApps bool
}

// fwdState is the worker's whole IBF program. nil = the feature is not
// configured and nothing on the packet path looks at it.
type fwdState struct {
	byIf    []*fwdPolicyState // logical ifID -> policy, nil where none is attached
	groups  []fwdGroupState
	members []fwdMember // indexed by member id (0..2 are the reserved decisions)
	// noMember counts packets whose group had nothing eligible and whose
	// group said drop. Kept next to the per-group counter so a `show` can
	// answer "is anything being dropped by policy" with one read.
	noMember uint64
	// redecided counts flows whose member stopped being live and had to choose
	// again. A rising number means member churn, not a bug.
	redecided uint64
	// appResteered counts flows MOVED by late-bound application intent: the
	// classifier named the application and the policy then chose a different
	// member. Deliberately not folded into redecided — that one is a failure
	// (a path went away), this one is the feature doing its job, and an
	// operator reads them for opposite reasons. A flow whose application
	// resolves to the member it was already on is not counted here: nothing
	// moved.
	appResteered uint64

	// appRewalks counts every late-binding re-walk, whether or not it changed
	// anything. It is what reconciles the per-term FLOWS column: a re-walk
	// counts a term hit a second time for the SAME flow, so the excess of
	// summed term hits over unique flows is this number -- not appResteered,
	// which counts only the re-walks that actually moved the flow.
	appRewalks uint64
}

// --- configuration ---------------------------------------------------------

// FwdMemberSpec is one resolved member: WHERE it sends traffic, plus the
// runtime eligibility the control plane computed from admin state and health.
//
// It names a next-hop rather than carrying a forwarding handle because
// adjacencies are per-worker state: each worker resolves its own, exactly as it
// does for a route's next-hop, and refcounts it for as long as the member
// exists (the load balancer's backend adjacencies work the same way).
type FwdMemberSpec struct {
	ID uint16 // >= fwdMemberBase, stable for this member's identity
	// NextHop / NextHop6 is the address to forward to; Tunnel instead sends
	// into IfID's tunnel, which has no next-hop to resolve.
	NextHop  uint32
	NextHop6 IP6
	V6       bool
	Tunnel   bool
	IfID     uint16
	Live     bool // usable by flows already decided onto it
	Eligible bool // may take NEW flows (live, and neither draining nor down)
	Weight   uint16
	// EligTab / EligBit bind this member to per-destination eligibility. Bit 0
	// means unbound: the member's group did not opt in, or it has no binding,
	// and it is never gated on a destination.
	EligTab uint8
	EligBit uint32
}

// FwdGroupSpec is one resolved group.
type FwdGroupSpec struct {
	Name         string
	Members      []FwdMemberSpec
	FallbackDrop bool
	// Gated turns on per-destination eligibility filtering for this group
	// (`bgp-eligibility`).
	Gated bool
}

// FwdPolicySpec is one resolved policy: the same rule specs an ACL filter is
// built from, plus per-term forwarding actions.
type FwdPolicySpec struct {
	Name  string
	Rules []ACLRuleSpec
	// Groups is parallel to Rules: the index into FwdConfig.Groups a matching
	// term forwards to, or -1 for `forward fib`.
	Groups []int32
}

// FwdConfig is the whole resolved program handed to a worker.
type FwdConfig struct {
	Groups   []FwdGroupSpec
	Policies []FwdPolicySpec
	Attach   map[uint16]string // logical ifID -> policy name
	MaxIf    uint16
}

// Empty reports whether this config forwards anything.
func (c FwdConfig) Empty() bool { return len(c.Policies) == 0 || len(c.Attach) == 0 }

// SetForwarding installs the IBF program on this worker, called through the
// runner mailbox between vectors like every other program swap.
func (dp *Dataplane) SetForwarding(c FwdConfig) {
	// The previous program, kept only long enough to carry its counters into
	// the new one. Every push rebuilds this state from scratch — a commit, a
	// link flap, a drain — and an operator watching a member during exactly
	// those events must not see its packet count restart at zero. The counters
	// are exported as Prometheus `_total` series, which must never go
	// backwards. Member ids are stable across commits by design (see the
	// runner's allocator), so an id is the right key to carry them on.
	old := dp.fwd
	// Release the previous generation's adjacencies before building the new
	// one, so FIB churn cannot free a member's adjacency out from under a
	// bucket table (the SetLB contract).
	if old != nil {
		for i := range old.members {
			dp.adjRelease(old.members[i].handle)
			dp.adjRelease(old.members[i].handle6)
		}
	}
	if c.Empty() {
		dp.fwd = nil
		return
	}
	st := &fwdState{}
	if old != nil {
		st.noMember, st.redecided, st.appResteered = old.noMember, old.redecided, old.appResteered
		st.appRewalks = old.appRewalks
	}
	maxID := uint16(fwdMemberBase)
	for _, g := range c.Groups {
		for _, m := range g.Members {
			// The control plane allocates only valid member ids. Keep the same
			// check at the dataplane boundary: reserved decision values would be
			// interpreted as fib/drop, and ids above the ceiling overlap the
			// app-bound flag.
			if !validFwdMemberID(m.ID) {
				continue
			}
			if m.ID > maxID {
				maxID = m.ID
			}
		}
	}
	// int(maxID)+1, not maxID+1: the id space is 16 bits and the top id is a
	// legal one, so the uint16 sum wraps to 0 and hands every later index a
	// zero-length slice. That fault surfaced as an out-of-range panic inside a
	// stats call, which the worker recovers — and a recovered panic used to
	// leave the control plane wedged.
	st.members = make([]fwdMember, int(maxID)+1)
	// Resolve each member id ONCE, and retain its adjacency once. The retain
	// has to be per SLOT rather than per spec because the release loop above is
	// per slot: an id named by two groups (or twice by one) would otherwise
	// take two references and give back one, leaking one adjacency reference
	// per commit. A slot count cannot see that — a member shares its adjacency
	// with the route to the same next-hop, so nothing is ever freed to notice.
	resolved := make([]bool, int(maxID)+1)
	for _, g := range c.Groups {
		for _, m := range g.Members {
			if !validFwdMemberID(m.ID) || int(m.ID) >= len(st.members) || resolved[m.ID] {
				continue
			}
			resolved[m.ID] = true
			h, h6 := dp.fwdResolve(m)
			// adjRetain(0) is a no-op for the family a member cannot carry.
			dp.adjRetain(h)
			dp.adjRetain(h6)
			nm := fwdMember{handle: h, handle6: h6, ifID: m.IfID,
				live:    m.Live && (h != 0 || h6 != 0),
				eligTab: m.EligTab, eligBit: m.EligBit}
			if old != nil && int(m.ID) < len(old.members) {
				nm.pkts, nm.bytes = old.members[m.ID].pkts, old.members[m.ID].bytes
			}
			st.members[m.ID] = nm
		}
	}
	oldGroups := map[string]*fwdGroupState{}
	if old != nil {
		for i := range old.groups {
			oldGroups[old.groups[i].name] = &old.groups[i]
		}
	}
	byName := map[string]int{}
	for gi, g := range c.Groups {
		gs := fwdGroupState{name: g.Name, fallbackDrop: g.FallbackDrop}
		if o := oldGroups[g.Name]; o != nil {
			gs.fallbacks, gs.drops, gs.hits, gs.upkts = o.fallbacks, o.drops, o.hits, o.upkts
		}
		for _, m := range g.Members {
			if !validFwdMemberID(m.ID) || int(m.ID) >= len(st.members) {
				// Keep only ids with a valid slot. Stats and explain index the
				// member table through this normalized list.
				continue
			}
			gs.members = append(gs.members, m.ID)
		}
		var elig, weights, elig6, weights6 []uint16
		for _, m := range g.Members {
			if !m.Eligible || !validFwdMemberID(m.ID) || int(m.ID) >= len(st.members) {
				continue
			}
			w := m.Weight
			if w == 0 {
				w = 1
			}
			// A member joins its family's table only if it has a handle for
			// that family, which is what "the runtime skips wrong-family
			// members" means.
			if st.members[m.ID].handle != 0 {
				elig = append(elig, m.ID)
				weights = append(weights, w)
			}
			if st.members[m.ID].handle6 != 0 {
				elig6 = append(elig6, m.ID)
				weights6 = append(weights6, w)
			}
		}
		if g.Gated {
			// Keep the candidates rather than expanding them: the eligible set
			// is not known until a destination is.
			gs.gated = true
			gs.sel, gs.selW = elig, weights
			gs.sel6, gs.selW6 = elig6, weights6
		} else {
			gs.buckets = fwdBuildBuckets(elig, weights)
			gs.buckets6 = fwdBuildBuckets(elig6, weights6)
		}
		st.groups = append(st.groups, gs)
		byName[g.Name] = gi
	}
	// Per-term counters carry over by NAME, not by position: a term inserted
	// above another must not hand its predecessor's history to it.
	type termKey struct{ policy, term string }
	oldTerms := map[termKey][2]uint64{}
	if old != nil {
		for _, ps := range old.byIf {
			if ps == nil {
				continue
			}
			for i, n := range ps.ca.names {
				oldTerms[termKey{ps.name, n}] = [2]uint64{ps.hits[i], ps.upkts[i]}
			}
		}
	}
	st.byIf = make([]*fwdPolicyState, int(c.MaxIf)+1)
	polByName := map[string]*fwdPolicyState{}
	for _, p := range c.Policies {
		// A policy always consults the flow table: the decision it takes has to
		// be remembered, and the flow record is where it lives.
		ps := &fwdPolicyState{name: p.Name, ca: compileFilter(ACLSpec{Name: p.Name, Rules: p.Rules}, true, nil)}
		// Read off what actually COMPILED rather than off the spec: the two
		// cannot then disagree about whether this policy asks the question.
		for i := range ps.ca.ruleSets {
			if ps.ca.ruleSets[i].apps != nil {
				ps.hasApps = true
				break
			}
		}
		ps.groups = append(ps.groups, p.Groups...)
		ps.hits = make([]uint64, len(p.Rules))
		ps.upkts = make([]uint64, len(p.Rules))
		for i, n := range ps.ca.names {
			if c, ok := oldTerms[termKey{p.Name, n}]; ok {
				ps.hits[i], ps.upkts[i] = c[0], c[1]
			}
		}
		polByName[p.Name] = ps
	}
	for ifID, name := range c.Attach {
		if int(ifID) < len(st.byIf) {
			st.byIf[ifID] = polByName[name]
		}
	}
	dp.fwd = st
}

// fwdResolve turns a member spec into this worker's forwarding handle. A
// next-hop resolves exactly like a static route's (shared per interface and
// address, completed by ARP/ND); a tunnel member collapses to the interface's
// single tunnel adjacency, which needs no resolution at all.
func (dp *Dataplane) fwdResolve(m FwdMemberSpec) (v4, v6 uint32) {
	if m.Tunnel {
		return dp.fwdTunnelAdjs(m.IfID)
	}
	if m.V6 {
		return 0, dp.adjacency6ForNexthop(m.NextHop6, m.IfID)
	}
	return dp.adjacencyForNexthop(m.NextHop, m.IfID), 0
}

// fwdTunnelAdjs returns a tunnel member's forwarding handles, one per inner
// family. WHICH handle a tunnel uses depends on what kind of tunnel it is, and
// the two kinds are not interchangeable:
//
//   - GRE owns a pair of MIDCHAIN adjacencies that prepend the outer IP + GRE
//     header, one per inner family (the ethertype in the GRE protocol field
//     differs). These are the very adjacencies `route <prefix> { tunnel gre0; }`
//     installs, so a group member and a static route out of one tunnel forward
//     through identical state.
//   - A userspace tunnel (WireGuard, Tailscale) has no encap adjacency: the
//     terminator picks the peer from the packet's own destination, and the
//     adjacency exists only to carry a placeholder L2 header that marks it
//     complete.
//
// Sending a GRE member down the userspace-tunnel path built an adjacency whose
// port was the unset 0xffff. That indexed off the end of the per-port transmit
// array, so every packet panicked its worker, the traffic vanished, and the
// member's counters still reported it as forwarded.
func (dp *Dataplane) fwdTunnelAdjs(ifID uint16) (v4, v6 uint32) {
	if int(ifID) >= len(dp.ifs.entries) {
		return 0, 0
	}
	e := &dp.ifs.entries[ifID]
	if e.greTun != nil {
		return e.greTun.adjV4, e.greTun.adjV6
	}
	if e.userTun {
		return dp.tunnelAdj(ifID, false), dp.tunnelAdj(ifID, true)
	}
	// Not a tunnel this router can forward into by name. No handle means the
	// member is not live, which is far better than forwarding into an
	// adjacency that does not describe a path.
	return 0, 0
}

// fwdBuildBuckets apportions a bucket table over the eligible members by
// weight, reusing the ECMP apportionment (largest remainder, floor of one
// bucket) so a weighted group and a weighted route split traffic the same way.
// No eligible members produces no table, which is what makes the group fall
// back rather than forward into nothing.
func fwdBuildBuckets(ids []uint16, weights []uint16) []uint16 {
	if len(ids) == 0 {
		return nil
	}
	if len(ids) == 1 {
		return []uint16{ids[0]}
	}
	n := lbBuckets
	if w := normWeights(weights, len(ids)); w != nil {
		sum := 0
		for _, x := range w {
			sum += int(x)
		}
		for n < sum && n < lbBucketsMax {
			n *= 2
		}
		counts := lbCounts(n, w)
		out := make([]uint16, 0, n)
		for i, c := range counts {
			for j := 0; j < c; j++ {
				out = append(out, ids[i])
			}
		}
		return out
	}
	// Equal weights: size the table for the member count, exactly as the ECMP
	// path does. A fixed 64 silently gave members 65 and up no bucket at all —
	// they reported `active` and carried nothing.
	n = lbTableSize(len(ids))
	out := make([]uint16, n)
	for i := range out {
		out[i] = ids[i%len(ids)]
	}
	return out
}

// geoNeed reports which geo attributes this policy's terms read, so the classify
// node resolves the union of what the ACL chain and the policy need, once. Safe
// on a nil policy: an interface without one adds nothing.
func (ps *fwdPolicyState) geoNeed() uint8 {
	if ps == nil {
		return 0
	}
	return ps.ca.geoNeed
}

// --- the decision -----------------------------------------------------------

// The decision's lifecycle lives in flow_track.go, deliberately: the record is
// only legitimately readable under the shard lock that the lookup and the
// commit already take, and the codebase has paid for that lesson before (a
// dereference of a cached index between the two reads a record another worker
// may have reclaimed and recycled). flowLookup reads the standing decision into
// pktFields; flowCommit stores or adopts the new one.

// fwdAction is what the classify node must do about forwarding for one packet.
// Naming the four cases keeps the decision's rules in ONE place: they were
// written out twice, once per address family, and the two copies are the sort
// that drift.
type fwdAction uint8

const (
	fwdActNone fwdAction = iota // not permitted, or travelling the reverse direction
	fwdActUse                   // the flow has a usable standing decision: honour it
	fwdActHold                  // the flow predates the policy: leave it routed
	fwdActWalk                  // nothing decided yet: walk the policy and choose
	// fwdActRedecide: there IS a standing decision and it is no longer usable.
	// It walks like fwdActWalk, but the commit must REPLACE rather than adopt:
	// its adopt-or-CAS loop exists to settle a race between two workers opening
	// one flow, and adopting a decision we have just judged unusable would put
	// the flow straight back where it was.
	fwdActRedecide
	// fwdActAppBind: the flow's application has just become known, and its
	// standing decision was taken before that. Walk once more, now that the
	// application can be matched, and store the result with fwdDecAppBound so
	// this happens exactly once for the flow's whole life.
	//
	// Like fwdActRedecide it REPLACES rather than adopts. Unlike it, nothing is
	// wrong: this is the feature working, which is why it moves its own counter
	// (appResteered) and not the failure one (redecided).
	fwdActAppBind
)

// redeciding reports whether an action walks the policy.
func (a fwdAction) walks() bool {
	return a == fwdActWalk || a == fwdActRedecide || a == fwdActAppBind
}

// replaces reports whether the commit must overwrite the standing decision
// rather than adopt another worker's.
func (a fwdAction) replaces() bool { return a == fwdActRedecide || a == fwdActAppBind }

// fwdPre picks the case for this packet, before the flow commit.
//
// pf.fwdDec arrives holding whatever the flow already decided, read under the
// shard lock by flowLookup. An established flow whose member is still usable
// answers from that, without walking the policy or hashing.
//
// Only a PERMITTED packet in the flow's FORWARD direction is steered. A reply
// travels the other way, so applying the flow's decision to it would send it
// back out the member the flow leaves by, away from the host waiting for it —
// reachable whenever one policy is attached to both sides.
func fwdPre[A flowAddr[A]](dp *Dataplane, tr *flowTrackG[A], pf *pktFields, permitted, v6, hasApps bool,
	dst4 uint32, dst6 *IP6) fwdAction {
	if !permitted || tr.rev {
		return fwdActNone
	}
	switch {
	// Late-bound application intent, before anything else: a decision taken
	// while the flow was still being classified is provisional by construction,
	// however usable its member still is. hasApps is false for every policy
	// that asks no application question, which is one predicted-false test.
	case !pf.fwdDec.undecided() && hasApps && pf.appFinal && !pf.fwdDec.appBound():
		if !dp.fwdMemberUsable(pf.fwdDec.decision(), v6, dst4, dst6) {
			// The member also stopped being a valid path on this very packet.
			// Both roads lead to one walk, and that walk binds the application
			// either way (fwdWalkBind stamps the flag whenever the question is
			// settled) -- so the only thing at stake is WHICH counter moves.
			// The failure is the reason the flow is moving, and the two
			// counters exist precisely so that a failure is never filed as the
			// feature working. Costs one extra test, once per flow.
			return fwdActRedecide
		}
		return fwdActAppBind
	case !pf.fwdDec.undecided() && dp.fwdMemberUsable(pf.fwdDec.decision(), v6, dst4, dst6):
		return fwdActUse
	case !pf.fwdDec.undecided():
		return fwdActRedecide
	case tr.valid && tr.idx != idxNil:
		// The flow exists and has decided NOTHING, so it predates the policy
		// (or was opened by a packet travelling the other way). It is already
		// flowing; leave it routed and record that, rather than moving a
		// conversation that is mid-life.
		//
		// A flow that HAS decided and whose member is no longer usable is the
		// other case entirely: it walks, which is the one time a decision is
		// ever revisited.
		return fwdActHold
	}
	return fwdActWalk
}

// fwdWalk turns a match index into a decision. A term that matched but forwards
// to `fib`, and a packet that matched no term at all, both mean "route this
// normally" — the difference is only in which counter moves.
// tracked separates the two things this can be counting. A tracked packet is
// deciding a FLOW, and that is what an operator reading a column headed FLOWS
// expects. An untracked one (no flow table, a later fragment, an ICMP error, a
// full table) is deciding only itself, and counting it in the same column made
// the number silently mean packets for some traffic and flows for the rest.
func (dp *Dataplane) fwdWalk(ps *fwdPolicyState, idx int, flow uint32, v6, tracked bool,
	dst4 uint32, dst6 *IP6) uint16 {
	if idx < 0 {
		return fwdUseFIB
	}
	if tracked {
		ps.hits[idx]++
	} else {
		ps.upkts[idx]++
	}
	return dp.fwdDecide(ps, idx, flow, v6, tracked, dst4, dst6)
}

// fwdWalkBind is fwdWalk plus the app-bound flag: the decision is stamped with
// fwdDecAppBound when the application question is settled for this flow, which
// is what stops it being asked again.
//
// "Settled" is deliberately generous. It covers a classification that finished
// (classified OR finally unknown), and it covers a policy that asks no
// application question at all — so a policy edited LATER to add an application
// term leaves flows already running alone, which is the rule every other
// forwarding edit follows.
func (dp *Dataplane) fwdWalkBind(ps *fwdPolicyState, idx int, flow uint32, v6, tracked bool,
	dst4 uint32, dst6 *IP6, pf *pktFields) fwdWord {
	dec := dp.fwdWalk(ps, idx, flow, v6, tracked, dst4, dst6)
	return fwdWordOf(dec, !ps.hasApps || pf.appFinal)
}

// fwdDecideStateless is the untracked path: no flow record, so no decision can
// be stored, and the same hash decides the packet directly.
func (dp *Dataplane) fwdDecideStateless(ps *fwdPolicyState, m *PacketBuffer, src, dst uint32,
	proto uint16, pf *pktFields, flow uint32) uint16 {
	return dp.fwdWalk(ps, aclMatchIndex(ps.ca, src, dst, proto, pf), flow, false, false, dst, nil)
}

// fwdDecideStateless6 is the IPv6 twin.
func (dp *Dataplane) fwdDecideStateless6(ps *fwdPolicyState, m *PacketBuffer, src, dst IP6,
	proto uint16, pf *pktFields, flow uint32) uint16 {
	return dp.fwdWalk(ps, aclMatchIndex6(ps.ca, src, dst, proto, pf), flow, true, false, 0, &dst)
}

// fwdPolicyFor returns the policy attached to an ingress interface, or nil.
func (dp *Dataplane) fwdPolicyFor(ifID uint16) *fwdPolicyState {
	st := dp.fwd
	if st == nil || int(ifID) >= len(st.byIf) {
		return nil
	}
	return st.byIf[ifID]
}

// fwdDecide turns a matched term into a decision: a member id, or fwdUseFIB /
// fwdUseDrop. flow is the packet's 5-tuple hash, so the member a new flow lands
// on is the same one an untracked packet of that tuple would take.
func (dp *Dataplane) fwdDecide(ps *fwdPolicyState, idx int, flow uint32, v6, tracked bool,
	dst4 uint32, dst6 *IP6) uint16 {
	st := dp.fwd
	gi := ps.groups[idx]
	if gi < 0 || int(gi) >= len(st.groups) {
		return fwdUseFIB
	}
	g := &st.groups[gi]
	var chosen uint16
	if g.gated {
		chosen = dp.pickEligible(g, st, flow, v6, dst4, dst6)
	} else if buckets := g.buckets; !v6 && len(buckets) != 0 {
		chosen = buckets[flow%uint32(len(buckets))]
	} else if v6 && len(g.buckets6) != 0 {
		chosen = g.buckets6[flow%uint32(len(g.buckets6))]
	}
	if chosen == 0 {
		// Nothing eligible: either the group has no usable member at all, or
		// none of them has a path to this destination. The two are the same
		// forwarding decision and different operational situations, which is
		// what the eligibility state in `show`/`explain` is for.
		if g.fallbackDrop {
			g.drops++
			st.noMember++
			return fwdUseDrop
		}
		g.fallbacks++
		return fwdUseFallbackFIB
	}
	if tracked {
		g.hits++
	} else {
		g.upkts++
	}
	return chosen
}

// pickEligible chooses a member for a gated group: a weighted pick over exactly
// those candidates that hold a path to this destination. 0 = none.
//
// Weights renormalise EXACTLY over the survivors — 50/30/20 with the third
// member ineligible is 62.5/37.5, not the bucket table's rounding — because
// there is no table to round into. Two passes over the candidates rather than
// one plus a scratch array: the sets are small (a handful of members), the
// common answer comes out of the ALL mask without touching the trie at all, and
// the alternative is a bitmask that silently caps a group's size.
func (dp *Dataplane) pickEligible(g *fwdGroupState, st *fwdState, flow uint32, v6 bool,
	dst4 uint32, dst6 *IP6) uint16 {
	sel, w := g.sel, g.selW
	if v6 {
		sel, w = g.sel6, g.selW6
	}
	total := uint32(0)
	for i, id := range sel {
		if dp.memberEligible(&st.members[id], v6, dst4, dst6) {
			total += uint32(w[i])
		}
	}
	if total == 0 {
		return 0
	}
	pick := flow % total
	for i, id := range sel {
		if !dp.memberEligible(&st.members[id], v6, dst4, dst6) {
			continue
		}
		if pick < uint32(w[i]) {
			return id
		}
		pick -= uint32(w[i])
	}
	return sel[len(sel)-1] // unreachable: the weights summed to total
}

// fwdApply records the selection on the packet: the member's handle is carried
// to the lookup node as a kind-7 tagged value in NextHop, which the lookup
// honours only for a destination that is not local to this router.
func (dp *Dataplane) fwdApply(m *PacketBuffer, dec uint16, v6 bool) (drop bool) {
	st := dp.fwd
	switch {
	case dec == fwdUseDrop:
		return true
	case dec < fwdMemberBase || int(dec) >= len(st.members):
		return false
	}
	mem := &st.members[dec]
	if !mem.live || mem.handleFor(v6) == 0 {
		return false // decided onto a member that is gone: route normally this packet
	}
	// Deliberately NOT counted here. This is where the member is SELECTED; the
	// packet has not left through it yet, and the lookup node may still route
	// it elsewhere (it is addressed to this router, or the table blackholes
	// it). fwdOverride counts at the point the handle is actually used.
	m.NextHop = fwdMake(fwdMemberSel, uint32(dec))
	return false
}

// fwdMemberLive reports whether a decision is still worth keeping, ignoring
// where the packet is going: a live member, or a policy `fib`. A provisional
// fallback is not — see fwdDecProvisional.
//
// Used where the destination is not in hand — the flow commit's adopt-or-CAS
// loop, which is choosing between two workers' concurrent decisions for the
// SAME flow, and therefore for the same destination: whatever one worker
// decided, the other would have decided too.
func (dp *Dataplane) fwdMemberLive(dec uint16, v6 bool) bool {
	st := dp.fwd
	if fwdDecProvisional(dec) {
		return false // provisional: worth replacing, never worth adopting
	}
	if dec < fwdMemberBase {
		return true
	}
	return int(dec) < len(st.members) && st.members[dec].live &&
		st.members[dec].handleFor(v6) != 0
}

// fwdMemberUsable is fwdMemberLive plus the per-destination question: does this
// member still hold a path to where this flow is going? A pinned flow whose
// member stops being a valid path for its destination re-decides on its next
// packet, exactly as one whose member went down does — route eligibility is a
// correctness property, not a preference applied only to new flows.
//
// The cost is the point. A member that is not bound, or that holds a path
// everywhere, answers from the byte and the mask already loaded beside `live`;
// only a member whose coverage genuinely differs somewhere reaches the trie.
func (dp *Dataplane) fwdMemberUsable(dec uint16, v6 bool, dst4 uint32, dst6 *IP6) bool {
	st := dp.fwd
	if fwdDecProvisional(dec) {
		// The group had nothing eligible when this flow was decided. Ask again:
		// eligibility is a correctness property in BOTH directions, and a flow
		// that opened during a gap must recover when the gap closes.
		return false
	}
	if dec < fwdMemberBase {
		return true
	}
	if int(dec) >= len(st.members) {
		return false
	}
	m := &st.members[dec]
	return m.live && m.handleFor(v6) != 0 && dp.memberEligible(m, v6, dst4, dst6)
}

// fwdMemberFor resolves a member pre-selection tag to its member, or nil when
// the tag is not a pre-selection or the member has gone away since the classify
// node ran.
//
// The kind is checked for what it IS rather than inferred from the value being
// large. The lookup nodes reach this through a `>= fwdMemberSelMin` compare,
// which is only equivalent while fwdMemberSel is the highest kind in use; the
// day a kind 8 is added, that compare would start handing this function some
// other object's index to read as a member id.
func (dp *Dataplane) fwdMemberFor(tag uint32) *fwdMember {
	st := dp.fwd
	if st == nil || fwdKind(tag) != fwdMemberSel {
		return nil
	}
	id := fwdIndex(tag)
	if id < uint32(fwdMemberBase) || int(id) >= len(st.members) {
		return nil
	}
	mem := &st.members[id]
	if !mem.live {
		return nil
	}
	return mem
}

// fwdOverride applies a member pre-selection to a lookup result. It is called
// from every lookup body (ip4LookupFn, its staged and scalar twins, and
// ip6LookupFn) after the trie walk and the next-table loop, and before the
// discard/object tail.
//
// The trie is still walked, deliberately, because two lookup results outrank a
// forwarding policy and both are only visible after the walk:
//
//   - LOCAL delivery. Local is decided from the FIB leaf in the rewrite node, so
//     a pre-selection that skipped the lookup would send a packet addressed to
//     this router's own address out of an upstream.
//   - An explicit DISCARD route. A blackhole is a deliberate instruction that a
//     destination must not be reached — remotely-triggered blackholing is the
//     standard way to absorb an attack — and a policy that quietly carried that
//     traffic out of an upstream would turn a mitigation into a leak.
//
// A lookup MISS is not in that list and is still overridden: forwarding traffic
// the table has no route for is exactly what a policy is for. Overriding a
// blackhole is left to a future design with an explicit knob, not inferred.
func (dp *Dataplane) fwdOverride(m *PacketBuffer, adj uint32, v6 bool) uint32 {
	tag := m.NextHop
	m.NextHop = 0 // consume it: the tag must never be read as an adjacency
	if adj != 0 {
		if fwdIsObj(adj) {
			if fwdKind(adj) == fwdDrop {
				return adj // explicitly blackholed: the routing table wins
			}
		} else if dp.Adj[adj].Kind == AdjLocal {
			return adj // addressed to this router: policy does not apply
		}
	}
	mem := dp.fwdMemberFor(tag)
	if mem == nil {
		// The member disappeared between the classify node and here (a commit
		// landed in between). Routing normally is the safe answer.
		return adj
	}
	h := mem.handleFor(v6)
	if h == 0 {
		return adj
	}
	// Counted HERE, not at selection: this is the point the packet actually
	// leaves through the member. Counting at selection charged members for
	// packets that the local-delivery and blackhole checks above then sent
	// somewhere else entirely.
	mem.pkts++
	mem.bytes += dp.Pool.LiveLenOf(m)
	return h
}

// --- observability ----------------------------------------------------------

// FwdMemberStat is one member's per-worker counters and its share of the
// group's bucket table (how much of the NEW-flow traffic it is taking).
type FwdMemberStat struct {
	ID       uint16
	IfID     uint16
	Live     bool
	Buckets  int // share of new IPv4 flows
	Buckets6 int // share of new IPv6 flows
	Pkts     uint64
	Bytes    uint64
}

// FwdGroupStat is one group's per-worker view.
type FwdGroupStat struct {
	Name         string
	Buckets      int // v4 table size
	Buckets6     int // v6 table size
	FallbackDrop bool
	Fallbacks    uint64 // matched, no member eligible, routed normally
	Drops        uint64 // matched, no member eligible, dropped
	Hits         uint64 // FLOWS decided onto one of its members
	Upkts        uint64 // packets steered with no flow behind them
	Members      []FwdMemberStat
}

// FwdPolicyStat is one policy's per-term hit counts (a hit is a DECISION, not a
// packet: an established flow answers from its record without walking).
type FwdPolicyStat struct {
	Name  string
	Terms []FwdTermStat
}

// FwdTermStat is one term.
type FwdTermStat struct {
	Name  string
	Group string // "" = forward fib
	Hits  uint64 // flows decided by this term
	Upkts uint64 // packets steered by it with no flow behind them
}

// FwdStats snapshots this worker's forwarding state.
type FwdStats struct {
	Groups    []FwdGroupStat
	Policies  []FwdPolicyStat
	Redecided uint64
	// AppResteered counts flows moved by late-bound application intent, kept
	// apart from Redecided because one is the feature and the other is a
	// failure.
	AppResteered uint64
	// AppRewalks counts every late-binding re-walk, moved or not. It is what
	// makes the per-term FLOWS column add up (see the note `show forwarding`
	// prints).
	AppRewalks uint64
	NoMember   uint64
}

// ForwardingStats returns this worker's counters. Called through ExecEach.
// eligSharesFor is eligShares narrowed to one destination: only the members
// that hold a path to it, weighted as pickEligible weights them. Used by
// explain, where the question is always about a specific destination.
func (dp *Dataplane) eligSharesFor(g *fwdGroupState, v6 bool, dst4 uint32, dst6 *IP6) (int, map[uint16]int) {
	sel, w := g.sel, g.selW
	if v6 {
		sel, w = g.sel6, g.selW6
	}
	out := map[uint16]int{}
	total := 0
	for i, id := range sel {
		if int(id) >= len(dp.fwd.members) || !dp.memberEligible(&dp.fwd.members[id], v6, dst4, dst6) {
			continue
		}
		n := 1
		if i < len(w) && w[i] > 0 {
			n = int(w[i])
		}
		out[id] += n
		total += n
	}
	return total, out
}

// eligShares turns a gated group's candidates and weights into the same
// (total, per-member) shape a bucket table would have produced, so that every
// reader of FwdMemberStat.Buckets keeps working without knowing which kind of
// group it is looking at.
func eligShares(sel, w []uint16) (int, map[uint16]int) {
	out := map[uint16]int{}
	total := 0
	for i, id := range sel {
		n := 1
		if i < len(w) && w[i] > 0 {
			n = int(w[i])
		}
		out[id] += n
		total += n
	}
	return total, out
}

func (dp *Dataplane) ForwardingStats() FwdStats {
	var out FwdStats
	st := dp.fwd
	if st == nil {
		return out
	}
	out.Redecided, out.NoMember, out.AppResteered = st.redecided, st.noMember, st.appResteered
	out.AppRewalks = st.appRewalks
	for gi := range st.groups {
		g := &st.groups[gi]
		gs := FwdGroupStat{Name: g.name,
			FallbackDrop: g.fallbackDrop, Fallbacks: g.fallbacks, Drops: g.drops,
			Hits: g.hits, Upkts: g.upkts}
		// A GATED group has no bucket table -- the eligible set is not known
		// until a destination is, so it keeps candidates and weights and picks
		// per packet (fwdDecide). Reading share out of the absent bucket table
		// reported 0% for every member of every bgp-eligibility group, in the
		// CLI, in explain, and on the share metric, which is worse than
		// useless: enabling the feature blanked the weight split it was
		// supposed to refine. The weights ARE the shares here, so report them
		// in the same units the bucket table would have.
		var counts, counts6 map[uint16]int
		if g.gated {
			gs.Buckets, counts = eligShares(g.sel, g.selW)
			gs.Buckets6, counts6 = eligShares(g.sel6, g.selW6)
		} else {
			gs.Buckets, gs.Buckets6 = len(g.buckets), len(g.buckets6)
			counts, counts6 = map[uint16]int{}, map[uint16]int{}
			for _, id := range g.buckets {
				counts[id]++
			}
			for _, id := range g.buckets6 {
				counts6[id]++
			}
		}
		for _, id := range g.members {
			if !validFwdMemberID(id) || int(id) >= len(st.members) {
				// Defensive read-side check: SetForwarding normalizes this list,
				// but an operational-state request must never panic on bad state.
				continue
			}
			m := &st.members[id]
			gs.Members = append(gs.Members, FwdMemberStat{ID: id, IfID: m.ifID, Live: m.live,
				Buckets: counts[id], Buckets6: counts6[id], Pkts: m.pkts, Bytes: m.bytes})
		}
		out.Groups = append(out.Groups, gs)
	}
	seen := map[*fwdPolicyState]bool{}
	for _, ps := range st.byIf {
		if ps == nil || seen[ps] {
			continue
		}
		seen[ps] = true
		p := FwdPolicyStat{Name: ps.name}
		for i, n := range ps.ca.names {
			g := ""
			if gi := ps.groups[i]; gi >= 0 && int(gi) < len(st.groups) {
				g = st.groups[gi].name
			}
			p.Terms = append(p.Terms, FwdTermStat{Name: n, Group: g, Hits: ps.hits[i], Upkts: ps.upkts[i]})
		}
		out.Policies = append(out.Policies, p)
	}
	return out
}

// explainEligibility answers "is this member a valid path here, and if not,
// why not" for one member and one destination.
func (dp *Dataplane) explainEligibility(m *fwdMember, v6 bool, dst4 uint32, dst6 *IP6) (FwdEligReason, bool) {
	if m.eligBit == 0 {
		return FwdEligNotGated, false
	}
	v := dp.eligView(m.eligTab)
	if v.eligibleFor(m.eligBit, v6, dst4, dst6) {
		return FwdEligHasPath, true
	}
	switch v.state {
	case EligPending, EligOff:
		// EligOff belongs here, not below. It means no table has ever been
		// installed for this member's routing table -- which for a member that
		// IS gated (eligBit != 0, tested above) is the same operator-visible
		// fact as PENDING: nothing has been learned yet. Falling through to
		// NoPath answered a question nobody asked, telling an operator their
		// peer does not carry the destination when the truth is that the
		// router has not been told anything about it.
		return FwdEligNoData, true
	case EligExpired:
		return FwdEligExpired, true
	}
	// Fresh or stale data that simply does not list this member here. Stale is
	// reported at the group level rather than per member: the answer is the
	// last accurate one, and it is a real answer.
	return FwdEligNoPath, true
}

// FwdExplain is the answer to "where would this flow go, and why" — a dry run
// of the policy for one tuple, with the reason every member is or is not a
// candidate. It deliberately reports what it CANNOT know (a dry run has no
// flow, so nothing is established) rather than guessing.
type FwdExplain struct {
	Policy   string
	Term     string // "" = no term matched
	Group    string
	Decision string // "member <name>" | "fib" | "drop"
	MemberID uint16
	// EligState is the freshness of this group's routing table's per-destination
	// eligibility, so a dry run can say whether the answers below are current,
	// being served from a producer that has gone away, or not yet known.
	EligState EligState
	// Buckets is the size of the bucket table FOR THE QUERIED FAMILY, so a
	// caller can turn each member's Buckets into a share of the traffic this
	// query is actually about. Taking the share from the v4 snapshot instead
	// reported IPv4 percentages next to an IPv6 answer.
	Buckets int
	Members []FwdExplainMember
}

// FwdExplainMember is one member's candidacy.
type FwdExplainMember struct {
	ID      uint16
	IfID    uint16
	Live    bool
	Buckets int
	Chosen  bool
	// Elig says whether this member is a valid path for the queried
	// destination, and if not, why not — see FwdEligReason.
	Elig FwdEligReason
	// EligBound is true when the member is gated at all (its group opted in and
	// it has a binding). A member that is not bound is governed by health
	// alone, exactly as before the feature existed.
	EligBound bool
}

// FwdEligReason says why a member is or is not a valid path for one
// destination.
//
// The three "no" answers matter separately even though they produce the same
// forwarding decision — the group falls back either way. "The router has not
// learned any routes yet", "this peer does not carry your destination" and "we
// lost the feed that tells us" are three different problems with three
// different fixes, and an operator staring at dropped traffic needs to know
// which one they have.
type FwdEligReason uint8

const (
	FwdEligNotGated FwdEligReason = iota // not bound: eligibility does not apply
	FwdEligHasPath                       // an accepted path exists for this destination
	FwdEligNoData                        // no eligibility data has ever arrived
	FwdEligNoPath                        // data is current, and this member has no path here
	FwdEligExpired                       // provenance went stale for too long and was dropped
)

func (r FwdEligReason) String() string {
	switch r {
	case FwdEligHasPath:
		return "has-path"
	case FwdEligNoData:
		return "no-eligibility-data"
	case FwdEligNoPath:
		return "no-path-to-destination"
	case FwdEligExpired:
		return "eligibility-expired"
	}
	return "not-gated"
}

// Eligible reports whether this reason permits the member to be selected.
func (r FwdEligReason) Eligible() bool { return r == FwdEligNotGated || r == FwdEligHasPath }

// ExplainForwarding dry-runs the policy attached to ifID for one 5-tuple.
// Called on one worker through Exec: every worker holds the same program, and
// the bucket tables are built identically, so one worker's answer is the
// router's answer.
func (dp *Dataplane) ExplainForwarding(ifID uint16, v6 bool, src, dst uint32, src6, dst6 IP6,
	proto uint8, sport, dport uint16, app AppID) (FwdExplain, bool) {
	ps := dp.fwdPolicyFor(ifID)
	if ps == nil {
		return FwdExplain{}, false
	}
	out := FwdExplain{Policy: ps.name, Decision: "fib"}
	pf := pktFields{sport: sport, dport: dport, hasL4: proto == protoTCP || proto == protoUDP}
	// A dry run has no flow and therefore no classification, so application
	// terms cannot match — which models the flow's FIRST decision, before it is
	// identified. Naming an application models the second one: what the same
	// tuple takes once the classifier has settled. Both are real answers for an
	// application-steered policy, and an operator needs to be able to ask for
	// either without sending traffic.
	if app != AppUnknown {
		pf.appFinal, pf.appID, pf.appMaster = true, app, app
	}
	if g := dp.geo.table.Load(); g != nil && ps.ca.geoNeed != 0 {
		if v6 {
			pf.srcCountry, pf.dstCountry = g.CountryOf6(&src6), g.CountryOf6(&dst6)
			pf.srcASN, pf.dstASN = g.ASNOf6(&src6), g.ASNOf6(&dst6)
		} else {
			pf.srcCountry, pf.dstCountry = g.CountryOf4(src), g.CountryOf4(dst)
			pf.srcASN, pf.dstASN = g.ASNOf4(src), g.ASNOf4(dst)
		}
	}
	idx := -1
	if v6 {
		idx = aclMatchIndex6(ps.ca, src6, dst6, uint16(proto), &pf)
	} else {
		idx = aclMatchIndex(ps.ca, src, dst, uint16(proto), &pf)
	}
	if idx < 0 {
		return out, true // no term matched: normal routing
	}
	out.Term = ps.ca.names[idx]
	gi := ps.groups[idx]
	if gi < 0 || int(gi) >= len(dp.fwd.groups) {
		return out, true // an explicit `forward fib` term
	}
	g := &dp.fwd.groups[gi]
	out.Group = g.name
	buckets := g.buckets
	if v6 {
		buckets = g.buckets6
	}
	out.Buckets = len(buckets)
	counts := map[uint16]int{}
	for _, id := range buckets {
		counts[id]++
	}
	// Literally the same arithmetic the datapath runs (flowHash4/flowHash6
	// call these too), so a dry run cannot drift away from the traffic it is
	// describing. The one thing a dry run cannot know is whether the real
	// packets carry IPv6 extension headers: the datapath hashes on the BASE
	// next-header, so a tuple given as "tcp" is modelled as TCP directly after
	// the fixed header, which is what an operator means by it.
	var flow uint32
	if v6 {
		flow = flowHashFields6(src6, dst6, proto, pf.hasL4, sport, dport)
	} else {
		flow = flowHashFields4(src, dst, proto, pf.hasL4, sport, dport)
	}
	chosen := uint16(0)
	if g.gated {
		// A gated group picks over its candidates, so the dry run must too —
		// the bucket table it would otherwise index is not the one the datapath
		// uses.
		chosen = dp.pickEligible(g, dp.fwd, flow, v6, dst, &dst6)
		// ...and so must the shares. Reading them out of the (empty) bucket
		// table reported 0% for every member of every gated group, including
		// the one explain had just marked as CHOSEN. Here the answer is
		// per-destination and exact: the weights of the members eligible for
		// THIS destination, renormalised over them, which is what the datapath
		// actually rolls against.
		out.Buckets, counts = dp.eligSharesFor(g, v6, dst, &dst6)
	} else if len(buckets) != 0 {
		chosen = buckets[flow%uint32(len(buckets))]
	}
	out.MemberID = chosen
	for _, id := range g.members {
		if !validFwdMemberID(id) || int(id) >= len(dp.fwd.members) {
			// The same read-side check ForwardingStats makes, for the same
			// reason: SetForwarding normalizes this list, and an operator
			// asking a question must still never panic the control plane.
			continue
		}
		m := &dp.fwd.members[id]
		em := FwdExplainMember{ID: id, IfID: m.ifID,
			// A member that cannot carry this family is reported as not live
			// FOR THIS QUERY, which is what the operator is asking about.
			Live:    m.live && m.handleFor(v6) != 0,
			Buckets: counts[id], Chosen: id == chosen && chosen != 0}
		em.Elig, em.EligBound = dp.explainEligibility(m, v6, dst, &dst6)
		if em.EligBound {
			out.EligState = dp.eligView(m.eligTab).state
		}
		out.Members = append(out.Members, em)
	}
	switch {
	case chosen != 0:
		out.Decision = "member"
	case g.fallbackDrop:
		out.Decision = "drop"
	}
	return out, true
}
