package dataplane

// Stateless dual-stack ACLs (docs/DESIGN-ACL.md) — named filters of ordered
// permit/deny/reject terms, attached to interfaces per direction. One filter
// covers both families: a term's address match carries its family (v4/v6/any),
// and the matcher skips terms of the other family.
//
// Four feature nodes, at the two interface edges on each arc:
//
//	acl-input  / acl6-input   pre-lookup (before nat44), on the ingress if
//	acl-output / acl6-output  post-rewrite, on the egress if (from the adj)
//
// The v4 hot loop carries no per-term family check: a v6-only term is compiled
// with an impossible v4 address match, so the existing address compare skips
// it for free.
//
// Both are absent from the graph unless an ACL is attached in that direction,
// so the non-ACL fast path pays nothing. State is per-worker, published
// between batches via the command mailbox, so matching is lock-free and the
// hot path allocates nothing (a stack nexts array + a linear scan).

import (
	"encoding/binary"

	"github.com/atoonk/teraplane/internal/geoip"
)

// aclAnyProto is the wildcard protocol sentinel (real protocols are 0..255).
const aclAnyProto uint16 = 0x100

// aclVerdict is a term's disposition — the terminal outcome of a match
// (docs/DESIGN-ACL-ACTIONS.md). A non-terminal action (count, and later
// policer/mark/mirror) runs first and may downgrade the verdict.
type aclVerdict uint8

const (
	aclContinue      aclVerdict = iota // permit: the packet proceeds
	aclDrop                            // deny: silent drop (ErrACLDeny)
	aclReject                          // deny + notify (ICMP unreachable)
	aclDropMalformed                   // fail-closed drop: unclassifiable IPv6 header chain (ErrIPv6HdrChain)
	// aclDropPreset is a drop whose reason aclEval has already recorded on the
	// buffer: the node must not relabel it acl-deny. Intent-Based Forwarding
	// uses it for `fallback drop` (ErrNoForwardingMember), which is a
	// forwarding decision, not a security verdict, and an operator reading
	// `show counters` needs to see which one happened.
	aclDropPreset
)

// Exported disposition codes for the runner's resolved ACLRuleSpec.
const (
	ACLPermit = uint8(aclContinue)
	ACLDeny   = uint8(aclDrop)
	ACLReject = uint8(aclReject)
)

// aclAction is one non-terminal action executed on a match, in order, before
// the term's disposition is reported. Only `count` exists today; policer,
// mark, mirror, and nat-exempt slot in here (docs/DESIGN-ACL-ACTIONS.md).
type aclAction struct {
	kind uint8 // aclActCount | aclActPolicer
	arg  int   // count: index into aclState.counters; policer: index into aclState.policers
}

const (
	aclActCount   uint8 = 0
	aclActPolicer uint8 = 1
)

// aclPolicer is a per-worker single-rate token bucket (docs/DESIGN-ACL-ACTIONS.md).
// A matching term charges it: m.Length bytes for a byte-rate policer, or 1 for a
// PACKET-rate (pps) policer — the DDoS-critical mode, since floods are high-pps
// small-packet. If the bucket lacks tokens the packet is over-rate and its
// disposition downgrades to drop. Refilled from the per-batch cached clock
// (dp.clockNanos) so policing costs no per-packet clock read.
type aclPolicer struct {
	name            string
	rate            float64 // tokens per second: bytes/s (byte mode) or packets/s (pps mode)
	burst           float64 // bucket depth in the same unit (bytes or packets)
	tokens          float64 // current tokens
	lastNanos       int64   // last refill time (dp clock ns); 0 = uninitialised
	perPacket       bool    // true = pps mode (charge 1 per packet); false = byte mode
	conform, exceed uint64  // permitted / dropped packet counts (observability)
}

// aclCounter is a named counter several terms may increment into.
type aclCounter struct {
	name  string
	hits  uint64
	bytes uint64
}

// Address family a term constrains to. 0 (any) matches both v4 and v6 (an
// address-less term); 4/6 mean the term has an address of that family and so
// only matches packets of it.
const (
	aclFamAny uint8 = 0
	aclFamV4  uint8 = 4
	aclFamV6  uint8 = 6
)

// aclMatch* are the bits of aclRule.mflags — which optional criteria a term
// actually constrains. Packing them into a bitmask (instead of one bool per
// criterion) keeps aclRule small: it is the per-term struct held for the whole
// ruleset, so at 1M rules every byte is a megabyte (docs/DESIGN-DDOS-FILTER
// "Benchmark"). There are more than eight criteria now, so mflags is a uint16.
const (
	aclMatchSP    = 1 << iota // source-port range
	aclMatchDP                // destination-port range
	aclMatchFlags             // TCP flags mask/value
	aclMatchLen               // IP length range
	aclMatchFrag              // fragment-ness (aclWantFrag gives the wanted state)
	aclWantFrag               // the fragment state to match (with aclMatchFrag)
	aclMatchIType             // ICMP type
	aclMatchICode             // ICMP code
	aclMatchState             // connection state (aclRule.stateMask); needs the flow table
	aclMatchSets              // multi-value criteria live out-of-band (aclRule.sets)
)

// Exported state bits for the runner's spec translation.
const (
	ACLStateNew         = aclStateNew
	ACLStateEstablished = aclStateEstablished
	ACLStateInvalid     = aclStateInvalid
)

// Connection-state match bits, indexed by the flowMatch* values the flow
// lookup fills into pktFields (flow_track.go). A term's stateMask is a set:
// `state [ new established ]` matches either.
const (
	aclStateNew         = 1 << flowMatchNew
	aclStateEstablished = 1 << flowMatchEstablished
	aclStateInvalid     = 1 << flowMatchInvalid
)

// aclRuleSets holds a term's multi-value match criteria — port lists and
// application sets — out of the hot rule array, the same reasoning that keeps
// action lists and term names out of aclRule: only terms that use them pay,
// and the per-term struct the whole ruleset scales by stays at 44 bytes. One
// byte in the rule (aclRule.sets) references it, so a filter may carry at most
// 255 set-bearing terms (validated at commit).
type aclRuleSets struct {
	srcPorts []aclPortRange // nil = no source-port list
	dstPorts []aclPortRange // nil = no destination-port list
	apps     []AppID        // nil = no application match; sorted, tiny
	// Geo criteria (the country/ASN match). Same out-of-band placement and the
	// same tiny-linear-walk membership as apps: a term realistically names a
	// handful of countries, not hundreds.
	srcCountries []geoip.CountryCode // nil = no source-country match
	dstCountries []geoip.CountryCode // nil = no destination-country match
	srcASNs      []uint32            // nil = no source-asn match
	dstASNs      []uint32            // nil = no destination-asn match
}

type aclPortRange struct{ lo, hi uint16 }

// aclRule is one compiled term's MATCH criteria + disposition (44 bytes,
// pinned by TestACLRuleStaysSmall). The
// non-terminal actions and the term name — needed only on a match or for
// observability, not for the hot per-term compare — live OUT of this struct
// (compiledACL.actionLists via actIdx, compiledACL.names), so the ruleset array
// stays small and cache-dense. The zero value matches anything. IPv6 address
// matches live in the parallel compiledACL.rules6.
type aclRule struct {
	srcNet, srcMask           uint32
	dstNet, dstMask           uint32
	spLo, spHi                uint16 // source-port range, inclusive; only when aclMatchSP
	dpLo, dpHi                uint16 // destination-port range; only when aclMatchDP
	lenLo, lenHi              uint16 // IP length range; only when aclMatchLen
	proto                     uint16 // aclAnyProto = any (IP proto / v6 next-header)
	tcpFlagsMask, tcpFlagsVal uint8
	icmpType, icmpCode        uint8
	family                    uint8  // aclFamAny | aclFamV4 | aclFamV6
	disp                      uint8  // aclVerdict, terminal disposition
	stateMask                 uint8  // aclState* set; only when aclMatchState
	sets                      uint8  // 0 = none; else 1+index into compiledACL.ruleSets
	mflags                    uint16 // aclMatch* bitmask of constrained criteria
	actIdx                    uint32 // 0 = no actions; else 1+index into compiledACL.actionLists
}

// ACLPortRange is one inclusive port range in a port list.
type ACLPortRange struct{ Lo, Hi uint16 }

// aclRule6 holds a term's IPv6 address match, parallel to compiledACL.rules
// (allocated only when a filter has any v6-address term).
type aclRule6 struct {
	src6, srcMask6 IP6
	dst6, dstMask6 IP6
}

// compiledACL is one filter: an ordered term list with per-term counters, plus
// an optional default action. A filter attached to several interfaces is a
// single shared object, so its counters aggregate across attachments (Junos
// filter-counter semantics).
type compiledACL struct {
	name          string
	rules         []aclRule
	rules6        []aclRule6    // parallel v6 address matches; nil = no v6-address term
	names         []string      // per-term names (parallel to rules), for observability
	actionLists   [][]aclAction // rule.actIdx-1 indexes here; only terms with actions occupy a slot
	hits          []uint64      // per-term hit counter (parallel to rules)
	bytes         []uint64      // per-term byte counter
	defHits       uint64        // default-action hits
	hasDefault    bool
	defaultPermit bool
	// ruleSets carries the multi-value criteria of set-bearing terms
	// (rule.sets-1 indexes here).
	ruleSets []aclRuleSets
	// needsFlow is set when any term in this filter matches on flow state or
	// application identity (flow_track.go). It is what keeps a purely
	// stateless chain on exactly the path it had before flow tracking existed.
	needsFlow bool
	// geoNeed names WHICH geo attributes this filter's terms match on, one bit
	// each. A chain resolves the packet's geo identity once, up front, the same
	// shape as needsFlow — but only the attributes some term actually reads.
	// A policy is usually one field (`destination-country ru`), and resolving
	// all four would be three trie walks nobody asked for. Zero = a chain
	// without geo terms, which never touches the geo table.
	geoNeed uint8
	tss     *tssClassifier // non-nil for large filters: tuple-space search backend
}

// aclState is the per-worker compiled ACL program. nil = no ACLs configured.
type aclState struct {
	byName     map[string]*compiledACL
	ingress    [][]*compiledACL // by logical ifID → ordered filter chain
	egress     [][]*compiledACL
	trackAll   []bool         // by logical ifID → track ingress flows with no chain (ACLConfig.TrackAll)
	counters   []aclCounter   // named counters (count action)
	ctrByName  map[string]int // counter name → index
	policers   []aclPolicer   // named token buckets (policer action)
	hasPolicer bool           // any policer configured (gates the per-batch clock stamp)
	lastReject int64          // unix-nanos of the last reject sent (1/s rate limit)
	rejects    uint64         // reject notifications actually sent
	denies     uint64         // packets dropped by the implicit final deny (no term matched)
}

// --- configuration (compiled by SetACL, called via the worker mailbox) ------

// ACLRuleSpec is one resolved term. Proto aclAnyProto means "any"; port
// ranges apply only when MatchSP/MatchDP are set (zero value = any port).
type ACLRuleSpec struct {
	Name             string
	Family           uint8 // 0 any, 4 v4, 6 v6 (set by the runner from the prefix)
	SrcNet, SrcMask  uint32
	DstNet, DstMask  uint32
	Src6, SrcMask6   IP6
	Dst6, DstMask6   IP6
	Proto            uint16
	SPLo, SPHi       uint16
	DPLo, DPHi       uint16
	MatchSP, MatchDP bool
	// DDoS match fields (docs/DESIGN-DDOS-FILTER.md), re-checked on a hit:
	TCPFlagsMask, TCPFlagsVal uint8 // (flags & mask) == val; MatchFlags gates it
	MatchFlags                bool
	LenLo, LenHi              uint16 // IP total-length range; MatchLen gates it
	MatchLen                  bool
	MatchFrag, WantFrag       bool  // match on fragment-ness
	ICMPType, ICMPCode        uint8 // MatchIType/MatchICode gate them
	MatchIType, MatchICode    bool
	// StateMask is the connection-state set a term matches (aclState* bits);
	// 0 = the term is stateless. Any non-zero value makes its filter track
	// flows (compiledACL.needsFlow), because the match is meaningless without
	// the flow lookup that fills it.
	StateMask uint8
	// Port lists: `destination-port [ 80 443 8000-9000 ]`. A single port or
	// range uses the inline SPLo/DPLo fields; lists live out-of-band
	// (aclRuleSets). Both may be present on one term (spec building keeps them
	// separate); the match is "any listed range".
	SrcPortList []ACLPortRange
	DstPortList []ACLPortRange
	// Apps is the term's application set, ALREADY RESOLVED to Teraplane
	// AppIDs. Resolution from names happens in the runner against the active
	// classifier's registry, and an unknown name is a commit error there — the
	// dataplane never sees names, and never sees an unresolvable set.
	Apps []AppID
	// Geo match sets. Country codes are packed ISO 3166-1 (geoip.ParseCountry),
	// validated at parse time against the fixed ISO list, so unlike Apps there
	// is nothing to resolve at commit and policy is valid before any database
	// has been downloaded.
	SrcCountries []geoip.CountryCode
	DstCountries []geoip.CountryCode
	SrcASNs      []uint32
	DstASNs      []uint32
	Disp         uint8    // ACLPermit | ACLDeny | ACLReject
	Counters     []string // named counters this term increments
	Policers     []string // policer buckets this term meters through (all must conform)
}

// ACLPolicerSpec is one resolved named token bucket. Rate/Burst are in bytes and
// bytes/s for a byte policer, or packets and packets/s when PerPacket (pps mode).
type ACLPolicerSpec struct {
	Name      string
	Rate      float64 // tokens/s
	Burst     float64 // bucket depth (tokens)
	PerPacket bool    // true = pps mode
}

// ACLSpec is one resolved filter.
type ACLSpec struct {
	Name          string
	Rules         []ACLRuleSpec
	HasDefault    bool
	DefaultPermit bool
}

// ACLAttach lists the filters attached to one logical interface.
type ACLAttach struct {
	Ingress []string // filter names, in order
	Egress  []string
}

// ACLConfig is the resolved ACL program the runner hands to a worker.
type ACLConfig struct {
	Filters  []ACLSpec
	Policers []ACLPolicerSpec     // named token buckets referenced by term policer actions
	Attach   map[uint16]ACLAttach // logical ifID → attachments
	MaxIf    uint16               // size the per-if chain slices to cover this
	HasIn    bool                 // any interface has an ingress ACL
	HasOut   bool                 // any interface has an egress ACL
	// TrackFlows makes every attached chain consult the flow table, whether or
	// not its terms need it — `system flows { enable; }`, the observability
	// switch. Terms that match on flow state set needsFlow on their own filter
	// regardless (M2).
	TrackFlows bool
	// TrackAll lists the logical interfaces whose ingress traffic is flow-
	// tracked with no filter attached at all: `system flows` (with or
	// without an export block) on a router that has no ACL. The ingress node
	// is on the arc for them, and a packet with no chain and no policy takes
	// the lookup+commit path alone. Flows are still created on permit only
	// (an empty chain permits), and fragments / ICMP errors stay untracked.
	TrackAll map[uint16]bool
}

// Empty reports whether the config programs any ACL.
func (c ACLConfig) Empty() bool {
	return (len(c.Filters) == 0 || len(c.Attach) == 0) && len(c.TrackAll) == 0
}

// matchBits packs a spec's which-fields-are-constrained flags into aclRule.mflags.
func matchBits(r ACLRuleSpec) uint16 {
	var b uint16
	if r.MatchSP {
		b |= aclMatchSP
	}
	if r.MatchDP {
		b |= aclMatchDP
	}
	if r.MatchFlags {
		b |= aclMatchFlags
	}
	if r.MatchLen {
		b |= aclMatchLen
	}
	if r.MatchFrag {
		b |= aclMatchFrag
		if r.WantFrag {
			b |= aclWantFrag
		}
	}
	if r.MatchIType {
		b |= aclMatchIType
	}
	if r.MatchICode {
		b |= aclMatchICode
	}
	if r.StateMask != 0 {
		b |= aclMatchState
	}
	if len(r.SrcPortList) > 0 || len(r.DstPortList) > 0 || len(r.Apps) > 0 || specHasGeo(r) {
		b |= aclMatchSets
	}
	return b
}

// specHasGeo reports whether a term carries any geo criterion.
func specHasGeo(r ACLRuleSpec) bool {
	return len(r.SrcCountries) > 0 || len(r.DstCountries) > 0 ||
		len(r.SrcASNs) > 0 || len(r.DstASNs) > 0
}

// aclCompileSets moves a spec's multi-value criteria into the filter's
// out-of-band ruleSets, returning the 1-based reference (0 = the term has
// none). The u8 reference caps set-bearing terms at 255 per filter, enforced
// by config validation before anything reaches here.
func aclCompileSets(ca *compiledACL, r ACLRuleSpec) uint8 {
	if len(r.SrcPortList) == 0 && len(r.DstPortList) == 0 && len(r.Apps) == 0 && !specHasGeo(r) {
		return 0
	}
	var rs aclRuleSets
	for _, pr := range r.SrcPortList {
		rs.srcPorts = append(rs.srcPorts, aclPortRange{lo: pr.Lo, hi: pr.Hi})
	}
	for _, pr := range r.DstPortList {
		rs.dstPorts = append(rs.dstPorts, aclPortRange{lo: pr.Lo, hi: pr.Hi})
	}
	rs.apps = append(rs.apps, r.Apps...)
	rs.srcCountries = append(rs.srcCountries, r.SrcCountries...)
	rs.dstCountries = append(rs.dstCountries, r.DstCountries...)
	rs.srcASNs = append(rs.srcASNs, r.SrcASNs...)
	rs.dstASNs = append(rs.dstASNs, r.DstASNs...)
	ca.ruleSets = append(ca.ruleSets, rs)
	return uint8(len(ca.ruleSets))
}

// SetACL compiles an ACL program into per-worker state. Runs on the worker
// goroutine (mailbox), so it just swaps the tables between batches.
func (dp *Dataplane) SetACL(c ACLConfig) {
	if c.Empty() {
		dp.acl = nil
		dp.flowOutFilter(false)
		return
	}
	st := &aclState{byName: map[string]*compiledACL{}, ctrByName: map[string]int{}}
	// named counters are auto-created on first reference by a `count` action
	counter := func(name string) int {
		if idx, ok := st.ctrByName[name]; ok {
			return idx
		}
		idx := len(st.counters)
		st.counters = append(st.counters, aclCounter{name: name})
		st.ctrByName[name] = idx
		return idx
	}
	// named policers: preallocate per-worker token buckets, full at start.
	polIdx := map[string]int{}
	for i, ps := range c.Policers {
		st.policers = append(st.policers, aclPolicer{name: ps.Name, rate: ps.Rate,
			burst: ps.Burst, tokens: ps.Burst, perPacket: ps.PerPacket})
		polIdx[ps.Name] = i
	}
	st.hasPolicer = len(st.policers) > 0
	for _, f := range c.Filters {
		ca := compileFilter(f, c.TrackFlows, func(r ACLRuleSpec, ca *compiledACL) uint32 {
			if len(r.Counters) == 0 && len(r.Policers) == 0 {
				return 0 // only terms with actions get a slot
			}
			var actions []aclAction
			for _, cn := range r.Counters {
				actions = append(actions, aclAction{kind: aclActCount, arg: counter(cn)})
			}
			for _, pn := range r.Policers { // one action per bucket; all must conform
				if idx, ok := polIdx[pn]; ok {
					actions = append(actions, aclAction{kind: aclActPolicer, arg: idx})
				}
			}
			ca.actionLists = append(ca.actionLists, actions)
			return uint32(len(ca.actionLists)) // 1-based; 0 = none
		})
		st.byName[f.Name] = ca
	}
	// size the per-if chains and resolve attachments to compiled filters
	n := int(c.MaxIf) + 1
	if len(dp.RxPerIf) > n {
		n = len(dp.RxPerIf)
	}
	for id := range c.TrackAll {
		if int(id) >= n {
			n = int(id) + 1
		}
	}
	st.ingress = make([][]*compiledACL, n)
	st.egress = make([][]*compiledACL, n)
	if len(c.TrackAll) > 0 {
		st.trackAll = make([]bool, n)
		for id, on := range c.TrackAll {
			st.trackAll[id] = on
		}
	}
	for id, at := range c.Attach {
		if int(id) >= n {
			continue
		}
		for _, name := range at.Ingress {
			if ca := st.byName[name]; ca != nil {
				st.ingress[id] = append(st.ingress[id], ca)
			}
		}
		for _, name := range at.Egress {
			if ca := st.byName[name]; ca != nil {
				st.egress[id] = append(st.egress[id], ca)
			}
		}
	}
	dp.acl = st

	out := false
	for _, chain := range st.egress {
		out = out || len(chain) != 0
	}
	dp.flowOutFilter(out)
}

// --- the feature nodes ------------------------------------------------------

// AclInputFn is the `acl-input` feature node: filter on the ingress logical
// interface, before nat44 and the FIB lookup. Present only when some interface
// has an ingress ACL.
func AclInputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	st := dp.acl
	dp.stampPolicerClock(st)
	// Budgeted flow expiry, once per vector on every worker — the cadence
	// Nat44Fn uses for the CGNAT store. It returns on one atomic load when the
	// schedule is already satisfied (2.5 ns, BenchmarkFlowSweepIdle). Only the
	// v4 ingress node drives it: the sweep is table-wide, not per-family, and
	// one driver keeps the pacing arithmetic honest.
	//
	// stampFlowClock is why this is affordable: flow timing is second-granular,
	// so one clock read per vector serves the whole frame. Reading the clock
	// per packet instead cost ~25ns of the tracked node's budget (gate G2).
	dp.stampFlowClock()
	dp.FlowSweep()
	dp.dpiSweep()
	// A forwarding policy is evaluated in this node too (forwarding.go), so an
	// interface may reach the walk with no ACL attached at all. Hoisted out of
	// the loop: with the feature unconfigured this is one nil slice and the
	// per-packet cost is a single predictable branch.
	var fwdByIf []*fwdPolicyState
	if dp.fwd != nil {
		fwdByIf = dp.fwd.byIf
	}
	// Likewise the track-everything set: nil unless `system flows` asked for
	// tracking on interfaces with no filter.
	var trackAll []bool
	if st != nil {
		trackAll = st.trackAll
	}
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		nexts[i] = NextForward
		var chain []*compiledACL
		if st != nil && int(m.InputIf) < len(st.ingress) {
			chain = st.ingress[m.InputIf]
		}
		var pol *fwdPolicyState
		if fwdByIf != nil && int(m.InputIf) < len(fwdByIf) {
			pol = fwdByIf[m.InputIf]
		}
		if len(chain) == 0 && pol == nil && (int(m.InputIf) >= len(trackAll) || !trackAll[m.InputIf]) {
			if p.waitsLive != 0 {
				p.unwait(id)
			}
			continue
		}
		switch dp.aclEval(chain, pol, m, p.Bytes(id, m), aclIngress) {
		case aclContinue: // NextForward
		case aclReject:
			dp.aclReject(id, m) // notify the sender, then drop
			m.Error = ErrACLDeny
			nexts[i] = NextDrop
		case aclDropMalformed, aclDropPreset: // m.Error already set by aclEval
			nexts[i] = NextDrop
		default: // aclDrop
			m.Error = ErrACLDeny
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// aclTrackAll reports whether ingress flows on ifID are tracked without a
// chain asking for it.
func (dp *Dataplane) aclTrackAll(ifID uint16) bool {
	st := dp.acl
	return st != nil && int(ifID) < len(st.trackAll) && st.trackAll[ifID]
}

// AclOutputFn is the `acl-output` feature node: filter on the egress logical
// interface (from the chosen adjacency), after nat44, routing and rewrite.
// Present only when some interface has an egress ACL.
func AclOutputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	st := dp.acl
	dp.stampPolicerClock(st)
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		nexts[i] = NextForward
		if st == nil {
			continue
		}
		outIf := dp.Adj[m.NextHop].IfID
		chain := st.egressChain(outIf)
		// egress: reject collapses to a silent drop — the L2 header is already
		// rewritten for the next hop, so there is no sender to notify here.
		if len(chain) > 0 {
			switch dp.aclEval(chain, nil, m, p.Bytes(id, m), dp.natEgressDir(outIf, dp.arrivedOn(id, m))) {
			case aclContinue:
			case aclDropMalformed: // fail closed: unclassifiable/evasive (m.Error set by aclEval)
				nexts[i] = NextDrop
				continue
			default:
				m.Error = ErrACLDeny
				nexts[i] = NextDrop
				continue
			}
		}
		if dp.flowAsks(id) {
			dp.flowPassed(id, p.Bytes(id, m), int(m.L3Off), m.InputIf)
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// arrivedOn is BufferPool.rxIf without its load for the packets NAT has not
// steered, which is all of them on most routers.
func (dp *Dataplane) arrivedOn(id BufferID, m *PacketBuffer) uint16 {
	if dp.Pool.steeredLive == 0 {
		return m.InputIf
	}
	return dp.Pool.rxIf(id, m)
}

// egressChain is the filter chain on the way out of an interface, nil for
// none.
func (st *aclState) egressChain(outIf uint16) []*compiledACL {
	if int(outIf) >= len(st.egress) {
		return nil
	}
	return st.egress[outIf]
}

// aclEgressAllow is acl-output for one packet, for bvi-output: BVI egress
// bypasses the output arc, so it applies the BVI's egress ACL itself. It
// reports whether the chain attached to outIf permits the packet (true when
// none is attached), and admits the conversation of one that passes.
func (dp *Dataplane) aclEgressAllow(id BufferID, outIf uint16, m *PacketBuffer, data []byte) bool {
	st := dp.acl
	if st == nil {
		return true
	}
	chain := st.egressChain(outIf)
	if len(chain) != 0 && !dp.aclEgressPermits(chain, id, outIf, m, data) {
		return false
	}
	if dp.flowAsks(id) {
		dp.flowPassed(id, data, int(m.L3Off), m.InputIf)
	}
	return true
}

func (dp *Dataplane) aclEgressPermits(chain []*compiledACL, id BufferID, outIf uint16, m *PacketBuffer, data []byte) bool {
	// dispatch on the ethertype that sits just before L3 (IPv4 vs IPv6)
	if l3 := int(m.L3Off); l3 >= 2 {
		switch binary.BigEndian.Uint16(data[l3-2 : l3]) {
		case EtherTypeIPv6:
			return dp.aclEval6(chain, nil, m, data, aclEgress) == aclContinue
		case etherTypeARP:
			// The gateway's own ARP: a filter matches IP packets, and read as
			// one an ARP frame matches nothing, so a filter that ends in a
			// deny took it and the gateway with it.
			return true
		}
	}
	return dp.aclEval(chain, nil, m, data, dp.natEgressDir(outIf, dp.arrivedOn(id, m))) == aclContinue
}

// AclInput6Fn / AclOutput6Fn are the IPv6 twins of the ACL feature nodes, on
// the IPv6 arc. They share the same attached filter chains (a filter is
// family-agnostic; the matcher skips terms of the other family), so one
// `ingress-acl`/`egress-acl` attachment covers both stacks.
func AclInput6Fn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	st := dp.acl
	dp.stampPolicerClock(st)
	// The flow clock is per worker and the v4 node is the only other place
	// that stamps it: a worker carrying only IPv6 would otherwise time every
	// v6 flow by the last v4 vector it saw, so nothing on it aged -- no
	// interim records, no idle expiry, a closed TCP flow kept for 600 s. The
	// sweeps stay with the v4 node (one driver for the table-wide pacing);
	// the control-plane ticker guarantees expiry on a v6-only box.
	dp.stampFlowClock()
	var fwdByIf []*fwdPolicyState
	if dp.fwd != nil {
		fwdByIf = dp.fwd.byIf
	}
	// Likewise the track-everything set: nil unless `system flows` asked for
	// tracking on interfaces with no filter.
	var trackAll []bool
	if st != nil {
		trackAll = st.trackAll
	}
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		nexts[i] = NextForward
		var chain []*compiledACL
		if st != nil && int(m.InputIf) < len(st.ingress) {
			chain = st.ingress[m.InputIf]
		}
		var pol *fwdPolicyState
		if fwdByIf != nil && int(m.InputIf) < len(fwdByIf) {
			pol = fwdByIf[m.InputIf]
		}
		if len(chain) == 0 && pol == nil && (int(m.InputIf) >= len(trackAll) || !trackAll[m.InputIf]) {
			if p.waitsLive != 0 {
				p.unwait(id)
			}
			continue
		}
		switch dp.aclEval6(chain, pol, m, p.Bytes(id, m), aclIngress) {
		case aclContinue: // NextForward
		case aclReject:
			dp.aclReject6(id, m)
			m.Error = ErrACLDeny
			nexts[i] = NextDrop
		case aclDropMalformed, aclDropPreset: // m.Error already set by aclEval6
			nexts[i] = NextDrop
		default: // aclDrop
			m.Error = ErrACLDeny
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

func AclOutput6Fn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	st := dp.acl
	dp.stampPolicerClock(st)
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		nexts[i] = NextForward
		if st == nil {
			continue
		}
		outIf := dp.Adj[m.NextHop].IfID
		chain := st.egressChain(outIf)
		// egress reject collapses to a silent drop (post-rewrite: no sender)
		if len(chain) > 0 {
			switch dp.aclEval6(chain, nil, m, p.Bytes(id, m), aclEgress) {
			case aclContinue:
			case aclDropMalformed: // fail closed: unclassifiable/evasive (m.Error set by aclEval6)
				nexts[i] = NextDrop
				continue
			default:
				m.Error = ErrACLDeny
				nexts[i] = NextDrop
				continue
			}
		}
		if dp.flowAsks(id) {
			dp.flowPassed(id, p.Bytes(id, m), int(m.L3Off), m.InputIf)
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// aclReject6 is the IPv6 twin of aclReject: an ICMPv6 Destination Unreachable
// (type 1, code 1 — communication with destination administratively
// prohibited) back toward the sender, quoting the offending packet up to the
// v6 minimum MTU, sharing the 1/s reject rate limit. Ingress only.
func (dp *Dataplane) aclReject6(id BufferID, m *PacketBuffer) {
	now := dp.now().UnixNano()
	if now-dp.acl.lastReject < aclRejectMinGap {
		return // rate-limited: the packet still drops, just no notification
	}
	dp.acl.lastReject = now                // the attempt is charged (see icmpTimeExceeded4)
	if dp.emitICMPError6(id, m, 1, 1, 0) { // dest unreachable / admin prohibited
		dp.acl.rejects++
	}
}

// aclRejectMinGap rate-limits reject notifications to one per second (per
// worker), so a flood of denied packets can't be turned into an ICMP-error
// amplifier. The packet is still dropped when suppressed — only the
// notification is throttled.
const aclRejectMinGap = int64(1_000_000_000) // 1s in nanoseconds

// aclReject sends an ICMP Destination Unreachable (type 3, code 13 —
// communication administratively prohibited, the "blocked by filter" error)
// back toward the sender of a rejected packet (docs/DESIGN-ACL-ACTIONS.md),
// then leaves the original to be dropped. Ingress only — the ingress L2 source
// is the real previous hop. Best-effort: a no-op if the interface has no
// address, the pool is empty, or the 1/s rate limit is in effect.
func (dp *Dataplane) aclReject(id BufferID, m *PacketBuffer) {
	now := dp.now().UnixNano() // reject is a slow path (rare); a clock read is fine
	if now-dp.acl.lastReject < aclRejectMinGap {
		return // rate-limited: the packet still drops, just no notification
	}
	dp.acl.lastReject = now                 // the attempt is charged (see icmpTimeExceeded4)
	if dp.emitICMPError4(id, m, 3, 13, 0) { // dest unreachable / admin prohibited
		dp.acl.rejects++
	}
}

// inetChecksum is the RFC 1071 one's-complement sum over an arbitrary-length
// buffer (used for the ICMP message, which may be odd-length).
func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)&1 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// aclPass is the permit/deny view of aclEval, for callers that only need a
// go/no-go (the BVI egress path). reject collapses to deny (no notification).
func (dp *Dataplane) aclPass(chain []*compiledACL, m *PacketBuffer, data []byte) bool {
	return dp.aclEval(chain, nil, m, data, aclEgress) == aclContinue
}

// bumpFragNoL4 counts a TCP/UDP packet that couldn't be port-classified (a
// non-first fragment, or an unparseable IPv6 extension chain). It is
// deliberately //go:noinline: inlining `dp.FragNoL4++` into aclEval/aclEval6 put
// a store to the Dataplane struct in the function body, which defeats the
// compiler's alias analysis for the register-hot 16-term match loop and cost
// ~3 ns/packet (measured). As an opaque call in the rare (non-first-fragment)
// branch it costs nothing on the common path. natTranslate has no such loop, so
// it keeps the plain inline increment.
//
//go:noinline
func (dp *Dataplane) bumpFragNoL4() { dp.FragNoL4++ }

// pktFields holds the per-packet L4/attribute values the ACL non-key match fields
// re-check against (ports, TCP flags, IP length, fragment-ness, ICMP type/code).
// Built once per packet by aclEval/aclEval6 and shared by the linear scan and the
// TSS classifier via aclRecheck, so the two can never diverge.
type pktFields struct {
	sport, dport uint16
	hasL4        bool  // TCP/UDP first-fragment with ports available
	tcpFlags     uint8 // TCP flags byte; valid only when hasTCP
	hasTCP       bool
	// flowState and fwdDec sit here, among the parse fields, purely for
	// packing: both are logically flow-derived (below), but declared with the
	// flow group they pushed pktFields from 36 to 40 bytes — an extra zeroing
	// store on a struct built for every packet. Field order is load-bearing
	// here for the same reason it is on flowTrack.
	flowState          uint8  // flowMatchNew / Established / Invalid (M2's `state` term)
	ipLen              uint16 // IP total length (v4) / 40+payload (v6)
	isFrag             bool   // part of a fragmented datagram
	icmpType, icmpCode uint8
	hasICMP            bool
	// fwdDec is the Intent-Based Forwarding decision for this packet's flow,
	// as STORED: the decision plus its app-bound flag. Read the two apart with
	// .decision() / .appBound() -- the type exists so that cannot be skipped
	// (forwarding.go).
	fwdDec fwdWord

	// Flow-derived fields, filled by flowLookup only for chains compiled with
	// needsFlow (flow_track.go). They are re-check fields exactly like the
	// DDoS filter's tcp-flags and packet-length: never part of a TSS tuple
	// key, so the classifier and the linear scan cannot diverge.
	// Application identity (M4), from the flow's app word. appFinal is the
	// policy-eligibility bit (classification COMPLETE — DESIGN-DPI.md §5.1.1);
	// appPending marks a flow whose classification is underway or about to
	// begin, which is what arms the provisional-permit conversion; appSkipped
	// records that an application term declined to match because of pending
	// classification; appDenied records that the MATCHED term was an
	// application deny, for leak attribution in flowCommit.
	appID      AppID
	appMaster  AppID
	appFinal   bool
	appPending bool
	appSkipped bool
	appDenied  bool

	// Geo identity (the country/ASN match), filled by the eval entry only for
	// chains whose geoNeed is non-zero — the needsFlow shape, so a filter with no
	// geo terms never touches the table. Unlike the application fields there
	// is no lifecycle here: country is a pure function of the address, known
	// from the first packet, so there is nothing provisional and nothing to
	// skip. All four stay zero (unknown) when no table is loaded, and unknown
	// matches no list.
	srcCountry geoip.CountryCode
	dstCountry geoip.CountryCode
	srcASN     uint32
	dstASN     uint32
}

// aclRecheck verifies a candidate term's NON-KEY match fields against the packet
// (address and protocol are already matched — by the linear loop or the TSS key).
// Shared so the classifier and the linear scan apply identical criteria. ca is
// the term's filter, for the out-of-band rule sets; nil is legal for a rule
// with no aclMatchSets bit (tests).
func aclRecheck(ca *compiledACL, r *aclRule, pf *pktFields) bool {
	m := r.mflags
	if m == 0 { // no optional criteria — the common blocklist term
		return true
	}
	if m&(aclMatchSP|aclMatchDP) != 0 {
		if !pf.hasL4 {
			return false
		}
		if m&aclMatchSP != 0 && (pf.sport < r.spLo || pf.sport > r.spHi) {
			return false
		}
		if m&aclMatchDP != 0 && (pf.dport < r.dpLo || pf.dport > r.dpHi) {
			return false
		}
	}
	if m&aclMatchFlags != 0 {
		if !pf.hasTCP || pf.tcpFlags&r.tcpFlagsMask != r.tcpFlagsVal {
			return false
		}
	}
	if m&aclMatchLen != 0 && (pf.ipLen < r.lenLo || pf.ipLen > r.lenHi) {
		return false
	}
	if m&aclMatchFrag != 0 && pf.isFrag != (m&aclWantFrag != 0) {
		return false
	}
	if m&aclMatchIType != 0 && (!pf.hasICMP || pf.icmpType != r.icmpType) {
		return false
	}
	if m&aclMatchICode != 0 && (!pf.hasICMP || pf.icmpCode != r.icmpCode) {
		return false
	}
	// Connection state (M2). A re-check field like every DDoS criterion before
	// it: never part of a TSS tuple key, so the classifier and the linear scan
	// cannot diverge on it. pf.flowState was filled by the flow lookup before
	// term evaluation began; a chain with a state term compiles needsFlow, so
	// it is always meaningful here.
	if m&aclMatchState != 0 && r.stateMask&(1<<pf.flowState) == 0 {
		return false
	}
	// Multi-value criteria (M4): port lists and application sets, out-of-band
	// in the filter's ruleSets. Same re-check discipline as everything above.
	if m&aclMatchSets != 0 {
		rs := &ca.ruleSets[r.sets-1]
		if rs.srcPorts != nil {
			if !pf.hasL4 || !portListHas(rs.srcPorts, pf.sport) {
				return false
			}
		}
		if rs.dstPorts != nil {
			if !pf.hasL4 || !portListHas(rs.dstPorts, pf.dport) {
				return false
			}
		}
		if rs.srcCountries != nil || rs.dstCountries != nil ||
			rs.srcASNs != nil || rs.dstASNs != nil {
			// Geo identity: a pure re-check field like `state`, with none of
			// the application match's lifecycle — the answer exists from the
			// first packet. The eval entry fills the fields up front for
			// chains whose geoNeed is non-zero; with no table loaded they stay
			// unknown, which matches nothing (an allow-list must not open up
			// because the database is missing, and a deny-list failing closed
			// would blackhole everything — no-match makes the term inert
			// either way, and the noDB counter makes that state visible).
			if rs.srcCountries != nil && !countryListHas(rs.srcCountries, pf.srcCountry) {
				return false
			}
			if rs.dstCountries != nil && !countryListHas(rs.dstCountries, pf.dstCountry) {
				return false
			}
			if rs.srcASNs != nil && !asnListHas(rs.srcASNs, pf.srcASN) {
				return false
			}
			if rs.dstASNs != nil && !asnListHas(rs.dstASNs, pf.dstASN) {
				return false
			}
		}
		if rs.apps != nil {
			// Application identity is policy input only once classification
			// is COMPLETE (DESIGN-DPI.md §5.1.1). While it is pending the
			// term is skipped — recorded, because a later deny then converts
			// to a provisional permit. A flow that can never classify gets a
			// clean no-match with no skip.
			if !pf.appFinal {
				if pf.appPending {
					pf.appSkipped = true
				}
				return false
			}
			if !appListHas(rs.apps, pf.appID) && !appListHas(rs.apps, pf.appMaster) {
				return false
			}
		}
	}
	return true
}

// countryListHas mirrors appListHas: unknown never matches, so a term naming
// countries cannot accidentally cover addresses the database says nothing
// about, and the tiny linear walk beats anything clever at the 1-8 entries a
// term realistically carries.
func countryListHas(l []geoip.CountryCode, c geoip.CountryCode) bool {
	if c == geoip.CountryUnknown {
		return false
	}
	for _, v := range l {
		if v == c {
			return true
		}
	}
	return false
}

func asnListHas(l []uint32, a uint32) bool {
	if a == 0 {
		return false
	}
	for _, v := range l {
		if v == a {
			return true
		}
	}
	return false
}

// portListHas reports whether p falls in any range. Lists are a handful of
// entries; a linear walk beats anything clever at that size.
func portListHas(l []aclPortRange, p uint16) bool {
	for _, r := range l {
		if p >= r.lo && p <= r.hi {
			return true
		}
	}
	return false
}

// appListHas reports whether id is in the term's application set. The set is
// sorted at compile; at the 1–8 entries a term realistically carries, the
// linear walk wins.
func appListHas(l []AppID, id AppID) bool {
	if id == AppUnknown {
		return false
	}
	for _, a := range l {
		if a == id {
			return true
		}
	}
	return false
}

// aclEval evaluates one interface's filter chain and returns the disposition.
// Filters are walked in order; within a filter, terms in order; the first
// matching term is terminal — its non-terminal actions run (count, and later
// policer/mark/…, which may downgrade the verdict), then its disposition is
// returned. A filter that matches no term uses its default-action if set, else
// falls through to the next filter; an undecided chain is implicitly denied.
// It parses the header into pktFields, fills the geo and flow brackets on
// demand, then runs the term walk (aclEvalTerms) and the provisional-permit
// conversion.
// aclEval evaluates the ingress/egress security chain and, when one is
// attached to this interface, the Intent-Based Forwarding policy (pol, may be
// nil). The two share this entry because they need the same three expensive
// things: the parsed packet fields, the geo identity, and the flow handle.
// Evaluating the policy in a node of its own would pay for a second flow lookup
// (12.5 ns hot, 53.7 ns scattered) and would see post-NAT addresses, which is
// not what the operator wrote the policy against.
// aclDirection tells aclEval which node it is running in. It decides exactly one
// thing: how a packet on a `nat outside` interface has its flow key resolved
// through the NAT mapping. The input node sees the packet before nat44 and
// resolves its destination. On egress the packet has already been translated,
// and m.InputIf still names the interface it ARRIVED on, so asking the same
// question there resolves the wrong tuple: the egress node decides for itself
// whether the packet was source-translated on its way to the outside interface
// (natEgressDir), and if so its source is resolved instead.
type aclDirection uint8

const (
	aclIngress aclDirection = iota
	aclEgress
	// aclEgressTranslated is egress by a `nat outside` interface of a packet
	// that arrived on a `nat inside` one.
	aclEgressTranslated
)

func (dp *Dataplane) aclEval(chain []*compiledACL, pol *fwdPolicyState, m *PacketBuffer, data []byte, dir aclDirection) aclVerdict {
	l3 := int(m.L3Off)
	if len(data) < l3+20 {
		return aclDrop // malformed; deny
	}
	proto := uint16(data[l3+9])
	ihl := int(data[l3]&0x0f) * 4
	src := binary.BigEndian.Uint32(data[l3+12:])
	dst := binary.BigEndian.Uint32(data[l3+16:])
	offZero := ipv4FirstFragment(data, l3) // fragment offset == 0
	pf := pktFields{
		ipLen:  binary.BigEndian.Uint16(data[l3+2:]),
		isFrag: binary.BigEndian.Uint16(data[l3+6:])&0x3fff != 0, // MF set or offset != 0
	}
	isL4 := proto == protoTCP || proto == protoUDP
	firstFrag := isL4 && offZero
	pf.hasL4 = firstFrag && len(data) >= l3+ihl+4
	if isL4 && !firstFrag {
		dp.bumpFragNoL4() // rare non-first fragment; noinline keeps the store opaque to the match loop
		// RFC 1858 section 3.2 / RFC 3128: a TCP fragment at offset 1 starts eight bytes
		// into the TCP header. Reassembled over a permitted first fragment it
		// replaces the flags the filter read (an ACK becomes a SYN). It can only
		// follow an 8-byte first fragment, which is dropped below, so no sender
		// produces one: fail closed.
		if proto == protoTCP && binary.BigEndian.Uint16(data[l3+6:])&0x1fff == 1 {
			m.Error = ErrTinyFragment
			return aclDropMalformed
		}
	}
	if pf.hasL4 {
		pf.sport = binary.BigEndian.Uint16(data[l3+ihl:])
		pf.dport = binary.BigEndian.Uint16(data[l3+ihl+2:])
	}
	if proto == protoTCP && offZero && len(data) >= l3+ihl+14 {
		pf.tcpFlags, pf.hasTCP = data[l3+ihl+13], true
	}
	if proto == protoICMP && offZero && len(data) >= l3+ihl+2 {
		pf.icmpType, pf.icmpCode, pf.hasICMP = data[l3+ihl], data[l3+ihl+1], true
	}
	// RFC 1858: a TCP FIRST fragment (offset 0, MF set) too short to contain the
	// flags byte (offset 13) cannot be matched against a tcp-flags term, so a
	// stateless flag filter would be evaded by fragmenting the transport header
	// (the blocked SYN reassembles at the host). No legitimate sender fragments
	// within the TCP header, so fail CLOSED and drop the first fragment — without
	// it the datagram can never reassemble.
	if proto == protoTCP && offZero && pf.isFrag && !pf.hasTCP {
		m.Error = ErrTinyFragment
		return aclDropMalformed
	}
	// Geo identity, for chains that have a term needing it: same shape as the
	// flow bracket below, one predictable branch for everyone else.
	need := aclChainGeoNeed(chain)
	if pol != nil {
		need |= pol.ca.geoNeed
	}
	if need != 0 {
		if g := dp.geo.table.Load(); g != nil {
			if need&geoNeedSrcCC != 0 {
				pf.srcCountry = g.CountryOf4(src)
			}
			if need&geoNeedDstCC != 0 {
				pf.dstCountry = g.CountryOf4(dst)
			}
			if need&geoNeedSrcAS != 0 {
				pf.srcASN = g.ASNOf4(src)
			}
			if need&geoNeedDstAS != 0 {
				pf.dstASN = g.ASNOf4(dst)
			}
			dp.geo.Lookups++
		} else {
			dp.geo.NoDB++
		}
	}
	// Flow tracking, for chains that have a term needing it. A chain of purely
	// stateless terms never reaches this and pays one predictable branch.
	var tr flowTrack
	throughNAT := false // the key is the one the packet will have after nat44
	tracked := dp.flows != nil && (aclChainNeedsFlow(chain) || pol != nil ||
		(dir == aclIngress && dp.aclTrackAll(m.InputIf)))
	if !tracked && pol == nil && len(chain) != 0 && (!dp.hasOutFilter || dp.Pool.waitsLive == 0) {
		// No flow is looked up for this packet and no policy steers it: the
		// terms are all there is. The one other thing below that is for such a
		// packet, on a router with output filters, is to clear a mark an earlier
		// packet left on its buffer, and no buffer has one.
		return dp.aclEvalTerms(chain, m, src, dst, proto, &pf)
	}
	if tracked {
		// On a `nat outside` interface the wire tuple is the conversation's
		// OUTSIDE view; the flow table knows it by its inside one. Resolve
		// that before the lookup, or the return half of every NAT'd flow
		// reads as `new` and an established-only filter on the public
		// interface drops it (nat_flowview.go).
		var nv natInsideView
		scopeIf := m.InputIf
		switch {
		case dir == aclIngress && dp.natOutsideIngress(m.InputIf):
			nv = dp.natInsideViewFor(data, l3, ihl, uint8(proto))
			throughNAT = nv.valid
		case dir == aclEgressTranslated:
			// ... and the outbound half meets that interface's egress filter
			// after nat44, with the outside tuple in its source. Its record is
			// in the table it arrived in, which is not InputIf's when NAT sent
			// its lookup to the table of the outside interface.
			nv = dp.natSourceViewFor(data, l3, ihl, uint8(proto))
			scopeIf = dp.Pool.rxIf(dp.Pool.idOf(m), m)
		}
		tr = dp.flowLookup(dp.flows, data, l3, ihl, uint8(proto), uint32(dp.v4FibForIf(scopeIf).ID), &pf, nv)
	}
	v := aclContinue
	if len(chain) != 0 {
		v = dp.aclEvalTerms(chain, m, src, dst, proto, &pf)
	}
	if tracked {
		// Whether this permit is the last word of the forwarding filters: at
		// an output filter it is, and at the input when no interface has one.
		// Not for a packet whose conversation was read through a translation:
		// nat44 has yet to make that of it (natCheckArrival).
		last := dir != aclIngress || !dp.hasOutFilter && !throughNAT
		// The provisional permit (DESIGN-DPI.md §5.2): while classification is
		// pending and an application term was skipped, a deny from any LATER
		// term or the default converts to a permit — denying here would starve
		// the classification that decides, and under first-match any deny
		// below a skipped application term might be shadowed by it once the
		// flow is classified. Deny terms ABOVE the first application term
		// matched before anything was skipped and stand unconditionally.
		if pf.appSkipped && (v == aclDrop || v == aclReject) {
			v = aclContinue
			if dp.dpi != nil {
				dp.dpi.ProvisionalPkts++
				dp.dpi.ProvisionalBytes += dp.Pool.LiveLenOf(m)
			}
		}
		if pol != nil {
			// The forwarding decision. fwdPre holds the rules — which
			// packets are steered at all, and which of the four cases this
			// one is. The walk stays here because the matcher and the hash
			// are per family, and it leaves its answer in pf.fwdDec for the
			// commit to record under the shard lock. (A local rather than
			// another pktFields field: the struct has no spare byte, and one
			// more costs four and a zeroing store per packet.)
			apply := fwdWord(fwdUndecided)
			// appSkipped belongs to the ACL chain's provisional-permit
			// conversion, which ran above. A forwarding application term walks
			// the same matcher and would set it again; restoring it keeps that
			// an ACL fact, whatever order these two ever end up in.
			wasSkipped := pf.appSkipped
			act := fwdPre(dp, &tr, &pf, v == aclContinue, false, pol.hasApps, dst, nil)
			switch act {
			case fwdActUse:
				apply = pf.fwdDec
			case fwdActHold:
				// A flow that predates the policy stays routed, and is
				// flagged so that adding an application term later does not
				// move it: editing a policy affects new flows only.
				pf.fwdDec = fwdWordOf(fwdUseFIB, true)
			case fwdActWalk, fwdActRedecide, fwdActAppBind:
				pf.fwdDec = dp.fwdWalkBind(pol, aclMatchIndex(pol.ca, src, dst, proto, &pf),
					flowHash4(data, l3), false, true, dst, nil, &pf)
			}
			pf.appSkipped = wasSkipped
			dp.flowCommit(dp.flows, &tr, m, &pf, v == aclContinue, act, dir, false)
			if act == fwdActHold || act.walks() {
				apply = pf.fwdDec // the commit may have adopted another worker's decision
			}
			if !apply.undecided() && dp.fwdApply(m, apply.decision(), false) {
				v = aclDropPreset // the group said drop and had nothing eligible
				m.Error = ErrNoForwardingMember
			}
			// The policy can drop what the filter permitted, so it is after
			// its answer that the packet has passed.
			if last && v == aclContinue && tr.valid && !tr.admitted {
				dp.flows.admit(tr.key, flowAdmission(&pf))
			}
		} else {
			dp.flowCommit(dp.flows, &tr, m, &pf, v == aclContinue, fwdActNone, dir, last)
		}
		// Classification, after the verdict and outside every lock. Observe
		// only in M3: it records what the flow is and changes nothing.
		dp.dpiStep(dp.flows, &tr, data, l3, &pf)
	} else if pol != nil && v == aclContinue {
		// Untracked (no flow table, a non-first fragment, an ICMP error, a
		// full table): no decision can be remembered, so select statelessly on
		// the same hash a tracked flow would have used. Tracked and untracked
		// packets of one 5-tuple therefore agree on a member.
		//
		// Permitted packets only, like the tracked path above: steering a
		// packet the ACL just denied would charge a member for traffic that is
		// about to be dropped, and could relabel an acl-deny (or swallow a
		// reject's ICMP unreachable) as a forwarding drop.
		if dec := dp.fwdDecideStateless(pol, m, src, dst, proto, &pf, flowHash4(data, l3)); dec != fwdUndecided {
			if dp.fwdApply(m, dec, false) {
				v = aclDropPreset
				m.Error = ErrNoForwardingMember
			}
		}
	}
	if dp.hasOutFilter || throughNAT {
		switch permitted := tr.valid && v == aclContinue; {
		case dir == aclIngress:
			dp.flowArrived(m, permitted && !tr.admitted, tr.key, &pf)
		case permitted && dp.Pool.waitsLive != 0:
			dp.flowEvaluated(m, tr.key)
		}
	}
	return v
}

// aclChainNeedsFlow reports whether any filter in the chain has a term that
// matches on flow state or application identity. Precomputed at SetACL time
// (compiledACL.needsFlow), so this is a walk over a handful of pointers, not a
// scan of terms.
func aclChainNeedsFlow(chain []*compiledACL) bool {
	for _, ca := range chain {
		if ca.needsFlow {
			return true
		}
	}
	return false
}

// The geo attributes a term can match on, one bit each, so a chain resolves
// only what it will actually read.
const (
	geoNeedSrcCC uint8 = 1 << iota
	geoNeedDstCC
	geoNeedSrcAS
	geoNeedDstAS
)

// aclChainGeoNeed is aclChainNeedsFlow's twin for the geo criteria, returning
// the union of what the chain's filters match on. 0 = touch nothing.
func aclChainGeoNeed(chain []*compiledACL) uint8 {
	var need uint8
	for _, ca := range chain {
		need |= ca.geoNeed
	}
	return need
}

// aclEvalTerms is the term walk itself, split out of aclEval so the flow hook
// can bracket it without duplicating the matcher. It reads AND WRITES pfp:
// aclRecheck records on it that an application term was skipped for pending
// classification, and
// aclApply records that the matched term was an application deny — both feed
// the provisional-permit conversion and the leak accounting in aclEval.
// (An earlier version copied pktFields to a local for the walk; the copy would
// now swallow those flags, which is exactly the kind of silent-drop a
// differential test does not catch because both sides drop it.)
func (dp *Dataplane) aclEvalTerms(chain []*compiledACL, m *PacketBuffer, src, dst uint32, proto uint16, pfp *pktFields) aclVerdict {
	pf := pfp
	for _, ca := range chain {
		// The match loop is written out here rather than calling
		// aclMatchIndex, which is the same code: the call costs ~1.2 ns/pkt on
		// this node and the node is on every packet of every ACL'd interface.
		// TestACLMatchIndexAgreesWithWalk holds the two in step.
		idx := -1
		if ca.tss != nil { // large filter: tuple-space search (classifier.go)
			idx = ca.tss.match4(src, dst, proto, pf)
		} else {
			for i := range ca.rules {
				r := &ca.rules[i]
				// v6-only terms carry an impossible v4 match (srcMask 0, srcNet 1),
				// so this existing check skips them with no extra branch.
				if src&r.srcMask != r.srcNet || dst&r.dstMask != r.dstNet {
					continue
				}
				if r.proto != aclAnyProto && r.proto != proto {
					continue
				}
				if !aclRecheck(ca, r, pf) {
					continue
				}
				idx = i
				break
			}
		}
		if idx >= 0 {
			return dp.aclApply(ca, idx, dp.Pool.LiveLenOf(m), pf)
		}
		if ca.hasDefault {
			ca.defHits++
			if ca.defaultPermit {
				return aclContinue
			}
			return aclDrop
		}
	}
	dp.acl.denies++
	return aclDrop
}

// compileFilter turns one resolved filter into the per-worker matcher: rules,
// the v6 parallel array, the out-of-band criteria sets, the flow/geo needs, and
// the TSS backend for large filters. It is shared by SetACL and by the
// Intent-Based Forwarding policy compiler (forwarding.go) — a forwarding policy
// is the same match program with a different action vocabulary, and compiling
// it a second way would be two matchers to keep in step.
//
// actions is called for terms carrying non-terminal ACL actions (count,
// rate-limit) and returns the 1-based action-list index; forwarding policies
// pass nil, having none.
func compileFilter(f ACLSpec, trackFlows bool, actions func(ACLRuleSpec, *compiledACL) uint32) *compiledACL {
	ca := &compiledACL{name: f.Name, hasDefault: f.HasDefault, defaultPermit: f.DefaultPermit}
	hasV6 := false
	for _, r := range f.Rules {
		if r.Family == aclFamV6 {
			hasV6 = true
		}
	}
	for _, r := range f.Rules {
		rule := aclRule{
			srcNet: r.SrcNet & r.SrcMask, srcMask: r.SrcMask,
			dstNet: r.DstNet & r.DstMask, dstMask: r.DstMask,
			proto: r.Proto, spLo: r.SPLo, spHi: r.SPHi, dpLo: r.DPLo, dpHi: r.DPHi,
			lenLo: r.LenLo, lenHi: r.LenHi,
			tcpFlagsMask: r.TCPFlagsMask, tcpFlagsVal: r.TCPFlagsVal,
			icmpType: r.ICMPType, icmpCode: r.ICMPCode,
			family: r.Family, disp: r.Disp, mflags: matchBits(r),
			stateMask: r.StateMask,
			sets:      aclCompileSets(ca, r),
		}
		if actions != nil {
			rule.actIdx = actions(r, ca)
		}
		if r.Family == aclFamV6 {
			// impossible v4 match so the v4 hot loop skips it for free
			// (src & 0 == 0, never equals 1)
			rule.srcNet, rule.srcMask = 1, 0
		}
		ca.rules = append(ca.rules, rule)
		ca.names = append(ca.names, r.Name)
		if hasV6 {
			ca.rules6 = append(ca.rules6, aclRule6{
				src6: ip6And(r.Src6, r.SrcMask6), srcMask6: r.SrcMask6,
				dst6: ip6And(r.Dst6, r.DstMask6), dstMask6: r.DstMask6})
		}
	}
	ca.hits = make([]uint64, len(ca.rules))
	ca.bytes = make([]uint64, len(ca.rules))
	// Flow tracking for this filter: forced on by `system flows`, and
	// implied by any term that matches on connection state or application
	// identity — neither can be evaluated without the flow lookup.
	ca.needsFlow = trackFlows
	for i := range ca.rules {
		r := &ca.rules[i]
		if r.stateMask != 0 {
			ca.needsFlow = true
		}
		if r.mflags&aclMatchSets != 0 && ca.ruleSets[r.sets-1].apps != nil {
			ca.needsFlow = true
		}
		if r.mflags&aclMatchSets != 0 {
			rs := &ca.ruleSets[r.sets-1]
			if rs.srcCountries != nil {
				ca.geoNeed |= geoNeedSrcCC
			}
			if rs.dstCountries != nil {
				ca.geoNeed |= geoNeedDstCC
			}
			if rs.srcASNs != nil {
				ca.geoNeed |= geoNeedSrcAS
			}
			if rs.dstASNs != nil {
				ca.geoNeed |= geoNeedDstAS
			}
		}
	}
	if len(ca.rules) > tssThreshold { // large filter: compile the TSS classifier
		ca.tss = buildTSS(ca)
	}
	return ca
}

// aclMatchIndex returns the index of the first term in ca matching an IPv4
// packet, or -1. It is the match loop itself, split out so the ACL walk and the
// forwarding-policy walk (docs/DESIGN-IBF.md) share one matcher: two copies
// would be two things to keep in step, and the TSS backend already has to stay
// term-for-term identical to the linear scan.
func aclMatchIndex(ca *compiledACL, src, dst uint32, proto uint16, pf *pktFields) int {
	if ca.tss != nil { // large filter: tuple-space search (classifier.go)
		return ca.tss.match4(src, dst, proto, pf)
	}
	for i := range ca.rules {
		r := &ca.rules[i]
		// v6-only terms carry an impossible v4 match (srcMask 0, srcNet 1),
		// so this existing check skips them with no extra branch.
		if src&r.srcMask != r.srcNet || dst&r.dstMask != r.dstNet {
			continue
		}
		if r.proto != aclAnyProto && r.proto != proto {
			continue
		}
		if !aclRecheck(ca, r, pf) {
			continue
		}
		return i
	}
	return -1
}

// aclMatchIndex6 is the IPv6 twin.
func aclMatchIndex6(ca *compiledACL, src, dst IP6, proto uint16, pf *pktFields) int {
	if ca.tss != nil {
		return ca.tss.match6(src, dst, proto, pf)
	}
	r6s := ca.rules6
	for i := range ca.rules {
		r := &ca.rules[i]
		if r.family == aclFamV4 { // v4-only term never matches a v6 packet
			continue
		}
		if r6s != nil { // address-bearing filter: check the v6 prefixes
			r6 := &r6s[i]
			if !ip6MaskMatch(src, r6.src6, r6.srcMask6) || !ip6MaskMatch(dst, r6.dst6, r6.dstMask6) {
				continue
			}
		}
		if r.proto != aclAnyProto && r.proto != proto {
			continue
		}
		if !aclRecheck(ca, r, pf) {
			continue
		}
		return i
	}
	return -1
}

// aclApply records a matched term (per-term + named counters) and returns its
// disposition. Shared by the linear scan and the TSS classifier so both produce
// byte-identical side effects; called once per matched packet, off the hot
// per-term loop.
func (dp *Dataplane) aclApply(ca *compiledACL, i int, length uint64, pf *pktFields) aclVerdict {
	ca.hits[i]++
	ca.bytes[i] += length
	disp := aclVerdict(ca.rules[i].disp)
	// Leak attribution (M4): the matched term denies BY APPLICATION. flowCommit
	// uses this to count, once per flow, the traffic that passed before the
	// application was identified — the pre-identification leak the design
	// promises to measure rather than hide.
	if disp != aclContinue {
		if r := &ca.rules[i]; r.mflags&aclMatchSets != 0 && ca.ruleSets[r.sets-1].apps != nil {
			pf.appDenied = true
		}
	}
	if ai := ca.rules[i].actIdx; ai != 0 { // rare: only terms with count/policer actions
		for _, a := range ca.actionLists[ai-1] {
			switch a.kind {
			case aclActCount:
				dp.acl.counters[a.arg].hits++
				dp.acl.counters[a.arg].bytes += length
			case aclActPolicer:
				if dp.chargePolicer(a.arg, length) {
					disp = aclDrop // over-rate: downgrade to a silent drop
				}
			}
		}
	}
	return disp
}

// stampPolicerClock caches the batch time for policer refill; called once per ACL
// frame, only when a policer is configured (the non-policer path stays clock-free).
func (dp *Dataplane) stampPolicerClock(st *aclState) {
	if st != nil && st.hasPolicer {
		dp.clockNanos = dp.now().UnixNano()
	}
}

// chargePolicer meters length bytes through policer idx's token bucket and
// reports whether the packet is OVER-RATE (should drop). The bucket refills from
// the per-batch cached clock (dp.clockNanos, stamped at the ACL node), so no
// per-packet clock read is needed.
func (dp *Dataplane) chargePolicer(idx int, length uint64) bool {
	p := &dp.acl.policers[idx]
	now := dp.clockNanos
	if p.lastNanos != 0 {
		p.tokens += float64(now-p.lastNanos) * 1e-9 * p.rate
		if p.tokens > p.burst {
			p.tokens = p.burst
		}
	}
	p.lastNanos = now
	cost := float64(length) // byte mode: charge the frame length
	if p.perPacket {
		cost = 1 // pps mode: charge one packet
	}
	if p.tokens >= cost {
		p.tokens -= cost
		p.conform++
		return false
	}
	p.exceed++
	return true // exceeding: drop
}

// aclEval6 is the IPv6 matcher: same walk, reading the fixed 40-byte v6 header
// (no extension headers — the next-header field is treated as the L4 proto).
func (dp *Dataplane) aclEval6(chain []*compiledACL, pol *fwdPolicyState, m *PacketBuffer, data []byte, dir aclDirection) aclVerdict {
	l3 := int(m.L3Off)
	if len(data) < l3+IPv6HeaderLen {
		return aclDrop
	}
	// Walk the extension-header chain to the real upper-layer protocol/ports —
	// reading them at the fixed l3+40 offset would let an attacker evade a
	// port-based term by prepending a hop-by-hop/routing/etc. header, and a
	// non-first fragment carries no L4 header at all.
	proto8, l4off, firstFrag, l4ok, fragmented, malformed := ipv6L4(data, l3)
	if malformed {
		// The IPv6 header chain could not be walked to its upper-layer header:
		// truncated, or more extension headers than we will parse. Such a packet
		// cannot be L4-classified, so a stateless filter must FAIL CLOSED — letting
		// it slip past on default-permit is exactly the extension-header evasion
		// (RFC 7112) where an attacker buries a blocked transport header under a
		// chain of padding headers. Drop it with a dedicated counter so it is
		// distinguishable from an ordinary deny. (A non-first fragment and an ESP
		// terminal are well-formed, not malformed, and never reach here.)
		m.Error = ErrIPv6HdrChain
		return aclDropMalformed
	}
	proto := uint16(proto8)
	var src, dst IP6
	copy(src[:], data[l3+8:l3+24])
	copy(dst[:], data[l3+24:l3+40])
	// `fragment` matches any piece of a fragmented datagram — the first fragment
	// (More set) and every later one (offset > 0) — mirroring IPv4's "MF set or
	// offset != 0". The first fragment still carries its L4 header, so it is also
	// port-classifiable (hasL4 below); only later fragments lack ports.
	pf := pktFields{
		ipLen:  IPv6HeaderLen + binary.BigEndian.Uint16(data[l3+4:]),
		isFrag: fragmented,
	}
	pf.hasL4 = l4ok && firstFrag && (proto8 == protoTCP || proto8 == protoUDP)
	if pf.hasL4 && l4off+4 <= len(data) {
		pf.sport = binary.BigEndian.Uint16(data[l4off:])
		pf.dport = binary.BigEndian.Uint16(data[l4off+2:])
	} else {
		pf.hasL4 = false
		if proto8 == protoTCP || proto8 == protoUDP {
			dp.bumpFragNoL4() // non-first fragment / unparseable; noinline keeps the store out of the match loop
		}
	}
	if proto8 == protoTCP && firstFrag && l4off+14 <= len(data) {
		pf.tcpFlags, pf.hasTCP = data[l4off+13], true
	}
	if proto8 == protoICMPv6 && firstFrag && l4off+2 <= len(data) {
		pf.icmpType, pf.icmpCode, pf.hasICMP = data[l4off], data[l4off+1], true
	}
	// RFC 1858 (IPv6 twin): a TCP first fragment too short to hold the flags byte
	// would let a fragmented SYN evade a tcp-flags term. Fail closed on it — see
	// the IPv4 aclEval note. (firstFrag && fragmented == the initial fragment of a
	// fragmented datagram.)
	if proto8 == protoTCP && firstFrag && fragmented && !pf.hasTCP {
		m.Error = ErrTinyFragment
		return aclDropMalformed
	}
	// And the fragment that would overwrite the flags: TCP at fragment offset 1
	// (see aclEval).
	if !firstFrag && proto8 == protoTCP && ipv6FragOffset(data, l4off) == 1 {
		m.Error = ErrTinyFragment
		return aclDropMalformed
	}
	// Flow tracking and classification, IPv6 — the same hook, the same order,
	// the same rules as IPv4 (aclEval). The only family-specific input is the
	// L4 offset, which the extension-header walk above already produced.
	// Geo identity — see aclEval; identical bracket, v6 lookups.
	need := aclChainGeoNeed(chain)
	if pol != nil {
		need |= pol.ca.geoNeed
	}
	if need != 0 {
		if g := dp.geo.table.Load(); g != nil {
			if need&geoNeedSrcCC != 0 {
				pf.srcCountry = g.CountryOf6(&src)
			}
			if need&geoNeedDstCC != 0 {
				pf.dstCountry = g.CountryOf6(&dst)
			}
			if need&geoNeedSrcAS != 0 {
				pf.srcASN = g.ASNOf6(&src)
			}
			if need&geoNeedDstAS != 0 {
				pf.dstASN = g.ASNOf6(&dst)
			}
			dp.geo.Lookups++
		} else {
			dp.geo.NoDB++
		}
	}
	// No early return for stateless terms, as aclEval has: what is left without
	// a flow is a few untaken branches, and there is no key to set aside.
	var tr flowTrack6
	tracked := dp.flows6 != nil && (aclChainNeedsFlow(chain) || pol != nil ||
		(dir == aclIngress && dp.aclTrackAll(m.InputIf)))
	if tracked {
		tr = dp.flowLookup6(dp.flows6, data, l3, l4off, proto8,
			uint32(dp.ifFib6(m.InputIf).ID), &pf)
	}
	v := aclContinue
	if len(chain) != 0 {
		v = dp.aclEvalTerms6(chain, m, src, dst, proto, &pf)
	}
	if tracked {
		last := dir != aclIngress || !dp.hasOutFilter
		if pf.appSkipped && (v == aclDrop || v == aclReject) {
			v = aclContinue
			if dp.dpi != nil {
				dp.dpi.ProvisionalPkts++
				dp.dpi.ProvisionalBytes += dp.Pool.LiveLenOf(m)
			}
		}
		if pol != nil {
			// The forwarding decision, IPv6: the same rules (fwdPre), the
			// same order, the same shard-lock discipline as aclEval.
			apply := fwdWord(fwdUndecided)
			wasSkipped := pf.appSkipped
			act := fwdPre(dp, &tr, &pf, v == aclContinue, true, pol.hasApps, 0, &dst)
			switch act {
			case fwdActUse:
				apply = pf.fwdDec
			case fwdActHold:
				pf.fwdDec = fwdWordOf(fwdUseFIB, true)
			case fwdActWalk, fwdActRedecide, fwdActAppBind:
				pf.fwdDec = dp.fwdWalkBind(pol, aclMatchIndex6(pol.ca, src, dst, proto, &pf),
					flowHash6(data, l3), true, true, 0, &dst, &pf)
			}
			pf.appSkipped = wasSkipped
			dp.flowCommit6(dp.flows6, &tr, m, &pf, v == aclContinue, act, dir, false)
			if act == fwdActHold || act.walks() {
				apply = pf.fwdDec
			}
			if !apply.undecided() && dp.fwdApply(m, apply.decision(), true) {
				v = aclDropPreset
				m.Error = ErrNoForwardingMember
			}
			if last && v == aclContinue && tr.valid && !tr.admitted { // see aclEval
				dp.flows6.admit(tr.key, flowAdmission(&pf))
			}
		} else {
			dp.flowCommit6(dp.flows6, &tr, m, &pf, v == aclContinue, fwdActNone, dir, last)
		}
		dp.dpiStep6(dp.flows6, &tr, data, l3, &pf)
	} else if pol != nil && v == aclContinue {
		// Permitted packets only: see aclEval.
		if dec := dp.fwdDecideStateless6(pol, m, src, dst, proto, &pf, flowHash6(data, l3)); dec != fwdUndecided {
			if dp.fwdApply(m, dec, true) {
				v = aclDropPreset
				m.Error = ErrNoForwardingMember
			}
		}
	}
	if dp.hasOutFilter {
		switch permitted := tr.valid && v == aclContinue; {
		case dir == aclIngress:
			dp.flowArrived6(m, permitted && !tr.admitted, &pf)
		case permitted && dp.Pool.waitsLive != 0:
			dp.Pool.unwait(dp.Pool.idOf(m)) // IPv6 leaves under the key it came with
		}
	}
	return v
}

// aclEvalTerms6 is the IPv6 term walk, split out of aclEval6 so the flow hook
// can bracket it — the mirror of aclEvalTerms.
func (dp *Dataplane) aclEvalTerms6(chain []*compiledACL, m *PacketBuffer, src, dst IP6, proto uint16, pfp *pktFields) aclVerdict {
	pf := pfp
	for _, ca := range chain {
		idx := -1 // written out, not aclMatchIndex6: see aclEvalTerms
		if ca.tss != nil {
			idx = ca.tss.match6(src, dst, proto, pf)
		} else {
			r6s := ca.rules6
			for i := range ca.rules {
				r := &ca.rules[i]
				if r.family == aclFamV4 { // v4-only term never matches a v6 packet
					continue
				}
				if r6s != nil { // address-bearing filter: check the v6 prefixes
					r6 := &r6s[i]
					if !ip6MaskMatch(src, r6.src6, r6.srcMask6) || !ip6MaskMatch(dst, r6.dst6, r6.dstMask6) {
						continue
					}
				}
				if r.proto != aclAnyProto && r.proto != proto {
					continue
				}
				if !aclRecheck(ca, r, pf) {
					continue
				}
				idx = i
				break
			}
		}
		if idx >= 0 {
			return dp.aclApply(ca, idx, dp.Pool.LiveLenOf(m), pf)
		}
		if ca.hasDefault {
			ca.defHits++
			if ca.defaultPermit {
				return aclContinue
			}
			return aclDrop
		}
	}
	dp.acl.denies++
	return aclDrop
}

// ip6And masks an address; ip6MaskMatch reports whether addr is in net/mask.
func ip6And(a, mask IP6) (out IP6) {
	for i := range a {
		out[i] = a[i] & mask[i]
	}
	return
}

func ip6MaskMatch(addr, net, mask IP6) bool {
	for i := range addr {
		if addr[i]&mask[i] != net[i] {
			return false
		}
	}
	return true
}

// --- observability ----------------------------------------------------------

// ACLTermStat is one term's counters (per worker).
type ACLTermStat struct {
	Filter string
	Term   string // "" = the filter's default-action
	Permit bool
	Hits   uint64
	Bytes  uint64
}

// ACLStats snapshots per-term hit/byte counters plus the implicit-deny count.
func (dp *Dataplane) ACLStats() ([]ACLTermStat, uint64) {
	if dp.acl == nil {
		return nil, 0
	}
	var out []ACLTermStat
	for _, ca := range dp.acl.byName {
		for i := range ca.rules {
			out = append(out, ACLTermStat{Filter: ca.name, Term: ca.names[i],
				Permit: aclVerdict(ca.rules[i].disp) == aclContinue, Hits: ca.hits[i], Bytes: ca.bytes[i]})
		}
		if ca.hasDefault {
			out = append(out, ACLTermStat{Filter: ca.name, Term: "",
				Permit: ca.defaultPermit, Hits: ca.defHits})
		}
	}
	return out, dp.acl.denies
}

// ACLCounterStat is one named counter's total (per worker).
type ACLCounterStat struct {
	Name  string
	Hits  uint64
	Bytes uint64
}

// ACLNamedCounters snapshots the `count` action counters, plus the reject
// total (docs/DESIGN-ACL-ACTIONS.md).
func (dp *Dataplane) ACLNamedCounters() (counters []ACLCounterStat, rejects uint64) {
	if dp.acl == nil {
		return nil, 0
	}
	for i := range dp.acl.counters {
		counters = append(counters, ACLCounterStat{
			Name: dp.acl.counters[i].name, Hits: dp.acl.counters[i].hits,
			Bytes: dp.acl.counters[i].bytes})
	}
	return counters, dp.acl.rejects
}

// ACLPolicerStat is one policer's conform/exceed packet totals (per worker).
type ACLPolicerStat struct {
	Name    string
	Conform uint64 // packets within rate (permitted)
	Exceed  uint64 // packets over rate (dropped)
}

// ACLPolicers snapshots the token-bucket policers' conform/exceed counts.
func (dp *Dataplane) ACLPolicers() []ACLPolicerStat {
	if dp.acl == nil {
		return nil
	}
	out := make([]ACLPolicerStat, 0, len(dp.acl.policers))
	for i := range dp.acl.policers {
		out = append(out, ACLPolicerStat{Name: dp.acl.policers[i].name,
			Conform: dp.acl.policers[i].conform, Exceed: dp.acl.policers[i].exceed})
	}
	return out
}

// ACLAttached reports how many filters are attached to a logical interface in
// each direction.
func (dp *Dataplane) ACLAttached(ifID uint16) (ingress, egress int) {
	st := dp.acl
	if st == nil {
		return 0, 0
	}
	if int(ifID) < len(st.ingress) {
		ingress = len(st.ingress[ifID])
	}
	if int(ifID) < len(st.egress) {
		egress = len(st.egress[ifID])
	}
	return ingress, egress
}
