package runner

// ACL plumbing: build the acl-input / acl-output feature nodes from config,
// resolve filters + interface attachments into the dataplane's identifier
// space, and push to workers — at boot (in program) and live (SetACL).

import (
	"fmt"
	"sort"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/geoip"
)

// aclHasIngress reports whether the ingress classify node is on its arc. The
// node is always registered (forwarderFeatures); this decides whether packets
// visit it, at Start and on every live ACL or forwarding push
// (switchACLFeatures).
// A forwarding policy is evaluated inside that node (docs/DESIGN-IBF.md), so an
// interface with a policy and no ACL still needs it.
func aclHasIngress(cfg *config.Config) bool {
	// `system flows` tracks every forwarded flow on its own: the tracking
	// hook lives in this node, so the node is on the arc even when no
	// interface has a filter. Without this, `flows { enable; }` and an export
	// block committed fine and exported nothing (labs 400/405 used to attach
	// a permit-all filter to make records appear).
	if cfg.System.Flows.Tracking() {
		return true
	}
	for _, ifc := range cfg.Interfaces {
		if len(ifc.IngressACL) > 0 || ifc.ForwardingPolicy != "" {
			return true
		}
		for _, s := range ifc.VLANs {
			if len(s.IngressACL) > 0 || s.ForwardingPolicy != "" {
				return true
			}
		}
	}
	return false
}

func aclHasEgress(cfg *config.Config) bool {
	for _, ifc := range cfg.Interfaces {
		if len(ifc.EgressACL) > 0 {
			return true
		}
		for _, s := range ifc.VLANs {
			if len(s.EgressACL) > 0 {
				return true
			}
		}
	}
	return false
}

// aclInputFeature / aclOutputFeature return the ACL feature node for a
// direction only when some interface uses it, so the node is present (and on
// the fast path) only when needed.
func aclInputFeature(cfg *config.Config) []dataplane.Feature {
	if aclHasIngress(cfg) {
		return []dataplane.Feature{{Name: "acl-input", Fn: dataplane.AclInputFn}}
	}
	return nil
}

func aclOutputFeature(cfg *config.Config) []dataplane.Feature {
	if aclHasEgress(cfg) {
		return []dataplane.Feature{{Name: "acl-output", Fn: dataplane.AclOutputFn}}
	}
	return nil
}

// aclInput6Feature / aclOutput6Feature are the IPv6 twins, on the v6 arc. They
// share the same compiled filters (the matcher is family-aware).
func aclInput6Feature(cfg *config.Config) []dataplane.Feature {
	if aclHasIngress(cfg) {
		return []dataplane.Feature{{Name: "acl6-input", Fn: dataplane.AclInput6Fn}}
	}
	return nil
}

func aclOutput6Feature(cfg *config.Config) []dataplane.Feature {
	if aclHasEgress(cfg) {
		return []dataplane.Feature{{Name: "acl6-output", Fn: dataplane.AclOutput6Fn}}
	}
	return nil
}

// mask128Bits builds a 16-byte IPv6 prefix mask from a bit length.
func mask128Bits(bits int) (m dataplane.IP6) {
	for i := 0; i < 16 && bits > 0; i++ {
		if bits >= 8 {
			m[i] = 0xff
			bits -= 8
		} else {
			m[i] = byte(0xff << (8 - bits))
			bits = 0
		}
	}
	return
}

// ipv4PreFeatures is the ordered pre-lookup feature chain: acl-input runs
// before nat44 (so ingress ACLs match the packet as received, pre-NAT), then
// lb4 (a VIP hit is DSR'd straight to ip4-rewrite, after ACLs/NAT), then
// endpoint-policy LAST — workload policy must evaluate post-DNAT addresses (real
// pod IPs, never ClusterIPs; docs/DESIGN-K8S-NETPOL.md section 3).
// The DNAT reverse (lb4-rev) runs after endpoint-policy so policy evaluates
// the real endpoint tuple on replies too (pre-un-DNAT; see Lb4RevFn).
func ipv4PreFeatures(cfg *config.Config) []dataplane.Feature {
	f := append(aclInputFeature(cfg), natFeature(cfg)...)
	f = append(f, lbFeature(cfg)...)
	f = append(f, polFeature(cfg)...)
	return append(f, lbRevFeature(cfg)...)
}

// ipv6PreFeatures is the v6 pre-lookup chain: acl6-input, then lb6 (a v6 VIP
// hit is DSR-L2'd straight to ip6-rewrite, after ACLs). No v6 NAT yet.
func ipv6PreFeatures(cfg *config.Config) []dataplane.Feature {
	return append(aclInput6Feature(cfg), lbFeature6(cfg)...)
}

// The feature nodes a forwarder registers, in arc order. All of them are in
// every worker's graph from the start; the ones the configuration does not
// use are registered Off, so no packet visits them, and a later commit
// switches them on without the graph (and so the ports) being rebuilt
// (dataplane/feature_arc.go). The order here is the order on the arc and
// must agree with ipv4PreFeatures / ipv6PreFeatures above, which a test pins.
var (
	allIPv4PreFeatures = []dataplane.Feature{
		{Name: "acl-input", Fn: dataplane.AclInputFn},
		{Name: "nat44", Fn: dataplane.Nat44Fn},
		dataplane.LBFeature(),
		dataplane.PolicyFeature(),
		dataplane.LBRevFeature(),
	}
	allIPv4OutFeatures = []dataplane.Feature{{Name: "acl-output", Fn: dataplane.AclOutputFn}}
	allIPv6PreFeatures = []dataplane.Feature{
		{Name: "acl6-input", Fn: dataplane.AclInput6Fn},
		dataplane.LBFeature6(),
	}
	allIPv6OutFeatures = []dataplane.Feature{{Name: "acl6-output", Fn: dataplane.AclOutput6Fn}}
)

// registered returns every feature of an arc, with the ones not in `on`
// marked Off.
func registered(all, on []dataplane.Feature) []dataplane.Feature {
	out := make([]dataplane.Feature, len(all))
	for i, f := range all {
		f.Off = true
		for _, o := range on {
			if o.Name == f.Name {
				f.Off = false
				break
			}
		}
		out[i] = f
	}
	return out
}

// forwarderFeatures fills a forwarder config's four feature arcs for cfg.
func forwarderFeatures(c *dataplane.Config, cfg *config.Config) {
	c.IPv4Features = registered(allIPv4PreFeatures, ipv4PreFeatures(cfg))
	c.IPv4OutputFeatures = registered(allIPv4OutFeatures, aclOutputFeature(cfg))
	c.IPv6Features = registered(allIPv6PreFeatures, ipv6PreFeatures(cfg))
	c.IPv6OutputFeatures = registered(allIPv6OutFeatures, aclOutput6Feature(cfg))
}

// aclConfigFor resolves the config's ACL world into the dataplane's wire spec:
// filters compiled to rule specs, attachments resolved to ifIDs. It can FAIL,
// and the failure is the point: an application name the
// running classifier does not know must stop the commit (which reverts) or the
// start, never compile into a term that silently matches nothing.
func (r *Runner) aclConfigFor(cfg *config.Config) (dataplane.ACLConfig, error) {
	ac := dataplane.ACLConfig{Attach: map[uint16]dataplane.ACLAttach{}}
	polBuckets := map[string][]string{} // policer name → its bucket names (one per cap)
	for _, name := range sortedPolicerNames(cfg.Policers) {
		p := cfg.Policers[name]
		for i, lim := range p.Limits {
			bn := name
			if len(p.Limits) > 1 {
				bn = fmt.Sprintf("%s#%d", name, i) // distinct bucket per cap
			}
			burst := uint64(0)
			if !lim.PPS {
				burst = p.Burst // the burst keyword sizes the bit-rate cap (bytes)
			}
			ac.Policers = append(ac.Policers, policerSpec(bn, lim.Rate, burst, lim.PPS))
			polBuckets[name] = append(polBuckets[name], bn)
		}
	}
	for _, name := range sortedACLNames(cfg.ACL) {
		f := cfg.ACL[name]
		spec := dataplane.ACLSpec{Name: name}
		if f.DefaultAction != "" {
			spec.HasDefault = true
			spec.DefaultPermit = f.DefaultAction == "permit"
		}
		for _, t := range f.Terms {
			disp := dataplane.ACLDeny
			switch t.Action {
			case "permit", "rate-limit": // rate-limit: conforming traffic permits
				disp = dataplane.ACLPermit
			case "reject":
				disp = dataplane.ACLReject
			}
			var policers []string
			if t.Action == "rate-limit" {
				if t.Rate > 0 { // inline `action rate-limit <rate>`: anonymous per-term bucket
					bn := name + "/" + t.Name
					ac.Policers = append(ac.Policers, policerSpec(bn, t.Rate, 0, t.RatePPS))
					policers = []string{bn}
				} else { // named policer: all its caps (bps and/or pps) apply
					policers = polBuckets[t.Policer]
				}
			}
			rs := ruleSpecFromMatch(t.Name, t.ACLMatch, f.Family)
			rs.Disp, rs.Counters, rs.Policers = disp, t.Count, policers
			if len(t.Application) > 0 {
				apps, err := r.resolveApps(fmt.Sprintf("acl filter %s term %s", name, t.Name), t.Application)
				if err != nil {
					return dataplane.ACLConfig{}, err
				}
				rs.Apps = apps
			}
			spec.Rules = append(spec.Rules, rs)
		}
		ac.Filters = append(ac.Filters, spec)
	}
	attach := func(lif config.LogicalIf, ing, egr []string) {
		if len(ing) == 0 && len(egr) == 0 {
			return
		}
		id, ok := r.IfID(lif)
		if !ok {
			return
		}
		a := ac.Attach[id]
		a.Ingress = append(a.Ingress, ing...)
		a.Egress = append(a.Egress, egr...)
		ac.Attach[id] = a
		if id > ac.MaxIf {
			ac.MaxIf = id
		}
		ac.HasIn = ac.HasIn || len(ing) > 0
		ac.HasOut = ac.HasOut || len(egr) > 0
	}
	for name, ifc := range cfg.Interfaces {
		// irb units resolve like any interface; their ifIDs are the BVIs
		attach(config.LogicalIf{Device: name}, ifc.IngressACL, ifc.EgressACL)
		for vid, sub := range ifc.VLANs {
			attach(config.LogicalIf{Device: name, VLAN: vid}, sub.IngressACL, sub.EgressACL)
		}
	}
	// `system flows { enable; }` makes every attached chain track flows, which
	// is what gives `teractl show flows` something to show before any term
	// consumes flow state. A filter with a `state` term tracks regardless —
	// SetACL sets needsFlow on it directly.
	ac.TrackFlows = cfg.System.Flows.Tracking()
	if ac.TrackFlows {
		ac.TrackAll = r.trackAllIfs(cfg)
	}
	return ac, nil
}

// trackAllIfs is the set of logical interfaces whose ingress traffic is
// flow-tracked with no filter attached: every interface, or the ones named
// by `system flows export interfaces` (a named device covers its
// subinterfaces too). Interfaces with a filter are tracked by their chain
// (TrackFlows); listing them here as well is harmless.
func (r *Runner) trackAllIfs(cfg *config.Config) map[uint16]bool {
	var only map[string]bool
	if f := cfg.System.Flows; f != nil && f.Export != nil {
		only = f.Export.InterfaceSet()
	}
	out := map[uint16]bool{}
	add := func(lif config.LogicalIf) {
		if id, ok := r.IfID(lif); ok {
			out[id] = true
		}
	}
	for name, ifc := range cfg.Interfaces {
		if only != nil && !only[name] {
			continue
		}
		add(config.LogicalIf{Device: name})
		for vid := range ifc.VLANs {
			add(config.LogicalIf{Device: name, VLAN: vid})
		}
	}
	return out
}

// ruleSpecFromMatch resolves the MATCH half of a term into the dataplane's
// rule spec. ACL terms and Intent-Based Forwarding policy terms share it
// (docs/DESIGN-IBF.md): they are the same match program, and compiling one of
// them a second way is how the two would come to disagree about what
// `destination-country nl` means. The caller adds its own action half
// (disposition and counters for an ACL, a group for a policy).
//
// filterFamily is the enclosing filter's default family, "" for a policy.
func ruleSpecFromMatch(name string, t config.ACLMatch, filterFamily string) dataplane.ACLRuleSpec {
	rs := dataplane.ACLRuleSpec{Name: name, Proto: 0x100}
	rs.StateMask = aclStateMask(t.State)
	for _, pr := range t.SrcPorts {
		rs.SrcPortList = append(rs.SrcPortList, dataplane.ACLPortRange{Lo: pr.Lo, Hi: pr.Hi})
	}
	for _, pr := range t.DstPorts {
		rs.DstPortList = append(rs.DstPortList, dataplane.ACLPortRange{Lo: pr.Lo, Hi: pr.Hi})
	}
	// Geo matches. Country codes are packed here from the validated
	// two-letter strings; there is no runtime registry to resolve
	// against, unlike Apps (the code set is the fixed ISO standard, so
	// the parse and validate stages already refused anything unknown).
	for _, c := range t.SrcCountry {
		if cc, ok := geoip.ParseCountry(c); ok {
			rs.SrcCountries = append(rs.SrcCountries, cc)
		}
	}
	for _, c := range t.DstCountry {
		if cc, ok := geoip.ParseCountry(c); ok {
			rs.DstCountries = append(rs.DstCountries, cc)
		}
	}
	rs.SrcASNs = append(rs.SrcASNs, t.SrcASN...)
	rs.DstASNs = append(rs.DstASNs, t.DstASN...)
	if t.Source != nil {
		if t.Source.Addr().Is4() {
			rs.SrcNet, rs.SrcMask, rs.Family = be32(t.Source.Addr()), mask32(t.Source.Bits()), 4
		} else {
			rs.Src6, rs.SrcMask6, rs.Family = t.Source.Addr().As16(), mask128Bits(t.Source.Bits()), 6
		}
	}
	if t.Destination != nil {
		if t.Destination.Addr().Is4() {
			rs.DstNet, rs.DstMask, rs.Family = be32(t.Destination.Addr()), mask32(t.Destination.Bits()), 4
		} else {
			rs.Dst6, rs.DstMask6, rs.Family = t.Destination.Addr().As16(), mask128Bits(t.Destination.Bits()), 6
		}
	}
	if t.Protocol != "" {
		if pn, ok := config.ACLProtoNum(t.Protocol); ok {
			rs.Proto = pn
		}
	}
	if t.SrcPort != nil {
		rs.SPLo, rs.SPHi, rs.MatchSP = t.SrcPort.Lo, t.SrcPort.Hi, true
	}
	if t.DstPort != nil {
		rs.DPLo, rs.DPHi, rs.MatchDP = t.DstPort.Lo, t.DstPort.Hi, true
	}
	if t.TCPFlags != "" {
		if mask, val, err := config.ParseTCPFlags(t.TCPFlags); err == nil {
			rs.TCPFlagsMask, rs.TCPFlagsVal, rs.MatchFlags = mask, val, true
		}
	}
	if t.PacketLength != nil {
		rs.LenLo, rs.LenHi, rs.MatchLen = t.PacketLength.Lo, t.PacketLength.Hi, true
	}
	if t.Fragment != "" {
		rs.MatchFrag, rs.WantFrag = true, t.Fragment == "yes"
	}
	if t.ICMPType != nil {
		rs.ICMPType, rs.MatchIType = uint8(*t.ICMPType), true
	}
	if t.ICMPCode != nil {
		rs.ICMPCode, rs.MatchICode = uint8(*t.ICMPCode), true
	}
	// explicit family (term overrides the filter default) pins the term
	// even when it has no address; the dataplane then skips it on the
	// other family for free (v6 terms get a compile-time impossible-v4
	// match; aclEval6 skips v4 terms). Validation already ensures any
	// address the term carries agrees with this family.
	eff := t.Family
	if eff == "" {
		eff = filterFamily
	}
	switch eff {
	case "inet":
		rs.Family = 4
	case "inet6":
		rs.Family = 6
	}
	return rs
}

// where is the operator-facing location of the term ("acl filter f term t", or
// "forwarding policy p term t"): the same resolution serves both, and the
// message must name the block the operator actually wrote.
// resolveApps translates a term's application names into AppIDs through the
// running classifier's registry. Every failure mode is an error with the
// operator's next step in it — the alternative on each path is a term that
// looks configured and matches nothing.
func (r *Runner) resolveApps(where string, names []string) ([]dataplane.AppID, error) {
	reg := r.dpi.Registry()
	if reg == nil {
		return nil, fmt.Errorf("%s: application matching requires system dpi { enable; } (and a binary built with NDPI=static|shared)", where)
	}
	out := make([]dataplane.AppID, 0, len(names))
	for _, n := range names {
		id, ok := reg.Lookup(n)
		if !ok {
			return nil, fmt.Errorf("%s: unknown application %q (the classifier knows %d applications; teractl show applications -known)", where, n, reg.Nameable())
		}
		if id == dataplane.AppUnknown {
			// "unknown" is the registry's label for "no application", not an
			// application. An application set never matches unidentified
			// traffic (appListHas), so a term naming it would commit cleanly
			// and then match nothing, which is the exact failure the unknown-
			// name error above exists to prevent.
			return nil, fmt.Errorf("%s: %q is not an application, it is the absence of one, "+
				"and an application term never matches unidentified traffic. "+
				"Match unidentified traffic on its addresses or ports instead", where, n)
		}
		out = append(out, id)
	}
	return out, nil
}

// switchACLFeatures puts the ACL nodes on their arcs when cfg uses them and
// takes them off when it does not, so the first filter (or forwarding
// policy) of a direction and the last one are live changes like any other.
// It runs in the same worker command as the program it goes with: no vector
// sees a node switched on with the previous program, or the new program
// with its node still off.
//
// The rule is aclHasIngress / aclHasEgress, the same one Start builds the
// arcs from, so a live commit and a restart reach the same graph
// (TestLiveACLCommitReachesTheBootGraph).
func switchACLFeatures(dp *dataplane.Dataplane, cfg *config.Config) {
	in, out := aclHasIngress(cfg), aclHasEgress(cfg)
	dp.SetFeature("acl-input", in)
	dp.SetFeature("acl6-input", in)
	dp.SetFeature("acl-output", out)
	dp.SetFeature("acl6-output", out)
}

// SetACL re-pushes the ACL program to every worker live (mailbox) and
// switches the ACL nodes to match — used by the engine when filters or
// attachments change, the first and the last of a direction included. The
// first term that matches on flow state brings the flow table with it, in
// the same worker command (execWithFlows).
// Resolution failure (an unknown application name) aborts BEFORE any worker is
// touched, so the running program is unchanged and the engine reverts cleanly.
func (r *Runner) SetACL(cfg *config.Config) error {
	ac, err := r.aclConfigFor(cfg)
	if err != nil {
		return err
	}
	r.execWithFlows(cfg, func(dp *dataplane.Dataplane) {
		dp.SetACL(ac)
		switchACLFeatures(dp, cfg)
	})
	r.aclTrackFlows = ac.TrackFlows
	if svc := r.pcp.Load(); svc != nil { // the PCP policy filter may have been edited
		svc.refresh(cfg)
	}
	return nil
}

// ACLTermSnap is one term's aggregated counters (across workers).
type ACLTermSnap struct {
	Filter string
	Term   string // "" = the filter's default-action
	Permit bool
	Hits   uint64
	Bytes  uint64
}

// ACLStats snapshots per-term hit/byte counters and the implicit-deny total.
func (r *Runner) ACLStats() ([]ACLTermSnap, uint64) {
	type slot struct {
		terms  []dataplane.ACLTermStat
		denies uint64
	}
	per := make([]slot, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i].terms, per[i].denies = dp.ACLStats() })
	type key struct{ f, t string }
	sum := map[key]*ACLTermSnap{}
	var order []key
	var denies uint64
	for _, s := range per {
		denies += s.denies
		for _, ts := range s.terms {
			k := key{ts.Filter, ts.Term}
			acc := sum[k]
			if acc == nil {
				acc = &ACLTermSnap{Filter: ts.Filter, Term: ts.Term, Permit: ts.Permit}
				sum[k] = acc
				order = append(order, k)
			}
			acc.Hits += ts.Hits
			acc.Bytes += ts.Bytes
		}
	}
	out := make([]ACLTermSnap, 0, len(order))
	for _, k := range order {
		out = append(out, *sum[k])
	}
	return out, denies
}

// ACLPolicerSnap is one policer's conform/exceed totals aggregated across workers.
type ACLPolicerSnap struct {
	Name    string
	Conform uint64
	Exceed  uint64
}

// ACLPolicers aggregates the token-bucket policers' conform/exceed counts across
// all workers (each has its own bucket; totals are summed for observability).
func (r *Runner) ACLPolicers() []ACLPolicerSnap {
	per := make([][]dataplane.ACLPolicerStat, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.ACLPolicers() })
	sum := map[string]*ACLPolicerSnap{}
	var order []string
	for _, ps := range per {
		for _, p := range ps {
			acc := sum[p.Name]
			if acc == nil {
				acc = &ACLPolicerSnap{Name: p.Name}
				sum[p.Name] = acc
				order = append(order, p.Name)
			}
			acc.Conform += p.Conform
			acc.Exceed += p.Exceed
		}
	}
	out := make([]ACLPolicerSnap, 0, len(order))
	for _, n := range order {
		out = append(out, *sum[n])
	}
	return out
}

// ACLCounterSnap is one `count <name>` counter's totals across workers.
type ACLCounterSnap struct {
	Name    string
	Packets uint64
	Bytes   uint64
}

// ACLCounters aggregates the named counters (the `count` action) across all
// workers, in the order the filters first name them, and returns the total of
// packets answered by a `reject` action beside them.
func (r *Runner) ACLCounters() ([]ACLCounterSnap, uint64) {
	type slot struct {
		counters []dataplane.ACLCounterStat
		rejects  uint64
	}
	per := make([]slot, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i].counters, per[i].rejects = dp.ACLNamedCounters() })
	sum := map[string]*ACLCounterSnap{}
	var order []string
	var rejects uint64
	for _, s := range per {
		rejects += s.rejects
		for _, c := range s.counters {
			acc := sum[c.Name]
			if acc == nil {
				acc = &ACLCounterSnap{Name: c.Name}
				sum[c.Name] = acc
				order = append(order, c.Name)
			}
			acc.Packets += c.Hits
			acc.Bytes += c.Bytes
		}
	}
	out := make([]ACLCounterSnap, 0, len(order))
	for _, n := range order {
		out = append(out, *sum[n])
	}
	return out, rejects
}

func sortedACLNames(m map[string]*config.ACLFilter) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// policerSpec resolves a policer's rate/burst into the dataplane spec: bytes and
// bytes/s for a bit-rate policer, packets and packets/s for a pps one, defaulting
// the burst to 250 ms of the rate when unset.
func policerSpec(name string, rate, burst uint64, pps bool) dataplane.ACLPolicerSpec {
	s := dataplane.ACLPolicerSpec{Name: name, PerPacket: pps}
	if pps {
		s.Rate, s.Burst = float64(rate), float64(burst)
		if s.Burst == 0 {
			if s.Burst = s.Rate * 0.25; s.Burst < 64 {
				s.Burst = 64
			}
		}
	} else {
		s.Rate, s.Burst = float64(rate)/8, float64(burst)
		if s.Burst == 0 {
			if s.Burst = s.Rate * 0.25; s.Burst < 1500 {
				s.Burst = 1500
			}
		}
	}
	return s
}

func sortedPolicerNames(m map[string]*config.Policer) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// aclStateMask converts a term's `state` list into the dataplane bitmask.
// The value order matches flow_track.go's flowMatch* constants, which is what
// lets the recheck be a single shift-and-test.
func aclStateMask(states []string) uint8 {
	var m uint8
	for _, v := range states {
		switch v {
		case "new":
			m |= dataplane.ACLStateNew
		case "established":
			m |= dataplane.ACLStateEstablished
		case "invalid":
			m |= dataplane.ACLStateInvalid
		}
	}
	return m
}
