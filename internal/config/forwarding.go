package config

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
)

// Intent-Based Forwarding validation (docs/DESIGN-IBF.md).
//
// Two rules here carry most of the design:
//
//   - A group resolves its members in ITS OWN table, not in the table of
//     whichever interface's policy happens to name it. A globally named group
//     that meant different next-hops depending on where it was referenced
//     would be impossible to reason about.
//   - A forwarding decision is taken once for a flow and then held, so a term
//     may only match on facts that are known on the flow's first packet and
//     constant for its life. Fields that describe one packet (length, flags,
//     fragmentation, ICMP type/code) or that are not yet known when the
//     decision is made (state, application) are refused rather than silently
//     matching something the operator did not intend.

// GroupTable returns the routing table a group's members resolve in.
func GroupTable(g *ForwardingGroup) string {
	if g.Table == "" {
		return "main"
	}
	return g.Table
}

// BMPTable is the routing table a BMP feed supplies provenance for.
func BMPTable(b *BMPConfig) string {
	if b == nil || b.Table == "" {
		return "main"
	}
	return b.Table
}

// MemberFamilies reports which address families a member can carry traffic
// for: a next-hop member serves its own family, a tunnel member serves both.
func MemberFamilies(m *ForwardingMember) (v4, v6 bool) {
	if m.Interface != "" {
		return true, true
	}
	if !m.NextHop.IsValid() {
		return false, false
	}
	return m.NextHop.Is4(), m.NextHop.Is6()
}

// Empty reports whether any forwarding group or policy is configured.
func (f Forwarding) Empty() bool { return f.empty() }

func validateForwarding(c *Config, addf, addBoot func(string, ...any)) {
	for _, gname := range sortedKeys(c.Forwarding.Groups) {
		g := c.Forwarding.Groups[gname]
		where := "forwarding group " + gname
		tbl := GroupTable(g)
		if c.Routing.Tables[tbl] == nil {
			addf("%s: table %q does not exist", where, tbl)
		}
		// 0 is the UNSET value (DegradedWeightOrDefault turns it into 25), not
		// a legal percentage: the text parser and the set-path both refuse a
		// literal 0 and say "1-100". The old test here read `< 0 || > 100`,
		// which accepted 0 while printing a message that said it would not —
		// reachable through JSON config, where nothing else enforces the
		// range. Spell the two cases out, and show the value that was wrong.
		if g.DegradedWeight != 0 && (g.DegradedWeight < 1 || g.DegradedWeight > 100) {
			addf("%s: degraded-weight is a percentage 1-100, got %d", where, g.DegradedWeight)
		}
		if g.Fallback != "" && g.Fallback != "fib" && g.Fallback != "drop" {
			addf("%s: fallback must be fib or drop", where)
		}
		active := 0
		seenTarget := map[string]string{} // target -> member name
		for _, mname := range sortedKeys(g.Members) {
			m := g.Members[mname]
			mwhere := fmt.Sprintf("%s member %s", where, mname)
			switch {
			case m.NextHop.IsValid() && m.Interface != "":
				addf("%s: next-hop and interface are mutually exclusive", mwhere)
			case m.Interface != "":
				ti := c.Interfaces[m.Interface]
				switch {
				case ti == nil:
					addf("%s: interface %q does not exist", mwhere, m.Interface)
				case ti.Tunnel == nil && ti.Wireguard == nil:
					// Only tunnel interfaces can be an egress by name: a plain
					// Ethernet interface needs a next-hop to build a rewrite.
					addf("%s: interface %q is not a GRE or wireguard tunnel interface (an Ethernet member needs next-hop)", mwhere, m.Interface)
				}
			case m.NextHop.IsValid():
				if m.NextHop.IsUnspecified() {
					addf("%s: next-hop must be a real address", mwhere)
				} else if _, err := ResolveNextHop(c, tbl, m.NextHop); err != nil {
					// Deliberately the same rule (and the same message) as a
					// static route's next-hop, resolved in the GROUP's table.
					add := addf
					if isLinkLocalScoped(err) {
						add = addBoot
					}
					add("%s: %v in table %s", mwhere, err, tbl)
				}
			default:
				addf("%s: needs next-hop <addr> or interface <tunnel>", mwhere)
			}
			key := m.Interface
			if m.NextHop.IsValid() {
				key = m.NextHop.String()
			}
			if key != "" {
				if prev, dup := seenTarget[key]; dup {
					addf("%s: %s is already member %s of this group", mwhere, key, prev)
				} else {
					seenTarget[key] = mname
				}
			}
			if !m.Inactive {
				active++
			}
		}
		if active == 0 {
			addf("%s: needs at least one active member", where)
		}
		validateGroupEligibility(c, gname, g, where, addf)
	}
	validateBGPNeighborNames(c, addf)
	validateBMP(c, addf)
	validateEligibilityTargets(c, addf)

	for _, pname := range sortedKeys(c.Forwarding.Policies) {
		pl := c.Forwarding.Policies[pname]
		where := "forwarding policy " + pname
		if len(pl.Terms) == 0 {
			addf("%s: needs at least one term", where)
		}
		for _, t := range pl.Terms {
			twhere := fmt.Sprintf("%s term %s", where, t.Name)
			if bad := t.UnsupportedFields(MatchScopeForwarding); len(bad) > 0 {
				addf("%s: %s cannot be matched in a forwarding policy: a flow's path is chosen "+
					"from its first packet and then held, so it may only match on what is known "+
					"then and stays true (source, destination, protocol, ports, country, asn) "+
					"or on what becomes known once and then stays final (application)",
					twhere, humanList(bad))
			}
			validateMatchShape(c, t.ACLMatch, twhere, addf)
			validateForwardingApps(c, t, twhere, addf)
			if t.Forward == ForwardFIB {
				continue
			}
			g := c.Forwarding.Groups[t.Forward]
			if g == nil {
				addf("%s: forwards to unknown group %q", twhere, t.Forward)
				continue
			}
			// A term that can only ever match one family must have a member
			// that can carry it, or it is a silent blackhole.
			if fam := termFamily(t.ACLMatch); fam != "" {
				anyV4, anyV6 := groupFamilies(g)
				if fam == "inet" && !anyV4 {
					addf("%s: group %s has no IPv4 member", twhere, t.Forward)
				}
				if fam == "inet6" && !anyV6 {
					addf("%s: group %s has no IPv6 member", twhere, t.Forward)
				}
			}
		}
	}

	// attachments
	checkAttach := func(where, policy string) {
		if policy == "" {
			return
		}
		if c.Forwarding.Policies[policy] == nil {
			addf("%s: forwarding-policy %q is not defined", where, policy)
		}
	}
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc.ForwardingPolicy != "" && ifc.Bridge != "" {
			addf("interface %s: forwarding-policy is an L3 feature; this interface is a bridge member", name)
		}
		checkAttach("interface "+name, ifc.ForwardingPolicy)
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			if sub.ForwardingPolicy != "" && sub.Bridge != "" {
				addf("interface %s vlan %s: forwarding-policy is an L3 feature; this unit is a bridge member", name, vid)
			}
			checkAttach(fmt.Sprintf("interface %s vlan %s", name, vid), sub.ForwardingPolicy)
		}
	}
}

// validateMatchShape applies the match-half checks that are the same wherever a
// match is used (family/address agreement, protocol, port dependencies, geo
// dependencies). ACL terms have their own copy that also reports the filter
// name; this is the forwarding-term version.
func validateMatchShape(c *Config, m ACLMatch, where string, addf func(string, ...any)) {
	if m.Family == "bridge" {
		addf("%s: family bridge is not an L3 forwarding decision", where)
	}
	if m.Source != nil && m.Destination != nil && m.Source.Addr().Is4() != m.Destination.Addr().Is4() {
		addf("%s: source and destination must be the same IP family", where)
	}
	if m.Family == "inet" || m.Family == "inet6" {
		wantV4 := m.Family == "inet"
		for _, l := range []struct {
			p *netip.Prefix
			n string
		}{{m.Source, "source"}, {m.Destination, "destination"}} {
			if l.p != nil && l.p.Addr().Is4() != wantV4 {
				addf("%s: %s address is not in family %s", where, l.n, m.Family)
			}
		}
	}
	if _, ok := ACLProtoNum(m.Protocol); m.Protocol != "" && !ok {
		addf("%s: bad protocol %q (tcp|udp|icmp|0-255)", where, m.Protocol)
	}
	if m.SrcPort != nil || m.DstPort != nil || len(m.SrcPorts) > 0 || len(m.DstPorts) > 0 {
		if m.Protocol != "tcp" && m.Protocol != "udp" {
			addf("%s: source/destination-port requires protocol tcp or udp", where)
		}
	}
	validateGeoTerms(c, m, where, addf)
}

// termFamily returns the family a match can only ever apply to ("inet",
// "inet6"), or "" when it can apply to both.
func termFamily(m ACLMatch) string {
	switch m.Family {
	case "inet", "inet6":
		return m.Family
	}
	if m.Source != nil {
		if m.Source.Addr().Is4() {
			return "inet"
		}
		return "inet6"
	}
	if m.Destination != nil {
		if m.Destination.Addr().Is4() {
			return "inet"
		}
		return "inet6"
	}
	return ""
}

func groupFamilies(g *ForwardingGroup) (v4, v6 bool) {
	for _, m := range g.Members {
		if m.Inactive {
			continue
		}
		a, b := MemberFamilies(m)
		v4 = v4 || a
		v6 = v6 || b
	}
	return v4, v6
}

func humanList(v []string) string {
	sort.Strings(v)
	switch len(v) {
	case 1:
		return v[0]
	case 2:
		return v[0] + " and " + v[1]
	}
	out := ""
	for i, s := range v {
		switch {
		case i == len(v)-1:
			out += "and " + s
		default:
			out += s + ", "
		}
	}
	return out
}

// FlowTableNeeded reports whether the flow table has to exist for this config:
// it is built when the runner starts, so a change here is a port restart. The
// rule lives beside ForwardingNeedsFlows so the two cannot drift: a stateful
// ACL term, classification, an explicit `system flows { enable; }`, or an
// attached forwarding policy each require it.
func (c *Config) FlowTableNeeded() bool {
	if c.System.Flows.Tracking() {
		return true
	}
	if d := c.System.DPI; d != nil && d.Enable {
		return true
	}
	return c.aclNeedsFlows() || c.ForwardingNeedsFlows()
}

// aclNeedsFlows reports whether any filter term matches on what only a flow
// record holds: connection state, or the application.
func (c *Config) aclNeedsFlows() bool {
	for _, f := range c.ACL {
		for _, t := range f.Terms {
			if len(t.State) > 0 || len(t.Application) > 0 {
				return true
			}
		}
	}
	return false
}

// ForwardingNeedsFlows reports whether any forwarding policy is attached, which
// is what makes the flow table necessary: a policy decides a flow's path once
// and must remember it, and there is nowhere else to remember it.
func (c *Config) ForwardingNeedsFlows() bool {
	for _, ifc := range c.Interfaces {
		if ifc.Inactive {
			continue
		}
		if ifc.ForwardingPolicy != "" {
			return true
		}
		for vid, sub := range ifc.VLANs {
			if !ifc.UnitInactive(vid) && sub.ForwardingPolicy != "" {
				return true
			}
		}
	}
	return false
}

// validateForwardingApps checks an application-steered term: the classification
// it depends on, and the one topology it must not be combined with.
//
// An application term is the only forwarding match that binds LATE — the flow
// takes the ordinary decision first and moves once the classifier settles
// (docs/DESIGN-IBF.md). That makes a mid-life egress change ROUTINE rather than
// exceptional, which is what the NAT rule below is about.
func validateForwardingApps(c *Config, t *ForwardingTerm, where string, addf func(string, ...any)) {
	if len(t.Application) == 0 {
		return
	}
	// The same dependency an ACL application term has, for the same reason: a
	// term that can never be matched is worse than one that is refused.
	if c.System.DPI == nil || !c.System.DPI.Enable {
		addf("%s: application matching requires system dpi { enable; }", where)
	}
	seen := map[string]bool{}
	for _, a := range t.Application {
		if a == "" {
			addf("%s: empty application name", where)
		}
		if seen[a] {
			addf("%s: application %s listed twice", where, a)
		}
		seen[a] = true
	}
	if len(t.Application) > 32 {
		addf("%s: at most 32 applications per term", where)
	}
	// Names themselves are resolved against the running classifier's catalog
	// when the config is programmed (runner.resolveApps), which is the only
	// place the catalog exists.

	// The NAT rule. A term forwarding to `fib` picks no member, and a group's
	// fallback is fib or drop — neither picks one either — so the group this
	// term names holds every member an application term can select. All of its
	// members are checked, not the healthy ones: health is not a config-time
	// fact, and the flow can land on any of them.
	if t.Forward == ForwardFIB {
		return
	}
	g := c.Forwarding.Groups[t.Forward]
	if g == nil {
		return // already reported as an unknown group
	}
	tbl := GroupTable(g)
	for _, mname := range sortedKeys(g.Members) {
		m := g.Members[mname]
		lif, ok := memberEgress(c, tbl, m)
		if !ok {
			continue // unresolvable members are reported by the member validation
		}
		if natRoleOf(c, lif) != "outside" {
			continue
		}
		addf("%s: forwards to group %s, whose member %s egresses %s (nat outside). "+
			"An application term moves a flow between egresses mid-life by design, and "+
			"moving a NATed flow breaks it: the translation was created on the old "+
			"egress and the return traffic no longer matches. Egress-dependent NAT and "+
			"return-path affinity are not implemented, so match on "+
			"addresses or ports instead, or take `nat outside` off that egress",
			where, t.Forward, mname, lifName(lif.Device, lif.VLAN))
	}
}

// memberEgress resolves a forwarding member to the logical interface its
// traffic leaves by: the interface a tunnel member names, or the one a
// next-hop member resolves on-link to, in the group's own table.
func memberEgress(c *Config, table string, m *ForwardingMember) (LogicalIf, bool) {
	if m.Interface != "" {
		return LogicalIf{Device: m.Interface}, true
	}
	if !m.NextHop.IsValid() || m.NextHop.IsUnspecified() {
		return LogicalIf{}, false
	}
	lif, err := ResolveNextHop(c, table, m.NextHop)
	if err != nil {
		return LogicalIf{}, false
	}
	return lif, true
}

// natRoleOf reports a logical interface's NAT role ("" | inside | outside).
func natRoleOf(c *Config, lif LogicalIf) string {
	ifc := c.Interfaces[lif.Device]
	if ifc == nil {
		return ""
	}
	if sub := ifc.VLANs[lif.VLAN]; sub != nil { // the unit first: irb unit 0 is one
		return sub.NAT
	}
	if lif.VLAN == 0 {
		return ifc.NAT
	}
	return ""
}

// --- BGP-aware per-destination eligibility (F2) --------------------------------
//
// The gate is opt-in per group, and a member is only gated once it is BOUND to
// the BGP paths that make it eligible. Binding is inferred from the member's
// next-hop in the common case — a directly-connected eBGP peer's paths carry it
// as NEXT_HOP, and so do a route server's, because a route server advertises the
// third-party participant's address, which is exactly what the operator
// configured. `bgp-neighbor` is the explicit form, for when the forwarding
// next-hop and the identity of the paths genuinely differ.
//
// Everything refused here is refused because the alternative is a member that
// silently carries nothing, or one that silently escapes the gate it was
// supposed to be under. Where the router cannot tell which, it says so rather
// than guessing.

// EligBoundTarget returns the address that binds a member to BGP paths, and
// whether the member is bound at all. Shared by validation and the runner so the
// two cannot disagree about which members are gated.
//
// The ADDRESS is the binding, always. A `bgp-neighbor` name is resolved here and
// then plays no further part: it is an operator-facing label on a peer, not a
// second kind of identity, and nothing downstream should have to know which form
// the operator wrote.
func EligBoundTarget(c *Config, m *ForwardingMember) (netip.Addr, bool) {
	if m.BGPNeighbor.IsValid() {
		return m.BGPNeighbor, true
	}
	if m.BGPNeighborName != "" {
		if a, ok := BGPNeighborByName(c, m.BGPNeighborName); ok {
			return a, true
		}
		// Names an unknown peer. Validation refuses this at commit, so reaching
		// here means a path bypassed it; reporting "not bound" would silently
		// ungate the member, which is the wrong direction to fail.
		return netip.Addr{}, false
	}
	if m.NextHop.IsValid() {
		return m.NextHop, true // inferred from where the member forwards
	}
	return netip.Addr{}, false // a tunnel member: nothing to infer from
}

// BGPNeighborByName resolves an operator-facing neighbor name to its address.
func BGPNeighborByName(c *Config, name string) (netip.Addr, bool) {
	if c.Routing.BGP == nil || name == "" {
		return netip.Addr{}, false
	}
	for ip, nb := range c.Routing.BGP.Neighbors {
		if nb.Name == name {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// BGPNeighborName returns the operator-facing name of the peer at an address,
// or "". Used by the display surfaces so an operator sees the label they wrote.
func BGPNeighborName(c *Config, ip netip.Addr) string {
	if c.Routing.BGP == nil {
		return ""
	}
	if nb := c.Routing.BGP.Neighbors[ip]; nb != nil {
		return nb.Name
	}
	return ""
}

// EligMaxTargets is how many distinct bound targets one routing table may hold.
// The dataplane's eligibility table stores the target set as a bitmask in a trie
// leaf, which carries 31 bits — so the mask IS the leaf, with no side table to
// intern or chase. This bounds members that opt into eligibility, not BGP
// sessions: a router with 200 IX peers and three upstream members uses three.
const EligMaxTargets = 31

func validateGroupEligibility(c *Config, gname string, g *ForwardingGroup, where string, addf func(string, ...any)) {
	for _, mname := range sortedKeys(g.Members) {
		m := g.Members[mname]
		mwhere := fmt.Sprintf("%s member %s", where, mname)
		if m.BGPNeighbor.IsValid() || m.BGPNeighborName != "" {
			// A binding that cannot take effect is a trap, not a no-op: the
			// operator wrote it expecting the member to be gated.
			if !g.BGPEligibility {
				addf("%s: bgp-neighbor has no effect without `bgp-eligibility` in "+
					"forwarding group %s", mwhere, gname)
			}
			// Resolve whichever form was written to the one identity that
			// matters. An unresolvable name is the case that catches a peer
			// being renamed or removed out from under a member still using it.
			addr, ok := m.BGPNeighbor, m.BGPNeighbor.IsValid()
			if !ok {
				addr, ok = BGPNeighborByName(c, m.BGPNeighborName)
				if !ok {
					addf("%s: bgp-neighbor %q names no configured BGP neighbor "+
						"(a peer is named with `neighbor <ip> { name <name>; }`)",
						mwhere, m.BGPNeighborName)
				}
			}
			switch {
			case !ok:
				// already reported
			case c.Routing.BGP == nil || c.Routing.BGP.Neighbors[addr] == nil:
				addf("%s: bgp-neighbor %s is not a configured BGP neighbor", mwhere, addr)
			default:
				if nb := c.Routing.BGP.Neighbors[addr]; tableOrMain(nb.Table) != GroupTable(g) {
					// The group resolves its members in its own table; a peer
					// feeding a different table cannot make them eligible.
					addf("%s: bgp-neighbor %s peers in table %s, but the group resolves in table %s",
						mwhere, bgpPeerLabel(c, addr), tableOrMain(nb.Table), GroupTable(g))
				}
			}
		}
		if !g.BGPEligibility || m.Inactive {
			continue
		}
		if _, bound := EligBoundTarget(c, m); !bound && !m.NextHop.IsValid() {
			// A tunnel member has no next-hop, so there is nothing for the
			// inference to match a path's NEXT_HOP against. Refusing beats
			// leaving it permanently ineligible or silently ungated.
			//
			// Guarded on the ABSENCE of a next-hop, not merely on being
			// unbound: EligBoundTarget also returns unbound for a member whose
			// `bgp-neighbor` names something that does not exist, and reporting
			// that as "a tunnel member needs..." tells an operator who renamed
			// a peer to go and read about tunnels. That case has its own
			// message, raised above.
			addf("%s: a tunnel member needs an explicit `bgp-neighbor <addr>` in a "+
				"group with bgp-eligibility (there is no next-hop to infer the binding from)",
				mwhere)
		}
	}
	if !g.BGPEligibility {
		return
	}
	// The gate can only engage if something supplies per-peer route provenance
	// for this table. Two sources exist: the embedded speaker, and a BMP feed.
	tbl := GroupTable(g)
	speaker, feed := tableHasBGPNeighbors(c, tbl), tableHasBMP(c, tbl)
	if !speaker && !feed {
		addf("%s: bgp-eligibility needs a source of per-peer route provenance for table %s "+
			"(either BGP neighbors on the embedded speaker, or a `routing bmp { }` feed "+
			"for that table); neither is configured", where, tbl)
	}
	if speaker && feed {
		// Both publish the whole eligibility table for the table they serve, so
		// they do not merge -- they overwrite, and whichever wrote last decides
		// forwarding until the other writes again. That is not a degraded
		// answer, it is an alternating one, and no `show` command can explain
		// it because both sources are behaving correctly.
		addf("%s: table %s has BOTH BGP neighbors on the embedded speaker and a "+
			"`routing bmp { }` feed. Each publishes a COMPLETE eligibility table for "+
			"the table it serves, so they would overwrite each other and forwarding "+
			"would follow whichever wrote last. Use the speaker's own provenance (drop "+
			"the bmp block, or point it at another table), or move the neighbors off "+
			"this table", where, tbl)
	}
}

// tableHasBGPNeighbors reports whether any configured BGP neighbor peers in the
// named routing table.
func tableHasBGPNeighbors(c *Config, table string) bool {
	if c.Routing.BGP == nil {
		return false
	}
	for _, nb := range c.Routing.BGP.Neighbors {
		if tableOrMain(nb.Table) == table {
			return true
		}
	}
	return false
}

// validateEligibilityTargets enforces the per-table bound-target budget. Counted
// per TABLE rather than per group because the eligibility table is per table and
// shared by every group resolving in it.
func validateEligibilityTargets(c *Config, addf func(string, ...any)) {
	perTable := map[string]map[netip.Addr]bool{}
	for _, gname := range sortedKeys(c.Forwarding.Groups) {
		g := c.Forwarding.Groups[gname]
		if !g.BGPEligibility {
			continue
		}
		tbl := GroupTable(g)
		for _, mname := range sortedKeys(g.Members) {
			m := g.Members[mname]
			if m.Inactive {
				continue
			}
			if a, bound := EligBoundTarget(c, m); bound {
				if perTable[tbl] == nil {
					perTable[tbl] = map[netip.Addr]bool{}
				}
				perTable[tbl][a] = true
			}
		}
	}
	for _, tbl := range sortedKeys(perTable) {
		if n := len(perTable[tbl]); n > EligMaxTargets {
			addf("table %s: %d distinct bgp-eligibility targets across its forwarding "+
				"groups, at most %d are supported (members sharing a next-hop share a target)",
				tbl, n, EligMaxTargets)
		}
	}
}

// bgpPeerLabel renders a peer the way an operator wrote it: "transit-b
// (198.51.100.3)" when it has a name, the bare address otherwise.
func bgpPeerLabel(c *Config, ip netip.Addr) string {
	if n := BGPNeighborName(c, ip); n != "" {
		return fmt.Sprintf("%s (%s)", n, ip)
	}
	return ip.String()
}

// validateBGPNeighborNames enforces global uniqueness. A duplicate would make
// `bgp-neighbor <name>` ambiguous, and resolving it either way would silently
// gate a member on the wrong peer's routes.
func validateBGPNeighborNames(c *Config, addf func(string, ...any)) {
	if c.Routing.BGP == nil {
		return
	}
	seen := map[string]netip.Addr{}
	for _, ip := range sortedBGPNeighbors(c.Routing.BGP.Neighbors) {
		nb := c.Routing.BGP.Neighbors[ip]
		if nb.Name == "" {
			continue
		}
		if prev, dup := seen[nb.Name]; dup {
			addf("routing bgp: neighbor name %q is used by both %s and %s; names must be unique",
				nb.Name, prev, ip)
			continue
		}
		seen[nb.Name] = ip
	}
}

// tableHasBMP reports whether a BMP feed supplies provenance for a table.
func tableHasBMP(c *Config, table string) bool {
	return c.Routing.BMP != nil && tableOrMain(c.Routing.BMP.Table) == table
}

// parseAllowPrefix accepts either a prefix ("198.51.100.0/24") or a bare
// address, which is the common case and means that host alone.
func parseAllowPrefix(v string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(v); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not an address or prefix", v)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// BMPAllow returns the parsed allow-list. Prefixes are validated at parse and
// at commit, so this cannot fail by the time the receiver reads it.
func BMPAllow(bm *BMPConfig) []netip.Prefix {
	if bm == nil {
		return nil
	}
	out := make([]netip.Prefix, 0, len(bm.Allow))
	for _, a := range bm.Allow {
		if p, err := parseAllowPrefix(a); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// bmpListenIsLoopback reports whether the receiver is bound somewhere the
// operating system already constrains who can reach it.
func bmpListenIsLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false // a hostname: not demonstrably loopback
	}
	return a.IsLoopback()
}

// validateBMP checks the receiver's own shape.
func validateBMP(c *Config, addf func(string, ...any)) {
	bm := c.Routing.BMP
	if bm == nil {
		return
	}
	if tbl := tableOrMain(bm.Table); c.Routing.Tables[tbl] == nil {
		addf("routing bmp: table %q does not exist", tbl)
	}
	if _, _, err := net.SplitHostPort(bm.Listen); bm.Listen == "" || err != nil {
		addf("routing bmp: listen must be host:port, got %q", bm.Listen)
	}
	if n := bm.SettleMS; n != 0 && (n < 100 || n > 60000) {
		addf("routing bmp: settle is milliseconds, 100-60000, got %d", n)
	}
	if n := bm.ExpirySeconds; n != 0 && (n < 1 || n > 86400) {
		addf("routing bmp: expiry is seconds, 1-86400, got %d", n)
	}
	for _, a := range bm.Allow {
		if _, err := parseAllowPrefix(a); err != nil {
			addf("routing bmp: allow: %v", err)
		}
	}
	// BMP has no authentication. What a feed says decides which uplinks this
	// router treats as valid paths, so an unrestricted listener hands that
	// decision to anyone who can reach the port. Loopback is the one place the
	// operating system already answers the question.
	if len(bm.Allow) == 0 && !bmpListenIsLoopback(bm.Listen) {
		addf("routing bmp: listening on %s with no `allow` list. BMP carries no "+
			"authentication, and a feed decides which members hold a path to a "+
			"destination -- so any host that can reach this port could publish an "+
			"empty table and take every bgp-eligibility group out of service. Add "+
			"`allow <prefix>;` for the routing daemon(s) that feed this router, or "+
			"listen on a loopback address.", bm.Listen)
	}
	// A feed nothing consumes is not an error -- an operator may stand the
	// receiver up before the forwarding groups that will use it -- but a feed
	// for a table whose groups all resolve elsewhere is almost certainly a
	// typo, and silence there costs a debugging session.
	used := false
	for _, g := range c.Forwarding.Groups {
		if g.BGPEligibility && GroupTable(g) == tableOrMain(bm.Table) {
			used = true
			break
		}
	}
	if !used && len(c.Forwarding.Groups) > 0 {
		addf("routing bmp: no forwarding group with `bgp-eligibility` resolves in table %s, "+
			"so this feed supplies provenance nothing consumes", tableOrMain(bm.Table))
	}
}
