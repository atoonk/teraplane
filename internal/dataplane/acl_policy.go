package dataplane

// PolicyMatcher evaluates a compiled filter against a synthetic IPv4 5-tuple
// from the control plane: the PCP server asks "would this filter permit a
// packet shaped like the mapping being requested?" before it pins a port
// (docs/DESIGN-PCP.md). It reuses compileFilter and aclMatchIndex, so the
// answer is term-for-term the same one the packet path would give; a second
// evaluator would be a second place for `destination-port [ 25 465 ]` to mean
// something slightly different.
//
// Only the fields a mapping request carries are filled in: addresses,
// protocol, ports, and (with a geo table) country/ASN identity. A term needing
// a real packet or flow (tcp-flags, packet-length, fragment, icmp-type, state,
// application) can never match here; config validation refuses such terms in
// a filter referenced from `nat pcp`, so the matcher does not have to guess.
type PolicyMatcher struct {
	ca *compiledACL
}

// NewPolicyMatcher compiles f for control-plane evaluation. Non-terminal
// actions (count, rate-limit) are dropped: there is no packet to count.
func NewPolicyMatcher(f ACLSpec) *PolicyMatcher {
	return &PolicyMatcher{ca: compileFilter(f, false, nil)}
}

// Permit reports whether the filter admits a proto packet from src:sport to
// dst:dport. geo may be nil; country and ASN terms then match nothing, the
// same as the packet path with no database loaded. A filter without a
// default action falls through to deny, the interface's implicit final rule.
func (p *PolicyMatcher) Permit(src, dst uint32, proto uint8, sport, dport uint16, geo *GeoTable) bool {
	pf := pktFields{sport: sport, dport: dport, hasL4: proto == protoTCP || proto == protoUDP}
	if p.ca.geoNeed != 0 && geo != nil {
		pf.srcCountry, pf.dstCountry = geo.CountryOf4(src), geo.CountryOf4(dst)
		pf.srcASN, pf.dstASN = geo.ASNOf4(src), geo.ASNOf4(dst)
	}
	i := aclMatchIndex(p.ca, src, dst, uint16(proto), &pf)
	if i < 0 {
		return p.ca.hasDefault && p.ca.defaultPermit
	}
	return p.ca.rules[i].disp == ACLPermit
}
