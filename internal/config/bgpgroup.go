package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Peer groups, the families of a session, and the servers a speaker talks to
// besides its peers: RPKI caches and BMP stations.

// The families a neighbor can exchange (`family`). "" is the family of the
// neighbor's address.
const (
	BGPFamilyIPv4 = "ipv4"
	BGPFamilyIPv6 = "ipv6"
	BGPFamilyBoth = "both"
)

// Families says which unicast families the session to ip exchanges.
func (n *BGPNeighbor) Families(ip netip.Addr) (v4, v6 bool) {
	switch n.Family {
	case BGPFamilyIPv4:
		return true, false
	case BGPFamilyIPv6:
		return false, true
	case BGPFamilyBoth:
		return true, true
	}
	is4 := ip.Unmap().Is4()
	return is4, !is4
}

// OtherFamily reports whether the session to ip exchanges the family its own
// addresses are not of.
func (n *BGPNeighbor) OtherFamily(ip netip.Addr) bool {
	v4, v6 := n.Families(ip)
	if ip.Unmap().Is4() {
		return v6
	}
	return v4
}

// BGPStation is a BMP station the speaker reports to (RFC 7854).
type BGPStation struct {
	Addr netip.AddrPort `json:"addr"`
	// Policy is which routes it gets: "pre-policy" (as received, the default,
	// written ""), "post-policy", "local-rib" or "all".
	Policy string `json:"policy,omitempty"`
	// Statistics is how often, in seconds, it gets statistics; 0 = never.
	Statistics uint16 `json:"statistics,omitempty"`
}

// bgpStationPolicies are the values of a station's policy but the default.
var bgpStationPolicies = []string{"post-policy", "local-rib", "all"}

// maxBGPPaths is the most next hops `multipath <n>` can ask for.
const maxBGPPaths = 64

// Expanded is the bgp block with every neighbor's group applied: what a
// neighbor does not set itself, it takes from its group. It is what the speaker
// is started from and what is validated; the block itself is what is printed.
// Neighbors without a group are shared with c, the others are copies.
func (c *BGPConfig) Expanded() *BGPConfig {
	if c == nil || !c.grouped() {
		return c
	}
	out := *c
	out.Neighbors = make(map[netip.Addr]*BGPNeighbor, len(c.Neighbors))
	for ip, n := range c.Neighbors {
		out.Neighbors[ip] = n.inherit(c.Groups[n.Group])
	}
	return &out
}

func (c *BGPConfig) grouped() bool {
	for _, n := range c.Neighbors {
		if n.Group != "" {
			return true
		}
	}
	return false
}

// inherit is n with what it leaves out taken from group g (nil: n). Settings
// that are written as one statement are taken as one.
func (n *BGPNeighbor) inherit(g *BGPNeighbor) *BGPNeighbor {
	if g == nil {
		return n
	}
	c := *n
	if c.PeerAS == 0 {
		c.PeerAS = g.PeerAS
	}
	if len(c.Import) == 0 {
		c.Import = g.Import
	}
	if len(c.Export) == 0 {
		c.Export = g.Export
	}
	if !c.LocalAddress.IsValid() {
		c.LocalAddress = g.LocalAddress
	}
	if c.RemovePrivateAS == "" {
		c.RemovePrivateAS = g.RemovePrivateAS
	}
	if c.MaxPrefix == 0 {
		c.MaxPrefix, c.MaxPrefixThreshold, c.MaxPrefixWarnOnly = g.MaxPrefix, g.MaxPrefixThreshold, g.MaxPrefixWarnOnly
	}
	for _, kw := range bgpNeighborOrder {
		if kw == "description" || kw == "group" || kw == "listen-range" || bgpNeighborSettings[kw].print(&c) != "" {
			continue
		}
		if a := bgpNeighborSettings[kw].print(g); a != "" {
			bgpNeighborSettings[kw].copy(&c, g)
		}
	}
	return &c
}

// validateBGPGroups checks the groups themselves; what a neighbor gets from its
// group is checked as its own.
func validateBGPGroups(bg *BGPConfig, addf func(string, ...any)) {
	for _, name := range sortedKeys(bg.Groups) {
		g := bg.Groups[name]
		for _, x := range []struct {
			set bool
			kw  string
		}{{g.Name != "", "name"}, {g.Description != "", "description"}, {g.Table != "", "table"},
			{g.BFD != nil, "bfd"}, {g.Group != "", "group"}} {
			if x.set {
				addf("bgp group %s: %s is a setting of a neighbor, not of a group", name, x.kw)
			}
		}
		for _, ref := range append(slices.Clone(g.Import), g.Export...) {
			if bg.Filters[ref] == nil {
				addf("bgp group %s: filter %q is not defined", name, ref)
			}
		}
	}
	validateBGPRanges(bg, addf)
	for _, ip := range sortedBGPNeighbors(bg.Neighbors) {
		if g := bg.Neighbors[ip].Group; g != "" && bg.Groups[g] == nil {
			addf("bgp neighbor %s: group %q is not defined", ip, g)
		}
	}
}

// BGPDefaultListenLimit is how many neighbors a group's ranges make at most when
// no limit is written.
const BGPDefaultListenLimit = 100

// neighborsAndGroups is every block that has a neighbor's settings.
func (c *BGPConfig) neighborsAndGroups() []*BGPNeighbor {
	if c == nil {
		return nil
	}
	var out []*BGPNeighbor
	for _, n := range c.Neighbors {
		out = append(out, n)
	}
	for _, g := range c.Groups {
		out = append(out, g)
	}
	return slices.DeleteFunc(out, func(n *BGPNeighbor) bool { return n == nil })
}

// RangeOf is the group whose listen-range has a, the most specific one, or "".
func (c *BGPConfig) RangeOf(a netip.Addr) (group string) {
	if c == nil {
		return ""
	}
	best := -1
	for name, g := range c.Groups {
		for _, p := range g.ListenRanges {
			if p.Contains(a) && p.Bits() > best {
				group, best = name, p.Bits()
			}
		}
	}
	return group
}

// DynamicNeighbor is the neighbor a peer that connected to local from one of
// group's ranges becomes.
func DynamicNeighbor(group string, local netip.Addr) *BGPNeighbor {
	return &BGPNeighbor{Group: group, LocalAddress: local, Passive: true, Dynamic: true}
}

// validateBGPRanges checks the listen ranges, and the group's settings as those
// of a neighbor that connects from one.
func validateBGPRanges(bg *BGPConfig, addf func(string, ...any)) {
	in := map[netip.Prefix]string{}
	for _, name := range sortedKeys(bg.Groups) {
		g := bg.Groups[name]
		if len(g.ListenRanges) == 0 {
			continue
		}
		if g.PeerAS == 0 {
			addf("bgp group %s: listen-range needs a peer-as", name)
		}
		for _, p := range g.ListenRanges {
			if o, ok := in[p]; ok {
				addf("bgp group %s: listen-range %s is also group %s's", name, p, o)
			}
			in[p] = name
			if p.Addr().IsLinkLocalUnicast() || p.Addr().IsMulticast() || p.Addr().Is4In6() {
				addf("bgp group %s: listen-range %s is not of addresses a peer can have", name, p)
			}
			if a := g.LocalAddress; a.IsValid() && a.Is4() != p.Addr().Is4() {
				addf("bgp group %s: local-address %s and listen-range %s are of two families", name, a, p)
			}
			one := *bg
			one.Confederation, one.ClusterID = nil, netip.Addr{} // the block's own, checked with it
			n := DynamicNeighbor(name, netip.Addr{}).inherit(g)
			one.Neighbors = map[netip.Addr]*BGPNeighbor{p.Addr(): n}
			as := func(format string, args ...any) {
				addf("%s", strings.Replace(fmt.Sprintf(format, args...),
					"bgp neighbor "+p.Addr().String(), "bgp group "+name, 1))
			}
			validateBGPSession(&one, as)
			validateBGPFamilies(p.Addr(), n, bg, as)
		}
	}
}

// validateBGPServers checks the caches, the stations and the paths limit.
func validateBGPServers(bg *BGPConfig, addf func(string, ...any)) {
	if bg.MaxPaths != 0 && (!bg.Multipath || bg.MaxPaths < 2 || bg.MaxPaths > maxBGPPaths) {
		addf("bgp: multipath takes 2-%d paths, got %d", maxBGPPaths, bg.MaxPaths)
	}
	seen := map[netip.AddrPort]bool{}
	check := func(kw string, a netip.AddrPort) {
		if !a.IsValid() || a.Port() == 0 || a.Addr().IsUnspecified() {
			addf("bgp: %s: bad address %s", kw, a)
		}
		if seen[a] {
			addf("bgp: %s %s is listed twice", kw, a)
		}
		seen[a] = true
	}
	for _, a := range bg.RPKICaches {
		check("rpki-cache", a)
	}
	clear(seen)
	for _, s := range bg.Stations {
		check("bmp-station", s.Addr)
		if s.Policy != "" && !slices.Contains(bgpStationPolicies, s.Policy) {
			addf("bgp: bmp-station %s: unknown policy %q", s.Addr, s.Policy)
		}
	}
}

// validateBGPFamilies checks the next hops of the neighbors that exchange the
// family their session is not of: a set action that names one address, or the
// peer's, is right for one family only.
func validateBGPFamilies(ip netip.Addr, n *BGPNeighbor, bg *BGPConfig, addf func(string, ...any)) {
	switch n.Family {
	case "", BGPFamilyIPv4, BGPFamilyIPv6, BGPFamilyBoth:
	default:
		addf("bgp neighbor %s: family %q is not ipv4, ipv6 or both", ip, n.Family)
		return
	}
	if !n.OtherFamily(ip) {
		return
	}
	is4 := ip.Unmap().Is4()
	for _, r := range append(chainRules(bg, n.Import), chainRules(bg, n.Export)...) {
		switch r.NextHop {
		case "", BGPNextHopSelf, BGPNextHopUnchanged:
		case BGPNextHopPeer:
			if !r.Prefix.IsValid() || r.Prefix.Addr().Is4() != is4 {
				addf("bgp neighbor %s: next-hop peer-address is %s, so the rule needs a prefix of that family", ip, ip)
			}
		default:
			if !r.Prefix.IsValid() && n.Family == BGPFamilyBoth {
				addf("bgp neighbor %s has two families: the rule with next-hop %s needs a prefix", ip, r.NextHop)
			}
		}
	}
}

// The ports a cache and a station are reached at when none is written.
const (
	bgpRPKIPort = 323 // RFC 8210
	bgpBMPPort  = 11019
)

// parseBGPServer reads `<ip> [port <n>]` from the head of w and returns the
// rest.
func parseBGPServer(kw string, port uint16, w []string) (netip.AddrPort, []string, error) {
	bad := func() (netip.AddrPort, []string, error) {
		return netip.AddrPort{}, nil, fmt.Errorf("expected: %s <ip> [port <n>]", kw)
	}
	if len(w) == 0 {
		return bad()
	}
	a, err := netip.ParseAddr(w[0])
	if err != nil || a.Zone() != "" {
		return bad()
	}
	w = w[1:]
	if len(w) > 0 && w[0] == "port" {
		if len(w) < 2 {
			return bad()
		}
		n, err := strconv.ParseUint(w[1], 10, 16)
		if err != nil || n == 0 {
			return bad()
		}
		port, w = uint16(n), w[2:]
	}
	return netip.AddrPortFrom(a.Unmap(), port), w, nil
}

// setBGPCache reads `rpki-cache <ip> [port <n>]`. With clear it removes the one
// w names, or all of them.
func setBGPCache(c *BGPConfig, w []string, clear bool) error {
	if clear && len(w) == 1 {
		c.RPKICaches = nil
		return nil
	}
	a, rest, err := parseBGPServer(w[0], bgpRPKIPort, w[1:])
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return fmt.Errorf("expected: rpki-cache <ip> [port <n>]")
	}
	have := slices.Contains(c.RPKICaches, a)
	if clear {
		if !have {
			return fmt.Errorf("no rpki-cache %s", a)
		}
		c.RPKICaches = without(c.RPKICaches, func(x netip.AddrPort) bool { return x == a })
		return nil
	}
	if !have {
		c.RPKICaches = append(slices.Clip(c.RPKICaches), a)
		slices.SortFunc(c.RPKICaches, netip.AddrPort.Compare)
	}
	return nil
}

// setBGPStation reads `bmp-station <ip> [port <n>]
// [pre-policy|post-policy|local-rib|all] [statistics <seconds>]`. With clear it
// removes the one w names, or all of them.
func setBGPStation(c *BGPConfig, w []string, clear bool) error {
	if clear && len(w) == 1 {
		c.Stations = nil
		return nil
	}
	a, rest, err := parseBGPServer(w[0], bgpBMPPort, w[1:])
	if err != nil {
		return err
	}
	others := without(c.Stations, func(x BGPStation) bool { return x.Addr == a })
	if clear {
		if len(rest) > 0 {
			return fmt.Errorf("expected: bmp-station <ip> [port <n>]")
		}
		if len(others) == len(c.Stations) {
			return fmt.Errorf("no bmp-station %s", a)
		}
		c.Stations = others
		return nil
	}
	s := BGPStation{Addr: a}
	if len(rest) > 0 && (rest[0] == "pre-policy" || slices.Contains(bgpStationPolicies, rest[0])) {
		if rest[0] != "pre-policy" {
			s.Policy = rest[0]
		}
		rest = rest[1:]
	}
	if len(rest) == 2 && rest[0] == "statistics" {
		v, err := strconv.ParseUint(rest[1], 10, 16)
		if err != nil || v == 0 {
			return fmt.Errorf("bad statistics %q (want 1-65535 seconds)", rest[1])
		}
		s.Statistics, rest = uint16(v), nil
	}
	if len(rest) > 0 {
		return fmt.Errorf("expected: bmp-station <ip> [port <n>] [pre-policy|%s] [statistics <seconds>]",
			strings.Join(bgpStationPolicies, "|"))
	}
	c.Stations = append(others, s)
	slices.SortFunc(c.Stations, func(x, y BGPStation) int { return x.Addr.Compare(y.Addr) })
	return nil
}

// without is a new list of what drop does not name, nil when nothing is left.
func without[T any](list []T, drop func(T) bool) []T {
	var out []T
	for _, x := range list {
		if !drop(x) {
			out = append(out, x)
		}
	}
	return out
}

// bgpServerLines is the caches and stations as they are written.
func bgpServerLines(c *BGPConfig) []string {
	line := func(kw string, a netip.AddrPort, port uint16) string {
		l := kw + " " + a.Addr().String()
		if a.Port() != port {
			l += fmt.Sprintf(" port %d", a.Port())
		}
		return l
	}
	var out []string
	for _, a := range c.RPKICaches {
		out = append(out, line("rpki-cache", a, bgpRPKIPort)+";")
	}
	for _, s := range c.Stations {
		l := line("bmp-station", s.Addr, bgpBMPPort)
		if s.Policy != "" {
			l += " " + s.Policy
		}
		if s.Statistics > 0 {
			l += fmt.Sprintf(" statistics %d", s.Statistics)
		}
		out = append(out, l+";")
	}
	return out
}

// setBGPMultipath reads `multipath [<n>]`.
func setBGPMultipath(c *BGPConfig, w []string) error {
	if len(w) > 1 {
		return fmt.Errorf("expected: multipath [<paths>]")
	}
	c.Multipath, c.MaxPaths = true, 0
	if len(w) == 1 {
		n, err := strconv.ParseUint(w[0], 10, 8)
		if err != nil || n < 2 || n > maxBGPPaths {
			return fmt.Errorf("bad multipath %q (want 2-%d paths)", w[0], maxBGPPaths)
		}
		c.MaxPaths = uint8(n)
	}
	return nil
}

// mainOverlaps reports whether an interface of table main has an address on p.
func (c *Config) mainOverlaps(p netip.Prefix) bool {
	on := func(table string, addrs []netip.Prefix) bool {
		return tableOrMain(table) == "main" && slices.ContainsFunc(addrs, p.Overlaps)
	}
	for _, ifc := range c.Interfaces {
		if on(ifc.Table, ifc.Addrs) {
			return true
		}
		for _, v := range ifc.VLANs {
			if on(v.Table, v.Addrs) {
				return true
			}
		}
	}
	return false
}
