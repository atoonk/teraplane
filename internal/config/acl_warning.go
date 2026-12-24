package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// FilterWarnings reports configurations whose filters refuse connections that
// another part of the same configuration is there to let in, as far as the
// configuration alone can tell:
//
//   - a port forward, or a backend of a DNAT service, whose way in ends at an
//     output filter with no permit for it. Address translation comes before the
//     output filter, so what has to be permitted is the internal address and
//     port, and an established-only filter does not become a permit because the
//     packet was let in or tracked at the input.
//   - a next-table route beside stateful filters. A connection is recorded in
//     the routing table its packet arrived in, and an answer that arrives in
//     another is not known there.
//
// They are apart from Warnings because they are about a mistake that is made
// once: a commit reports those the configuration before it did not have (Engine),
// where the others are repeated with every commit.
//
// The first of the two is bounded (maxTermChecks), and says so when it stops
// early.
func FilterWarnings(c *Config) []string { return filterWarnings(c, maxTermChecks) }

// maxTermChecks is how many filter terms serviceWarnings looks at in one call,
// for all services together. A call that uses the whole budget takes about 10 to
// 200 ms, depending on the terms. A commit makes the call twice with the engine
// locked, and services times terms has no bound of its own.
const maxTermChecks = 1_000_000

func filterWarnings(c *Config, termChecks int) []string {
	if c == nil {
		return nil
	}
	units := filterUnits(c)
	return append(serviceWarnings(c, units, termChecks), nextTableWarnings(c, units)...)
}

// serviceWarnings is one line for each port forward and each backend of a DNAT
// service that the output filter on its way in refuses. It looks at no more than
// limit terms. A service whose filter it could not walk to a decision is not
// reported as refused, nor is any after it looked at; a last line says that some
// were not checked. The order of the services is by name, so the same
// configuration gets the same answer.
func serviceWarnings(c *Config, units []filterUnit, limit int) []string {
	if !slices.ContainsFunc(units, func(u filterUnit) bool { return len(u.egress) != 0 }) {
		return nil
	}
	outputs := newEgressIndex(c, units)
	var out []string
	left := limit
	// check reports false when the limit is reached: there is no more to do.
	check := func(service, proto string, ext netip.AddrPort, to netip.AddrPort) bool {
		u, ok := outputs.unit(to.Addr())
		if !ok || len(u.egress) == 0 {
			return true
		}
		may, decided := chainMayOpen(c, u.egress, proto, to, &left)
		if !decided {
			out = append(out, fmt.Sprintf("output-filter analysis reached its limit of %d term checks: "+
				"some port forwards or DNAT backends were not checked", limit))
			return false
		}
		if may {
			return true
		}
		proto = strings.ToUpper(proto)
		out = append(out, fmt.Sprintf("%s translates %s %s to %s; egress-acl %s on %s has no permit for new %s "+
			"connections to %s: add a term with `state new` that matches the internal address and port",
			service, proto, ext, to, chainName(u.egress), u.name, proto, to))
		return true
	}
	for _, name := range sortedKeys(c.NAT.PortForward) {
		if r := c.NAT.PortForward[name]; r != nil && !check("port-forward "+name, r.Protocol,
			netip.AddrPortFrom(r.External, r.ExtPort), netip.AddrPortFrom(r.Internal, r.IntPort)) {
			return out
		}
	}
	for _, name := range sortedKeys(c.LoadBalancer.VIPs) {
		v := c.LoadBalancer.VIPs[name]
		if v == nil || v.Mode != "dnat" {
			continue // the other modes leave the service address in the packet
		}
		for _, be := range v.Backends {
			if be.Weight != 0 && !check("vip "+name, v.Protocol,
				netip.AddrPortFrom(v.Address, v.Port), netip.AddrPortFrom(be.Address, v.Port)) {
				return out
			}
		}
	}
	return out
}

// EstablishedOnlyNote is one line about the outputs that permit established
// connections and no new ones on a router that tracks packets on input, "" if
// there are none. It is the ordinary design for the interface answers leave by,
// so it is said when the router starts and not again.
func EstablishedOnlyNote(c *Config) string {
	if c == nil || !tracksOnInput(c) {
		return ""
	}
	var where []string
	for _, u := range filterUnits(c) {
		if name, ok := establishedOnly(c, u.egress); ok {
			where = append(where, fmt.Sprintf("%s (egress-acl %s)", u.name, name))
		}
	}
	if len(where) == 0 {
		return ""
	}
	return "outputs that permit established connections only: " + strings.Join(where, ", ") +
		": expected for a return-only interface; a connection meant to open through it " +
		"needs an output term that permits `state new`"
}

// nextTableWarnings is one line for each pair of tables that a next-table route
// joins, if an interface in either has a filter that asks for the state.
func nextTableWarnings(c *Config, units []filterUnit) []string {
	asks := map[string]bool{} // by filter: many interfaces can share a large one
	asksState := func(name string) bool {
		yes, known := asks[name]
		if !known {
			f := c.ACL[name]
			yes = f != nil && slices.ContainsFunc(f.Terms, func(t *ACLTerm) bool { return len(t.State) > 0 })
			asks[name] = yes
		}
		return yes
	}
	stateful := map[string]bool{}
	for _, u := range units {
		if stateful[u.table] {
			continue
		}
		if slices.ContainsFunc(u.ingress, asksState) || slices.ContainsFunc(u.egress, asksState) {
			stateful[u.table] = true
		}
	}
	if len(stateful) == 0 {
		return nil
	}
	var out []string
	for _, from := range sortedKeys(c.Routing.Tables) {
		joined := map[string]bool{}
		if t := c.Routing.Tables[from]; t != nil {
			for _, r := range t.Routes {
				if to := r.NextTable; to != "" && !r.Inactive && (stateful[tableOrMain(from)] || stateful[tableOrMain(to)]) {
					joined[to] = true
				}
			}
		}
		for _, to := range sortedKeys(joined) {
			out = append(out, fmt.Sprintf("table %s, next-table %s: stateful filters track connections separately in "+
				"each routing table; traffic forwarded through next-table may return in another table and be "+
				"classified as new: the interface where the answers arrive then needs a permit for them with "+
				"`state new`; translated connections are not affected", from, to))
		}
	}
	return out
}

// filterUnit is one logical interface as far as filters go.
type filterUnit struct {
	name            string // as the operator writes it: "lan", "lan vlan 10", "irb unit 10"
	table           string
	addrs           []netip.Prefix
	ingress, egress []string
	policy          string
}

func filterUnits(c *Config) []filterUnit {
	var out []filterUnit
	for _, name := range sortedKeys(c.Interfaces) {
		ifc := c.Interfaces[name]
		if ifc == nil || ifc.Inactive {
			continue
		}
		out = append(out, filterUnit{name, tableOrMain(ifc.Table), ifc.Addrs, ifc.IngressACL, ifc.EgressACL, ifc.ForwardingPolicy})
		for _, vid := range SortedVIDs(ifc.VLANs) {
			sub := ifc.VLANs[vid]
			if sub == nil || ifc.UnitInactive(vid) {
				continue
			}
			kind := "vlan"
			if name == IRBDevice {
				kind = "unit"
			}
			out = append(out, filterUnit{fmt.Sprintf("%s %s %s", name, kind, vid), tableOrMain(sub.Table), sub.Addrs,
				sub.IngressACL, sub.EgressACL, sub.ForwardingPolicy})
		}
	}
	return out
}

// egressIndex finds the interface an internal address leaves by. The connected
// subnets are indexed once. The routes need no index of their own: a table keeps
// them by masked prefix, so a more specific one is looked for length by length,
// and never by walking a table that may have any number of them. An answer is
// kept by address alone, since a port forward and a backend name no table.
type egressIndex struct {
	c     *Config
	units []filterUnit
	own   map[netip.Addr]bool
	nets  map[netip.Prefix]int // the unit connected to it, manyUnits if several are
	found map[netip.Addr]int   // the answers so far, noUnit among them
}

const (
	noUnit    = -1
	manyUnits = -2
)

func newEgressIndex(c *Config, units []filterUnit) *egressIndex {
	x := &egressIndex{c: c, units: units, own: map[netip.Addr]bool{},
		nets: map[netip.Prefix]int{}, found: map[netip.Addr]int{}}
	for i, u := range units {
		for _, p := range u.addrs {
			x.own[p.Addr()] = true
			if p.IsSingleIP() {
				continue
			}
			n := p.Masked()
			if j, dup := x.nets[n]; dup && j != i {
				x.nets[n] = manyUnits
			} else {
				x.nets[n] = i
			}
		}
	}
	return x
}

// unit is the interface a packet to addr leaves by, if the configuration leaves
// no doubt: exactly one interface of the router is connected to a subnet with
// that address, by however many of its own addresses, and no static route in its
// table is more specific. An address of the router itself leaves by none.
func (x *egressIndex) unit(addr netip.Addr) (filterUnit, bool) {
	i, known := x.found[addr]
	if !known {
		i = x.find(addr)
		x.found[addr] = i
	}
	if i < 0 {
		return filterUnit{}, false
	}
	return x.units[i], true
}

func (x *egressIndex) find(addr netip.Addr) int {
	if !addr.IsValid() || addr.Zone() != "" || x.own[addr] {
		return noUnit
	}
	unit, via := noUnit, 0
	for bits := addr.BitLen(); bits >= 0; bits-- { // the most specific first
		p, _ := addr.Prefix(bits)
		switch i, ok := x.nets[p]; {
		case !ok || i == unit: // no such subnet, or a wider one of the same interface
		case i == manyUnits || unit != noUnit: // two interfaces are connected to it
			return noUnit
		default: // the most specific subnet with the address
			unit, via = i, bits
		}
	}
	if unit == noUnit {
		return noUnit
	}
	if t := x.c.Routing.Tables[x.units[unit].table]; t != nil && len(t.Routes) != 0 {
		for bits := via + 1; bits <= addr.BitLen(); bits++ {
			p, _ := addr.Prefix(bits)
			if r, ok := t.Routes[p]; ok && !r.Inactive {
				return noUnit
			}
		}
	}
	return unit
}

// chainMayOpen reports whether a filter chain can let the first packet of a
// connection to `to` through. It walks the chain as the dataplane does: filters
// in order, the terms of each in order, the first match decides, then the
// filter's default, then the next filter, and nothing at the end is a deny.
//
// What the configuration cannot answer, who sends it or what application it is,
// counts for the permit: a term that may match permits, and a deny only ends the
// walk if it matches every such packet. So false means that none gets through.
//
// Each term looked at takes one from left. With none left and a term to look at
// the walk ends undecided, which says nothing about the connection.
func chainMayOpen(c *Config, names []string, proto string, to netip.AddrPort, left *int) (may, decided bool) {
	for _, n := range names {
		f := c.ACL[n]
		if f == nil {
			continue
		}
		for _, t := range f.Terms {
			if *left == 0 {
				return false, false
			}
			*left--
			may, all := termOpens(t, f.Family, proto, to)
			switch {
			case !may:
			case termPermits(t):
				return true, true
			case all:
				return false, true
			}
		}
		if f.DefaultAction != "" {
			return f.DefaultAction == "permit", true
		}
	}
	return false, true
}

// termOpens reports whether a term may match the first packet of a connection to
// `to`, and whether it matches all such packets, whoever sends them.
func termOpens(t *ACLTerm, filterFamily, proto string, to netip.AddrPort) (may, all bool) {
	family, version := t.Family, "inet"
	if family == "" {
		family = filterFamily
	}
	if to.Addr().Is6() {
		version = "inet6"
	}
	if family != "" && family != "any" && family != version {
		return false, false
	}
	want, _ := ACLProtoNum(proto)
	if pn, ok := ACLProtoNum(t.Protocol); t.Protocol != "" && (!ok || pn != want) {
		return false, false
	}
	if len(t.State) > 0 && !slices.Contains(t.State, "new") {
		return false, false
	}
	if t.Destination != nil && !t.Destination.Contains(to.Addr()) ||
		t.Source != nil && t.Source.Addr().Is4() != to.Addr().Is4() {
		return false, false
	}
	in := func(r PortRange) bool { return to.Port() >= r.Lo && to.Port() <= r.Hi }
	if t.DstPort != nil && !in(*t.DstPort) || len(t.DstPorts) > 0 && !slices.ContainsFunc(t.DstPorts, in) {
		return false, false
	}
	if t.ICMPType != nil || t.ICMPCode != nil {
		return false, false
	}
	unknown := false
	if t.TCPFlags != "" {
		// What opens a connection has SYN set and ACK clear. The other flags
		// are the sender's: ECE and CWR, for one, if it can do ECN.
		const syn, opening = 0x02, 0x02 | 0x10
		// mask has the flags the term looks at, val those of them that have to be
		// set. If it looks at SYN and wants it clear, or at ACK and wants it set,
		// it matches no opening. If it looks at another flag as well, it may.
		mask, val, err := ParseTCPFlags(t.TCPFlags)
		if err != nil || proto != "tcp" || (val^syn)&mask&opening != 0 {
			return false, false
		}
		unknown = mask&^opening != 0
	}
	unknown = unknown || t.Source != nil || t.SrcPort != nil || len(t.SrcPorts) > 0 ||
		t.PacketLength != nil || t.Fragment != "" || len(t.Application) > 0 ||
		len(t.SrcCountry) > 0 || len(t.DstCountry) > 0 || len(t.SrcASN) > 0 || len(t.DstASN) > 0
	return true, !unknown
}

func termPermits(t *ACLTerm) bool { return t.Action == "permit" || t.Action == "rate-limit" }

// chainName is an attachment as it is written.
func chainName(names []string) string {
	if len(names) == 1 {
		return names[0]
	}
	return "[ " + strings.Join(names, " ") + " ]"
}

// tracksOnInput reports whether some interface makes flow records of what
// arrives on it: `system flows`, a forwarding policy, or an input filter with
// a term that asks for the state or the application and one that permits.
func tracksOnInput(c *Config) bool {
	if c.System.Flows.Tracking() {
		return true
	}
	return slices.ContainsFunc(filterUnits(c), func(u filterUnit) bool {
		stateful, permits := u.policy != "", u.policy != ""
		for _, n := range u.ingress {
			f := c.ACL[n]
			if f == nil {
				continue
			}
			permits = permits || f.DefaultAction == "permit"
			for _, t := range f.Terms {
				stateful = stateful || len(t.State) > 0 || len(t.Application) > 0
				permits = permits || termPermits(t)
			}
		}
		return stateful && permits
	})
}

// establishedOnly reports whether a filter chain has a term that permits
// established connections and nothing that could permit a new one, and names
// the filter with that term. Which packets the terms match is not looked at.
func establishedOnly(c *Config, names []string) (filter string, ok bool) {
	for _, n := range names {
		f := c.ACL[n]
		if f == nil {
			continue
		}
		for _, t := range f.Terms {
			if !termPermits(t) {
				continue
			}
			if len(t.State) == 0 || slices.Contains(t.State, "new") {
				return "", false
			}
			if filter == "" && slices.Contains(t.State, "established") {
				filter = n
			}
		}
		if f.DefaultAction == "permit" {
			return "", false
		}
		if f.DefaultAction != "" {
			break // decides everything: no later filter is asked
		}
	}
	return filter, filter != ""
}
