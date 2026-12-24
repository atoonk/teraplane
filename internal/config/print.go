package config

// The canonical printer: exactly one rendering per Config, so that
// Parse(Print(c)) == c and text diffs between configs are always stable.
// Everything sorts deterministically (map iteration order never leaks).

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"sort"
	"strconv"
	"strings"
)

// Print renders the config in canonical form.
func Print(c *Config) string {
	var b strings.Builder
	sys := c.System
	if sys.Hostname != "" || sys.Metrics != nil || sys.Flows != nil || sys.DPI != nil ||
		sys.GeoIP != nil || sys.DPDK != nil || sys.Web != nil || sys.SessionLimits != (SessionLimitsConfig{}) ||
		sys.WorkerIdle != "" {
		b.WriteString("system {\n")
		if c.System.Hostname != "" {
			fmt.Fprintf(&b, "    hostname %s;\n", c.System.Hostname)
		}
		if c.System.WorkerIdle != "" {
			fmt.Fprintf(&b, "    worker-idle %s;\n", c.System.WorkerIdle)
		}
		if m := c.System.Metrics; m != nil {
			b.WriteString("    metrics {\n")
			if m.Listen != "" {
				fmt.Fprintf(&b, "        listen %s;\n", m.Listen)
			}
			fmt.Fprintf(&b, "        port %d;\n", m.Port)
			b.WriteString("    }\n")
		}
		if f := c.System.Flows; f != nil {
			b.WriteString("    flows {\n")
			if f.Enable {
				b.WriteString("        enable;\n")
			}
			for _, kv := range []struct {
				name string
				v    int
			}{
				{"max-flows", f.MaxFlows},
				{"tcp-established", f.TCPEstablished},
				{"tcp-transitory", f.TCPTransitory},
				{"tcp-closed", f.TCPClosed},
				{"udp", f.UDP},
				{"icmp", f.ICMP},
			} {
				if kv.v != 0 {
					fmt.Fprintf(&b, "        %s %d;\n", kv.name, kv.v)
				}
			}
			if e := f.Export; e != nil {
				printFlowExport(&b, e)
			}
			b.WriteString("    }\n")
		}
		if d := c.System.DPI; d != nil {
			b.WriteString("    dpi {\n")
			if d.Enable {
				b.WriteString("        enable;\n")
			}
			for _, kv := range []struct {
				name string
				v    int
			}{
				{"max-classifying", d.MaxClassifying},
				{"packet-budget", d.PacketBudget},
				{"classify-timeout", d.ClassifyTimeout},
			} {
				if kv.v != 0 {
					fmt.Fprintf(&b, "        %s %d;\n", kv.name, kv.v)
				}
			}
			if d.ProtocolsFile != "" {
				fmt.Fprintf(&b, "        protocols-file %s;\n", d.ProtocolsFile)
			}
			b.WriteString("    }\n")
		}
		if sl := c.System.SessionLimits; sl != (SessionLimitsConfig{}) {
			b.WriteString("    session-limits {\n")
			if sl.LBDNAT != 0 {
				fmt.Fprintf(&b, "        lb-dnat %d;\n", sl.LBDNAT)
			}
			if sl.EndpointPolicy != 0 {
				fmt.Fprintf(&b, "        endpoint-policy %d;\n", sl.EndpointPolicy)
			}
			b.WriteString("    }\n")
		}
		if g := c.System.GeoIP; g != nil {
			b.WriteString("    geoip {\n")
			if g.CountryDatabase != "" {
				fmt.Fprintf(&b, "        country-database %s;\n", g.CountryDatabase)
			}
			if g.ASNDatabase != "" {
				fmt.Fprintf(&b, "        asn-database %s;\n", g.ASNDatabase)
			}
			b.WriteString("    }\n")
		}
		if d := c.System.DPDK; d != nil {
			b.WriteString("    dpdk {\n")
			if d.Hugepages != "" {
				fmt.Fprintf(&b, "        hugepages %s;\n", d.Hugepages)
			}
			if d.MemoryMB != 0 {
				fmt.Fprintf(&b, "        memory %d;\n", d.MemoryMB)
			}
			if d.LogLevel != "" {
				fmt.Fprintf(&b, "        log-level %s;\n", quoted(d.LogLevel))
			}
			if len(d.EALArgs) > 0 {
				b.WriteString("        eal-args [")
				for _, a := range d.EALArgs {
					fmt.Fprintf(&b, " %s", quoted(a))
				}
				b.WriteString(" ];\n")
			}
			b.WriteString("    }\n")
		}
		if w := sys.Web; w != nil {
			printComment(&b, "    ", w.Comment)
			b.WriteString("    web {\n")
			if w.Listen != "" {
				fmt.Fprintf(&b, "        listen %s;\n", w.Listen)
			}
			if w.Port != 0 {
				fmt.Fprintf(&b, "        port %d;\n", w.Port)
			}
			for _, a := range w.Allow {
				fmt.Fprintf(&b, "        allow %s;\n", a)
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	if len(c.Interfaces) > 0 {
		b.WriteString("interfaces {\n")
		for _, name := range sortedKeys(c.Interfaces) {
			printInterface(&b, name, c.Interfaces[name])
		}
		b.WriteString("}\n")
	}
	b.WriteString("routing {\n")
	for _, tname := range sortedKeys(c.Routing.Tables) {
		t := c.Routing.Tables[tname]
		if len(t.Routes) == 0 && tname == "main" {
			continue // implicit main table isn't rendered when empty
		}
		fmt.Fprintf(&b, "    table %s {\n", tname)
		for _, pfx := range sortedPrefixes(t.Routes) {
			rt := t.Routes[pfx]
			printComment(&b, "        ", rt.Comment)
			hops := rt.Hops()
			switch {
			case rt.BFD != nil:
				// bfd is one more statement, so the route takes the block form
				// whatever its action is.
				fmt.Fprintf(&b, "        %sroute %s {\n", inactivePrefix(rt.Inactive), pfx)
				printRouteBody(&b, rt)
				printBFD(&b, "            ", rt.BFD)
				b.WriteString("        }\n")
			case rt.Tunnel != "":
				fmt.Fprintf(&b, "        %sroute %s { tunnel %s; }\n",
					inactivePrefix(rt.Inactive), pfx, rt.Tunnel)
			case rt.NextTable != "":
				fmt.Fprintf(&b, "        %sroute %s { next-table %s; }\n",
					inactivePrefix(rt.Inactive), pfx, rt.NextTable)
			case rt.Discard:
				fmt.Fprintf(&b, "        %sroute %s { discard; }\n",
					inactivePrefix(rt.Inactive), pfx)
			case len(hops) <= 1:
				fmt.Fprintf(&b, "        %sroute %s { next-hop %s%s%s; }\n",
					inactivePrefix(rt.Inactive), pfx, rt.NextHop, distanceSuffix(rt, 0), labelsSuffix(rt.Labels, 0))
			default: // multipath (ECMP): one next-hop per line, with weight if unequal
				fmt.Fprintf(&b, "        %sroute %s {\n", inactivePrefix(rt.Inactive), pfx)
				printRouteBody(&b, rt)
				b.WriteString("        }\n")
			}
		}
		b.WriteString("    }\n")
	}
	for _, ip := range sortedAddrs(c.Routing.Neighbors) {
		fmt.Fprintf(&b, "    neighbor %s %s;\n", ip, c.Routing.Neighbors[ip])
	}
	if bm := c.Routing.BMP; bm != nil {
		printComment(&b, "    ", bm.Comment)
		b.WriteString("    bmp {\n")
		// Quoted: an IPv6 listen address is written [::]:11019, and the bare
		// brackets would tokenise as the grammar's list syntax.
		fmt.Fprintf(&b, "        listen %s;\n", quoted(bm.Listen))
		if bm.Table != "" {
			fmt.Fprintf(&b, "        table %s;\n", bm.Table)
		}
		if bm.SettleMS != 0 {
			fmt.Fprintf(&b, "        settle %d;\n", bm.SettleMS)
		}
		if bm.ExpirySeconds != 0 {
			fmt.Fprintf(&b, "        expiry %d;\n", bm.ExpirySeconds)
		}
		for _, a := range bm.Allow {
			fmt.Fprintf(&b, "        allow %s;\n", a)
		}
		b.WriteString("    }\n")
	}
	if bg := c.Routing.BGP; bg != nil {
		b.WriteString("    bgp {\n")
		fmt.Fprintf(&b, "        local-as %d;\n", bg.LocalAS)
		fmt.Fprintf(&b, "        router-id %s;\n", bg.RouterID)
		if bg.Multipath {
			b.WriteString("        multipath;\n")
		}
		for _, k := range bg.Redistribute {
			fmt.Fprintf(&b, "        redistribute %s;\n", k)
		}
		for _, name := range sortedKeys(bg.Filters) {
			f := bg.Filters[name]
			fmt.Fprintf(&b, "        filter %s {\n", name)
			for _, r := range f.Rules {
				fmt.Fprintf(&b, "            %s\n", bgpRuleStr(r))
			}
			b.WriteString("        }\n")
		}
		for _, ip := range sortedBGPNeighbors(bg.Neighbors) {
			n := bg.Neighbors[ip]
			hasTable := n.Table != "" && n.Table != "main"
			if n.BFD == nil && !hasTable && n.Name == "" && !n.LocalAddress.IsValid() && n.RemovePrivateAS == "" &&
				len(n.Import) == 0 && len(n.Export) == 0 {
				fmt.Fprintf(&b, "        neighbor %s { peer-as %d; }\n", ip, n.PeerAS)
				continue
			}
			fmt.Fprintf(&b, "        neighbor %s {\n", ip)
			if n.Name != "" {
				fmt.Fprintf(&b, "            name %s;\n", n.Name)
			}
			fmt.Fprintf(&b, "            peer-as %d;\n", n.PeerAS)
			if hasTable {
				fmt.Fprintf(&b, "            table %s;\n", n.Table)
			}
			if n.LocalAddress.IsValid() {
				fmt.Fprintf(&b, "            local-address %s;\n", n.LocalAddress)
			}
			printBGPFilterRef(&b, "import", n.Import)
			printBGPFilterRef(&b, "export", n.Export)
			if n.RemovePrivateAS != "" {
				fmt.Fprintf(&b, "            remove-private-as %s;\n", n.RemovePrivateAS)
			}
			if n.MaxPrefix > 0 {
				line := fmt.Sprintf("            max-prefix %d", n.MaxPrefix)
				if n.MaxPrefixThreshold > 0 {
					line += fmt.Sprintf(" threshold %d", n.MaxPrefixThreshold)
				}
				if n.MaxPrefixWarnOnly {
					line += " warn-only"
				}
				fmt.Fprintf(&b, "%s;\n", line)
			}
			printBFD(&b, "            ", n.BFD)
			b.WriteString("        }\n")
		}
		b.WriteString("    }\n")
	}
	b.WriteString("}\n")
	if !c.MPLS.empty() {
		b.WriteString("mpls {\n")
		for _, name := range c.MPLS.Interfaces {
			fmt.Fprintf(&b, "    interface %s;\n", name)
		}
		for _, lv := range sortedLabels(c.MPLS.Labels) {
			lr := c.MPLS.Labels[lv]
			printComment(&b, "    ", lr.Comment)
			fmt.Fprintf(&b, "    %slabel %d {\n", inactivePrefix(lr.Inactive), lv)
			if lr.Pop {
				b.WriteString("        pop;\n")
			} else if len(lr.Swap) == 1 {
				fmt.Fprintf(&b, "        swap %d;\n", lr.Swap[0])
			} else if len(lr.Swap) > 1 {
				b.WriteString("        swap [")
				for _, o := range lr.Swap {
					fmt.Fprintf(&b, " %d", o)
				}
				b.WriteString(" ];\n")
			}
			if lr.Payload != "" {
				fmt.Fprintf(&b, "        %s;\n", lr.Payload)
			}
			if lr.Table != "" {
				fmt.Fprintf(&b, "        table %s;\n", lr.Table)
			}
			for i, nh := range lr.NextHops {
				if len(lr.Weights) == len(lr.NextHops) {
					fmt.Fprintf(&b, "        next-hop %s weight %d;\n", nh, lr.Weights[i])
				} else {
					fmt.Fprintf(&b, "        next-hop %s;\n", nh)
				}
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	if len(c.Bridges) > 0 {
		b.WriteString("bridge-domains {\n")
		for _, name := range sortedKeys(c.Bridges) {
			bd := c.Bridges[name]
			if bd == nil || (bd.L3Interface == "" && bd.MAC == nil && bd.VXLAN == nil) {
				fmt.Fprintf(&b, "    %s { }\n", name)
				continue
			}
			fmt.Fprintf(&b, "    %s {\n", name)
			if bd.L3Interface != "" {
				fmt.Fprintf(&b, "        l3-interface %s;\n", bd.L3Interface)
			}
			if bd.MAC != nil {
				fmt.Fprintf(&b, "        mac %s;\n", bd.MAC)
			}
			if bd.VXLAN != nil {
				b.WriteString("        vxlan {\n")
				fmt.Fprintf(&b, "            vni %d;\n", bd.VXLAN.VNI)
				fmt.Fprintf(&b, "            local %s;\n", bd.VXLAN.Local)
				for _, r := range bd.VXLAN.Remotes {
					fmt.Fprintf(&b, "            remote %s;\n", r)
				}
				if bd.VXLAN.EVPN {
					b.WriteString("            evpn;\n")
				}
				b.WriteString("        }\n")
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	if c.NAT.configured() {
		b.WriteString("nat {\n")
		for _, name := range sortedKeys(c.NAT.Static) {
			r := c.NAT.Static[name]
			fmt.Fprintf(&b, "    static-nat %s { internal %s; external %s; }\n",
				name, r.Internal, r.External)
		}
		for _, name := range sortedKeys(c.NAT.PortForward) {
			r := c.NAT.PortForward[name]
			fmt.Fprintf(&b, "    port-forward %s {\n        protocol %s;\n"+
				"        external %s port %d;\n        internal %s port %d;\n    }\n",
				name, r.Protocol, r.External, r.ExtPort, r.Internal, r.IntPort)
		}
		for _, name := range sortedKeys(c.NAT.Masquerade) {
			r := c.NAT.Masquerade[name]
			fmt.Fprintf(&b, "    masquerade %s {", name)
			for _, f := range r.From {
				fmt.Fprintf(&b, " from %s;", f)
			}
			fmt.Fprintf(&b, " to %s;", r.To)
			if r.InTable != "" {
				fmt.Fprintf(&b, " in-table %s;", r.InTable)
			}
			b.WriteString(" }\n")
		}
		for _, name := range sortedKeys(c.NAT.Pools) {
			p := c.NAT.Pools[name]
			fmt.Fprintf(&b, "    pool %s {\n", name)
			for _, x := range p.Prefixes {
				fmt.Fprintf(&b, "        prefix %s;\n", x)
			}
			for _, r := range p.Ranges {
				fmt.Fprintf(&b, "        range %s-%s;\n", r.First, r.Last)
			}
			for _, a := range p.Addresses {
				fmt.Fprintf(&b, "        address %s;\n", a)
			}
			for _, x := range p.Excludes {
				fmt.Fprintf(&b, "        exclude %s;\n", x)
			}
			if p.PortLow != 0 || p.PortHigh != 0 {
				lo, hi := p.PortRange()
				fmt.Fprintf(&b, "        port-range %d-%d;\n", lo, hi)
			}
			b.WriteString("    }\n")
		}
		for _, name := range sortedKeys(c.NAT.CGNAT) {
			r := c.NAT.CGNAT[name]
			fmt.Fprintf(&b, "    cgnat %s {\n", name)
			for _, f := range r.From {
				fmt.Fprintf(&b, "        from %s;\n", f)
			}
			fmt.Fprintf(&b, "        pool %s;\n", r.Pool)
			if r.InTable != "" {
				fmt.Fprintf(&b, "        in-table %s;\n", r.InTable)
			}
			if r.MaxSessions != 0 {
				fmt.Fprintf(&b, "        max-sessions-per-subscriber %d;\n", r.MaxSessions)
			}
			if r.MaxPorts != 0 {
				fmt.Fprintf(&b, "        max-ports-per-subscriber %d;\n", r.MaxPorts)
			}
			if r.Filtering != "" {
				fmt.Fprintf(&b, "        filtering %s;\n", r.Filtering)
			}
			if r.Mode != "" {
				fmt.Fprintf(&b, "        mode %s;\n", r.Mode)
			}
			if r.PortsPerSubscriber != 0 {
				fmt.Fprintf(&b, "        ports-per-subscriber %d;\n", r.PortsPerSubscriber)
			}
			if r.PortBlockSize != 0 {
				fmt.Fprintf(&b, "        port-block-size %d;\n", r.PortBlockSize)
			}
			if r.BlockIdleTimeout != 0 {
				fmt.Fprintf(&b, "        block-idle-timeout %d;\n", r.BlockIdleTimeout)
			}
			b.WriteString("    }\n")
		}
		if p := c.NAT.PCP; p != nil {
			b.WriteString("    pcp {\n")
			if p.MinLifetime != 0 || p.MaxLifetime != 0 {
				b.WriteString("        lifetime {\n")
				if p.MinLifetime != 0 {
					fmt.Fprintf(&b, "            minimum %d;\n", p.MinLifetime)
				}
				if p.MaxLifetime != 0 {
					fmt.Fprintf(&b, "            maximum %d;\n", p.MaxLifetime)
				}
				b.WriteString("        }\n")
			}
			if p.MaxMappings != 0 {
				fmt.Fprintf(&b, "        max-mappings-per-subscriber %d;\n", p.MaxMappings)
			}
			if p.ThirdParty {
				b.WriteString("        third-party;\n")
			}
			if p.Filter != "" {
				fmt.Fprintf(&b, "        filter %s;\n", p.Filter)
			}
			if p.RateLimit != 0 {
				fmt.Fprintf(&b, "        rate-limit %d;\n", p.RateLimit)
			}
			b.WriteString("    }\n")
		}
		if l := c.NAT.Logging; l != nil {
			b.WriteString("    logging {\n")
			if l.ObservationDomain != 0 {
				fmt.Fprintf(&b, "        observation-domain %d;\n", l.ObservationDomain)
			}
			if l.InterimInterval != 0 {
				n := l.InterimInterval
				if n < 0 {
					n = 0 // explicit "off" round-trips as 0
				}
				fmt.Fprintf(&b, "        interim-interval %d;\n", n)
			}
			if l.QueueDepth != 0 {
				fmt.Fprintf(&b, "        queue-depth %d;\n", l.QueueDepth)
			}
			for _, col := range l.Collectors {
				if col.Port == 0 && col.Format == "" && col.Source == "" &&
					len(col.Events) == 0 && col.TemplateInterval == 0 {
					fmt.Fprintf(&b, "        collector %s;\n", col.Address)
					continue
				}
				fmt.Fprintf(&b, "        collector %s {\n", col.Address)
				if col.Format != "" {
					fmt.Fprintf(&b, "            format %s;\n", col.Format)
				}
				if col.Port != 0 {
					fmt.Fprintf(&b, "            port %d;\n", col.Port)
				}
				if col.Source != "" {
					fmt.Fprintf(&b, "            source %s;\n", col.Source)
				}
				if len(col.Events) != 0 {
					fmt.Fprintf(&b, "            events %s;\n", strings.Join(col.Events, ", "))
				}
				if col.TemplateInterval != 0 {
					fmt.Fprintf(&b, "            template-interval %d;\n", col.TemplateInterval)
				}
				b.WriteString("        }\n")
			}
			b.WriteString("    }\n")
		}
		if c.NAT.MaxSessions != 0 {
			fmt.Fprintf(&b, "    max-sessions %d;\n", c.NAT.MaxSessions)
		}
		if t := c.NAT.Timeouts; t != nil {
			b.WriteString("    timeouts {\n")
			if t.TCPEstablished != 0 {
				fmt.Fprintf(&b, "        tcp-established %d;\n", t.TCPEstablished)
			}
			if t.TCPTransitory != 0 {
				fmt.Fprintf(&b, "        tcp-transitory %d;\n", t.TCPTransitory)
			}
			if t.TCPClosed != 0 {
				fmt.Fprintf(&b, "        tcp-closed %d;\n", t.TCPClosed)
			}
			if t.UDP != 0 {
				fmt.Fprintf(&b, "        udp %d;\n", t.UDP)
			}
			if t.ICMP != 0 {
				fmt.Fprintf(&b, "        icmp %d;\n", t.ICMP)
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	if len(c.ACL) > 0 {
		b.WriteString("acl {\n")
		for _, name := range sortedKeys(c.ACL) {
			f := c.ACL[name]
			fmt.Fprintf(&b, "    filter %s {\n", name)
			if f.Family != "" {
				fmt.Fprintf(&b, "        family %s;\n", f.Family)
			}
			if f.DefaultAction != "" {
				fmt.Fprintf(&b, "        default-action %s;\n", f.DefaultAction)
			}
			for _, t := range f.Terms {
				fmt.Fprintf(&b, "        term %s {\n", t.Name)
				printACLMatch(&b, "            ", t.ACLMatch)
				for _, cn := range t.Count {
					fmt.Fprintf(&b, "            count %s;\n", cn)
				}
				fmt.Fprintf(&b, "            action %s;\n        }\n", t.ActionString())
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	if len(c.Policers) > 0 {
		b.WriteString("policers {\n")
		for _, name := range sortedKeys(c.Policers) {
			p := c.Policers[name]
			fmt.Fprintf(&b, "    %s {", name)
			for _, lim := range p.Limits {
				if lim.PPS {
					fmt.Fprintf(&b, " rate-limit %s pps;", fmtScaled(lim.Rate))
				} else {
					fmt.Fprintf(&b, " rate-limit %s;", fmtScaled(lim.Rate))
				}
			}
			if p.Burst > 0 {
				fmt.Fprintf(&b, " burst %s;", fmtScaled(p.Burst))
			}
			b.WriteString(" }\n")
		}
		b.WriteString("}\n")
	}
	if !c.LoadBalancer.empty() {
		b.WriteString("loadbalancer {\n")
		for _, name := range sortedKeys(c.LoadBalancer.VIPs) {
			v := c.LoadBalancer.VIPs[name]
			fmt.Fprintf(&b, "    vip %s {\n", name)
			fmt.Fprintf(&b, "        address %s;\n", v.Address)
			fmt.Fprintf(&b, "        protocol %s;\n", v.Protocol)
			fmt.Fprintf(&b, "        port %d;\n", v.Port)
			mode := v.Mode
			if mode == "" {
				mode = "dsr-l2"
			}
			fmt.Fprintf(&b, "        mode %s;\n", mode)
			if v.EncapSource.IsValid() {
				fmt.Fprintf(&b, "        encap { source %s; }\n", v.EncapSource)
			}
			for _, be := range v.Backends {
				if be.Weight != 1 {
					fmt.Fprintf(&b, "        backend %s weight %d;\n", be.Address, be.Weight)
				} else {
					fmt.Fprintf(&b, "        backend %s;\n", be.Address)
				}
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	if !c.Forwarding.empty() {
		b.WriteString("forwarding {\n")
		for _, name := range sortedKeys(c.Forwarding.Groups) {
			g := c.Forwarding.Groups[name]
			printComment(&b, "    ", g.Comment)
			fmt.Fprintf(&b, "    group %s {\n", name)
			if g.Table != "" {
				fmt.Fprintf(&b, "        table %s;\n", g.Table)
			}
			if g.DegradedWeight != 0 {
				fmt.Fprintf(&b, "        degraded-weight %d;\n", g.DegradedWeight)
			}
			if g.Fallback != "" {
				fmt.Fprintf(&b, "        fallback %s;\n", g.Fallback)
			}
			if g.BGPEligibility {
				b.WriteString("        bgp-eligibility;\n")
			}
			for _, mn := range sortedKeys(g.Members) {
				m := g.Members[mn]
				printComment(&b, "        ", m.Comment)
				fmt.Fprintf(&b, "        %smember %s {\n", inactivePrefix(m.Inactive), mn)
				if m.NextHop.IsValid() {
					fmt.Fprintf(&b, "            next-hop %s;\n", m.NextHop)
				}
				if m.Interface != "" {
					fmt.Fprintf(&b, "            interface %s;\n", m.Interface)
				}
				if m.Weight != 0 {
					fmt.Fprintf(&b, "            weight %d;\n", m.Weight)
				}
				if m.Drain {
					b.WriteString("            drain;\n")
				}
				if m.BGPNeighbor.IsValid() {
					fmt.Fprintf(&b, "            bgp-neighbor %s;\n", m.BGPNeighbor)
				} else if m.BGPNeighborName != "" {
					fmt.Fprintf(&b, "            bgp-neighbor %s;\n", m.BGPNeighborName)
				}
				b.WriteString("        }\n")
			}
			b.WriteString("    }\n")
		}
		for _, name := range sortedKeys(c.Forwarding.Policies) {
			pl := c.Forwarding.Policies[name]
			printComment(&b, "    ", pl.Comment)
			fmt.Fprintf(&b, "    policy %s {\n", name)
			for _, t := range pl.Terms {
				fmt.Fprintf(&b, "        term %s {\n", t.Name)
				printACLMatch(&b, "            ", t.ACLMatch)
				fmt.Fprintf(&b, "            forward %s;\n        }\n", t.Forward)
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	return b.String()
}

// fmtScaled renders a value with a k/m/g suffix when it divides evenly, for a
// stable round trip ("200m", "64k"), else the plain integer.
func fmtScaled(v uint64) string {
	switch {
	case v == 0:
		return "0"
	case v%1_000_000_000 == 0:
		return fmt.Sprintf("%dg", v/1_000_000_000)
	case v%1_000_000 == 0:
		return fmt.Sprintf("%dm", v/1_000_000)
	case v%1_000 == 0:
		return fmt.Sprintf("%dk", v/1_000)
	default:
		return fmt.Sprintf("%d", v)
	}
}

// printACLMatch renders the match half of a rule at the given indent. ACL terms
// and forwarding-policy terms share it so the two can never print differently
// from the same match (docs/DESIGN-IBF.md).
func printACLMatch(b *strings.Builder, indent string, m ACLMatch) {
	if m.Family != "" {
		fmt.Fprintf(b, indent+"family %s;\n", m.Family)
	}
	if m.Source != nil {
		fmt.Fprintf(b, indent+"source %s;\n", m.Source)
	}
	if m.Destination != nil {
		fmt.Fprintf(b, indent+"destination %s;\n", m.Destination)
	}
	if m.Protocol != "" {
		fmt.Fprintf(b, indent+"protocol %s;\n", m.Protocol)
	}
	if m.SrcPort != nil {
		fmt.Fprintf(b, indent+"source-port %s;\n", m.SrcPort)
	}
	if len(m.SrcPorts) > 0 {
		fmt.Fprintf(b, indent+"source-port [ %s ];\n", portList(m.SrcPorts))
	}
	if m.DstPort != nil {
		fmt.Fprintf(b, indent+"destination-port %s;\n", m.DstPort)
	}
	if len(m.DstPorts) > 0 {
		fmt.Fprintf(b, indent+"destination-port [ %s ];\n", portList(m.DstPorts))
	}
	if m.TCPFlags != "" {
		fmt.Fprintf(b, indent+"tcp-flags %s;\n", m.TCPFlags)
	}
	if m.PacketLength != nil {
		fmt.Fprintf(b, indent+"packet-length %s;\n", m.PacketLength)
	}
	if m.Fragment != "" {
		fmt.Fprintf(b, indent+"fragment %s;\n", m.Fragment)
	}
	if m.ICMPType != nil {
		fmt.Fprintf(b, indent+"icmp-type %d;\n", *m.ICMPType)
	}
	if len(m.Application) > 0 {
		if len(m.Application) == 1 {
			fmt.Fprintf(b, indent+"application %s;\n", m.Application[0])
		} else {
			fmt.Fprintf(b, indent+"application [ %s ];\n", strings.Join(m.Application, " "))
		}
	}
	printStrList(b, "source-country", m.SrcCountry)
	printStrList(b, "destination-country", m.DstCountry)
	printASNList(b, "source-asn", m.SrcASN)
	printASNList(b, "destination-asn", m.DstASN)
	if len(m.State) > 0 {
		// One value prints bare, several as a list — the same shape
		// destination-port and ingress-acl use.
		if len(m.State) == 1 {
			fmt.Fprintf(b, indent+"state %s;\n", m.State[0])
		} else {
			fmt.Fprintf(b, indent+"state [ %s ];\n", strings.Join(m.State, " "))
		}
	}
	if m.ICMPCode != nil {
		fmt.Fprintf(b, indent+"icmp-code %d;\n", *m.ICMPCode)
	}
}

// printACLAttach renders ingress-acl / egress-acl attachment lists (a filter
// list rendered `[ a b ]`, matching the cores list style).
// bgpLenMatchStr renders a rule's length-match keyword with a leading space, or
// "" for exact (the default, printed without a keyword).
// bgpRuleStr renders a filter rule (without the trailing ";"): the match
// (prefix+length or as-path) and an optional `then { ... }` set-action block.
func bgpRuleStr(r BGPFilterRule) string {
	match := r.Prefix.String() + bgpLenMatchStr(r)
	if r.AsPath != "" {
		match = fmt.Sprintf("as-path %s", quoted(r.AsPath))
	}
	s := r.Action + " " + match
	var sets []string
	if r.HasLocalPref {
		sets = append(sets, fmt.Sprintf("local-pref %d;", r.LocalPref))
	}
	if r.PrependN > 0 {
		asns := make([]string, r.PrependN)
		for i := range asns {
			asns[i] = fmt.Sprintf("%d", r.PrependAS)
		}
		sets = append(sets, "as-prepend "+strings.Join(asns, " ")+";")
	}
	if len(sets) > 0 {
		return s + " then { " + strings.Join(sets, " ") + " }" // a block terminates the statement; no ";"
	}
	return s + ";"
}

func bgpLenMatchStr(r BGPFilterRule) string {
	switch r.Match {
	case "orlonger":
		return " orlonger"
	case "upto":
		return fmt.Sprintf(" upto %d", r.UpTo)
	case "range":
		return fmt.Sprintf(" length %d-%d", r.Min, r.Max)
	default:
		return ""
	}
}

// printStrList renders a single value bare and a multi-value list bracketed,
// the convention application and state established.
func printStrList(b *strings.Builder, kw string, vals []string) {
	if len(vals) == 0 {
		return
	}
	if len(vals) == 1 {
		fmt.Fprintf(b, "            %s %s;\n", kw, vals[0])
		return
	}
	fmt.Fprintf(b, "            %s [ %s ];\n", kw, strings.Join(vals, " "))
}

func printASNList(b *strings.Builder, kw string, vals []uint32) {
	if len(vals) == 0 {
		return
	}
	strs := make([]string, len(vals))
	for i, v := range vals {
		strs[i] = strconv.FormatUint(uint64(v), 10)
	}
	if len(strs) == 1 {
		fmt.Fprintf(b, "            %s %s;\n", kw, strs[0])
		return
	}
	fmt.Fprintf(b, "            %s [ %s ];\n", kw, strings.Join(strs, " "))
}

// printBGPFilterRef renders a neighbor's import/export filter references
// (`import f;` or `import [ f1 f2 ];`), or nothing when there are none.
func printBGPFilterRef(b *strings.Builder, dir string, names []string) {
	if len(names) == 0 {
		return
	}
	if len(names) == 1 {
		fmt.Fprintf(b, "            %s %s;\n", dir, names[0])
		return
	}
	fmt.Fprintf(b, "            %s [ %s ];\n", dir, strings.Join(names, " "))
}

func printACLAttach(b *strings.Builder, indent string, ingress, egress []string) {
	if len(ingress) > 0 {
		fmt.Fprintf(b, "%singress-acl [ %s ];\n", indent, strings.Join(ingress, " "))
	}
	if len(egress) > 0 {
		fmt.Fprintf(b, "%segress-acl [ %s ];\n", indent, strings.Join(egress, " "))
	}
}

// printFlowExport renders `system flows export`. Collectors always print in
// the block form; the leaf form parses but is not what we write.
func printFlowExport(b *strings.Builder, e *FlowExportConfig) {
	b.WriteString("        export {\n")
	for _, col := range e.Collectors {
		if col.Port == 0 && col.Format == "" && col.Source == "" {
			fmt.Fprintf(b, "            collector %s;\n", col.Address)
			continue
		}
		fmt.Fprintf(b, "            collector %s {\n", col.Address)
		if col.Port != 0 {
			fmt.Fprintf(b, "                port %d;\n", col.Port)
		}
		if col.Format != "" {
			fmt.Fprintf(b, "                format %s;\n", col.Format)
		}
		if col.Source != "" {
			fmt.Fprintf(b, "                source %s;\n", col.Source)
		}
		b.WriteString("            }\n")
	}
	if e.Port != 0 {
		fmt.Fprintf(b, "            port %d;\n", e.Port)
	}
	if e.ActiveTimeout != 0 {
		fmt.Fprintf(b, "            active-timeout %d;\n", e.ActiveTimeout)
	}
	if len(e.Interfaces) > 0 {
		fmt.Fprintf(b, "            interfaces [ %s ];\n", strings.Join(e.Interfaces, " "))
	}
	if e.QueueDepth != 0 {
		fmt.Fprintf(b, "            queue-depth %d;\n", e.QueueDepth)
	}
	if e.ObservationDomain != 0 {
		fmt.Fprintf(b, "            observation-domain %d;\n", e.ObservationDomain)
	}
	if e.TemplateInterval != 0 {
		fmt.Fprintf(b, "            template-interval %d;\n", e.TemplateInterval)
	}
	b.WriteString("        }\n")
}

// printComment emits preserved comment lines at the given indent.
func printComment(b *strings.Builder, indent, comment string) {
	if comment == "" {
		return
	}
	for _, line := range strings.Split(comment, "\n") {
		fmt.Fprintf(b, "%s# %s\n", indent, line)
	}
}

// printRouteBody writes a route's action, one statement per line.
func printRouteBody(b *strings.Builder, rt Route) {
	switch {
	case rt.Tunnel != "":
		fmt.Fprintf(b, "            tunnel %s;\n", rt.Tunnel)
	case rt.NextTable != "":
		fmt.Fprintf(b, "            next-table %s;\n", rt.NextTable)
	case rt.Discard:
		b.WriteString("            discard;\n")
	default:
		weights := rt.HopWeights()
		for i, nh := range rt.Hops() {
			if weights != nil {
				fmt.Fprintf(b, "            next-hop %s weight %d%s%s;\n", nh, weights[i], distanceSuffix(rt, i), labelsSuffix(rt.Labels, i))
			} else {
				fmt.Fprintf(b, "            next-hop %s%s%s;\n", nh, distanceSuffix(rt, i), labelsSuffix(rt.Labels, i))
			}
		}
	}
}

// distanceSuffix renders next-hop i's distance (" distance <n>"), or "" at
// the default.
func distanceSuffix(rt Route, i int) string {
	if d := rt.HopDistances(); d != nil && d[i] != 1 {
		return fmt.Sprintf(" distance %d", d[i])
	}
	return ""
}

// labelsSuffix renders a route path's imposed label stack (" labels [ ... ]"),
// or "" for an unlabelled path. i indexes the per-hop stacks.
func labelsSuffix(labels [][]uint32, i int) string {
	if i >= len(labels) || len(labels[i]) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(" labels [")
	for _, l := range labels[i] {
		fmt.Fprintf(&b, " %d", l)
	}
	b.WriteString(" ]")
	return b.String()
}

func inactivePrefix(inactive bool) string {
	if inactive {
		return "inactive: "
	}
	return ""
}

func printInterface(b *strings.Builder, name string, ifc *Interface) {
	printComment(b, "    ", ifc.Comment)
	fmt.Fprintf(b, "    %s%s {\n", inactivePrefix(ifc.Inactive), name)
	if ifc.Driver != "" {
		fmt.Fprintf(b, "        driver %s;\n", ifc.Driver)
	}
	if ifc.Queues > 0 {
		fmt.Fprintf(b, "        queues %d;\n", ifc.Queues)
	}
	if ifc.ZeroCopy {
		b.WriteString("        zerocopy;\n")
	}
	if ifc.Generic {
		b.WriteString("        generic;\n")
	}
	if len(ifc.Cores) > 0 {
		b.WriteString("        cores [")
		for _, c := range ifc.Cores {
			fmt.Fprintf(b, " %d", c)
		}
		b.WriteString(" ];\n")
	}
	if m := ifc.Memif; m != nil {
		b.WriteString("        memif {")
		if m.Socket != "" {
			fmt.Fprintf(b, " socket %s;", m.Socket)
		}
		fmt.Fprintf(b, " id %d;", m.ID)
		if m.Role != "" {
			fmt.Fprintf(b, " role %s;", m.Role)
		}
		if m.Mode != "" {
			fmt.Fprintf(b, " mode %s;", m.Mode)
		}
		if m.RingSize != 0 {
			fmt.Fprintf(b, " ring-size %d;", m.RingSize)
		}
		if m.BufferSize != 0 {
			fmt.Fprintf(b, " buffer-size %d;", m.BufferSize)
		}
		if m.Secret != "" {
			fmt.Fprintf(b, " secret %s;", m.Secret)
		}
		b.WriteString(" }\n")
	}
	if v := ifc.Vhost; v != nil {
		b.WriteString("        vhost-user {")
		if v.Socket != "" {
			fmt.Fprintf(b, " socket %s;", v.Socket)
		}
		b.WriteString(" }\n")
	}
	if d := ifc.DPDK; d != nil {
		// Quoted: a vdev string carries commas and may carry spaces.
		b.WriteString("        dpdk {")
		if d.Device != "" {
			fmt.Fprintf(b, " device %s;", quoted(d.Device))
		}
		if d.DevArgs != "" {
			fmt.Fprintf(b, " devargs %s;", quoted(d.DevArgs))
		}
		b.WriteString(" }\n")
	}
	if ts := ifc.Tailscale; ts != nil {
		// Only the auth-key FILE PATH is rendered, never a key: the commit path
		// rewrites this file, so a secret must never enter the config text.
		b.WriteString("        tailscale {")
		if ts.Hostname != "" {
			fmt.Fprintf(b, " hostname %s;", ts.Hostname)
		}
		if ts.AuthKeyFile != "" {
			fmt.Fprintf(b, " auth-key-file %s;", ts.AuthKeyFile)
		}
		if ts.StateDir != "" {
			fmt.Fprintf(b, " state-dir %s;", ts.StateDir)
		}
		if ts.LoginServer != "" {
			fmt.Fprintf(b, " login-server %s;", ts.LoginServer)
		}
		if ts.Port != 0 {
			fmt.Fprintf(b, " port %d;", ts.Port)
		}
		if ts.Transport != "" {
			fmt.Fprintf(b, " transport %s;", ts.Transport)
		}
		if ts.TransportAddress.IsValid() {
			fmt.Fprintf(b, " transport-address %s;", ts.TransportAddress)
		}
		if ts.TransportAddress6.IsValid() {
			fmt.Fprintf(b, " transport-address6 %s;", ts.TransportAddress6)
		}
		if ts.NoTransportChecksum {
			fmt.Fprint(b, " no-transport-checksum;")
		}
		if len(ts.AdvertiseRoutes) > 0 {
			b.WriteString(" advertise-routes [")
			for _, p := range ts.AdvertiseRoutes {
				fmt.Fprintf(b, " %s", p)
			}
			b.WriteString(" ];")
		}
		if ts.Ephemeral {
			b.WriteString(" ephemeral;")
		}
		if ts.AdvertiseExitNode {
			b.WriteString(" advertise-exit-node;")
		}
		if ts.AcceptRoutes {
			b.WriteString(" accept-routes;")
		}
		b.WriteString(" }\n")
	}
	if wg := ifc.Wireguard; wg != nil {
		// The inline private-key is rendered VERBATIM: the config text is the
		// one sanctioned home of an inline key (it must round-trip through
		// commit/rollback/rollback-ring), matching standard WireGuard practice.
		// Everything else that renders config-derived state (diff summaries,
		// show output, state API, logs) must never carry key material —
		// private-key-file exists for operators who want the text clean too.
		b.WriteString("        wireguard {\n")
		if wg.PrivateKey != "" {
			fmt.Fprintf(b, "            private-key %s;\n", wg.PrivateKey)
		}
		if wg.PrivateKeyFile != "" {
			fmt.Fprintf(b, "            private-key-file %s;\n", wg.PrivateKeyFile)
		}
		if wg.ListenPort != 0 {
			fmt.Fprintf(b, "            listen-port %d;\n", wg.ListenPort)
		}
		if wg.ListenAddress.IsValid() {
			fmt.Fprintf(b, "            listen-address %s;\n", wg.ListenAddress)
		}
		if wg.ListenAddress6.IsValid() {
			fmt.Fprintf(b, "            listen-address6 %s;\n", wg.ListenAddress6)
		}
		for _, pname := range sortedKeys(wg.Peers) {
			p := wg.Peers[pname]
			fmt.Fprintf(b, "            peer %s {", pname)
			if p.PublicKey != "" {
				fmt.Fprintf(b, " public-key %s;", p.PublicKey)
			}
			if p.Endpoint.IsValid() {
				// Quoted: a v6 endpoint renders as [addr]:port, and bare
				// brackets are list delimiters to the lexer.
				fmt.Fprintf(b, " endpoint %s;", quoted(p.Endpoint.String()))
			}
			if len(p.AllowedIPs) > 0 {
				b.WriteString(" allowed-ips [")
				for _, a := range p.AllowedIPs {
					fmt.Fprintf(b, " %s", a)
				}
				b.WriteString(" ];")
			}
			if p.PersistentKeepalive != 0 {
				fmt.Fprintf(b, " persistent-keepalive %d;", p.PersistentKeepalive)
			}
			if p.PresharedKeyFile != "" {
				fmt.Fprintf(b, " preshared-key-file %s;", p.PresharedKeyFile)
			}
			b.WriteString(" }\n")
		}
		b.WriteString("        }\n")
	}
	if lb := ifc.Loopback; lb != nil {
		fmt.Fprintf(b, "        loopback { peer %s; }\n", lb.Peer)
	}
	if bd := ifc.Bond; bd != nil {
		b.WriteString("        bond {")
		for _, m := range bd.Members {
			fmt.Fprintf(b, " member %s;", m)
		}
		if bd.LACP != "" {
			fmt.Fprintf(b, " lacp %s;", bd.LACP)
		}
		if bd.LACPRate != "" {
			fmt.Fprintf(b, " lacp-rate %s;", bd.LACPRate)
		}
		if bd.LACPSystemPriority > 0 {
			fmt.Fprintf(b, " lacp-system-priority %d;", bd.LACPSystemPriority)
		}
		if bd.MinLinks > 0 {
			fmt.Fprintf(b, " min-links %d;", bd.MinLinks)
		}
		b.WriteString(" }\n")
	}
	if tn := ifc.Tunnel; tn != nil {
		b.WriteString("        tunnel {")
		fmt.Fprintf(b, " source %s; destination %s;", tn.Source, tn.Destination)
		if tn.Key != nil {
			fmt.Fprintf(b, " key %d;", *tn.Key)
		}
		if tn.Sequence {
			b.WriteString(" sequence;")
		}
		b.WriteString(" }\n")
	}
	if ifc.Mac != "" {
		fmt.Fprintf(b, "        mac %s;\n", ifc.Mac)
	}
	if ifc.MTU != 0 {
		fmt.Fprintf(b, "        mtu %d;\n", ifc.MTU)
	}
	if ifc.TCPMSS != 0 {
		fmt.Fprintf(b, "        tcp-mss %s;\n", tcpMSSWord(ifc.TCPMSS))
	}
	for _, a := range ifc.Addrs {
		fmt.Fprintf(b, "        address %s;\n", a)
	}
	if ifc.LinuxCP != nil {
		if ifc.LinuxCP.HostIf != "" {
			fmt.Fprintf(b, "        linux-cp { host-if %s; }\n", ifc.LinuxCP.HostIf)
		} else {
			b.WriteString("        linux-cp on;\n")
		}
	}
	if ifc.Table != "" && ifc.Table != "main" {
		fmt.Fprintf(b, "        table %s;\n", ifc.Table)
	}
	if ifc.Bridge != "" {
		fmt.Fprintf(b, "        bridge-domain %s;\n", ifc.Bridge)
	}
	if ifc.NAT != "" {
		fmt.Fprintf(b, "        nat %s;\n", ifc.NAT)
	}
	printACLAttach(b, "        ", ifc.IngressACL, ifc.EgressACL)
	if ifc.ForwardingPolicy != "" {
		fmt.Fprintf(b, "        forwarding-policy %s;\n", ifc.ForwardingPolicy)
	}
	printVRRP(b, "        ", ifc.VRRP)
	printDHCP(b, "        ", ifc.DHCP)
	if ifc.LinkFollowDisable {
		b.WriteString("        link-follow disable;\n")
	}
	subKW := "vlan"
	if name == IRBDevice {
		subKW = "unit" // irb interface units, not 802.1Q subinterfaces
	}
	var pairs []wire.VLAN
	for _, v := range SortedVIDs(ifc.VLANs) {
		if v.IsStacked() {
			pairs = append(pairs, v)
			continue
		}
		printUnit(b, "        ", subKW, v, ifc.VLANs[v])
	}
	// The service-vlans, each with its pairs. A pair whose container is not
	// configured (a config built through the API) prints under a default one,
	// which is how it reads back.
	svcs := map[uint16]bool{}
	for sid := range ifc.ServiceVLANs {
		svcs[sid] = true
	}
	for _, v := range pairs {
		svcs[v.Outer()] = true
	}
	for _, sid := range sortedUint16(svcs) {
		sv := ifc.ServiceVLANs[sid]
		if sv == nil {
			sv = &ServiceVLAN{}
		}
		printComment(b, "        ", sv.Comment)
		fmt.Fprintf(b, "        %sservice-vlan %d {\n", inactivePrefix(sv.Inactive), sid)
		if sv.Protocol != "" {
			fmt.Fprintf(b, "            protocol %s;\n", sv.Protocol)
		}
		for _, v := range pairs {
			if v.Outer() == sid {
				printUnit(b, "            ", "vlan", v, ifc.VLANs[v])
			}
		}
		b.WriteString("        }\n")
	}
	b.WriteString("    }\n")
}

func sortedUint16(m map[uint16]bool) []uint16 {
	ks := make([]uint16, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i] < ks[j] })
	return ks
}

// printUnit writes one `vlan N { ... }` (or irb `unit N { ... }`) block at
// indent ind. A pair prints its inner tag alone, the outer one being the
// service-vlan it sits in.
func printUnit(b *strings.Builder, ind, kw string, v wire.VLAN, sub *Subinterface) {
	in2 := ind + "    "
	id := v.Outer()
	if v.IsStacked() {
		id = v.Inner()
	}
	printComment(b, ind, sub.Comment)
	fmt.Fprintf(b, "%s%s%s %d {\n", ind, inactivePrefix(sub.Inactive), kw, id)
	for _, a := range sub.Addrs {
		fmt.Fprintf(b, in2+"address %s;\n", a)
	}
	if sub.MTU != 0 {
		fmt.Fprintf(b, in2+"mtu %d;\n", sub.MTU)
	}
	if sub.TCPMSS != 0 {
		fmt.Fprintf(b, in2+"tcp-mss %s;\n", tcpMSSWord(sub.TCPMSS))
	}
	if sub.Table != "" && sub.Table != "main" {
		fmt.Fprintf(b, in2+"table %s;\n", sub.Table)
	}
	if sub.Bridge != "" {
		fmt.Fprintf(b, in2+"bridge-domain %s;\n", sub.Bridge)
	}
	if sub.NAT != "" {
		fmt.Fprintf(b, in2+"nat %s;\n", sub.NAT)
	}
	printACLAttach(b, in2, sub.IngressACL, sub.EgressACL)
	if sub.ForwardingPolicy != "" {
		fmt.Fprintf(b, in2+"forwarding-policy %s;\n", sub.ForwardingPolicy)
	}
	if sub.LinuxCP != nil {
		if sub.LinuxCP.HostIf != "" {
			fmt.Fprintf(b, in2+"linux-cp { host-if %s; }\n", sub.LinuxCP.HostIf)
		} else {
			b.WriteString(in2 + "linux-cp on;\n")
		}
	}
	printVRRP(b, in2, sub.VRRP)
	printDHCP(b, in2, sub.DHCP)
	b.WriteString(ind + "}\n")
}

// portList renders a port list's members space-separated.
func portList(l []PortRange) string {
	parts := make([]string, len(l))
	for i := range l {
		parts[i] = l[i].String()
	}
	return strings.Join(parts, " ")
}

// quoted writes a value in double quotes. The lexer reads a quoted string
// verbatim up to the next double quote, with no escapes, so the writer adds
// none: %q would turn a backslash into two, and the value would grow each time
// the file was written and read back.
func quoted(s string) string { return `"` + s + `"` }

// Writable returns the text the config file will hold for c, having checked
// that the file reads back as the same configuration. The lexer refuses what
// the printer cannot write, but a config is also built by `set` words and by
// API calls that never pass through the lexer; this is the one check that
// covers every way in, and it runs before a commit applies anything. Without
// it a name holding a space or a brace commits, forwards, and leaves a config
// file the daemon cannot boot from.
func Writable(c *Config) (string, error) {
	text := Print(c)
	return text, ReadsBack(text)
}

// ReadsBack is Writable's check on text the caller has already printed.
func ReadsBack(text string) error {
	unwritable := func(format string, args ...any) error {
		return &ValidationError{Problems: []string{"this configuration cannot be written to the config file: " + fmt.Sprintf(format, args...)}}
	}
	back, err := Parse("config", text)
	if err != nil {
		return unwritable("a name or value holds a space, a quote or one of ; { } [ ] #, and reading the file back fails with: %v", err)
	}
	again := Print(back)
	if again == text {
		return nil
	}
	a, b := strings.Split(text, "\n"), strings.Split(again, "\n")
	for i := range a {
		if i >= len(b) || a[i] != b[i] {
			got := "(nothing)"
			if i < len(b) {
				got = strings.TrimSpace(b[i])
			}
			return unwritable("line %d, %q, reads back as %q", i+1, strings.TrimSpace(a[i]), got)
		}
	}
	return unwritable("it reads back with %d more lines", len(b)-len(a))
}

// tcpMSSWord spells a TCPMSS value the way the configuration does.
func tcpMSSWord(v int) string {
	if v == TCPMSSFromMTU {
		return "mtu"
	}
	return strconv.Itoa(v)
}
