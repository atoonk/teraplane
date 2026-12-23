package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// The note a router logs when it starts, about outputs that let answers through
// and nothing else.
func TestEstablishedOnlyNote(t *testing.T) {
	const filters = `
acl {
    filter est  { term e { state established; action permit; } default-action deny; }
    filter est2 { term e { state established; action permit; } }
    filter both { term e { state [ new established ]; action permit; } default-action deny; }
    filter web  { term e { state established; action permit; } term w { state new; protocol tcp; destination-port 80; action permit; } default-action deny; }
    filter any  { term a { action permit; } }
    filter open { term d { state invalid; action deny; } default-action permit; }
    filter shut { term d { state established; action deny; } default-action deny; }
    filter nets { term n { source 192.0.2.0/24; action permit; } default-action deny; }
}
`
	for _, tc := range []struct {
		name, system, in, out string
		more                  string
		want                  int
	}{
		{"system flows", "system { flows { enable; } }", "", "est", "", 1},
		{"a stateful input filter", "", "both", "est", "", 1},
		{"a forwarding policy", "", "", "est", "policy", 1},
		{"nothing tracks", "", "", "est", "", 0},
		{"a stateless input filter", "", "nets", "est", "", 0},
		{"an input filter that permits nothing", "", "shut", "est", "", 0},
		{"new is permitted", "", "both", "both", "", 0},
		{"new is permitted to one port", "", "both", "web", "", 0},
		{"a term with no state", "", "both", "any", "", 0},
		{"the default permits", "", "both", "open", "", 0},
		{"nothing is permitted", "", "both", "shut", "", 0},
		{"the next filter in the chain permits", "", "both", "[ est2 any ]", "", 0},
		{"the next filter is never asked", "", "both", "[ est any ]", "", 1},
		{"no output filter", "", "both", "", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, out := "", ""
			if tc.in != "" {
				in = "ingress-acl " + tc.in + ";"
			}
			if tc.out != "" {
				out = "egress-acl " + tc.out + ";"
			}
			pol, fwd := "", ""
			if tc.more == "policy" {
				pol = "forwarding-policy p;"
				fwd = "forwarding { policy p { term a { forward fib; } } }"
			}
			c, err := Parse("t", tc.system+`
interfaces {
    eth1 { driver afpacket; address 192.0.2.1/24; `+in+pol+` }
    eth2 { driver afpacket; vlan 10 { address 198.51.100.1/24; `+out+` } }
}`+filters+fwd)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(c); err != nil {
				t.Fatalf("a warning is not a refusal: %v", err)
			}
			got, want := EstablishedOnlyNote(c), ""
			if tc.want == 1 {
				want = "outputs that permit established connections only: eth2 vlan 10 (egress-acl est): " +
					"expected for a return-only interface; a connection meant to open through it " +
					"needs an output term that permits `state new`"
			}
			if got != want {
				t.Fatalf("%q, want %q", got, want)
			}
			if w := FilterWarnings(c); len(w) != 0 {
				t.Fatalf("no service and no next-table, and yet: %q", w)
			}
		})
	}
}

// warnConfig is a router with a port forward to the inside, whose output filter
// is the chain under test.
func warnConfig(t *testing.T, chain, filters, nat, routes, more string) *Config {
	t.Helper()
	if chain != "" {
		chain = "egress-acl " + chain + ";"
	}
	if nat == "" {
		nat = "port-forward web { protocol tcp; external 203.0.113.7 port 8443; internal 10.0.0.8 port 443; }"
	}
	c, err := Parse("t", `
interfaces {
    wan { driver afpacket; address 203.0.113.1/24; nat outside; }
    lan { driver afpacket; address 10.0.0.1/24; nat inside; `+chain+` }
}
nat { `+nat+` }
routing { table main { `+routes+` } }
acl { `+filters+` }
`+more)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	return c
}

const webRefused = "port-forward web translates TCP 203.0.113.7:8443 to 10.0.0.8:443; egress-acl %s on lan has no " +
	"permit for new TCP connections to 10.0.0.8:443: add a term with `state new` that matches the internal address and port"

func TestPortForwardWithoutAnOutputPermit(t *testing.T) {
	const est = "term est { state established; action permit; } "
	one := func(terms string) string { return "filter lan-out { " + terms + " }" }
	permit := func(match string) string {
		return one(est + "term x { " + match + " action permit; } default-action deny;")
	}
	for _, tc := range []struct {
		name, chain, filters string
		refused              bool
	}{
		{"no output filter", "", "", false},
		{"established only", "lan-out", one(est + "default-action deny;"), true},
		{"no default either", "lan-out", one(est), true},
		{"the internal address and port", "lan-out", permit("state new; protocol tcp; destination 10.0.0.8/32; destination-port 443;"), false},
		{"without a state", "lan-out", permit("protocol tcp; destination-port 443;"), false},
		{"rate-limited", "lan-out", one(est + "term x { destination-port 443; protocol tcp; action rate-limit p; } default-action deny;"), false},
		{"a wildcard", "lan-out", permit(""), false},
		{"the external port", "lan-out", permit("state new; protocol tcp; destination-port 8443;"), true},
		{"the external address", "lan-out", permit("state new; destination 203.0.113.7/32;"), true},
		{"a prefix", "lan-out", permit("state new; destination 10.0.0.0/24;"), false},
		{"another prefix", "lan-out", permit("state new; destination 10.0.1.0/24;"), true},
		{"a port range", "lan-out", permit("state new; protocol tcp; destination-port 400-500;"), false},
		{"another range", "lan-out", permit("state new; protocol tcp; destination-port 444-500;"), true},
		{"a list of ports", "lan-out", permit("state new; protocol tcp; destination-port [ 80 443 ];"), false},
		{"another list", "lan-out", permit("state new; protocol tcp; destination-port [ 80 8443 ];"), true},
		{"pings", "lan-out", permit("state new; protocol icmp;"), true},
		{"udp", "lan-out", permit("state new; protocol udp; destination-port 443;"), true},
		{"ipv6", "lan-out", permit("state new; family inet6;"), true},
		{"in a filter for ipv6", "lan-out", one("family inet6; term p { action permit; } default-action deny;"), true},
		{"in a filter for ipv4", "lan-out", one("family inet; term p { action permit; } default-action deny;"), false},
		{"denied before the permit, in a filter for ipv6", "[ first lan-out ]", "filter first { family inet6; term d { action deny; } } " + one("term p { action permit; }"), false},
		{"invalid", "lan-out", permit("state invalid;"), true},
		{"a SYN", "lan-out", permit("protocol tcp; tcp-flags syn,!ack;"), false},
		{"an ACK", "lan-out", permit("protocol tcp; tcp-flags ack;"), true},
		{"a SYN with ECN", "lan-out", permit("protocol tcp; tcp-flags syn,!ack,ece,cwr;"), false},
		{"a SYN without ECN", "lan-out", permit("protocol tcp; tcp-flags syn,!ack,!ece;"), false},
		{"a SYN-ACK", "lan-out", permit("protocol tcp; tcp-flags syn,ack;"), true},
		{"no SYN", "lan-out", permit("protocol tcp; tcp-flags !syn;"), true},
		{"a FIN", "lan-out", permit("protocol tcp; tcp-flags fin;"), false},
		{"SYNs denied before the permit", "lan-out", one("term d { protocol tcp; tcp-flags syn,!ack; action deny; } term p { action permit; }"), true},
		{"whatever has a SYN denied before the permit", "lan-out", one("term d { protocol tcp; tcp-flags syn; action deny; } term p { action permit; }"), true},
		{"SYNs without ECN denied before the permit", "lan-out", one("term d { protocol tcp; tcp-flags syn,!ack,!ece,!cwr; action deny; } term p { action permit; }"), false},
		{"SYNs with ECN denied before the permit", "lan-out", one("term d { protocol tcp; tcp-flags syn,ece; action deny; } term p { action permit; }"), false},
		{"SYN-ACKs denied before the permit", "lan-out", one("term d { protocol tcp; tcp-flags syn,ack; action deny; } term p { action permit; }"), false},
		{"from somewhere", "lan-out", permit("state new; source 192.0.2.0/24;"), false},
		{"the default", "lan-out", one("term x { state invalid; action deny; } default-action permit;"), false},
		{"denied before the permit", "lan-out", one("term d { destination 10.0.0.8/32; action deny; } term p { action permit; }"), true},
		{"rejected before the permit", "lan-out", one("term d { protocol tcp; action reject; } term p { action permit; }"), true},
		{"denied to some before the permit", "lan-out", one("term d { source 192.0.2.0/24; action deny; } term p { action permit; }"), false},
		{"another port denied before the permit", "lan-out", one("term d { protocol tcp; destination-port 22; action deny; } term p { action permit; }"), false},
		{"fragments denied before the permit", "lan-out", one("term d { fragment yes; action deny; } term p { action permit; }"), false},
		{"whole packets denied before the permit", "lan-out", one("term d { fragment no; action deny; } term p { action permit; }"), false},
		{"a length denied before the permit", "lan-out", one("term d { packet-length 1000-1500; action deny; } term p { action permit; }"), false},
		{"the next filter permits", "[ first lan-out ]", "filter first { " + est + "} " + permit("state new;"), false},
		{"the next filter does not", "[ first lan-out ]", "filter first { " + est + "} " + one(est), true},
		{"the next filter is not asked", "[ first lan-out ]", "filter first { " + est + "default-action deny; } " + permit("state new;"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FilterWarnings(warnConfig(t, tc.chain, tc.filters, "", "", "policers { p { rate-limit 10m; } }"))
			var want []string
			if tc.refused {
				want = []string{fmt.Sprintf(webRefused, tc.chain)}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%q\nwant %q", got, want)
			}
		})
	}
}

// Without an application database or a country database nobody can say here
// whether such a term matches.
func TestOutputPermitThatMayMatch(t *testing.T) {
	c := warnConfig(t, "lan-out", "filter lan-out { term x { state new; action permit; } default-action deny; }", "", "", "")
	x := c.ACL["lan-out"].Terms[0]
	for name, set := range map[string]func(){
		"application":  func() { x.Application = []string{"TLS"} },
		"country":      func() { x.SrcCountry = []string{"NL"} },
		"its country":  func() { x.DstCountry = []string{"NL"} },
		"ASN":          func() { x.SrcASN = []uint32{64500} },
		"its ASN":      func() { x.DstASN = []uint32{64500} },
		"source ports": func() { x.SrcPorts = []PortRange{{Lo: 1024, Hi: 65535}} },
	} {
		old := *x
		set()
		if w := FilterWarnings(c); len(w) != 0 {
			t.Errorf("%s: %q", name, w)
		}
		x.Action = "deny" // and one that denies does not decide either
		c.ACL["lan-out"].DefaultAction = "permit"
		if w := FilterWarnings(c); len(w) != 0 {
			t.Errorf("%s, a deny: %q", name, w)
		}
		c.ACL["lan-out"].DefaultAction = "deny"
		*x = old
	}
}

// Each match field alone keeps a term from matching every new connection to the
// server. A field that termOpens does not look at would make a deny that has it
// one that refuses everything, and the warning false. A new field needs an entry
// here, with a value that some connection does not have.
func TestTermOpensKnowsEveryMatchField(t *testing.T) {
	some, other := &PortRange{Lo: 1, Hi: 100}, netip.MustParsePrefix("192.0.2.0/24")
	zero := 0
	narrow := map[string]any{
		"Family": "inet6", "Source": &other, "Destination": &other, "Protocol": "udp",
		"SrcPort": some, "DstPort": some, "SrcPorts": []PortRange{*some}, "DstPorts": []PortRange{*some},
		"TCPFlags": "syn,ece", "PacketLength": some, "Fragment": "yes", "ICMPType": &zero, "ICMPCode": &zero,
		"State": []string{"established"}, "Application": []string{"TLS"},
		"SrcCountry": []string{"NL"}, "DstCountry": []string{"NL"}, "SrcASN": []uint32{64500}, "DstASN": []uint32{64500},
	}
	server := netip.MustParseAddrPort("10.0.0.8:443")
	if may, all := termOpens(&ACLTerm{}, "", "tcp", server); !may || !all {
		t.Fatalf("a term with no match: may %v, all %v", may, all)
	}
	fields := reflect.TypeFor[ACLMatch]()
	for i := range fields.NumField() {
		name := fields.Field(i).Name
		v, ok := narrow[name]
		if !ok {
			t.Errorf("ACLMatch.%s: handle it in termOpens and add it here", name)
			continue
		}
		term := &ACLTerm{}
		reflect.ValueOf(&term.ACLMatch).Elem().Field(i).Set(reflect.ValueOf(v))
		if _, all := termOpens(term, "", "tcp", server); all {
			t.Errorf("ACLMatch.%s: a term with %v is taken for one that matches every connection", name, v)
		}
	}
	if len(narrow) != fields.NumField() {
		t.Errorf("%d entries for %d fields", len(narrow), fields.NumField())
	}
}

// Nothing is said where the configuration does not say which way the packet
// leaves, or where there is no translation to a fixed address and port.
func TestPortForwardWithoutAKnownOutput(t *testing.T) {
	const est = "filter lan-out { term est { state established; action permit; } default-action deny; }"
	pf := func(internal string) string {
		return "port-forward web { protocol tcp; external 203.0.113.7 port 8443; internal " + internal + " port 443; }"
	}
	for _, tc := range []struct {
		name, nat, routes, more string
		want                    int
	}{
		{"connected", pf("10.0.0.8"), "", "", 1},
		{"behind another router", pf("10.9.0.8"), "route 10.9.0.0/16 { next-hop 10.0.0.2; }", "", 0},
		{"a host route", pf("10.0.0.8"), "route 10.0.0.8/32 { next-hop 203.0.113.9; }", "", 0},
		{"a route to its neighbor", pf("10.0.0.8"), "route 10.0.0.9/32 { next-hop 203.0.113.9; }", "", 1},
		{"a route for the connected subnet", pf("10.0.0.8"), "route 10.0.0.0/24 { next-hop 203.0.113.9; }", "", 1},
		{"a wider route", pf("10.0.0.8"), "route 10.0.0.0/8 { next-hop 203.0.113.9; }", "", 1},
		{"the router itself", pf("10.0.0.1"), "", "", 0},
		{"1:1", "static-nat server { internal 10.0.0.8; external 203.0.113.7; }", "", "", 0},
		{"the same subnet twice", pf("10.0.0.8"), "", "interfaces { x { driver afpacket; table blue; address 10.0.0.1/24; egress-acl lan-out; } } routing { table blue { } }", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FilterWarnings(warnConfig(t, "lan-out", est, tc.nat, tc.routes, tc.more)); len(got) != tc.want {
				t.Fatalf("%d warnings, want %d: %q", len(got), tc.want, got)
			}
		})
	}
}

// A backend is named by the service and by its own address. One that takes no
// new connections, and a service that leaves the address alone, are not.
func TestLoadBalancerBackendWithoutAnOutputPermit(t *testing.T) {
	const cfg = `
interfaces {
    wan { driver afpacket; address 203.0.113.1/24; }
    p1  { driver afpacket; bridge-domain servers; }
    irb { unit 10 { address 10.0.0.1/24; egress-acl srv-out; } }
}
bridge-domains { servers { l3-interface irb.10; } }
loadbalancer {
    vip web { address 203.0.113.7; protocol tcp; port 80; mode dnat; backend 10.0.0.11; backend 10.0.0.12; backend 10.0.0.13; backend 10.0.0.14 weight 0; }
    vip dns { address 203.0.113.8; protocol udp; port 53; mode dsr-l2; backend 10.0.0.11; }
}
acl { filter srv-out {
    term est { state established; action permit; }
    term one { state new; protocol tcp; destination 10.0.0.12/32; destination-port 80; action permit; }
    default-action deny;
} }`
	c, err := Parse("t", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	got := FilterWarnings(c)
	want := []string{}
	for _, be := range []string{"10.0.0.11:80", "10.0.0.13:80"} {
		want = append(want, "vip web translates TCP 203.0.113.7:80 to "+be+"; egress-acl srv-out on irb unit 10 has no permit "+
			"for new TCP connections to "+be+": add a term with `state new` that matches the internal address and port")
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%q\nwant %q", got, want)
	}
}

func TestNextTableBesideStatefulFilters(t *testing.T) {
	const text = "stateful filters track connections separately in each routing table; traffic forwarded through " +
		"next-table may return in another table and be classified as new: the interface where the answers arrive " +
		"then needs a permit for them with `state new`; translated connections are not affected"
	for _, tc := range []struct {
		name, blue, main, red, routes string
		want                          []string
	}{
		{"no filters", "", "", "", "route 0.0.0.0/0 { next-table main; }", nil},
		{"stateless filters", "ingress-acl plain;", "", "", "route 0.0.0.0/0 { next-table main; }", nil},
		{"in the table it leaves", "ingress-acl st;", "", "", "route 0.0.0.0/0 { next-table main; }", []string{"table blue, next-table main: " + text}},
		{"in the table it enters", "", "egress-acl st;", "", "route 0.0.0.0/0 { next-table main; }", []string{"table blue, next-table main: " + text}},
		{"in a table it does not join", "", "", "ingress-acl st;", "route 0.0.0.0/0 { next-table main; }", nil},
		{"two routes to one table", "ingress-acl st;", "", "", "route 0.0.0.0/0 { next-table main; } route 192.0.2.0/24 { next-table main; }", []string{"table blue, next-table main: " + text}},
		{"no next-table", "ingress-acl st;", "", "", "route 0.0.0.0/0 { next-hop 10.1.0.2; }", nil},
		{"deactivated", "ingress-acl st;", "", "", "inactive: route 0.0.0.0/0 { next-table main; }", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", `
interfaces {
    a { driver afpacket; table blue; address 10.1.0.1/24; `+tc.blue+` }
    b { driver afpacket; address 10.2.0.1/24; `+tc.main+` }
    c { driver afpacket; table red; address 10.3.0.1/24; `+tc.red+` }
}
routing { table main { } table red { } table blue { `+tc.routes+` } }
acl {
    filter st { term e { state established; action permit; } }
    filter plain { term p { protocol udp; action permit; } }
}`)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(c); err != nil {
				t.Fatal(err)
			}
			if got := FilterWarnings(c); !slices.Equal(got, tc.want) {
				t.Fatalf("%q\nwant %q", got, tc.want)
			}
		})
	}
}

// Two addresses of one interface are one way out, and the more specific of its
// subnets is the one to compare with the routes.
func TestPortForwardIntoSecondaryAddresses(t *testing.T) {
	const est = "filter lan-out { term est { state established; action permit; } default-action deny; }"
	for _, tc := range []struct {
		name, lan, routes, more string
		want                    int
	}{
		{"one subnet twice", "address 10.0.0.1/24; address 10.0.0.2/24;", "", "", 1},
		{"a subnet of the other", "address 10.0.0.1/16; address 10.0.0.2/24;", "", "", 1},
		{"a subnet of the other, listed first", "address 10.0.0.2/24; address 10.0.0.1/16;", "", "", 1},
		{"a route between the two", "address 10.0.0.1/16; address 10.0.0.2/24;", "route 10.0.0.0/20 { next-hop 203.0.113.9; }", "", 1},
		{"a route inside both", "address 10.0.0.1/16; address 10.0.0.2/24;", "route 10.0.0.8/29 { next-hop 203.0.113.9; }", "", 0},
		{"a deactivated route inside both", "address 10.0.0.1/16; address 10.0.0.2/24;", "inactive: route 10.0.0.8/29 { next-hop 203.0.113.9; }", "", 1},
		{"another interface as well", "address 10.0.0.1/24; address 10.0.0.2/24;", "",
			"interfaces { x { driver afpacket; table blue; address 10.0.0.3/16; egress-acl lan-out; } } routing { table blue { } }", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", `
interfaces {
    wan { driver afpacket; address 203.0.113.1/24; nat outside; }
    lan { driver afpacket; `+tc.lan+` nat inside; egress-acl lan-out; }
}
nat { port-forward web { protocol tcp; external 203.0.113.7 port 8443; internal 10.0.0.8 port 443; } }
routing { table main { `+tc.routes+` } }
acl { `+est+` }
`+tc.more)
			if err != nil {
				t.Fatal(err)
			}
			got := FilterWarnings(c)
			if len(got) != tc.want || tc.want == 1 && got[0] != fmt.Sprintf(webRefused, "lan-out") {
				t.Fatalf("want %d warnings: %q", tc.want, got)
			}
		})
	}
}

// bigConfig has a thousand port forwards, fifty thousand discard routes, and
// ifs interfaces besides the inside and the outside.
func bigConfig(filter string, ifs int) *Config {
	c := &Config{Interfaces: map[string]*Interface{
		"wan": {Addrs: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/24")}},
		"lan": {Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/16")}},
	}}
	if filter != "" {
		c.Interfaces["lan"].EgressACL = []string{filter}
	}
	c.ACL = map[string]*ACLFilter{
		"est":  {Terms: []*ACLTerm{{ACLMatch: ACLMatch{State: []string{"established"}}, Action: "permit"}}, DefaultAction: "deny"},
		"open": {Terms: []*ACLTerm{{ACLMatch: ACLMatch{State: []string{"established", "new"}}, Action: "permit"}}, DefaultAction: "deny"},
	}
	for i := 0; i < ifs; i++ {
		c.Interfaces[fmt.Sprintf("p%d", i)] = &Interface{Addrs: []netip.Prefix{
			netip.PrefixFrom(netip.AddrFrom4([4]byte{172, byte(16 + i>>8), byte(i), 1}), 24)}}
	}
	c.NAT.PortForward = map[string]*PortForward{}
	for i := 0; i < 1000; i++ {
		c.NAT.PortForward[fmt.Sprintf("f%d", i)] = &PortForward{Protocol: "tcp",
			External: netip.MustParseAddr("203.0.113.7"), ExtPort: uint16(10000 + i),
			Internal: netip.AddrFrom4([4]byte{10, 0, byte(1 + i>>8), byte(i)}), IntPort: 443}
	}
	routes := map[netip.Prefix]Route{}
	for i := 0; i < 50_000; i++ {
		routes[netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(i >> 16), byte(i >> 8), byte(i)}), 32)] = Route{Discard: true}
	}
	c.Routing.Tables = map[string]*RouteTable{"main": {Routes: routes}}
	return c
}

// What a commit does twice, with the engine locked.
func BenchmarkFilterWarnings(b *testing.B) {
	for _, tc := range []struct {
		name, filter string
		ifs, want    int
	}{
		{"no-output-filter", "", 0, 0},
		{"output-filter", "open", 0, 0},
		{"output-filter-refuses-all", "est", 0, 1000},
		{"output-filter-4000-interfaces", "open", 4000, 0},
		{"100000-terms", "long", 0, 11}, // ten walks to the end, and the limit
		{"large-stateless-filter-on-4000-interfaces", "", 4000, 0},
		{"next-table-routes", "open", 0, 1},
		{"next-table-routes-4000-interfaces", "open", 4000, 1},
	} {
		b.Run(tc.name, func(b *testing.B) {
			c := bigConfig(tc.filter, tc.ifs)
			if tc.filter == "long" {
				c.ACL["long"] = &ACLFilter{Terms: otherTerms(100_000), DefaultAction: "deny"}
			}
			if strings.HasPrefix(tc.name, "large") {
				c.ACL["large"] = &ACLFilter{Terms: otherTerms(10_000), DefaultAction: "permit"}
				for _, ifc := range c.Interfaces {
					ifc.IngressACL = []string{"large"}
				}
			}
			if strings.HasPrefix(tc.name, "next-table") {
				routes := c.Routing.Tables["main"].Routes
				for p := range routes {
					routes[p] = Route{NextTable: "blue"}
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				if n := len(FilterWarnings(c)); n != tc.want {
					b.Fatalf("%d warnings, want %d", n, tc.want)
				}
			}
		})
	}
}

// The cost must not be the services times the routes: that is 50 million steps
// here, and what is allowed is a small part of the time they take.
func TestFilterWarningsDoNotWalkTheRoutesForEachService(t *testing.T) {
	c := bigConfig("open", 0)
	walk := func() (n int) {
		for _, r := range c.Routing.Tables["main"].Routes {
			if r.Discard {
				n++
			}
		}
		return n
	}
	fastest := func(f func()) time.Duration {
		best := time.Hour
		for i := 0; i < 5; i++ {
			start := time.Now()
			f()
			best = min(best, time.Since(start))
		}
		return best
	}
	once := fastest(func() {
		if walk() != 50_000 {
			t.Fatal("setup: the routes")
		}
	})
	if took := fastest(func() { FilterWarnings(c) }); took > 100*once {
		t.Fatalf("1000 services took %v, and one walk of the routes takes %v", took, once)
	}
}

// otherTerms is n terms that ask for no state and match no TCP.
func otherTerms(n int) []*ACLTerm {
	out := make([]*ACLTerm, n)
	for i := range out {
		out[i] = &ACLTerm{ACLMatch: ACLMatch{Protocol: "udp", DstPort: &PortRange{Lo: 53, Hi: 53}}, Action: "permit"}
	}
	return out
}

// The walks of all services share one number of terms to look at. A walk that
// is cut short decides nothing.
func TestFilterWarningsTermLimit(t *testing.T) {
	const (
		forwards = `port-forward a { protocol tcp; external 203.0.113.7 port 1; internal 10.0.0.1 port 80; }
    port-forward b { protocol tcp; external 203.0.113.7 port 2; internal 10.1.0.2 port 80; }
    port-forward c { protocol tcp; external 203.0.113.7 port 3; internal 10.0.0.3 port 80; }`
		// Three terms to a permit, and two, in a chain of two filters, to a deny.
		filters = `
    filter late { term u { protocol udp; action permit; } term i { protocol icmp; action permit; } term p { action permit; } default-action deny; }
    filter none { term u { protocol udp; action permit; } }
    filter more { term i { protocol icmp; action permit; } default-action deny; }`
	)
	limit := func(n int) string {
		return fmt.Sprintf("output-filter analysis reached its limit of %d term checks: some port forwards or DNAT backends were not checked", n)
	}
	refused := func(service string) string { return service + " translates" }
	const nextTable = "table main, next-table blue: "
	for _, tc := range []struct {
		name       string
		lan, dmz   string // the output filters towards 10.0.0.0/24 and 10.1.0.0/24
		terms      int
		want       []string // how the lines begin
		withVIP    bool
		withRoutes bool
	}{
		{"just before the permit", "late", "late", 2, []string{limit(2)}, false, false},
		{"on the permit, and before the next", "late", "late", 3, []string{limit(3)}, false, false},
		{"exactly enough for all", "late", "late", 9, nil, false, false},
		{"one short", "late", "late", 8, []string{limit(8)}, false, false},
		{"a deny on the last term, and before the next", "[ none more ]", "late", 2, []string{refused("port-forward a"), limit(2)}, false, false},
		{"inside a chain", "[ none more ]", "late", 1, []string{limit(1)}, false, false},
		{"what is decided stays", "[ none more ]", "late", 6, []string{refused("port-forward a"), limit(6)}, false, false},
		{"exactly enough for two chains", "[ none more ]", "late", 7, []string{refused("port-forward a"), refused("port-forward c")}, false, false},
		{"no filter on the way takes none", "", "[ none more ]", 2, []string{refused("port-forward b")}, false, false},
		{"none at all", "late", "late", 0, []string{limit(0)}, false, false},
		{"the backends share it", "late", "late", 11, []string{limit(11)}, true, false},
		{"and have enough", "late", "[ none more ]", 12, []string{refused("port-forward b"), refused("vip v"), refused("vip v")}, true, false},
		{"a backend that is decided stays", "late", "[ none more ]", 11, []string{refused("port-forward b"), refused("vip v"), limit(11)}, true, false},
		{"next-table regardless", "late", "[ none more ]", 1, []string{limit(1), nextTable}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			acl := func(chain string) string {
				if chain == "" {
					return ""
				}
				return "egress-acl " + chain + ";"
			}
			more, route := "", ""
			if tc.withVIP {
				more = `loadbalancer { vip v { address 203.0.113.8; protocol tcp; port 80; mode dnat; backend 10.1.0.5; backend 10.1.0.6; } }`
			}
			if tc.withRoutes {
				route = "route 192.0.2.0/24 { next-table blue; }"
				more += "\ninterfaces { x { driver afpacket; table blue; address 10.9.0.1/24; ingress-acl st; } }"
			}
			c, err := Parse("t", `
interfaces {
    wan { driver afpacket; address 203.0.113.1/24; nat outside; }
    lan { driver afpacket; address 10.0.0.254/24; nat inside; `+acl(tc.lan)+` }
    dmz { driver afpacket; address 10.1.0.254/24; nat inside; `+acl(tc.dmz)+` }
}
nat { `+forwards+` }
routing { table main { `+route+` } table blue { } }
acl { `+filters+`
    filter st { term e { state established; action permit; } }
}
`+more)
			if err != nil {
				t.Fatal(err)
			}
			got := filterWarnings(c, tc.terms)
			ok := len(got) == len(tc.want)
			for i := 0; ok && i < len(got); i++ {
				ok = strings.HasPrefix(got[i], tc.want[i])
			}
			if !ok {
				t.Fatalf("%q\nwant %q", got, tc.want)
			}
			for i := 0; i < 20; i++ {
				if again := filterWarnings(c, tc.terms); !slices.Equal(again, got) {
					t.Fatalf("another answer the next time: %q\nfirst %q", again, got)
				}
			}
		})
	}
}

// The number that holds for a real configuration, and the exact line.
func TestFilterWarningsTermLimitIsAMillion(t *testing.T) {
	c := bigConfig("long", 0) // a thousand forwards
	const line = "output-filter analysis reached its limit of 1000000 term checks: some port forwards or DNAT backends were not checked"
	for terms, want := range map[int]int{1000: 0, 1001: 1} {
		c.ACL["long"] = &ACLFilter{Terms: otherTerms(terms), DefaultAction: "permit"}
		got := FilterWarnings(c)
		if len(got) != want || want == 1 && got[0] != line {
			t.Fatalf("%d terms: %q", terms, got)
		}
	}
}

// A filter that many interfaces share is read once.
func TestSharedFilterIsReadOnce(t *testing.T) {
	c := bigConfig("", 4000)
	c.ACL["large"] = &ACLFilter{Terms: otherTerms(10_000), DefaultAction: "permit"}
	fastest := func() time.Duration {
		best := time.Hour
		for i := 0; i < 3; i++ {
			start := time.Now()
			FilterWarnings(c)
			best = min(best, time.Since(start))
		}
		return best
	}
	c.Interfaces["lan"].IngressACL = []string{"large"}
	one := fastest()
	for _, ifc := range c.Interfaces {
		ifc.IngressACL = []string{"large"}
	}
	if all := fastest(); all > 10*one+10*time.Millisecond {
		t.Fatalf("on 4002 interfaces %v, on one %v", all, one)
	}
}
