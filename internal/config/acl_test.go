package config

import (
	"strings"
	"testing"
)

const aclSample = `
interfaces {
    wan0 { driver afpacket; address 203.0.113.1/30; ingress-acl [ wan-in ]; }
    lan0 { driver afpacket; address 10.0.0.1/24; egress-acl [ wan-in mgmt ]; }
}
routing { table main { } }
acl {
    filter mgmt {
        default-action permit;
        term ssh { source 198.51.100.0/24; protocol tcp; destination-port 22; action permit; }
    }
    filter wan-in {
        default-action deny;
        term web { destination 203.0.113.0/24; protocol tcp; destination-port 443; action permit; }
        term range { protocol udp; source-port 1000-2000; action deny; }
    }
}
`

func TestACLParseValidateRoundTrip(t *testing.T) {
	cfg, err := Parse("t", aclSample)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interfaces["wan0"].IngressACL[0] != "wan-in" {
		t.Fatalf("ingress attach not parsed: %+v", cfg.Interfaces["wan0"].IngressACL)
	}
	if got := cfg.Interfaces["lan0"].EgressACL; len(got) != 2 || got[1] != "mgmt" {
		t.Fatalf("egress attach list wrong: %+v", got)
	}
	f := cfg.ACL["wan-in"]
	if f == nil || f.DefaultAction != "deny" || len(f.Terms) != 2 {
		t.Fatalf("filter wan-in: %+v", f)
	}
	web := f.Terms[0]
	if web.Name != "web" || web.Protocol != "tcp" || web.DstPort == nil || web.DstPort.Lo != 443 || web.Action != "permit" {
		t.Fatalf("term web: %+v", web)
	}
	if f.Terms[1].SrcPort == nil || f.Terms[1].SrcPort.Lo != 1000 || f.Terms[1].SrcPort.Hi != 2000 {
		t.Fatalf("term range port: %+v", f.Terms[1].SrcPort)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	// canonical round-trip stable
	text := Print(cfg)
	for _, want := range []string{
		"ingress-acl [ wan-in ];", "egress-acl [ wan-in mgmt ];",
		"filter wan-in {", "default-action deny;",
		"term web {", "destination-port 443;", "source-port 1000-2000;",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("canonical text missing %q:\n%s", want, text)
		}
	}
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if Print(cfg2) != text {
		t.Fatalf("round trip not stable:\n--- first ---\n%s\n--- second ---\n%s", text, Print(cfg2))
	}
}

// TestACLDDoSFieldsConfig: the DDoS match fields (tcp-flags, packet-length,
// fragment, icmp-type/code) parse, validate, and survive a print/parse round trip.
func TestACLDDoSFieldsConfig(t *testing.T) {
	src := `interfaces {
    wan0 { driver afpacket; address 203.0.113.1/24; ingress-acl [ scrub ]; }
}
routing { table main { } }
acl {
    filter scrub {
        default-action permit;
        term syn-flood { protocol tcp; tcp-flags syn,!ack; action deny; }
        term small { packet-length 0-64; action deny; }
        term frags { fragment yes; action deny; }
        term ping { protocol icmp; icmp-type 8; icmp-code 0; action deny; }
    }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	terms := cfg.ACL["scrub"].Terms
	if terms[0].TCPFlags != "syn,!ack" {
		t.Fatalf("tcp-flags not parsed: %q", terms[0].TCPFlags)
	}
	if terms[1].PacketLength == nil || terms[1].PacketLength.Hi != 64 {
		t.Fatalf("packet-length not parsed: %+v", terms[1].PacketLength)
	}
	if terms[2].Fragment != "yes" {
		t.Fatalf("fragment not parsed: %q", terms[2].Fragment)
	}
	if terms[3].ICMPType == nil || *terms[3].ICMPType != 8 || terms[3].ICMPCode == nil || *terms[3].ICMPCode != 0 {
		t.Fatalf("icmp-type/code not parsed: %+v", terms[3])
	}
	text := Print(cfg)
	for _, want := range []string{"tcp-flags syn,!ack;", "packet-length 0-64;", "fragment yes;", "icmp-type 8;", "icmp-code 0;"} {
		if !strings.Contains(text, want) {
			t.Fatalf("canonical text missing %q:\n%s", want, text)
		}
	}
	cfg2, err := Parse("canon", text)
	if err != nil || Print(cfg2) != text {
		t.Fatalf("round trip not stable:\n%s", text)
	}

	// validation catches: tcp-flags without tcp, icmp-type without icmp, bad flag.
	for cfgSrc, want := range map[string]string{
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
		 routing { table main { } }
		 acl { filter f { term t { protocol udp; tcp-flags syn; action deny; } } }`: "tcp-flags requires protocol tcp",
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
		 routing { table main { } }
		 acl { filter f { term t { protocol tcp; icmp-type 3; action deny; } } }`: "icmp-type/code requires protocol icmp",
	} {
		cfg, err := Parse("t", cfgSrc)
		if err != nil { // some are caught at parse time
			if !strings.Contains(err.Error(), want) {
				t.Errorf("parse error %q missing %q", err, want)
			}
			continue
		}
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("expected %q, got %v", want, err)
		}
	}
	// a bad flag name is rejected at parse time.
	if _, err := Parse("t", `interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
		routing { table main { } }
		acl { filter f { term t { protocol tcp; tcp-flags bogus; action deny; } } }`); err == nil {
		t.Fatal("bad TCP flag not rejected")
	}
}

// TestPolicerConfig: `action rate-limit` in both forms — inline (bps and pps) and a
// named policer reference — parses, validates, resolves values, round-trips, and bad
// refs fail.
func TestPolicerConfig(t *testing.T) {
	src := `interfaces {
    wan0 { driver afpacket; address 203.0.113.1/24; ingress-acl [ scrub ]; }
}
routing { table main { } }
acl {
    filter scrub {
        default-action permit;
        term dns   { protocol udp; destination-port 53; action rate-limit dns-caps; }
        term web   { protocol tcp; destination-port 443; action rate-limit 50m; }
        term syn   { protocol tcp; tcp-flags syn,!ack; action rate-limit 100k pps; }
    }
}
policers {
    dns-caps { rate-limit 200m; rate-limit 1000 pps; burst 64k; }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	terms := cfg.ACL["scrub"].Terms
	if terms[0].Action != "rate-limit" || terms[0].Policer != "dns-caps" {
		t.Fatalf("named rate-limit not parsed: %+v", terms[0])
	}
	if terms[1].Action != "rate-limit" || terms[1].Rate != 50_000_000 || terms[1].RatePPS {
		t.Fatalf("inline bps rate-limit not parsed: %+v", terms[1])
	}
	if terms[2].Action != "rate-limit" || terms[2].Rate != 100_000 || !terms[2].RatePPS {
		t.Fatalf("inline pps rate-limit not parsed: %+v", terms[2])
	}
	p := cfg.Policers["dns-caps"] // multi-cap: 200m bps + 1000 pps
	if p == nil || len(p.Limits) != 2 || p.Limits[0].Rate != 200_000_000 || p.Limits[0].PPS ||
		p.Limits[1].Rate != 1000 || !p.Limits[1].PPS || p.Burst != 64_000 {
		t.Fatalf("multi-cap policer not parsed: %+v", p)
	}
	text := Print(cfg)
	for _, want := range []string{
		"action rate-limit dns-caps;", "action rate-limit 50m;", "action rate-limit 100k pps;",
		"policers {", "dns-caps { rate-limit 200m; rate-limit 1k pps; burst 64k; }"} {
		if !strings.Contains(text, want) {
			t.Fatalf("canonical text missing %q:\n%s", want, text)
		}
	}
	cfg2, err := Parse("canon", text)
	if err != nil || Print(cfg2) != text {
		t.Fatalf("round trip not stable:\n%s", text)
	}

	// action rate-limit referencing an unknown policer is rejected.
	bad := strings.Replace(src, "rate-limit dns-caps", "rate-limit nope", 1)
	cfgB, _ := Parse("t", bad)
	if err := Validate(cfgB); err == nil || !strings.Contains(err.Error(), "unknown policer") {
		t.Fatalf("unknown policer ref not caught: %v", err)
	}
	// a policer with no rate-limit is rejected at parse time.
	if _, err := Parse("t", "policers { x { burst 1k; } }"); err == nil {
		t.Fatal("policer without rate-limit not rejected")
	}
}

func TestACLValidationCatches(t *testing.T) {
	cases := map[string]string{
		// attach references a filter that doesn't exist
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ nope ]; } }
		 routing { table main { } }`: `references unknown filter "nope"`,
		// filter with no terms and no default is useless
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ empty ]; } }
		 routing { table main { } }
		 acl { filter empty { } }`: "needs at least one term or a default-action",
		// ports require tcp/udp
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
		 routing { table main { } }
		 acl { filter f { term t { protocol icmp; destination-port 22; action deny; } } }`: "requires protocol tcp or udp",
		// bad protocol
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
		 routing { table main { } }
		 acl { filter f { term t { protocol frobnicate; action deny; } } }`: "bad protocol",
		// acl on a bridge member
		`interfaces { a { driver afpacket; bridge-domain lan; ingress-acl [ f ]; } }
		 routing { table main { } }
		 bridge-domains { lan { } }
		 acl { filter f { default-action deny; } }`: "requires a routed",
		// term family contradicts its address family
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
		 routing { table main { } }
		 acl { filter f { term t { family inet6; source 10.0.0.0/8; action deny; } } }`: "not in family inet6",
		// filter-level family inherited by a term contradicts its address
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
		 routing { table main { } }
		 acl { filter f { family inet; term t { source 2001:db8::/32; action deny; } } }`: "not in family inet",
		// bridge family is reserved but not yet implemented
		`interfaces { a { driver afpacket; address 10.0.0.1/24; ingress-acl [ f ]; } }
		 routing { table main { } }
		 acl { filter f { term t { family bridge; action deny; } } }`: "not yet implemented",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse (%q): %v", want, err)
		}
		err = Validate(cfg)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got: %v", want, err)
		}
	}
}

func TestACLDiffRestartVsLive(t *testing.T) {
	base, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	withACL, _ := Parse("t", aclSample)

	// The first filter of a direction and the last are live: the filter nodes
	// are always in the graph, and the runner switches them onto their arcs
	// with the program. (It used to reopen every port, which on a 10GBASE-T
	// NIC is 8 s of dark link and an OSPF adjacency lost.)
	cs := Diff(base.Effective(), withACL.Effective())
	nc := findKind(cs, KindACL)
	if nc == nil || nc.PortRestart {
		t.Fatalf("the first filter should be live: %+v", nc)
	}
	cs = Diff(withACL.Effective(), base.Effective())
	nc = findKind(cs, KindACL)
	if nc == nil || nc.PortRestart {
		t.Fatalf("removing the last filter should be live: %+v", nc)
	}

	// editing a term while ACL is already on (same directions active) → live
	edited := withACL.Clone()
	edited.ACL["wan-in"].Terms[0].DstPort = &PortRange{Lo: 8443, Hi: 8443}
	cs = Diff(withACL.Effective(), edited.Effective())
	nc = findKind(cs, KindACL)
	if nc == nil || nc.PortRestart {
		t.Fatalf("term edit while ACL on should be live: %+v", nc)
	}

	// adding an ingress attach to an interface that had none, when ingress was
	// already active elsewhere → still live (direction already present)
	edited2 := withACL.Clone()
	edited2.Interfaces["lan0"].IngressACL = []string{"mgmt"}
	cs = Diff(withACL.Effective(), edited2.Effective())
	nc = findKind(cs, KindACL)
	if nc == nil || nc.PortRestart {
		t.Fatalf("adding ingress attach while ingress already active should be live: %+v", nc)
	}
}

// TestACLFamily: filter-level default family + per-term override parse, print
// stably, survive validation, and are settable via set-path.
func TestACLFamily(t *testing.T) {
	src := `interfaces { a { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; ingress-acl [ f ]; } }
routing { table main { } }
acl {
    filter f {
        family inet6;
        default-action permit;
        term drop-ssh { protocol tcp; destination-port 22; action reject; }
        term both-4242 { family any; protocol udp; destination-port 4242; action deny; }
    }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	f := cfg.ACL["f"]
	if f.Family != "inet6" {
		t.Fatalf("filter family = %q, want inet6", f.Family)
	}
	if f.Terms[1].Family != "any" {
		t.Fatalf("term both-4242 family = %q, want any", f.Terms[1].Family)
	}
	// canonical round-trip stable
	text := Print(cfg)
	if !strings.Contains(text, "family inet6;") || !strings.Contains(text, "family any;") {
		t.Fatalf("family not printed:\n%s", text)
	}
	cfg2, _ := Parse("canon", text)
	if Print(cfg2) != text {
		t.Fatalf("round trip not stable:\n%s\n---\n%s", text, Print(cfg2))
	}
	// alias normalization: ipv6 -> inet6
	if fam, ok := NormalizeACLFamily("ipv6"); !ok || fam != "inet6" {
		t.Fatalf("NormalizeACLFamily(ipv6) = %q,%v", fam, ok)
	}
	// set-path edit of a term family
	if err := ApplySet(cfg, "set acl filter f term drop-ssh family inet6"); err != nil {
		t.Fatalf("setpath term family: %v", err)
	}
	if cfg.ACL["f"].Terms[0].Family != "inet6" {
		t.Fatalf("term family not set via path")
	}
}

func findKind(cs []Change, k Kind) *Change {
	for i := range cs {
		if cs[i].Kind == k {
			return &cs[i]
		}
	}
	return nil
}

func TestACLSetPath(t *testing.T) {
	cfg, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	for _, line := range []string{
		"set acl filter block default-action deny",
		"set acl filter block term ssh protocol tcp",
		"set acl filter block term ssh destination-port 22",
		"set acl filter block term ssh action permit",
		"set acl filter block term web destination 10.0.0.0/24",
		"set acl filter block term web action deny",
		"set interfaces a ingress-acl block",
	} {
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	f := cfg.ACL["block"]
	if f == nil || f.DefaultAction != "deny" || len(f.Terms) != 2 {
		t.Fatalf("filter: %+v", f)
	}
	if f.Terms[0].Name != "ssh" || f.Terms[0].DstPort.Lo != 22 || f.Terms[0].Action != "permit" {
		t.Fatalf("term ssh: %+v", f.Terms[0])
	}
	if f.Terms[1].Name != "web" || f.Terms[1].Destination == nil {
		t.Fatalf("term web: %+v", f.Terms[1])
	}
	if got := cfg.Interfaces["a"].IngressACL; len(got) != 1 || got[0] != "block" {
		t.Fatalf("attach: %+v", got)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("built config invalid: %v", err)
	}
	// delete a term and the attachment
	if err := ApplySet(cfg, "delete acl filter block term web"); err != nil {
		t.Fatal(err)
	}
	if len(cfg.ACL["block"].Terms) != 1 {
		t.Fatal("term not deleted")
	}
	if err := ApplySet(cfg, "delete interfaces a ingress-acl block"); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Interfaces["a"].IngressACL) != 0 {
		t.Fatal("attachment not removed")
	}
}

// TestACLActions: the `count` non-terminal action and the `reject` disposition
// parse, validate, round-trip, and edit via set-path (docs/DESIGN-ACL-ACTIONS.md).
func TestACLActions(t *testing.T) {
	src := `
interfaces { eno2 { driver afxdp; address 10.0.0.1/24; ingress-acl [ edge ]; } }
routing { table main { } }
acl {
    filter edge {
        default-action permit;
        term web { destination 203.0.113.10/32; protocol tcp; destination-port 443; count web-hits; action permit; }
        term ssh { protocol tcp; destination-port 22; action reject; }
    }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	edge := cfg.ACL["edge"]
	if len(edge.Terms[0].Count) != 1 || edge.Terms[0].Count[0] != "web-hits" {
		t.Fatalf("count parsed wrong: %+v", edge.Terms[0].Count)
	}
	if edge.Terms[1].Action != "reject" {
		t.Fatalf("reject action: %q", edge.Terms[1].Action)
	}
	text := Print(cfg)
	if !strings.Contains(text, "count web-hits;") || !strings.Contains(text, "action reject;") {
		t.Fatalf("print missing count/reject:\n%s", text)
	}
	cfg2, err := Parse("c", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if Print(cfg2) != text {
		t.Fatal("print not idempotent")
	}
	if err := ApplySetLines(cfg, "set acl filter edge term ssh count ssh-drops"); err != nil {
		t.Fatal(err)
	}
	if len(cfg.ACL["edge"].Terms[1].Count) != 1 {
		t.Fatalf("set-path count failed: %+v", cfg.ACL["edge"].Terms[1])
	}
}

// TestACLv6Config: IPv6 prefixes and icmpv6 parse/validate/round-trip; a term
// mixing families is rejected.
func TestACLv6Config(t *testing.T) {
	src := `
interfaces { eno2 { driver afxdp; address 2001:db8::1/64; ingress-acl [ v6 ]; } }
routing { table main { } }
acl {
    filter v6 {
        default-action permit;
        term ssh { source 2001:db8:1::/64; protocol tcp; destination-port 22; action reject; }
        term no-icmp6 { protocol icmpv6; action deny; }
    }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("v6 ACL should validate: %v", err)
	}
	if s := cfg.ACL["v6"].Terms[0].Source; s == nil || s.Addr().Is4() {
		t.Fatalf("v6 source not parsed: %+v", s)
	}
	text := Print(cfg)
	cfg2, err := Parse("c", text)
	if err != nil || Print(cfg2) != text {
		t.Fatalf("v6 ACL does not round-trip: %v", err)
	}

	// a term mixing v4 source with v6 destination is rejected
	bad := `
interfaces { eno2 { driver afxdp; address 10.0.0.1/24; ingress-acl [ x ]; } }
routing { table main { } }
acl { filter x { term mix { source 10.0.0.0/8; destination 2001:db8::/64; action deny; } } }
`
	cfg3, err := Parse("t", bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg3); err == nil {
		t.Fatal("a term mixing v4 and v6 addresses should be rejected")
	}
}
