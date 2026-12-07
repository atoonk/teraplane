package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every configuration snippet published on the Intent-Based Forwarding pages,
// verbatim, with only the surrounding context a standalone config needs. A doc
// example that does not parse is worse than no example. If a page is edited,
// edit the case here with it.
//
// Pages: docs-site/configuration/intent-based-forwarding.mdx
//        docs-site/how-to/multi-isp-forwarding.mdx

// ibfDocBase supplies the interfaces and table the fragments assume, minus the
// interface each fragment defines for itself.
const ibfDocBase = `
system { geoip { country-database /var/lib/teraplane/dbip-country.mmdb;
                 asn-database /var/lib/teraplane/dbip-asn.mmdb; } }
interfaces {
    wan0 { driver afxdp; address 192.0.2.2/30; }
    wan1 { driver afxdp; address 198.51.100.2/30; }
    wan2 { driver afxdp; address 203.0.113.2/30; }
    wg0  { driver wireguard; address 10.9.0.1/30;
           wireguard { private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=";
                       listen-address 192.0.2.2; listen-port 51820; } }
}
routing { table main { } }
`

// The page's "shortest config that works".
const docsIBFShortest = `
forwarding {
    group upstreams {
        member isp-a { next-hop 192.0.2.1; }
        member isp-b { next-hop 198.51.100.1; }
    }
    policy lan-egress {
        term rest { forward upstreams; }
    }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy lan-egress; }
}
`

// Weights, a country term, an ASN term, and a `forward fib` exemption.
const docsIBFWeighted = `
forwarding {
    group upstreams {
        member isp-a { next-hop 192.0.2.1;    weight 3; }   # 50%
        member isp-b { next-hop 198.51.100.1; weight 2; }   # 33%
        member isp-c { next-hop 203.0.113.1;  weight 1; }   # 17%
    }
    group cheap    { member isp-c { next-hop 203.0.113.1; } }
    group nl-first { member isp-b { next-hop 198.51.100.1; } }

    policy lan-egress {
        term local   { destination 10.0.0.0/8;   forward fib;      }
        term nl      { destination-country nl;   forward nl-first; }
        term bulk    { destination-asn 64999;    forward cheap;    }
        term rest    {                           forward upstreams; }
    }
}
interfaces { lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy lan-egress; } }
`

// The full group reference block, including a tunnel member and a config drain.
const docsIBFGroupReference = `
forwarding {
    group upstreams {
        table main;
        degraded-weight 25;
        fallback fib;
        bgp-eligibility;
        member isp-a { next-hop 192.0.2.1; weight 3; }
        member vpn   { interface wg0; bgp-neighbor 192.0.2.1; }
        member isp-c { next-hop 203.0.113.1; drain; bgp-neighbor rs1; }
    }
    policy p { term rest { forward upstreams; } }
}
interfaces { lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy p; } }
routing {
    bgp {
        local-as 65000; router-id 192.0.2.2;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 192.0.2.1   { peer-as 64501; import all-in; }
        neighbor 203.0.113.1 { peer-as 64503; import all-in; }
        neighbor 198.51.100.9 { name rs1; peer-as 64999; local-address 192.0.2.2; import all-in; }
    }
}
`

// The eligibility section's binding example, both forms.
const docsIBFEligibilityBinding = `
routing {
    bgp {
        local-as 65000; router-id 198.51.100.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 198.51.100.2 { name transit-a; peer-as 64501; import all-in; }
        neighbor 198.51.100.9 { name rs1;       peer-as 64999; import all-in; }
    }
}
forwarding {
    group upstreams {
        bgp-eligibility;
        member isp-a { next-hop 198.51.100.2; weight 50; }
        member peer1 { next-hop 198.51.100.5; weight 50; bgp-neighbor rs1; }
    }
    policy p { term rest { forward upstreams; } }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy p; }
    ix0  { driver afxdp; address 198.51.100.1/24; }
}
routing { table main { } }
`

// The BGP page's BMP receiver, and a group that consumes it.
const docsIBFBMP = `
routing {
    table main { }
    bmp {
        listen "198.51.100.1:11019";
        allow 198.51.100.2/32;
        table main;
        settle 2000;
        expiry 300;
    }
}
forwarding {
    group upstreams {
        bgp-eligibility;
        member isp-a { next-hop 198.51.100.2; weight 50; }
        member isp-b { next-hop 198.51.100.3; weight 50; }
    }
    policy p { term rest { forward upstreams; } }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy p; }
    ix0  { driver afxdp; address 198.51.100.1/24; linux-cp on; }
}
`

// The how-to's step 8: the same group with the gate turned on.
const docsIBFHowToEligibility = `
forwarding {
    group all-isps {
        bgp-eligibility;
        member isp-a { next-hop 198.51.100.2; weight 3; }
        member isp-b { next-hop 192.0.2.2;    weight 2; }
        member isp-c { next-hop 203.0.113.2;  weight 1; }
    }
    policy lan-egress { term rest { forward all-isps; } }
}
interfaces {
    ibfl { driver afpacket; address 10.0.0.1/24; forwarding-policy lan-egress; }
    ibfa { driver afpacket; address 198.51.100.1/24; }
    ibfb { driver afpacket; address 192.0.2.1/24; }
    ibfc { driver afpacket; address 203.0.113.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 198.51.100.2 { peer-as 64501; import all-in; }
        neighbor 192.0.2.2    { peer-as 64502; import all-in; }
        neighbor 203.0.113.2  { peer-as 64503; import all-in; }
    }
}
`

// The how-to's router, as published (its interfaces are its own).
const docsIBFHowTo = `
system {
    hostname edge;
    flows { enable; }
    geoip { country-database /var/lib/teraplane/dbip-country.mmdb;
            asn-database     /var/lib/teraplane/dbip-asn.mmdb; }
}
interfaces {
    ibfl { driver afpacket; address 10.0.0.1/24; forwarding-policy lan-egress; }
    ibfa { driver afpacket; address 198.51.100.1/24; }
    ibfb { driver afpacket; address 192.0.2.1/24; }
    ibfc { driver afpacket; address 203.0.113.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 198.51.100.2 { peer-as 64501; import all-in; }
        neighbor 192.0.2.2    { peer-as 64502; import all-in; }
        neighbor 203.0.113.2  { peer-as 64503; import all-in; }
    }
}
forwarding {
    group all-isps {
        member isp-a { next-hop 198.51.100.2; weight 3; }
        member isp-b { next-hop 192.0.2.2;    weight 2; }
        member isp-c { next-hop 203.0.113.2;  weight 1; }
    }
    group nl-preferred { member isp-b { next-hop 192.0.2.2; } }
    group cheap        { member isp-c { next-hop 203.0.113.2; } }

    policy lan-egress {
        term nl      { destination-country nl; forward nl-preferred; }
        term bulk-as { destination-asn 64999;  forward cheap; }
        term rest    { forward all-isps; }
    }
}
`

// The how-to's config-drain variant of one member.
const docsIBFConfigDrain = `
forwarding {
    group all-isps {
        member isp-a { next-hop 198.51.100.2; weight 3; drain; }
        member isp-b { next-hop 192.0.2.2; weight 2; }
    }
    policy p { term rest { forward all-isps; } }
}
interfaces { lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy p; } }
`

func TestPublishedForwardingExamplesParse(t *testing.T) {
	cases := map[string]string{
		"shortest config":     docsIBFShortest + ibfDocBase,
		"weighted + terms":    docsIBFWeighted + ibfDocBase,
		"group reference":     docsIBFGroupReference + ibfDocBase,
		"config drain":        docsIBFConfigDrain + ibfDocBase,
		"how-to router":       docsIBFHowTo, // self-contained
		"eligibility binding": docsIBFEligibilityBinding,
		"bmp receiver":        docsIBFBMP,
		"how-to eligibility":  docsIBFHowToEligibility,
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse(name, text)
			if err != nil {
				t.Fatalf("published example does not parse: %v", err)
			}
			if err := Validate(cfg.Effective()); err != nil {
				t.Fatalf("published example does not validate: %v", err)
			}
			// And it must survive a round trip, so an operator who pastes it
			// and then edits it through the API gets their own file back.
			back, err := Parse(name, Print(cfg))
			if err != nil {
				t.Fatalf("printed form does not re-parse: %v", err)
			}
			if Print(back) != Print(cfg) {
				t.Fatal("published example does not round-trip")
			}
		})
	}
}

// The pages claim these are refused, with an explanation. If that ever stops
// being true the pages are wrong, not the code.
// The multipath knob the multi-ISP how-to and the BGP page describe.
func TestPublishedBGPMultipathParses(t *testing.T) {
	text := `routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        multipath;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 192.0.2.1 { peer-as 64501; import all-in; }
    }
}
interfaces { wan0 { driver afxdp; address 192.0.2.2/30; } }`
	cfg, err := Parse("t", text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !cfg.Routing.BGP.Multipath {
		t.Fatal("multipath did not bind")
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	back, err := Parse("t", Print(cfg))
	if err != nil || !back.Routing.BGP.Multipath {
		t.Fatalf("multipath did not round-trip: %v", err)
	}
}

func TestPublishedForwardingRefusals(t *testing.T) {
	base := ibfDocBase + `interfaces { lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy p; } }`
	for _, field := range []string{
		"state established;",
		"protocol tcp; tcp-flags syn;",
		"packet-length 0-100;",
		"fragment yes;",
		"protocol icmp; icmp-type 8;",
	} {
		text := `forwarding {
    group g { member a { next-hop 192.0.2.1; } }
    policy p { term t { ` + field + ` forward g; } }
}` + base
		cfg, err := Parse("t", text)
		if err != nil {
			continue // refused even earlier, which is also a refusal
		}
		if err := Validate(cfg.Effective()); err == nil {
			t.Errorf("%q should be refused in a forwarding policy, as the page says", field)
		}
	}
}

// --- application steering ------------------------------------------------------

// The motivating example, as published on both the configuration page and the
// how-to. It is the shortest config in the docs that exercises classification,
// so if it stops parsing, the entry point to the whole feature is broken.
const docsIBFApplication = `
system { flows { enable; } dpi { enable; } }
forwarding {
    group cheap-transit { member isp-c { next-hop 203.0.113.2; } }
    group primary       { member isp-p { next-hop 198.51.100.2; } }

    policy lan-egress {
        term netflix { application netflix; forward cheap-transit; }
        term rest    {                      forward primary; }
    }
}
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; forwarding-policy lan-egress; }
    pri0 { driver afxdp; address 198.51.100.1/24; }
    chp0 { driver afxdp; address 203.0.113.1/24; }
}
routing { table main { } }
`

func TestPublishedApplicationSteeringParses(t *testing.T) {
	orig := ClassifierAvailable
	ClassifierAvailable = func() bool { return true }
	defer func() { ClassifierAvailable = orig }()

	cfg, err := Parse("t", docsIBFApplication)
	if err != nil {
		t.Fatalf("the published application example does not parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("the published application example does not validate: %v", err)
	}
	back, err := Parse("t2", Print(cfg))
	if err != nil || Print(back) != Print(cfg) {
		t.Fatalf("the published application example does not round-trip: %v", err)
	}
}

// TestPublishedApplicationCaveatsSurvive pins the two caveats that cannot be
// enforced in code from quietly disappearing from the pages.
//
// The NAT one IS enforced (a commit error), and has its own test. This one is
// about the assumption underneath it: moving an established flow between routed
// egresses is only safe if its source address is legitimately usable on either,
// and Teraplane cannot see an upstream's source-validation policy to check.
// Since no test can enforce the behaviour, a test enforces that we keep SAYING
// it — which is the only protection a documented-only caveat ever has, and this
// repo has already shipped one guarantee that lived in a design doc and nowhere
// else (the NAT warning, absent from v1 until it was looked for).
func TestPublishedApplicationCaveatsSurvive(t *testing.T) {
	root := docsTree(t, "docs-site")
	pages := []string{
		"how-to/application-steering.mdx",
		"configuration/intent-based-forwarding.mdx",
	}
	for _, page := range pages {
		b, err := os.ReadFile(filepath.Join(root, page))
		if err != nil {
			t.Fatalf("read %s: %v", page, err)
		}
		text := strings.ToLower(string(b))
		for _, want := range []string{
			"source validation", // the uRPF / BCP 38 assumption
			"nat outside",       // the guard that IS enforced
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s no longer mentions %q: an application-steering caveat that "+
					"cannot be enforced in code has to stay written down", page, want)
			}
		}
	}
}
