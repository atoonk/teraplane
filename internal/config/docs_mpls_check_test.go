package config

// The configs published on docs-site/configuration/mpls.mdx and
// docs-site/how-to/mpls-frr-ldp.mdx, verbatim. If a snippet on either page
// stops parsing or validating, these fail: the docs are part of the tested
// surface (the docs_wireguard_test.go / docs_tailscale_test.go convention).

import "testing"

// mplsDocBase supplies the interfaces the page's mpls/routing fragments assume
// (the fragments show only the feature block; the reader's full config has the
// interfaces). Next-hops on 10.0.1.2 / 10.0.2.2 resolve on these connected
// subnets. Documentation ranges for the access side, RFC 1918 /30s for the
// core links, matching the pages.
const mplsDocBase = `
interfaces {
    eno1 { driver afpacket; address 192.0.2.1/24; }
    eno2 { driver afpacket; address 10.0.1.1/30; }
    eno3 { driver afpacket; address 10.0.2.1/30; }
}
`

// --- configuration/mpls.mdx ---

// "Turn it on" — a complete P router (interfaces + mpls + routing).
const docsMplsTurnItOn = `
interfaces {
    eno1 { driver afpacket; address 192.0.2.1/24; }
    eno2 { driver afpacket; address 10.0.1.1/30;  }
    eno3 { driver afpacket; address 10.0.2.1/30;  }
}
mpls {
    interface eno2;
    interface eno3;

    label 16101 {
        swap 16102;
        next-hop 10.0.2.2;
    }
}
routing { table main { } }
`

// "Static label routes" — every label kind (fragment; needs mplsDocBase).
const docsMplsStaticLabels = `
mpls {
    interface eno2;
    interface eno3;

    label 16101 {
        swap 16102;
        next-hop 10.0.2.2;
    }
    label 16110 {
        swap [ 17000 16102 ];
        next-hop 10.0.2.2;
    }
    label 16120 {
        swap 3;
        next-hop 10.0.2.2;
    }
    label 16130 {
        swap 16102;
        next-hop 10.0.1.2 weight 1;
        next-hop 10.0.2.2 weight 2;
    }
    label 16140 {
        pop;
        ipv4;
    }
}
routing { table main { } }
`

// "Disposition into a VRF" (fragment; needs mplsDocBase).
const docsMplsVRF = `
routing { table cust-a { } }
mpls {
    interface eno2;

    label 16200 {
        pop;
        ipv4;
        table cust-a;
    }
}
`

// "Labelled routes" — imposition on an IP route (complete config).
const docsMplsLabelledRoute = `
interfaces {
    eno2 { driver afpacket; address 10.0.1.1/30; }
    eno3 { driver afpacket; address 10.0.2.1/30; }
}
mpls { interface eno2; interface eno3; }
routing {
    table main {
        route 203.0.113.0/24 {
            next-hop 10.0.1.2 labels [ 16101 ];
        }
    }
}
`

// "Labelled routes" ECMP variant (complete config).
const docsMplsLabelledECMP = `
interfaces {
    eno2 { driver afpacket; address 10.0.1.1/30; }
    eno3 { driver afpacket; address 10.0.2.1/30; }
}
mpls { interface eno2; interface eno3; }
routing {
    table main {
        route 203.0.113.0/24 {
            next-hop 10.0.1.2 labels [ 16101 ];
            next-hop 10.0.2.2 weight 2 labels [ 16102 24001 ];
        }
    }
}
`

// "MTU: leave room for the labels" — core links raised for the label overhead.
const docsMplsMTU = `
interfaces {
    eno2 { driver afpacket; address 10.0.1.1/30; mtu 1504; }   # core: 1500 + one label
    eno3 { driver afpacket; address 10.0.2.1/30; mtu 1504; }
}
mpls { interface eno2; interface eno3; }
routing { table main { } }
`

// --- how-to/mpls-frr-ldp.mdx (the three router configs) ---

const docsMplsHowToPE1 = `
system { hostname pe1; }
interfaces {
    acc  { driver afpacket; address 192.0.2.1/24; linux-cp on; }
    core { driver afpacket; address 10.1.0.1/30;  linux-cp on; }
}
routing { table main { } }
mpls { interface core; }
`

const docsMplsHowToP = `
system { hostname p; }
interfaces {
    core1 { driver afpacket; address 10.1.0.2/30; linux-cp on; }
    core2 { driver afpacket; address 10.2.0.1/30; linux-cp on; }
}
routing { table main { } }
mpls { interface core1; interface core2; }
`

const docsMplsHowToPE2 = `
system { hostname pe2; }
interfaces {
    core { driver afpacket; address 10.2.0.2/30;   linux-cp on; }
    acc  { driver afpacket; address 203.0.113.1/24; linux-cp on; }
}
routing { table main { } }
mpls { interface core; }
`

func TestDocsMplsConfigsAreValid(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"config: turn it on", docsMplsTurnItOn},
		{"config: static label routes", mplsDocBase + docsMplsStaticLabels},
		{"config: disposition into a VRF", mplsDocBase + docsMplsVRF},
		{"config: labelled route", docsMplsLabelledRoute},
		{"config: labelled route ECMP", docsMplsLabelledECMP},
		{"config: core MTU for label overhead", docsMplsMTU},
		{"how-to: PE1", docsMplsHowToPE1},
		{"how-to: P", docsMplsHowToP},
		{"how-to: PE2", docsMplsHowToPE2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse("docs.conf", tc.text)
			if err != nil {
				t.Fatalf("published snippet does not parse: %v\n%s", err, tc.text)
			}
			if err := Validate(cfg.Effective()); err != nil {
				t.Fatalf("published snippet does not validate: %v\n%s", err, tc.text)
			}
		})
	}
}
