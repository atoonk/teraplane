package config

import (
	"strings"
	"testing"
)

// The configurations published on the Tailscale gateway how-to page:
// https://teraplane.mintlify.site/how-to/tailscale-gateway
//
// Copied verbatim from the page. If a doc snippet stops parsing or validating,
// that is a documentation bug and this test is how we find out, rather than a
// reader finding out. Keep these in sync with the page when it changes.

const docsSubnetRouterNAT = `
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; nat outside; }
    ts0 {
        driver tailscale;
        nat inside;
        tailscale {
            hostname site-gw;
            auth-key-file /etc/teraplane/ts0.authkey;
            advertise-routes [ 10.0.0.0/24 ];
            port 41999;
        }
    }
}
nat { masquerade ts-clients { from 100.64.0.0/10; to 10.0.0.1; } }
routing { table main { } }
`

const docsExitNode = `
interfaces {
    wan0 { driver afxdp; address 203.0.113.10/30; nat outside; }
    ts0 {
        driver tailscale;
        nat inside;
        tailscale {
            hostname site-exit;
            auth-key-file /etc/teraplane/ts0.authkey;
            advertise-exit-node;
            port 41999;
        }
    }
}
nat { masquerade tailnet-out { from 100.64.0.0/10; to 203.0.113.10; } }
routing { table main { route 0.0.0.0/0 { next-hop 203.0.113.9; } } }
`

const docsScaleWithBGP = `
interfaces {
    core0 { driver afxdp; address 10.255.0.1/30; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname site-gw;
            auth-key-file /etc/teraplane/ts0.authkey;
            advertise-routes [ 10.0.0.0/16 ];
            port 41999;
        }
    }
}
routing {
    table main { }
    bgp {
        local-as 65010;
        router-id 10.255.0.1;
        filter site-in { permit 10.0.0.0/16 orlonger; }
        neighbor 10.255.0.2 { peer-as 65000; import site-in; }
    }
}
`

// The BGP-across-the-tunnel snippet on the page is a routing block only, so it
// is shown here with the minimal interface context a real config needs.
const docsBGPOverTunnel = `
interfaces {
    ts0 {
        driver tailscale;
        tailscale {
            hostname site-gw;
            auth-key-file /etc/teraplane/ts0.authkey;
            port 41999;
        }
    }
}
routing {
    table main { }
    bgp {
        local-as 65010;
        router-id 192.0.2.11;
        filter announce { permit 0.0.0.0/0 orlonger; }
        redistribute connected;
        neighbor 100.81.117.12 {
            peer-as 65020;
            local-address 100.115.113.106;
            import announce; export announce;
        }
    }
}
`

const docsLinuxCPWithTunnel = `
interfaces {
    core0 {
        driver afxdp;
        linux-cp { host-if lcp-core0; }
        address 10.255.0.1/30;
    }
    ts0 {
        driver tailscale;
        tailscale {
            hostname site-gw;
            auth-key-file /etc/teraplane/ts0.authkey;
            advertise-routes [ 10.0.0.0/16 ];
            port 41999;
        }
    }
}
routing { table main { } }
`

// The dataplane-transport form from the configuration reference, which the
// how-to tells the reader to add for full speed.
const docsDataplaneTransport = `
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname site-gw;
            auth-key-file /etc/teraplane/ts0.authkey;
            advertise-routes [ 10.0.0.0/24 ];
            port 41999;
            transport dataplane;
            transport-address 203.0.113.10;
        }
    }
}
routing { table main { } }
`

// Both designs on one node, which the page says is the common deployment:
// "advertise your LAN prefixes and offer the exit node on the same interface".
const docsSubnetRouterAndExitNode = `
interfaces {
    wan0 { driver afxdp; address 203.0.113.10/30; nat outside; }
    lan0 { driver afxdp; address 10.0.0.1/24; }
    ts0 {
        driver tailscale;
        nat inside;
        tailscale {
            hostname site-gw;
            auth-key-file /etc/teraplane/ts0.authkey;
            advertise-routes [ 10.0.0.0/24 ];
            advertise-exit-node;
            port 41999;
        }
    }
}
nat { masquerade tailnet-out { from 100.64.0.0/10; to 203.0.113.10; } }
routing { table main { route 0.0.0.0/0 { next-hop 203.0.113.9; } } }
`

// IPv6: the page says advertise v6 prefixes alongside v4 and they route through
// the tunnel the same way, with transport-address6 serving v6 peers.
const docsDualStack = `
interfaces {
    lan0 { driver afxdp; address 10.0.0.1/24; address 2001:db8:66::1/64; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname site-gw;
            auth-key-file /etc/teraplane/ts0.authkey;
            advertise-routes [ 10.0.0.0/24 2001:db8:66::/64 ];
            port 41999;
            transport dataplane;
            transport-address 203.0.113.10;
            transport-address6 2001:db8:1::10;
        }
    }
}
routing { table main { } }
`

func TestDocsTailscaleGatewayConfigsAreValid(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"design 1: subnet router with NAT", docsSubnetRouterNAT},
		{"design 2: exit node", docsExitNode},
		{"scaling past one LAN with BGP", docsScaleWithBGP},
		{"peering BGP across the tunnel", docsBGPOverTunnel},
		{"running FRR or BIRD via linux-cp", docsLinuxCPWithTunnel},
		{"dataplane outer transport", docsDataplaneTransport},
		{"subnet router and exit node on one node", docsSubnetRouterAndExitNode},
		{"dual-stack advertise-routes", docsDualStack},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(tc.name, tc.text)
			if err != nil {
				t.Fatalf("published config does not parse: %v", err)
			}
			if err := Validate(cfg); err != nil {
				t.Fatalf("published config does not validate: %v", err)
			}
		})
	}
}

// The page prints the exact rejection a reader gets for linux-cp on a tailscale
// interface. If the daemon's wording drifts from the docs, the docs are wrong.
func TestDocsLinuxCPOnTailscaleIsRejectedAsDocumented(t *testing.T) {
	const text = `
interfaces {
    ts0 {
        driver tailscale;
        linux-cp { host-if lcp-ts0; }
        tailscale {
            hostname site-gw;
            auth-key-file /etc/teraplane/ts0.authkey;
            port 41999;
        }
    }
}
routing { table main { } }
`
	cfg, err := Parse("linuxcp-on-ts", text)
	if err != nil {
		// Rejection at parse time is also acceptable; check the wording there.
		assertDocumentedLinuxCPMessage(t, err.Error())
		return
	}
	err = Validate(cfg)
	if err == nil {
		t.Fatal("linux-cp on a tailscale interface was accepted; the docs say it is rejected at commit")
	}
	assertDocumentedLinuxCPMessage(t, err.Error())
}

// The published text is:
//
//	interface ts0: linux-cp is not supported on a tailscale interface (the tunnel has
//	no Ethernet layer); run the routing daemon on a physical or VLAN interface instead
func assertDocumentedLinuxCPMessage(t *testing.T, got string) {
	t.Helper()
	for _, want := range []string{
		"ts0",
		"linux-cp is not supported on a tailscale interface",
		"no Ethernet layer",
		"physical or VLAN interface instead",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("rejection message drifted from the published docs.\n  missing: %q\n  got:     %s", want, got)
		}
	}
}
