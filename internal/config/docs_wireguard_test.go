package config

// The configs published on docs-site/configuration/wireguard.mdx, verbatim.
// If a snippet on the page stops parsing or validating, these fail — the docs
// are part of the tested surface (the docs_tailscale_test.go convention).

import (
	"strings"
	"testing"
)

// "The shortest config that works" — site A of a site-to-site link.
const docsWGSiteToSite = `
interfaces {
    wan0 { driver afxdp; address 203.0.113.10/24; }
    lan0 { driver afxdp; address 10.1.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=;
            listen-port 51820;
            listen-address 203.0.113.10;
            peer site-b {
                public-key c93dX8kSAKZoqvQyx7b9hZyG7rkds4Wvf3OI3EuiBBo=;
                endpoint 198.51.100.20:51820;
                allowed-ips [ 10.9.0.2/32 10.2.0.0/16 ];
                persistent-keepalive 25;
            }
        }
        address 10.9.0.1/24;
    }
}
routing { table main {
    route 10.2.0.0/16 { tunnel wg0; }
} }
`

// "BGP straight across it" — the routing block from the page, on top of the
// same interfaces (the page shows it as the replacement for the static).
const docsWGWithBGP = `
interfaces {
    wan0 { driver afxdp; address 203.0.113.10/24; }
    lan0 { driver afxdp; address 10.1.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=;
            listen-port 51820;
            listen-address 203.0.113.10;
            peer site-b {
                public-key c93dX8kSAKZoqvQyx7b9hZyG7rkds4Wvf3OI3EuiBBo=;
                endpoint 198.51.100.20:51820;
                allowed-ips [ 10.9.0.2/32 10.2.0.0/16 ];
                persistent-keepalive 25;
            }
        }
        address 10.9.0.1/24;
    }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        redistribute connected;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.9.0.2 { peer-as 65002; import accept-all; export accept-all; }
    }
}
`

func TestDocsWireguardConfigsAreValid(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"the shortest config that works", docsWGSiteToSite},
		{"BGP across the tunnel", docsWGWithBGP},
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

// The page promises the teractl set lines build a valid peer; hold it to that.
func TestDocsWireguardSetLinesWork(t *testing.T) {
	cfg, err := Parse("base", docsWGSiteToSite)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{
		"set interfaces wg0 wireguard peer site-c public-key " + wgKeyC,
		"set interfaces wg0 wireguard peer site-c endpoint 192.0.2.30:51820",
		"set interfaces wg0 wireguard peer site-c allowed-ips 10.3.0.0/16",
	} {
		if err := ApplySet(cfg, l); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("config after the documented set lines does not validate: %v", err)
	}
	if p := cfg.Interfaces["wg0"].Wireguard.Peers["site-c"]; p == nil || len(p.AllowedIPs) != 1 {
		t.Fatalf("documented set lines did not build the peer: %+v", p)
	}
}

// The page states the private key never appears outside the config text;
// prove it for the rendered plan of a key rotation on the PUBLISHED config.
func TestDocsWireguardKeyStaysOutOfPlans(t *testing.T) {
	const key = "EDLiTPLAdXVHn2y01TEf5St3xN4JNgwq4maR9owJZG8="
	old, _ := Parse("a", docsWGSiteToSite)
	rotated, _ := Parse("b", strings.ReplaceAll(docsWGSiteToSite, key, wgKeyA))
	for _, ch := range Diff(old, rotated) {
		for _, s := range []string{ch.Path, ch.Old, ch.New} {
			if strings.Contains(s, key) || strings.Contains(s, wgKeyA) {
				t.Fatalf("a plan rendered private-key material: %q", s)
			}
		}
	}
}

// The how-to page's configs (how-to/wireguard-site-to-site.mdx). The pages
// show a key placeholder where the reader pastes their own; the tests
// substitute a valid key and keep everything else verbatim.
const docsWGHowToSiteA = `
interfaces {
    wan0 { driver afxdp; address 203.0.113.10/24; }
    lan0 { driver afxdp; address 10.1.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key-file /etc/teraplane/wg0.key;
            listen-port 51820;
            listen-address 203.0.113.10;
            peer site-b {
                public-key KEY;
                endpoint 198.51.100.20:51820;
                allowed-ips [ 10.9.0.2/32 10.2.0.0/24 ];
                persistent-keepalive 25;
            }
        }
        address 10.9.0.1/24;
    }
}
routing { table main {
    route 10.2.0.0/24 { tunnel wg0; }
} }
`

const docsWGHowToLab = `
interfaces {
    wan-a { driver afpacket; address 192.0.2.10/24; }
    lan0  { driver afpacket; address 10.1.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key-file site-a.key;
            listen-port 51820;
            listen-address 192.0.2.10;
            peer site-b {
                public-key KEY;
                endpoint 192.0.2.20:51820;
                allowed-ips [ 10.9.0.2/32 10.2.0.0/24 ];
                persistent-keepalive 25;
            }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { route 10.2.0.0/24 { tunnel wg0; } } }
`

func TestDocsWireguardHowToConfigsAreValid(t *testing.T) {
	for _, tc := range []struct{ name, text string }{
		{"how-to site A", docsWGHowToSiteA},
		{"how-to one-machine lab", docsWGHowToLab},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.ReplaceAll(tc.text, "KEY", wgKeyB)
			cfg, err := Parse(tc.name, text)
			if err != nil {
				t.Fatalf("published config does not parse: %v", err)
			}
			if err := Validate(cfg); err != nil {
				t.Fatalf("published config does not validate: %v", err)
			}
		})
	}
}
