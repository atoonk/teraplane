package config

import (
	"strings"
	"testing"
)

func pcpWith(pcp, acl string) string {
	return natWith("port-block-size 128;", pcp) + acl
}

const pcpPolicy = `acl {
    filter pcp-policy {
        default-action deny;
        term no-mail { protocol tcp; destination-port [ 25 465 587 ]; action deny; }
        term gamers { destination 100.64.8.0/22; action permit; }
    }
}
`

func TestPCPMinimalConfigWorks(t *testing.T) {
	cfg, err := Parse("t.conf", pcpWith("    pcp { }\n", ""))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("an empty pcp block was rejected: %v", err)
	}
	p := cfg.NAT.PCP
	if p == nil {
		t.Fatal("pcp block not recorded")
	}
	if p.EffectiveMinLifetime() != 120 || p.EffectiveMaxLifetime() != 86400 ||
		p.EffectiveMaxMappings() != 32 || p.EffectiveRateLimit() != 4 || p.ThirdParty {
		t.Fatalf("defaults %+v", p)
	}
	if !strings.Contains(Print(cfg), "    pcp {\n    }\n") {
		t.Fatalf("an empty pcp block does not print:\n%s", Print(cfg))
	}
}

func TestPCPRoundTripAndClone(t *testing.T) {
	src := pcpWith(`    pcp {
        lifetime {
            minimum 300;
            maximum 3600;
        }
        max-mappings-per-subscriber 8;
        third-party;
        filter pcp-policy;
        rate-limit 10;
    }
`, pcpPolicy)
	cfg, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	back, err := Parse("t.conf", Print(cfg))
	if err != nil {
		t.Fatalf("reparse of Print output: %v\n%s", err, Print(cfg))
	}
	if *back.NAT.PCP != *cfg.NAT.PCP {
		t.Fatalf("round-trip changed the pcp block:\n%+v\n%+v", *cfg.NAT.PCP, *back.NAT.PCP)
	}
	want := NATPCP{MinLifetime: 300, MaxLifetime: 3600, MaxMappings: 8, ThirdParty: true,
		Filter: "pcp-policy", RateLimit: 10}
	if *cfg.NAT.PCP != want {
		t.Fatalf("parsed %+v, want %+v", *cfg.NAT.PCP, want)
	}
	cl := cfg.Clone()
	cl.NAT.PCP.Filter = "MUTATED"
	if cfg.NAT.PCP.Filter == "MUTATED" {
		t.Fatal("Clone shares the pcp block with the original")
	}
}

func TestPCPIsNotAPortRestart(t *testing.T) {
	before, err := Parse("t.conf", pcpWith("", ""))
	if err != nil {
		t.Fatal(err)
	}
	after, err := Parse("t.conf", pcpWith("    pcp { third-party; }\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	if before.NAT.empty() != after.NAT.empty() {
		t.Fatal("adding a pcp block changed NAT.empty(), which would restart the port")
	}
	chs := Diff(before, after)
	if len(chs) == 0 {
		t.Fatal("adding a pcp block produced no change")
	}
	for _, ch := range chs {
		if ch.PortRestart {
			t.Fatalf("adding a pcp block produced a port restart: %+v", ch)
		}
	}
}

func TestPCPRefusals(t *testing.T) {
	cases := []struct {
		name, pcp, acl, want string
	}{
		{"no cgnat", "", "", "no cgnat rule"},
		{"min too low", "    pcp { lifetime { minimum 60; } }\n", "", "below the 120-second floor"},
		{"max below min", "    pcp { lifetime { minimum 600; maximum 300; } }\n", "", "below the minimum"},
		{"max too high", "    pcp { lifetime { maximum 200000; } }\n", "", "above the 86400-second"},
		{"mappings ceiling", "    pcp { max-mappings-per-subscriber 5000; }\n", "", "above the 1024 ceiling"},
		{"unknown filter", "    pcp { filter nope; }\n", "", `filter "nope" is not defined`},
		{"inet6 filter", "    pcp { filter v6; }\n",
			"acl { filter v6 { family inet6; term a { action permit; } } }\n", "must be inet"},
		{"state term", "    pcp { filter st; }\n",
			"acl { filter st { term a { state established; action permit; } } }\n", "matches on state"},
		{"tcp-flags term", "    pcp { filter fl; }\n",
			"acl { filter fl { term a { protocol tcp; tcp-flags syn; action deny; } } }\n", "matches on tcp-flags"},
		{"rate-limit action", "    pcp { filter rl; }\n",
			"acl { filter rl { term a { action rate-limit 1000; } } }\n", "action rate-limit has no meaning"},
		{"v6 prefix", "    pcp { filter p6; }\n",
			"acl { filter p6 { term a { source 2001:db8::/32; action deny; } } }\n", "not an IPv4 prefix"},
		{"address-dependent filtering", "    pcp { }\n", "", "filtering address-dependent"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := pcpWith(tc.pcp, tc.acl)
			if tc.name == "no cgnat" {
				src = logBase + "nat {\n    masquerade m { from 100.64.0.0/10; to 203.0.113.1; }\n    pcp { }\n}\n"
			}
			if tc.name == "address-dependent filtering" {
				// A mapping on a rule that drops unsolicited inbound traffic
				// would be granted and unreachable.
				src = natWith("filtering address-dependent;", tc.pcp)
			}
			cfg, err := Parse("t.conf", src)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPCPParseRefusals(t *testing.T) {
	for _, pcp := range []string{
		"    pcp { lifetime { minimum 0; } }\n",
		"    pcp { lifetime { middle 5; } }\n",
		"    pcp { max-mappings-per-subscriber 0; }\n",
		"    pcp { third-party yes; }\n",
		"    pcp { filter; }\n",
		"    pcp { nonce-check; }\n",
		"    pcp foo { }\n",
	} {
		if _, err := Parse("t.conf", pcpWith(pcp, "")); err == nil {
			t.Errorf("%q parsed", strings.TrimSpace(pcp))
		}
	}
}

func TestPCPPortIsExclusive(t *testing.T) {
	src := `interfaces {
    lan { driver afxdp; address 100.64.0.1/10;   nat inside;  }
    wan { driver afxdp; address 203.0.113.1/30;  nat outside; }
    wg0 { driver wireguard; wireguard { listen-port 5351; listen-address 203.0.113.1; private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA="; } address 10.9.0.1/24; }
}
routing { table main { } }
nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subs { from 100.64.0.0/10; pool public; port-block-size 128; }
    pcp { }
}
`
	cfg, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "UDP port 5351 is already claimed") {
		t.Fatalf("validate = %v, want the port collision", err)
	}
}
