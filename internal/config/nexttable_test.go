package config

import (
	"net/netip"
	"strings"
	"testing"
)

// TestNextTableParseValidatePrint: a next-table route leak parses, validates,
// serializes with its next-table clause, and round-trips.
func TestNextTableParseValidatePrint(t *testing.T) {
	src := `interfaces {
	    a { driver afpacket; address 172.31.0.1/24; table vpc-a; }
	    w { driver afpacket; address 203.0.113.2/24; table wan; }
	}
	routing {
	    table vpc-a { route 0.0.0.0/0 { next-table wan; } }
	    table wan   { route 0.0.0.0/0 { next-hop 203.0.113.1; } }
	    neighbor 203.0.113.1 02:00:00:00:ee:01;
	}`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if rt, ok := cfg.Routing.Tables["vpc-a"].Routes[netip.MustParsePrefix("0.0.0.0/0")]; !ok || rt.NextTable != "wan" {
		t.Fatalf("next-table not parsed: %+v", cfg.Routing.Tables["vpc-a"].Routes)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid next-table rejected: %v", err)
	}
	text := Print(cfg)
	if !strings.Contains(text, "route 0.0.0.0/0 { next-table wan; }") {
		t.Fatalf("canonical text missing next-table:\n%s", text)
	}
	if cfg2, err := Parse("canon", text); err != nil || Print(cfg2) != text {
		t.Fatalf("round trip not stable: %v", err)
	}
}

func TestNextTableValidation(t *testing.T) {
	base := `interfaces {
	    a { driver afpacket; address 172.31.0.1/24; table vpc-a; }
	    w { driver afpacket; address 203.0.113.2/24; table wan; }
	}
	routing {
	    table vpc-a { route 0.0.0.0/0 { next-table wan; } }
	    table wan   { route 0.0.0.0/0 { next-hop 203.0.113.1; } }
	    neighbor 203.0.113.1 02:00:00:00:ee:01;
	}`
	cases := map[string]string{
		strings.Replace(base, "next-table wan", "next-table nope", 1):  `next-table "nope" does not exist`,
		strings.Replace(base, "next-table wan", "next-table vpc-a", 1): "cannot point at its own table",
		// an IPv6 leak was accepted and never programmed: the route was in the
		// config and in no FIB
		strings.Replace(base, "table wan   {", "table vpc-a { route 2001:db8:1::/48 { next-table wan; } }\n\t    table wan   {", 1): "next-table is IPv4 only",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse %q: %v", want, err)
		}
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got: %v", want, err)
		}
	}
}

// TestNextTableExclusive: next-table and next-hop are mutually exclusive.
func TestNextTableExclusive(t *testing.T) {
	src := `routing { table vpc-a {
	    route 0.0.0.0/0 { next-hop 10.0.0.1; next-table wan; }
	} table wan { } }`
	if _, err := Parse("t", src); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected mutual-exclusion error, got: %v", err)
	}
}
