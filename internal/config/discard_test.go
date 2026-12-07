package config

import (
	"net/netip"
	"strings"
	"testing"
)

// TestDiscardParseValidatePrint: a discard (blackhole) route parses, validates,
// serializes with its discard clause, and round-trips.
func TestDiscardParseValidatePrint(t *testing.T) {
	src := `interfaces {
	    w { driver afpacket; address 203.0.113.2/24; }
	}
	routing {
	    table main {
	        route 0.0.0.0/0     { next-hop 203.0.113.1; }
	        route 192.0.2.0/24  { discard; }
	        route 2001:db8::/32 { discard; }
	    }
	    neighbor 203.0.113.1 02:00:00:00:ee:01;
	}`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if rt, ok := cfg.Routing.Tables["main"].Routes[netip.MustParsePrefix("192.0.2.0/24")]; !ok || !rt.Discard {
		t.Fatalf("discard not parsed: %+v", cfg.Routing.Tables["main"].Routes)
	}
	if rt, ok := cfg.Routing.Tables["main"].Routes[netip.MustParsePrefix("2001:db8::/32")]; !ok || !rt.Discard {
		t.Fatalf("v6 discard not parsed: %+v", cfg.Routing.Tables["main"].Routes)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid discard rejected: %v", err)
	}
	text := Print(cfg)
	if !strings.Contains(text, "route 192.0.2.0/24 { discard; }") {
		t.Fatalf("canonical text missing discard:\n%s", text)
	}
	if cfg2, err := Parse("canon", text); err != nil || Print(cfg2) != text {
		t.Fatalf("round trip not stable: %v", err)
	}
}

// TestDiscardParseErrors: a discard clause takes no arguments, and a route
// with no action at all is still rejected.
func TestDiscardParseErrors(t *testing.T) {
	cases := map[string]string{
		`routing { table main { route 192.0.2.0/24 { discard here; } } }`: "expected: discard;",
		`routing { table main { route 192.0.2.0/24 { } } }`:               "next-hop, tunnel, next-table, or discard is required",
	}
	for src, want := range cases {
		if _, err := Parse("t", src); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got: %v", want, err)
		}
	}
}

// TestDiscardExclusive: discard is mutually exclusive with next-hop, tunnel,
// and next-table.
func TestDiscardExclusive(t *testing.T) {
	cases := []string{
		`routing { table main { route 192.0.2.0/24 { discard; next-hop 10.0.0.1; } } }`,
		`routing { table main { route 192.0.2.0/24 { discard; next-table wan; } } table wan { } }`,
		`routing { table main { route 192.0.2.0/24 { discard; tunnel gre1; } } }`,
	}
	for _, src := range cases {
		if _, err := Parse("t", src); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("expected mutual-exclusion error for %q, got: %v", src, err)
		}
	}
}
