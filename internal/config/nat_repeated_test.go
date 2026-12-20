package config

import (
	"strings"
	"testing"
)

// A single-valued statement given twice in one NAT rule is refused: the last
// one used to win without a word. cgnat and masquerade `from` are lists and stay allowed.
func TestNATRuleStatementGivenTwice(t *testing.T) {
	for _, rule := range []string{
		"masquerade m { from 10.0.0.0/24; to 203.0.113.1; to 203.0.113.2; }",
		"masquerade m { from 10.0.0.0/24; to 203.0.113.1; in-table main; in-table main; }",
		"static-nat s { internal 10.0.0.5; internal 10.0.0.6; external 198.51.100.5; }",
		"static-nat s { internal 10.0.0.5; external 198.51.100.5; external 198.51.100.6; }",
		"port-forward p { protocol tcp; protocol udp; external 203.0.113.1 port 80; internal 10.0.0.8 port 80; }",
		"port-forward p { protocol tcp; external 203.0.113.1 port 80; external 203.0.113.1 port 81; internal 10.0.0.8 port 80; }",
		"cgnat c { from 100.64.0.0/10; pool p; pool q; }",
		"cgnat c { from 100.64.0.0/10; pool p; mode dynamic; mode deterministic; }",
	} {
		_, err := Parse("t", "nat { "+rule+" }")
		if err == nil || !strings.Contains(err.Error(), "given twice") {
			t.Errorf("%s: got %v, want a refusal", rule, err)
		}
	}
	// cgnat from is a list: two of them still parse.
	cfg, err := Parse("t", "nat { cgnat c { from 100.64.0.0/11; from 100.96.0.0/11; pool p; } }")
	if err != nil {
		t.Fatalf("cgnat with two from: %v", err)
	}
	if n := len(cfg.NAT.CGNAT["c"].From); n != 2 {
		t.Fatalf("cgnat from: got %d prefixes, want 2", n)
	}
}
