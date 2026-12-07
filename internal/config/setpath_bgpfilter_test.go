package config

import (
	"strings"
	"testing"
)

// TestSetPathBGPFilterRuleDelete: `delete routing bgp filter F <rule>` removes
// the rule. It used to append it -- found at the IX lab, where deleting the
// permit that leaked a hijacked prefix left three copies of it in the filter
// and the commit reported success.
func TestSetPathBGPFilterRuleDelete(t *testing.T) {
	rules := func(cfg *Config, name string) []string {
		var out []string
		for _, r := range cfg.Routing.BGP.Filters[name].Rules {
			s := r.Action + " "
			if r.AsPath != "" {
				s += "as-path " + r.AsPath
			} else {
				s += r.Prefix.String()
			}
			if r.Match != "" {
				s += " " + r.Match
			}
			if r.HasLocalPref {
				s += " lp"
			}
			out = append(out, s)
		}
		return out
	}
	cfg := New()
	if err := ApplySetLines(cfg, `
set routing bgp filter to-isp permit 203.0.113.0/24
set routing bgp filter to-isp permit 45.11.0.0/22
set routing bgp filter to-isp permit 45.11.0.0/22 orlonger
set routing bgp filter to-isp permit 198.51.100.0/24 local-pref 300
set routing bgp filter to-isp deny as-path _64510_
`); err != nil {
		t.Fatal(err)
	}

	if err := ApplySet(cfg, "delete routing bgp filter to-isp permit 45.11.0.0/22"); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rules(cfg, "to-isp"), "; ")
	want := "permit 203.0.113.0/24; permit 45.11.0.0/22 orlonger; permit 198.51.100.0/24 lp; deny as-path _64510_"
	if got != want {
		t.Fatalf("after deleting the exact-match permit:\n got  %s\n want %s", got, want)
	}

	// The match alone removes a rule whatever it sets; an as-path rule by its regex.
	for _, line := range []string{
		"delete routing bgp filter to-isp permit 198.51.100.0/24",
		"delete routing bgp filter to-isp deny as-path _64510_",
	} {
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if got := strings.Join(rules(cfg, "to-isp"), "; "); got != "permit 203.0.113.0/24; permit 45.11.0.0/22 orlonger" {
		t.Fatalf("after the match-only deletes: %s", got)
	}

	// Deleting a rule that is not there is an error, never an edit.
	if err := ApplySet(cfg, "delete routing bgp filter to-isp permit 10.0.0.0/8"); err == nil {
		t.Fatal("deleting an absent rule succeeded")
	}
	if err := ApplySet(cfg, "delete routing bgp filter nosuch permit 10.0.0.0/8"); err == nil {
		t.Fatal("deleting from an absent filter succeeded")
	}
	if n := len(cfg.Routing.BGP.Filters["to-isp"].Rules); n != 2 {
		t.Fatalf("a failed delete changed the filter: %d rules", n)
	}

	// Setting a rule that is already there does not stack a shadowed copy.
	if err := ApplySet(cfg, "set routing bgp filter to-isp permit 203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.Routing.BGP.Filters["to-isp"].Rules); n != 2 {
		t.Fatalf("re-setting an existing rule appended a duplicate: %d rules", n)
	}

	// activate/deactivate have no meaning for a filter rule.
	if err := ApplySet(cfg, "deactivate routing bgp filter to-isp permit 203.0.113.0/24"); err == nil {
		t.Fatal("deactivate of a filter rule was accepted")
	}
	if n := len(cfg.Routing.BGP.Filters["to-isp"].Rules); n != 2 {
		t.Fatalf("deactivate changed the filter: %d rules", n)
	}
}
