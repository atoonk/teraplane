package config

import (
	"strings"
	"testing"
)

const linkFollowSample = `interfaces {
    wan0 {
        driver afpacket;
        address 203.0.113.1/30;
        link-follow disable;
        vlan 100 {
            address 10.0.0.1/24;
        }
    }
    lan0 {
        driver afpacket;
        address 10.1.0.1/24;
    }
}
routing {
    table main { }
}
`

func TestLinkFollowParsePrintRoundTrip(t *testing.T) {
	cfg, err := Parse("t", linkFollowSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if !cfg.Interfaces["wan0"].LinkFollowDisable || cfg.Interfaces["lan0"].LinkFollowDisable {
		t.Fatalf("wan0 %v lan0 %v, want only wan0 disabled",
			cfg.Interfaces["wan0"].LinkFollowDisable, cfg.Interfaces["lan0"].LinkFollowDisable)
	}
	text := Print(cfg)
	if strings.Count(text, "link-follow disable;") != 1 {
		t.Fatalf("link-follow printed %d times:\n%s", strings.Count(text, "link-follow disable;"), text)
	}
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if !cfg2.Interfaces["wan0"].LinkFollowDisable || Print(cfg2) != text {
		t.Fatalf("round trip not stable:\n%s\n---\n%s", text, Print(cfg2))
	}
}

func TestLinkFollowParseRejects(t *testing.T) {
	for src, want := range map[string]string{
		"interfaces { a { driver afpacket; link-follow enable; } }":                          "expected disable",
		"interfaces { a { driver afpacket; link-follow; } }":                                 "link-follow",
		"interfaces { a { driver afpacket; link-follow disable; link-follow disable; } }":    "given twice",
		"interfaces { a { driver afpacket; vlan 5 { link-follow disable; } } }":              "link-follow",
		"interfaces { a { driver afpacket; link-follow disable extra; } }":                   "link-follow",
		"interfaces { a { driver afpacket; link-follow { disable; } } }":                     "link-follow",
		"interfaces { a { driver afpacket; vlan 5 { address 10.0.0.1/24; link-follow; } } }": "link-follow",
	} {
		if _, err := Parse("t", src+"\nrouting { table main { } }\n"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", src, want, err)
		}
	}
}

func TestLinkFollowSetDelete(t *testing.T) {
	cfg, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	if err := ApplySet(cfg, "set interfaces a link-follow disable"); err != nil {
		t.Fatal(err)
	}
	if !cfg.Interfaces["a"].LinkFollowDisable || !strings.Contains(Print(cfg), "link-follow disable;") {
		t.Fatalf("after set: %v\n%s", cfg.Interfaces["a"].LinkFollowDisable, Print(cfg))
	}
	for _, bad := range []string{"set interfaces a link-follow", "set interfaces a link-follow enable",
		"set interfaces a vlan 5 link-follow disable", "deactivate interfaces a link-follow"} {
		if err := ApplySet(cfg, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if err := ApplySet(cfg, "delete interfaces a link-follow"); err != nil || cfg.Interfaces["a"].LinkFollowDisable {
		t.Fatalf("delete: %v, still disabled %v", err, cfg.Interfaces["a"].LinkFollowDisable)
	}
	if strings.Contains(Print(cfg), "link-follow") {
		t.Fatalf("printed after delete:\n%s", Print(cfg))
	}
	// The full spelling deletes too.
	_ = ApplySet(cfg, "set interfaces a link-follow disable")
	if err := ApplySet(cfg, "delete interfaces a link-follow disable"); err != nil || cfg.Interfaces["a"].LinkFollowDisable {
		t.Fatalf("delete with the value: %v, still disabled %v", err, cfg.Interfaces["a"].LinkFollowDisable)
	}
}

// Turning link-follow off or on is live: it never restarts a port, the plan
// names it, and nothing else changes.
func TestLinkFollowDiffIsLive(t *testing.T) {
	base, _ := Parse("t", linkFollowSample)
	for _, c := range []struct {
		name     string
		from, to *Config
	}{
		{"enable", base, func() *Config { c := base.Clone(); c.Interfaces["wan0"].LinkFollowDisable = false; return c }()},
		{"disable", func() *Config { c := base.Clone(); c.Interfaces["wan0"].LinkFollowDisable = false; return c }(), base},
		{"disable a second port", base, func() *Config { c := base.Clone(); c.Interfaces["lan0"].LinkFollowDisable = true; return c }()},
	} {
		cs := Diff(c.from, c.to)
		if len(cs) != 1 {
			t.Fatalf("%s: want one change, got %+v", c.name, cs)
		}
		ch := cs[0]
		if ch.Kind != KindLinkFollow || ch.PortRestart || ch.Verb != Modify || !strings.HasPrefix(ch.Path, "link-follow ") {
			t.Fatalf("%s: got %+v, want a live link-follow modify", c.name, ch)
		}
		if plan := RenderPlan(cs); strings.Contains(plan, "restart") {
			t.Fatalf("%s: the plan speaks of a restart:\n%s", c.name, plan)
		}
	}
}

func TestLinkFollowRefusedOnBondMember(t *testing.T) {
	cfg, err := Parse("t", `interfaces {
    eth0 { driver afpacket; link-follow disable; }
    eth1 { driver afpacket; }
    bond0 { bond { member eth0; member eth1; } address 10.0.9.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg.Effective()); err == nil || !strings.Contains(err.Error(), "link-follow disable goes on the bond") {
		t.Fatalf("want the bond member refused, got %v", err)
	}
	cfg.Interfaces["eth0"].LinkFollowDisable = false
	cfg.Interfaces["bond0"].LinkFollowDisable = true
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("on the bond: %v", err)
	}
}
