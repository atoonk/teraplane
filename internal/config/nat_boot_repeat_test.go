package config

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

// A statement given twice where one is allowed: Parse refuses it, ParseBoot
// takes it as every release before did (the last one) and says so.
func TestNATRepeatStrictAndBoot(t *testing.T) {
	for _, c := range []struct {
		name, nat, want string
		check           func(*Config) bool
	}{
		{"static-nat", `static-nat s { internal 10.0.0.5; external 203.0.113.5; external 203.0.113.6; }`,
			"external: given twice in static-nat s",
			func(c *Config) bool { return c.NAT.Static["s"].External == netip.MustParseAddr("203.0.113.6") }},
		{"port-forward", `port-forward p { protocol udp; protocol tcp; external 203.0.113.5 port 80; internal 10.0.0.5 port 8080; }`,
			"protocol: given twice in port-forward p",
			func(c *Config) bool { return c.NAT.PortForward["p"].Protocol == "tcp" }},
		{"masquerade to", `masquerade m { from 10.0.0.0/24; to 203.0.113.1; to 203.0.113.2; }`,
			"to: given twice in masquerade m",
			func(c *Config) bool { return c.NAT.Masquerade["m"].To == netip.MustParseAddr("203.0.113.2") }},
		{"masquerade from", `masquerade m { from 10.0.0.0/24; from 10.0.0.1/24; to 203.0.113.1; }`,
			"from 10.0.0.1/24: given twice in masquerade m (as 10.0.0.0/24)",
			func(c *Config) bool { return len(c.NAT.Masquerade["m"].From) == 1 }},
		{"pool port-range", `pool p { prefix 203.0.113.0/28; port-range 1024-2047; port-range 2048-4095; }`,
			"port-range: given twice in pool p",
			func(c *Config) bool { return c.NAT.Pools["p"].PortLow == 2048 }},
		{"cgnat", `pool p { prefix 203.0.113.0/28; } cgnat c { from 100.64.0.0/10; pool p; mode dynamic; mode dynamic; }`,
			"mode: given twice in cgnat c", nil},
		{"max-sessions", `max-sessions 100000; max-sessions 200000; masquerade m { from 10.0.0.0/24; to 203.0.113.1; }`,
			"max-sessions: given twice in nat",
			func(c *Config) bool { return c.NAT.MaxSessions == 200000 }},
		{"timeouts across blocks", `timeouts { udp 60; } timeouts { tcp-closed 10; udp 90; } masquerade m { from 10.0.0.0/24; to 203.0.113.1; }`,
			"timeouts udp: given twice in nat",
			func(c *Config) bool { return c.NAT.Timeouts.UDP == 90 && c.NAT.Timeouts.TCPClosed == 10 }},
	} {
		text := masqFromBase + "nat { " + c.nat + " }"
		if _, err := Parse("f", text); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: Parse: %v, want %q", c.name, err, c.want)
			continue
		}
		cfg, notes, err := ParseBoot("f", text)
		if err != nil {
			t.Errorf("%s: ParseBoot: %v", c.name, err)
			continue
		}
		if len(notes) != 1 || !strings.Contains(notes[0], c.want) || !strings.HasPrefix(notes[0], "f:") {
			t.Errorf("%s: notes %q", c.name, notes)
		}
		if c.check != nil && !c.check(cfg) {
			t.Errorf("%s: not what the parser before took", c.name)
		}
		// Printed, the repeat is gone: the next saved change writes it so.
		if _, err := Parse("printed", Print(cfg)); err != nil {
			t.Errorf("%s: the printed config does not parse: %v", c.name, err)
		}
	}
}

// Separate timeouts blocks setting different timers are fine; so are several
// from in a masquerade or cgnat and several prefixes in a pool.
func TestNATListsAndSeparateTimeouts(t *testing.T) {
	text := masqFromBase + `nat {
    timeouts { udp 60; }
    timeouts { tcp-closed 10; }
    pool p { prefix 203.0.113.0/28; prefix 198.51.100.0/28; }
    cgnat c { from 100.64.0.0/16; from 100.65.0.0/16; pool p; }
    masquerade m { from 10.0.0.0/24; from 10.1.0.0/24; to 192.0.2.1; }
}`
	if _, err := Parse("f", text); err != nil {
		t.Fatal(err)
	}
}

// ParseBoot tolerates the repeats only: what Parse refused before, it refuses.
func TestParseBootStillRefusesTheRest(t *testing.T) {
	for _, nat := range []string{
		`masquerade m { from 10.0.0.0/24; to 203.0.113.1; to 203.0.113.2; bogus 1; }`,
		`masquerade m { from 10.0.0.0/33; to 203.0.113.1; }`,
		`masquerade m { from 10.0.0.0/24; to 203.0.113.1; } masquerade m { from 10.1.0.0/24; to 203.0.113.1; }`,
	} {
		if _, _, err := ParseBoot("f", masqFromBase+"nat { "+nat+" }"); err == nil {
			t.Errorf("%s: booted", nat)
		}
	}
}

// delete takes the rule, or one from; never to or in-table on their own
// (they used to fall through and SET the value).
func TestDeleteMasqueradeForms(t *testing.T) {
	cfg, err := Parse("t", masqFromBase+"nat { masquerade m { from 10.0.0.0/24; from 10.1.0.0/24; to 203.0.113.1; } }")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"to 198.51.100.1", "in-table red", "to"} {
		if err := ApplySet(cfg, "delete nat masquerade m "+p); err == nil {
			t.Errorf("delete nat masquerade m %s accepted", p)
		}
	}
	if r := cfg.NAT.Masquerade["m"]; r.To != netip.MustParseAddr("203.0.113.1") || r.InTable != "" {
		t.Fatalf("a refused delete changed the rule: %+v", r)
	}
	if err := ApplySet(cfg, "delete nat masquerade m from 10.1.0.0/24"); err != nil || len(cfg.NAT.Masquerade["m"].From) != 1 {
		t.Fatalf("delete from: %v %v", err, cfg.NAT.Masquerade["m"].From)
	}
}

// The plan names the prefixes a rule gained and lost; the same prefixes in
// another order are no change.
func TestDiffMasqueradeFrom(t *testing.T) {
	mk := func(nat string) *Config {
		c, err := Parse("t", masqFromBase+"nat { "+nat+" }")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := mk(`masquerade m { from 10.0.0.0/24; from 10.1.0.0/24; to 203.0.113.1; }`)
	if ch := diffNAT(a, mk(`masquerade m { from 10.1.0.0/24; from 10.0.0.0/24; to 203.0.113.1; }`)); ch != nil {
		t.Fatalf("a reorder is a change: %+v", ch)
	}
	if ch := diffNAT(a, mk(`masquerade m { from 10.1.0.0/24; from 10.0.0.0/24; to 203.0.113.2; }`)); ch == nil {
		t.Fatal("a reorder hid a new to")
	}
	ch := diffNAT(a, mk(`masquerade m { from 10.0.0.0/24; from 10.2.0.0/24; to 203.0.113.1; }`))
	if ch == nil || !strings.Contains(ch.New, "masquerade m from +10.2.0.0/24 -10.1.0.0/24") || strings.Contains(ch.Old, "+") {
		t.Fatalf("plan: %+v", ch)
	}
	if !reflectEqualFrom(a.NAT.Masquerade["m"].From, "10.0.0.0/24", "10.1.0.0/24") {
		t.Fatalf("the diff reordered the config: %v", a.NAT.Masquerade["m"].From)
	}
}

func reflectEqualFrom(got []netip.Prefix, want ...string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i].String() != want[i] {
			return false
		}
	}
	return true
}

// from is a string for one prefix (as before it was a list), an array for
// several, [] for none; any of them is read back.
func TestMasqueradeJSONShapes(t *testing.T) {
	to := netip.MustParseAddr("203.0.113.1")
	p := func(s ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, x := range s {
			out = append(out, netip.MustParsePrefix(x))
		}
		return out
	}
	for _, c := range []struct {
		m    Masquerade
		want string
	}{
		{Masquerade{To: to}, `{"from":[],"to":"203.0.113.1"}`},
		{Masquerade{From: p("10.0.0.0/24"), To: to, InTable: "red"}, `{"from":"10.0.0.0/24","to":"203.0.113.1","in-table":"red"}`},
		{Masquerade{From: p("10.0.0.0/24", "10.1.0.0/24"), To: to}, `{"from":["10.0.0.0/24","10.1.0.0/24"],"to":"203.0.113.1"}`},
	} {
		b, err := json.Marshal(c.m)
		if err != nil || string(b) != c.want {
			t.Errorf("marshal %+v: %s %v, want %s", c.m, b, err, c.want)
			continue
		}
		var back Masquerade
		if err := json.Unmarshal(b, &back); err != nil || len(back.From) != len(c.m.From) || back.InTable != c.m.InTable {
			t.Errorf("read back %s: %+v %v", b, back, err)
		}
	}
	var m Masquerade
	if err := json.Unmarshal([]byte(`{"from":["10.0.0.0/24"],"to":"203.0.113.1"}`), &m); err != nil || len(m.From) != 1 {
		t.Fatalf("one-element array: %+v %v", m, err)
	}
	if err := json.Unmarshal([]byte(`{"from":"10.0.0.0/24","to":"203.0.113.1","bogus":1}`), &m); err == nil {
		t.Fatal("unknown field accepted")
	}
}
