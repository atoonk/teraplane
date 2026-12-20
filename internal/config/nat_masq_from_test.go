package config

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

const masqFromBase = `interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; nat inside; }
    wan0 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
`

const masqTwoFrom = "masquerade lan-out { from 10.0.0.0/24; from 10.1.0.0/24; to 203.0.113.1; }"

func TestNATMasqueradeSeveralFrom(t *testing.T) {
	cfg, err := Parse("t", masqFromBase+"nat { "+masqTwoFrom+" }")
	if err != nil {
		t.Fatal(err)
	}
	m := cfg.NAT.Masquerade["lan-out"]
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("10.1.0.0/24")}
	if len(m.From) != 2 || m.From[0] != want[0] || m.From[1] != want[1] {
		t.Fatalf("from: %v, want %v", m.From, want)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid masquerade rejected: %v", err)
	}
	text := Print(cfg)
	if !strings.Contains(text, masqTwoFrom) {
		t.Fatalf("canonical text lacks the two from:\n%s", text)
	}
	cfg2, err := Parse("canon", text)
	if err != nil || Print(cfg2) != text {
		t.Fatalf("round trip: %v", err)
	}
}

func TestNATMasqueradeFromRefusals(t *testing.T) {
	// In the text, the parser refuses it, with the line.
	if _, err := Parse("t", masqFromBase+"nat { masquerade m { from 10.0.0.0/24; from 10.0.0.1/24; to 203.0.113.1; } }"); err == nil ||
		!strings.Contains(err.Error(), "from 10.0.0.1/24: given twice in masquerade m (first on line 6, as 10.0.0.0/24)") {
		t.Fatalf("same prefix twice in the text: %v", err)
	}
	// Built another way (JSON, a program), validation does.
	cfg, err := Parse("t", masqFromBase+"nat { masquerade m { from 10.0.0.0/24; to 203.0.113.1; } }")
	if err != nil {
		t.Fatal(err)
	}
	cfg.NAT.Masquerade["m"].From = append(cfg.NAT.Masquerade["m"].From, cfg.NAT.Masquerade["m"].From[0])
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "from 10.0.0.0/24 given twice") {
		t.Fatalf("same prefix twice: %v", err)
	}
	cfg, _ = Parse("t", masqFromBase+"nat { masquerade m { from 10.0.0.0/24; to 203.0.113.1; } }")
	cfg.NAT.Masquerade["m"].From = nil
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "from is required") {
		t.Fatalf("no from: %v", err)
	}
}

func TestNATMasqueradeFromJSON(t *testing.T) {
	cfg, err := Parse("t", masqFromBase+"nat { "+masqTwoFrom+" }")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(cfg.NAT.Masquerade["lan-out"])
	if !strings.Contains(string(b), `"from":["10.0.0.0/24","10.1.0.0/24"]`) {
		t.Fatalf("json: %s", b)
	}
	for in, want := range map[string]string{
		`{"from":"10.0.0.0/24","to":"203.0.113.1"}`:                 "10.0.0.0/24",
		`{"from":["10.0.0.0/24","10.1.0.0/24"],"to":"203.0.113.1"}`: "10.0.0.0/24 10.1.0.0/24",
		`{"to":"203.0.113.1","in-table":"main"}`:                    "",
	} {
		var m Masquerade
		if err := json.Unmarshal([]byte(in), &m); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		var got []string
		for _, p := range m.From {
			got = append(got, p.String())
		}
		if strings.Join(got, " ") != want || m.To.String() != "203.0.113.1" {
			t.Fatalf("%s: from %v to %v", in, m.From, m.To)
		}
	}
	for _, in := range []string{
		`{"from":5,"to":"203.0.113.1"}`,
		`{"from":"10.0.0.0/99","to":"203.0.113.1"}`,
		`{"from":["10.0.0.0/24","nope"],"to":"203.0.113.1"}`,
		`{"from":[5],"to":"203.0.113.1"}`,
		`{"from":"10.0.0.0/24","bogus":1}`,
	} {
		var m Masquerade
		if err := json.Unmarshal([]byte(in), &m); err == nil {
			t.Fatalf("%s accepted", in)
		}
	}
	// Through the whole config, as the API decodes it.
	var c Config
	dec := json.NewDecoder(strings.NewReader(`{"nat":{"masquerade":{"m":{"from":"10.0.0.0/24","to":"203.0.113.1"}}}}`))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || len(c.NAT.Masquerade["m"].From) != 1 {
		t.Fatalf("config with a string from: %v", err)
	}
}

func TestNATMasqueradeSetDeleteFrom(t *testing.T) {
	c, err := Parse("t", masqSample)
	if err != nil {
		t.Fatal(err)
	}
	from := func() string {
		var s []string
		for _, p := range c.NAT.Masquerade["lan-out"].From {
			s = append(s, p.String())
		}
		return strings.Join(s, " ")
	}
	set := func(line string) error { return ApplySet(c, line) }
	if err := set("set nat masquerade lan-out from 10.1.0.0/24"); err != nil || from() != "10.0.0.0/24 10.1.0.0/24" {
		t.Fatalf("add: %v %q", err, from())
	}
	if err := set("set nat masquerade lan-out from 10.1.0.0/24"); err != nil || from() != "10.0.0.0/24 10.1.0.0/24" {
		t.Fatalf("re-set: %v %q", err, from())
	}
	if err := set("delete nat masquerade lan-out from 10.0.0.0/24"); err != nil || from() != "10.1.0.0/24" {
		t.Fatalf("delete one: %v %q", err, from())
	}
	if err := set("delete nat masquerade lan-out from 10.9.0.0/16"); err == nil || !strings.Contains(err.Error(), "no from 10.9.0.0/16") {
		t.Fatalf("delete absent: %v", err)
	}
	if err := set("delete nat masquerade lan-out from 10.1.0.0/24"); err != nil || from() != "" {
		t.Fatalf("delete last: %v %q", err, from())
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "from is required") {
		t.Fatalf("empty from validates: %v", err)
	}
	if err := set("delete nat masquerade lan-out"); err != nil || c.NAT.Masquerade["lan-out"] != nil {
		t.Fatalf("delete rule: %v", err)
	}
}
