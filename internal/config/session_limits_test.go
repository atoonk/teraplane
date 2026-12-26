package config

import (
	"strings"
	"testing"
)

const sessLimitsBase = `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`

func sessLimitsParse(t *testing.T, system string) *Config {
	t.Helper()
	c, err := Parse("t", sessLimitsBase+system)
	if err != nil {
		t.Fatalf("parse %q: %v", system, err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate %q: %v", system, err)
	}
	return c
}

// TestSessionLimitsParsePrint: both limits are optional, default to
// 1,048,576, take a scaled number, and come back out of the printer as they
// went in; a config without the block prints none.
func TestSessionLimitsParsePrint(t *testing.T) {
	for _, tc := range []struct {
		in             string
		dnat, pol      int
		wantDNAT, want int
		printed        string
	}{
		{"", 0, 0, SessionLimitDefault, SessionLimitDefault, ""},
		{"system { session-limits { lb-dnat 2048; } }", 2048, 0, 2048, SessionLimitDefault,
			"    session-limits {\n        lb-dnat 2048;\n    }\n"},
		{"system { session-limits { endpoint-policy 1; } }", 0, 1, SessionLimitDefault, 1,
			"    session-limits {\n        endpoint-policy 1;\n    }\n"},
		{"system { session-limits { lb-dnat 2m; endpoint-policy 67108864; } }", 2_000_000, 67108864, 2_000_000, 67108864,
			"    session-limits {\n        lb-dnat 2000000;\n        endpoint-policy 67108864;\n    }\n"},
	} {
		c := sessLimitsParse(t, tc.in)
		sl := c.System.SessionLimits
		if sl.LBDNAT != tc.dnat || sl.EndpointPolicy != tc.pol {
			t.Errorf("%q: parsed %+v, want lb-dnat %d endpoint-policy %d", tc.in, sl, tc.dnat, tc.pol)
		}
		if sl.LBDNATLimit() != tc.wantDNAT || sl.EndpointPolicyLimit() != tc.want {
			t.Errorf("%q: limits in effect %d and %d, want %d and %d", tc.in, sl.LBDNATLimit(), sl.EndpointPolicyLimit(), tc.wantDNAT, tc.want)
		}
		out := Print(c)
		if tc.printed == "" {
			if strings.Contains(out, "session-limits") {
				t.Errorf("%q: printed a session-limits block:\n%s", tc.in, out)
			}
		} else if !strings.Contains(out, tc.printed) {
			t.Errorf("%q: printed\n%s\nwant it to contain\n%s", tc.in, out, tc.printed)
		}
		again, err := Parse("t", out)
		if err != nil || again.System.SessionLimits != sl {
			t.Errorf("%q: the printed config parses to %+v (%v), want %+v", tc.in, again.System.SessionLimits, err, sl)
		}
		if clone := c.Clone(); clone.System.SessionLimits != sl {
			t.Errorf("%q: the clone has %+v", tc.in, clone.System.SessionLimits)
		}
	}
}

// TestSessionLimitsRefused: a limit is 1 to 67,108,864, and the block knows
// two statements.
func TestSessionLimitsRefused(t *testing.T) {
	for in, want := range map[string]string{
		"system { session-limits { lb-dnat 0; } }":                "must be 1..67108864",
		"system { session-limits { endpoint-policy 67108865; } }": "must be 1..67108864",
		"system { session-limits { lb-dnat 1g; } }":               "must be 1..67108864",
		"system { session-limits { lb-dnat -5; } }":               "lb-dnat",
		"system { session-limits { lb-dnat many; } }":             "lb-dnat",
		"system { session-limits { flows 5; } }":                  "unknown session-limits statement",
		"system { session-limits 5; }":                            "expected: session-limits {",
	} {
		_, err := Parse("t", sessLimitsBase+in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want one containing %q", in, err, want)
		}
	}
	c := sessLimitsParse(t, "")
	c.System.SessionLimits.LBDNAT = SessionLimitMax + 1
	c.System.SessionLimits.EndpointPolicy = -1
	err := Validate(c)
	if err == nil || !strings.Contains(err.Error(), "2 problems") || !strings.Contains(err.Error(), "system session-limits") {
		t.Errorf("a config with both limits out of range validates with: %v", err)
	}
}

// TestSessionLimitsDiffIsLive: any edit of the block is one change, never a
// port restart, with the limits in effect on both sides, also when a limit
// is deleted and goes back to the default, and when a default is written
// out: the text changed, and a commit must not answer "No changes."
func TestSessionLimitsDiffIsLive(t *testing.T) {
	none := sessLimitsParse(t, "")
	small := sessLimitsParse(t, "system { session-limits { lb-dnat 4096; endpoint-policy 8192; } }")
	one := sessLimitsParse(t, "system { session-limits { lb-dnat 4096; } }")
	written := sessLimitsParse(t, "system { session-limits { lb-dnat 1048576; } }")

	only := func(old, new *Config) Change {
		t.Helper()
		cs := Diff(old, new)
		if len(cs) != 1 || cs[0].Kind != KindSessionLimits {
			t.Fatalf("diff = %+v, want one session-limits change", cs)
		}
		c := cs[0]
		if c.PortRestart || c.RestartWhy != "" || c.Verb != Modify || c.Path != "system session-limits" {
			t.Fatalf("change = %+v, want a live modify of system session-limits", c)
		}
		if text := RenderPlan(cs); strings.Contains(text, "restart") {
			t.Fatalf("the plan mentions a restart:\n%s", text)
		}
		return c
	}
	if c := only(none, small); c.Old != "lb-dnat 1048576, endpoint-policy 1048576" || c.New != "lb-dnat 4096, endpoint-policy 8192" {
		t.Errorf("adding the block: %q -> %q", c.Old, c.New)
	}
	if c := only(small, one); c.New != "lb-dnat 4096, endpoint-policy 1048576" {
		t.Errorf("deleting one limit: %q -> %q", c.Old, c.New)
	}
	if c := only(small, none); c.New != "lb-dnat 1048576, endpoint-policy 1048576" {
		t.Errorf("deleting the block: %q -> %q", c.Old, c.New)
	}
	if c := only(none, written); c.Old != c.New {
		t.Errorf("writing out the default: %q -> %q, want the same limits on both sides", c.Old, c.New)
	}
	if cs := Diff(small, small.Clone()); len(cs) != 0 {
		t.Errorf("no edit: diff = %+v", cs)
	}
	text := RenderPlan(Diff(none, small))
	if want := "~ system session-limits  lb-dnat 1048576, endpoint-policy 1048576 -> lb-dnat 4096, endpoint-policy 8192\n"; !strings.Contains(text, want) {
		t.Errorf("plan:\n%s\nwant the line\n%s", text, want)
	}
}

// TestSessionLimitsSetDelete: the two limits can be set and deleted by path,
// one at a time or the block as a whole; a deleted limit is the default
// again, and a value the parser refuses is refused here too.
func TestSessionLimitsSetDelete(t *testing.T) {
	c := sessLimitsParse(t, "")
	apply := func(line string) {
		t.Helper()
		if err := ApplySet(c, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	want := func(when string, dnat, pol int) {
		t.Helper()
		if got := c.System.SessionLimits; got.LBDNAT != dnat || got.EndpointPolicy != pol {
			t.Fatalf("%s: %+v, want lb-dnat %d endpoint-policy %d", when, got, dnat, pol)
		}
	}
	apply("set system session-limits lb-dnat 4096")
	want("one set", 4096, 0)
	apply("set system session-limits endpoint-policy 2m")
	want("both set", 4096, 2_000_000)
	if text := Print(c); !strings.Contains(text, "    session-limits {\n        lb-dnat 4096;\n        endpoint-policy 2000000;\n    }\n") {
		t.Fatalf("printed:\n%s", text)
	}
	apply("delete system session-limits lb-dnat")
	want("one deleted", 0, 2_000_000)
	if c.System.SessionLimits.LBDNATLimit() != SessionLimitDefault {
		t.Fatal("a deleted limit is not the default")
	}
	apply("set system session-limits lb-dnat 1")
	apply("delete system session-limits")
	want("block deleted", 0, 0)
	apply("delete system session-limits endpoint-policy") // nothing there: fine

	for line, msg := range map[string]string{
		"set system session-limits lb-dnat 0":                "must be 1..67108864",
		"set system session-limits endpoint-policy 67108865": "must be 1..67108864",
		"set system session-limits lb-dnat":                  "usage: set system session-limits",
		"set system session-limits flows 5":                  "unknown system session-limits statement",
		"set system session-limits lb-dnat many":             "lb-dnat",
		"delete system session-limits lb-dnat 5":             "usage: delete system session-limits",
		"deactivate system session-limits":                   "activate/deactivate applies",
	} {
		if err := ApplySet(c, line); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: error %v, want one containing %q", line, err, msg)
		}
	}
	want("after the refused lines", 0, 0)
}

// TestScaledNumberDoesNotWrap: a number whose suffix takes it past 64 bits is
// refused as too large, before any range check: 18446744073709552k is 384
// after a multiplication that wraps, and 384 is a limit in range.
func TestScaledNumberDoesNotWrap(t *testing.T) {
	for _, in := range []string{"18446744073709552k", "18446744073710m", "18446744074g", "18446744073709551615k"} {
		if n, err := parseScaled(in); err == nil {
			t.Errorf("parseScaled(%q) = %d, want an error", in, n)
		}
	}
	for in, want := range map[string]uint64{
		"0": 0, "1": 1, "18446744073709551615": 18446744073709551615,
		"18446744073709551k": 18446744073709551000, "18446744073g": 18446744073000000000, "2m": 2_000_000,
	} {
		if n, err := parseScaled(in); err != nil || n != want {
			t.Errorf("parseScaled(%q) = %d, %v, want %d", in, n, err, want)
		}
	}
	const wrapped = "system { session-limits { lb-dnat 18446744073709552k; } }"
	if _, err := Parse("t", sessLimitsBase+wrapped); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("%q: error %v, want it refused as too large", wrapped, err)
	}
	c := sessLimitsParse(t, "")
	if err := ApplySet(c, "set system session-limits lb-dnat 18446744073709552k"); err == nil || c.System.SessionLimits.LBDNAT != 0 {
		t.Errorf("set with a wrapping number: error %v, limit %d", err, c.System.SessionLimits.LBDNAT)
	}
}
