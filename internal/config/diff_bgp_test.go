package config

import (
	"strings"
	"testing"
)

// The plan line for a bgp edit read the same on both sides unless the AS, the
// router-id or the neighbor count changed, and never said that a commit would
// restart the speaker. It names what changed and what it costs.
func TestBGPPlanLineSaysWhatChangedAndWhatItCosts(t *testing.T) {
	const tmpl = `interfaces { a { driver afpacket; address 10.0.0.1/24; } }
routing { bgp {
    local-as 65001; router-id 10.0.0.1; %MP%
    filter f { permit 10.0.0.0/8 orlonger; %RULE% }
    neighbor 10.0.0.2 { peer-as 65002; import f; export f; %N2% }
    neighbor 10.0.0.3 { peer-as 65003; import f; export f; }
} }
`
	build := func(mp, rule, n2 string) *Config {
		t.Helper()
		text := strings.NewReplacer("%MP%", mp, "%RULE%", rule, "%N2%", n2).Replace(tmpl)
		c, err := Parse("t", text)
		if err == nil {
			err = Validate(c)
		}
		if err != nil {
			t.Fatalf("config:\n%s\n%v", text, err)
		}
		return c
	}
	bgpLine := func(old, new *Config) *Change {
		t.Helper()
		for _, ch := range Diff(old, new) {
			if ch.Kind == KindBGP {
				c := ch
				return &c
			}
		}
		return nil
	}
	base := build("", "", "")
	if ch := bgpLine(base, build("", "", "")); ch != nil {
		t.Fatalf("no edit, and a bgp line: %+v", ch)
	}
	for _, tc := range []struct {
		name          string
		mp, rule, n2  string
		want, wantNot []string
	}{
		{"multipath", "multipath;", "", "",
			[]string{"changed: multipath on", "the speaker restarts: every session resets"}, nil},
		{"a filter rule", "", "permit 192.0.2.0/24;", "",
			[]string{"changed: filter f"}, []string{"restarts", "resets"}},
		{"a prefix limit", "", "", "max-prefix 100;",
			[]string{"changed: neighbor 10.0.0.2 (its session resets)"}, []string{"restarts", "10.0.0.3"}},
		{"a neighbor's name", "", "", "name transit;",
			[]string{"changed: neighbor 10.0.0.2"}, []string{"restarts", "resets"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := bgpLine(base, build(tc.mp, tc.rule, tc.n2))
			if ch == nil {
				t.Fatal("no bgp line for a bgp edit")
			}
			if ch.Old == ch.New {
				t.Errorf("both sides read %q", ch.Old)
			}
			for _, w := range tc.want {
				if !strings.Contains(ch.New, w) {
					t.Errorf("the line %q does not say %q", ch.New, w)
				}
			}
			for _, w := range tc.wantNot {
				if strings.Contains(ch.New, w) {
					t.Errorf("the line %q says %q", ch.New, w)
				}
			}
		})
	}
}
