package runner

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// The sources change when a (prefix, table, external) is removed, moved or
// added; the session walk runs only then, not for a reorder.
func TestNATSourcesChanged(t *testing.T) {
	mk := func(nat string) *config.Config {
		c, err := config.Parse("t", `interfaces { p0 { driver afpacket; address 10.0.0.1/8; nat inside; } p1 { driver afpacket; address 203.0.113.1/24; nat outside; } }
routing { table main { } table blue { } }
nat { `+nat+` }`)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	two := mk(`masquerade m { from 10.0.0.0/24; from 10.1.0.0/24; to 203.0.113.1; }`)
	for _, c := range []struct {
		name string
		cur  *config.Config
		want bool
	}{
		{"same", mk(`masquerade m { from 10.1.0.0/24; from 10.0.0.0/24; to 203.0.113.1; }`), false},
		{"a range added (it can win the first match)", mk(`masquerade m { from 10.0.0.0/24; from 10.1.0.0/24; from 10.2.0.0/24; to 203.0.113.1; }`), true},
		{"a range moved to a rule with another to", mk(`masquerade m { from 10.0.0.0/24; to 203.0.113.1; } masquerade n { from 10.1.0.0/24; to 203.0.113.2; }`), true},
		{"a range moved to another table", mk(`masquerade m { from 10.0.0.0/24; to 203.0.113.1; } masquerade n { from 10.1.0.0/24; to 203.0.113.1; in-table blue; }`), true},
		{"a range removed", mk(`masquerade m { from 10.0.0.0/24; to 203.0.113.1; }`), true},
		{"scoped to a table", mk(`masquerade m { from 10.0.0.0/24; from 10.1.0.0/24; to 203.0.113.1; in-table blue; }`), true},
	} {
		if got := natSourcesChanged(two, c.cur); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Two rules naming one prefix with different externals: deleting either is a
// change, every time (a map from prefix to target kept one of them at random).
func TestNATSourcesChangedSharedPrefix(t *testing.T) {
	mk := func(nat string) *config.Config {
		c, err := config.Parse("t", `interfaces { p0 { driver afpacket; address 10.0.0.1/8; nat inside; } p1 { driver afpacket; address 203.0.113.1/24; nat outside; } }
routing { table main { } }
nat { `+nat+` }`)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	prev := mk(`masquerade m { from 10.0.0.0/24; to 203.0.113.1; } masquerade n { from 10.0.0.0/24; to 203.0.113.2; }`)
	for i := range 50 {
		if !natSourcesChanged(prev, mk(`masquerade n { from 10.0.0.0/24; to 203.0.113.2; }`)) ||
			!natSourcesChanged(prev, mk(`masquerade m { from 10.0.0.0/24; to 203.0.113.1; }`)) {
			t.Fatalf("try %d: deleting one of two rules on one prefix was not a change", i)
		}
	}
}

// Rules are matched in name order: renaming one, or two rules swapping their
// externals, changes which wins for a host though no (prefix, external) pair
// changes. Both are a change.
func TestNATSourcesChangedFirstMatchOrder(t *testing.T) {
	mk := func(nat string) *config.Config {
		c, err := config.Parse("t", `interfaces { p0 { driver afpacket; address 10.0.0.1/8; nat inside; } p1 { driver afpacket; address 203.0.113.1/24; nat outside; } }
routing { table main { } }
nat { `+nat+` }`)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	prev := mk(`masquerade m { from 10.0.0.0/24; to 203.0.113.1; } masquerade n { from 10.0.0.0/24; to 203.0.113.2; }`)
	for name, cur := range map[string]string{
		"rename": `masquerade z { from 10.0.0.0/24; to 203.0.113.1; } masquerade n { from 10.0.0.0/24; to 203.0.113.2; }`,
		"swap":   `masquerade m { from 10.0.0.0/24; to 203.0.113.2; } masquerade n { from 10.0.0.0/24; to 203.0.113.1; }`,
	} {
		if !natSourcesChanged(prev, mk(cur)) {
			t.Errorf("%s: not a change", name)
		}
	}
	if natSourcesChanged(prev, mk(`masquerade n { from 10.0.0.0/24; to 203.0.113.2; } masquerade m { from 10.0.0.0/24; to 203.0.113.1; }`)) {
		t.Error("the same rules written in another order is a change")
	}
}
