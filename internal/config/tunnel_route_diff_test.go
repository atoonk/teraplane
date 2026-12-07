package config

import (
	"fmt"
	"strings"
	"testing"
)

// A route into a tunnel interface is a route like the others: a change to one
// is a route change (KindRoute), applied through the RIB. It used to be the
// tunnel reconcile's (KindTunnel for GRE, KindWireguard for wireguard), which
// reprogrammed every tunnel route when one changed, and which a move of a
// route from one tunnel to another did not show as a change to the route.

func trdConfig(t *testing.T, routes string) *Config {
	t.Helper()
	text := `interfaces {
    p0 { driver afpacket; address 10.0.9.1/24; }
    gre1 { tunnel { source 10.0.9.1; destination 10.0.9.2; } }
    gre2 { tunnel { source 10.0.9.1; destination 10.0.9.3; } }
    wg0 {
        driver wireguard;
` + wgValidBlock() + `
        address 10.9.0.1/24;
    }
}
routing { table main { ` + routes + ` } }`
	text = strings.Replace(text, "listen-address 192.0.2.1;", "listen-address 10.0.9.1;", 1)
	c, err := Parse("t", text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("not a valid configuration: %v", err)
	}
	return c
}

func trdChanges(t *testing.T, from, to string) []string {
	t.Helper()
	var out []string
	for _, c := range Diff(trdConfig(t, from), trdConfig(t, to)) {
		out = append(out, fmt.Sprintf("%s %s %s %q -> %q restart=%v", c.Kind, c.Verb, c.Path, c.Old, c.New, c.PortRestart))
	}
	return out
}

func TestTunnelRouteChangeIsARouteChange(t *testing.T) {
	const (
		gre1    = "route 10.6.0.0/24 { tunnel gre1; }"
		gre2    = "route 10.6.0.0/24 { tunnel gre2; }"
		wg      = "route 10.6.0.0/24 { tunnel wg0; }"
		nexthop = "route 10.6.0.0/24 { next-hop 10.0.9.7; }"
		discard = "route 10.6.0.0/24 { discard; }"
		path    = "route main 10.6.0.0/24"
	)
	for _, tc := range []struct{ name, from, to, want string }{
		{"a GRE route appears", "", gre1, `route add ` + path + ` "" -> "tunnel gre1" restart=false`},
		{"a GRE route goes", gre1, "", `route delete ` + path + ` "tunnel gre1" -> "" restart=false`},
		{"a route moves to another tunnel", gre1, gre2, `route modify ` + path + ` "tunnel gre1" -> "tunnel gre2" restart=false`},
		{"a next-hop route becomes a tunnel route", nexthop, gre1, `route modify ` + path + ` "via 10.0.9.7" -> "tunnel gre1" restart=false`},
		{"a tunnel route becomes a discard", gre1, discard, `route modify ` + path + ` "tunnel gre1" -> "discard" restart=false`},
		{"a wireguard route appears", "", wg, `route add ` + path + ` "" -> "tunnel wg0" restart=false`},
		{"a wireguard route goes", wg, "", `route delete ` + path + ` "tunnel wg0" -> "" restart=false`},
		{"a route moves from GRE to wireguard", gre1, wg, `route modify ` + path + ` "tunnel gre1" -> "tunnel wg0" restart=false`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := trdChanges(t, tc.from, tc.to)
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("changes:\n  got\n    %s\n  want\n    %s", strings.Join(got, "\n    "), tc.want)
			}
		})
	}
	// and the same configuration twice is no change
	both := gre1 + " route 10.7.0.0/24 { tunnel wg0; }"
	if got := trdChanges(t, both, both); len(got) != 0 {
		t.Errorf("an unchanged configuration: %v", got)
	}
}
