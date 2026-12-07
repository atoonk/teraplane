package config

import (
	"strings"
	"testing"
)

// A GRE tunnel is unnumbered. `address` on one was accepted and did nothing:
// no connected route, nothing answering on it. A static route with a next hop
// in that subnet then committed cleanly and dropped every packet.
func TestGRETunnelTakesNoAddress(t *testing.T) {
	const base = `
interfaces {
    wan0 { driver afpacket; address 192.0.2.1/24; }
    gre0 { tunnel { source 192.0.2.1; destination 192.0.2.2; } %s }
}
routing { table main { route 10.2.0.0/24 { tunnel gre0; } } }
`
	c, err := Parse("t", strings.Replace(base, "%s", "", 1))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("an unnumbered GRE tunnel must validate: %v", err)
	}
	for _, a := range []string{"address 10.9.0.1/30;", "address 2001:db8:9::1/64;"} {
		c, err := Parse("t", strings.Replace(base, "%s", a, 1))
		if err != nil {
			t.Fatalf("%s: parse: %v", a, err)
		}
		err = Validate(c.Effective())
		if err == nil || !strings.Contains(err.Error(), "unnumbered") {
			t.Errorf("%s on a GRE tunnel: got %v, want it refused as unnumbered", a, err)
		}
	}
}
