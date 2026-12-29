package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const bgpSecureHead = `
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } eth1 { driver afpacket; address 10.255.0.1/24; } }
routing { bgp { local-as 65001; router-id 10.0.0.1; `

// The settings that protect a session, and a group's ranges, read back as they
// are printed and as they are set, and reach the neighbors they are for.
func TestBGPSecurityAndRangesRoundTrip(t *testing.T) {
	c, err := Parse("test", bgpSecureHead+`
    group leaf { peer-as 65002; password s3cr3t; ttl-security 1; listen-range 10.0.0.128/25 10.0.0.64/26 limit 9; }
    neighbor 10.0.0.2 { group leaf; }
    neighbor 10.0.0.3 { peer-as 65003; password other; ttl-security 2; }
} }`)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	again, err := Parse("again", Print(c))
	if err != nil {
		t.Fatalf("%v\n%s", err, Print(c))
	}
	if !reflect.DeepEqual(c.Routing.BGP, again.Routing.BGP) {
		t.Fatalf("changed by printing:\n%s", Print(c))
	}
	for _, n := range c.Routing.BGP.Expanded().Neighbors {
		if n.MD5Key == "" || n.TTLSecurity == 0 || len(n.ListenRanges) != 0 {
			t.Errorf("neighbor has %+v", n)
		}
	}
	for _, l := range []string{"set routing bgp group leaf listen-range 10.0.0.0/24 limit 5",
		"set routing bgp neighbor 10.0.0.3 password next", "delete routing bgp neighbor 10.0.0.3 ttl-security",
		"delete routing bgp group leaf password"} {
		if err := ApplySet(again, l); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	g, n := again.Routing.BGP.Groups["leaf"], again.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.3")]
	if len(g.ListenRanges) != 1 || g.ListenLimit != 5 || g.MD5Key != "" || n.MD5Key != "next" || n.TTLSecurity != 0 {
		t.Errorf("set: group %+v, neighbor %+v", g, n)
	}
	if !c.BearsSecrets() {
		t.Error("the passwords are not seen as secrets")
	}
	if p := Print(Redact(c)); strings.Contains(p, "s3cr3t") || strings.Contains(p, "other") {
		t.Errorf("not redacted:\n%s", p)
	}
}

func TestBGPSecurityAndRangesRefused(t *testing.T) {
	for body, want := range map[string]string{
		`neighbor 10.0.0.2 { peer-as 1; ttl-security 255; }`:                                               "want 1-254",
		`neighbor 10.0.0.2 { peer-as 1; password ` + strings.Repeat("x", 81) + `; }`:                       "password is",
		`neighbor 10.0.0.2 { peer-as 1; listen-range 10.0.0.0/24; }`:                                       "setting of a group",
		`group g { listen-range 10.0.0.0/24; }`:                                                            "needs a peer-as",
		`group g { peer-as 1; listen-range 10.9.0.0/24; }`:                                                 "no address in table main",
		`group g { peer-as 1; listen-range 10.9.0.0/24; local-address 10.8.0.1; }`:                         "not a configured",
		`group g { peer-as 1; listen-range 10.0.0.0/24 limit 0; }`:                                         "bad limit",
		`group g { peer-as 1; listen-range limit 5; }`:                                                     "expected: listen-range",
		`group g { peer-as 1; listen-range 10.0.0.0/24; } group h { peer-as 2; listen-range 10.0.0.0/24;}`: "also group",
		`group g { peer-as 2; route-reflector-client; listen-range 10.0.0.0/24; }`:                         "bgp group g: route-reflector-client",
	} {
		c, err := Parse("test", bgpSecureHead+body+" } }")
		if err == nil {
			err = Validate(c)
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n  got %v, want %q", body, err, want)
		}
	}
	c, err := Parse("test", bgpSecureHead+`group g { peer-as 65001; listen-range 10.9.0.0/24; local-address 10.255.0.1; } } }`)
	if err == nil {
		err = Validate(c)
	}
	if err != nil {
		t.Errorf("a range that is not connected, with a local-address: %v", err)
	}
}
