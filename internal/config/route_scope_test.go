package config

import (
	"strings"
	"testing"
)

// A static route for an IPv6 link-local or multicast prefix is refused: no
// table is consulted for that traffic, and a /128 for the router's own
// link-local address sat over the local entry. The routes around them (a
// default, a global prefix, IPv4 link-local, which cloud metadata uses) are
// untouched.
func TestStaticRouteScopeRefused(t *testing.T) {
	const head = `interfaces { a { driver afpacket; address 2001:db8:1::1/64; address 10.0.0.1/24; } }
routing { table main { `
	for _, tc := range []struct {
		name, route, wantErr string
	}{
		{"link-local host", "route fe80::1/128 { next-hop 2001:db8:1::2; }", "link-local prefix cannot be a route"},
		{"link-local subnet", "route fe80::/64 { next-hop 2001:db8:1::2; }", "link-local prefix cannot be a route"},
		{"link-local discard", "route fe80::/10 { discard; }", "link-local prefix cannot be a route"},
		{"multicast host", "route ff02::1/128 { next-hop 2001:db8:1::2; }", "multicast prefix cannot be a route"},
		{"multicast discard", "route ff00::/8 { discard; }", "multicast prefix cannot be a route"},
		{"default", "route ::/0 { next-hop 2001:db8:1::2; }", ""},
		{"a prefix that contains fe80::/10", "route fe00::/7 { discard; }", ""},
		{"global", "route 2001:db8:9::/48 { next-hop 2001:db8:1::2; }", ""},
		{"ipv4 link-local", "route 169.254.169.254/32 { next-hop 10.0.0.2; }", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", head+tc.route+" } }\n")
			if err == nil {
				err = Validate(c)
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("accepted; want an error naming %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not say %q", err, tc.wantErr)
			}
		})
	}
}
