package engine

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// TestRedistributeStaticIncludesDiscard: `redistribute static` originates a
// discard aggregate, the ordinary way an ISP announces its space, alongside
// next-hop statics; a next-table leak is not originated.
func TestRedistributeStaticIncludesDiscard(t *testing.T) {
	c, err := config.Parse("t", `
interfaces { eth0 { driver afpacket; address 192.0.2.1/24; address 2001:db8:1::1/64; } }
routing {
    table main {
        route 198.51.100.0/24   { discard; }
        route 2001:db8:100::/48 { discard; }
        route 203.0.113.0/24    { next-hop 192.0.2.9; }
        route 10.0.0.0/8        { next-table other; }
    }
    table other { }
    bgp { local-as 64500; router-id 192.0.2.1; redistribute static; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	listen := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8:1::1/64")}
	var got []string
	for _, r := range redistributeRoutes(c, "main", listen, nil, nil, nil, nil) {
		got = append(got, r.Prefix.String())
	}
	slices.Sort(got)
	want := []string{"198.51.100.0/24", "2001:db8:100::/48", "203.0.113.0/24"}
	if !slices.Equal(got, want) {
		t.Fatalf("originated %v, want %v", got, want)
	}
}

// `redistribute static` announces a route with bfd while it has a usable
// next-hop, as it is installed: one with none is not announced (it would draw
// traffic this router drops); one with some is. A route without bfd is
// announced whatever its next-hop's session says.
func TestRedistributeStaticFollowsBFD(t *testing.T) {
	c, err := config.Parse("t", `
interfaces { eth0 { driver afpacket; address 192.0.2.1/24; } }
routing {
    table main {
        route 198.51.100.0/24 { next-hop 192.0.2.2; bfd; }
        route 198.51.101.0/24 { next-hop 192.0.2.2; next-hop 192.0.2.3; bfd; }
        route 203.0.113.0/24  { next-hop 192.0.2.2; }
    }
    bgp { local-as 64500; router-id 192.0.2.1; redistribute static; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	listen := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}
	up := map[string]bool{"192.0.2.3": true} // 192.0.2.2's session is down
	usable := func(table string, nh netip.Addr) bool { return table == "main" && up[nh.String()] }
	var got []string
	for _, r := range redistributeRoutes(c, "main", listen, nil, usable, nil, nil) {
		got = append(got, r.Prefix.String())
	}
	slices.Sort(got)
	if want := []string{"198.51.101.0/24", "203.0.113.0/24"}; !slices.Equal(got, want) {
		t.Fatalf("originated %v, want %v", got, want)
	}
}
