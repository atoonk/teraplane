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
	for _, r := range redistributeRoutes(c, "main", listen, nil) {
		got = append(got, r.Prefix.String())
	}
	slices.Sort(got)
	want := []string{"198.51.100.0/24", "2001:db8:100::/48", "203.0.113.0/24"}
	if !slices.Equal(got, want) {
		t.Fatalf("originated %v, want %v", got, want)
	}
}
