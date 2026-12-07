package engine

import (
	"net/netip"
	"testing"
)

// TestActiveSourcesNamesTheInstallingProtocol pins that a protocol-learned
// route reports the SOURCE that installed it, not the adjacency kind it
// happens to resolve through.
//
// This is the reporting half of a physical-lab failover investigation: the
// dataplane derives origin from the adjacency, where everything that is not
// connected or local falls through to "static". A BGP-learned service prefix
// therefore rendered as `static` in `show routes` -- on precisely the row an
// operator reads to decide whether a failover has happened.
func TestActiveSourcesNamesTheInstallingProtocol(t *testing.T) {
	e, _ := lbTestEngine(t)
	if err := e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatalf("register: %v", err)
	}
	// Next-hop inside the harness's connected 10.0.0.0/24, so it resolves and
	// the candidate actually wins selection.
	if err := e.EphemeralApply("bgp", []EphemeralRoute{{
		Prefix:  netip.MustParsePrefix("10.250.0.0/24"),
		NextHop: netip.MustParseAddr("10.0.0.2"),
	}}, false); err != nil {
		t.Fatalf("apply: %v", err)
	}

	src := e.RIB().ActiveSources("main")
	if got := src["10.250.0.0/24"]; got != "bgp" {
		t.Fatalf("BGP-learned route reports origin %q, want \"bgp\"", got)
	}
	// The connected mirror must keep its own identity rather than being
	// swept up by the same override.
	if got := src["10.0.0.0/24"]; got != "connected" {
		t.Fatalf("connected route reports origin %q, want \"connected\"", got)
	}
}

// TestActiveSourcesOmitsShadowedCandidates pins that the map names the winner
// only. A shadowed candidate still sits in the RIB; reporting its source would
// trade one wrong origin for another.
func TestActiveSourcesOmitsShadowedCandidates(t *testing.T) {
	e, _ := lbTestEngine(t)
	// Two sources for one prefix: lower distance wins.
	if err := e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatalf("register bgp: %v", err)
	}
	if err := e.RegisterEphemeral("ospf", 110, 0); err != nil {
		t.Fatalf("register ospf: %v", err)
	}
	pfx := netip.MustParsePrefix("10.251.0.0/24")
	nh := netip.MustParseAddr("10.0.0.2")
	if err := e.EphemeralApply("ospf", []EphemeralRoute{{Prefix: pfx, NextHop: nh}}, false); err != nil {
		t.Fatalf("apply ospf: %v", err)
	}
	if err := e.EphemeralApply("bgp", []EphemeralRoute{{Prefix: pfx, NextHop: nh}}, false); err != nil {
		t.Fatalf("apply bgp: %v", err)
	}
	if got := e.RIB().ActiveSources("main")[pfx.String()]; got != "bgp" {
		t.Fatalf("origin %q, want the winning source \"bgp\"", got)
	}
}
