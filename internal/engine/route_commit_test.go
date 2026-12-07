package engine

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// TestCommitPreservesECMPNextHops: a route committed with several next-hops (the
// imperative route API / a candidate edit) must install ALL of them into the RIB.
// Regression for the commit-diff apply path collapsing a multipath route to its
// first next-hop — the boot path carried NextHops but applyChange rebuilt the RIB
// entry from the diff's primary next-hop alone (synthetic-e2e scenario 82).
func TestCommitPreservesECMPNextHops(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    b { driver afpacket; address 10.2.0.1/24; }
    c { driver afpacket; address 10.3.0.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{}
	e := New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)

	hops := []netip.Addr{
		netip.MustParseAddr("10.1.0.2"),
		netip.MustParseAddr("10.2.0.2"),
		netip.MustParseAddr("10.3.0.2"),
	}
	pfx := netip.MustParsePrefix("10.9.0.0/24")
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[pfx] = config.Route{NextHop: hops[0], NextHops: hops}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(CommitOpts{Comment: "add ecmp"}); err != nil {
		t.Fatal(err)
	}

	m, ok := e.rib.Lookup("main", netip.MustParseAddr("10.9.0.5"))
	if !ok {
		t.Fatal("route 10.9.0.0/24 not in the RIB after commit")
	}
	if len(m.Best.NextHops) != 3 {
		t.Fatalf("committed ECMP route collapsed: got %d next-hop(s), want 3 (%v)",
			len(m.Best.NextHops), m.Best.NextHops)
	}
}
