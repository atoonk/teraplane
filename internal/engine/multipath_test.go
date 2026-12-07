package engine

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// Multipath import (docs/DESIGN-IBF.md): a dynamic source may hand the RIB
// several next-hops for one prefix. Before this, every dynamic source could
// express exactly one, so an ECMP route from a routing daemon reached the
// dataplane not as one path but as none.

func mpTestEngine(t *testing.T) *Engine {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces {
    wan0 { driver afpacket; address 192.0.2.1/24; }
    wan1 { driver afpacket; address 198.51.100.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	if err := e.RegisterEphemeral("test", 20, 0); err != nil {
		t.Fatal(err)
	}
	return e
}

func mpAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestEphemeralMultipathReachesTheRIB(t *testing.T) {
	e := mpTestEngine(t)
	pfx := netip.MustParsePrefix("203.0.113.0/24")
	hops := []netip.Addr{mpAddr(t, "192.0.2.2"), mpAddr(t, "198.51.100.2")}
	if err := e.EphemeralApply("test", []EphemeralRoute{{
		Prefix: pfx, NextHop: hops[0], NextHops: hops, Weights: []uint16{3, 1},
	}}, true); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var got *rib.Entry
	for _, c := range e.rib.Candidates("main") {
		if c.Prefix == pfx {
			c := c
			got = &c
			break
		}
	}
	if got == nil {
		t.Fatal("the multipath route never reached the RIB")
	}
	if len(got.NextHops) != 2 || got.NextHops[0] != hops[0] || got.NextHops[1] != hops[1] {
		t.Fatalf("next-hops did not survive: %+v", got.NextHops)
	}
	if len(got.Weights) != 2 || got.Weights[0] != 3 {
		t.Fatalf("weights did not survive: %+v", got.Weights)
	}
	// The single-path view still works, so every consumer that reads NextHop
	// alone behaves exactly as before.
	if got.NextHop != hops[0] {
		t.Fatalf("NextHop should be the first hop, got %s", got.NextHop)
	}
}

// A bad second next-hop must not slip in behind a good first one.
func TestEphemeralMultipathValidatesEveryHop(t *testing.T) {
	e := mpTestEngine(t)
	pfx := netip.MustParsePrefix("203.0.113.0/24")
	good := mpAddr(t, "192.0.2.2")
	for _, tc := range []struct {
		name string
		hops []netip.Addr
		wts  []uint16
	}{
		{"unspecified hop", []netip.Addr{good, mpAddr(t, "0.0.0.0")}, nil},
		{"family mismatch", []netip.Addr{good, mpAddr(t, "2001:db8::1")}, nil},
		{"weight count", []netip.Addr{good, mpAddr(t, "198.51.100.2")}, []uint16{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := e.EphemeralApply("test", []EphemeralRoute{{
				Prefix: pfx, NextHop: tc.hops[0], NextHops: tc.hops, Weights: tc.wts,
			}}, true)
			if err == nil {
				t.Fatal("expected the batch to be refused")
			}
		})
	}
}

// Single-path routes must be untouched by any of this.
func TestEphemeralSinglePathUnchanged(t *testing.T) {
	e := mpTestEngine(t)
	pfx := netip.MustParsePrefix("203.0.113.0/24")
	nh := mpAddr(t, "192.0.2.2")
	if err := e.EphemeralApply("test", []EphemeralRoute{{Prefix: pfx, NextHop: nh}}, true); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.rib.Candidates("main") {
		if c.Prefix == pfx {
			if len(c.NextHops) != 0 {
				t.Fatalf("a single-path route must carry no multipath set: %+v", c.NextHops)
			}
			if c.NextHop != nh {
				t.Fatalf("next-hop %s, want %s", c.NextHop, nh)
			}
			return
		}
	}
	t.Fatal("route missing")
}
