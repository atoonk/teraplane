package server

import (
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// tunnelServer is a server over an engine with a real one-worker dataplane:
// interface a, a GRE tunnel g1 over it, a route into the tunnel, and a route
// whose next hop lies inside that route.
func tunnelServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    g1 { tunnel { source 10.1.0.1; destination 10.1.0.9; } }
}
routing {
    table main {
        route 10.9.0.0/16 { tunnel g1; }
        route 10.44.0.0/16 { next-hop 10.1.0.7; }
    }
}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatal(err)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	r, stop := runner.NewTestRunner(dp)
	t.Cleanup(stop)
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "a"}: 0}
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	r.SetGRE(cfg) // the tunnel, which a boot creates before the RIB's first push
	for _, a := range cfg.Interfaces["a"].Addrs {
		r.AddAddress("a", 0, a)
	}
	e := engine.New(cfg, r, "", t.TempDir())
	t.Cleanup(e.Close)
	t.Cleanup(func() { // a worker contains a command that panics
		var n uint64
		r.Exec(func(dp *dataplane.Dataplane) { n += dp.Panics })
		if n != 0 {
			t.Errorf("%d command(s) panicked on the worker and were contained", n)
		}
	})
	s := New(e, "test", slog.New(slog.DiscardHandler))
	ts := httptest.NewServer(s.middleware(s.mux()))
	t.Cleanup(ts.Close)
	return ts
}

// TestRIBListShowsATunnelRoute: GET /v1/rib reports a route into a tunnel
// interface as one, with the tunnel's name and nothing that reads as a next
// hop, a discard or a leak. Before the RIB held these routes the list did not
// have them at all.
func TestRIBListShowsATunnelRoute(t *testing.T) {
	ts := tunnelServer(t)
	var ents []api.RibEntry
	getResult(t, ts, "/v1/rib?table=main", &ents)
	tunnels := 0
	for _, e := range ents {
		if e.Prefix == "10.44.0.0/16" && (e.Tunnel != "" || e.NextHop != "10.1.0.7") {
			t.Errorf("the next-hop route = %+v", e)
		}
		if e.Tunnel == "" {
			continue
		}
		tunnels++
		if e.Prefix != "10.9.0.0/16" || e.Tunnel != "g1" || e.Source != "static" || e.Status != "active" ||
			e.NextHop != "" || e.Discard || e.NextTable != "" || e.Table != "main" || e.Reason != "" {
			t.Errorf("tunnel entry = %+v", e)
		}
	}
	if tunnels != 1 {
		t.Errorf("%d tunnel entries in main, want 1: %+v", tunnels, ents)
	}
}

// TestLookupIntoATunnel: a lookup for an address under a tunnel route reports
// the route in the RIB and the tunnel interface in the FIB.
func TestLookupIntoATunnel(t *testing.T) {
	ts := tunnelServer(t)
	var lk api.RouteLookup
	getResult(t, ts, "/v1/state/lookup?ip=10.9.1.1", &lk)
	if lk.RIB == nil {
		t.Fatal("no RIB match for an address under the tunnel route")
	}
	if b := lk.RIB.Best; lk.RIB.Prefix != "10.9.0.0/16" || b.Tunnel != "g1" || b.Source != "static" ||
		b.Status != "active" || b.NextHop != "" || b.Discard || b.NextTable != "" {
		t.Errorf("RIB match = %s %+v, want the static route 10.9.0.0/16 tunnel g1", lk.RIB.Prefix, b)
	}
	f := lk.FIB
	if f == nil || !f.Matched {
		t.Fatalf("FIB did not match: %+v", f)
	}
	if f.Prefix != "10.9.0.0/16" || f.Origin != "static" || f.Interface != "g1" || !f.Resolved ||
		f.NextHop != "" || f.Discard || f.ViaTable != "" {
		t.Errorf("FIB = %+v, want 10.9.0.0/16 static on g1, resolved", *f)
	}

	// The route beside it is not a tunnel route.
	var other api.RouteLookup
	getResult(t, ts, "/v1/state/lookup?ip=10.44.1.1", &other)
	if other.RIB == nil || other.RIB.Best.Tunnel != "" || other.RIB.Best.NextHop != "10.1.0.7" {
		t.Errorf("RIB = %+v, want the next-hop route 10.44.0.0/16", other.RIB)
	}
	if f := other.FIB; f == nil || !f.Matched || f.Interface != "a" {
		t.Errorf("FIB = %+v, want 10.44.0.0/16 on a", f)
	}
}
