package server

import (
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// leakServer is a server over an engine with a real one-worker dataplane:
// interface a in main, interface b in table red, and main leaking b's subnet
// into red. The leak and red's connected route have the same prefix, which is
// the case where the table a question is asked in decides the answer.
func leakServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    b { driver afpacket; table red; address 10.2.0.1/24; }
}
routing {
    table main {
        route 10.2.0.0/24 { next-table red; }
        route 10.7.0.0/16 { next-table red; }
    }
    table red { }
}`)
	if err != nil {
		t.Fatal(err)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0, 0, 2})
	r, stop := runner.NewTestRunner(dp)
	t.Cleanup(stop)
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "a"}: 0, {Device: "b"}: 1}
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	r.CreateTable("red")
	red, ok := r.FibID("red")
	if !ok {
		t.Fatal("table red has no fib")
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.BindInterfaceV4Fib(1, red)
		dp.BindInterfaceV6Fib(1, red)
	})
	for dev, ifc := range cfg.Interfaces {
		for _, a := range ifc.Addrs {
			r.AddAddress(dev, 0, a)
		}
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

func getResult(t *testing.T, ts *httptest.Server, path string, into any) {
	t.Helper()
	code, body := do(t, ts, "GET", path, "", "", "")
	if code != 200 {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	var env api.Response
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	if err := json.Unmarshal(env.Result, into); err != nil {
		t.Fatalf("decode result %q: %v", env.Result, err)
	}
}

// TestLookupThroughALeak: a lookup that crosses a next-table route reports the
// route it ended on, in the table it ended in, with that route's source. The
// leak and the target's connected route share a prefix here; asked in the
// table the lookup started in, the origin came back as the leak's ("static").
func TestLookupThroughALeak(t *testing.T) {
	ts := leakServer(t)
	var lk api.RouteLookup
	getResult(t, ts, "/v1/state/lookup?ip=10.2.0.9", &lk)
	if lk.RIB == nil {
		t.Fatal("no RIB match for an address under the leak")
	}
	if b := lk.RIB.Best; lk.RIB.Prefix != "10.2.0.0/24" || b.NextTable != "red" ||
		b.Source != "static" || b.NextHop != "" || b.Discard {
		t.Errorf("RIB match = %s %+v, want the static leak 10.2.0.0/24 next-table red", lk.RIB.Prefix, b)
	}
	f := lk.FIB
	if f == nil || !f.Matched {
		t.Fatalf("FIB did not match: %+v", f)
	}
	if f.ViaTable != "red" || f.Prefix != "10.2.0.0/24" || f.Origin != "connected" || f.Interface != "b" || f.Discard {
		t.Errorf("FIB = %+v, want 10.2.0.0/24 connected on b via table red", *f)
	}

	// Asked in red directly: the same route, no leak crossed.
	var direct api.RouteLookup
	getResult(t, ts, "/v1/state/lookup?ip=10.2.0.9&table=red", &direct)
	if f := direct.FIB; f == nil || !f.Matched || f.ViaTable != "" || f.Origin != "connected" || f.Prefix != "10.2.0.0/24" {
		t.Errorf("FIB in red = %+v, want 10.2.0.0/24 connected and no via-table", f)
	}
	if direct.RIB == nil || direct.RIB.Best.NextTable != "" || direct.RIB.Best.Source != "connected" {
		t.Errorf("RIB in red = %+v, want the connected route", direct.RIB)
	}

	// A leak into a table with no route for the address: the RIB has the
	// leak, the FIB has nothing to forward on.
	var miss api.RouteLookup
	getResult(t, ts, "/v1/state/lookup?ip=10.7.1.1", &miss)
	if miss.RIB == nil || miss.RIB.Best.NextTable != "red" || miss.RIB.Prefix != "10.7.0.0/16" {
		t.Errorf("RIB = %+v, want the leak 10.7.0.0/16 next-table red", miss.RIB)
	}
	if miss.FIB == nil || miss.FIB.Matched {
		t.Errorf("FIB = %+v, want no match: red has no route for 10.7.1.1", miss.FIB)
	}
}

// TestRIBListShowsALeak: GET /v1/rib reports a next-table route as one, with
// its target and nothing that reads as a next hop or a discard.
func TestRIBListShowsALeak(t *testing.T) {
	ts := leakServer(t)
	var ents []api.RibEntry
	getResult(t, ts, "/v1/rib?table=main", &ents)
	leaks := 0
	for _, e := range ents {
		if e.NextTable == "" {
			continue
		}
		leaks++
		if e.NextTable != "red" || e.Source != "static" || e.Status != "active" ||
			e.NextHop != "" || e.Discard || e.Interface != "" || e.Table != "main" {
			t.Errorf("leak entry = %+v", e)
		}
	}
	if leaks != 2 {
		t.Errorf("%d next-table entries in main, want 2: %+v", leaks, ents)
	}
	var red []api.RibEntry
	getResult(t, ts, "/v1/rib?table=red", &red)
	for _, e := range red {
		if e.NextTable != "" {
			t.Errorf("table red holds a next-table entry: %+v", e)
		}
	}
	if len(red) == 0 {
		t.Error("table red lists no routes; its connected subnet is missing")
	}
}
