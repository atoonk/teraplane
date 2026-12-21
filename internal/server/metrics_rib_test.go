package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/rib"
)

// The RIB families are what tells an operator that route changes have started
// to cost a full recomputation: the split by kind, and the time under the
// engine lock.
func TestRenderRIBMetrics(t *testing.T) {
	st := ribStatsAPI(rib.Stats{
		Fast: 1200, FastPrefixes: 4800, Full: 7, FullBase: 4, FullResolver: 3,
		FullTime: 2500 * time.Millisecond, LastFull: 400 * time.Millisecond,
		MaxFull: 900 * time.Millisecond, LastFullCause: "resolver main 10.0.0.0/8",
		NextHops: 12,
	})
	if st.Incremental != 1200 || st.IncrementalPrefixes != 4800 || st.Full != 7 ||
		st.FullSeconds != 2.5 || st.LastFullSeconds != 0.4 || st.MaxFullSeconds != 0.9 ||
		st.LastFullCause != "resolver main 10.0.0.0/8" || st.NextHops != 12 {
		t.Fatalf("ribStatsAPI lost a field: %+v", st)
	}
	out := renderMetrics(metricsSnapshot{version: "test", drops: map[string]uint64{}, rib: st})
	for _, w := range []string{
		"# TYPE teraplane_rib_settles_total counter",
		`teraplane_rib_settles_total{kind="incremental"} 1200`,
		`teraplane_rib_settles_total{kind="full-base"} 4`,
		`teraplane_rib_settles_total{kind="full-resolver"} 3`,
		"teraplane_rib_full_settle_seconds_total 2.5",
		"# TYPE teraplane_rib_full_settle_max_seconds gauge",
		"teraplane_rib_full_settle_max_seconds 0.9",
		"teraplane_rib_next_hops 12",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("metrics missing %q", w)
		}
	}
	// The verify counter belongs to a debugging switch: absent unless on.
	if strings.Contains(out, "teraplane_rib_verify") {
		t.Error("the verify family is exported with verify off")
	}
	st.VerifyOK, st.VerifyMismatch = 10, 1
	out = renderMetrics(metricsSnapshot{version: "test", drops: map[string]uint64{}, rib: st})
	if !strings.Contains(out, "teraplane_rib_verify_mismatch_total 1") {
		t.Error("the verify mismatch counter is missing with verify on")
	}
}

// GET /v1/rib/stats and /metrics report the same counters, and a route change
// that covers nobody's next hop shows up as one incremental settle in both.
func TestRIBStatsEndpoint(t *testing.T) {
	ts, e := ifMatchServer(t)
	read := func() api.RibStats {
		t.Helper()
		code, body := do(t, ts, "GET", "/v1/rib/stats", "", "", "")
		if code != 200 {
			t.Fatalf("GET /v1/rib/stats: %d %s", code, body)
		}
		var env api.Response
		var st api.RibStats
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			t.Fatalf("decode %q: %v", body, err)
		}
		if err := json.Unmarshal(env.Result, &st); err != nil {
			t.Fatalf("decode result %q: %v", env.Result, err)
		}
		return st
	}
	before := read()
	// The boot's connected subnet settled in scope: what depends on it,
	// not every table.
	if before.Incremental == 0 || before.Full != 0 {
		t.Fatalf("a booted engine with a connected subnet: %+v; want incremental settles and no full one", before)
	}
	if err := e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.EphemeralApply("bgp", []engine.EphemeralRoute{{
		Prefix: netip.MustParsePrefix("10.250.0.0/24"), NextHop: netip.MustParseAddr("10.1.0.9"),
	}}, false); err != nil {
		t.Fatal(err)
	}
	after := read()
	if after.Incremental != before.Incremental+1 || after.Full != before.Full {
		t.Fatalf("incremental %d -> %d, full %d -> %d; want one incremental settle",
			before.Incremental, after.Incremental, before.Full, after.Full)
	}
	if after.NextHops == 0 {
		t.Error("no tracked next hops with two routed prefixes")
	}
	// /metrics has its own listener; the handler is the same one.
	rec := httptest.NewRecorder()
	New(e, "test", slog.New(slog.DiscardHandler)).metricsHandler(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("GET /metrics: %d", rec.Code)
	}
	metrics := rec.Body.String()
	want := fmt.Sprintf(`teraplane_rib_settles_total{kind="incremental"} %d`, after.Incremental)
	if !strings.Contains(metrics, want) {
		t.Errorf("/metrics does not carry %q", want)
	}
}
