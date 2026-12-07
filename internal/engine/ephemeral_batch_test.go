package engine

import (
	"net/netip"
	"testing"
)

// TestEphemeralBatch pins ephemeralBatchLocked, the one-settle path linux-cp
// imports through: edits apply in order, each failure is reported against its
// own index without stopping the rest, and the validation the single-route
// path does (unspecified next hop, unknown table, unknown source) still holds.
func TestEphemeralBatch(t *testing.T) {
	e, _ := lbTestEngine(t) // lan 10.0.0.1/24
	if err := e.RegisterEphemeral("lcp-test", 20, 0); err != nil {
		t.Fatal(err)
	}
	pfx := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	via := netip.MustParseAddr("10.0.0.2")
	changes := []ephChange{
		{source: "lcp-test", route: EphemeralRoute{Prefix: pfx("203.0.113.0/24"), NextHop: via}},
		{source: "nobody", route: EphemeralRoute{Prefix: pfx("192.0.2.0/24"), NextHop: via}},
		{source: "lcp-test", route: EphemeralRoute{Prefix: pfx("172.16.0.0/12"), NextHop: netip.MustParseAddr("0.0.0.0")}},
		{source: "lcp-test", table: "nosuch", route: EphemeralRoute{Prefix: pfx("172.17.0.0/16"), NextHop: via}},
		{source: "lcp-test", route: EphemeralRoute{Prefix: pfx("198.18.0.0/15"), NextHop: via}},
		{source: "lcp-test", del: true, prefix: pfx("198.18.0.0/15")},                                                         // added and withdrawn in one burst
		{source: "lcp-test", route: EphemeralRoute{Prefix: pfx("2001:db8:7::/48"), NextHop: netip.MustParseAddr("10.0.0.3")}}, // family mismatch
		{source: "lcp-test", route: EphemeralRoute{Prefix: pfx("100.64.0.0/10"), NextHop: via}},                               // after every failure
	}
	e.mu.Lock()
	errs := e.ephemeralBatchLocked(changes)
	e.mu.Unlock()
	wantErr := []bool{false, true, true, true, false, false, true, false}
	for i, w := range wantErr {
		if (errs[i] != nil) != w {
			t.Errorf("change %d: err = %v, want error %v", i, errs[i], w)
		}
	}
	got := map[netip.Prefix]bool{}
	e.mu.Lock()
	for _, en := range e.ribCandidatesAllTablesLocked() {
		if en.Source == "lcp-test" {
			got[en.Prefix] = true
		}
	}
	e.mu.Unlock()
	if !got[pfx("203.0.113.0/24")] {
		t.Error("the good route before the failures was not applied")
	}
	if got[pfx("198.18.0.0/15")] {
		t.Error("a route added and withdrawn in the same batch survived it")
	}
	if !got[pfx("100.64.0.0/10")] {
		t.Error("the good route after the failures was not applied")
	}
	if len(got) != 2 {
		t.Errorf("candidates %v, want exactly the two good routes", got)
	}
}
