package engine

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// TestBuildPeerTable checks the peer-IP -> table map the host-stack egress reads
// to resolve a session in the right VRF: a VRF-bound peer resolves to its table,
// a plain peer and any unknown destination fall back to main. Covers IPv4 + IPv6.
func TestBuildPeerTable(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    table red { }
    bgp {
        local-as 1; router-id 10.0.0.1;
        neighbor 10.0.0.2 { peer-as 2; table red; }
        neighbor 10.0.0.3 { peer-as 3; }
        neighbor 2001:db8::2 { peer-as 4; table red; }
    }
}`)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)

	e.mu.Lock()
	e.buildPeerTableLocked(cfg.Effective().Routing.BGP)
	e.mu.Unlock()

	addr := netip.MustParseAddr
	if got := e.tableForDst(addr("10.0.0.2")); got != "red" {
		t.Errorf("VRF peer .2: got %q want red", got)
	}
	if got := e.tableForDst(addr("10.0.0.3")); got != "main" {
		t.Errorf("plain peer .3: got %q want main", got)
	}
	if got := e.tableForDst(addr("2001:db8::2")); got != "red" {
		t.Errorf("VRF v6 peer: got %q want red", got)
	}
	if got := e.tableForDst(addr("10.9.9.9")); got != "main" {
		t.Errorf("unknown dst: got %q want main", got)
	}

	// Disabling BGP clears the map -> everything is main again.
	e.mu.Lock()
	e.buildPeerTableLocked(nil)
	e.mu.Unlock()
	if got := e.tableForDst(addr("10.0.0.2")); got != "main" {
		t.Errorf("after clear, .2: got %q want main", got)
	}
}

// TestEligTableFilterNormalisesTheDefaultTable pins a mismatch that cost lab
// 419 four assertions: the best-path callback is registered under the
// NORMALISED table name ("main"), while a bgp.Route carries the raw config
// value, which is "" for the default table. A filter that compares them
// directly discards every route in the main table and the gate never opens --
// silently, and only for the table almost everyone uses.
func TestEligTableFilterNormalisesTheDefaultTable(t *testing.T) {
	cases := []struct {
		routeTable string
		callback   string
		want       bool
	}{
		{"", "main", true},       // the default table, written two ways
		{"main", "main", true},   // and spelled out
		{"", "", true},           // both raw
		{"vrf-a", "vrf-a", true}, // a named table
		{"vrf-a", "main", false}, // genuinely another table: must be dropped
		{"", "vrf-a", false},     // the default table's routes are not vrf-a's
	}
	for _, tc := range cases {
		if got := tableKey(tc.routeTable) == tableKey(tc.callback); got != tc.want {
			t.Errorf("route table %q against callback table %q: kept=%v, want %v",
				tc.routeTable, tc.callback, got, tc.want)
		}
	}
}
