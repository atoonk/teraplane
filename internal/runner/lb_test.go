package runner

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestLBBuildMerge: static config seeds stand alone with no agent; the API
// overlay OVERRIDES the seeds once an agent syncs the VIP (bootstrap handover);
// each backend resolves its egress interface; off-subnet backends are skipped.
func TestLBBuildMerge(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
loadbalancer { vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; backend 10.0.0.12; } }`)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{{Device: "lan"}: 0}}
	r.lbCfg = cfg

	// static-only (no agent): the two config seeds are used
	lc := r.buildLBConfig()
	if len(lc.VIPs) != 1 {
		t.Fatalf("want 1 vip, got %d", len(lc.VIPs))
	}
	if got := len(lc.VIPs[0].Backends); got != 2 {
		t.Fatalf("static-only: want 2 seeded backends, got %d", got)
	}
	for _, b := range lc.VIPs[0].Backends { // both on the lan interface -> ifID 0
		if b.IfID != 0 {
			t.Fatalf("backend %08x resolved to ifID %d, want 0", b.Addr, b.IfID)
		}
	}

	// an agent syncs a single backend -> it OVERRIDES the static seeds
	r.lbAPI = map[string][]LBBackendEntry{"web": {{Address: netip.MustParseAddr("10.0.0.13"), Weight: 2}}}
	over := r.buildLBConfig().VIPs[0].Backends
	if len(over) != 1 || over[0].Addr != be32(netip.MustParseAddr("10.0.0.13")) {
		t.Fatalf("API overlay did not override static seeds: %d backends", len(over))
	}

	// an off-subnet API backend is skipped; here that leaves the VIP empty
	// (the override replaced the on-link seeds), which is a valid drained VIP
	r.lbAPI = map[string][]LBBackendEntry{"web": {{Address: netip.MustParseAddr("192.168.9.9"), Weight: 1}}}
	if got := len(r.buildLBConfig().VIPs[0].Backends); got != 0 {
		t.Fatalf("off-subnet backend not skipped: %d backends, want 0", got)
	}

	// withdrawing the agent (empty overlay) falls back to the static seeds
	r.lbAPI = map[string][]LBBackendEntry{}
	if got := len(r.buildLBConfig().VIPs[0].Backends); got != 2 {
		t.Fatalf("fallback to static seeds failed: %d backends, want 2", got)
	}
}

// TestLBBuildMerge6: a v6 VIP builds from static seeds, the API overlay
// overrides them when synced, and buildLBConfig (v4) leaves the v6 VIP alone.
func TestLBBuildMerge6(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 2001:db8:1::1/64; } }
routing { table main { } }
loadbalancer { vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; mode dsr-l2; backend 2001:db8:1::11; } }`)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{IfIDs: map[config.LogicalIf]uint16{{Device: "lan"}: 0}}
	r.lbCfg = cfg

	if got := len(r.buildLBConfig().VIPs); got != 0 {
		t.Fatalf("v6 VIP leaked into the v4 program: %d", got)
	}
	// static-only: the seed is used
	lc6 := r.buildLBConfig6()
	if len(lc6.VIPs) != 1 || len(lc6.VIPs[0].Backends) != 1 {
		t.Fatalf("static-only v6: want 1 vip with 1 backend, got %+v", lc6.VIPs)
	}
	if lc6.VIPs[0].Backends[0].IfID != 0 {
		t.Fatalf("v6 backend resolved to ifID %d, want 0", lc6.VIPs[0].Backends[0].IfID)
	}

	// an agent sync overrides the static seed
	r.lbAPI = map[string][]LBBackendEntry{"web6": {{Address: netip.MustParseAddr("2001:db8:1::12"), Weight: 2}}}
	over := r.buildLBConfig6().VIPs[0].Backends
	if len(over) != 1 || over[0].Addr != dataplane.IP6(netip.MustParseAddr("2001:db8:1::12").As16()) {
		t.Fatalf("v6 API overlay did not override the static seed: %d backends", len(over))
	}
}
