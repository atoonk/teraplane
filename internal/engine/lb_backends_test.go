package engine

import (
	"errors"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// lbTestEngine builds an engine over a minimal (workerless) runner: the LB
// backend store, lease, and merge all run; SetLBBackends records into the
// runner's overlay, which LBEffectiveBackends reads back.
func lbTestEngine(t *testing.T) (*Engine, *runner.Runner) {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
loadbalancer { vip web { address 198.51.100.10; protocol tcp; port 80; } }`)
	if err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{}
	e := New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)
	return e, run
}

func be(addr string, w uint16) api.LBBackend { return api.LBBackend{Address: addr, Weight: w} }

func TestLBAgentSyncReplaceWithdraw(t *testing.T) {
	e, run := lbTestEngine(t)
	if err := e.RegisterLBAgent("h", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.LBAgentSync("h", "web", []api.LBBackend{be("10.0.0.11", 1), be("10.0.0.12", 2)}); err != nil {
		t.Fatal(err)
	}
	if got := run.LBEffectiveBackends()["web"]; len(got) != 2 {
		t.Fatalf("want 2 backends, got %d", len(got))
	}
	// declarative sync replaces the whole set
	if err := e.LBAgentSync("h", "web", []api.LBBackend{be("10.0.0.13", 1)}); err != nil {
		t.Fatal(err)
	}
	got := run.LBEffectiveBackends()["web"]
	if len(got) != 1 || got[0].Address.String() != "10.0.0.13" {
		t.Fatalf("sync did not replace: %+v", got)
	}
	// unregister withdraws everything the agent pushed
	if err := e.UnregisterLBAgent("h"); err != nil {
		t.Fatal(err)
	}
	if got := run.LBEffectiveBackends()["web"]; len(got) != 0 {
		t.Fatalf("unregister did not withdraw: %+v", got)
	}
}

func TestLBAgentMerge(t *testing.T) {
	e, run := lbTestEngine(t)
	e.RegisterLBAgent("h1", 0)
	e.RegisterLBAgent("h2", 0)
	e.LBAgentSync("h1", "web", []api.LBBackend{be("10.0.0.11", 1)})
	e.LBAgentSync("h2", "web", []api.LBBackend{be("10.0.0.12", 1)})
	if got := run.LBEffectiveBackends()["web"]; len(got) != 2 {
		t.Fatalf("two agents should merge to 2 backends, got %d", len(got))
	}
}

func TestLBAgentUnknownVIP(t *testing.T) {
	e, _ := lbTestEngine(t)
	e.RegisterLBAgent("h", 0)
	err := e.LBAgentSync("h", "nope", []api.LBBackend{be("10.0.0.11", 1)})
	var nf *LBVIPNotFoundError
	if err == nil || !errors.As(err, &nf) {
		t.Fatalf("expected LBVIPNotFoundError for an unknown VIP, got %v", err)
	}
}

func TestLBAgentLeaseExpiry(t *testing.T) {
	e, run := lbTestEngine(t)
	e.RegisterLBAgent("h", 30) // has a lease
	e.LBAgentSync("h", "web", []api.LBBackend{be("10.0.0.11", 1)})
	if len(run.LBEffectiveBackends()["web"]) != 1 {
		t.Fatal("backend not applied")
	}
	// force the lease into the past and run the expiry tick
	e.mu.Lock()
	e.lbAgents["h"].deadline = time.Now().Add(-time.Second)
	e.mu.Unlock()
	e.expireLeases()
	if got := run.LBEffectiveBackends()["web"]; len(got) != 0 {
		t.Fatalf("lease expiry did not withdraw the agent's backends: %+v", got)
	}
	if _, ok := e.lbAgents["h"]; ok {
		t.Fatal("expired agent still present")
	}
}

// lbTestEngine6 is lbTestEngine with one VIP of each family.
func lbTestEngine6(t *testing.T) (*Engine, *runner.Runner) {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; } }
routing { table main { } }
loadbalancer {
    vip web { address 198.51.100.10; protocol tcp; port 80; }
    vip web6 { address 2001:db8:ffff::10; protocol tcp; port 80; backend 2001:db8:a::11; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{}
	e := New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)
	return e, run
}

// An agent can push backends to an IPv6 VIP. The sync used to refuse every
// address that was not IPv4, so an IPv6 VIP could only ever use the backends
// in its config.
func TestLBAgentSyncIPv6VIP(t *testing.T) {
	e, run := lbTestEngine6(t)
	if err := e.RegisterLBAgent("h", 0); err != nil {
		t.Fatal(err)
	}
	if err := e.LBAgentSync("h", "web6", []api.LBBackend{be("2001:db8:a::12", 1), be("2001:db8:a::13", 3)}); err != nil {
		t.Fatalf("IPv6 backends on an IPv6 VIP: %v", err)
	}
	got := run.LBEffectiveBackends()["web6"]
	if len(got) != 2 || got[0].Address.String() != "2001:db8:a::12" || got[1].Address.String() != "2001:db8:a::13" || got[1].Weight != 3 {
		t.Fatalf("want ::12 w1 and ::13 w3, got %+v", got)
	}
	// the IPv4 VIP is untouched, and still takes IPv4 backends
	if err := e.LBAgentSync("h", "web", []api.LBBackend{be("10.0.0.11", 1)}); err != nil {
		t.Fatal(err)
	}
	if got := run.LBEffectiveBackends()["web"]; len(got) != 1 || got[0].Address.String() != "10.0.0.11" {
		t.Fatalf("IPv4 VIP: %+v", got)
	}
	// an empty set withdraws, as for IPv4
	if err := e.LBAgentSync("h", "web6", nil); err != nil {
		t.Fatal(err)
	}
	if got := run.LBEffectiveBackends()["web6"]; len(got) != 0 {
		t.Fatalf("empty sync did not withdraw: %+v", got)
	}
}

// A backend of the other family is refused, with the VIP named, and the whole
// sync is refused with it: the set the agent held before stays.
func TestLBAgentSyncFamilyMustMatch(t *testing.T) {
	e, run := lbTestEngine6(t)
	e.RegisterLBAgent("h", 0)
	if err := e.LBAgentSync("h", "web6", []api.LBBackend{be("2001:db8:a::12", 1)}); err != nil {
		t.Fatal(err)
	}
	if err := e.LBAgentSync("h", "web", []api.LBBackend{be("10.0.0.11", 1)}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ vip, addr, want string }{
		{"web6", "10.0.0.11", `backend "10.0.0.11" is IPv4 and vip "web6" is IPv6`},
		{"web", "2001:db8:a::12", `backend "2001:db8:a::12" is IPv6 and vip "web" is IPv4`},
		{"web6", "::ffff:10.0.0.11", `backend "::ffff:10.0.0.11" is IPv4 and vip "web6" is IPv6`},
		{"web6", "fe80::1%lan", `backend "fe80::1%lan" must not carry a zone`},
		{"web6", "nonsense", `backend "nonsense" is not an IP address`},
		{"web", "", `backend "" is not an IP address`},
	} {
		// a good backend first, so a refusal that kept part of the set shows
		err := e.LBAgentSync("h", c.vip, []api.LBBackend{be(map[string]string{"web": "10.0.0.99", "web6": "2001:db8:a::99"}[c.vip], 1), be(c.addr, 1)})
		if err == nil || err.Error() != c.want {
			t.Errorf("%s <- %q: got %v, want %s", c.vip, c.addr, err, c.want)
		}
	}
	// Another agent leaving merges every agent's set again and pushes it: a
	// refused sync that had kept its good backend would show here.
	e.RegisterLBAgent("other", 0)
	if err := e.UnregisterLBAgent("other"); err != nil {
		t.Fatal(err)
	}
	eff := run.LBEffectiveBackends()
	if got := eff["web6"]; len(got) != 1 || got[0].Address.String() != "2001:db8:a::12" {
		t.Errorf("web6 after refused syncs: %+v", got)
	}
	if got := eff["web"]; len(got) != 1 || got[0].Address.String() != "10.0.0.11" {
		t.Errorf("web after refused syncs: %+v", got)
	}
}

// An IPv4-mapped address names an IPv4 backend.
func TestLBAgentSyncMappedIPv4(t *testing.T) {
	e, run := lbTestEngine6(t)
	e.RegisterLBAgent("h", 0)
	if err := e.LBAgentSync("h", "web", []api.LBBackend{be("::ffff:10.0.0.11", 1)}); err != nil {
		t.Fatal(err)
	}
	got := run.LBEffectiveBackends()["web"]
	if len(got) != 1 || !got[0].Address.Is4() || got[0].Address.String() != "10.0.0.11" {
		t.Fatalf("want 10.0.0.11 as an IPv4 address, got %+v", got)
	}
}
