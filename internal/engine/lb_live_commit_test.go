package engine

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// lbChangeOf returns the single load-balancer change of a plan.
func lbChangeOf(t *testing.T, cs []config.Change) config.Change {
	t.Helper()
	var got []config.Change
	for _, c := range cs {
		if c.Kind == config.KindLB {
			got = append(got, c)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one loadbalancer change, got %d in %+v", len(got), cs)
	}
	return got[0]
}

// A load-balancer edit that leaves the lb nodes in the graph is applied to
// the running workers. It used to be planned as a port restart, which closed
// every port on the router for a backend weight (8.9 s on an X550, and two
// in a row expired a BGP session).
//
// The runner here has no workers and its one interface does not exist, so a
// commit that takes the restart path fails to reopen the port: the test
// cannot pass by restarting.
func TestLBEditCommitsLive(t *testing.T) {
	e, run := lbTestEngine(t)
	b1 := netip.MustParseAddr("10.0.0.11")
	b2 := netip.MustParseAddr("10.0.0.12")

	backends := func() []config.LBBackend {
		t.Helper()
		c := run.LBConfig()
		if c == nil || c.LoadBalancer.VIPs["web"] == nil {
			t.Fatalf("the runner has no load-balancer config for vip web")
		}
		return c.LoadBalancer.VIPs["web"].Backends
	}
	commit := func(what string, fn func(v *config.VIP)) {
		t.Helper()
		if err := e.EditCandidate(func(c *config.Config) error {
			fn(c.LoadBalancer.VIPs["web"])
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		plan, err := e.Validate()
		if err != nil {
			t.Fatalf("%s: validate: %v", what, err)
		}
		c := lbChangeOf(t, plan)
		if c.PortRestart || c.RestartWhy != "" || c.RestartCost != "" {
			t.Fatalf("%s: planned as a restart: %+v", what, c)
		}
		if text := config.RenderPlan(plan); strings.Contains(text, "port restart") {
			t.Fatalf("%s: the plan mentions a port restart:\n%s", what, text)
		}
		if _, err := e.Commit(CommitOpts{Comment: what}); err != nil {
			t.Fatalf("%s: commit: %v", what, err)
		}
		if e.run.Load() != run {
			t.Fatalf("%s: the commit replaced the runner", what)
		}
	}

	commit("add a backend", func(v *config.VIP) {
		v.Backends = []config.LBBackend{{Address: b1, Weight: 1}}
	})
	if got := backends(); len(got) != 1 || got[0].Address != b1 || got[0].Weight != 1 {
		t.Fatalf("after adding a backend the runner has %+v", got)
	}

	commit("add a second and reweight the first", func(v *config.VIP) {
		v.Backends = []config.LBBackend{{Address: b1, Weight: 5}, {Address: b2, Weight: 1}}
	})
	if got := backends(); len(got) != 2 || got[0].Weight != 5 {
		t.Fatalf("after the reweight the runner has %+v", got)
	}

	commit("drain the first", func(v *config.VIP) { v.Backends[0].Weight = 0 })
	if got := backends(); len(got) != 2 || got[0].Weight != 0 {
		t.Fatalf("after the drain the runner has %+v", got)
	}

	commit("change the mode", func(v *config.VIP) { v.Mode = "dnat" })
	if got := run.LBConfig().LoadBalancer.VIPs["web"].Mode; got != "dnat" {
		t.Fatalf("after the mode change the runner has mode %q", got)
	}

	// A rollback loads the earlier text into the candidate; committing it
	// takes the same live path back.
	if _, err := e.Rollback(1); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	plan, err := e.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if c := lbChangeOf(t, plan); c.PortRestart {
		t.Fatalf("the rollback is planned as a restart: %+v", c)
	}
	if _, err := e.Commit(CommitOpts{Comment: "back"}); err != nil {
		t.Fatalf("commit of the rollback: %v", err)
	}
	if e.run.Load() != run {
		t.Fatal("the rollback replaced the runner")
	}
	if got := run.LBConfig().LoadBalancer.VIPs["web"].Mode; got == "dnat" {
		t.Fatalf("after the rollback the runner still has mode %q", got)
	}
}

// A change that does need a restart says why and what it takes with it, in
// the plan and in the structured changes.
func TestRestartingChangeSaysWhyAndCost(t *testing.T) {
	e, _ := lbTestEngine(t)
	if err := e.EditCandidate(func(c *config.Config) error {
		delete(c.LoadBalancer.VIPs, "web")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	plan, err := e.Validate()
	if err != nil {
		t.Fatal(err)
	}
	c := lbChangeOf(t, plan)
	if !c.PortRestart {
		t.Fatalf("removing the last VIP is not planned as a restart: %+v", c)
	}
	if c.RestartWhy != "last load-balancer VIP removed" {
		t.Errorf("RestartWhy = %q", c.RestartWhy)
	}
	// No flow table and no NAT store on this runner: the cost is the ports.
	if c.RestartCost != "all ports" {
		t.Errorf("RestartCost = %q", c.RestartCost)
	}
	want := "(port restart: last load-balancer VIP removed; all ports)"
	if text := config.RenderPlan(plan); !strings.Contains(text, want) {
		t.Errorf("the plan does not carry %q:\n%s", want, text)
	}
	ac := apiChanges(plan)
	found := false
	for _, a := range ac {
		if a.PortRestart {
			found = true
			if a.RestartWhy != c.RestartWhy || a.RestartCost != c.RestartCost {
				t.Errorf("the API change lost the reason or the cost: %+v", a)
			}
		}
	}
	if !found {
		t.Error("no restarting change in the API form")
	}
}
