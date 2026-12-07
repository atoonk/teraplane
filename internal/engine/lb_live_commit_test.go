package engine

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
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

// A load-balancer edit is applied to the running workers. It used to be
// planned as a port restart, which closed every port on the router for a
// backend weight (8.9 s on an X550, and two in a row expired a BGP session).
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

// The first VIP of a family and the last one are live too, and so are the
// first NAT rule and the last: the balancer nodes and nat44 are in every
// worker's graph, and the commit switches them onto the input arc with the
// program. Each of these closed and reopened every port on the router before.
//
// Same harness as above: a commit that takes the restart path cannot reopen
// the port, so none of these passes by restarting. The control at the end
// shows the harness does fail one that does.
func TestFirstAndLastVIPAndNATRuleCommitLive(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    lan { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    wan { driver afpacket; address 203.0.113.1/30; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{}
	e := New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)

	commit := func(what string, kind config.Kind, fn func(c *config.Config)) {
		t.Helper()
		if err := e.EditCandidate(func(c *config.Config) error {
			fn(c)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		plan, err := e.Validate()
		if err != nil {
			t.Fatalf("%s: validate: %v", what, err)
		}
		seen := false
		for _, c := range plan {
			seen = seen || c.Kind == kind
			if c.PortRestart || c.RestartWhy != "" || c.RestartCost != "" {
				t.Fatalf("%s: planned as a restart: %+v", what, c)
			}
		}
		if !seen {
			t.Fatalf("%s: no %s change in the plan: %+v", what, kind, plan)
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
	vip := func(addr string, backends ...string) *config.VIP {
		v := &config.VIP{Address: netip.MustParseAddr(addr), Protocol: "tcp", Port: 80}
		for _, b := range backends {
			v.Backends = append(v.Backends, config.LBBackend{Address: netip.MustParseAddr(b), Weight: 1})
		}
		return v
	}
	vips := func() int {
		if c := run.LBConfig(); c != nil {
			return len(c.LoadBalancer.VIPs)
		}
		return 0
	}

	commit("first VIP", config.KindLB, func(c *config.Config) {
		c.LoadBalancer.VIPs = map[string]*config.VIP{"web": vip("198.51.100.10", "10.0.0.11")}
	})
	if vips() != 1 {
		t.Fatalf("after the first VIP the runner has %d", vips())
	}
	commit("first IPv6 VIP", config.KindLB, func(c *config.Config) {
		c.LoadBalancer.VIPs["web6"] = vip("2001:db8:ffff::10", "2001:db8:a::11")
	})
	commit("last IPv4 VIP removed, the IPv6 one stays", config.KindLB, func(c *config.Config) {
		delete(c.LoadBalancer.VIPs, "web")
	})
	commit("last VIP removed", config.KindLB, func(c *config.Config) {
		delete(c.LoadBalancer.VIPs, "web6")
	})
	if vips() != 0 {
		t.Fatalf("after the last VIP was removed the runner has %d", vips())
	}

	roles := func(c *config.Config, in, out string) {
		c.Interfaces["lan"].NAT, c.Interfaces["wan"].NAT = in, out
	}
	commit("first NAT rule", config.KindNAT, func(c *config.Config) {
		roles(c, "inside", "outside")
		c.NAT.Static = map[string]*config.StaticNAT{"pin": {
			Internal: netip.MustParseAddr("10.0.0.5"), External: netip.MustParseAddr("198.51.100.5")}}
	})
	commit("a second NAT rule", config.KindNAT, func(c *config.Config) {
		c.NAT.Static["pin2"] = &config.StaticNAT{
			Internal: netip.MustParseAddr("10.0.0.6"), External: netip.MustParseAddr("198.51.100.6")}
	})
	commit("last NAT rule removed", config.KindNAT, func(c *config.Config) {
		roles(c, "", "")
		c.NAT.Static = nil
	})
	commit("NAT and a VIP in one commit", config.KindNAT, func(c *config.Config) {
		roles(c, "inside", "outside")
		c.NAT.Static = map[string]*config.StaticNAT{"pin": {
			Internal: netip.MustParseAddr("10.0.0.5"), External: netip.MustParseAddr("198.51.100.5")}}
		c.LoadBalancer.VIPs = map[string]*config.VIP{"web": vip("198.51.100.10", "10.0.0.11")}
	})
	commit("both removed in one commit", config.KindLB, func(c *config.Config) {
		roles(c, "", "")
		c.NAT.Static = nil
		c.LoadBalancer.VIPs = nil
	})

	// The control: a new port is a restart, and this runner cannot make one.
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Interfaces["dmz"] = &config.Interface{Driver: "afpacket"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	plan, err := e.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if text := config.RenderPlan(plan); !strings.Contains(text, "port restart: new port") {
		t.Fatalf("a new port is no longer planned as a restart; pick another control:\n%s", text)
	}
	if _, err := e.Commit(CommitOpts{Comment: "control"}); err == nil {
		t.Fatal("a restarting commit succeeded on a runner that cannot reopen its port: this harness proves nothing")
	}
}

// A change that does need a restart says why and what it takes with it, in
// the plan and in the structured changes.
func TestRestartingChangeSaysWhyAndCost(t *testing.T) {
	e, _ := lbTestEngine(t)
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Interfaces["dmz"] = &config.Interface{Driver: "afpacket"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	plan, err := e.Validate()
	if err != nil {
		t.Fatal(err)
	}
	var c config.Change
	for _, pc := range plan {
		if pc.PortRestart {
			c = pc
		}
	}
	if !c.PortRestart {
		t.Fatalf("a new port is not planned as a restart: %+v", plan)
	}
	if c.RestartWhy != "new port" {
		t.Errorf("RestartWhy = %q", c.RestartWhy)
	}
	// No flow table and no NAT store on this runner: the cost is the ports.
	if c.RestartCost != "all ports" {
		t.Errorf("RestartCost = %q", c.RestartCost)
	}
	want := "(port restart: new port; all ports)"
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
