package engine

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// The first filter attached in a direction, and the last one removed, are
// applied to the running workers, and so are flow tracking and the first
// term that matches on flow state. All used to be planned as a port restart:
// every port on the router closed and reopened for one `ingress-acl` line,
// which on an X550 is 8.7 s of dark link, and with a routing daemon on a
// linux-cp interface an OSPF adjacency lost for up to a minute.
//
// The runner here has no workers and its one interface does not exist, so a
// commit that takes the restart path fails to reopen the port: the test
// cannot pass by restarting.
func TestFirstAndLastFilterCommitLive(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
acl { filter f { term t { protocol udp; destination-port 9; action deny; } default-action permit; } }`)
	if err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{}
	e := New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)

	commitCfg := func(what string, fn func(c *config.Config)) {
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
		if len(plan) == 0 {
			t.Fatalf("%s: the plan is empty", what)
		}
		for _, c := range plan {
			if c.PortRestart || c.RestartWhy != "" || c.RestartCost != "" {
				t.Fatalf("%s: planned as a restart: %+v", what, c)
			}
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

	commit := func(what string, fn func(ifc *config.Interface)) {
		t.Helper()
		commitCfg(what, func(c *config.Config) { fn(c.Interfaces["lan"]) })
	}

	commit("first ingress filter", func(i *config.Interface) { i.IngressACL = []string{"f"} })
	commit("first egress filter", func(i *config.Interface) { i.EgressACL = []string{"f"} })
	commit("last ingress filter removed", func(i *config.Interface) { i.IngressACL = nil })
	commit("last egress filter removed", func(i *config.Interface) { i.EgressACL = nil })
	commit("both at once", func(i *config.Interface) { i.IngressACL, i.EgressACL = []string{"f"}, []string{"f"} })
	commit("both removed at once", func(i *config.Interface) { i.IngressACL, i.EgressACL = nil, nil })

	// The flow table comes and goes the same way: built by the commit that is
	// the first to need one, retired by the one that removes the last need.
	table := func(when string, want bool) {
		t.Helper()
		if got := run.Flows() != nil; got != want {
			t.Fatalf("%s: the runner holds a flow table=%v, want %v", when, got, want)
		}
	}
	table("before anything needs one", false)
	commitCfg("flow tracking on", func(c *config.Config) { c.System.Flows = &config.FlowsConfig{Enable: true} })
	table("flow tracking on", true)
	commitCfg("flow tracking off", func(c *config.Config) { c.System.Flows = nil })
	table("flow tracking off", false)
	commitCfg("first state term", func(c *config.Config) {
		c.ACL["f"].Terms[0].State = []string{"established"}
	})
	table("first state term", true)
	commitCfg("flow tracking on over a state term's table", func(c *config.Config) {
		c.System.Flows = &config.FlowsConfig{Enable: true}
	})
	table("tracking on over a state term's table", true)
	commitCfg("last state term removed, still tracking", func(c *config.Config) { c.ACL["f"].Terms[0].State = nil })
	table("last state term removed, still tracking", true)

	// The control: the same harness does fail a commit that restarts, so the
	// ones above did not pass by the restart path quietly working. A new size
	// for a table in use is a rebuild under its flows, and stays a restart.
	if err := e.EditCandidate(func(c *config.Config) error {
		c.System.Flows = &config.FlowsConfig{Enable: true, MaxFlows: 200000}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	plan, err := e.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if text := config.RenderPlan(plan); !strings.Contains(text, "port restart: flow table resized") {
		t.Fatalf("resizing a flow table in use is no longer planned as a restart; pick another control:\n%s", text)
	}
	if _, err := e.Commit(CommitOpts{Comment: "control"}); err == nil {
		t.Fatal("a restarting commit succeeded on a runner that cannot reopen its port: this harness proves nothing")
	}
}
