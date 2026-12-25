package engine

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// A change of `system session-limits` is applied to the running router: the
// plan has one change for it, not marked as a port restart, the commit keeps
// the runner, and the runner has the new limits afterwards. A rollback takes
// the same way back.
//
// The runner here has no workers and its one interface does not exist, so a
// commit that took the restart path would fail to reopen the port: the test
// cannot pass by restarting.
func TestSessionLimitsCommitLive(t *testing.T) {
	e, run := lbTestEngine(t)
	limits := func() (dnat, pol int) {
		t.Helper()
		for _, st := range run.SessionTables() {
			switch st.Name {
			case runner.SessionTableLBDNAT:
				dnat = st.Limit
			case runner.SessionTableEndpointPolicy:
				pol = st.Limit
			}
		}
		return dnat, pol
	}
	commit := func(what string, edit func(*config.SessionLimitsConfig)) {
		t.Helper()
		if err := e.EditCandidate(func(c *config.Config) error {
			edit(&c.System.SessionLimits)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		plan, err := e.Validate()
		if err != nil {
			t.Fatalf("%s: validate: %v", what, err)
		}
		if len(plan) != 1 || plan[0].Kind != config.KindSessionLimits || plan[0].PortRestart {
			t.Fatalf("%s: plan = %+v, want one live session-limits change", what, plan)
		}
		if text := config.RenderPlan(plan); strings.Contains(text, "restart") || !strings.Contains(text, "~ system session-limits") {
			t.Fatalf("%s: the plan reads:\n%s", what, text)
		}
		if _, err := e.Commit(CommitOpts{Comment: what}); err != nil {
			t.Fatalf("%s: commit: %v", what, err)
		}
		if e.run.Load() != run {
			t.Fatalf("%s: the commit replaced the runner", what)
		}
	}

	if d, p := limits(); d != config.SessionLimitDefault || p != config.SessionLimitDefault {
		t.Fatalf("before any commit the limits are %d and %d, want the defaults", d, p)
	}
	commit("set both", func(s *config.SessionLimitsConfig) { s.LBDNAT, s.EndpointPolicy = 4096, 8192 })
	if d, p := limits(); d != 4096 || p != 8192 {
		t.Fatalf("after the commit the runner has limits %d and %d, want 4096 and 8192", d, p)
	}
	commit("lower one, delete the other", func(s *config.SessionLimitsConfig) { s.LBDNAT, s.EndpointPolicy = 16, 0 })
	if d, p := limits(); d != 16 || p != config.SessionLimitDefault {
		t.Fatalf("after the second commit the runner has limits %d and %d, want 16 and the default", d, p)
	}
	if text := e.ActiveConfig().Text; !strings.Contains(text, "session-limits {\n        lb-dnat 16;\n    }") {
		t.Fatalf("the running config reads:\n%s", text)
	}

	// A rollback loads the earlier text into the candidate; committing it is
	// live as well, and the runner is back at the earlier limits.
	if _, err := e.Rollback(1); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	plan, err := e.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 1 || plan[0].Kind != config.KindSessionLimits || plan[0].PortRestart {
		t.Fatalf("the rollback's plan = %+v, want one live session-limits change", plan)
	}
	if _, err := e.Commit(CommitOpts{Comment: "back"}); err != nil {
		t.Fatalf("commit of the rollback: %v", err)
	}
	if e.run.Load() != run {
		t.Fatal("the rollback replaced the runner")
	}
	if d, p := limits(); d != 4096 || p != 8192 {
		t.Fatalf("after the rollback the runner has limits %d and %d, want 4096 and 8192", d, p)
	}
}

func sessLimitsOf(run *runner.Runner) (dnat, pol int) {
	for _, st := range run.SessionTables() {
		switch st.Name {
		case runner.SessionTableLBDNAT:
			dnat = st.Limit
		case runner.SessionTableEndpointPolicy:
			pol = st.Limit
		}
	}
	return dnat, pol
}

// A commit that changes the limits and then fails on a later change puts the
// limits back: the runner is left with those of the configuration that is
// still active, not with those of the one that was refused.
func TestSessionLimitsRevertedWhenTheCommitFails(t *testing.T) {
	e, run := lbTestEngine(t)
	if err := e.EditCandidate(func(c *config.Config) error {
		c.System.SessionLimits = config.SessionLimitsConfig{LBDNAT: 4096, EndpointPolicy: 8192}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(CommitOpts{Comment: "limits"}); err != nil {
		t.Fatal(err)
	}

	// New limits together with a geo database that cannot be opened: the
	// limits are applied first, the database fails after them.
	if err := e.EditCandidate(func(c *config.Config) error {
		c.System.SessionLimits = config.SessionLimitsConfig{LBDNAT: 16, EndpointPolicy: 32}
		c.System.GeoIP = &config.GeoIPConfig{CountryDatabase: "/nonexistent/country.mmdb"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err := e.Commit(CommitOpts{Comment: "fails"})
	if err == nil {
		t.Fatal("the commit with an unreadable geo database succeeded")
	}
	if !strings.Contains(err.Error(), "country.mmdb") {
		t.Fatalf("the commit failed on something other than the geo database: %v", err)
	}
	if d, p := sessLimitsOf(run); d != 4096 || p != 8192 {
		t.Fatalf("after the failed commit the runner has limits %d and %d, want the 4096 and 8192 of the active configuration", d, p)
	}
	if got := e.ActiveConfig().Config.System.SessionLimits; got.LBDNAT != 4096 || got.EndpointPolicy != 8192 {
		t.Fatalf("the active configuration has %+v", got)
	}
}

// A commit of new limits that is not confirmed in time is rolled back, and
// the runner has the limits it had before.
func TestSessionLimitsRolledBackWhenNotConfirmed(t *testing.T) {
	e, run := lbTestEngine(t)
	if err := e.EditCandidate(func(c *config.Config) error {
		c.System.SessionLimits = config.SessionLimitsConfig{LBDNAT: 4096}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(CommitOpts{Comment: "limits"}); err != nil {
		t.Fatal(err)
	}
	if err := e.EditCandidate(func(c *config.Config) error {
		c.System.SessionLimits = config.SessionLimitsConfig{LBDNAT: 16, EndpointPolicy: 32}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(CommitOpts{Comment: "to be confirmed", ConfirmSeconds: 300}); err != nil {
		t.Fatal(err)
	}
	if d, p := sessLimitsOf(run); d != 16 || p != 32 {
		t.Fatalf("while waiting to be confirmed the runner has limits %d and %d, want 16 and 32", d, p)
	}
	e.mu.Lock()
	deadline := e.confirm.deadline
	e.mu.Unlock()
	e.autoRollback(deadline) // the timer fires

	if _, armed := e.PendingConfirm(); armed {
		t.Fatal("a confirm is still pending after the rollback")
	}
	if n := e.Degraded(); len(n) != 0 {
		t.Fatalf("the rollback recorded degradation: %+v", n)
	}
	if d, p := sessLimitsOf(run); d != 4096 || p != config.SessionLimitDefault {
		t.Fatalf("after the rollback the runner has limits %d and %d, want 4096 and the default", d, p)
	}
	if e.run.Load() != run {
		t.Fatal("the rollback replaced the runner")
	}
}
