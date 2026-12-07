package engine

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// Intent-Based Forwarding runtime state (docs/DESIGN-IBF.md). What matters here
// is that the operator's administrative state and the router's measured health
// stay independent facts: setting one must never clear or invent the other.

const fwdEngineConf = `
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; forwarding-policy p; }
    wan0 { driver afpacket; address 192.0.2.2/30; }
    wan1 { driver afpacket; address 198.51.100.2/30; }
}
routing { table main { } }
forwarding {
    group isp {
        member a { next-hop 192.0.2.1; }
        member b { next-hop 198.51.100.1; drain; }
    }
    policy p { term all { forward isp; } }
}
`

func fwdTestEngine(t *testing.T) (*Engine, *runner.Runner) {
	t.Helper()
	cfg, err := config.Parse("t", fwdEngineConf)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{IfIDs: map[config.LogicalIf]uint16{
		{Device: "lan0"}: 0, {Device: "wan0"}: 1, {Device: "wan1"}: 2,
	}}
	e := New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)
	return e, run
}

func TestForwardingAdminIsRuntimeState(t *testing.T) {
	e, run := fwdTestEngine(t)

	// Draining a member the config does not have is an operator mistake, and
	// accepting it silently would leave them believing traffic had moved.
	if err := e.SetForwardingAdmin("isp", "nope", runner.FwdAdminDrain, ""); err == nil {
		t.Fatal("draining an unknown member must fail")
	}
	if err := e.SetForwardingAdmin("nope", "a", runner.FwdAdminDrain, ""); err == nil {
		t.Fatal("draining a member of an unknown group must fail")
	}

	if err := e.SetForwardingAdmin("isp", "a", runner.FwdAdminDrain, "maintenance window"); err != nil {
		t.Fatal(err)
	}
	rt := run.ForwardingRuntime()
	a := rt[runner.FwdMemberRef{Group: "isp", Member: "a"}]
	if a.Admin != runner.FwdAdminDrain || !strings.Contains(a.AdminReason, "maintenance window") {
		t.Fatalf("member a should be operator-drained with its note: %+v", a)
	}
	// Effective state is the pair, not the admin half: this rig has no
	// resolved neighbors, so health is down and down beats a drain. Asserting
	// "draining" here would be asserting that an operator's intent can hide a
	// dead path.
	if a.Health == runner.FwdHealthy && a.Effective() != runner.FwdStateDraining {
		t.Fatalf("a healthy drained member is draining, got %s", a.Effective())
	}
	if a.Health == runner.FwdDown && a.Effective() != runner.FwdStateDown {
		t.Fatalf("a down member is down whatever the operator asked, got %s", a.Effective())
	}

	// Config drain shows up as its own reason, so an operator can tell the two
	// apart: one clears with a command, the other needs a commit.
	b := rt[runner.FwdMemberRef{Group: "isp", Member: "b"}]
	if b.Admin != runner.FwdAdminDrain || b.AdminReason != "config drain" {
		t.Fatalf("member b should be drained by config: %+v", b)
	}

	// Clearing returns a to enabled and leaves b alone.
	if err := e.SetForwardingAdmin("isp", "a", runner.FwdAdminEnabled, ""); err != nil {
		t.Fatal(err)
	}
	rt = run.ForwardingRuntime()
	if got := rt[runner.FwdMemberRef{Group: "isp", Member: "a"}]; got.Admin != runner.FwdAdminEnabled {
		t.Fatalf("member a should be enabled again: %+v", got)
	}
	if got := rt[runner.FwdMemberRef{Group: "isp", Member: "b"}]; got.Admin != runner.FwdAdminDrain {
		t.Fatalf("clearing a must not clear b's config drain: %+v", got)
	}
	if got := e.ForwardingAdmin(); len(got) != 0 {
		t.Fatalf("no operator state should remain: %+v", got)
	}
}

// Health is measured, never set: an operator drain must not make a down member
// look healthy, and a healthy member must not look drained.
func TestForwardingAdminAndHealthAreIndependent(t *testing.T) {
	e, run := fwdTestEngine(t)
	if err := e.SetForwardingAdmin("isp", "a", runner.FwdAdminDisabled, ""); err != nil {
		t.Fatal(err)
	}
	rt := run.ForwardingRuntime()
	a := rt[runner.FwdMemberRef{Group: "isp", Member: "a"}]
	if a.Admin != runner.FwdAdminDisabled {
		t.Fatalf("admin not recorded: %+v", a)
	}
	// The rig has no resolved neighbors, so health is down with a reason that
	// says so: the two dimensions are reported separately even when both are
	// unhappy.
	if a.Health != runner.FwdDown || a.HealthReason == "" {
		t.Fatalf("health should be measured independently and explained: %+v", a)
	}
	if a.Effective() != runner.FwdStateDown {
		t.Fatalf("effective: %s", a.Effective())
	}
}

// A member whose next-hop cannot resolve at all is down for a stated reason,
// not silently missing.
func TestForwardingHealthExplainsUnresolvable(t *testing.T) {
	e, run := fwdTestEngine(t)
	_ = e.SetForwardingAdmin("isp", "a", runner.FwdAdminEnabled, "")
	rt := run.ForwardingRuntime()
	for _, m := range []string{"a", "b"} {
		got := rt[runner.FwdMemberRef{Group: "isp", Member: m}]
		if got.Health == runner.FwdHealthy {
			continue // a real box may have the neighbor; the reason is what we assert
		}
		if got.HealthReason == "" {
			t.Fatalf("member %s is unhealthy with no reason given: %+v", m, got)
		}
	}
}
