package engine

import (
	"fmt"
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

// A member is judged by whether routing may use its interface (the runner's
// link follower), whatever reads the link under it: one on a dpdk port that
// is not eligible is down for its link, and one on an eligible port goes on
// to its next hop. `link-follow disable` keeps it usable, as for routing.
func TestForwardingMemberOnAnIneligiblePort(t *testing.T) {
	cfg, err := config.Parse("t", strings.Replace(fwdEngineConf, "wan0 { driver afpacket;",
		"wan0 { driver dpdk; dpdk { device 0000:03:00.0; }", 1))
	if err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{IfIDs: map[config.LogicalIf]uint16{{Device: "lan0"}: 0, {Device: "wan0"}: 1, {Device: "wan1"}: 2}}
	g := cfg.Forwarding.Groups["isp"]
	p := &fwdHealthProbe{run: run, neigh: map[fwdNeighKey]neighState{}}
	check := func(why, want string) {
		t.Helper()
		if h, reason := p.check(cfg, g, g.Members["a"]); h != runner.FwdDown || reason != want {
			t.Fatalf("%s: %v %q, want down for %q", why, h, reason, want)
		}
	}
	check("eligible", "next-hop unresolved")
	run.SetTestEligible("wan0", false)
	check("not eligible", "link down")
	cfg.Interfaces["wan0"].LinkFollowDisable = true
	check("link-follow disable", "next-hop unresolved")
}

// A forwarding member that leaves by an irb unit is down while the unit is:
// while no member of its bridge domain is up, as the engine derives it. The
// runner has no link for an irb unit and says every one is eligible, which is
// what the health pass used to ask, so the member stayed healthy with its
// only port down. `link-follow disable` on the irb keeps it up, as for routing.
func TestForwardingMemberOnAnIRBFollowsItsDomain(t *testing.T) {
	for _, disable := range []bool{false, true} {
		t.Run(fmt.Sprintf("link-follow-disable=%v", disable), func(t *testing.T) {
			text := func(bound bool) string {
				s := irbPairOf(bound)
				if disable {
					s = strings.Replace(s, "irb {", "irb { link-follow disable;", 1)
				}
				return s
			}
			g := irbPairRigOf(t, text)
			cfgText := strings.Replace(text(true), "routing {", "routing { neighbor 10.50.0.2 02:01:02:03:04:05;", 1) +
				"\nforwarding { group isp { member a { next-hop 10.50.0.2; } } }"
			if err := g.commit(cfgText); err != nil {
				t.Fatal(err)
			}
			cfg := g.e.ActiveConfig().Effective
			health := func() runner.FwdHealth {
				t.Helper()
				g.e.mu.Lock()
				defer g.e.mu.Unlock()
				g.e.fwdTickLocked(g.r, cfg)
				x, ok := g.r.ForwardingRuntime()[runner.FwdMemberRef{Group: "isp", Member: "a"}]
				if !ok {
					t.Fatal("no runtime for the member")
				}
				return x.Health
			}
			g.operSet()
			if h := health(); h != runner.FwdHealthy {
				t.Fatalf("with b up: %v", h)
			}
			g.operSet(config.LogicalIf{Device: "b"})
			want := runner.FwdDown
			if disable {
				want = runner.FwdHealthy
			}
			if h := health(); h != want {
				t.Fatalf("irb.0's only member b down: %v, want %v (IRBOper %+v)", h, want, g.e.IRBOper()[irbUnit(0)])
			}
			g.operSet()
			if h := health(); h != runner.FwdHealthy {
				t.Fatalf("b back: %v", h)
			}
		})
	}
}
