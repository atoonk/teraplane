package engine

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// fwdTunnelEngine is the rig for tests that need a member which measures
// HEALTHY. A tunnel member has no next-hop to resolve and no kernel operstate
// to read, so health is not decided by a neighbour table this rig does not have.
const fwdTunnelConf = `
interfaces {
    lan0 { driver afpacket; address 10.1.0.1/24; forwarding-policy p; }
    wan0 { driver afpacket; address 203.0.113.10/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=;
            listen-port 51820;
            listen-address 203.0.113.10;
            peer site-b {
                public-key c93dX8kSAKZoqvQyx7b9hZyG7rkds4Wvf3OI3EuiBBo=;
                endpoint 198.51.100.20:51820;
                allowed-ips [ 10.9.0.2/32 10.2.0.0/16 ];
            }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
forwarding {
    group isp { degraded-weight 20; member a { interface wg0; } }
    policy p { term all { forward isp; } }
}
`

func fwdTunnelEngine(t *testing.T) (*Engine, *runner.Runner) {
	t.Helper()
	cfg, err := config.Parse("t", fwdTunnelConf)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{IfIDs: map[config.LogicalIf]uint16{
		{Device: "lan0"}: 0, {Device: "wan0"}: 1, {Device: "wg0"}: 2,
	}}
	e := New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)
	return e, run
}

// Regressions from the four-reviewer audit. See forwarding_test.go for the rig:
// member `a` is ordinary, member `b` carries `drain;` in the CONFIG.

// TestEnableCannotLiftAConfigDrain is the maintenance-window lie.
//
// Config `drain` is a floor the runtime cannot lift, and that behaviour is
// correct. What was wrong was the report: `request ... enable` returned success
// and printed "enabled" for a member that went on refusing every new flow. An
// operator bringing an ISP back at the end of a window was told traffic had
// returned when it had not.
func TestEnableCannotLiftAConfigDrain(t *testing.T) {
	e, run := fwdTestEngine(t)

	err := e.SetForwardingAdmin("isp", "b", runner.FwdAdminEnabled, "")
	if err == nil {
		t.Fatal("enabling a config-drained member reported success; it takes no new flows")
	}
	var drain ErrForwardingConfigDrain
	if !errors.As(err, &drain) {
		t.Fatalf("error is %T (%v), want ErrForwardingConfigDrain so callers can "+
			"report a conflict rather than a missing member", err, err)
	}
	// The message has to tell an operator what to actually do.
	for _, want := range []string{"drain", "configuration", "commit", "isp", "b"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message does not mention %q: %s", want, err.Error())
		}
	}
	// And the state genuinely is still draining.
	rt := run.ForwardingRuntime()[runner.FwdMemberRef{Group: "isp", Member: "b"}]
	if rt.Admin != runner.FwdAdminDrain {
		t.Fatalf("member b admin = %v, want drain (the config says so)", rt.Admin)
	}

	// A member with no config drain enables normally and says nothing.
	if err := e.SetForwardingAdmin("isp", "a", runner.FwdAdminDrain, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.SetForwardingAdmin("isp", "a", runner.FwdAdminEnabled, ""); err != nil {
		t.Fatalf("enabling an ordinary member failed: %v", err)
	}
}

// TestEnableStillClearsAnOperatorDisableOnADrainedMember: the request is
// refused as an outcome, but the operator state it carried really was applied.
// Reporting the conflict must not mean silently dropping the change, or an
// operator would be left with a stale `disabled` they thought they had cleared.
func TestEnableStillClearsAnOperatorDisableOnADrainedMember(t *testing.T) {
	e, run := fwdTestEngine(t)
	if err := e.SetForwardingAdmin("isp", "b", runner.FwdAdminDisabled, "swap"); err != nil {
		t.Fatal(err)
	}
	rt := run.ForwardingRuntime()[runner.FwdMemberRef{Group: "isp", Member: "b"}]
	if rt.Admin != runner.FwdAdminDisabled {
		t.Fatalf("member b admin = %v, want disabled", rt.Admin)
	}
	var drain ErrForwardingConfigDrain
	err := e.SetForwardingAdmin("isp", "b", runner.FwdAdminEnabled, "")
	if !errors.As(err, &drain) {
		t.Fatalf("expected the config-drain conflict, got %v", err)
	}
	if !drain.Cleared {
		t.Error("Cleared is false; the operator disable WAS lifted and the message should say so")
	}
	rt = run.ForwardingRuntime()[runner.FwdMemberRef{Group: "isp", Member: "b"}]
	if rt.Admin != runner.FwdAdminDrain {
		t.Fatalf("member b admin = %v, want drain: the disable should be gone and the "+
			"config drain left standing", rt.Admin)
	}
}

// TestOperatorCanDegradeAMember covers the state that used to be unreachable.
//
// `degraded-weight` is a documented, validated group setting with a default,
// and `degraded` is a documented member state — but nothing could produce it.
// Automatic degradation still waits for path probing; this is the operator
// saying so explicitly.
func TestOperatorCanDegradeAMember(t *testing.T) {
	// A tunnel member, deliberately: it has no next-hop to resolve, so it
	// measures HEALTHY in a rig with no neighbour table, and the operator's
	// assertion is the only thing that can move its health.
	e, run := fwdTunnelEngine(t)
	ref := runner.FwdMemberRef{Group: "isp", Member: "a"}

	if err := e.SetForwardingDegraded("isp", "nope", true, ""); err == nil {
		t.Fatal("degrading an unknown member must fail")
	}
	if err := e.SetForwardingDegraded("isp", "a", true, "packet loss"); err != nil {
		t.Fatal(err)
	}
	rt := run.ForwardingRuntime()[ref]
	if rt.Health != runner.FwdDegraded {
		t.Fatalf("health = %v, want degraded", rt.Health)
	}
	if !strings.Contains(rt.HealthReason, "packet loss") {
		t.Fatalf("health reason = %q, want the operator's note", rt.HealthReason)
	}
	// Degraded is a HEALTH fact: it must not have invented an admin state.
	if rt.Admin != runner.FwdAdminEnabled {
		t.Fatalf("admin = %v, want enabled: degrading is not draining", rt.Admin)
	}

	// It reaches the effective state the datapath acts on, which is what makes
	// degraded-weight take effect at all.
	if got := rt.Effective(); got != runner.FwdStateDegraded {
		t.Fatalf("effective = %v, want degraded", got)
	}

	// The two dimensions compose, and drain outranks degraded in the effective
	// state (taking no new flows is stricter than taking fewer).
	if err := e.SetForwardingAdmin("isp", "a", runner.FwdAdminDrain, "window"); err != nil {
		t.Fatal(err)
	}
	rt = run.ForwardingRuntime()[ref]
	if rt.Admin != runner.FwdAdminDrain || rt.Health != runner.FwdDegraded {
		t.Fatalf("the two dimensions did not compose: %+v", rt)
	}

	// Clearing the health assertion leaves the drain alone.
	if err := e.SetForwardingDegraded("isp", "a", false, ""); err != nil {
		t.Fatal(err)
	}
	rt = run.ForwardingRuntime()[ref]
	if rt.Health == runner.FwdDegraded {
		t.Fatal("member a is still degraded after the assertion was withdrawn")
	}
	if rt.Admin != runner.FwdAdminDrain {
		t.Fatalf("admin = %v, want drain: withdrawing degraded must not undrain", rt.Admin)
	}
}

// TestMeasuredDownBeatsOperatorDegraded: an operator asserting a path is merely
// weak must not be able to talk a broken path back into service. This rig has
// no resolved neighbours, so every member measures down.
func TestMeasuredDownBeatsOperatorDegraded(t *testing.T) {
	e, run := fwdTestEngine(t)
	if err := e.SetForwardingDegraded("isp", "a", true, "slow"); err != nil {
		t.Fatal(err)
	}
	rt := run.ForwardingRuntime()[runner.FwdMemberRef{Group: "isp", Member: "a"}]
	if rt.Health != runner.FwdDown {
		t.Fatalf("health = %v, want down: the next-hop has not resolved, and an "+
			"operator's opinion does not override a measurement", rt.Health)
	}
	if rt.Effective() != runner.FwdStateDown {
		t.Fatalf("effective = %v, want down", rt.Effective())
	}
}

// TestUnresolvedMemberAsksForResolution is the circular dependency.
//
// ARP is emitted only by the packet path, for a packet already being forwarded
// to an unresolved next-hop. A member whose next-hop has not resolved is judged
// down, a down member is excluded from every bucket table, and an excluded
// member gets no packets — so nothing ever asked, and a configured member
// stayed down for ever on a cold boot with no BGP session and no static
// neighbour. The health pass now asks on the member's behalf.
func TestUnresolvedMemberAsksForResolution(t *testing.T) {
	e, run := fwdTestEngine(t)
	e.mu.Lock()
	cfg := e.active.Load().Effective
	rt, probes := e.fwdRuntimeLocked(run, cfg)
	e.mu.Unlock()

	for ref, m := range rt {
		if m.Health != runner.FwdDown || m.HealthReason != "next-hop unresolved" {
			t.Fatalf("%v: health %v (%q), want down/next-hop unresolved in a rig with "+
				"no neighbours", ref, m.Health, m.HealthReason)
		}
	}
	if len(probes) != 2 {
		t.Fatalf("%d resolution requests for 2 unresolved members: %+v", len(probes), probes)
	}
	// Both upstream next-hops, each out of its own interface.
	byIf := map[uint16]uint32{}
	for _, p := range probes {
		if p.V6 {
			t.Fatalf("unexpected IPv6 probe in an IPv4 rig: %+v", p)
		}
		byIf[p.IfID] = p.IP4
	}
	if got := byIf[1]; got != 0xc0000201 { // 192.0.2.1 out of wan0
		t.Errorf("probe out of wan0 targets %#x, want 192.0.2.1", got)
	}
	if got := byIf[2]; got != 0xc6336401 { // 198.51.100.1 out of wan1
		t.Errorf("probe out of wan1 targets %#x, want 198.51.100.1", got)
	}

	// Rate limited: a second pass in the same instant must not re-ask. The
	// monitor ticks four times a second and this puts packets on the wire.
	e.mu.Lock()
	_, again := e.fwdRuntimeLocked(run, cfg)
	e.mu.Unlock()
	if len(again) != 0 {
		t.Fatalf("%d resolution requests repeated immediately; the rate limit is not "+
			"holding: %+v", len(again), again)
	}
}

// TestEveryPushRecordsWhatTheWorkersHold is the guard behind a defect the
// cold-start lab surfaced.
//
// The health monitor skips a push when nothing has changed since the last one.
// It used to compare against a cache private to its own goroutine — but commits
// and operator requests push runtime state too, through fwdPushLocked. When
// those two disagreed, a state a commit had pushed was invisible to the
// monitor's comparison, so once the world returned to what the MONITOR last
// saw, the monitor concluded nothing had changed and never corrected the
// workers. A member that happened to be down at commit time stayed down in the
// runtime state permanently, however healthy it measured afterwards.
//
// The invariant that makes that impossible: after any push, the recorded state
// is exactly what the workers hold.
func TestEveryPushRecordsWhatTheWorkersHold(t *testing.T) {
	e, run := fwdTestEngine(t)
	check := func(what string) {
		t.Helper()
		e.mu.Lock()
		last := e.fwdLastRT
		e.mu.Unlock()
		if !maps.Equal(last, run.ForwardingRuntime()) {
			t.Fatalf("after %s the recorded state and the workers' state differ:\n"+
				"recorded %+v\nworkers  %+v", what, last, run.ForwardingRuntime())
		}
	}

	// The commit path.
	e.mu.Lock()
	if err := e.fwdPushLocked(); err != nil {
		e.mu.Unlock()
		t.Fatal(err)
	}
	e.mu.Unlock()
	check("a commit-path push")

	// The operator paths, both dimensions.
	if err := e.SetForwardingAdmin("isp", "a", runner.FwdAdminDrain, "window"); err != nil {
		t.Fatal(err)
	}
	check("an operator drain")
	if err := e.SetForwardingDegraded("isp", "a", true, "loss"); err != nil {
		t.Fatal(err)
	}
	check("an operator degrade")

	// And the monitor's own tick.
	e.mu.Lock()
	e.fwdTickLocked(run, e.active.Load().Effective)
	e.mu.Unlock()
	check("a monitor tick")
}

// TestATickAfterACommitPushCorrectsTheWorkers is the scenario itself: the
// monitor must be willing to overwrite a state that some OTHER push installed.
func TestATickAfterACommitPushCorrectsTheWorkers(t *testing.T) {
	e, run := fwdTunnelEngine(t)
	ref := runner.FwdMemberRef{Group: "isp", Member: "a"}

	// Settle: the monitor has seen and pushed the healthy state.
	e.mu.Lock()
	e.fwdTickLocked(run, e.active.Load().Effective)
	e.mu.Unlock()
	if got := run.ForwardingRuntime()[ref].Health; got != runner.FwdHealthy {
		t.Fatalf("health = %v, want healthy", got)
	}

	// Something other than the monitor pushes a different state.
	if err := e.SetForwardingDegraded("isp", "a", true, "loss"); err != nil {
		t.Fatal(err)
	}
	if got := run.ForwardingRuntime()[ref].Health; got != runner.FwdDegraded {
		t.Fatalf("health = %v, want degraded after the operator's push", got)
	}

	// Withdraw it at the source, then let ONLY the monitor run. It has to
	// notice, even though the state it is restoring is the one it last saw.
	e.mu.Lock()
	delete(e.fwdAdmin, ref)
	e.fwdTickLocked(run, e.active.Load().Effective)
	e.mu.Unlock()
	if got := run.ForwardingRuntime()[ref].Health; got != runner.FwdHealthy {
		t.Fatalf("health = %v, want healthy: the monitor did not correct a state "+
			"another push had installed", got)
	}
}

// TestTheTwoDimensionsKeepTheirOwnNotes: an operator drains for one reason and
// degrades for another. One shared note field made the second overwrite the
// first, and then explained BOTH columns with whichever survived — a sentence
// guaranteed to be wrong about one of the two facts it was labelling.
func TestTheTwoDimensionsKeepTheirOwnNotes(t *testing.T) {
	e, run := fwdTunnelEngine(t)
	ref := runner.FwdMemberRef{Group: "isp", Member: "a"}

	if err := e.SetForwardingDegraded("isp", "a", true, "packet loss"); err != nil {
		t.Fatal(err)
	}
	if err := e.SetForwardingAdmin("isp", "a", runner.FwdAdminDrain, "maintenance window"); err != nil {
		t.Fatal(err)
	}
	rt := run.ForwardingRuntime()[ref]
	if !strings.Contains(rt.AdminReason, "maintenance window") {
		t.Errorf("admin reason = %q, want the drain's note", rt.AdminReason)
	}
	if !strings.Contains(rt.HealthReason, "packet loss") {
		t.Errorf("health reason = %q, want the degrade's note", rt.HealthReason)
	}
}

// TestClearedReportsWhetherAnOperatorStateWasLifted: the conflict returned by
// enabling a config-drained member says whether it also lifted an operator
// state. That flag is read from the state BEFORE the update, and a member that
// was both disabled and degraded still had a disable to lift.
func TestClearedReportsWhetherAnOperatorStateWasLifted(t *testing.T) {
	e, _ := fwdTestEngine(t)
	if err := e.SetForwardingDegraded("isp", "b", true, "loss"); err != nil {
		t.Fatal(err)
	}
	if err := e.SetForwardingAdmin("isp", "b", runner.FwdAdminDisabled, "swap"); err != nil {
		t.Fatal(err)
	}
	var drain ErrForwardingConfigDrain
	if err := e.SetForwardingAdmin("isp", "b", runner.FwdAdminEnabled, ""); !errors.As(err, &drain) {
		t.Fatalf("expected the config-drain conflict, got %v", err)
	}
	if !drain.Cleared {
		t.Error("Cleared is false, but an operator disable was lifted by this request")
	}
}
