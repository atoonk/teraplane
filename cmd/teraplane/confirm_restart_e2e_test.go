package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/runner"
)

// A confirmed commit that restarts the ports leaves a runner built from its
// own configuration, packet buffers included, and its rollback runs on that
// runner. Whether the rollback can run is asked before the commit is applied,
// so it has to be asked of the buffers the commit will leave and not of the
// ones running when it is made. These tests restart real ports (a veth pair,
// afpacket) and let the timer fire.

// confirmRig is an engine on a veth pair, gvC1 and gvC2, booted on text.
type confirmRig struct {
	t   *testing.T
	eng *engine.Engine
}

func confirmRestartRig(t *testing.T, text string) *confirmRig {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root (veth)")
	}
	unlock := robustness.LockE2E()
	t.Cleanup(unlock)
	exec.Command("ip", "link", "del", "gvC1").Run()
	if out, err := exec.Command("ip", "link", "add", "gvC1", "type", "veth", "peer", "name", "gvC2").CombinedOutput(); err != nil {
		t.Fatalf("veth: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", "gvC1").Run() })
	for _, d := range []string{"gvC1", "gvC2"} {
		exec.Command("sysctl", "-qw", "net.ipv6.conf."+d+".disable_ipv6=1").Run()
		if out, err := exec.Command("ip", "link", "set", d, "mtu", "4000", "up").CombinedOutput(); err != nil {
			t.Fatalf("link %s: %v: %s", d, err, out)
		}
	}
	cfg, err := config.Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatal(err)
	}
	run, err := runner.Start(cfg.Effective(), 64)
	if err != nil {
		t.Fatalf("runner start: %v", err)
	}
	eng := engine.New(cfg, run, "", t.TempDir())
	// The runner is whichever one the last restart left.
	t.Cleanup(func() { eng.Close(); eng.Runner().Stop() })
	return &confirmRig{t: t, eng: eng}
}

// confirmText is the rig's configuration: gvC1 at mtu, and gvC2 or not.
func confirmText(mtu int, second bool) string {
	b := ""
	if second {
		b = "gvC2 { driver afpacket; }"
	}
	return fmt.Sprintf("interfaces { gvC1 { driver afpacket; mtu %d; address 10.31.9.1/24; } %s }\nrouting { table main { } }", mtu, b)
}

func (g *confirmRig) confirmed(text string, seconds int) error {
	g.t.Helper()
	if err := g.eng.SetCandidate(text); err != nil {
		g.t.Fatalf("candidate: %v", err)
	}
	_, err := g.eng.Commit(engine.CommitOpts{ConfirmSeconds: seconds})
	return err
}

func (g *confirmRig) ceiling(want int) {
	g.t.Helper()
	if got := g.eng.Runner().PoolMTUCeiling(); got != want {
		g.t.Fatalf("the packet buffers carry an mtu of %d, want %d", got, want)
	}
}

// expire waits for the timer to fire and the rollback to end.
func (g *confirmRig) expire() {
	g.t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, armed := g.eng.PendingConfirm(); !armed {
			return
		}
	}
	g.t.Fatal("the confirmation timer did not fire")
}

// The second of two confirmed commits removes a port, which restarts the
// ports, and lowers the only large mtu, so the buffers it leaves are a size
// smaller. The way back is still the first one's: the mtu at 3000, and
// nothing else, which is a live change the smaller buffers would refuse at
// the timeout. So the commit is held to the buffers it would leave, not to
// the larger ones running when it is made, and is refused before anything is
// applied.
func TestE2EConfirmedCommitThatShrinksTheBuffersUnderItsRollbackIsRefused(t *testing.T) {
	g := confirmRestartRig(t, confirmText(3000, false))
	boot := g.eng.ActiveConfig().Text
	g.ceiling(4014)
	if err := g.confirmed(confirmText(3000, true), 300); err != nil {
		t.Fatalf("the first confirmed commit: %v", err)
	}
	g.ceiling(4014)
	first := g.eng.ActiveConfig()
	firstDeadline, _ := g.eng.PendingConfirm()

	err := g.confirmed(confirmText(1500, false), 1)
	if err == nil {
		g.expire()
		t.Fatalf("a confirmed commit whose rollback its own buffers refuse was applied; at the timeout the router "+
			"runs mtu %d (booted with 3000), degraded: %v",
			g.eng.ActiveConfig().Effective.Interfaces["gvC1"].MTU, g.eng.Degraded())
	}
	// It says where the rollback goes (not to the running configuration: one
	// commit is waiting), what it cannot put back, and three things to do.
	// The mtu to keep is the smallest whose buffers carry 3000.
	for _, want := range []string{"cannot arm confirmed commit: the rollback of this commit (to the configuration before generation",
		"would have to put mtu gvC1 back at 3000", "would carry at most 1966",
		"Keep an interface mtu of 1967 or more in this commit, make the mtu change in a separate commit, or commit without -confirm"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if a := g.eng.ActiveConfig(); a.Generation != first.Generation || a.Text != first.Text {
		t.Errorf("the refused commit changed what runs (generation %d)", a.Generation)
	}
	g.ceiling(4014) // no port restart happened
	if d, armed := g.eng.PendingConfirm(); !armed || !d.Equal(firstDeadline) {
		t.Error("the refused commit took the first one's timer away")
	}
	if d := g.eng.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}

	// What it says to do is true. One mtu lower, 1966, is refused the same
	// way; with the mtu at 1967 the same confirmed commit is taken, on
	// buffers that carry the rollback's 3000.
	if err := g.confirmed(confirmText(1966, false), 300); err == nil || !strings.Contains(err.Error(), "mtu of 1967 or more") {
		t.Fatalf("the same commit with the mtu at 1966: err = %v, want it refused", err)
	}
	if err := g.confirmed(confirmText(1967, false), 300); err != nil {
		t.Fatalf("the same commit with the mtu kept at 1967, as the refusal says: %v", err)
	}
	g.ceiling(4014)
	// A third confirmed commit that keeps the mtu is taken (it adds a route,
	// live; its way back removes the port again, a restart that sizes its
	// own buffers), and at its timeout the router is back on what it booted
	// with.
	withRoute := strings.Replace(confirmText(3000, true), "table main { }",
		"table main { route 10.31.99.0/24 { next-hop 10.31.9.2; } }", 1)
	if err := g.confirmed(withRoute, 1); err != nil {
		t.Fatalf("a confirmed commit that keeps the mtu: %v", err)
	}
	g.expire()
	if a := g.eng.ActiveConfig(); a.Text != boot {
		t.Errorf("after the timeout the router does not run what it booted with:\n%s", a.Text)
	}
	if d := g.eng.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
}

// The other way about: the first confirmed commit left small buffers (the
// mtu lowered, a port added), and the second removes the port and raises the
// mtu, so the buffers it leaves carry the 3000 its rollback restores. It is
// held to those and not to the small ones running when it is made: it is
// taken, and at the timeout the mtu is 3000 again, live, on the buffers the
// commit left.
func TestE2EConfirmedCommitThatGrowsTheBuffersForItsRollbackIsTaken(t *testing.T) {
	g := confirmRestartRig(t, confirmText(3000, false))
	boot := g.eng.ActiveConfig().Text
	g.ceiling(4014)
	if err := g.confirmed(confirmText(1500, true), 300); err != nil {
		t.Fatalf("the first confirmed commit: %v", err)
	}
	g.ceiling(1966)

	if err := g.confirmed(confirmText(3500, false), 1); err != nil {
		t.Fatalf("a confirmed commit whose rollback fits the buffers it leaves was refused: %v", err)
	}
	g.ceiling(4014)
	run := g.eng.Runner()
	g.expire()

	a := g.eng.ActiveConfig()
	if a.Text != boot || a.Effective.Interfaces["gvC1"].MTU != 3000 {
		t.Errorf("after the timeout the router does not run what it booted with:\n%s", a.Text)
	}
	if d := g.eng.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
	if g.eng.Runner() != run {
		t.Error("the rollback of an mtu alone restarted the ports")
	}
	g.ceiling(4014)
	if _, armed := g.eng.PendingConfirm(); armed {
		t.Error("a timer is still armed")
	}
}

// confirmTextWithMissingPort is confirmText(mtu, false) and a port on a
// netdev that does not exist: a commit of it restarts the ports and fails.
func confirmTextWithMissingPort(mtu int) string {
	return strings.Replace(confirmText(mtu, false), "interfaces {", "interfaces { gvCnone { driver afpacket; }", 1)
}

// A commit that fails in its port restart puts the previous configuration
// back on a new runner. A confirmed commit is waiting that lowered the mtu
// live, on buffers that still carry the 3000 its rollback restores. The
// runner that comes back keeps the buffers of the one that was stopped, and
// not the smaller ones the lowered mtu asks for (which carry 1966), so the
// rollback runs at the timeout.
func TestE2EFailedPortRestartKeepsTheBuffersAWaitingRollbackNeeds(t *testing.T) {
	g := confirmRestartRig(t, confirmText(3000, false))
	boot := g.eng.ActiveConfig().Text
	if err := g.confirmed(confirmText(1500, false), 3); err != nil {
		t.Fatalf("the confirmed commit: %v", err)
	}
	g.ceiling(4014) // lowered live: the buffers are the boot's
	unconfirmed := g.eng.ActiveConfig()
	deadline, _ := g.eng.PendingConfirm()
	run := g.eng.Runner()

	if err := g.eng.SetCandidate(confirmTextWithMissingPort(1500)); err != nil {
		t.Fatal(err)
	}
	_, err := g.eng.Commit(engine.CommitOpts{})
	if err == nil || !strings.Contains(err.Error(), "previous config restored") {
		t.Fatalf("a port on a netdev that does not exist: err = %v, want the restart failed and the previous configuration restored", err)
	}
	if g.eng.Runner() == run {
		t.Fatal("rig: the failed commit did not restart the ports")
	}
	if a := g.eng.ActiveConfig(); a.Generation != unconfirmed.Generation || a.Text != unconfirmed.Text {
		t.Errorf("the failed commit changed what runs (generation %d)", a.Generation)
	}
	if d, armed := g.eng.PendingConfirm(); !armed || !d.Equal(deadline) {
		t.Fatal("the failed commit took the timer away")
	}
	if got := g.eng.Runner().PoolMTUCeiling(); got != 4014 {
		t.Errorf("after the failed restart the packet buffers carry an mtu of %d; the rollback that is waiting restores 3000", got)
	}

	g.expire()
	a := g.eng.ActiveConfig()
	if a.Text != boot || a.Effective.Interfaces["gvC1"].MTU != 3000 {
		t.Errorf("after the timeout the router does not run what it booted with:\n%s", a.Text)
	}
	if d := g.eng.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
}

// With nothing waiting, a failed port restart recovers: the configuration
// that was running, on a runner that works, the commit refused. And a restart that succeeds sizes the buffers from the
// configuration it applies, smaller ones included: only the recovery keeps a
// size.
func TestE2EFailedPortRestartRecoversAndASuccessfulOneSizesItsOwnBuffers(t *testing.T) {
	g := confirmRestartRig(t, confirmText(3000, false))
	g.ceiling(4014)
	if err := g.eng.SetCandidate(confirmText(1500, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.eng.Commit(engine.CommitOpts{}); err != nil {
		t.Fatalf("lowering the mtu: %v", err)
	}
	g.ceiling(4014)
	running := g.eng.ActiveConfig()
	run := g.eng.Runner()

	if err := g.eng.SetCandidate(confirmTextWithMissingPort(1500)); err != nil {
		t.Fatal(err)
	}
	_, err := g.eng.Commit(engine.CommitOpts{})
	if err == nil || !strings.Contains(err.Error(), "previous config restored") {
		t.Fatalf("err = %v, want the restart failed and the previous configuration restored", err)
	}
	if a := g.eng.ActiveConfig(); a.Generation != running.Generation || a.Text != running.Text {
		t.Errorf("the failed commit changed what runs (generation %d)", a.Generation)
	}
	if g.eng.Runner() == run || len(g.eng.Runner().Workers) == 0 {
		t.Fatal("no new runner after the failed restart")
	}
	if _, ok := g.eng.Runner().IfID(config.LogicalIf{Device: "gvC1"}); !ok {
		t.Error("the recovered runner does not have the port")
	}
	if d := g.eng.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
	if _, armed := g.eng.PendingConfirm(); armed {
		t.Error("a timer is armed")
	}
	// The recovered runner takes a live commit.
	withRoute := strings.Replace(confirmText(1500, false), "table main { }",
		"table main { route 10.31.99.0/24 { next-hop 10.31.9.2; } }", 1)
	if err := g.eng.SetCandidate(withRoute); err != nil {
		t.Fatal(err)
	}
	if _, err := g.eng.Commit(engine.CommitOpts{}); err != nil {
		t.Fatalf("a commit on the recovered runner: %v", err)
	}

	// A restart that succeeds: a second port, the mtu still 1500.
	if err := g.eng.SetCandidate(confirmText(1500, true)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.eng.Commit(engine.CommitOpts{}); err != nil {
		t.Fatalf("adding a port: %v", err)
	}
	g.ceiling(1966)
}

// The recovery from a failed port restart starts the previous configuration
// on the buffers of the runner that was stopped, and if that start fails, on
// the size the configuration asks for: a warning, and a runner that works.
// The first start is made to fail here (runner.FailNextRecoveryStart), after
// it has filled in the queue count of the afxdp port in the configuration it
// was given. Each start is given a copy of its own: the second finds no
// queue count written and takes the hardware's as the first did, and the
// running configuration, which the copies are of, is not written into.
func TestE2EPortRestartRecoveryStartsAgainWhenItsFirstStartFails(t *testing.T) {
	text := func(mtu int, missing bool) string {
		none := ""
		if missing {
			none = "gvCnone { driver afxdp; generic; }"
		}
		return fmt.Sprintf("interfaces { gvC1 { driver afxdp; generic; mtu %d; address 10.31.9.1/24; } %s }\nrouting { table main { } }", mtu, none)
	}
	g := confirmRestartRig(t, text(3000, false))
	var logMu sync.Mutex
	var logged strings.Builder
	oldLog := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logged.Write(p)
	}), nil)))
	t.Cleanup(func() { slog.SetDefault(oldLog) })

	g.ceiling(4014)
	if err := g.eng.SetCandidate(text(1500, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := g.eng.Commit(engine.CommitOpts{}); err != nil {
		t.Fatalf("lowering the mtu: %v", err)
	}
	g.ceiling(4014) // live: the buffers are larger than the configuration asks for
	running := g.eng.ActiveConfig()
	if q := running.Effective.Interfaces["gvC1"].Queues; q != 0 {
		t.Fatalf("rig: the running configuration has queues %d written", q)
	}
	run := g.eng.Runner()

	runner.FailNextRecoveryStart()
	t.Cleanup(runner.ClearRecoveryStartFault)
	if err := g.eng.SetCandidate(text(1500, true)); err != nil {
		t.Fatal(err)
	}
	_, err := g.eng.Commit(engine.CommitOpts{})
	if err == nil || !strings.Contains(err.Error(), "previous config restored") {
		t.Fatalf("err = %v, want the restart failed and the previous configuration restored", err)
	}
	logMu.Lock()
	log := logged.String()
	logMu.Unlock()
	if !strings.Contains(log, "port restart recovery: the previous configuration did not start on the packet buffers") ||
		!strings.Contains(log, "injected: the recovering runner could not be started") {
		t.Errorf("no warning that the recovery fell back to the configuration's own buffers:\n%s", log)
	}
	if g.eng.Runner() == run || len(g.eng.Runner().Workers) == 0 {
		t.Fatal("no new runner after the failed restart")
	}
	g.ceiling(1966) // the configuration's own size
	if a := g.eng.ActiveConfig(); a.Generation != running.Generation || a.Text != running.Text {
		t.Errorf("the failed commit changed what runs (generation %d)", a.Generation)
	}
	// The start that succeeded was given a configuration with no queue count
	// in it: it took the hardware's, as a count nobody wrote.
	if !g.eng.Runner().QueuesDefaulted("gvC1") {
		t.Error("the second recovery start read a queue count in its configuration: the one the first start had filled in")
	}
	// Neither start wrote into the running configuration.
	if q := g.eng.ActiveConfig().Effective.Interfaces["gvC1"].Queues; q != 0 {
		t.Errorf("a recovery start wrote queues %d into the running configuration: the start after it, and "+
			"every reader of the configuration, takes that for a count the operator wrote", q)
	}
	if _, ok := g.eng.Runner().IfID(config.LogicalIf{Device: "gvC1"}); !ok {
		t.Error("the recovered runner does not have the port")
	}
	// It takes a live commit, and its plan is the route alone.
	withRoute := strings.Replace(text(1500, false), "table main { }",
		"table main { route 10.31.99.0/24 { next-hop 10.31.9.2; } }", 1)
	if err := g.eng.SetCandidate(withRoute); err != nil {
		t.Fatal(err)
	}
	res, err := g.eng.Commit(engine.CommitOpts{})
	if err != nil {
		t.Fatalf("a commit on the recovered runner: %v", err)
	}
	if len(res.Changes) != 1 || res.Changes[0].Kind != config.KindRoute {
		t.Errorf("the plan of a route added on the recovered runner: %+v", res.Changes)
	}
	if d := g.eng.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
