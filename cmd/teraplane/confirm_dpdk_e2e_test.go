//go:build linux && cgo && dpdk && amd64

package main

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// The first dpdk port a process tries to open starts DPDK's environment, even
// if the port does not open, and `system dpdk` cannot change after. A
// confirmed commit of the `system dpdk` settings alone is waiting, its
// rollback being to remove them. A second commit takes the settings out
// again and asks for the first dpdk port, on a netdev that does not exist.
// Applied, its restart would start the environment and fail, the
// configuration with the settings would be put back, and the waiting
// rollback could not remove them ("system dpdk: DPDK's environment (EAL) is
// configured once per process"). So the second commit is refused before
// anything is applied, and the rollback runs.
//
// First in the file: it must find the environment not running, and leaves it
// so. The tests here that need DPDK's environment not yet started skip in a
// process that has started it, so run them on their own:
// go test -tags dpdk -run 'TestE2E(CommitThatWould|ConfirmedCommitThatStartsDPDK)' ./cmd/teraplane/
func TestE2ECommitThatWouldStartDPDKUnderAWaitingRollbackIsRefused(t *testing.T) {
	if runner.DPDKEALStarted() {
		t.Skip("DPDK's environment is already running in this process")
	}
	const (
		sys  = "system { dpdk { hugepages off; memory 256; eal-args [ \"--no-pci\" ]; } }\n"
		kern = "interfaces { gvC1 { driver afpacket; address 10.31.9.1/24; } }\nrouting { table main { } }"
		dpdk = "interfaces { dv0 { driver dpdk; dpdk { device \"net_af_packet0,iface=gvCnone\"; } address 10.31.9.1/24; } }\nrouting { table main { } }"
	)
	g := confirmRestartRig(t, kern)
	boot := g.eng.ActiveConfig().Text
	if err := g.confirmed(sys+kern, 3); err != nil {
		t.Fatalf("the settings alone under -confirm: %v", err)
	}
	waiting := g.eng.ActiveConfig()
	deadline, _ := g.eng.PendingConfirm()
	run := g.eng.Runner()

	// Ordinary, and it would fail: the netdev under the dpdk port is not there.
	if err := g.eng.SetCandidate(dpdk); err != nil {
		t.Fatal(err)
	}
	_, err := g.eng.Commit(engine.CommitOpts{})
	if err == nil {
		t.Fatal("rig: a dpdk port on a netdev that does not exist was committed")
	}
	for _, want := range []string{"cannot commit: a commit is waiting to be confirmed", "system dpdk", "Confirm the waiting commit and commit this again, or let it expire"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if runner.DPDKEALStarted() {
		t.Error("the commit started DPDK's environment under a rollback that has to change its settings")
	}
	if g.eng.Runner() != run {
		t.Error("the refused commit restarted the ports")
	}
	if a := g.eng.ActiveConfig(); a.Generation != waiting.Generation || a.Text != waiting.Text {
		t.Errorf("the refused commit changed what runs (generation %d)", a.Generation)
	}
	if d, armed := g.eng.PendingConfirm(); !armed || !d.Equal(deadline) {
		t.Fatal("the refused commit took the timer away")
	}
	// And the same under -confirm.
	if err := g.confirmed(dpdk, 300); err == nil || !strings.Contains(err.Error(), "waiting to be confirmed") {
		t.Errorf("the same commit under -confirm: err = %v", err)
	}

	g.expire()
	if a := g.eng.ActiveConfig(); a.Text != boot {
		t.Errorf("after the timeout the router does not run what it booted with:\n%s", a.Text)
	}
	if d := g.eng.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
}

// DPDK's environment is configured once per process, by the first dpdk port
// that opens. A confirmed commit that brings `system dpdk` and the first dpdk
// port together would start the environment, and its rollback, which removes
// `system dpdk`, could not run after that. Nothing has started when the
// commit is made, so neither its plan nor its rollback's is refused by the
// dataplane then: the commit is refused for what it would start, before
// anything is applied. What the refusal says to do works: the settings on
// their own first, then the port under -confirm.
//
// The dpdk port is a net_af_packet vdev over the veth: no hardware and no
// hugepages. The environment this test starts stays for the process.
func TestE2EConfirmedCommitThatStartsDPDKWithItsSettingsIsRefused(t *testing.T) {
	if runner.DPDKEALStarted() {
		t.Skip("DPDK's environment is already running in this process")
	}
	const (
		sys  = "system { dpdk { hugepages off; memory 256; eal-args [ \"--no-pci\" ]; } }\n"
		kern = "interfaces { gvC1 { driver afpacket; address 10.31.9.1/24; } }\nrouting { table main { } }"
		dpdk = "interfaces { dv0 { driver dpdk; dpdk { device \"net_af_packet0,iface=gvC1\"; } address 10.31.9.1/24; } }\nrouting { table main { } }"
	)
	g := confirmRestartRig(t, kern)
	boot := g.eng.ActiveConfig()
	run := g.eng.Runner()

	err := g.confirmed(sys+dpdk, 1)
	if err == nil {
		g.expire()
		t.Fatalf("a confirmed commit that starts DPDK's environment with settings its rollback removes was applied; "+
			"at the timeout the router runs\n%s\ndegraded: %v", g.eng.ActiveConfig().Text, g.eng.Degraded())
	}
	for _, want := range []string{"cannot arm confirmed commit: it opens this daemon's first dpdk port",
		"the rollback of this commit would have to change the `system dpdk` settings and could not",
		"Commit the `system dpdk` settings on their own first, and when that commit stands make the port change under -confirm"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if a := g.eng.ActiveConfig(); a.Generation != boot.Generation || a.Text != boot.Text {
		t.Errorf("the refused commit changed what runs (generation %d)", a.Generation)
	}
	if g.eng.Runner() != run {
		t.Error("the refused commit restarted the ports")
	}
	if runner.DPDKEALStarted() {
		t.Fatal("the refused commit started DPDK's environment")
	}
	if _, armed := g.eng.PendingConfirm(); armed {
		t.Error("the refused commit armed a timer")
	}

	// What it says to do: the settings alone, without -confirm.
	if err := g.eng.SetCandidate(sys + kern); err != nil {
		t.Fatal(err)
	}
	if _, err := g.eng.Commit(engine.CommitOpts{}); err != nil {
		t.Fatalf("`system dpdk` on its own: %v", err)
	}
	if runner.DPDKEALStarted() {
		t.Fatal("the settings alone started DPDK's environment")
	}
	settled := g.eng.ActiveConfig().Text

	// Then the port under -confirm, left to run out.
	if err := g.confirmed(sys+dpdk, 1); err != nil {
		t.Fatalf("the port change under -confirm: %v", err)
	}
	if !runner.DPDKEALStarted() || g.eng.ActiveConfig().Effective.Interfaces["dv0"] == nil {
		t.Fatal("the dpdk port is not running")
	}
	g.expire()
	a := g.eng.ActiveConfig()
	if a.Text != settled || a.Effective.Interfaces["gvC1"] == nil {
		t.Errorf("after the timeout the router does not run the configuration before the port change:\n%s", a.Text)
	}
	if d := g.eng.Degraded(); len(d) != 0 {
		t.Errorf("degraded: %v", d)
	}
}
