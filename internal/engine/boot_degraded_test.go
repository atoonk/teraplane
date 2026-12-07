package engine

import (
	"strings"
	"testing"
)

// bootNotes is the degraded list's details that a boot recorded.
func bootNotes(e *Engine) []string {
	var out []string
	for _, n := range e.Degraded() {
		if strings.HasPrefix(n.Detail, "boot: ") {
			out = append(out, n.Detail)
		}
	}
	return out
}

// TestBootTailscaleNodeThatCannotStartIsDegraded: a node that does not start
// at boot is in the degraded list, in the words a commit uses for the same
// failure. It used to be in the log only: `status` showed a healthy router.
func TestBootTailscaleNodeThatCannotStartIsDegraded(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
	if n := g.e.Degraded(); len(n) != 0 {
		t.Fatalf("degraded before anything was started: %v", n)
	}
	if err := g.e.StartTailscale(nil); err == nil {
		t.Fatal("the node started with an auth key file that does not exist: the test proves nothing")
	}
	got := bootNotes(g.e)
	if len(got) != 1 || !strings.HasPrefix(got[0], "boot: a tailscale node did not start; its tunnel is down") ||
		!strings.Contains(got[0], "ts0") {
		t.Fatalf("boot notes after a tailscale node failed to start: %q", got)
	}
}

// TestBootWireguardNodeThatCannotStartIsDegraded: the same for a static
// wireguard node, here one whose key file does not exist.
func TestBootWireguardNodeThatCannotStartIsDegraded(t *testing.T) {
	text := strings.Replace(wgConfText, "private-key EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=;",
		"private-key-file /nonexistent/teraplane-test.wgkey;", 1)
	if text == wgConfText {
		t.Fatal("the key line was not replaced: the node would start")
	}
	g := wrBoot(t, text)
	if err := g.e.StartWireguard(nil); err == nil {
		t.Fatal("the node started with a key file that does not exist: the test proves nothing")
	}
	got := bootNotes(g.e)
	if len(got) != 1 || !strings.HasPrefix(got[0], "boot: a wireguard node did not start; its tunnel is down") ||
		!strings.Contains(got[0], "wg0") {
		t.Fatalf("boot notes after a wireguard node failed to start: %q", got)
	}
}

// TestBootWithNothingFailingIsNotDegraded: the control. A boot whose nodes
// have nothing to start records nothing.
func TestBootWithNothingFailingIsNotDegraded(t *testing.T) {
	g := tsBoot(t, tsConf(nil, tsDefault))
	if err := g.e.StartTailscale(nil); err != nil {
		t.Fatalf("StartTailscale with no tailscale interface: %v", err)
	}
	if err := g.e.StartWireguard(nil); err != nil {
		t.Fatalf("StartWireguard with no wireguard interface: %v", err)
	}
	if err := g.e.StartLinuxCP(nil); err != nil {
		t.Fatalf("StartLinuxCP with no linux-cp interface: %v", err)
	}
	if n := g.e.Degraded(); len(n) != 0 {
		t.Fatalf("a boot with nothing to fail is degraded: %v", n)
	}
}

// TestBootLinuxCPProblemsAreTheBoots: what linux-cp could not build at boot
// is recorded by the boot. It used to wait in the engine for the first commit
// that did not restart the ports, which then reported it as its own. The TAP
// here cannot be opened by anyone: its name is the loopback device's.
func TestBootLinuxCPProblemsAreTheBoots(t *testing.T) {
	g := tsBoot(t, `interfaces {
    a { driver afpacket; address 203.0.113.10/24; linux-cp { host-if lo; } }
}
routing { table main { } }`)
	if err := g.e.StartLinuxCP(nil); err != nil {
		t.Fatalf("StartLinuxCP: %v", err)
	}
	g.e.mu.Lock()
	left := append([]string(nil), g.e.lcpProblems...)
	g.e.mu.Unlock()
	got := bootNotes(g.e)
	if len(got) != 1 || !strings.HasPrefix(got[0], "boot: linux control plane: lcp: open tap iface=a host=lo") {
		t.Fatalf("boot notes after a TAP that could not be opened: %q", got)
	}
	if len(left) != 0 {
		t.Fatalf("left for the next commit to report as its own: %q", left)
	}
}
