//go:build linux

package runner

import (
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestAttachPortGSOCapable: a hot-plugged afpacket port must get the same
// GSO-capability wiring a configured port gets at startup — without it, bulk
// TCP toward a pod veth is software-segmented instead of riding passthrough
// (the same class of miss the MQ-bridge fix addressed). Root + veths needed.
func TestAttachPortGSOCapable(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (veth + AF_PACKET)")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", "ephgsoA").Run() // stale from a crashed run
	exec.Command("ip", "link", "del", "ephgsoC").Run()
	ip("link", "add", "ephgsoA", "type", "veth", "peer", "name", "ephgsoB")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "ephgsoA").Run() })
	ip("link", "add", "ephgsoC", "type", "veth", "peer", "name", "ephgsoD")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "ephgsoC").Run() })
	for _, l := range []string{"ephgsoA", "ephgsoB", "ephgsoC", "ephgsoD"} {
		ip("link", "set", l, "up")
	}

	cfg, err := config.Parse("ephgso.conf", `
system { hostname ephgso; }
interfaces { ephgsoA { driver afpacket; address 10.200.0.1/24; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r, err := Start(cfg, 64)
	if err != nil {
		t.Fatalf("runner start: %v", err)
	}
	defer r.Stop()

	spec := PortSpec{Addr: netip.MustParsePrefix("10.201.0.1/30")}
	port, ifID, err := r.AttachPort("ephgsoC", spec)
	if err != nil {
		t.Fatalf("AttachPort: %v", err)
	}
	_ = ifID

	// The wiring is observable without a getter: gsoPassOK drives the egress
	// decision, so a chain-capable port makes the graph's capability check pass
	// for the interface the attach created.
	capable := false
	r.Exec(func(dp *dataplane.Dataplane) { capable = dp.GSOEgressOK(ifID, dataplane.GSOTypeTCPv4) })
	if !capable {
		t.Fatalf("hot-plugged port %d (ifID %d) not GSO-capable: pod-bound bulk TCP "+
			"would be software-segmented instead of passed through", port, ifID)
	}

	if err := r.DetachPort("ephgsoC"); err != nil {
		t.Fatalf("DetachPort: %v", err)
	}
	r.Exec(func(dp *dataplane.Dataplane) { capable = dp.GSOEgressOK(ifID, dataplane.GSOTypeTCPv4) })
	if capable {
		t.Fatalf("detached port %d still GSO-capable: a recycled slot would inherit it", port)
	}
}
