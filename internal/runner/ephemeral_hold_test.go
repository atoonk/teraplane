//go:build linux

package runner

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// TestAttachPortHold: a pod port attached with Hold forwards nothing in
// either direction until its owner lifts the hold, and the same port
// attached without it forwards at once.
//
// The hold is what a port comes back with when its pod is already running (a
// daemon restart, a config-driven runner restart). Without it the pod
// forwards with no NetworkPolicy from the attach until the policy push.
func TestAttachPortHold(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (veth + netns + AF_PACKET)")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	// Named by process: two copies of this test on one machine must not take
	// each other's links away.
	tag := fmt.Sprintf("%x", os.Getpid())
	cliNS, podNS := "holdtcli"+tag, "holdtpod"+tag
	outer, pod := "holdA"+tag, "holdP"+tag
	const (
		cliIP, podIP = "10.220.0.2", "10.221.0.10"
		gw           = "169.254.1.1"
	)
	for _, ns := range []string{cliNS, podNS} {
		ip("netns", "add", ns)
		ns := ns
		t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
	}
	for _, l := range []string{outer, pod} {
		l := l
		t.Cleanup(func() { exec.Command("ip", "link", "del", l).Run() })
	}
	ip("link", "add", outer, "type", "veth", "peer", "name", "eth0", "netns", cliNS)
	ip("link", "add", pod, "type", "veth", "peer", "name", "eth0", "netns", podNS)
	for _, l := range []string{outer, pod} {
		ip("link", "set", l, "arp", "off") // the kernel stays off the dataplane's ends
		ip("link", "set", l, "up")
	}
	ip("-n", cliNS, "link", "set", "eth0", "up")
	ip("-n", cliNS, "addr", "add", cliIP+"/24", "dev", "eth0")
	ip("-n", cliNS, "route", "add", "default", "via", "10.220.0.1")
	ip("-n", podNS, "link", "set", "eth0", "up")
	ip("-n", podNS, "addr", "add", podIP+"/32", "dev", "eth0")
	ip("-n", podNS, "route", "add", gw+"/32", "dev", "eth0")
	ip("-n", podNS, "route", "add", "default", "via", gw, "dev", "eth0", "onlink")

	cfg, err := config.Parse("hold.conf", `
system { hostname hold; }
interfaces { `+outer+` { driver afpacket; address 10.220.0.1/24; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	cfg.Workloads = true // what -kubeconfig turns on: the policy node is in the graph
	r, err := Start(cfg, 64)
	if err != nil {
		t.Fatalf("runner start: %v", err)
	}
	defer r.Stop()

	// reaches reports whether any of a few pings from ns to dst is answered.
	reaches := func(ns, dst string) bool {
		return exec.Command("ip", "netns", "exec", ns, "ping", "-c", "4", "-i", "0.2", "-W", "1", dst).Run() == nil
	}
	spec := PortSpec{Gateway: netip.MustParseAddr(gw), EndpointIP: netip.MustParseAddr(podIP)}

	// Control: without the hold the port forwards as soon as it is attached,
	// so a failure below is the hold and not the wiring.
	if _, _, err := r.AttachPort(pod, spec); err != nil {
		t.Fatalf("AttachPort: %v", err)
	}
	if !reaches(cliNS, podIP) || !reaches(podNS, cliIP) {
		t.Fatal("a pod port attached without the hold does not forward: the test wiring is wrong")
	}
	if err := r.DetachPort(pod); err != nil {
		t.Fatalf("DetachPort: %v", err)
	}

	held := spec
	held.Hold = true
	if _, _, err := r.AttachPort(pod, held); err != nil {
		t.Fatalf("AttachPort (held): %v", err)
	}
	if reaches(cliNS, podIP) {
		t.Fatal("traffic reached a pod whose port is held")
	}
	if reaches(podNS, cliIP) {
		t.Fatal("a pod whose port is held sent traffic out")
	}
	if err := r.ClearEndpointPolicy(pod); err != nil {
		t.Fatalf("ClearEndpointPolicy: %v", err)
	}
	if !reaches(cliNS, podIP) {
		t.Fatal("the pod is unreachable after the hold was lifted")
	}
	if !reaches(podNS, cliIP) {
		t.Fatal("the pod cannot send after the hold was lifted")
	}
}
