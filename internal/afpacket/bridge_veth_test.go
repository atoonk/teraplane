package afpacket_test

import (
	"os"
	"os/exec"
	"sync/atomic"
	"testing"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestVethBridgeKernelPing validates the L2 bridge against real kernel
// stacks: two namespaces, each behind a veth whose peer is a bridge port,
// ping each other THROUGH our dataplane. That exercises ARP flooding,
// source learning, known-unicast forwarding, and transparency (the kernel
// stacks never know a bridge is there). Requires root.
func TestVethBridgeKernelPing(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	for _, ns := range []string{"terabr1", "terabr2"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	run("netns", "add", "terabr1")
	run("netns", "add", "terabr2")
	defer exec.Command("ip", "netns", "del", "terabr1").Run()
	defer exec.Command("ip", "netns", "del", "terabr2").Run()
	run("link", "add", "terabrA", "type", "veth", "peer", "name", "hostA", "netns", "terabr1")
	run("link", "add", "terabrB", "type", "veth", "peer", "name", "hostB", "netns", "terabr2")
	defer exec.Command("ip", "link", "del", "terabrA").Run()
	defer exec.Command("ip", "link", "del", "terabrB").Run()
	run("link", "set", "terabrA", "up")
	run("link", "set", "terabrB", "up")
	run("-n", "terabr1", "link", "set", "hostA", "up")
	run("-n", "terabr2", "link", "set", "hostB", "up")
	run("-n", "terabr1", "addr", "add", "10.9.0.1/24", "dev", "hostA")
	run("-n", "terabr2", "addr", "add", "10.9.0.2/24", "dev", "hostB")

	hA, err := afpacket.Open("terabrA")
	if err != nil {
		t.Fatal(err)
	}
	defer hA.Close()
	hB, err := afpacket.Open("terabrB")
	if err != nil {
		t.Fatal(err)
	}
	defer hB.Close()
	mp := afpacket.NewMultiPort(hA, hB)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetInterfaceL2Bridge(dp.AddInterface(0, 0), 1)
	dp.SetInterfaceL2Bridge(dp.AddInterface(1, 0), 1)
	dp.Sink = mp

	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			dp.RunVector(mp, 64, 256) // Read parks <=100ms when idle
		}
	}()

	out, err := exec.Command("ip", "netns", "exec", "terabr1",
		"ping", "-c", "3", "-i", "0.2", "-W", "2", "10.9.0.2").CombinedOutput()
	stop.Store(true)
	<-done
	if err != nil {
		t.Fatalf("ping through bridge failed: %v\n%s\nstats %+v", err, out, dp.L2)
	}
	if dp.L2.Flooded == 0 || dp.L2.KnownUnicast == 0 {
		t.Fatalf("expected flood (ARP) + known unicast (ICMP): %+v", dp.L2)
	}
	t.Logf("kernel ping bridged: %+v", dp.L2)
}
