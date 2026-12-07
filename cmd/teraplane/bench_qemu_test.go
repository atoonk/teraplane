//go:build qemu_integration

// Real-QEMU throughput benchmark: two guests exchanging traffic through a
// software switch, measured for teraplane (vhost-user, userspace) vs a Linux bridge
// with vhost-net (kernel). Both switch at L2 in the same subnet, so the
// comparison is apples-to-apples. The interesting axis is large-flow TCP: a Linux
// bridge forwards the guest's GSO super-frames UNSEGMENTED (VM-to-VM passthrough),
// while teraplane currently segments them on ingress — so the gap quantifies the cost
// segmentation pays and what GSO passthrough could recover.
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMUBenchmark -timeout 20m -v ./cmd/teraplane/

package main

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/vhostuser"
)

type benchResult struct {
	tcp1Gbps float64 // single-stream TCP
	tcp4Gbps float64 // 4 parallel streams
	udpMpps  float64 // small-packet UDP send rate (millions of pkts/s)
}

// iperf3JSON is the subset of iperf3 -J output we read.
type iperf3JSON struct {
	End struct {
		SumReceived struct {
			BitsPerSecond float64 `json:"bits_per_second"`
		} `json:"sum_received"`
		Sum struct {
			Packets     float64 `json:"packets"`
			LostPackets float64 `json:"lost_packets"`
			Seconds     float64 `json:"seconds"`
		} `json:"sum"`
	} `json:"end"`
}

func parseGbps(t *testing.T, out string) float64 {
	t.Helper()
	var r iperf3JSON
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("iperf3 JSON parse: %v\n%s", err, truncate(out))
	}
	return r.End.SumReceived.BitsPerSecond / 1e9
}

func truncate(s string) string {
	if len(s) > 400 {
		return s[:400] + "..."
	}
	return s
}

// measure runs the iperf3 suite from client to server (already configured, same
// subnet) and returns the results. iperf3 must be installed in the guest.
func measure(t *testing.T, server, client *vm, serverIP string) benchResult {
	t.Helper()
	// one persistent server for the whole suite.
	server.mustSSH(t, "pkill -x iperf3 2>/dev/null; setsid iperf3 -s >/dev/null 2>&1 </dev/null & sleep 1")
	defer server.ssh("pkill -x iperf3")

	var r benchResult
	r.tcp1Gbps = parseGbps(t, client.mustSSH(t, fmt.Sprintf("iperf3 -c %s -t 6 -J", serverIP)))
	r.tcp4Gbps = parseGbps(t, client.mustSSH(t, fmt.Sprintf("iperf3 -c %s -t 6 -P 4 -J", serverIP)))
	// small-packet UDP: blast 64-byte datagrams, report send pps.
	var u iperf3JSON
	out := client.mustSSH(t, fmt.Sprintf("iperf3 -c %s -u -b 0 -l 64 -t 6 -J", serverIP))
	if err := json.Unmarshal([]byte(out), &u); err == nil && u.End.Sum.Seconds > 0 {
		r.udpMpps = u.End.Sum.Packets / u.End.Sum.Seconds / 1e6
	}
	return r
}

func hostRun(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
}

// benchTeraplane measures VM<->VM throughput bridged by teraplane over vhost-user, with
// GSO passthrough either on (super-frames forwarded intact) or off (segmented at
// ingress — the pre-3a behavior).
func benchTeraplane(t *testing.T, env qenv, passthrough bool) benchResult {
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(passthrough))
	dir := t.TempDir()
	sockA := dir + "/vm0.sock"
	sockB := dir + "/vm1.sock"
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    vm0 { driver vhostuser; mac %s; vhost-user { socket %s; } bridge-domain lan; }
    vm1 { driver vhostuser; mac %s; vhost-user { socket %s; } bridge-domain lan; }
}
routing { table main { } }
`, gwMAC0, sockA, gwMAC1, sockB)
	eng := bootMemifd(t, dir, conf)

	a := &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, socket: sockA, queues: 1}
	b := &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, socket: sockB, queues: 1}
	startVM(t, dir, a)
	startVM(t, dir, b)
	a.waitSSH(t, 3*time.Minute)
	b.waitSSH(t, 3*time.Minute)
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")
	configBridged(t, a, "10.0.1.5/24")
	configBridged(t, b, "10.0.1.6/24")
	a.mustSSH(t, "ping -c2 -W2 10.0.1.6") // warm the bridge FIB
	r := measure(t, b, a, "10.0.1.6")
	a.stop() // free the ssh ports before the next scenario reuses them
	b.stop()
	return r
}

// bootLinuxBridgePair sets up a host Linux bridge + two TAP+vhost-net guests
// (the kernel-accelerated baseline) and returns the pair.
func bootLinuxBridgePair(t *testing.T, env qenv) (a, b *vm) {
	const br, t0, t1 = "terabr0", "teratap0", "teratap1"
	_ = exec.Command("modprobe", "vhost_net").Run() // needs /dev/vhost-net
	if _, err := exec.Command("test", "-e", "/dev/vhost-net").CombinedOutput(); err != nil {
		t.Skip("linux-bridge baseline needs /dev/vhost-net (modprobe vhost_net)")
	}
	for _, dev := range []string{t0, t1, br} { // tear down leftovers
		_ = exec.Command("ip", "link", "del", dev).Run()
	}
	hostRun(t, "ip", "link", "add", br, "type", "bridge")
	hostRun(t, "ip", "link", "set", br, "up")
	for _, tap := range []string{t0, t1} {
		hostRun(t, "ip", "tuntap", "add", tap, "mode", "tap")
		hostRun(t, "ip", "link", "set", tap, "master", br)
		hostRun(t, "ip", "link", "set", tap, "up")
	}
	t.Cleanup(func() {
		for _, dev := range []string{t0, t1, br} {
			_ = exec.Command("ip", "link", "del", dev).Run()
		}
	})
	dir := t.TempDir()
	a = &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, tapIf: t0, queues: 1}
	b = &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, tapIf: t1, queues: 1}
	startVM(t, dir, a)
	startVM(t, dir, b)
	a.waitSSH(t, 3*time.Minute)
	b.waitSSH(t, 3*time.Minute)
	configBridged(t, a, "10.0.1.5/24")
	configBridged(t, b, "10.0.1.6/24")
	a.mustSSH(t, "ping -c2 -W2 10.0.1.6")
	return a, b
}

// benchLinuxBridge measures the same over a host Linux bridge with vhost-net.
func benchLinuxBridge(t *testing.T, env qenv) benchResult {
	a, b := bootLinuxBridgePair(t, env)
	return measure(t, b, a, "10.0.1.6")
}

// configBridged gives the DUT NIC an address in the shared subnet (no route: the
// peer is on-link) and brings it up.
func configBridged(t *testing.T, v *vm, cidr string) {
	dev := v.dutDev(t)
	for _, c := range []string{
		"ip addr flush dev " + dev,
		fmt.Sprintf("ip addr add %s dev %s", cidr, dev),
		"ip link set " + dev + " up",
	} {
		v.mustSSH(t, c)
	}
}

// TestQEMUBenchmark runs both scenarios and prints a comparison. It is a
// measurement, not a pass/fail assertion (beyond "traffic flowed").
func TestQEMUBenchmark(t *testing.T) {
	env := requireQEMU(t)

	gSeg := benchTeraplane(t, env, false) // ingress segmentation (pre-3a)
	gPass := benchTeraplane(t, env, true) // GSO passthrough (3a)
	l := benchLinuxBridge(t, env)

	line := func(name string, r benchResult) string {
		return fmt.Sprintf("%-26s  TCP-1 %6.2f Gbps   TCP-4 %6.2f Gbps   UDP-64B %5.2f Mpps",
			name, r.tcp1Gbps, r.tcp4Gbps, r.udpMpps)
	}
	sep := strings.Repeat("=", 82)
	t.Logf("\n%s\n VM <-> VM through a software switch (same host, 1 queue, 2 vCPU/VM)\n%s\n%s\n%s\n%s\n%s",
		sep, sep,
		line("teraplane segmentation", gSeg),
		line("teraplane GSO passthrough", gPass),
		line("linux-bridge (vhost-net)", l), sep)

	if gSeg.tcp1Gbps <= 0 || gPass.tcp1Gbps <= 0 || l.tcp1Gbps <= 0 {
		t.Fatalf("a scenario produced no throughput (seg=%.2f pass=%.2f linux=%.2f)",
			gSeg.tcp1Gbps, gPass.tcp1Gbps, l.tcp1Gbps)
	}
}
