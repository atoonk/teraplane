//go:build qemu_integration

// Multiqueue two-port-bridge benchmark (docs/DESIGN-VHOST-USER.md §12): VM<->VM
// TCP through teraplane (GSO passthrough) at 1/2/4 queue pairs versus a Linux bridge
// (vhost-net) at 1/4 queues, same guests, same methodology as the rigor
// benchmark (3 reps, median [min,max], host cores/Gbps, RTT under load), plus
// teraplane's per-worker Rx distribution to show the queues actually share the work.
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMUBenchmarkMQ -timeout 45m -v ./cmd/teraplane/

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

func execCmd(args ...string) error { return exec.Command(args[0], args[1:]...).Run() }
func getenv(k string) string       { return os.Getenv(k) }

const mqReps = 3

// bootBridgedPairQ boots teraplane bridging two vhost-user ports with q queue pairs
// each (the §12 topology when q>1) plus two guests with matching channels.
func bootBridgedPairQ(t *testing.T, env qenv, q int) (eng *engine.Engine, a, b *vm) {
	dir := t.TempDir()
	sockA := filepath.Join(dir, "vm0.sock")
	sockB := filepath.Join(dir, "vm1.sock")
	queues := ""
	if q > 1 {
		queues = fmt.Sprintf(" queues %d;", q)
	}
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    vm0 { driver vhostuser; mac %s; vhost-user { socket %s; } bridge-domain lan;%s }
    vm1 { driver vhostuser; mac %s; vhost-user { socket %s; } bridge-domain lan;%s }
}
routing { table main { } }
`, gwMAC0, sockA, queues, gwMAC1, sockB, queues)
	eng = bootMemifd(t, dir, conf)

	a = &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, socket: sockA, queues: q}
	b = &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, socket: sockB, queues: q}
	startVM(t, dir, a)
	startVM(t, dir, b)
	a.waitSSH(t, 3*time.Minute)
	b.waitSSH(t, 3*time.Minute)
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")
	if q > 1 {
		a.mustSSH(t, fmt.Sprintf("ethtool -L %s combined %d", a.dutDev(t), q))
		b.mustSSH(t, fmt.Sprintf("ethtool -L %s combined %d", b.dutDev(t), q))
	}
	configBridged(t, a, "10.0.1.5/24")
	configBridged(t, b, "10.0.1.6/24")
	a.mustSSH(t, "ping -c2 -W2 10.0.1.6")
	return eng, a, b
}

// bootLinuxBridgePairQ is the kernel baseline with q-queue multi_queue TAPs.
func bootLinuxBridgePairQ(t *testing.T, env qenv, q int) (a, b *vm) {
	const br, t0, t1 = "terabr0", "teratap0", "teratap1"
	_ = execCmd("modprobe", "vhost_net")
	for _, dev := range []string{t0, t1, br} {
		_ = execCmd("ip", "link", "del", dev)
	}
	hostRun(t, "ip", "link", "add", br, "type", "bridge")
	hostRun(t, "ip", "link", "set", br, "up")
	for _, tap := range []string{t0, t1} {
		args := []string{"ip", "tuntap", "add", tap, "mode", "tap"}
		if q > 1 {
			args = append(args, "multi_queue")
		}
		hostRun(t, args...)
		hostRun(t, "ip", "link", "set", tap, "master", br)
		hostRun(t, "ip", "link", "set", tap, "up")
	}
	t.Cleanup(func() {
		for _, dev := range []string{t0, t1, br} {
			_ = execCmd("ip", "link", "del", dev)
		}
	})
	dir := t.TempDir()
	a = &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, tapIf: t0, queues: q}
	b = &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, tapIf: t1, queues: q}
	startVM(t, dir, a)
	startVM(t, dir, b)
	a.waitSSH(t, 3*time.Minute)
	b.waitSSH(t, 3*time.Minute)
	if q > 1 {
		a.mustSSH(t, fmt.Sprintf("ethtool -L %s combined %d", a.dutDev(t), q))
		b.mustSSH(t, fmt.Sprintf("ethtool -L %s combined %d", b.dutDev(t), q))
	}
	configBridged(t, a, "10.0.1.5/24")
	configBridged(t, b, "10.0.1.6/24")
	a.mustSSH(t, "ping -c2 -W2 10.0.1.6")
	return a, b
}

type mqStats struct {
	tcp1, tcp4, cores, rtt []float64
	dist                   string // per-worker Rx share (teraplane only)
}

func mqMeasure(t *testing.T, a, b *vm, eng *engine.Engine) mqStats {
	var st mqStats
	for i := 0; i < mqReps; i++ {
		g1, c1 := iperfGbps(t, b, a, "10.0.1.6", 1)
		g4, _ := iperfGbps(t, b, a, "10.0.1.6", 4)
		st.tcp1 = append(st.tcp1, g1)
		st.tcp4 = append(st.tcp4, g4)
		st.cores = append(st.cores, c1)
	}
	st.rtt = append(st.rtt, pingRTTUnderLoad(t, b, a, "10.0.1.6"))
	if eng != nil {
		var total uint64
		ws := eng.Runner().Stats()
		for _, w := range ws {
			total += w.RxPackets
		}
		var parts []string
		for _, w := range ws {
			pct := 0.0
			if total > 0 {
				pct = 100 * float64(w.RxPackets) / float64(total)
			}
			parts = append(parts, fmt.Sprintf("w%d:%.0f%%", w.ID, pct))
		}
		st.dist = strings.Join(parts, " ")
	}
	return st
}

func TestQEMUBenchmarkMQ(t *testing.T) {
	env := requireQEMU(t)
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(true))

	type row struct {
		name string
		st   mqStats
	}
	var rows []row
	runG := func(name string, q int) {
		eng, a, b := bootBridgedPairQ(t, env, q)
		rows = append(rows, row{name, mqMeasure(t, a, b, eng)})
		a.stop()
		b.stop()
		time.Sleep(2 * time.Second)
	}
	runL := func(name string, q int) {
		a, b := bootLinuxBridgePairQ(t, env, q)
		rows = append(rows, row{name, mqMeasure(t, a, b, nil)})
		a.stop()
		b.stop()
		time.Sleep(2 * time.Second)
	}
	runG("teraplane 1q", 1)
	runG("teraplane 2q", 2)
	runG("teraplane 4q", 4)
	runL("linux-bridge 1q", 1)
	runL("linux-bridge 4q", 4)

	sep := strings.Repeat("=", 100)
	var out strings.Builder
	fmt.Fprintf(&out, "\n%s\n VM<->VM two-port bridge, GSO passthrough, %d reps — median [min,max]\n%s\n", sep, mqReps, sep)
	fmt.Fprintf(&out, " %-18s %-18s %-18s %-12s %-8s %s\n", "scenario", "TCP-1 Gbps", "TCP-4 Gbps", "cores/Gbps", "RTT ms", "rx distribution")
	for _, r := range rows {
		m1, lo1, hi1 := med(r.st.tcp1)
		m4, lo4, hi4 := med(r.st.tcp4)
		mc, _, _ := med(r.st.cores)
		mr, _, _ := med(r.st.rtt)
		fmt.Fprintf(&out, " %-18s %5.1f[%4.1f,%5.1f] %5.1f[%4.1f,%5.1f] %8.3f   %6.2f   %s\n",
			r.name, m1, lo1, hi1, m4, lo4, hi4, mc, mr, r.st.dist)
	}
	fmt.Fprintf(&out, "%s\n", sep)
	t.Log(out.String())
}

// TestQEMUBenchmarkMQSeg: the control experiment — with passthrough OFF the
// worker is genuinely core-bound (ingress segmentation, ~17 Gbps/worker), so
// this isolates whether multiqueue scales when the switch IS the bottleneck.
// TestQEMUAdaptiveIdleCPU measures host busy cores while a q-queue MQ bridge sits
// IDLE (no traffic) — the core question for adaptive polling. Compares the daemon
// with TERAPLANE_ADAPTIVE_POLL on vs off (set by the caller's env). Reports cores.
func TestQEMUAdaptiveIdleCPU(t *testing.T) {
	env := requireQEMU(t)
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(true))
	for _, q := range []int{1, 4} {
		_, a, b := bootBridgedPairQ(t, env, q)
		time.Sleep(3 * time.Second) // let workers settle into idle
		cpu0 := hostCPUBusySeconds(t)
		wall0 := time.Now()
		time.Sleep(5 * time.Second) // idle window
		busy := hostCPUBusySeconds(t) - cpu0
		cores := busy / time.Since(wall0).Seconds()
		t.Logf("IDLE %dq: %.2f busy host cores (adaptive=%s)", q, cores, adaptiveEnv())
		a.stop()
		b.stop()
		time.Sleep(2 * time.Second)
	}
}

func adaptiveEnv() string {
	if v := getenv("TERAPLANE_ADAPTIVE_POLL"); v == "1" {
		return "on"
	}
	return "off"
}

func TestQEMUBenchmarkMQSeg(t *testing.T) {
	env := requireQEMU(t)
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(false))
	for _, q := range []int{1, 4} {
		eng, a, b := bootBridgedPairQ(t, env, q)
		st := mqMeasure(t, a, b, eng)
		m1, _, _ := med(st.tcp1)
		m4, _, _ := med(st.tcp4)
		mc, _, _ := med(st.cores)
		t.Logf("segmentation %dq: TCP-1 %.1f  TCP-4 %.1f  cores/Gbps %.3f  dist[%s]", q, m1, m4, mc, st.dist)
		a.stop()
		b.stop()
		time.Sleep(2 * time.Second)
	}
}
