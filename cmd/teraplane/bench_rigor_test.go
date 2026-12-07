//go:build qemu_integration

// Rigorous VM<->VM benchmark for the GSO-passthrough milestone: repeated runs
// (median + range), throughput in BOTH directions, single- and multi-stream TCP,
// host CPU-per-Gbps, and latency under load, for three switches under an
// IDENTICAL guest/QEMU setup:
//
//   - teraplane GSO passthrough   (bridged, TERAPLANE_GSO_PASSTHROUGH on)
//   - teraplane ingress segment.  (bridged, passthrough off — the pre-3a path)
//   - linux-bridge + vhost-net (kernel baseline)
//
// Methodology (kept identical across scenarios): two guests, 2 vCPU / 1 GiB each,
// one virtio-net DUT queue, same 10.0.1.0/24 subnet bridged. Each metric is
// iperf3 -J (6 s) repeated REPEAT times; we report the median and [min,max].
// Host CPU is sampled from /proc/stat (busy = total-idle-iowait) bracketing each
// iperf3 window, so "cores/Gbps" = average busy host cores per Gbps of goodput —
// this counts teraplane's busy-poll workers AND QEMU/vhost, so it is the true host
// cost of moving the traffic. NOTE: multiqueue VM<->VM is not measured — the
// runner's multiqueue path is single-interface, so a two-port bridge is
// single-queue by construction (documented limitation, not a passthrough limit).
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMUBenchmarkRigor -timeout 40m -v ./cmd/teraplane/

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/vhostuser"
)

const rigRepeat = 5

// hostCPUBusySeconds returns cumulative busy host CPU-seconds (all cores) from
// /proc/stat: total jiffies minus idle+iowait, converted at 100 Hz (USER_HZ).
func hostCPUBusySeconds(t *testing.T) float64 {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		t.Fatalf("read /proc/stat: %v", err)
	}
	fields := strings.Fields(strings.SplitN(string(data), "\n", 2)[0]) // "cpu u n s idle iowait ..."
	var total, idle uint64
	for i, f := range fields[1:] {
		n, _ := strconv.ParseUint(f, 10, 64)
		total += n
		if i == 3 || i == 4 { // idle, iowait
			idle += n
		}
	}
	return float64(total-idle) / 100.0
}

// iperfGbps runs one iperf3 transfer client->serverIP (streams parallel, 6 s) and
// returns goodput plus average busy host cores during the window.
func iperfGbps(t *testing.T, server, client *vm, serverIP string, streams int) (gbps, cores float64) {
	server.mustSSH(t, "pkill -x iperf3 2>/dev/null; setsid iperf3 -s >/dev/null 2>&1 </dev/null & sleep 1")
	defer server.ssh("pkill -x iperf3")
	cpu0, wall0 := hostCPUBusySeconds(t), time.Now()
	out := client.mustSSH(t, fmt.Sprintf("iperf3 -c %s -t 6 -P %d -J", serverIP, streams))
	elapsed := time.Since(wall0).Seconds()
	busy := hostCPUBusySeconds(t) - cpu0
	var r iperf3JSON
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("iperf3 JSON: %v\n%s", err, truncate(out))
	}
	gbps = r.End.SumReceived.BitsPerSecond / 1e9
	if gbps > 0 && elapsed > 0 {
		cores = busy / elapsed / gbps // average busy host cores per Gbps
	}
	return gbps, cores
}

// pingRTTUnderLoad measures average ICMP RTT (ms) while a background TCP load runs.
func pingRTTUnderLoad(t *testing.T, server, client *vm, serverIP string) float64 {
	server.mustSSH(t, "pkill -x iperf3 2>/dev/null; setsid iperf3 -s >/dev/null 2>&1 </dev/null & sleep 1")
	defer server.ssh("pkill -x iperf3")
	client.mustSSH(t, fmt.Sprintf("setsid sh -c 'iperf3 -c %s -t 8 -P 2 >/dev/null 2>&1' </dev/null >/dev/null 2>&1 & sleep 1", serverIP))
	out := client.mustSSH(t, fmt.Sprintf("ping -c 20 -i 0.2 -q %s", serverIP))
	// parse "rtt min/avg/max/mdev = a/b/c/d ms"
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "rtt") || strings.Contains(line, "round-trip") {
			parts := strings.Split(line, "=")
			if len(parts) == 2 {
				nums := strings.Split(strings.TrimSpace(strings.Fields(parts[1])[0]), "/")
				if len(nums) >= 2 {
					v, _ := strconv.ParseFloat(nums[1], 64)
					return v
				}
			}
		}
	}
	return 0
}

func med(xs []float64) (m, lo, hi float64) {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	return s[len(s)/2], s[0], s[len(s)-1]
}

type rigStats struct{ tcp1Fwd, tcp1Rev, tcp4Fwd, coresFwd, rtt []float64 }

func rigMeasure(t *testing.T, a, b *vm) rigStats {
	var st rigStats
	for i := 0; i < rigRepeat; i++ {
		g1f, c1f := iperfGbps(t, b, a, "10.0.1.6", 1) // a -> b (b listens)
		g1r, _ := iperfGbps(t, a, b, "10.0.1.5", 1)   // b -> a (reverse)
		g4f, _ := iperfGbps(t, b, a, "10.0.1.6", 4)
		st.tcp1Fwd = append(st.tcp1Fwd, g1f)
		st.tcp1Rev = append(st.tcp1Rev, g1r)
		st.tcp4Fwd = append(st.tcp4Fwd, g4f)
		st.coresFwd = append(st.coresFwd, c1f)
	}
	st.rtt = append(st.rtt, pingRTTUnderLoad(t, b, a, "10.0.1.6"))
	return st
}

// bootBridgedPair boots teraplane (bridged) + two guests. The GSO passthrough gate is
// the CALLER's responsibility to hold across the measurement (it affects ingress
// at traffic time, not boot time).
func bootBridgedPair(t *testing.T, env qenv) (a, b *vm) {
	dir := t.TempDir()
	eng, sockA, sockB := bridgedTeraplane(t, dir)
	a = &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, socket: sockA, queues: 1}
	b = &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, socket: sockB, queues: 1}
	startVM(t, dir, a)
	startVM(t, dir, b)
	a.waitSSH(t, 3*time.Minute)
	b.waitSSH(t, 3*time.Minute)
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")
	configBridged(t, a, "10.0.1.5/24")
	configBridged(t, b, "10.0.1.6/24")
	a.mustSSH(t, "ping -c2 -W2 10.0.1.6")
	return a, b
}

func TestQEMUBenchmarkRigor(t *testing.T) {
	env := requireQEMU(t)

	results := map[string]rigStats{}
	// gate is held for the WHOLE scenario (boot + all measurement), then restored.
	run := func(name string, passthrough bool, boot func() (a, b *vm)) {
		prev := vhostuser.SetGSOPassthrough(passthrough)
		a, b := boot()
		results[name] = rigMeasure(t, a, b)
		a.stop()
		b.stop()
		vhostuser.SetGSOPassthrough(prev)
		time.Sleep(2 * time.Second)
	}
	run("teraplane passthrough", true, func() (*vm, *vm) { return bootBridgedPair(t, env) })
	run("teraplane segmentation", false, func() (*vm, *vm) { return bootBridgedPair(t, env) })
	run("linux-bridge", false, func() (*vm, *vm) { return bootLinuxBridgePair(t, env) })

	sep := strings.Repeat("=", 96)
	var out strings.Builder
	fmt.Fprintf(&out, "\n%s\n VM<->VM, single queue, 2 vCPU/VM, %d reps — median [min,max]\n%s\n", sep, rigRepeat, sep)
	fmt.Fprintf(&out, " %-20s %-16s %-16s %-16s %-14s %-8s\n", "switch", "TCP-1 fwd Gbps", "TCP-1 rev Gbps", "TCP-4 fwd Gbps", "cores/Gbps", "RTT ms")
	for _, name := range []string{"teraplane passthrough", "teraplane segmentation", "linux-bridge"} {
		s := results[name]
		f1m, f1lo, f1hi := med(s.tcp1Fwd)
		r1m, r1lo, r1hi := med(s.tcp1Rev)
		f4m, f4lo, f4hi := med(s.tcp4Fwd)
		cm, _, _ := med(s.coresFwd)
		rttm, _, _ := med(s.rtt)
		fmt.Fprintf(&out, " %-20s %5.1f[%4.1f,%5.1f] %5.1f[%4.1f,%5.1f] %5.1f[%4.1f,%5.1f] %6.3f       %6.2f\n",
			name, f1m, f1lo, f1hi, r1m, r1lo, r1hi, f4m, f4lo, f4hi, cm, rttm)
	}
	fmt.Fprintf(&out, "%s\n", sep)
	t.Log(out.String())
}
