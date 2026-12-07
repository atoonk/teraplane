//go:build qemu_integration

// Tail-latency validation for adaptive polling (docs/DESIGN-VHOST-USER.md §12).
// The concern with sleeping idle workers is wake-from-idle latency, so we probe
// two regimes and report p50/p95/p99/p999:
//
//   - IDLE-PROBE: sparse pings (10ms apart >> the 1ms safety timeout) so the
//     worker is asleep before every request — this is the worst case for adaptive
//     polling and the whole point of the measurement.
//   - UNDER-LOAD: pings while a background TCP stream keeps the worker hot (it
//     never sleeps) — confirms adaptive adds nothing on the busy path.
//
// Compared across adaptive on/off × single-queue/multiqueue, identical guests.
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMULatencyTail -timeout 45m -v ./cmd/teraplane/

package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// pingRTTs runs `count` pings at the given interval and returns every individual
// RTT in milliseconds (parsed from "time=X ms" lines).
func pingRTTs(t *testing.T, client *vm, dstIP string, count int, intervalSec float64) []float64 {
	out := client.mustSSH(t, fmt.Sprintf("ping -c %d -i %.3f %s", count, intervalSec, dstIP))
	var rtts []float64
	for _, line := range strings.Split(out, "\n") {
		i := strings.Index(line, "time=")
		if i < 0 {
			continue
		}
		f := strings.Fields(line[i+5:])
		if len(f) == 0 {
			continue
		}
		if v, err := strconv.ParseFloat(f[0], 64); err == nil {
			rtts = append(rtts, v)
		}
	}
	return rtts
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(p / 100 * float64(len(sorted)-1))
	return sorted[i]
}

type latRow struct {
	name              string
	n                 int
	p50, p95, p99, hi float64
}

func summarize(name string, rtts []float64) latRow {
	sort.Float64s(rtts)
	return latRow{name, len(rtts), pct(rtts, 50), pct(rtts, 95), pct(rtts, 99), pct(rtts, 99.9)}
}

func TestQEMULatencyTail(t *testing.T) {
	env := requireQEMU(t)
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(true))

	var rows []latRow
	run := func(label string, q int, adaptive bool) {
		defer runner.SetAdaptivePoll(runner.SetAdaptivePoll(adaptive))
		_, a, b := bootBridgedPairQ(t, env, q)

		// IDLE-PROBE: 1000 pings 10ms apart — the worker sleeps before each.
		idle := pingRTTs(t, a, "10.0.1.6", 1000, 0.01)
		rows = append(rows, summarize(label+" idle-probe", idle))

		// UNDER-LOAD: background TCP keeps the worker hot; 1000 pings 5ms apart.
		b.mustSSH(t, "pkill -x iperf3 2>/dev/null; setsid iperf3 -s >/dev/null 2>&1 </dev/null & sleep 1")
		a.mustSSH(t, "setsid sh -c 'iperf3 -c 10.0.1.6 -t 15 -P 2 >/dev/null 2>&1' </dev/null >/dev/null 2>&1 & sleep 1")
		load := pingRTTs(t, a, "10.0.1.6", 1000, 0.005)
		b.ssh("pkill -x iperf3")
		rows = append(rows, summarize(label+" under-load", load))

		a.stop()
		b.stop()
		time.Sleep(2 * time.Second)
	}

	run("1q adaptive-off", 1, false)
	run("1q adaptive-on ", 1, true)
	run("4q adaptive-off", 4, false)
	run("4q adaptive-on ", 4, true)

	sep := strings.Repeat("=", 84)
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n%s\n RTT tail latency (ms), 1000 probes each\n%s\n", sep, sep)
	fmt.Fprintf(&sb, " %-26s %6s %8s %8s %8s %8s\n", "scenario", "n", "p50", "p95", "p99", "p99.9")
	for _, r := range rows {
		fmt.Fprintf(&sb, " %-26s %6d %8.3f %8.3f %8.3f %8.3f\n", r.name, r.n, r.p50, r.p95, r.p99, r.hi)
	}
	fmt.Fprintf(&sb, "%s\n", sep)
	t.Log(sb.String())
}
