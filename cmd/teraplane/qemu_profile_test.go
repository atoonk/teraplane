//go:build qemu_integration

// CPU profiling of the GSO-passthrough datapath under real load: boots the
// bridged pair, runs a sustained multi-stream iperf3, and captures (a) a pprof
// CPU profile of the teraplane process (the worker runs in-process here) and (b)
// per-thread busy fractions, to answer "where do the worker's cycles go and
// would more cores help".
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMUProfile -timeout 15m -v ./cmd/teraplane/
//	go tool pprof -top test/qemu/passthrough.pprof

package main

import (
	"fmt"
	"os"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/vhostuser"
)

// taskBusy returns utime+stime jiffies per thread of this process.
func taskBusy(t *testing.T) map[string]uint64 {
	tids, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatalf("read tasks: %v", err)
	}
	out := map[string]uint64{}
	for _, e := range tids {
		b, err := os.ReadFile("/proc/self/task/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// fields after the last ')' — comm may contain spaces
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		f := strings.Fields(s[i+1:])
		if len(f) < 13 {
			continue
		}
		ut, _ := strconv.ParseUint(f[11], 10, 64) // utime
		st, _ := strconv.ParseUint(f[12], 10, 64) // stime
		out[e.Name()] = ut + st
	}
	return out
}

func TestQEMUProfilePassthrough(t *testing.T) {
	env := requireQEMU(t)
	prev := vhostuser.SetGSOPassthrough(true)
	defer vhostuser.SetGSOPassthrough(prev)

	a, b := bootBridgedPair(t, env)

	// sustained 4-stream load in the background (the multi-stream case is where
	// we trail the bridge most).
	b.mustSSH(t, "pkill -x iperf3 2>/dev/null; setsid iperf3 -s >/dev/null 2>&1 </dev/null & sleep 1")
	a.mustSSH(t, "setsid sh -c 'iperf3 -c 10.0.1.6 -t 45 -P 4 -J > /tmp/iperf.json 2>&1' </dev/null >/dev/null 2>&1 & sleep 1")
	time.Sleep(3 * time.Second) // ramp past slow-start

	// profile 25s of steady state.
	// go test runs in the package directory, two levels below the repo root.
	pf, err := os.Create("../../test/qemu/passthrough.pprof")
	if err != nil {
		t.Fatalf("create profile: %v", err)
	}
	before := taskBusy(t)
	wall0 := time.Now()
	if err := pprof.StartCPUProfile(pf); err != nil {
		t.Fatalf("start profile: %v", err)
	}
	time.Sleep(25 * time.Second)
	pprof.StopCPUProfile()
	pf.Close()
	elapsed := time.Since(wall0).Seconds()
	after := taskBusy(t)

	// per-thread busy fractions over the window (100 Hz jiffies).
	type tb struct {
		tid  string
		busy float64
	}
	var tbs []tb
	for tid, a2 := range after {
		if b2, ok := before[tid]; ok {
			tbs = append(tbs, tb{tid, float64(a2-b2) / 100.0 / elapsed})
		}
	}
	sort.Slice(tbs, func(i, j int) bool { return tbs[i].busy > tbs[j].busy })
	var total float64
	var sb strings.Builder
	for i, x := range tbs {
		total += x.busy
		if i < 6 {
			fmt.Fprintf(&sb, "  tid %s: %5.1f%%\n", x.tid, x.busy*100)
		}
	}
	t.Logf("teraplane process threads during load (top 6, %d total, sum %.2f cores):\n%s", len(tbs), total, sb.String())

	// wait out the transfer, report the goodput seen during profiling.
	time.Sleep(20 * time.Second)
	out := a.mustSSH(t, "cat /tmp/iperf.json | tr -d '\\n' | grep -o '\"bits_per_second\":[0-9.e+]*' | tail -1")
	t.Logf("iperf3 during profile: %s", strings.TrimSpace(out))
}
