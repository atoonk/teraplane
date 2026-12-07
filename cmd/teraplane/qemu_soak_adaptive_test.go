//go:build qemu_integration

// Adaptive-polling soak: a longer real-QEMU run over a MULTIQUEUE two-port bridge
// with adaptive polling ON, cycling through mixed idle and load while exercising
// guest reconnects, live config commits, and — each cycle — a wake-from-idle
// latency probe. Validates that after sustained mixed operation there are no lost
// wakeups (stalls), reconnect/config-delay regressions, or resource leaks, and
// that wake-from-idle tail latency stays bounded the whole way through.
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMUSoakAdaptive -timeout 40m -v ./cmd/teraplane/

package main

import (
	"fmt"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

func TestQEMUSoakAdaptive(t *testing.T) {
	env := requireQEMU(t)
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(true))
	defer runner.SetAdaptivePoll(runner.SetAdaptivePoll(true))

	const q = 4
	eng, a, b := bootBridgedPairQ(t, env, q)
	sockB := b.socket // to re-dial vm1 on reconnect

	// warm up, then baseline the daemon-process resource footprint.
	tcpLoad(t, b, a, "10.0.1.6", 6)
	time.Sleep(time.Second)
	base := snapProc(t)
	t.Logf("baseline: %s", base)

	cycles := 8
	if v := getenv("TERAPLANE_SOAK_CYCLES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cycles = n
		}
	}
	var allProbe []float64 // every wake-from-idle RTT across the whole soak
	snaps := make([]procSnapshot, cycles)

	for c := 0; c < cycles; c++ {
		// --- IDLE window: workers should be asleep (near-zero CPU). ---
		time.Sleep(3 * time.Second)
		// wake-from-idle probe: sparse pings, worker asleep before each.
		probe := pingRTTs(t, a, "10.0.1.6", 200, 0.01)
		allProbe = append(allProbe, probe...)
		if len(probe) < 180 {
			t.Fatalf("cycle %d: only %d/200 idle probes returned — possible stall/lost wakeup", c, len(probe))
		}

		// --- LOAD window: sustained multi-stream TCP. ---
		tcpLoad(t, b, a, "10.0.1.6", 10)

		// --- churn: a live config commit (MTU toggle, non-restart). ---
		mtu := 1500 + (c%2)*100
		commit0 := time.Now()
		if err := eng.EditCandidate(func(cf *config.Config) error {
			return config.ApplySet(cf, fmt.Sprintf("set interfaces vm0 mtu %d", mtu))
		}); err != nil {
			t.Fatalf("cycle %d edit: %v", c, err)
		}
		if _, err := eng.Commit(engine.CommitOpts{}); err != nil {
			t.Fatalf("cycle %d commit: %v", c, err)
		}
		if d := time.Since(commit0); d > 3*time.Second {
			t.Fatalf("cycle %d: config commit took %v (workers not draining the mailbox while sleeping?)", c, d)
		}

		// --- reconnect: bounce vm1 every other cycle, mid-idle. ---
		if c%2 == 1 {
			b.stop()
			time.Sleep(2 * time.Second)
			b = &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, socket: sockB, queues: q}
			startVM(t, t.TempDir(), b)
			b.waitSSH(t, 3*time.Minute)
			waitVhost(t, eng, "vm1")
			if q > 1 {
				b.mustSSH(t, fmt.Sprintf("ethtool -L %s combined %d", b.dutDev(t), q))
			}
			configBridged(t, b, "10.0.1.6/24")
			a.mustSSH(t, "ping -c3 -W2 10.0.1.6")
		}

		snaps[c] = snapProc(t)
		t.Logf("cycle %d (mtu=%d): %s", c, mtu, snaps[c])
	}

	// --- resource stability: compare the tail of the run to mid-run (leaks grow). ---
	mid, final := snaps[cycles/2], snaps[cycles-1]
	if d := final.goroutines - mid.goroutines; d > 3 {
		t.Fatalf("goroutines growing: mid %d -> final %d", mid.goroutines, final.goroutines)
	}
	if d := final.fds - mid.fds; d > 3 {
		t.Fatalf("fds growing: mid %d -> final %d", mid.fds, final.fds)
	}
	if d := final.guestMaps - mid.guestMaps; d > 1 {
		t.Fatalf("guest mmaps growing: mid %d -> final %d", mid.guestMaps, final.guestMaps)
	}
	if final.heapMB > mid.heapMB*1.5+20 {
		t.Fatalf("heap growing: mid %.1f -> final %.1f MB", mid.heapMB, final.heapMB)
	}

	// --- wake-from-idle tail latency stayed bounded across the whole soak. ---
	sort.Float64s(allProbe)
	p50, p99, p999 := pct(allProbe, 50), pct(allProbe, 99), pct(allProbe, 99.9)
	t.Logf("wake-from-idle over %d probes: p50=%.3f p99=%.3f p99.9=%.3f ms", len(allProbe), p50, p99, p999)
	if p999 > 5.0 { // generous ceiling: a sleeping worker wakes on the kick, worst case the 1ms timer
		t.Fatalf("wake-from-idle p99.9 = %.3f ms — tail latency regression", p999)
	}

	st, _ := eng.Runner().VhostGSOStats("vm1")
	t.Logf("final: %s ; vm1 pass=%d dropIncompat=%d allocFail=%d", final, st.PassObjects, st.DropIncompatible, st.ChainAllocFail)
}
