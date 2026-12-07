//go:build qemu_integration

// Stability soak for GSO passthrough: sustained VM<->VM TCP through teraplane while
// repeatedly reconnecting a guest, checking that teraplane's goroutines, file
// descriptors, memory mappings, and heap stay bounded (no per-reconnect leak of
// the mmap'd guest memory, eventfds, worker goroutines, or buffer pool). Runs in
// the qemu_integration tier.
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMUSoak -timeout 20m -v ./cmd/teraplane/

package main

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/vhostuser"
)

func countDirEntries(t *testing.T, dir string) int {
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	return len(es)
}

// countLargeMaps counts memory mappings of at least minBytes — the guest-RAM
// mappings teraplane mmaps per connected guest (~1 GiB each). This isolates a
// per-reconnect guest-memory leak from Go-runtime arena / ssh-subprocess churn in
// the raw /proc/self/maps count (which is process-wide noise).
func countLargeMaps(t *testing.T, minBytes uint64) int {
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatalf("read maps: %v", err)
	}
	n := 0
	for _, line := range strings.Split(string(b), "\n") {
		dash := strings.IndexByte(line, '-')
		sp := strings.IndexByte(line, ' ')
		if dash < 0 || sp < 0 || sp < dash {
			continue
		}
		start, e1 := strconv.ParseUint(line[:dash], 16, 64)
		end, e2 := strconv.ParseUint(line[dash+1:sp], 16, 64)
		if e1 == nil && e2 == nil && end-start >= minBytes {
			n++
		}
	}
	return n
}

type procSnapshot struct {
	goroutines, fds, guestMaps int
	heapMB                     float64
}

func snapProc(t *testing.T) procSnapshot {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return procSnapshot{
		goroutines: runtime.NumGoroutine(),
		fds:        countDirEntries(t, "/proc/self/fd"),
		guestMaps:  countLargeMaps(t, 512<<20), // guest RAM is ~1 GiB; count >=512 MiB regions
		heapMB:     float64(ms.HeapAlloc) / 1e6,
	}
}

func (s procSnapshot) String() string {
	return fmt.Sprintf("goroutines=%d fds=%d guest-mmaps=%d heap=%.1fMB", s.goroutines, s.fds, s.guestMaps, s.heapMB)
}

// tcpLoad runs a fixed-duration iperf3 transfer a->b purely to generate load.
func tcpLoad(t *testing.T, server, client *vm, serverIP string, seconds int) {
	server.mustSSH(t, "pkill -x iperf3 2>/dev/null; setsid iperf3 -s >/dev/null 2>&1 </dev/null & sleep 1")
	defer server.ssh("pkill -x iperf3")
	client.mustSSH(t, fmt.Sprintf("iperf3 -c %s -t %d -P 4 >/dev/null 2>&1 || true", serverIP, seconds))
}

func TestQEMUSoak(t *testing.T) {
	env := requireQEMU(t)
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(true))

	dir := t.TempDir()
	eng, sockA, sockB := bridgedTeraplane(t, dir)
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
	a.mustSSH(t, "ping -c2 -W2 10.0.1.6")

	// Warm up, then take the baseline (after the first connection's steady state).
	tcpLoad(t, b, a, "10.0.1.6", 8)
	time.Sleep(time.Second)
	t.Logf("baseline: %s", snapProc(t))

	// Soak: sustained TCP plus a full guest reconnect each round. Each reconnect
	// retires a device — the mmap/eventfd/goroutine reclaim must not accumulate.
	const rounds = 6
	snaps := make([]procSnapshot, rounds)
	for r := 0; r < rounds; r++ {
		tcpLoad(t, b, a, "10.0.1.6", 15)
		b.stop() // guest goes away mid-flow (drops fall back safely)
		time.Sleep(2 * time.Second)
		b = &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, socket: sockB, queues: 1}
		startVM(t, dir, b)
		b.waitSSH(t, 3*time.Minute)
		waitVhost(t, eng, "vm1")
		configBridged(t, b, "10.0.1.6/24")
		a.mustSSH(t, "ping -c3 -W2 10.0.1.6")
		snaps[r] = snapProc(t)
		t.Logf("round %d after reconnect: %s", r+1, snaps[r])
	}

	// Leak test. goroutines/fds/heap are the reliable indicators (flat = no leak).
	// guest-mmaps must be BOUNDED across all reconnects: a per-reconnect
	// guest-memory leak adds one ~1 GiB mapping each round; the retire/reclaim path
	// keeps it to the live set (2 interfaces) plus at most one retired device.
	first, final := snaps[0], snaps[rounds-1]
	if d := final.goroutines - first.goroutines; d > 2 {
		t.Fatalf("goroutines growing across reconnects: %d -> %d", first.goroutines, final.goroutines)
	}
	if d := final.fds - first.fds; d > 2 {
		t.Fatalf("fds growing across reconnects: %d -> %d (eventfd/socket leak?)", first.fds, final.fds)
	}
	if final.heapMB > first.heapMB*1.5+10 {
		t.Fatalf("heap growing across reconnects: %.1f -> %.1f MB", first.heapMB, final.heapMB)
	}
	maxGuest := 0
	for _, s := range snaps {
		if s.guestMaps > maxGuest {
			maxGuest = s.guestMaps
		}
	}
	if maxGuest > 4 { // 2 live + <=1 retired + slack; a leak would reach ~rounds+2
		t.Fatalf("guest-memory mappings unbounded over %d reconnects (peak %d) — reclaim leak", rounds, maxGuest)
	}
	t.Logf("stable across %d reconnects: %s -> %s (peak guest-mmaps=%d)", rounds, first, final, maxGuest)

	st, _ := eng.Runner().VhostGSOStats("vm1")
	t.Logf("vm1 GSO totals: passObjects=%d passBytes=%d dropIncompat=%d allocFail=%d chainHWM=%d",
		st.PassObjects, st.PassBytes, st.DropIncompatible, st.ChainAllocFail, st.ChainDepthHWM)
	if st.PassObjects == 0 {
		t.Fatal("no passthrough happened during soak")
	}
}
