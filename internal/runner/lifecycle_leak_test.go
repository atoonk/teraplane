//go:build linux

package runner

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// TestRunnerRestartDoesNotLeakSweeper: every port restart builds a fresh
// runner and stops the old one, so anything Start launches in the background
// must be joined by Stop. The flow sweeper was not: it ticked on at 1 Hz
// holding the retired flow table and fanning out into stopped workers, one
// leaked goroutine per restart for the life of the daemon.
//
// Counting goroutines is the only way to see this — the old runner is
// unreachable, so nothing else observes that it is still running.
func TestRunnerRestartDoesNotLeakSweeper(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (veth + AF_PACKET)")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", "lkA").Run() // stale from a crashed run
	ip("link", "add", "lkA", "type", "veth", "peer", "name", "lkB")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "lkA").Run() })
	ip("link", "set", "lkA", "up")
	ip("link", "set", "lkB", "up")

	// Flow tracking on: that is what starts the sweeper.
	cfg, err := config.Parse("lk.conf", `
system { hostname lk; flows { enable; max-flows 4096; } }
interfaces { lkA { driver afpacket; address 10.220.0.1/24; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}

	cycle := func() {
		r, err := Start(cfg, 64)
		if err != nil {
			t.Fatalf("runner start: %v", err)
		}
		r.Stop()
	}

	// Warm up first: the first cycle settles one-off runtime goroutines that
	// would otherwise read as a leak.
	cycle()
	settle := func() int {
		// The sweeper ticks at 1 Hz; give a leaked one time to exist, and give
		// joined ones time to be reaped.
		time.Sleep(1500 * time.Millisecond)
		runtime.GC()
		return runtime.NumGoroutine()
	}
	before := settle()

	const cycles = 5
	for i := 0; i < cycles; i++ {
		cycle()
	}
	after := settle()

	// One leaked sweeper per cycle would show as >= cycles extra goroutines.
	// Allow a small slack for runtime bookkeeping.
	if grew := after - before; grew >= cycles {
		t.Fatalf("goroutines grew by %d across %d start/stop cycles (%d -> %d): "+
			"a background task is outliving its runner", grew, cycles, before, after)
	}
}
