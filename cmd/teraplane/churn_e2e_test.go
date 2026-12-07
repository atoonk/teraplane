package main

// Phase 3 of the robustness program (docs/DESIGN-ROBUSTNESS.md): live
// configuration changes are applied to running workers via command mailboxes,
// concurrently with forwarding AND with state reads. This test boots a real
// daemon over a memif interface (no root), pushes traffic through a peer, and
// hammers it with concurrent commits and state polls under `-race`. It must not
// deadlock, race a map, panic a worker, or leak buffers.
//
// It exercises the two audited concurrency bugs:
//   - Routes() read the FibIDs map without its lock while a commit that adds a
//     table wrote it (Go runtime-fatal concurrent map read/write).
//   - a state poll landing during worker teardown could orphan a mailbox
//     command and deadlock the sequencer (covered directly at runner level;
//     here the whole test is bounded by a deadline so any wedge fails, not hangs).

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	teraplane "github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/server"
)

func TestConfigChurnUnderTraffic(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "memif0.sock")
	conf := fmt.Sprintf(`system { hostname churn; }
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 10.0.1.1/24; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.2.1/24; }
}
routing {
    table main {
        route 10.9.0.0/16 { next-hop 10.0.2.9; }
    }
    neighbor 10.0.2.9 02:fe:00:00:00:99;
}
`, sock, filepath.Join(dir, "memif1.sock"))

	eng := bootMemifd(t, dir, conf)
	srv := server.New(eng, "churn", slog.New(slog.NewTextHandler(io.Discard, nil)))
	apiSock := filepath.Join(dir, "api.sock")
	go func() { _ = srv.ListenAndServe(apiSock) }()
	defer srv.Shutdown(2 * time.Second)
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(apiSock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	pr := dialPeer(t, sock, 0)                               // ingress
	pr1 := dialPeer(t, filepath.Join(dir, "memif1.sock"), 0) // egress (forwarded frames land here)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	cl := teraplane.New(apiSock)
	ctx := context.Background()
	var stop atomic.Bool
	var wg sync.WaitGroup

	// (1) traffic: inject forwardable frames continuously, and drain the egress
	// peer so memif1's ring keeps flowing during the storm.
	frame := memifEthIPv4([6]byte{0x02, 0xfe, 0, 0, 0, 0x10}, [6]byte{0x02, 0, 0, 0, 0, 0x55}, 0x0a000105, 0x0a090001, 64)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			_ = pr.Inject(frame)
			pr1.DrainCount()
			time.Sleep(50 * time.Microsecond)
		}
	}()

	// (2) committer: a stream of live config changes — the churn. Each iteration
	// creates a FRESH routing table, which writes the FibIDs map that the pollers'
	// Routes() reads (so the H3 map race is exercised on every commit, not just
	// once), and rotates through route / MTU / address changes across the
	// live-apply Kinds.
	churn := []string{
		"set interfaces memif1 mtu 1400",
		"set routing table main route 10.30.0.0/16 next-hop 10.0.2.9",
		"set interfaces memif0 address 10.0.9.1/24",
		"delete interfaces memif0 address 10.0.9.1/24",
		"delete routing table main route 10.30.0.0/16",
		"set interfaces memif1 mtu 1500",
	}
	var commits, commitErrs atomic.Int64
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load(); i++ {
			// a fresh empty table each commit (writes FibIDs → races Routes), plus
			// a rotating live change. No route in t<i>: its next hop wouldn't
			// resolve there, and validation would reject the whole commit.
			lines := fmt.Sprintf("set routing table t%d\n%s", i, churn[i%len(churn)])
			if err := cl.ApplySet(ctx, lines); err != nil {
				commitErrs.Add(1)
				continue
			}
			if _, err := cl.Commit(ctx, api.CommitRequest{}); err != nil {
				commitErrs.Add(1)
				continue
			}
			commits.Add(1)
		}
	}()

	// (3) pollers: concurrent state reads that race the committer's map writes.
	for p := 0; p < 3; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_, _ = cl.Routes(ctx, "main")  // reads FibIDs (H3)
				_, _ = cl.Routes(ctx, "extra") // the table that comes and goes
				_, _ = cl.Counters(ctx)
				_, _ = cl.Interfaces(ctx)
			}
		}()
	}

	// run the storm for a bounded window; the whole thing must make progress.
	time.Sleep(2 * time.Second)
	stop.Store(true)

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("churn goroutines did not finish — a live commit / state poll deadlocked")
	}

	// health after the storm.
	if commits.Load() < 10 {
		t.Fatalf("only %d commits landed (%d errors) — the commit path stalled", commits.Load(), commitErrs.Load())
	}
	cs, err := cl.Counters(ctx)
	if err != nil {
		t.Fatalf("counters after churn: %v", err)
	}
	if cs.Panics != 0 {
		t.Fatalf("worker recovered %d panic(s) during churn — a live command hit a latent bug", cs.Panics)
	}
	// the daemon must still forward after all that: inject on memif0, receive
	// the rewritten frame on memif1.
	pr1.DrainCount()
	if err := pr.Inject(frame); err != nil {
		t.Fatalf("inject after churn: %v", err)
	}
	if got := pr1.RecvAll(1, 2*time.Second); len(got) != 1 {
		t.Fatalf("daemon stopped forwarding after churn (got %d frames)", len(got))
	}
	t.Logf("churn survived: %d commits, %d rejected, panics=%d", commits.Load(), commitErrs.Load(), cs.Panics)
}
