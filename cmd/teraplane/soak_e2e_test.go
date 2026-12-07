package main

// Phase 4 of the robustness program (docs/DESIGN-ROBUSTNESS.md): a mixed
// valid/malformed traffic soak through a real daemon, with light config churn,
// bounding resource growth. It ties the earlier tiers together over time — a
// hostile packet stream (including the Phase-1 crashers) plus lifecycle churn
// must not grow goroutines/fds, panic a worker, or stop forwarding.
//
// Duration is short by default so it fits `make robustness` and CI; set
// ROBUSTNESS_SOAK (e.g. 5m) for a real soak.

import (
	"context"
	"encoding/binary"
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
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/server"
)

func soakDuration() time.Duration {
	if v := os.Getenv("ROBUSTNESS_SOAK"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return 2 * time.Second
}

// soakFrames returns a weighted mix of valid and adversarial frames addressed to
// the router (dst = memif0's MAC), including the Phase-1 crashers.
func soakFrames() [][]byte {
	rmac := [6]byte{0x02, 0xfe, 0, 0, 0, 0x10}
	smac := [6]byte{0x02, 0, 0, 0, 0, 0x55}
	valid := memifEthIPv4(rmac, smac, 0x0a000105, 0x0a090001, 64) // 10.0.1.5 -> 10.9.0.1, forwarded

	truncated := append([]byte(nil), valid[:18]...) // cut mid-IP-header
	badEther := append([]byte(nil), valid...)
	badEther[12], badEther[13] = 0xff, 0xff // unknown ethertype
	garbage := make([]byte, 64)
	copy(garbage[:6], rmac[:])
	for i := 14; i < 64; i++ {
		garbage[i] = byte(i * 7)
	}
	// the icmpLocal6 crasher: ICMPv6 to the router's v6 address, payload-length 0.
	v6 := make([]byte, 14+40+8)
	copy(v6[0:6], rmac[:])
	copy(v6[6:12], smac[:])
	binary.BigEndian.PutUint16(v6[12:14], 0x86dd)
	v6[14] = 0x60
	binary.BigEndian.PutUint16(v6[14+4:14+6], 0) // payload length 0 (the crasher)
	v6[14+6] = 58                                // next header = ICMPv6
	v6[14+7] = 64
	copy(v6[14+8:14+24], []byte{0xfd, 0, 0, 9})                                      // src fd00:9::...
	copy(v6[14+24:14+40], []byte{0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}) // dst fd00:1::1 (local)
	v6[14+40] = 128                                                                  // echo request type

	// weight valid heavily so forwarding actually happens.
	return [][]byte{valid, valid, valid, valid, valid, truncated, badEther, garbage, v6}
}

func TestSoakMixedTrafficAndChurn(t *testing.T) {
	dir := t.TempDir()
	sock0 := filepath.Join(dir, "memif0.sock")
	sock1 := filepath.Join(dir, "memif1.sock")
	conf := fmt.Sprintf(`system { hostname soak; }
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 10.0.1.1/24; address fd00:1::1/64; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.2.1/24; }
}
routing {
    table main { route 10.9.0.0/16 { next-hop 10.0.2.9; } }
    neighbor 10.0.2.9 02:fe:00:00:00:99;
}
`, sock0, sock1)

	eng := bootMemifd(t, dir, conf)
	srv := server.New(eng, "soak", slog.New(slog.NewTextHandler(io.Discard, nil)))
	apiSock := filepath.Join(dir, "api.sock")
	go func() { _ = srv.ListenAndServe(apiSock) }()
	defer srv.Shutdown(2 * time.Second)
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(apiSock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	pr0 := dialPeer(t, sock0, 0)
	pr1 := dialPeer(t, sock1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	cl := teraplane.New(apiSock)
	ctx := context.Background()
	frames := soakFrames()

	base := robustness.Take() // resource census after warmup (daemon fully up)
	var stop atomic.Bool
	var wg sync.WaitGroup
	var injected atomic.Int64

	// traffic: stream the mixed frames; drain the egress.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load(); i++ {
			_ = pr0.Inject(frames[i%len(frames)])
			if i%16 == 0 {
				pr1.DrainCount()
			}
			injected.Add(1)
		}
	}()

	// light config churn concurrent with the hostile traffic.
	wg.Add(1)
	go func() {
		defer wg.Done()
		churn := []string{
			"set interfaces memif1 mtu 1400",
			"set routing table main route 10.40.0.0/16 next-hop 10.0.2.9",
			"delete routing table main route 10.40.0.0/16",
			"set interfaces memif1 mtu 1500",
		}
		for i := 0; !stop.Load(); i++ {
			if cl.ApplySet(ctx, churn[i%len(churn)]) == nil {
				_, _ = cl.Commit(ctx, api.CommitRequest{})
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	time.Sleep(soakDuration())
	stop.Store(true)
	wg.Wait()

	// (1) resources must not have grown unboundedly.
	if d := robustness.Take().Since(base); d.Leaked(4, 4) {
		t.Fatalf("soak leaked resources: %s (injected %d frames)", d, injected.Load())
	}
	// (2) no worker panic on any of the hostile frames (incl. the icmpLocal6 and
	// fragment cases) — the root fixes hold at volume.
	cs, err := cl.Counters(ctx)
	if err != nil {
		t.Fatalf("counters: %v", err)
	}
	if cs.Panics != 0 {
		t.Fatalf("soak recovered %d worker panic(s) — a hostile frame hit a latent bug", cs.Panics)
	}
	// (3) still forwarding cleanly.
	pr1.DrainCount()
	if err := pr0.Inject(frames[0]); err != nil {
		t.Fatalf("inject after soak: %v", err)
	}
	if got := pr1.RecvAll(1, 2*time.Second); len(got) != 1 {
		t.Fatalf("daemon stopped forwarding after soak")
	}
	t.Logf("soak survived: %d frames injected over %s, panics=%d, rx=%d tx=%d",
		injected.Load(), soakDuration(), cs.Panics, cs.RxPackets, cs.TxPackets)
}
