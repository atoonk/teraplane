package main

// End-to-end load balancer (docs/DESIGN-LB.md, P7): a DNAT-mode VIP over a real
// veth topology with unmodified nginx backends (Docker containers), driven
// through the full teraplane stack. The client sends each flow from a fixed source
// port so we can measure, flow by flow, the distribution and how little the
// balancer reshuffles when a backend is added or removed.
//
//   client-ns 10.1.0.10 ─ veth ─ lbfe 10.1.0.1  ROUTER  lbbe 10.2.0.1 ─ bridge ─ nginx x3
//                                    VIP 198.51.100.100:80 (dnat)        10.2.0.11/12/13
//
// Backends are pushed over the management API (memory-only), so add/remove does
// not restart the datapath and the per-worker flow cache survives. Each nginx
// serves its own name ("origin-11" ...) so the tester can see which answered.
// This mirrors examples/lb-demo/run.sh. Needs root and Docker; skips otherwise.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	teraplane "github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/server"
)

const lbConf = `
interfaces {
    lbfe { driver afpacket; address 10.1.0.1/24; }
    lbbe { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } }
loadbalancer {
    vip web { address 198.51.100.100; protocol tcp; port 80; mode dnat; }
}
`

func TestE2ELoadBalancer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("requires docker for the nginx backends")
	}
	defer robustness.LockE2E()()

	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	nsx := func(ns string, args ...string) {
		a := append([]string{"netns", "exec", ns}, args...)
		exec.Command("ip", a...).Run() // best-effort (sysctl/ethtool)
	}
	octets := []int{11, 12, 13}

	// tear down anything from a prior run, then wire the topology
	cleanup := func() {
		for _, o := range octets {
			exec.Command("docker", "rm", "-f", fmt.Sprintf("lbtest-ng%d", o)).Run()
		}
		exec.Command("ip", "netns", "del", "lbcli").Run()
		exec.Command("ip", "link", "del", "lbfe").Run()
		exec.Command("ip", "link", "del", "lbbe").Run()
		for _, o := range octets {
			exec.Command("ip", "link", "del", fmt.Sprintf("ng%d-br", o)).Run()
		}
		exec.Command("ip", "link", "del", "lbbr").Run()
	}
	cleanup()
	defer cleanup()

	// backend L2 segment
	ip("link", "add", "lbbr", "type", "bridge")
	ip("link", "set", "lbbr", "type", "bridge", "stp_state", "0", "forward_delay", "0")
	ip("link", "set", "lbbr", "up")
	ip("link", "add", "lbbe", "type", "veth", "peer", "name", "be-br")
	ip("link", "set", "be-br", "master", "lbbr", "up")
	ip("link", "set", "lbbe", "up")

	// frontend + client namespace
	ip("netns", "add", "lbcli")
	ip("link", "add", "lbfe", "type", "veth", "peer", "name", "cli-h", "netns", "lbcli")
	ip("link", "set", "lbfe", "up")
	ip("-n", "lbcli", "link", "set", "cli-h", "up")
	ip("-n", "lbcli", "addr", "add", "10.1.0.10/24", "dev", "cli-h")
	ip("-n", "lbcli", "route", "add", "198.51.100.100/32", "via", "10.1.0.1")
	nsx("lbcli", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0")
	nsx("lbcli", "sysctl", "-qw", "net.ipv4.tcp_tw_reuse=1")
	for _, dev := range []string{"lbfe", "lbbe", "be-br"} {
		exec.Command("ethtool", "-K", dev, "tx", "off", "rx", "off").Run()
	}
	nsx("lbcli", "ethtool", "-K", "cli-h", "tx", "off", "rx", "off")

	// nginx backends, one Docker container each, each serving its own name
	if out, err := exec.Command("docker", "pull", "-q", "nginx:alpine").CombinedOutput(); err != nil {
		t.Skipf("cannot pull nginx image (no network?): %v: %s", err, out)
	}
	for _, o := range octets {
		name := fmt.Sprintf("lbtest-ng%d", o)
		if out, err := exec.Command("docker", "run", "-d", "--name", name,
			"--network", "none", "nginx:alpine").CombinedOutput(); err != nil {
			t.Fatalf("run %s: %v: %s", name, err, out)
		}
		exec.Command("docker", "exec", name, "sh", "-c",
			fmt.Sprintf("echo origin-%d > /usr/share/nginx/html/index.html", o)).Run()
		pidb, err := exec.Command("docker", "inspect", "-f", "{{.State.Pid}}", name).Output()
		if err != nil {
			t.Fatalf("inspect %s: %v", name, err)
		}
		pid := string(pidb[:len(pidb)-1]) // strip newline
		br, ce := fmt.Sprintf("ng%d-br", o), fmt.Sprintf("ng%d-c", o)
		ip("link", "add", br, "type", "veth", "peer", "name", ce)
		ip("link", "set", br, "master", "lbbr", "up")
		exec.Command("ethtool", "-K", br, "tx", "off", "rx", "off").Run()
		ip("link", "set", ce, "netns", pid)
		nse := func(a ...string) { exec.Command("nsenter", append([]string{"-t", pid, "-n"}, a...)...).Run() }
		nse("ip", "link", "set", ce, "name", "eth1")
		nse("ip", "addr", "add", fmt.Sprintf("10.2.0.%d/24", o), "dev", "eth1")
		nse("ip", "link", "set", "eth1", "up")
		nse("ip", "route", "add", "default", "via", "10.2.0.1")
		nse("ethtool", "-K", "eth1", "tx", "off", "rx", "off")
	}

	// boot teraplane in-process
	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	os.WriteFile(confPath, []byte(lbConf), 0o644)
	cfg, err := config.Parse(confPath, lbConf)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatal(err)
	}
	run, err := runner.Start(cfg.Effective(), 64)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(cfg, run, confPath, dir)
	defer func() { eng.Runner().Stop(); eng.Close() }()
	srv := server.New(eng, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	sock := filepath.Join(dir, "api.sock")
	go func() { _ = srv.ListenAndServe(sock) }()
	defer srv.Shutdown(2 * time.Second)
	time.Sleep(400 * time.Millisecond)

	cl := teraplane.New(sock)
	ctx := context.Background()
	if err := cl.RegisterLBAgent(ctx, "demo", 0); err != nil {
		t.Fatalf("register agent: %v", err)
	}
	sync := func(os ...int) {
		t.Helper()
		bes := make([]api.LBBackend, len(os))
		for i, o := range os {
			bes[i] = api.LBBackend{Address: fmt.Sprintf("10.2.0.%d", o), Weight: 1}
		}
		if err := cl.LBSyncBackends(ctx, "demo", "web", bes); err != nil {
			t.Fatalf("sync backends: %v", err)
		}
	}

	// the load driver is the example's lbtester, run inside the client namespace
	// (the test process is in the root netns, with no route to the VIP). It sends
	// each flow from a fixed source port and writes {sourcePort: origin} JSON.
	lbt := os.Getenv("LBTESTER_BIN")
	if lbt == "" {
		lbt = filepath.Join(dir, "lbtester")
		if out, err := exec.Command("go", "build", "-o", lbt,
			"github.com/atoonk/teraplane/examples/lb-demo/lbtester").CombinedOutput(); err != nil {
			t.Skipf("cannot build lbtester: %v: %s", err, out)
		}
	}
	round := func(base, n int) map[int]string {
		t.Helper()
		js := filepath.Join(dir, fmt.Sprintf("r-%d-%d.json", base, n))
		cmd := exec.Command("ip", "netns", "exec", "lbcli", lbt,
			"-vip", "198.51.100.100", "-n", strconv.Itoa(n), "-base", strconv.Itoa(base), "-out", js)
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		if err := cmd.Run(); err != nil {
			t.Fatalf("lbtester base %d: %v", base, err)
		}
		raw, err := os.ReadFile(js)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]string
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		out := make(map[int]string, len(m))
		for p, o := range m {
			pi, _ := strconv.Atoi(p)
			out[pi] = o
		}
		return out
	}
	hist := func(m map[int]string) map[string]int {
		h := map[string]int{}
		for _, o := range m {
			h[o]++
		}
		return h
	}
	moved := func(a, b map[int]string) (n int) {
		for p, oa := range a {
			if ob, ok := b[p]; ok && ob != oa {
				n++
			}
		}
		return
	}

	// warmAll runs throwaway rounds on fresh ports until every backend has
	// answered, so teraplane's ARP is resolved for the whole set before we measure.
	sync(11, 12, 13)
	warmed := false
	for base := 40000; base < 46000; base += 500 {
		if len(hist(round(base, 60))) >= 3 {
			warmed = true
			break
		}
	}
	if !warmed {
		t.Fatal("backends not all reachable after warmup")
	}

	const n = 150

	// --- distribution across three backends -------------------------------
	a := round(20000, n)
	if len(a) < n*9/10 {
		t.Fatalf("too many flows failed: %d/%d succeeded", len(a), n)
	}
	if h := hist(a); len(h) != 3 {
		t.Fatalf("want traffic on all 3 backends, got %v", h)
	} else {
		for o, c := range h { // each backend gets a non-trivial share (~1/3)
			if c < len(a)/6 {
				t.Fatalf("uneven distribution, backend %s got %d/%d: %v", o, c, len(a), h)
			}
		}
	}

	// --- remove origin-13: only its flows may move, 11/12 stay pinned ------
	sync(11, 12)
	time.Sleep(300 * time.Millisecond)
	d := round(20000, n)
	for p, oa := range a {
		ob, ok := d[p]
		if !ok {
			continue
		}
		if oa != "origin-13" && ob != oa {
			t.Fatalf("flow on port %d moved %s -> %s but its backend was not removed", p, oa, ob)
		}
		if oa == "origin-13" && ob == "origin-13" {
			t.Fatalf("flow on port %d still served by removed origin-13", p)
		}
	}
	if hist(d)["origin-13"] != 0 {
		t.Fatalf("removed backend still serving: %v", hist(d))
	}

	// --- re-add origin-13: already-established flows do not snap back ------
	sync(11, 12, 13)
	time.Sleep(300 * time.Millisecond)
	e := round(20000, n)
	if m := moved(d, e); m != 0 {
		t.Fatalf("re-adding a backend moved %d already-established flows (want 0)", m)
	}

	// fresh flows use all three backends again
	if h := hist(round(50000, n)); len(h) != 3 {
		t.Fatalf("fresh flows did not spread over all 3 backends: %v", h)
	}
}
