package main

// Real-world egress-MTU integration test, both families: a packet larger than
// teraplane's EGRESS interface MTU, sent with DF, must draw an ICMP Fragmentation
// Needed (v4) / Packet Too Big (v6) from teraplane; a small packet forwards; and
// raising the egress MTU live (config commit) lets the big packet through.
// Requires root (veth + netns); self-skips otherwise.
//
// The kernel veth MTUs are all jumbo so the big frame physically reaches teraplane;
// only teraplane's *configured* egress MTU (gvT2 = 1400) is small — that is the
// limiter under test, and it is EGRESS-based (ingress gvT1 is 1900).

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

func TestE2EMTUFragNeeded(t *testing.T)   { mtuThroughTeraplane(t, false) }
func TestE2EMTUPacketTooBig(t *testing.T) { mtuThroughTeraplane(t, true) }

func mtuThroughTeraplane(t *testing.T, v6 bool) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (veth + netns)")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	ipcmd := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	sysctl := func(ns, key string) { exec.Command("ip", "netns", "exec", ns, "sysctl", "-qw", key).Run() }

	gw1, gw2, hA, hB, plen := "10.30.1.1", "10.30.2.1", "10.30.1.2", "10.30.2.2", "24"
	tooBig := "Frag needed"
	if v6 {
		gw1, gw2, hA, hB, plen = "fd00:30:1::1", "fd00:30:2::1", "fd00:30:1::2", "fd00:30:2::2", "64"
		tooBig = "Packet too big"
	}

	for _, ns := range []string{"mtns1", "mtns2"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ipcmd("netns", "add", "mtns1")
	ipcmd("netns", "add", "mtns2")
	defer exec.Command("ip", "netns", "del", "mtns1").Run()
	defer exec.Command("ip", "netns", "del", "mtns2").Run()
	ipcmd("link", "add", "gvT1", "type", "veth", "peer", "name", "hA", "netns", "mtns1")
	ipcmd("link", "add", "gvT2", "type", "veth", "peer", "name", "hB", "netns", "mtns2")
	defer exec.Command("ip", "link", "del", "gvT1").Run()
	defer exec.Command("ip", "link", "del", "gvT2").Run()
	if v6 {
		exec.Command("sysctl", "-qw", "net.ipv6.conf.gvT1.disable_ipv6=1").Run()
		exec.Command("sysctl", "-qw", "net.ipv6.conf.gvT2.disable_ipv6=1").Run()
	}
	// jumbo kernel MTUs everywhere so the oversize frame reaches teraplane; the small
	// limiter is teraplane's configured egress MTU, not any kernel link.
	ipcmd("link", "set", "gvT1", "mtu", "9000", "up")
	ipcmd("link", "set", "gvT2", "mtu", "9000", "up")
	for _, x := range []struct{ ns, dev, addr string }{{"mtns1", "hA", hA}, {"mtns2", "hB", hB}} {
		if v6 {
			sysctl(x.ns, "net.ipv6.conf."+x.dev+".accept_dad=0")
			sysctl(x.ns, "net.ipv6.conf."+x.dev+".dad_transmits=0")
			sysctl(x.ns, "net.ipv6.conf."+x.dev+".accept_ra=0")
		}
		ipcmd("-n", x.ns, "link", "set", x.dev, "mtu", "9000", "up")
		ipcmd("-n", x.ns, "link", "set", "lo", "up")
		ipcmd("-n", x.ns, "addr", "add", x.addr+"/"+plen, "dev", x.dev)
		sysctl(x.ns, "net.ipv4.conf.all.rp_filter=0")
	}
	route := func(ns, gw string) []string {
		a := []string{"-n", ns, "route", "add", "default", "via", gw}
		if v6 {
			a = append([]string{"-6"}, a...)
		}
		return a
	}
	ipcmd(route("mtns1", gw1)...)
	ipcmd(route("mtns2", gw2)...)

	// teraplane: ingress gvT1 MTU 1900 (large, but inside the default 2048-byte
	// buffer tier so the pool stays as measured), egress gvT2 MTU 1400 (small,
	// the limiter).
	conf := "interfaces {\n" +
		"    gvT1 { driver afpacket; mtu 1900; address " + gw1 + "/" + plen + "; }\n" +
		"    gvT2 { driver afpacket; mtu 1400; address " + gw2 + "/" + plen + "; }\n" +
		"}\nrouting { table main { } }\n"
	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(confPath, conf)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatal(err)
	}
	run, err := runner.Start(cfg.Effective(), 64)
	if err != nil {
		t.Fatalf("runner start: %v", err)
	}
	eng := engine.New(cfg, run, confPath, dir)
	defer eng.Runner().Stop()
	srv := server.New(eng, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	apiSock := filepath.Join(dir, "api.sock")
	go func() { _ = srv.ListenAndServe(apiSock) }()
	defer srv.Shutdown(2 * time.Second)
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(apiSock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// prime forwarding + ARP/ND with a small ping (fits the 1400 egress MTU).
	if err := pingThrough(t, "mtns1", hB, v6, 25); err != nil {
		t.Fatalf("baseline small-packet forwarding failed: %v", err)
	}

	// (1) small DF packet forwards.
	if out, ok := runPing(t, "mtns1", v6, 500, true, hB); !ok {
		t.Fatalf("small DF packet should forward:\n%s", out)
	}
	// (2) big DF packet: teraplane returns ICMP Frag Needed / Packet Too Big, so
	// mtns1 learns the path MTU (1400). We assert on the learned path MTU rather
	// than ping's wording — a fresh namespace has no other source of "1400", so
	// this directly proves teraplane emitted the too-big ICMP. It is egress-based:
	// ingress gvT1 is 1900, so only the 1400 egress can be the source.
	out, ok := runPing(t, "mtns1", v6, 1600, true, hB)
	if ok {
		t.Fatalf("oversize DF packet should NOT forward (egress MTU 1400):\n%s", out)
	}
	if got := pathMTU(t, "mtns1", hB, v6); got != 1400 {
		t.Fatalf("mtns1 learned path MTU %d, want 1400 (teraplane's %s); ping said:\n%s", got, tooBig, out)
	}

	// (3) raise the egress MTU live (config commit); after clearing the learned
	// PMTU, the same big packet now forwards.
	cl := teraplane.New(apiSock)
	ctx := context.Background()
	if err := cl.ApplySet(ctx, "set interfaces gvT2 mtu 1900"); err != nil {
		t.Fatalf("set mtu: %v", err)
	}
	if _, err := cl.Commit(ctx, api.CommitRequest{Comment: "raise gvT2 mtu"}); err != nil {
		t.Fatalf("commit: %v", err)
	}
	exec.Command("ip", "-n", "mtns1", "route", "flush", "cache").Run() // drop the learned 1400
	var okBig bool
	for i := 0; i < 15 && !okBig; i++ { // give the live update a moment
		out, okBig = runPing(t, "mtns1", v6, 1600, true, hB)
		if !okBig {
			exec.Command("ip", "-n", "mtns1", "route", "flush", "cache").Run()
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !okBig {
		t.Fatalf("after raising egress MTU to 1900, the big packet should forward:\n%s", out)
	}
}

// pathMTU returns the path MTU mtns1's kernel has cached for dst (learned from a
// router's ICMP too-big), or the link MTU if none — parsed from `ip route get`.
func pathMTU(t *testing.T, ns, dst string, v6 bool) int {
	t.Helper()
	args := []string{"-n", ns}
	if v6 {
		args = append(args, "-6")
	}
	args = append(args, "route", "get", dst)
	out, _ := exec.Command("ip", args...).CombinedOutput()
	if m := regexp.MustCompile(`mtu (\d+)`).FindStringSubmatch(string(out)); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

// runPing runs ping (-6 for v6), size-byte payload, optional DF; returns the
// combined output and whether it succeeded.
func runPing(t *testing.T, ns string, v6 bool, size int, df bool, dst string) (string, bool) {
	t.Helper()
	args := []string{"netns", "exec", ns, "ping", "-c", "2", "-W", "2", "-s", strconv.Itoa(size)}
	if v6 {
		args = append(args, "-6")
	}
	if df {
		args = append(args, "-M", "do")
	}
	args = append(args, dst)
	out, err := exec.Command("ip", args...).CombinedOutput()
	return string(out), err == nil
}
