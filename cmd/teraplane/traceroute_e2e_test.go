package main

// Real-world TTL / Hop-Limit + ICMP Time Exceeded integration test, both
// families: run the actual `traceroute` tool through a teraplane router between two
// network namespaces and verify the hops. Requires root (veth + netns) and the
// traceroute binary; self-skips otherwise.
//
// Topology:  trns1(hA) ── gvT1[teraplane]gvT2 ── (hB)trns2
//
//	v4: hA 10.20.1.2  gw 10.20.1.1 | teraplane 10.20.2.1 | hB 10.20.2.2
//	v6: hA fd00:20:1::2 gw ::1     | teraplane fd00:20:2::1 | hB fd00:20:2::2
//
// traceroute trns1 -> hB must show exactly two hops: hop 1 = teraplane (it
// decrements TTL/Hop-Limit 1 -> 0 and returns ICMP/ICMPv6 Time Exceeded), hop 2
// = the destination (TTL/Hop-Limit 2 is forwarded and the host answers).

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/runner"
)

func TestE2ETracerouteTTL(t *testing.T)  { tracerouteThroughTeraplane(t, false) }
func TestE2ETracerouteTTL6(t *testing.T) { tracerouteThroughTeraplane(t, true) }

func tracerouteThroughTeraplane(t *testing.T, v6 bool) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (veth + netns)")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	if _, err := exec.LookPath("traceroute"); err != nil {
		t.Skip("traceroute not installed")
	}
	ipcmd := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	sysctl := func(ns, key string) { // best-effort
		exec.Command("ip", "netns", "exec", ns, "sysctl", "-qw", key).Run()
	}

	// family-specific addressing
	gw1, gw2 := "10.20.1.1", "10.20.2.1"
	hA, hB := "10.20.1.2", "10.20.2.2"
	plen := "24"
	if v6 {
		gw1, gw2 = "fd00:20:1::1", "fd00:20:2::1"
		hA, hB = "fd00:20:1::2", "fd00:20:2::2"
		plen = "64"
	}

	for _, ns := range []string{"trns1", "trns2"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ipcmd("netns", "add", "trns1")
	ipcmd("netns", "add", "trns2")
	defer exec.Command("ip", "netns", "del", "trns1").Run()
	defer exec.Command("ip", "netns", "del", "trns2").Run()
	ipcmd("link", "add", "gvT1", "type", "veth", "peer", "name", "hA", "netns", "trns1")
	ipcmd("link", "add", "gvT2", "type", "veth", "peer", "name", "hB", "netns", "trns2")
	defer exec.Command("ip", "link", "del", "gvT1").Run()
	defer exec.Command("ip", "link", "del", "gvT2").Run()

	if v6 {
		// only teraplane (afpacket) should handle IPv6 on the router veth ends —
		// suppress the kernel's own link-local/ND there so it can't answer.
		exec.Command("sysctl", "-qw", "net.ipv6.conf.gvT1.disable_ipv6=1").Run()
		exec.Command("sysctl", "-qw", "net.ipv6.conf.gvT2.disable_ipv6=1").Run()
	}
	ipcmd("link", "set", "gvT1", "up")
	ipcmd("link", "set", "gvT2", "up")
	for _, x := range []struct{ ns, dev, addr string }{
		{"trns1", "hA", hA}, {"trns2", "hB", hB},
	} {
		if v6 { // avoid DAD/RA delays on the host side
			sysctl(x.ns, "net.ipv6.conf."+x.dev+".accept_dad=0")
			sysctl(x.ns, "net.ipv6.conf."+x.dev+".dad_transmits=0")
			sysctl(x.ns, "net.ipv6.conf."+x.dev+".accept_ra=0")
		}
		ipcmd("-n", x.ns, "link", "set", x.dev, "up")
		ipcmd("-n", x.ns, "link", "set", "lo", "up")
		ipcmd("-n", x.ns, "addr", "add", x.addr+"/"+plen, "dev", x.dev)
		sysctl(x.ns, "net.ipv4.conf.all.rp_filter=0")
	}
	ip := func(a ...string) []string {
		if v6 {
			return append([]string{"-6"}, a...)
		}
		return a
	}
	ipcmd(append([]string{"-n", "trns1"}, ip("route", "add", "default", "via", gw1)...)...)
	ipcmd(append([]string{"-n", "trns2"}, ip("route", "add", "default", "via", gw2)...)...)

	// --- boot teraplane (config -> runner -> engine; engine installs routes) ---
	conf := "interfaces {\n" +
		"    gvT1 { driver afpacket; address " + gw1 + "/" + plen + "; }\n" +
		"    gvT2 { driver afpacket; address " + gw2 + "/" + plen + "; }\n" +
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

	// baseline: forwarding must work (also primes ARP/ND on both segments).
	if err := pingThrough(t, "trns1", hB, v6, 25); err != nil {
		t.Fatalf("baseline forwarding through teraplane failed: %v", err)
	}

	// --- the actual traceroute -------------------------------------------
	// -I ICMP-echo probes (the destination answers, as ping proved); -n numeric;
	// -q 1 one probe/hop (deterministic vs the 20/s Time Exceeded limiter);
	// -w 2 wait; -m 5 max hops.
	args := []string{"traceroute", "-I", "-n", "-q", "1", "-w", "2", "-m", "5"}
	if v6 {
		args = append(args, "-6")
	}
	args = append(args, hB)
	out, err := exec.Command("ip", append([]string{"netns", "exec", "trns1"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("traceroute: %v\n%s", err, out)
	}
	t.Logf("traceroute output:\n%s", out)

	hops := parseTraceroute(string(out), v6)
	if hops[1] != gw1 {
		t.Fatalf("hop 1 = %q, want %s (teraplane's Time Exceeded)", hops[1], gw1)
	}
	if hops[2] != hB {
		t.Fatalf("hop 2 = %q, want %s (destination reached)", hops[2], hB)
	}
	if _, three := hops[3]; three {
		t.Fatalf("unexpected 3rd hop %q — teraplane should be the only transit hop", hops[3])
	}
}

// pingThrough pings dst from namespace ns until it succeeds or tries run out.
func pingThrough(t *testing.T, ns, dst string, v6 bool, tries int) error {
	t.Helper()
	var last error
	for i := 0; i < tries; i++ {
		args := []string{"netns", "exec", ns, "ping", "-c", "1", "-W", "1"}
		if v6 {
			args = append(args, "-6")
		}
		args = append(args, dst)
		if err := exec.Command("ip", args...).Run(); err == nil {
			return nil
		} else {
			last = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return last
}

// parseTraceroute maps hop number -> first address seen on that hop line ("*"
// and timing columns ignored). Lines look like " 1  10.20.1.1  0.2 ms".
func parseTraceroute(out string, v6 bool) map[int]string {
	hopLine := regexp.MustCompile(`^\s*(\d+)\s+(.*)$`)
	addrRe := regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	if v6 {
		addrRe = regexp.MustCompile(`\b([0-9a-fA-F:]{2,}:[0-9a-fA-F:]*)\b`)
	}
	hops := map[int]string{}
	for _, line := range strings.Split(out, "\n") {
		m := hopLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		if addr := addrRe.FindString(m[2]); addr != "" {
			hops[n] = addr
		}
	}
	return hops
}
