package main

// End-to-end NAT-1 (docs/DESIGN-NAT.md): stateless static NAT on a real
// veth topology with kernel hosts, driven through the full teraplane stack.
//
//   host-lan (10.0.0.10) ─[lan0 10.0.0.1 inside] ROUTER [wan0 203.0.113.1/30 outside]─ host-wan (203.0.113.2)
//
// The NAT external block (198.51.100.0/24) is ROUTED to the router from
// host-wan's side (a static route), so no proxy-ARP is needed — the ISP-
// routes-your-block model. Tests both directions, checksum correctness
// (the kernel verifies), a VLAN inside interface, and live enable/disable.

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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

const natConf = `
interfaces {
    natlan { driver afpacket; address 10.0.0.1/24; nat inside; }
    natwan { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat {
    static-nat host10 { internal 10.0.0.10; external 198.51.100.10; }
    port-forward web { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.10 port 8000; }
}
`

func TestE2ENAT(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	for _, ns := range []string{"natlan", "natwan"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ip("netns", "add", "natlan")
	ip("netns", "add", "natwan")
	defer exec.Command("ip", "netns", "del", "natlan").Run()
	defer exec.Command("ip", "netns", "del", "natwan").Run()
	ip("link", "add", "natlan", "type", "veth", "peer", "name", "hL", "netns", "natlan")
	ip("link", "add", "natwan", "type", "veth", "peer", "name", "hW", "netns", "natwan")
	defer exec.Command("ip", "link", "del", "natlan").Run()
	defer exec.Command("ip", "link", "del", "natwan").Run()
	ip("link", "set", "natlan", "up")
	ip("link", "set", "natwan", "up")
	ip("-n", "natlan", "link", "set", "hL", "up")
	ip("-n", "natwan", "link", "set", "hW", "up")
	ip("-n", "natlan", "addr", "add", "10.0.0.10/24", "dev", "hL")
	ip("-n", "natwan", "addr", "add", "203.0.113.2/30", "dev", "hW")
	ip("-n", "natlan", "route", "add", "default", "via", "10.0.0.1")
	ip("-n", "natwan", "route", "add", "default", "via", "203.0.113.1")
	// the NAT external block is routed to the router from the WAN side
	ip("-n", "natwan", "route", "add", "198.51.100.0/24", "via", "203.0.113.1")
	for _, ns := range []string{"natlan", "natwan"} {
		exec.Command("ip", "netns", "exec", ns, "sysctl", "-qw",
			"net.ipv4.conf.all.rp_filter=0").Run()
	}
	// veth checksum-offload emulation leaves TCP/UDP checksums partial;
	// disable it so kernels finalize them before our AF_PACKET socket reads
	// (real NICs deliver finalized checksums — this is a lab-only step).
	exec.Command("ethtool", "-K", "natlan", "tx", "off", "rx", "off").Run()
	exec.Command("ethtool", "-K", "natwan", "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", "natlan", "ethtool", "-K", "hL", "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", "natwan", "ethtool", "-K", "hW", "tx", "off", "rx", "off").Run()

	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	os.WriteFile(confPath, []byte(natConf), 0o644)
	cfg, err := config.Parse(confPath, natConf)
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

	// --- SNAT: host-lan reaches host-wan; host-wan sees the external addr --
	// Prove the source is translated: run a listener on host-wan that echoes
	// the observed peer address. Simpler: use ping and check reachability
	// both ways, then verify counters + a src-address capture with tcpdump.
	pcap := filepath.Join(dir, "wan.pcap")
	td := exec.Command("ip", "netns", "exec", "natwan",
		"tcpdump", "-i", "hW", "-n", "--immediate-mode", "-w", pcap, "icmp")
	if err := td.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)

	// host-lan (10.0.0.10) pings host-wan (203.0.113.2). Router SNATs the
	// source to 198.51.100.10; the reply routes back and is un-NATed.
	if out, err := exec.Command("ip", "netns", "exec", "natlan",
		"ping", "-c", "3", "-i", "0.2", "-W", "2", "203.0.113.2").CombinedOutput(); err != nil {
		t.Fatalf("SNAT ping through router failed: %v\n%s", err, out)
	}
	time.Sleep(300 * time.Millisecond)
	td.Process.Signal(os.Interrupt)
	td.Wait()
	dump, _ := exec.Command("tcpdump", "-n", "-r", pcap).CombinedOutput()
	// host-wan must see the echo request FROM the external (translated) addr,
	// never from the private 10.0.0.10
	if !strings.Contains(string(dump), "198.51.100.10 > 203.0.113.2: ICMP echo request") {
		t.Fatalf("SNAT source not translated on the wire:\n%s", dump)
	}
	if strings.Contains(string(dump), "10.0.0.10 >") {
		t.Fatalf("private source leaked past NAT:\n%s", dump)
	}

	// --- DNAT 1:1 inbound: host-wan reaches 198.51.100.10 → 10.0.0.10 ------
	if out, err := exec.Command("ip", "netns", "exec", "natwan",
		"ping", "-c", "3", "-i", "0.2", "-W", "2", "198.51.100.10").CombinedOutput(); err != nil {
		t.Fatalf("DNAT (1:1 inbound) ping failed: %v\n%s", err, out)
	}

	// --- DNAT port forward: host-wan → 203.0.113.1:8080 → 10.0.0.10:8000 ---
	// listener on host-lan port 8000; connect from host-wan to router:8080.
	srvCmd := exec.Command("ip", "netns", "exec", "natlan",
		"sh", "-c", "echo -n teraplane-nat-ok | timeout 8 nc -l -p 8000")
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("start listener: %v", err)
	}
	defer srvCmd.Process.Kill()
	time.Sleep(400 * time.Millisecond)
	// nc-traditional doesn't always self-terminate; the payload arriving
	// back through the forward is the proof (ignore nc's exit code).
	got, _ := exec.Command("ip", "netns", "exec", "natwan",
		"sh", "-c", "echo hi | timeout 5 nc -w 3 203.0.113.1 8080").CombinedOutput()
	if !strings.Contains(string(got), "teraplane-nat-ok") {
		t.Fatalf("port-forward: payload not returned, got %q", got)
	}

	// --- observability: rules have hits, counters moved --------------------
	ns, err := cl.NAT(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ns.Enabled || ns.SNAT == 0 || ns.DNAT == 0 {
		t.Fatalf("NAT counters: %+v", ns)
	}
	byName := map[string]api.NATRuleInfo{}
	for _, r := range ns.Rules {
		byName[r.Name] = r
	}
	if byName["host10"].Hits == 0 || byName["web"].Hits == 0 {
		t.Fatalf("per-rule hit counters missing: %+v", ns.Rules)
	}

	// --- live rule edit (NAT already enabled → no restart) -----------------
	if err := cl.ApplySet(ctx, "set nat static-nat host20 internal 10.0.0.20\n"+
		"set nat static-nat host20 external 198.51.100.20"); err != nil {
		t.Fatal(err)
	}
	diff, _ := cl.Diff(ctx)
	if strings.Contains(diff.Plan, "port restart") {
		t.Fatalf("adding a NAT rule should be live:\n%s", diff.Plan)
	}
	if _, err := cl.Commit(ctx, api.CommitRequest{Comment: "add host20"}); err != nil {
		t.Fatal(err)
	}
	if ns, _ := cl.NAT(ctx); len(ns.Rules) != 3 {
		t.Fatalf("live rule not applied: %+v", ns.Rules)
	}

	// SNAT still works after the live edit
	if out, err := exec.Command("ip", "netns", "exec", "natlan",
		"ping", "-c", "2", "-W", "2", "203.0.113.2").CombinedOutput(); err != nil {
		t.Fatalf("SNAT broken after live NAT edit: %v\n%s", err, out)
	}

	// --- the last rule removed, then the first one added: both live --------
	// nat44 is in every worker's graph and the commit takes it off the input
	// arc with the last rule and puts it back with the first, so neither
	// reopens a port. The runner the engine holds is the proof: a port
	// restart replaces it.
	before := eng.Runner()
	live := func(what, conf string) {
		t.Helper()
		if err := cl.SetCandidate(ctx, conf); err != nil {
			t.Fatal(err)
		}
		diff, _ := cl.Diff(ctx)
		if diff.Plan == "" || strings.Contains(diff.Plan, "port restart") {
			t.Fatalf("%s should be a live change:\n%s", what, diff.Plan)
		}
		if _, err := cl.Commit(ctx, api.CommitRequest{Comment: what}); err != nil {
			t.Fatal(err)
		}
		if eng.Runner() != before {
			t.Fatalf("%s: the commit restarted the ports", what)
		}
	}
	noNAT := `
interfaces {
    natlan { driver afpacket; address 10.0.0.1/24; }
    natwan { driver afpacket; address 203.0.113.1/30; }
}
routing { table main { } }
`
	live("removing the last NAT rule", noNAT)
	// plain routing forwards (no NAT now: host-lan → host-wan direct), and
	// the address the static rule translated to is no longer answered for.
	ip("-n", "natwan", "route", "add", "10.0.0.0/24", "via", "203.0.113.1")
	if err := pingOK(t, "natlan", "203.0.113.2", 15); err != nil {
		t.Fatalf("forwarding broken after NAT disabled: %v", err)
	}
	if ns, _ := cl.NAT(ctx); ns.Enabled {
		t.Fatal("NAT still enabled after disable")
	}
	if out, err := exec.Command("ip", "netns", "exec", "natwan",
		"ping", "-c", "2", "-W", "1", "198.51.100.10").CombinedOutput(); err == nil {
		t.Fatalf("the static rule's external address still reaches the inside host with no rule:\n%s", out)
	}

	live("adding the first NAT rule", natConf)
	ns, err = cl.NAT(ctx)
	if err != nil || !ns.Enabled {
		t.Fatalf("NAT not enabled by the first rule: %+v, %v", ns, err)
	}
	// DNAT 1:1 through the rule that was just added to a running router:
	// host-wan reaches the inside host by its external address.
	if err := pingOK(t, "natwan", "198.51.100.10", 15); err != nil {
		t.Fatalf("the first NAT rule, committed live, does not translate: %v", err)
	}
	ns, _ = cl.NAT(ctx)
	hits := uint64(0)
	for _, r := range ns.Rules {
		if r.Name == "host10" {
			hits = r.Hits
		}
	}
	if hits == 0 {
		t.Fatalf("the first NAT rule, committed live, has no hits: %+v", ns.Rules)
	}
	t.Log("NAT e2e: SNAT (src translated on wire), DNAT 1:1, port-forward, live edit, last rule off and first rule on live")
}

// TestE2ENATMasquerade (NAT-2): many inside hosts behind one external
// address via stateful PAT.
//
//	host-lan {10.0.0.10, 10.0.0.11} ─[mlan 10.0.0.1 inside] ROUTER [mwan 203.0.113.1/30 outside]─ host-wan (203.0.113.2)
//	nat: masquerade lan-out { from 10.0.0.0/24; to 203.0.113.1; }
//
// Two distinct inside sources open TCP connections to host-wan; on the wire
// both appear FROM the single external 203.0.113.1 with different source
// ports, and the return traffic is restored to each original inside host.
func TestE2ENATMasquerade(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	for _, ns := range []string{"mlan", "mwan"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ip("netns", "add", "mlan")
	ip("netns", "add", "mwan")
	defer exec.Command("ip", "netns", "del", "mlan").Run()
	defer exec.Command("ip", "netns", "del", "mwan").Run()
	ip("link", "add", "mlan", "type", "veth", "peer", "name", "hL", "netns", "mlan")
	ip("link", "add", "mwan", "type", "veth", "peer", "name", "hW", "netns", "mwan")
	defer exec.Command("ip", "link", "del", "mlan").Run()
	defer exec.Command("ip", "link", "del", "mwan").Run()
	ip("link", "set", "mlan", "up")
	ip("link", "set", "mwan", "up")
	ip("-n", "mlan", "link", "set", "hL", "up")
	ip("-n", "mwan", "link", "set", "hW", "up")
	ip("-n", "mlan", "addr", "add", "10.0.0.10/24", "dev", "hL")
	ip("-n", "mlan", "addr", "add", "10.0.0.11/24", "dev", "hL") // second inside host
	ip("-n", "mwan", "addr", "add", "203.0.113.2/30", "dev", "hW")
	ip("-n", "mlan", "route", "add", "default", "via", "10.0.0.1")
	ip("-n", "mwan", "route", "add", "default", "via", "203.0.113.1")
	for _, ns := range []string{"mlan", "mwan"} {
		exec.Command("ip", "netns", "exec", ns, "sysctl", "-qw",
			"net.ipv4.conf.all.rp_filter=0").Run()
	}
	// lab-only: veth checksum-offload emulation leaves L4 checksums partial.
	exec.Command("ethtool", "-K", "mlan", "tx", "off", "rx", "off").Run()
	exec.Command("ethtool", "-K", "mwan", "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", "mlan", "ethtool", "-K", "hL", "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", "mwan", "ethtool", "-K", "hW", "tx", "off", "rx", "off").Run()

	const masqConf = `
interfaces {
    mlan { driver afpacket; address 10.0.0.1/24; nat inside; }
    mwan { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat {
    masquerade lan-out { from 10.0.0.0/24; to 203.0.113.1; }
}
`
	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	os.WriteFile(confPath, []byte(masqConf), 0o644)
	cfg, err := config.Parse(confPath, masqConf)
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

	// capture on host-wan
	pcap := filepath.Join(dir, "masq.pcap")
	td := exec.Command("ip", "netns", "exec", "mwan",
		"tcpdump", "-i", "hW", "-n", "--immediate-mode", "-w", pcap, "tcp")
	if err := td.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)

	// two inside hosts each open a TCP connection to a listener on host-wan.
	// The payload arriving back through the round trip is the proof (nc's
	// exit code is unreliable); TCP SYN retransmit covers first-packet ARP.
	dial := func(srcAddr string, port int) string {
		t.Helper()
		lis := exec.Command("ip", "netns", "exec", "mwan",
			"sh", "-c", "echo -n masq-ok | timeout 8 nc -l -p "+itoa(port))
		if err := lis.Start(); err != nil {
			t.Fatalf("listener: %v", err)
		}
		defer lis.Process.Kill()
		time.Sleep(300 * time.Millisecond)
		out, _ := exec.Command("ip", "netns", "exec", "mlan",
			"sh", "-c", "echo hi | timeout 6 nc -s "+srcAddr+" -w 4 203.0.113.2 "+itoa(port)).CombinedOutput()
		return string(out)
	}
	if got := dial("10.0.0.10", 9000); !strings.Contains(got, "masq-ok") {
		t.Fatalf("masquerade round trip for 10.0.0.10 failed, got %q", got)
	}
	if got := dial("10.0.0.11", 9001); !strings.Contains(got, "masq-ok") {
		t.Fatalf("masquerade round trip for 10.0.0.11 failed, got %q", got)
	}

	time.Sleep(300 * time.Millisecond)
	td.Process.Signal(os.Interrupt)
	td.Wait()
	dump, _ := exec.Command("tcpdump", "-n", "-r", pcap).CombinedOutput()
	// every inside-origin packet must appear FROM the single external addr;
	// neither private source may leak onto the wire.
	if !strings.Contains(string(dump), "203.0.113.1.") {
		t.Fatalf("masqueraded source not seen on the wire:\n%s", dump)
	}
	if strings.Contains(string(dump), "10.0.0.10.") || strings.Contains(string(dump), "10.0.0.11.") {
		t.Fatalf("private source leaked past masquerade:\n%s", dump)
	}

	// --- session visibility + counters -------------------------------------
	ns, err := cl.NAT(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ns.Enabled || ns.SessCreated < 2 {
		t.Fatalf("expected >=2 PAT sessions created: %+v", ns)
	}
	list, err := cl.NATSessions(ctx, "")
	sess := list.Sessions
	if err != nil {
		t.Fatal(err)
	}
	insides := map[string]bool{}
	for _, s := range sess {
		if !strings.HasPrefix(s.External, "203.0.113.1:") {
			t.Fatalf("session external not the masquerade addr: %+v", s)
		}
		if i := strings.IndexByte(s.Inside, ':'); i > 0 {
			insides[s.Inside[:i]] = true
		}
	}
	if !insides["10.0.0.10"] || !insides["10.0.0.11"] {
		t.Fatalf("both inside hosts should have sessions behind one external: %+v", sess)
	}
	var masq api.NATRuleInfo
	for _, r := range ns.Rules {
		if r.Name == "lan-out" {
			masq = r
		}
	}
	if masq.Kind != "masquerade" || masq.Hits == 0 {
		t.Fatalf("masquerade rule counters missing: %+v", ns.Rules)
	}
	t.Logf("masquerade e2e: 2 inside hosts behind 203.0.113.1, %d sessions, rule hits=%d",
		len(sess), masq.Hits)
}

func itoa(n int) string {
	return strconv.Itoa(n)
}
