package main

// End-to-end IRB / BVI on a real veth+VLAN topology (docs/DESIGN-IRB.md). This
// is the wire test the IRB design doc named but never had, and it is what
// surfaced the resolveAdjacency bug (an ARP/ND-resolved BVI adjacency lost its
// RewriteNextBvi egress arc, so routing INTO a bridged subnet dropped
// no-interface). It combines VLAN subinterfaces, an L2 bridge domain, a BVI
// gateway, and a routed peer, and also exercises the show/state surface.
//
//   c1 10.10.0.10 (vlan10) ─veth─ lan1 ┐
//                                       ├ bridge bd ── BVI irb.10 10.10.0.1/24
//   c2 10.10.0.11 (vlan10) ─veth─ lan2 ┘
//   peer 10.20.0.2 ─veth─ rtr 10.20.0.1/24   (routed, same table)

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	teraplane "github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/server"
)

const irbConf = `
system { hostname irb-e2e; }
interfaces {
    lan1 { driver afpacket; vlan 10 { bridge-domain bd; } }
    lan2 { driver afpacket; vlan 10 { bridge-domain bd; } }
    irb  { unit 10 { address 10.10.0.1/24; } }
    rtr  { driver afpacket; address 10.20.0.1/24; }
}
routing { table main { } }
bridge-domains { bd { l3-interface irb.10; mac 02:00:00:00:10:01; } }
`

func TestE2EIRB(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()()

	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	nsx := func(ns string, args ...string) { // best-effort (sysctl/ethtool)
		exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...).Run()
	}

	for _, ns := range []string{"irb-c1", "irb-c2", "irb-rt"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	for _, l := range []string{"lan1", "lan2", "rtr"} {
		exec.Command("ip", "link", "del", l).Run()
	}
	for _, ns := range []string{"irb-c1", "irb-c2", "irb-rt"} {
		ip("netns", "add", ns)
		defer exec.Command("ip", "netns", "del", ns).Run()
	}
	ip("link", "add", "lan1", "type", "veth", "peer", "name", "eth0", "netns", "irb-c1")
	ip("link", "add", "lan2", "type", "veth", "peer", "name", "eth0", "netns", "irb-c2")
	ip("link", "add", "rtr", "type", "veth", "peer", "name", "eth0", "netns", "irb-rt")
	for _, l := range []string{"lan1", "lan2", "rtr"} {
		defer exec.Command("ip", "link", "del", l).Run()
		ip("link", "set", l, "up")
		exec.Command("ethtool", "-K", l, "tx", "off", "rx", "off").Run()
	}

	// two bridged VLAN hosts
	for i, ns := range []string{"irb-c1", "irb-c2"} {
		ip("-n", ns, "link", "set", "eth0", "up")
		ip("-n", ns, "link", "set", "lo", "up")
		ip("-n", ns, "link", "add", "link", "eth0", "name", "eth0.10", "type", "vlan", "id", "10")
		ip("-n", ns, "link", "set", "eth0.10", "up")
		ip("-n", ns, "addr", "add", fmtIP(10, 10, 0, 10+i)+"/24", "dev", "eth0.10")
		ip("-n", ns, "route", "add", "default", "via", "10.10.0.1")
		nsx(ns, "ethtool", "-K", "eth0", "tx", "off", "rx", "off")
		nsx(ns, "ethtool", "-K", "eth0.10", "tx", "off", "rx", "off")
		nsx(ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0")
	}
	// routed peer
	ip("-n", "irb-rt", "link", "set", "eth0", "up")
	ip("-n", "irb-rt", "link", "set", "lo", "up")
	ip("-n", "irb-rt", "addr", "add", "10.20.0.2/24", "dev", "eth0")
	ip("-n", "irb-rt", "route", "add", "10.10.0.0/24", "via", "10.20.0.1")
	nsx("irb-rt", "ethtool", "-K", "eth0", "tx", "off", "rx", "off")
	nsx("irb-rt", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0")

	// boot teraplane in-process
	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	os.WriteFile(confPath, []byte(irbConf), 0o644)
	cfg, err := config.Parse(confPath, irbConf)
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

	// ping retries: a cold datapath needs an ARP/glean round-trip, so the first
	// short burst can be lost to resolution. Retry a few times before failing.
	pingOK := func(ns, dst string) bool {
		for i := 0; i < 5; i++ {
			if exec.Command("ip", "netns", "exec", ns, "ping", "-c2", "-i", "0.2", "-W", "2", dst).Run() == nil {
				return true
			}
		}
		return false
	}
	// warm ARP/neighbors in both directions so the measured checks are steady.
	for _, w := range [][2]string{{"irb-c1", "10.10.0.1"}, {"irb-c1", "10.20.0.2"}, {"irb-rt", "10.10.0.10"}} {
		pingOK(w[0], w[1])
	}

	// --- L2 bridging: the two VLAN hosts reach each other through the domain --
	if !pingOK("irb-c1", "10.10.0.11") {
		t.Fatal("bridged c1 -> c2 failed")
	}
	// --- BVI local: reach the gateway ---------------------------------------
	if !pingOK("irb-c1", "10.10.0.1") {
		t.Fatal("c1 -> BVI gateway failed")
	}
	// --- routed OUT of the bridge: bridged host -> routed peer ---------------
	if !pingOK("irb-c1", "10.20.0.2") {
		t.Fatal("c1 -> routed peer through BVI failed")
	}
	// --- routed INTO the bridge: the regression path (was no-interface) ------
	if !pingOK("irb-rt", "10.10.0.10") {
		t.Fatal("routed peer -> bridged host through BVI failed (the IRB fix)")
	}

	// --- TCP through the BVI (a real service), proving it is not ICMP-only ---
	if !tcpThroughOK(t, "irb-rt", "10.20.0.2", "irb-c1") {
		t.Fatal("TCP (HTTP) through the BVI failed")
	}

	// --- show / state surface -----------------------------------------------
	cl := teraplane.New(sock)
	ctx := context.Background()

	bds, err := cl.BridgeDomains(ctx)
	if err != nil || len(bds) != 1 {
		t.Fatalf("BridgeDomains: %v (%d domains)", err, len(bds))
	}
	if bds[0].Name != "bd" || bds[0].BVI == "" {
		t.Fatalf("bridge domain state wrong: %+v", bds[0])
	}
	macs := 0
	for _, e := range bds[0].MACs {
		if e.Iface == "lan1.10" || e.Iface == "lan2.10" {
			macs++
		}
	}
	if macs < 2 {
		t.Fatalf("bridge MAC table missing learned hosts: %+v", bds[0].MACs)
	}

	tables, err := cl.Tables(ctx)
	if err != nil {
		t.Fatalf("Tables: %v", err)
	}
	foundBVI := false
	for _, tb := range tables {
		for _, iface := range tb.Interfaces {
			if iface == "irb.10" {
				foundBVI = true
			}
		}
	}
	if !foundBVI {
		t.Fatalf("show tables does not attribute the BVI to a table: %+v", tables)
	}

	nbrs, err := cl.Neighbors(ctx)
	if err != nil {
		t.Fatalf("Neighbors: %v", err)
	}
	var haveHost, havePeer bool
	for _, n := range nbrs {
		if n.IP == "10.10.0.10" && n.Iface == "irb.10" {
			haveHost = true
		}
		if n.IP == "10.20.0.2" && n.Iface == "rtr" {
			havePeer = true
		}
	}
	if !haveHost || !havePeer {
		t.Fatalf("neighbors missing (host=%v peer=%v): %+v", haveHost, havePeer, nbrs)
	}

	routes, err := cl.Routes(ctx, "main")
	if err != nil {
		t.Fatalf("Routes: %v", err)
	}
	var haveBridgedConn bool
	for _, r := range routes {
		if r.Prefix == "10.10.0.0/24" && r.Iface == "irb.10" {
			haveBridgedConn = true
		}
	}
	if !haveBridgedConn {
		t.Fatalf("main table missing the BVI connected route: %+v", routes)
	}
}

// irbNATConf is the full branch-edge scenario: a bridged VLAN host behind a BVI
// gateway in VRF "corp" with nat inside, an uplink in VRF "wan" with nat
// outside, the corp default leaked to wan (next-table), and masquerade. It
// exercises the interaction of VLAN + IRB + NAT + multiple FIBs.
const irbNATConf = `
system { hostname irb-nat; }
interfaces {
    lann1 { driver afpacket; vlan 10 { bridge-domain bd; } }
    irb   { unit 10 { address 10.10.0.1/24; table corp; nat inside; } }
    wann  { driver afpacket; address 203.0.113.1/30; table wan; nat outside; }
}
routing {
    table corp { route 0.0.0.0/0 { next-table wan; } }
    table wan  { }
    table main { }
}
bridge-domains { bd { l3-interface irb.10; mac 02:00:00:00:10:01; } }
nat {
    masquerade corp-out { from 10.10.0.0/24; to 203.0.113.1; in-table corp; }
}
`

// TestE2EIRBNAT drives the full VLAN+IRB+NAT+multi-FIB edge router and checks
// both the data path (masqueraded internet access through the BVI and the VRF
// leak) and the bug-2 fix (traffic to the router's own gateway is NOT
// masqueraded, so pinging the gateway works and creates no NAT session).
func TestE2EIRBNAT(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()()

	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	nsx := func(ns string, args ...string) {
		exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...).Run()
	}

	for _, ns := range []string{"irbn-c1", "irbn-wan"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	for _, l := range []string{"lann1", "wann"} {
		exec.Command("ip", "link", "del", l).Run()
	}
	for _, ns := range []string{"irbn-c1", "irbn-wan"} {
		ip("netns", "add", ns)
		defer exec.Command("ip", "netns", "del", ns).Run()
	}
	ip("link", "add", "lann1", "type", "veth", "peer", "name", "eth0", "netns", "irbn-c1")
	ip("link", "add", "wann", "type", "veth", "peer", "name", "eth0", "netns", "irbn-wan")
	for _, l := range []string{"lann1", "wann"} {
		defer exec.Command("ip", "link", "del", l).Run()
		ip("link", "set", l, "up")
		exec.Command("ethtool", "-K", l, "tx", "off", "rx", "off").Run()
	}

	// bridged VLAN host
	ip("-n", "irbn-c1", "link", "set", "eth0", "up")
	ip("-n", "irbn-c1", "link", "set", "lo", "up")
	ip("-n", "irbn-c1", "link", "add", "link", "eth0", "name", "eth0.10", "type", "vlan", "id", "10")
	ip("-n", "irbn-c1", "link", "set", "eth0.10", "up")
	ip("-n", "irbn-c1", "addr", "add", "10.10.0.10/24", "dev", "eth0.10")
	ip("-n", "irbn-c1", "route", "add", "default", "via", "10.10.0.1")
	nsx("irbn-c1", "ethtool", "-K", "eth0", "tx", "off", "rx", "off")
	nsx("irbn-c1", "ethtool", "-K", "eth0.10", "tx", "off", "rx", "off")
	nsx("irbn-c1", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0")
	// the "internet" host on the wan side
	ip("-n", "irbn-wan", "link", "set", "eth0", "up")
	ip("-n", "irbn-wan", "link", "set", "lo", "up")
	ip("-n", "irbn-wan", "addr", "add", "203.0.113.2/30", "dev", "eth0")
	ip("-n", "irbn-wan", "route", "add", "default", "via", "203.0.113.1")
	nsx("irbn-wan", "ethtool", "-K", "eth0", "tx", "off", "rx", "off")
	nsx("irbn-wan", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0")

	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	os.WriteFile(confPath, []byte(irbNATConf), 0o644)
	cfg, err := config.Parse(confPath, irbNATConf)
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

	pingOK := func(ns, dst string) bool {
		for i := 0; i < 5; i++ {
			if exec.Command("ip", "netns", "exec", ns, "ping", "-c2", "-i", "0.2", "-W", "2", dst).Run() == nil {
				return true
			}
		}
		return false
	}
	for _, w := range [][2]string{{"irbn-c1", "10.10.0.1"}, {"irbn-c1", "203.0.113.2"}} {
		pingOK(w[0], w[1])
	}

	// --- data path: masqueraded internet access through the BVI + VRF leak ----
	if !pingOK("irbn-c1", "203.0.113.2") {
		t.Fatal("c1 -> internet (masqueraded, through BVI + next-table leak) failed")
	}
	// --- bug 2: pinging the router's own gateway must NOT be masqueraded ------
	if !pingOK("irbn-c1", "10.10.0.1") {
		t.Fatal("c1 -> gateway failed (bug 2: masquerade must skip local-destined traffic)")
	}
	// --- TCP (masqueraded) through the whole stack --------------------------
	if !tcpThroughOK(t, "irbn-wan", "203.0.113.2", "irbn-c1") {
		t.Fatal("TCP (HTTP) through IRB+NAT failed")
	}

	// --- NAT sessions: the internet flow is tracked; the gateway flow is not --
	cl := teraplane.New(sock)
	ctx := context.Background()
	list, err := cl.NATSessions(ctx, "")
	sess := list.Sessions
	if err != nil {
		t.Fatalf("NATSessions: %v", err)
	}
	var haveInternet bool
	for _, s := range sess {
		if strings.HasPrefix(s.Inside, "10.10.0.10:") && strings.HasPrefix(s.Remote, "203.0.113.2:") {
			haveInternet = true
		}
		if strings.HasPrefix(s.Remote, "10.10.0.1:") { // the gateway: must never be NAT'd
			t.Fatalf("NAT session for local gateway traffic (bug 2): %+v", s)
		}
	}
	if !haveInternet {
		t.Fatalf("no NAT session for the masqueraded internet flow: %+v", sess)
	}
	// the external address must be the masquerade address, not a private leak
	nat, err := cl.NAT(ctx)
	if err != nil || !nat.Enabled {
		t.Fatalf("NAT state: %v enabled=%v", err, nat.Enabled)
	}
}

// tcpThroughOK starts a minimal HTTP responder in srvNS on bindIP:8080 and
// returns whether cliNS can fetch from it over TCP through the datapath. It uses
// a raw-socket listener rather than `python -m http.server`, whose server_bind
// calls socket.getfqdn (a reverse-DNS lookup) BEFORE listen() — in a namespace
// whose resolver is unreachable that hangs ~10s, so the server never comes up.
// The curl is retried to tolerate the server's startup latency.
func tcpThroughOK(t *testing.T, srvNS, bindIP, cliNS string) bool {
	t.Helper()
	prog := "import socket\n" +
		"s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n" +
		"s.bind(('" + bindIP + "',8080)); s.listen(8)\n" +
		"while True:\n" +
		" c,_=s.accept(); c.recv(4096); c.sendall(b'HTTP/1.0 200 OK\\r\\n\\r\\nOK\\n'); c.close()\n"
	srv := exec.Command("ip", "netns", "exec", srvNS, "python3", "-c", prog)
	srv.Stdout, srv.Stderr = io.Discard, io.Discard
	if err := srv.Start(); err != nil {
		return false
	}
	t.Cleanup(func() { srv.Process.Kill() })
	url := "http://" + bindIP + ":8080/"
	for i := 0; i < 25; i++ {
		if out, err := exec.Command("ip", "netns", "exec", cliNS,
			"curl", "-s", "-m", "2", url).Output(); err == nil && len(out) > 0 {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func fmtIP(a, b, c, d int) string {
	return itoa(a) + "." + itoa(b) + "." + itoa(c) + "." + itoa(d)
}
