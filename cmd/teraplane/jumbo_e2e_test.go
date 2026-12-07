package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	teraplane "github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/server"
)

// The jumbo path end to end, per NIC driver the local box can stand up: two
// namespaces through teraplane at mtu 9000 on both ports, an 8972-byte DF ping
// each way in v4 and v6 (one IP packet of 9000 bytes: nothing is
// fragmented, so it either crosses whole or not at all), and the port
// counters saying no frame was dropped as oversize on the way in or out.
//
// afpacket: TPACKET_V3 delivers a 9014-byte frame across several 4096-byte
// descriptors, linearized into one jumbo-tier buffer. afxdp: the socket is
// multi-buffer (mtu 9000 > one 4096 chunk), the kernel chains three
// descriptors per packet, gathered on RX and scattered on TX; queues 2 goes
// through the multi-queue open (OpenMulti), and it is the one path that
// would otherwise have run in-place -- which a chain cannot.
func TestE2EJumbo(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (veth + netns)")
	}
	for _, tc := range []struct {
		name   string
		driver string // the interface block's driver line
		queues int
	}{
		{"afpacket", "driver afpacket", 1},
		{"afxdp-generic", "driver afxdp; generic", 1},
		{"afxdp-generic-mq", "driver afxdp; generic; queues 2", 2},
	} {
		t.Run(tc.name, func(t *testing.T) { jumboThroughTeraplane(t, tc.driver, tc.queues) })
	}
}

func jumboThroughTeraplane(t *testing.T, driver string, queues int) {
	defer robustness.LockE2E()()
	ipcmd := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	sysctl := func(ns, key string) { exec.Command("ip", "netns", "exec", ns, "sysctl", "-qw", key).Run() }

	for _, ns := range []string{"jbns1", "jbns2"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ipcmd("netns", "add", "jbns1")
	ipcmd("netns", "add", "jbns2")
	defer exec.Command("ip", "netns", "del", "jbns1").Run()
	defer exec.Command("ip", "netns", "del", "jbns2").Run()
	q := []string{}
	if queues > 1 {
		q = []string{"numrxqueues", "2", "numtxqueues", "2"}
	}
	// The queue count goes on BOTH ends: after the name it sizes teraplane's
	// side, after the peer clause the host's.
	veth := func(dev, peer, ns string) {
		args := append([]string{"link", "add", dev}, q...)
		args = append(args, "type", "veth", "peer", "name", peer, "netns", ns)
		ipcmd(append(args, q...)...)
	}
	veth("gvJ1", "hA", "jbns1")
	veth("gvJ2", "hB", "jbns2")
	defer exec.Command("ip", "link", "del", "gvJ1").Run()
	defer exec.Command("ip", "link", "del", "gvJ2").Run()
	// The kernel side of teraplane's ports: no addresses, no v6 autoconf chatter.
	for _, d := range []string{"gvJ1", "gvJ2"} {
		exec.Command("sysctl", "-qw", "net.ipv6.conf."+d+".disable_ipv6=1").Run()
		ipcmd("link", "set", d, "mtu", "9000", "up")
	}
	hosts := []struct{ ns, dev, v4, v6, gw4, gw6 string }{
		{"jbns1", "hA", "10.31.1.2/24", "fd00:31:1::2/64", "10.31.1.1", "fd00:31:1::1"},
		{"jbns2", "hB", "10.31.2.2/24", "fd00:31:2::2/64", "10.31.2.1", "fd00:31:2::1"},
	}
	for _, h := range hosts {
		sysctl(h.ns, "net.ipv6.conf."+h.dev+".accept_dad=0")
		sysctl(h.ns, "net.ipv6.conf."+h.dev+".dad_transmits=0")
		sysctl(h.ns, "net.ipv6.conf."+h.dev+".accept_ra=0")
		ipcmd("-n", h.ns, "link", "set", h.dev, "mtu", "9000", "up")
		ipcmd("-n", h.ns, "link", "set", "lo", "up")
		ipcmd("-n", h.ns, "addr", "add", h.v4, "dev", h.dev)
		ipcmd("-n", h.ns, "addr", "add", h.v6, "dev", h.dev)
		ipcmd("-n", h.ns, "route", "add", "default", "via", h.gw4)
		ipcmd("-6", "-n", h.ns, "route", "add", "default", "via", h.gw6)
		sysctl(h.ns, "net.ipv4.conf.all.rp_filter=0")
	}

	conf := "interfaces {\n" +
		"    gvJ1 { " + driver + "; mtu 9000; address 10.31.1.1/24; address fd00:31:1::1/64; }\n" +
		"    gvJ2 { " + driver + "; mtu 9000; address 10.31.2.1/24; address fd00:31:2::1/64; }\n" +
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

	// Resolve ARP/ND and prove plain forwarding with a small packet first.
	if err := pingThrough(t, "jbns1", "10.31.2.2", false, 25); err != nil {
		t.Fatalf("baseline v4 forwarding failed: %v", err)
	}
	if err := pingThrough(t, "jbns1", "fd00:31:2::2", true, 25); err != nil {
		t.Fatalf("baseline v6 forwarding failed: %v", err)
	}
	// 8972 + 8 ICMP + 20 IP = 9000-byte v4 packet; 8952 for v6 (40-byte header).
	for _, c := range []struct {
		ns, dst string
		v6      bool
		size    int
	}{
		{"jbns1", "10.31.2.2", false, 8972},
		{"jbns2", "10.31.1.2", false, 8972},
		{"jbns1", "fd00:31:2::2", true, 8952},
		{"jbns2", "fd00:31:1::2", true, 8952},
	} {
		var out string
		var ok bool
		for i := 0; i < 3 && !ok; i++ {
			out, ok = runPing(t, c.ns, c.v6, c.size, true, c.dst)
		}
		if !ok {
			t.Fatalf("%s: %d-byte DF ping to %s did not cross:\n%s", driver, c.size, c.dst, out)
		}
	}
	// Over the port's mtu by one: refused with the too-big ICMP, never
	// forwarded (the ports are 9000 both sides, so the ingress veth is what
	// would have to fragment, and DF says no).
	if out, ok := runPing(t, "jbns1", false, 8973, true, "10.31.2.2"); ok {
		t.Fatalf("a 9001-byte DF packet crossed a 9000-byte path:\n%s", out)
	}

	cl := teraplane.New(apiSock)
	ifs, err := cl.Interfaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gvJ1", "gvJ2"} {
		i := ifByName(ifs, name)
		if i == nil {
			t.Fatalf("%s missing from show interfaces", name)
		}
		if i.RxOversize != 0 || i.TxOversize != 0 || i.TxDrops != 0 {
			t.Fatalf("%s: rx-oversize %d tx-oversize %d tx-drops %d after jumbo pings; every frame must cross whole",
				name, i.RxOversize, i.TxOversize, i.TxDrops)
		}
		if i.RxPackets == 0 || i.TxPackets == 0 {
			t.Fatalf("%s: rx %d tx %d; the pings did not go through this port", name, i.RxPackets, i.TxPackets)
		}
	}
}
