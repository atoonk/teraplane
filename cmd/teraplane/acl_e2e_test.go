package main

// End-to-end ACLs (docs/DESIGN-ACL.md): stateless IPv4 filters attached to
// interfaces, driven through the full teraplane stack on a real veth topology.
//
//   host-lan (10.0.0.10) ─[aclan 10.0.0.1] ROUTER [acwan 203.0.113.1/30]─ host-wan (203.0.113.2)
//
// No NAT here (TestE2EACLNATOrder covers the ACL/NAT ordering). Exercises
// ingress + egress filtering, per-term counters, a live rule edit, and the
// first filter attached and the last removed, all by config commit and none
// of it a port restart.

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

	"github.com/atoonk/teraplane/api"
	teraplane "github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/server"
)

func TestE2EACL(t *testing.T) {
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
	for _, ns := range []string{"aclan", "acwan"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ip("netns", "add", "aclan")
	ip("netns", "add", "acwan")
	defer exec.Command("ip", "netns", "del", "aclan").Run()
	defer exec.Command("ip", "netns", "del", "acwan").Run()
	ip("link", "add", "aclan", "type", "veth", "peer", "name", "hL", "netns", "aclan")
	ip("link", "add", "acwan", "type", "veth", "peer", "name", "hW", "netns", "acwan")
	defer exec.Command("ip", "link", "del", "aclan").Run()
	defer exec.Command("ip", "link", "del", "acwan").Run()
	ip("link", "set", "aclan", "up")
	ip("link", "set", "acwan", "up")
	ip("-n", "aclan", "link", "set", "hL", "up")
	ip("-n", "acwan", "link", "set", "hW", "up")
	ip("-n", "aclan", "addr", "add", "10.0.0.10/24", "dev", "hL")
	ip("-n", "acwan", "addr", "add", "203.0.113.2/30", "dev", "hW")
	ip("-n", "aclan", "route", "add", "default", "via", "10.0.0.1")
	ip("-n", "acwan", "route", "add", "default", "via", "203.0.113.1")
	ip("-n", "acwan", "route", "add", "10.0.0.0/24", "via", "203.0.113.1")
	for _, ns := range []string{"aclan", "acwan"} {
		exec.Command("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0").Run()
	}
	exec.Command("ethtool", "-K", "aclan", "tx", "off", "rx", "off").Run()
	exec.Command("ethtool", "-K", "acwan", "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", "aclan", "ethtool", "-K", "hL", "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", "acwan", "ethtool", "-K", "hW", "tx", "off", "rx", "off").Run()

	const baseConf = `
interfaces {
    aclan { driver afpacket; address 10.0.0.1/24; }
    acwan { driver afpacket; address 203.0.113.1/30; }
}
routing { table main { } }
`
	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	os.WriteFile(confPath, []byte(baseConf), 0o644)
	cfg, err := config.Parse(confPath, baseConf)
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

	// --- baseline: forwarding works both ways -----------------------------
	if err := pingOK(t, "aclan", "203.0.113.2", 15); err != nil {
		t.Fatalf("baseline forwarding broken: %v", err)
	}

	// --- ingress ACL on aclan denies ICMP (default permit) ----------------
	ingressConf := `
interfaces {
    aclan { driver afpacket; address 10.0.0.1/24; ingress-acl [ lan-in ]; }
    acwan { driver afpacket; address 203.0.113.1/30; }
}
routing { table main { } }
acl {
    filter lan-in {
        default-action permit;
        term block-icmp { protocol icmp; count icmp-seen; action deny; }
    }
}
`
	if err := cl.SetCandidate(ctx, ingressConf); err != nil {
		t.Fatal(err)
	}
	diff, _ := cl.Diff(ctx)
	// The first filter is switched onto the path of the running workers.
	if strings.Contains(diff.Plan, "port restart") {
		t.Fatalf("the first ingress ACL is planned as a port restart:\n%s", diff.Plan)
	}
	if _, err := cl.Commit(ctx, api.CommitRequest{Comment: "add ingress acl"}); err != nil {
		t.Fatal(err)
	}
	// ICMP now blocked at ingress
	if err := pingBlocked(t, "aclan", "203.0.113.2"); err != nil {
		t.Fatalf("ingress ACL should block ICMP: %v", err)
	}
	// but TCP still forwards (only ICMP is denied; default is permit)
	if !tcpEcho(t, "acwan", "aclan", "203.0.113.2", 9000) {
		t.Fatal("TCP forwarding should still work with ICMP-only deny")
	}
	// per-term counter moved
	if as, _ := cl.ACL(ctx); !aclTermHit(as, "lan-in", "block-icmp") {
		t.Fatalf("block-icmp term should have hits: %+v", mustACL(t, cl, ctx))
	}
	// So did the counter the term names. `count <name>` was accepted and
	// counted, and no command or API call showed the result.
	if as := mustACL(t, cl, ctx); len(as.Counters) != 1 || as.Counters[0].Name != "icmp-seen" ||
		as.Counters[0].Packets == 0 || as.Counters[0].Bytes == 0 {
		t.Fatalf("the named counter icmp-seen is not in the ACL state with its packets and bytes: %+v", as.Counters)
	}

	// --- live edit: flip the term to permit → ping works, NO restart ------
	if err := cl.ApplySet(ctx, "set acl filter lan-in term block-icmp action permit"); err != nil {
		t.Fatal(err)
	}
	diff, _ = cl.Diff(ctx)
	if strings.Contains(diff.Plan, "port restart") {
		t.Fatalf("editing an ACL term while active should be live:\n%s", diff.Plan)
	}
	if _, err := cl.Commit(ctx, api.CommitRequest{Comment: "permit icmp"}); err != nil {
		t.Fatal(err)
	}
	if err := pingOK(t, "aclan", "203.0.113.2", 10); err != nil {
		t.Fatalf("ICMP should pass after live permit: %v", err)
	}

	// --- egress ACL on acwan denies ICMP → ping blocked on the way out ----
	egressConf := `
interfaces {
    aclan { driver afpacket; address 10.0.0.1/24; }
    acwan { driver afpacket; address 203.0.113.1/30; egress-acl [ wan-out ]; }
}
routing { table main { } }
acl {
    filter wan-out {
        default-action permit;
        term no-icmp-out { protocol icmp; action deny; }
    }
}
`
	if err := cl.SetCandidate(ctx, egressConf); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Commit(ctx, api.CommitRequest{Comment: "egress acl"}); err != nil {
		t.Fatal(err)
	}
	if err := pingBlocked(t, "aclan", "203.0.113.2"); err != nil {
		t.Fatalf("egress ACL should block ICMP leaving acwan: %v", err)
	}

	// --- the last ACL removed, live as well: forwarding restored ----------
	if err := cl.SetCandidate(ctx, baseConf); err != nil {
		t.Fatal(err)
	}
	diff, _ = cl.Diff(ctx)
	if strings.Contains(diff.Plan, "port restart") {
		t.Fatalf("removing the last ACL is planned as a port restart:\n%s", diff.Plan)
	}
	if _, err := cl.Commit(ctx, api.CommitRequest{Comment: "remove acl"}); err != nil {
		t.Fatal(err)
	}
	if err := pingOK(t, "aclan", "203.0.113.2", 15); err != nil {
		t.Fatalf("forwarding broken after ACL removed: %v", err)
	}
	if as, _ := cl.ACL(ctx); as.Enabled {
		t.Fatal("ACL still enabled after removal")
	}
	t.Log("ACL e2e: ingress deny, TCP still forwards, live edit, egress deny, removal ok, none of it a port restart")
}

// pingBlocked returns nil if a ping FAILS (100% loss), an error if it
// unexpectedly succeeds. Retries to be sure it is a real block, not a
// transient ARP miss.
func pingBlocked(t *testing.T, ns, dst string) error {
	t.Helper()
	for i := 0; i < 3; i++ {
		out, err := exec.Command("ip", "netns", "exec", ns,
			"ping", "-c", "2", "-W", "1", dst).CombinedOutput()
		if err != nil { // non-zero exit = all packets lost
			return nil
		}
		if strings.Contains(string(out), "100% packet loss") {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return &blockedErr{dst}
}

type blockedErr struct{ dst string }

func (e *blockedErr) Error() string { return "ping to " + e.dst + " unexpectedly succeeded" }

// tcpEcho starts a one-shot listener on srvNS:port that echoes a payload and
// connects from cliNS; returns true if the payload made it back through the
// router (ignoring nc's flaky exit code, per the NAT e2e).
func tcpEcho(t *testing.T, srvNS, cliNS, dst string, port int) bool {
	t.Helper()
	lis := exec.Command("ip", "netns", "exec", srvNS,
		"sh", "-c", "echo -n acl-ok | timeout 8 nc -l -p "+itoa(port))
	if err := lis.Start(); err != nil {
		t.Fatalf("listener: %v", err)
	}
	defer lis.Process.Kill()
	time.Sleep(400 * time.Millisecond)
	out, _ := exec.Command("ip", "netns", "exec", cliNS,
		"sh", "-c", "echo hi | timeout 6 nc -w 4 "+dst+" "+itoa(port)).CombinedOutput()
	return strings.Contains(string(out), "acl-ok")
}

func aclTermHit(as api.ACLState, filter, term string) bool {
	for _, f := range as.Filters {
		if f.Name != filter {
			continue
		}
		for _, tm := range f.Terms {
			if tm.Name == term && tm.Hits > 0 {
				return true
			}
		}
	}
	return false
}

func mustACL(t *testing.T, cl *teraplane.Client, ctx context.Context) api.ACLState {
	as, err := cl.ACL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return as
}

// TestE2EACLNATOrder proves the pipeline order ingress-ACL → NAT → route →
// egress-ACL: an ingress filter matches the PRE-NAT (private) source, an
// egress filter matches the POST-NAT (translated) source.
//
//	host-lan (10.0.0.10) ─[mlan 10.0.0.1 inside] ROUTER [mwan 203.0.113.1/30 outside]─ host-wan (203.0.113.2)
//	nat: masquerade lan-out { from 10.0.0.0/24; to 203.0.113.1; }
func TestE2EACLNATOrder(t *testing.T) {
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
	for _, ns := range []string{"nolan", "nowan"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ip("netns", "add", "nolan")
	ip("netns", "add", "nowan")
	defer exec.Command("ip", "netns", "del", "nolan").Run()
	defer exec.Command("ip", "netns", "del", "nowan").Run()
	ip("link", "add", "nolan", "type", "veth", "peer", "name", "hL", "netns", "nolan")
	ip("link", "add", "nowan", "type", "veth", "peer", "name", "hW", "netns", "nowan")
	defer exec.Command("ip", "link", "del", "nolan").Run()
	defer exec.Command("ip", "link", "del", "nowan").Run()
	ip("link", "set", "nolan", "up")
	ip("link", "set", "nowan", "up")
	ip("-n", "nolan", "link", "set", "hL", "up")
	ip("-n", "nowan", "link", "set", "hW", "up")
	ip("-n", "nolan", "addr", "add", "10.0.0.10/24", "dev", "hL")
	ip("-n", "nowan", "addr", "add", "203.0.113.2/30", "dev", "hW")
	ip("-n", "nolan", "route", "add", "default", "via", "10.0.0.1")
	ip("-n", "nowan", "route", "add", "default", "via", "203.0.113.1")
	for _, ns := range []string{"nolan", "nowan"} {
		exec.Command("ip", "netns", "exec", ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0").Run()
	}
	exec.Command("ethtool", "-K", "nolan", "tx", "off", "rx", "off").Run()
	exec.Command("ethtool", "-K", "nowan", "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", "nolan", "ethtool", "-K", "hL", "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", "nowan", "ethtool", "-K", "hW", "tx", "off", "rx", "off").Run()

	iface := func(aclSection string) string {
		return `
interfaces {
    nolan { driver afpacket; address 10.0.0.1/24; nat inside;` + inACL(aclSection) + ` }
    nowan { driver afpacket; address 203.0.113.1/30; nat outside;` + egACL(aclSection) + ` }
}
routing { table main { } }
nat { masquerade lan-out { from 10.0.0.0/24; to 203.0.113.1; } }
` + aclDefs(aclSection)
	}

	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	base := iface("")
	os.WriteFile(confPath, []byte(base), 0o644)
	cfg, err := config.Parse(confPath, base)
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

	apply := func(scenario string) {
		t.Helper()
		if err := cl.SetCandidate(ctx, iface(scenario)); err != nil {
			t.Fatal(err)
		}
		if _, err := cl.Commit(ctx, api.CommitRequest{Comment: scenario}); err != nil {
			t.Fatalf("commit %s: %v", scenario, err)
		}
		time.Sleep(300 * time.Millisecond)
	}

	// warm ARP + prove the NAT path works with no ACL
	if !tcpEchoRetry(t, "nowan", "nolan", "203.0.113.2", 9100, 3) {
		t.Fatal("baseline masquerade TCP path broken")
	}

	// ingress ACL denying the PRIVATE source → dropped ⇒ ingress runs pre-NAT
	apply("in-deny-private")
	if tcpEcho(t, "nowan", "nolan", "203.0.113.2", 9101) {
		t.Fatal("ingress ACL on private source should drop (ingress is pre-NAT)")
	}

	// ingress ACL denying the TRANSLATED source → does NOT match ⇒ ingress
	// genuinely sees the pre-NAT address, not the external one
	apply("in-deny-external")
	if !tcpEchoRetry(t, "nowan", "nolan", "203.0.113.2", 9102, 3) {
		t.Fatal("ingress ACL on the external source must NOT match (ingress is pre-NAT)")
	}

	// egress ACL denying the TRANSLATED source → dropped ⇒ egress runs post-NAT
	apply("eg-deny-external")
	if tcpEcho(t, "nowan", "nolan", "203.0.113.2", 9103) {
		t.Fatal("egress ACL on the translated source should drop (egress is post-NAT)")
	}
	t.Log("ACL/NAT ordering e2e: ingress sees pre-NAT source, egress sees post-NAT source")
}

// helpers building per-scenario ACL config fragments.
func inACL(scenario string) string {
	switch scenario {
	case "in-deny-private", "in-deny-external":
		return ` ingress-acl [ f ];`
	}
	return ""
}
func egACL(scenario string) string {
	if scenario == "eg-deny-external" {
		return ` egress-acl [ f ];`
	}
	return ""
}
func aclDefs(scenario string) string {
	switch scenario {
	case "in-deny-private":
		return "acl { filter f { default-action permit; term d { source 10.0.0.0/24; action deny; } } }\n"
	case "in-deny-external":
		return "acl { filter f { default-action permit; term d { source 203.0.113.1/32; action deny; } } }\n"
	case "eg-deny-external":
		return "acl { filter f { default-action permit; term d { source 203.0.113.1/32; action deny; } } }\n"
	}
	return ""
}

func tcpEchoRetry(t *testing.T, srvNS, cliNS, dst string, port, tries int) bool {
	for i := 0; i < tries; i++ {
		if tcpEcho(t, srvNS, cliNS, dst, port+i) {
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}
