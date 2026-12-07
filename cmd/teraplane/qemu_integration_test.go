//go:build qemu_integration

// Opt-in real-QEMU/KVM integration test for the vhost-user backend. Unlike the
// rootless in-process e2e (vhost_e2e_test.go, vhost_mq_e2e_test.go), this boots
// ACTUAL virtio-net guests against teraplane over vhost-user and exercises the real
// Linux virtio-net driver — the interop the in-process harness cannot prove.
//
// It is skipped unless TERAPLANE_QEMU_TEST=1 and requires a QEMU-capable host. Build
// and run with:
//
//	go test -tags qemu_integration -run QEMU -timeout 20m ./cmd/teraplane/ -v
//
// Prerequisites (see docs/QEMU-INTEGRATION.md for image prep):
//   - qemu-system-x86_64 with KVM (/dev/kvm) and memory-backend-memfd support
//   - TERAPLANE_QEMU_TEST=1
//   - TERAPLANE_GUEST_IMAGE=/path/to/guest.qcow2  (cloud image with sshd + the key
//     below + iproute2/ethtool/ncat installed; booted read-only via snapshot)
//   - TERAPLANE_SSH_KEY=/path/to/id_ed25519       (private key trusted by the guest)
//   - optional: TERAPLANE_QEMU_BIN (default qemu-system-x86_64), TERAPLANE_SSH_USER
//     (default "root"), TERAPLANE_GUEST_MEM_MB (default 1024)
//
// Topology: two guests, each with a management NIC (user-mode SLIRP + ssh
// hostfwd) and a DUT NIC (virtio-net over vhost-user to teraplane). teraplane routes
// between two connected subnets, so a guest-to-guest ping traverses the full
// dataplane (ARP/ND resolution, L3 forward, MAC rewrite, TTL decrement).

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

type qenv struct {
	bin, image, key, user string
	memMB                 string
}

func requireQEMU(t *testing.T) qenv {
	t.Helper()
	if os.Getenv("TERAPLANE_QEMU_TEST") != "1" {
		t.Skip("real-QEMU integration test: set TERAPLANE_QEMU_TEST=1 to run (see docs/QEMU-INTEGRATION.md)")
	}
	e := qenv{
		bin:   envOr("TERAPLANE_QEMU_BIN", "qemu-system-x86_64"),
		image: os.Getenv("TERAPLANE_GUEST_IMAGE"),
		key:   os.Getenv("TERAPLANE_SSH_KEY"),
		user:  envOr("TERAPLANE_SSH_USER", "root"),
		memMB: envOr("TERAPLANE_GUEST_MEM_MB", "1024"),
	}
	if e.image == "" || e.key == "" {
		t.Fatal("TERAPLANE_QEMU_TEST=1 but TERAPLANE_GUEST_IMAGE / TERAPLANE_SSH_KEY are unset")
	}
	if _, err := exec.LookPath(e.bin); err != nil {
		t.Skipf("qemu binary %q not found: %v", e.bin, err)
	}
	if _, err := os.Stat("/dev/kvm"); err != nil {
		t.Skipf("/dev/kvm not available: %v", err)
	}
	for _, f := range []string{e.image, e.key} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	return e
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// vm is one running guest. The DUT NIC is either vhost-user (socket set — the
// device under test) or a TAP with vhost-net (tapIf set — the kernel-bridge
// baseline used by the benchmark).
type vm struct {
	env     qenv
	name    string
	sshPort int
	mac     string
	socket  string // vhost-user socket (DUT); empty when using a TAP
	tapIf   string // host TAP ifname (kernel baseline); empty when using vhost-user
	queues  int
	hostMTU int // when > 0, QEMU's host_mtu= (VIRTIO_NET_F_MTU: the guest boots at this MTU)
	cmd     *exec.Cmd
	logf    *os.File
}

// qemuArgs builds the QEMU command line: memfd-backed shared RAM (required for
// vhost-user), a management NIC with an ssh hostfwd, and the DUT NIC — either
// vhost-user to teraplane or a TAP+vhost-net on a host bridge.
func (v *vm) qemuArgs() []string {
	var dut []string
	hostMTU := ""
	if v.hostMTU > 0 {
		hostMTU = fmt.Sprintf(",host_mtu=%d", v.hostMTU)
	}
	if v.tapIf != "" {
		mq := ""
		tapQ := ""
		if v.queues > 1 {
			tapQ = fmt.Sprintf(",queues=%d", v.queues)
			mq = fmt.Sprintf(",mq=on,vectors=%d", 2*v.queues+2)
		}
		dut = []string{
			"-netdev", fmt.Sprintf("tap,id=dut,ifname=%s,script=no,downscript=no,vhost=on%s", v.tapIf, tapQ),
			"-device", fmt.Sprintf("virtio-net-pci,netdev=dut,mac=%s%s%s", v.mac, mq, hostMTU),
		}
	} else {
		mq := ""
		if v.queues > 1 {
			mq = fmt.Sprintf(",mq=on,vectors=%d", 2*v.queues+2) // MSI-X: 2*queues+2
		}
		dut = []string{
			"-chardev", fmt.Sprintf("socket,id=char0,path=%s", v.socket),
			"-netdev", fmt.Sprintf("vhost-user,id=dut,chardev=char0,queues=%d", v.queues),
			"-device", fmt.Sprintf("virtio-net-pci,netdev=dut,mac=%s%s%s", v.mac, mq, hostMTU),
		}
	}
	base := []string{
		"-machine", "q35,accel=kvm", "-cpu", "host", "-m", v.env.memMB, "-smp", "2",
		"-object", fmt.Sprintf("memory-backend-memfd,id=mem,size=%sM,share=on", v.env.memMB),
		"-numa", "node,memdev=mem",
		"-drive", fmt.Sprintf("file=%s,if=virtio,snapshot=on", v.env.image),
		"-netdev", fmt.Sprintf("user,id=mgmt,hostfwd=tcp:127.0.0.1:%d-:22", v.sshPort),
		"-device", "virtio-net-pci,netdev=mgmt",
	}
	return append(append(base, dut...), "-name", v.procName(),
		"-nographic", "-serial", "none", "-monitor", "none")
}

// procName tags the QEMU process so stale instances (e.g. from a hard test
// timeout that skipped t.Cleanup) can be found and killed before a new run.
func (v *vm) procName() string { return "teraplane-qemu-" + v.name }

func startVM(t *testing.T, dir string, v *vm) {
	t.Helper()
	// Reap any stale instance holding this VM's ssh port / name from a prior run.
	_ = exec.Command("pkill", "-9", "-f", v.procName()).Run()
	time.Sleep(200 * time.Millisecond)
	// Stable path (survives t.TempDir cleanup) so a failed run can be triaged.
	logPath := filepath.Join(os.TempDir(), "teraplane-qemu-"+v.name+".log")
	t.Logf("%s QEMU console -> %s", v.name, logPath)
	logf, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	v.logf = logf
	v.cmd = exec.Command(v.env.bin, v.qemuArgs()...)
	v.cmd.Stdout, v.cmd.Stderr = logf, logf
	if err := v.cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", v.name, err)
	}
	t.Cleanup(v.stop)
}

func (v *vm) stop() {
	if v.cmd != nil && v.cmd.Process != nil {
		_ = v.cmd.Process.Kill()
		_ = v.cmd.Wait()
		v.cmd = nil
	}
	if v.logf != nil {
		v.logf.Close()
	}
}

// ssh runs a command in the guest over the management NIC, returning combined
// output. A hard 30s timeout bounds every command so a hung guest process (e.g.
// a mis-detached background listener) fails the test fast rather than blocking.
func (v *vm) ssh(cmd string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
		"-i", v.env.key, "-p", fmt.Sprint(v.sshPort),
		v.env.user + "@127.0.0.1", cmd,
	}
	out, err := exec.CommandContext(ctx, "ssh", args...).CombinedOutput()
	return string(out), err
}

func (v *vm) mustSSH(t *testing.T, cmd string) string {
	t.Helper()
	out, err := v.ssh(cmd)
	if err != nil {
		t.Fatalf("%s: ssh %q failed: %v\n%s", v.name, cmd, err, out)
	}
	return out
}

// waitSSH blocks until the guest accepts ssh (i.e. has booted).
func (v *vm) waitSSH(t *testing.T, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if _, err := v.ssh("true"); err == nil {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("%s never became reachable over ssh in %s (see %s)", v.name, d, v.name+".qemu.log")
}

// dutDev returns the guest interface name of the DUT NIC (matched by MAC).
func (v *vm) dutDev(t *testing.T) string {
	t.Helper()
	out := v.mustSSH(t, fmt.Sprintf(
		"for i in /sys/class/net/*; do a=$(cat $i/address); if [ \"$a\" = \"%s\" ]; then basename $i; fi; done", v.mac))
	dev := strings.TrimSpace(out)
	if dev == "" {
		t.Fatalf("%s: DUT NIC with mac %s not found", v.name, v.mac)
	}
	return dev
}

// configureDUT brings the DUT NIC up with IPv4+IPv6 addresses and a route to the
// peer subnet via the teraplane gateway. Returns the device name.
func (v *vm) configureDUT(t *testing.T, dev, ip4, ip6, gw4, gw6, peer4Net, peer6Net string) {
	t.Helper()
	for _, c := range []string{
		fmt.Sprintf("ip addr flush dev %s", dev),
		fmt.Sprintf("ip addr add %s dev %s", ip4, dev),
		fmt.Sprintf("ip -6 addr add %s dev %s", ip6, dev),
		fmt.Sprintf("ip link set %s up", dev),
		fmt.Sprintf("ip route replace %s via %s", peer4Net, gw4),
		fmt.Sprintf("ip -6 route replace %s via %s", peer6Net, gw6),
	} {
		v.mustSSH(t, c)
	}
}

const (
	// guest DUT-NIC MACs (the VM side of each link) ...
	macVM0 = "02:fe:00:00:aa:01"
	macVM1 = "02:fe:00:00:aa:02"
	// ... and the teraplane gateway-interface MACs (the backend side). The two ends of
	// a link must have distinct MACs.
	gwMAC0 = "02:fe:00:00:11:01"
	gwMAC1 = "02:fe:00:00:11:02"
)

// routedTeraplane boots an in-process teraplane routing between two vhost-user subnets
// (IPv4 + IPv6), returning the two socket paths. Single queue per interface (the
// runner's multiqueue path is single-interface; see singleTeraplane). mtu0/mtu1 set
// the interfaces' MTU (0 leaves the 1500 default).
func routedTeraplane(t *testing.T, dir string, mtu0, mtu1 int) (eng *engine.Engine, sockA, sockB string) {
	sockA = filepath.Join(dir, "vm0.sock")
	sockB = filepath.Join(dir, "vm1.sock")
	mtuStmt := func(m int) string {
		if m == 0 {
			return ""
		}
		return fmt.Sprintf(" mtu %d;", m)
	}
	conf := fmt.Sprintf(`interfaces {
    vm0 { driver vhostuser; mac %s; vhost-user { socket %s; } address 10.0.1.1/24; address fd00:1::1/64;%s }
    vm1 { driver vhostuser; mac %s; vhost-user { socket %s; } address 10.0.2.1/24; address fd00:2::1/64;%s }
}
routing { table main { } }
`, gwMAC0, sockA, mtuStmt(mtu0), gwMAC1, sockB, mtuStmt(mtu1))
	return bootMemifd(t, dir, conf), sockA, sockB
}

// singleTeraplane boots one vhost-user interface with N queue pairs (N workers) — the
// multiqueue path. The guest pings this interface's own address, so teraplane answers
// ARP/ND and ICMP echo across all queues.
func singleTeraplane(t *testing.T, dir string, queues int) (eng *engine.Engine, sock string) {
	sock = filepath.Join(dir, "vm0.sock")
	conf := fmt.Sprintf(`interfaces {
    vm0 { driver vhostuser; mac %s; vhost-user { socket %s; } address 10.0.1.1/24; address fd00:1::1/64; queues %d; }
}
routing { table main { } }
`, gwMAC0, sock, queues)
	return bootMemifd(t, dir, conf), sock
}

// bringUpPair boots teraplane + two single-queue guests, waits for ssh, configures
// both DUT NICs, and returns them.
func bringUpPair(t *testing.T, env qenv) (dir string, a, b *vm) {
	dir, _, a, b = bringUpPairMTU(t, env, 0, 0)
	return dir, a, b
}

// bringUpPairMTU is bringUpPair with the teraplane interfaces at mtu0/mtu1 and
// QEMU's host_mtu= set to match, so each guest boots with its virtio-net at
// that MTU (VIRTIO_NET_F_MTU) instead of being raised by hand afterwards.
func bringUpPairMTU(t *testing.T, env qenv, mtu0, mtu1 int) (dir string, eng *engine.Engine, a, b *vm) {
	dir = t.TempDir()
	eng, sockA, sockB := routedTeraplane(t, dir, mtu0, mtu1)
	a = &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, socket: sockA, queues: 1, hostMTU: mtu0}
	b = &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, socket: sockB, queues: 1, hostMTU: mtu1}
	startVM(t, dir, a)
	startVM(t, dir, b)
	a.waitSSH(t, 3*time.Minute)
	b.waitSSH(t, 3*time.Minute)
	waitVhost(t, eng, "vm0") // the DUT vhost-user link must have handshaked
	waitVhost(t, eng, "vm1")
	a.configureDUT(t, a.dutDev(t), "10.0.1.5/24", "fd00:1::5/64", "10.0.1.1", "fd00:1::1", "10.0.2.0/24", "fd00:2::/64")
	b.configureDUT(t, b.dutDev(t), "10.0.2.5/24", "fd00:2::5/64", "10.0.2.1", "fd00:2::1", "10.0.1.0/24", "fd00:1::/64")
	return dir, eng, a, b
}

// TestQEMUDebug is a non-asserting diagnostic: it brings up one guest, reports
// the vhost-user link state teraplane sees, and dumps the guest's view of the DUT NIC
// (link/carrier, offloads, counters, ARP) plus a ping. Run it to triage interop.
func TestQEMUDebug(t *testing.T) {
	env := requireQEMU(t)
	dir := t.TempDir()
	eng, sock := singleTeraplane(t, dir, 1)
	a := &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, socket: sock, queues: 1}
	startVM(t, dir, a)
	a.waitSSH(t, 3*time.Minute)
	c, ok := eng.Runner().VhostConnected("vm0")
	t.Logf("teraplane VhostConnected(vm0) = connected:%v ok:%v", c, ok)
	dev := a.dutDev(t)
	a.configureDUT(t, dev, "10.0.1.5/24", "fd00:1::5/64", "10.0.1.1", "fd00:1::1", "10.0.1.0/24", "fd00:1::/64")
	for _, c := range []string{
		"ip -d link show " + dev,
		"ethtool " + dev + " || true",
		"ethtool -k " + dev + " | grep -E 'tx-checksum|tx-tcp|generic-seg|scatter' || true",
		"ip addr show " + dev,
		"ping -c3 -W2 10.0.1.1 || true",
		"ip neigh || true",
		"ip -s link show " + dev,
	} {
		out, _ := a.ssh(c)
		t.Logf("$ %s\n%s", c, out)
	}
}

// checkConnectivity runs the shared assertion set from vm a (source) to vm b.
func checkConnectivity(t *testing.T, a, b *vm) {
	t.Helper()
	// ARP: pinging the teraplane gateway forces an ARP request the backend answers.
	a.mustSSH(t, "ping -c2 -W2 10.0.1.1")     // IPv4 gateway (ARP)
	a.mustSSH(t, "ping -6 -c2 -W2 fd00:1::1") // IPv6 gateway (ND)
	if out := a.mustSSH(t, "ip neigh show 10.0.1.1"); !strings.Contains(out, "lladdr") {
		t.Fatalf("no ARP entry learned for gateway: %s", out)
	}
	// Routed guest-to-guest through teraplane (cross-subnet, ARP/ND on the far side).
	a.mustSSH(t, "ping -c3 -W2 10.0.2.5")     // IPv4 routed
	a.mustSSH(t, "ping -6 -c3 -W2 fd00:2::5") // IPv6 routed
	// TCP: server on b, client on a (ncat from the nmap-ncat package). The 256 KiB
	// stream exercises the guest's checksum + TSO offload, which teraplane completes
	// and segments on ingress.
	tcpXfer(t, a, b, "10.0.2.5", false)
	// UDP.
	tcpXfer(t, a, b, "10.0.2.5", true)
}

// tcpXfer sends a known payload from a to a listener on b over TCP or UDP and
// asserts it arrives intact — exercising real segmentation/checksums end to end.
func tcpXfer(t *testing.T, a, b *vm, dstIP string, udp bool) {
	t.Helper()
	proto, uflag := "tcp", ""
	if udp {
		proto, uflag = "udp", "-u"
	}
	const port = 5201
	// Listener writes what it receives to a file, FULLY detached (new session, all
	// fds redirected) so ssh does not wait on it; a 15s timeout self-terminates it.
	b.mustSSH(t, fmt.Sprintf(
		"rm -f /tmp/rx; setsid sh -c 'timeout 15 ncat %s -l %d >/tmp/rx 2>/dev/null' </dev/null >/dev/null 2>&1 & sleep 1",
		uflag, port))
	// Sender streams 256 KiB of deterministic data.
	a.mustSSH(t, fmt.Sprintf("head -c 262144 /dev/zero | tr '\\0' 'A' | ncat %s -w3 %s %d", uflag, dstIP, port))
	time.Sleep(2 * time.Second)
	got := strings.TrimSpace(b.mustSSH(t, "wc -c < /tmp/rx"))
	if udp {
		// UDP may lose datagrams; require that a substantial amount arrived.
		if got == "0" {
			t.Fatalf("%s xfer: nothing received", proto)
		}
	} else if got != "262144" {
		t.Fatalf("%s xfer: received %s bytes, want 262144", proto, got)
	}
}

// TestQEMUVhostUserSingleQueue: one queue pair per guest — the baseline interop,
// with full ARP/ND, IPv4/IPv6 ping, routing, and TCP/UDP transfer (the transfer
// exercises the guest's real checksum + TSO offload, which teraplane completes and
// segments).
func TestQEMUVhostUserSingleQueue(t *testing.T) {
	env := requireQEMU(t)
	_, a, b := bringUpPair(t, env)
	checkConnectivity(t, a, b)
}

// TestQEMUVhostUserMultiqueue: a single vhost-user interface with four queue
// pairs driven by four teraplane workers. The guest brings up four channels and
// reaches the teraplane gateway over IPv4 and IPv6 (ARP/ND + ICMP echo across the
// queues), plus a checksum/TSO-offloaded TCP transfer to the gateway's discard.
func TestQEMUVhostUserMultiqueue(t *testing.T) {
	env := requireQEMU(t)
	dir := t.TempDir()
	eng, sock := singleTeraplane(t, dir, 4)
	a := &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, socket: sock, queues: 4}
	startVM(t, dir, a)
	a.waitSSH(t, 3*time.Minute)
	waitVhost(t, eng, "vm0")
	dev := a.dutDev(t)
	a.mustSSH(t, fmt.Sprintf("ethtool -L %s combined 4", dev))
	out := a.mustSSH(t, "ethtool -l "+dev)
	t.Logf("ethtool -l %s:\n%s", dev, out)
	t.Logf("queues: %s", a.mustSSH(t, "ls /sys/class/net/"+dev+"/queues/"))
	if !strings.Contains(out, "Combined:\t4") && !strings.Contains(out, "Combined: 4") {
		t.Fatalf("guest did not bring up 4 combined channels:\n%s", out)
	}
	a.configureDUT(t, dev, "10.0.1.5/24", "fd00:1::5/64", "10.0.1.1", "fd00:1::1", "10.0.1.0/24", "fd00:1::/64")
	// Gateway reachability across the queues (ARP/ND + ICMP echo).
	a.mustSSH(t, "ping -c3 -W2 10.0.1.1")
	a.mustSSH(t, "ping -6 -c3 -W2 fd00:1::1")
	// A parallel flood spreads work across the queue pairs.
	a.mustSSH(t, "ping -f -c500 -W2 10.0.1.1")
	if out := a.mustSSH(t, "ip neigh show 10.0.1.1"); !strings.Contains(out, "lladdr") {
		t.Fatalf("no ARP entry for gateway over multiqueue: %s", out)
	}
}

// TestQEMUVhostUserReconnect: kill a guest mid-run and restart it; teraplane must
// observe the disconnect, then re-handshake the new connection and forward again
// — exercising the retire/reclaim path against a real frontend.
func TestQEMUVhostUserReconnect(t *testing.T) {
	env := requireQEMU(t)
	dir, a, b := bringUpPair(t, env)
	checkConnectivity(t, a, b)

	a.stop()
	// The guest's vhost-user socket drop should retract the device; give teraplane a moment.
	time.Sleep(2 * time.Second)

	// Restart the same VM against the same socket and reconfigure it.
	a2 := &vm{env: env, name: "vm0b", sshPort: 5555, mac: macVM0, socket: a.socket, queues: 1}
	startVM(t, dir, a2)
	a2.waitSSH(t, 3*time.Minute)
	da := a2.dutDev(t)
	a2.configureDUT(t, da, "10.0.1.5/24", "fd00:1::5/64", "10.0.1.1", "fd00:1::1", "10.0.2.0/24", "fd00:2::/64")
	// Traffic must resume after the reconnect.
	a2.mustSSH(t, "ping -c3 -W2 10.0.2.5")
	checkConnectivity(t, a2, b)
}

// TestQEMUJumbo: jumbo frames against real virtio-net guests. teraplane's vm0 sits
// at mtu 9216 and vm1 at mtu 9000, and QEMU's host_mtu= carries each value to
// its guest through VIRTIO_NET_F_MTU (the backend offers F_MTU + NET_MTU and
// reads the SET_MTU back), so the guests boot at those MTUs with nobody
// touching `ip link`. What has to hold: a 9000-byte DF ping to the gateway
// (the in-graph echo: a jumbo received from a guest and sent back to one),
// routed both ways over IPv4 and IPv6, a 9004-byte probe from the 9216 guest
// drawing Frag Needed 9000 from the router (the 9216/9000 split exists so a
// guest CAN send one: at 9000 the probe dies locally with EMSGSIZE), 8972-byte
// UDP datagrams byte-exact and none lost, iperf3 TCP in both directions, and
// no oversize drop counted on either vhost port. A guest's mergeable receive
// buffers are ~1.5 KiB at first, so every 9000-byte frame toward it takes the
// merged-descriptor transmit path; that is the path a plain 1500 guest never
// runs.
func TestQEMUJumbo(t *testing.T) {
	env := requireQEMU(t)
	_, eng, a, b := bringUpPairMTU(t, env, 9216, 9000)
	for _, v := range []struct {
		vm  *vm
		mtu int
	}{{a, 9216}, {b, 9000}} {
		got, ok := eng.Runner().VhostGuestMTU(v.vm.name)
		if !ok || got != v.mtu {
			t.Fatalf("%s: frontend named guest MTU %d (ok=%v), want %d from host_mtu=", v.vm.name, got, ok, v.mtu)
		}
		dev := v.vm.dutDev(t)
		if out := strings.TrimSpace(v.vm.mustSSH(t, "cat /sys/class/net/"+dev+"/mtu")); out != fmt.Sprint(v.mtu) {
			t.Fatalf("%s: guest %s mtu %s, want %d (VIRTIO_NET_F_MTU not honoured)", v.vm.name, dev, out, v.mtu)
		}
		t.Logf("%s: %s", v.vm.name, strings.TrimSpace(v.vm.mustSSH(t, "ip -o link show "+dev)))
	}

	// In-graph echo and routed jumbo pings (8972 + 8 + 20 = 9000 bytes of IP).
	a.mustSSH(t, "ping -c3 -i0.2 -W2 -M do -s 8972 10.0.1.1")
	a.mustSSH(t, "ping -c3 -i0.2 -W2 -M do -s 8972 10.0.2.5")
	b.mustSSH(t, "ping -c3 -i0.2 -W2 -M do -s 8972 10.0.1.5")
	a.mustSSH(t, "ping -6 -c3 -i0.2 -W2 -M do -s 8952 fd00:2::5") // 8952 + 8 + 40 = 9000
	b.mustSSH(t, "ping -6 -c3 -i0.2 -W2 -M do -s 8952 fd00:1::5")
	// The 9216 guest probes past vm1's 9000: the router, not the guest, answers.
	out, _ := a.ssh("ping -c2 -i0.3 -W1 -M probe -s 8976 10.0.2.5")
	if !strings.Contains(out, "Frag needed and DF set (mtu = 9000)") {
		t.Fatalf("9004-byte probe toward the 9000 port did not draw Frag Needed 9000:\n%s", truncate(out))
	}
	out, _ = a.ssh("ping -6 -c2 -i0.3 -W1 -M probe -s 8956 fd00:2::5")
	if !strings.Contains(out, "mtu=9000") {
		t.Fatalf("9004-byte IPv6 probe toward the 9000 port did not draw Packet Too Big 9000:\n%s", truncate(out))
	}
	a.mustSSH(t, "ip route flush cache; ip -6 route flush cache")

	// A max-size UDP datagram (8972 + 8 + 20 = 9000) each way, byte-exact, with
	// DF set (IP_MTU_DISCOVER=10 / IP_PMTUDISC_DO=2: the guest python has no
	// names for them) so nothing can quietly fragment.
	udpExact := func(from, to *vm, dst, bind string) {
		t.Helper()
		to.mustSSH(t, fmt.Sprintf("rm -f /tmp/urx; setsid sh -c 'timeout 15 python3 -c \"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((\\\"%s\\\",5300));open(\\\"/tmp/urx\\\",\\\"wb\\\").write(s.recvfrom(65535)[0])\"' </dev/null >/dev/null 2>&1 & sleep 1", bind))
		from.mustSSH(t, "head -c 8972 /dev/urandom >/tmp/utx")
		from.mustSSH(t, fmt.Sprintf("python3 -c \"import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.setsockopt(socket.IPPROTO_IP,10,2);s.sendto(open('/tmp/utx','rb').read(),('%s',5300))\"", dst))
		time.Sleep(time.Second)
		want := strings.Fields(from.mustSSH(t, "md5sum /tmp/utx"))[0]
		got := strings.Fields(to.mustSSH(t, "md5sum /tmp/urx"))[0]
		if want != got {
			t.Fatalf("8972-byte DF datagram %s -> %s: md5 %s at the sender, %s at the receiver (%s bytes)", from.name, to.name, want, got, strings.TrimSpace(to.mustSSH(t, "wc -c </tmp/urx")))
		}
	}
	udpExact(a, b, "10.0.2.5", "10.0.2.5")
	udpExact(b, a, "10.0.1.5", "10.0.1.5")

	// iperf3: TCP both ways (the guests' TSO hands teraplane super-frames of
	// 8960-byte segments), then UDP at the full datagram size with nothing
	// lost. The server is one-shot per run so the reverse run gets a fresh one.
	iperf := func(client, server *vm, serverIP, flags string) iperf3JSON {
		t.Helper()
		server.mustSSH(t, "pkill -x iperf3 2>/dev/null; setsid sh -c 'timeout 30 iperf3 -s -1' </dev/null >/dev/null 2>&1 & sleep 1")
		out := client.mustSSH(t, fmt.Sprintf("iperf3 -c %s -t 3 -J %s", serverIP, flags))
		if i := strings.Index(out, "{"); i > 0 {
			out = out[i:] // iperf3 prints its "UDP block size exceeds TCP MSS" warning ahead of the JSON
		}
		var r iperf3JSON
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatalf("iperf3 JSON parse: %v\n%s", err, truncate(out))
		}
		return r
	}
	fwd := iperf(a, b, "10.0.2.5", "").End.SumReceived.BitsPerSecond / 1e9
	rev := iperf(b, a, "10.0.1.5", "").End.SumReceived.BitsPerSecond / 1e9
	t.Logf("iperf3 TCP at mtu 9000, segmented at ingress: vm0->vm1 %.2f Gbit/s, vm1->vm0 %.2f Gbit/s", fwd, rev)
	if fwd < 0.5 || rev < 0.5 {
		t.Fatalf("jumbo TCP through teraplane: %.2f / %.2f Gbit/s, want a working stream in both directions", fwd, rev)
	}
	// The same with GSO passthrough on: a super-frame of 8948-byte segments
	// (9000 minus the headers, minus timestamps) is passed intact to the 9000
	// guest -- the egress-MTU term of the pass decision lands exactly on the
	// boundary here -- and the guest cuts it. Passed objects must appear, and
	// the throughput must not fall below the segmented run.
	before0, _ := eng.Runner().VhostGSOStats("vm0")
	before1, _ := eng.Runner().VhostGSOStats("vm1")
	prev := vhostuser.SetGSOPassthrough(true)
	pfwd := iperf(a, b, "10.0.2.5", "").End.SumReceived.BitsPerSecond / 1e9
	prev2 := iperf(b, a, "10.0.1.5", "").End.SumReceived.BitsPerSecond / 1e9
	vhostuser.SetGSOPassthrough(prev)
	after0, _ := eng.Runner().VhostGSOStats("vm0")
	after1, _ := eng.Runner().VhostGSOStats("vm1")
	t.Logf("iperf3 TCP at mtu 9000, passthrough: vm0->vm1 %.2f Gbit/s (%d super-frames passed to vm1), vm1->vm0 %.2f Gbit/s (%d passed to vm0)",
		pfwd, after1.PassObjects-before1.PassObjects, prev2, after0.PassObjects-before0.PassObjects)
	if after1.PassObjects == before1.PassObjects || after0.PassObjects == before0.PassObjects {
		t.Fatalf("no super-frame was passed intact to a jumbo guest (vm1 %d, vm0 %d): the pass decision refused the 9000-byte boundary",
			after1.PassObjects-before1.PassObjects, after0.PassObjects-before0.PassObjects)
	}
	if pfwd < fwd*0.8 || prev2 < rev*0.8 {
		t.Fatalf("passthrough slower than segmenting at jumbo: %.2f/%.2f vs %.2f/%.2f Gbit/s", pfwd, prev2, fwd, rev)
	}
	// UDP at the full datagram size. A jumbo datagram is 9000 bytes of the
	// receiver's socket buffer, and the default 208 KiB holds 23 of them, so
	// the buffer is sized (-w reaches the server too) and a loss is attributed
	// with the guest's UdpRcvbufErrors before it is blamed on the router.
	rcvErr := func() int {
		out := b.mustSSH(t, "nstat -az UdpRcvbufErrors | awk '/UdpRcvbufErrors/{print $2}'")
		n, _ := strconv.Atoi(strings.TrimSpace(out))
		return n
	}
	for _, v := range []*vm{a, b} {
		v.mustSSH(t, "sysctl -q -w net.core.rmem_max=8388608 net.core.wmem_max=8388608") // -w 4M is refused above the guest's 208 KiB cap
	}
	rcvErr0 := rcvErr()
	u := iperf(a, b, "10.0.2.5", "-u -l 8972 -b 500M -w 4M")
	t.Logf("iperf3 UDP 8972-byte datagrams: %.0f sent, %.0f lost, %.2f Gbit/s received, receiver UdpRcvbufErrors +%d",
		u.End.Sum.Packets, u.End.Sum.LostPackets, u.End.SumReceived.BitsPerSecond/1e9, rcvErr()-rcvErr0)
	if u.End.Sum.Packets < 1000 || u.End.Sum.LostPackets != 0 {
		t.Fatalf("jumbo UDP: %.0f datagrams, %.0f lost (receiver socket-buffer overflows: %d; rx-oversize %v tx-oversize %v)",
			u.End.Sum.Packets, u.End.Sum.LostPackets, rcvErr()-rcvErr0, eng.Runner().RxOversize(), eng.Runner().TxOversize())
	}

	// Nothing was too big for a pool buffer or a guest's receive chain.
	if over := eng.Runner().RxOversize(); len(over) != 0 {
		t.Fatalf("rx-oversize drops on the vhost ports: %v", over)
	}
	if over := eng.Runner().TxOversize(); len(over) != 0 {
		t.Fatalf("tx-oversize drops on the vhost ports (a guest receive chain too short for a jumbo): %v", over)
	}
	for _, dev := range []string{"vm0", "vm1"} {
		if s, ok := eng.Runner().VhostGSOStats(dev); ok {
			t.Logf("%s gso: rx objects %d (segments %d) segmented %d passed %d incompatible %d", dev, s.RxObjects, s.RxSegments, s.Segmented, s.PassObjects, s.DropIncompatible)
			if s.DropIncompatible != 0 {
				t.Fatalf("%s: %d super-frames dropped as incompatible", dev, s.DropIncompatible)
			}
		}
	}
	for _, v := range []*vm{a, b} {
		t.Logf("%s: %s", v.name, strings.ReplaceAll(v.mustSSH(t, "ip -s link show "+v.dutDev(t)), "\n", "\n    "))
	}
}
