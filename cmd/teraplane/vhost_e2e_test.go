package main

// Rootless end-to-end for the vhost-user backend (phase-1 step 2): a "VM" — the
// in-process vhost-user frontend harness — attaches to teraplane over a UNIX socket,
// and its virtio-net interface participates in the full dataplane (routing,
// bridging, ACLs) exactly like any other port. No QEMU, no root, no TAP.
// See docs/DESIGN-VHOST-USER.md.

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

func waitVhost(t *testing.T, eng *engine.Engine, dev string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, ok := eng.Runner().VhostConnected(dev); ok && c {
			waitRouting(t, eng, config.LogicalIf{Device: dev})
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("vhost-user %s guest never connected", dev)
}

func dialVhost(t *testing.T, sock string) *vhostuser.Frontend {
	t.Helper()
	f, err := vhostuser.Connect(sock, vhostuser.FrontendConfig{})
	if err != nil {
		t.Fatalf("connect vhost frontend %s: %v", sock, err)
	}
	t.Cleanup(f.Close)
	return f
}

// A VM's virtio-net interface is ROUTED: a packet from vm0's subnet to vm1's is
// L3-forwarded, its destination MAC rewritten to the resolved neighbor, its
// source MAC to the egress port, and its TTL decremented — proving vhost-user
// ports are first-class routed interfaces.
func TestVhostDaemonRouting(t *testing.T) {
	dir := t.TempDir()
	s0 := filepath.Join(dir, "vm0.sock")
	s1 := filepath.Join(dir, "vm1.sock")
	conf := fmt.Sprintf(`interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket %s; } address 10.0.1.1/24; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket %s; } address 10.0.2.1/24; }
}
routing {
    table main { route 10.0.9.0/24 { next-hop 10.0.2.2; } }
    neighbor 10.0.2.2 02:fe:00:00:00:22;
}
`, s0, s1)
	eng := bootMemifd(t, dir, conf)
	f0 := dialVhost(t, s0)
	f1 := dialVhost(t, s1)
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")

	in := memifEthIPv4([6]byte{2, 0xfe, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 0x99},
		0x0a000105 /*10.0.1.5*/, 0x0a000905 /*10.0.9.5*/, 64)
	if err := f0.Inject(in); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := f1.Recv(time.Now().Add(2 * time.Second))
	if len(got) != 1 {
		t.Fatalf("vm1 received %d frames, want 1", len(got))
	}
	out := got[0]
	if want := []byte{2, 0xfe, 0, 0, 0, 0x22}; !bytes.Equal(out[0:6], want) {
		t.Fatalf("dst MAC = %x, want neighbor %x", out[0:6], want)
	}
	if want := []byte{2, 0xfe, 0, 0, 0, 0x11}; !bytes.Equal(out[6:12], want) {
		t.Fatalf("src MAC = %x, want egress port %x", out[6:12], want)
	}
	if out[14+8] != 63 {
		t.Fatalf("TTL = %d, want 63 (decremented)", out[14+8])
	}
}

// Two VMs BRIDGED in one bridge-domain: an unknown-unicast frame from one floods
// to the other, L2-unchanged.
func TestVhostBridging(t *testing.T) {
	dir := t.TempDir()
	s0 := filepath.Join(dir, "vm0.sock")
	s1 := filepath.Join(dir, "vm1.sock")
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket %s; } bridge-domain lan; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket %s; } bridge-domain lan; }
}
routing { table main { } }
`, s0, s1)
	eng := bootMemifd(t, dir, conf)
	f0 := dialVhost(t, s0)
	f1 := dialVhost(t, s1)
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")

	frame := memifEthUDP([6]byte{2, 0, 0, 0, 0, 0xbb}, [6]byte{2, 0, 0, 0, 0, 0xaa},
		0x0a000105, 0x0a000106, 1000, 2000, 64)
	if err := f0.Inject(frame); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := f1.Recv(time.Now().Add(2 * time.Second))
	if len(got) != 1 {
		t.Fatalf("vm1 received %d bridged frames, want 1", len(got))
	}
	if !bytes.Equal(got[0], frame) {
		t.Fatalf("bridged frame altered:\n got %x\nwant %x", got[0], frame)
	}
}

// An ACL on a vhost-user interface applies: a denied UDP port is dropped, an
// allowed one forwards — proving vhost-user ports participate in ACLs.
func TestVhostACL(t *testing.T) {
	dir := t.TempDir()
	s0 := filepath.Join(dir, "vm0.sock")
	s1 := filepath.Join(dir, "vm1.sock")
	conf := fmt.Sprintf(`acl {
    filter block {
        default-action permit;
        term drop-9999 { protocol udp; destination-port 9999; action deny; }
    }
}
interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket %s; } address 10.0.1.1/24; ingress-acl [ block ]; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket %s; } address 10.0.2.1/24; }
}
routing {
    table main { route 10.0.9.0/24 { next-hop 10.0.2.2; } }
    neighbor 10.0.2.2 02:fe:00:00:00:22;
}
`, s0, s1)
	eng := bootMemifd(t, dir, conf)
	f0 := dialVhost(t, s0)
	f1 := dialVhost(t, s1)
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")

	// denied: UDP dport 9999 → dropped.
	deny := memifEthUDP([6]byte{2, 0xfe, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 0x99},
		0x0a000105, 0x0a000905, 5000, 9999, 64)
	_ = f0.Inject(deny)
	if got := f1.Recv(time.Now().Add(300 * time.Millisecond)); len(got) != 0 {
		t.Fatalf("denied UDP/9999 was forwarded (%d frames)", len(got))
	}
	// allowed: UDP dport 80 → forwarded.
	allow := memifEthUDP([6]byte{2, 0xfe, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 0x99},
		0x0a000105, 0x0a000905, 5000, 80, 64)
	_ = f0.Inject(allow)
	if got := f1.Recv(time.Now().Add(2 * time.Second)); len(got) != 1 {
		t.Fatalf("allowed UDP/80 not forwarded (%d frames)", len(got))
	}
}
