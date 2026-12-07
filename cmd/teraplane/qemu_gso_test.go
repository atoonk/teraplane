//go:build qemu_integration

// Real-QEMU validation of GSO passthrough phase 3a: two stock virtio-net guests
// bridged by teraplane, super-frames forwarded intact. Verifies the receiving guest
// gets valid TCP data, that our GSO metadata is accepted by the Linux virtio-net
// driver (TCP would fail otherwise), that passthrough actually occurred
// (GSOPassed > 0, not fallback segmentation), and that reconnect is safe.
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMUGSO -timeout 15m -v ./cmd/teraplane/

package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// bridgedTeraplane boots an in-process teraplane bridging two vhost-user ports in one
// bridge domain (same subnet). Passthrough is toggled by the caller.
func bridgedTeraplane(t *testing.T, dir string) (eng *engine.Engine, sockA, sockB string) {
	sockA = filepath.Join(dir, "vm0.sock")
	sockB = filepath.Join(dir, "vm1.sock")
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    vm0 { driver vhostuser; mac %s; vhost-user { socket %s; } bridge-domain lan; }
    vm1 { driver vhostuser; mac %s; vhost-user { socket %s; } bridge-domain lan; }
}
routing { table main { } }
`, gwMAC0, sockA, gwMAC1, sockB)
	return bootMemifd(t, dir, conf), sockA, sockB
}

func TestQEMUGSOPassthrough(t *testing.T) {
	env := requireQEMU(t)
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(true)) // enable, restore

	dir := t.TempDir()
	eng, sockA, sockB := bridgedTeraplane(t, dir)
	a := &vm{env: env, name: "vm0", sshPort: 5555, mac: macVM0, socket: sockA, queues: 1}
	b := &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, socket: sockB, queues: 1}
	startVM(t, dir, a)
	startVM(t, dir, b)
	a.waitSSH(t, 3*time.Minute)
	b.waitSSH(t, 3*time.Minute)
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")
	configBridged(t, a, "10.0.1.5/24")
	configBridged(t, b, "10.0.1.6/24")
	a.mustSSH(t, "ping -c2 -W2 10.0.1.6") // learn MACs so TCP is known-unicast

	// Large-flow TCP a -> b. If the guest rejected our GSO metadata (bad
	// num_buffers / gso_type / checksum), TCP would stall; a healthy transfer
	// proves the stock virtio-net driver accepted the passed-through frames.
	r := measure(t, b, a, "10.0.1.6")
	t.Logf("passthrough TCP: 1-stream %.2f Gbps, 4-stream %.2f Gbps", r.tcp1Gbps, r.tcp4Gbps)
	if r.tcp1Gbps <= 0 {
		t.Fatal("no TCP throughput with passthrough (guest may have rejected GSO frames)")
	}

	// Passthrough must actually have happened on the egress port (vm1), not
	// fallback segmentation.
	st, ok := eng.Runner().VhostGSOStats("vm1")
	if !ok {
		t.Fatal("no GSO stats for vm1")
	}
	t.Logf("vm1 GSO: rxObjects=%d passObjects=%d passBytes=%d dropIncompat=%d allocFail=%d chainHWM=%d",
		st.RxObjects, st.PassObjects, st.PassBytes, st.DropIncompatible, st.ChainAllocFail, st.ChainDepthHWM)
	if st.PassObjects == 0 {
		t.Fatal("no super-frames passed through (all segmented?) — passthrough not exercised")
	}

	// Reconnect: kill vm1, restart it, verify traffic resumes. While vm1 is gone,
	// super-frames to it are dropped (safe fallback); after reconnect they flow.
	b.stop()
	time.Sleep(2 * time.Second)
	b2 := &vm{env: env, name: "vm1", sshPort: 5556, mac: macVM1, socket: sockB, queues: 1}
	startVM(t, dir, b2)
	b2.waitSSH(t, 3*time.Minute)
	waitVhost(t, eng, "vm1")
	configBridged(t, b2, "10.0.1.6/24")
	a.mustSSH(t, "ping -c3 -W2 10.0.1.6") // re-learn + confirm datapath resumed
	r2 := measure(t, b2, a, "10.0.1.6")
	if r2.tcp1Gbps <= 0 {
		t.Fatal("TCP did not resume after reconnect")
	}
	t.Logf("post-reconnect TCP: %.2f Gbps", r2.tcp1Gbps)
}
