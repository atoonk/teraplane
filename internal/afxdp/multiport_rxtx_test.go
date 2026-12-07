package afxdp

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"

	"github.com/atoonk/teraplane/internal/robustness"
)

// TestMultiPortSweepsOnlyItsRxSet is the seam's only load-bearing assertion.
//
// Every topology built today gives a worker the same queues for RX and TX, so
// nothing else in the tree can tell the two fields apart -- reverting `sweep`
// to iterate Ports instead of RX breaks no other test. That is exactly why this
// one exists: asymmetric TX reachability (several workers transmitting on one
// queue behind a lock) needs a worker to sweep FEWER queues
// than it can send to, and a MultiPort that read from its whole TX set would
// put two consumers on one RX ring the moment that lands.
func TestMultiPortSweepsOnlyItsRxSet(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths and AF_XDP sockets")
	}
	defer robustness.LockE2E()()
	const a, b = "mprx0", "mprx1"
	exec.Command("ip", "link", "del", a).Run()
	if out, err := exec.Command("ip", "link", "add", a, "numrxqueues", "2", "numtxqueues", "2",
		"type", "veth", "peer", "name", b, "numrxqueues", "2", "numtxqueues", "2").CombinedOutput(); err != nil {
		t.Fatalf("create: %v: %s", err, out)
	}
	defer exec.Command("ip", "link", "del", a).Run()
	exec.Command("ip", "link", "set", a, "up").Run()
	exec.Command("ip", "link", "set", b, "up").Run()

	ports, closeFleet, err := OpenMulti(a, 2, Config{Generic: true})
	if err != nil {
		t.Fatalf("OpenMulti: %v", err)
	}
	defer closeFleet()

	// A worker that can transmit on both queues but owns only the first.
	mp := NewMultiPortSets(PortSets{TX: ports, RX: ports[:1]})
	if len(mp.Ports) != 2 {
		t.Fatalf("TX set has %d ports, want 2", len(mp.Ports))
	}
	if len(mp.RX) != 1 {
		t.Fatalf("RX set has %d ports, want 1", len(mp.RX))
	}

	// The poll set is built from RX: a queue this worker only transmits to has
	// nothing to wake it for, and including it would park two workers on one
	// ring's readability.
	mp.Wait(time.Millisecond)
	if len(mp.pfds) != 1 {
		t.Errorf("the idle wait covers %d descriptors, want 1 (the RX set): a TX-only queue "+
			"is being polled", len(mp.pfds))
	}

	// And the sweep must touch only the RX set. Sweeps counts readBatch calls
	// unconditionally, so it records which queues were LOOKED at regardless of
	// traffic.
	before0, before1 := ports[0].Sweeps, ports[1].Sweeps
	var f dataplane.Frame
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	for i := 0; i < 4; i++ {
		mp.Sweep(dp, &f, 32)
		f.N = 0
	}
	if ports[0].Sweeps == before0 {
		t.Error("the owned queue was never swept")
	}
	if n := ports[1].Sweeps - before1; n != 0 {
		t.Errorf("a TX-only queue was swept %d times: the sweep is reading the TX set, "+
			"so two workers would be consuming one RX ring", n)
	}

	// NewMultiPort keeps the old meaning: sweep everything you can send to.
	mp2 := NewMultiPort(ports...)
	if len(mp2.RX) != len(mp2.Ports) {
		t.Errorf("NewMultiPort gave RX %d ports and TX %d; they must be the same set",
			len(mp2.RX), len(mp2.Ports))
	}
}
