package afxdp_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/robustness"
)

// rxQueues counts an interface's rx queues the way the kernel publishes them.
func rxQueues(t *testing.T, ifname string) int {
	t.Helper()
	ents, err := os.ReadDir("/sys/class/net/" + ifname + "/queues")
	if err != nil {
		t.Fatalf("read queues for %s: %v", ifname, err)
	}
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "rx-") {
			n++
		}
	}
	return n
}

// TestOpenNarrowsAMultiQueueNIC is the regression test for the defect a
// physical ixgbe trial found: an AF_XDP socket covers ONE queue, and a queue
// with no socket in the xsk map has its traffic XDP_ABORTED rather than spread.
// So opening one socket on a four-queue NIC silently discarded roughly three
// quarters of everything arriving -- no counter, no log, no error.
//
// veth is normally created with a single rx queue, which is exactly why the
// whole lab suite ran green while this shipped. `numrxqueues 4` reproduces the
// shape without needing the 10G card.
//
// Either outcome is acceptable and both are asserted: the NIC is narrowed to
// match, or the open is REFUSED with something the operator can act on. The one
// forbidden outcome is starting up bound to 1 of 4 and saying nothing.
func TestOpenNarrowsAMultiQueueNIC(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()()
	const a, b = "teraq0", "teraq1"

	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "numrxqueues", "4", "numtxqueues", "4",
		"type", "veth", "peer", "name", b, "numrxqueues", "4", "numtxqueues", "4")
	defer exec.Command("ip", "link", "del", a).Run()
	run("link", "set", a, "up")
	run("link", "set", b, "up")

	before := rxQueues(t, a)
	if before < 2 {
		t.Skipf("kernel gave %s only %d rx queue(s); cannot reproduce the shape", a, before)
	}

	port, err := afxdp.Open(a, afxdp.Config{Generic: true})
	if err != nil {
		// The refusal path. It has to tell the operator what to do about it,
		// because "open failed" on its own sends them back to tcpdump.
		msg := err.Error()
		for _, want := range []string{"rx queues", "ethtool -L"} {
			if !strings.Contains(msg, want) {
				t.Errorf("the refusal does not mention %q, so it is not actionable: %v", want, err)
			}
		}
		return
	}
	defer port.Close()

	// The narrowing path: every queue the NIC still has must have a socket.
	if got := rxQueues(t, a); got != 1 {
		t.Errorf("%s has %d rx queues with 1 AF_XDP socket bound (was %d): "+
			"traffic RSS puts on the other %d is dropped, not spread",
			a, got, before, got-1)
	}
}

// TestCloseRestoresTheQueueCount: Teraplane narrows the NIC to make its own
// sockets cover it, and puts it back afterwards. Without this, running the
// daemon once permanently reshapes an interface the operator owns.
func TestCloseRestoresTheQueueCount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()()
	const a, b = "teraq2", "teraq3"

	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "numrxqueues", "4", "numtxqueues", "4",
		"type", "veth", "peer", "name", b, "numrxqueues", "4", "numtxqueues", "4")
	defer exec.Command("ip", "link", "del", a).Run()
	run("link", "set", a, "up")
	run("link", "set", b, "up")

	before := rxQueues(t, a)
	if before < 2 {
		t.Skipf("kernel gave %s only %d rx queue(s)", a, before)
	}
	port, err := afxdp.Open(a, afxdp.Config{Generic: true})
	if err != nil {
		t.Skipf("this kernel/driver refuses the narrowing, which the sibling test covers: %v", err)
	}
	if got := rxQueues(t, a); got == before {
		port.Close()
		t.Skipf("%s was not narrowed (%d rx queues); nothing to restore", a, got)
	}
	port.Close()

	if got := rxQueues(t, a); got != before {
		t.Errorf("%s has %d rx queues after close, want the original %d: a Teraplane "+
			"run left the operator's interface reshaped", a, got, before)
	}
}
