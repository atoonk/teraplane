package afpacket_test

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestMultiPortWaitDoesNotSpinOnADownPort: the kernel leaves ENETDOWN pending
// on a packet socket whose interface is set down, and ppoll reports POLLERR
// until it is read. The wait took that for readiness and spun a core for as
// long as the link stayed down. A second of real waits on a down port: few
// woken, little CPU; then the link comes up and the peer's packets arrive.
func TestMultiPortWaitDoesNotSpinOnADownPort(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "afdown0", "afdown1"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "type", "veth", "peer", "name", b)
	defer exec.Command("ip", "link", "del", a).Run()
	// No IPv6 on the pair: its duplicate-address and router-solicitation
	// packets would sit in the ring, and a ring with a packet in it is
	// rightly readable, which reads here as a spin.
	for _, n := range []string{a, b} {
		exec.Command("sysctl", "-qw", "net.ipv6.conf."+n+".disable_ipv6=1").Run()
	}
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	time.Sleep(100 * time.Millisecond)

	h, err := afpacket.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	peer, err := afpacket.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	mp := afpacket.NewMultiPort(h)

	run("link", "set", a, "down")
	time.Sleep(50 * time.Millisecond)
	runtime.LockOSThread() // the CPU measured is this thread's
	defer runtime.UnlockOSThread()
	cpu := func() time.Duration {
		var ru syscall.Rusage
		syscall.Getrusage(rusageThread, &ru) // this thread alone: other tests leave goroutines behind
		return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	}
	c0 := cpu()
	woken, waits := 0, 0
	for end := time.Now().Add(time.Second); time.Now().Before(end); {
		waits++
		if mp.Wait(time.Millisecond) {
			woken++
		}
	}
	used := cpu() - c0
	t.Logf("down for 1 s: %d waits, %d woken, %v CPU", waits, woken, used)
	if woken > 20 || waits > 2000 || used > 300*time.Millisecond {
		t.Errorf("the wait spins on a down port: %d waits, %d woken, %v CPU in a second", waits, woken, used)
	}

	run("link", "set", a, "up")
	time.Sleep(200 * time.Millisecond)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
	tmpls := memio.Templates(memio.Config{Flows: 4, Routes: 4, PacketSize: 96, Templates: 4})
	got := 0
	for end := time.Now().Add(3 * time.Second); got == 0 && time.Now().Before(end); {
		peer.Send(tmpls[:4])
		if mp.Wait(20 * time.Millisecond) {
			var f dataplane.Frame
			got += mp.Sweep(dp, &f, 64)
			dp.Pool.FreeN(f.Buffers[:f.N])
		}
	}
	if got == 0 {
		t.Fatalf("no packet reached a sweep after the link came back up")
	}
}

// rusageThread is RUSAGE_THREAD: the usage of the calling thread alone.
const rusageThread = 1
