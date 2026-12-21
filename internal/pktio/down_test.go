package pktio_test

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	pktafp "github.com/atoonk/packetio/afpacket"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
	"github.com/atoonk/teraplane/internal/pktio"
	"github.com/atoonk/teraplane/internal/robustness"
)

// The kernel leaves ENETDOWN pending on a packet socket whose interface is set
// down, and poll reports POLLERR on it until it is read. A wait that took that
// for readiness returned at once, found nothing, and polled again: a core for
// as long as the link stayed down. These tests run the real waits for a second
// on a port whose interface is down and count the ones that said they were
// woken, then bring it up and see packets.

// waiter is the wait every shape here has: Port and MultiPort.
type waiter interface {
	Wait(d time.Duration) bool
	Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int
}

// downVeth makes a pair, both ends up, and returns a function that sets a.
func downVeth(t *testing.T, a, b string) func(up bool) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run() // stale pair from a crashed run
	run("link", "add", a, "type", "veth", "peer", "name", b)
	t.Cleanup(func() { exec.Command("ip", "link", "del", a).Run() })
	// No IPv6 on the pair: its duplicate-address and router-solicitation
	// packets would sit in the ring, and a ring with a packet in it is
	// rightly readable, which reads here as a spin.
	for _, n := range []string{a, b} {
		exec.Command("sysctl", "-qw", "net.ipv6.conf."+n+".disable_ipv6=1").Run()
	}
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	time.Sleep(100 * time.Millisecond)
	return func(up bool) {
		s := "down"
		if up {
			s = "up"
		}
		run("link", "set", a, s)
	}
}

// processCPU is the CPU the process has used, user and system.
func processCPU() time.Duration {
	var ru syscall.Rusage
	syscall.Getrusage(rusageThread, &ru) // this thread alone: other tests leave goroutines behind
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// waitWhileDown runs w.Wait for a second and reports how many waits said
// they were woken, how many ran, and the CPU it took.
func waitWhileDown(w waiter, d time.Duration) (woken, waits int, cpu time.Duration) {
	runtime.LockOSThread() // the CPU measured is this thread's
	defer runtime.UnlockOSThread()
	c0 := processCPU()
	end := time.Now().Add(time.Second)
	for time.Now().Before(end) {
		waits++
		if w.Wait(d) {
			woken++
		}
	}
	return woken, waits, processCPU() - c0
}

// checkDownThenUp is the whole test on one shape: down, a second of waits,
// then up, and packets from the peer reach a sweep.
func checkDownThenUp(t *testing.T, w waiter, set func(bool), peer *afpacket.Handle) {
	t.Helper()
	set(false)
	time.Sleep(50 * time.Millisecond)
	woken, waits, cpu := waitWhileDown(w, time.Millisecond)
	t.Logf("down for 1 s: %d waits, %d woken, %v CPU", waits, woken, cpu)
	// A wait that is not woken lasts its millisecond: about a thousand in a
	// second. The spin was hundreds of thousands, every one woken.
	if woken > 20 {
		t.Errorf("the wait was woken %d times in a second while the link was down (%d waits, %v CPU): it spins", woken, waits, cpu)
	}
	if waits > 2000 {
		t.Errorf("%d waits in a second of 1 ms waits: they do not wait", waits)
	}
	if cpu > 300*time.Millisecond {
		t.Errorf("a second of waiting on a down port took %v of CPU", cpu)
	}

	set(true)
	time.Sleep(200 * time.Millisecond)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
	tmpls := memio.Templates(memio.Config{Flows: 4, Routes: 4, PacketSize: 96, Templates: 4})
	got := 0
	deadline := time.Now().Add(3 * time.Second)
	for got == 0 && time.Now().Before(deadline) {
		peer.Send(tmpls[:4])
		if w.Wait(20 * time.Millisecond) {
			var f dataplane.Frame
			got += w.Sweep(dp, &f, 64)
			dp.Pool.FreeN(f.Buffers[:f.N])
		}
	}
	if got == 0 {
		t.Fatalf("no packet reached a sweep after the link came back up")
	}
}

func openPktioPort(t *testing.T, name string, opts ...pktafp.Option) *pktio.Port {
	t.Helper()
	dev, err := pktafp.Open(name, append([]pktafp.Option{pktafp.WithQueues(1)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	p := pktio.NewPort(name, dev)
	t.Cleanup(func() { p.Close() })
	return p
}

func openPeer(t *testing.T, name string) *afpacket.Handle {
	t.Helper()
	peer, err := afpacket.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	return peer
}

// TestWaitDoesNotSpinOnADownPort covers the three waits the adapter has: a
// single Port (the multi-queue workers), a MultiPort's combined park, and
// both again on the low-latency ring, which the single-worker shape uses.
func TestWaitDoesNotSpinOnADownPort(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()()
	for _, tc := range []struct {
		name  string
		multi bool
		low   bool
	}{
		{"port", false, false},
		{"multiport", true, false},
		{"port-lowlatency", false, true},
		{"multiport-lowlatency", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const a, b = "pktdown0", "pktdown1"
			set := downVeth(t, a, b)
			peer := openPeer(t, b)
			var opts []pktafp.Option
			if tc.low {
				opts = append(opts, pktafp.WithLowLatency())
			}
			p := openPktioPort(t, a, opts...)
			var w waiter = p
			if tc.multi {
				mp := pktio.NewMultiPort(p)
				if tc.low && p.HoldUnderLoad() {
					mp.Hold = pktio.DefaultHold
				}
				w = mp
			}
			checkDownThenUp(t, w, set, peer)
			if p.RxSocketErrors != 0 {
				t.Errorf("a link gone down was counted as %d socket errors", p.RxSocketErrors)
			}
		})
	}
}

// TestMultiPortWaitWithAWakeDescriptor: the combined park with a wake
// descriptor beside the down port, as every worker has. The wake still
// ends the wait at once.
func TestMultiPortWaitWithAWakeDescriptor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "pktdown2", "pktdown3"
	set := downVeth(t, a, b)
	peer := openPeer(t, b)
	p := openPktioPort(t, a)
	mp := pktio.NewMultiPort(p)
	efd, _, errno := syscall.Syscall(syscall.SYS_EVENTFD2, 0, syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	defer syscall.Close(int(efd))
	mp.AddWaitFD(int(efd))
	set(false)
	time.Sleep(50 * time.Millisecond)
	// A kick while the link is down ends the wait at once.
	one := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	syscall.Write(int(efd), one)
	t0 := time.Now()
	if !mp.Wait(500 * time.Millisecond) {
		t.Fatalf("a kicked wake descriptor did not end the wait")
	}
	if el := time.Since(t0); el > 100*time.Millisecond {
		t.Fatalf("the kicked wait took %v", el)
	}
	var buf [8]byte
	syscall.Read(int(efd), buf[:])
	checkDownThenUp(t, mp, set, peer)
}

// rusageThread is RUSAGE_THREAD: the usage of the calling thread alone.
const rusageThread = 1
