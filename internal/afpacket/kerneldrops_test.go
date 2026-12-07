package afpacket_test

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestKernelDropsCumulative pins the KernelDrops CONTRACT: the kernel resets
// tp_drops on every read, but the Handle accumulates the deltas, so callers
// see a monotonic total. (The afxdp Port's kernel counters are cumulative in
// the kernel itself; the runner treats both uniformly and an accidental
// return to delta semantics here would silently halve reported loss.)
func TestKernelDropsCumulative(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "terakd0", "terakd1"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "type", "veth", "peer", "name", b)
	defer exec.Command("ip", "link", "del", a).Run()
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	time.Sleep(100 * time.Millisecond)

	h, err := afpacket.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// A raw sender on the peer side. The handle never reads, so its socket
	// receive queue fills and the kernel starts counting tp_drops.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	idx, err := ifIndex(a)
	if err != nil {
		t.Fatal(err)
	}
	sa := &unix.SockaddrLinklayer{Ifindex: idx}
	pkt := make([]byte, 300)
	for i := 0; i < 12; i++ {
		pkt[i] = 0x02 // dst+src MAC, locally administered junk
	}
	pkt[12], pkt[13] = 0x08, 0x00 // IPv4 ethertype (contents irrelevant)

	flood := func(n int) {
		for i := 0; i < n; i++ {
			unix.Sendto(fd, pkt, 0, sa)
		}
		time.Sleep(50 * time.Millisecond) // let the kernel account the drops
	}

	// Open sets an 8MB SO_RCVBUF; at ~768B truesize per queued skb the queue
	// holds ~20k packets, so 60k guarantees overflow.
	flood(60000)
	d1, err := h.KernelDrops()
	if err != nil {
		t.Fatal(err)
	}
	if d1 == 0 {
		t.Skip("no kernel drops produced (large rcvbuf?); cannot exercise the contract")
	}
	// No traffic between the calls: a cumulative counter repeats its value,
	// the old delta semantics would report ~0 here.
	d2, err := h.KernelDrops()
	if err != nil {
		t.Fatal(err)
	}
	if d2 < d1 {
		t.Fatalf("KernelDrops went backwards: %d then %d (delta semantics leaked back?)", d1, d2)
	}
	flood(30000)
	d3, err := h.KernelDrops()
	if err != nil {
		t.Fatal(err)
	}
	if d3 < d2 {
		t.Fatalf("KernelDrops not monotonic: %d then %d", d2, d3)
	}
	if d3 == 0 {
		t.Fatal("cumulative total lost")
	}
}

func ifIndex(name string) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	req, err := unix.NewIfreq(name)
	if err != nil {
		return 0, err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFINDEX, req); err != nil {
		return 0, err
	}
	return int(req.Uint32()), nil
}
