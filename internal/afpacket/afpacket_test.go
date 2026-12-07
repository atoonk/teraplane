package afpacket_test

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestVethForward runs the full forwarder over a private veth pair: send
// templates in one end, Read/forward/Write on the other, verify the packets
// come back rewritten. Requires root; skipped otherwise.
func TestVethForward(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	const a, b = "teratest0", "teratest1"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run() // stale pair from a crashed run
	run("link", "add", a, "type", "veth", "peer", "name", b)
	defer exec.Command("ip", "link", "del", a).Run()
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	time.Sleep(100 * time.Millisecond) // carrier up

	peer, err := afpacket.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetTimeout(2 * time.Second)

	fwdPort, err := afpacket.Open(a)
	if err != nil {
		t.Fatal(err)
	}
	defer fwdPort.Close()
	fwdPort.SetTimeout(2 * time.Second)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
	dp.Sink = fwdPort // forward back out the same interface

	const count = 500
	tmpls := memio.Templates(memio.Config{Flows: 8, Routes: 4, PacketSize: 96, Templates: 8})
	go func() {
		batch := make([][]byte, 0, 50)
		for sent := 0; sent < count; {
			batch = batch[:0]
			for i := 0; i < 50; i++ {
				batch = append(batch, tmpls[(sent+i)%len(tmpls)])
			}
			sent += peer.Send(batch)
			time.Sleep(time.Millisecond)
		}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for dp.RxPackets < count && time.Now().Before(deadline) {
		dp.RunVector(fwdPort, 64, 100)
	}
	if dp.TxPackets == 0 {
		t.Fatalf("nothing forwarded: rx=%d drops=%v", dp.RxPackets, dp.Drops)
	}

	// The peer should now receive TTL-63 rewritten packets.
	bufs := make([][]byte, 256)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	lens := make([]int, 256)
	rewritten := 0
	for rewritten == 0 && time.Now().Before(deadline) {
		n := peer.Receive(bufs, lens)
		for i := 0; i < n; i++ {
			p := bufs[i]
			if lens[i] >= 34 && p[12] == 0x08 && p[13] == 0x00 && p[14+8] == 63 {
				if !dataplane.ChecksumValid(p[14:34]) {
					t.Fatal("forwarded packet has invalid checksum")
				}
				rewritten++
			}
		}
	}
	if rewritten == 0 {
		t.Fatalf("no rewritten packets received back (fwd tx=%d)", dp.TxPackets)
	}
	t.Logf("forwarded %d, received %d rewritten back", dp.TxPackets, rewritten)
}
