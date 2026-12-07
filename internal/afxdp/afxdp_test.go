package afxdp_test

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestVethForwardXDP mirrors the afpacket/afpacketmmap loopback tests over
// the AF_XDP backend in generic (SKB) mode on a veth pair: templates go in
// one end via plain AF_PACKET, the XSK-bound forwarder rewrites and returns
// them, the peer verifies TTL-63 packets. Correctness only — generic-mode
// veth performance is explicitly not representative (docs/DESIGN-AFXDP.md).
// Requires root.
func TestVethForwardXDP(t *testing.T) { testVethForwardXDP(t, false) }

// TestVethForwardXDPUmemPool runs the same loopback through the zero-copy
// RX path: the dataplane's pool IS the UMEM, the graph rewrites packets in
// place, and freed frames must recycle back to the fill ring (the test
// pushes multiple bursts, so a recycling leak would stall receive).
func TestVethForwardXDPUmemPool(t *testing.T) { testVethForwardXDP(t, true) }

func testVethForwardXDP(t *testing.T, umemPool bool) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW/CAP_BPF + ip link)")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	const a, b = "teraxdp0", "teraxdp1"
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

	peer, err := afpacket.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetTimeout(2 * time.Second)

	port, err := afxdp.Open(a, afxdp.Config{Generic: true, TxReuseRxFrames: umemPool})
	if err != nil {
		t.Fatal(err)
	}
	mp := afxdp.NewMultiPort(port)
	defer mp.Close()
	if zc, err := port.ZeroCopy(); err == nil && zc {
		t.Log("unexpected: zero-copy granted on veth")
	}

	fwdCfg := dataplane.Config{Routes: 4, Outputs: 1}
	if umemPool {
		fwdCfg.Pool = port.UmemPool()
	}
	dp := dataplane.NewForwarder(fwdCfg)
	dp.Sink = mp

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
		dp.RunVector(mp, 64, 100)
	}
	if dp.TxPackets == 0 {
		t.Fatalf("nothing forwarded: rx=%d drops=%v txdrop=%d",
			dp.RxPackets, dp.Drops, port.TxDropped)
	}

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
	st, _ := port.Stats() // syscall counts come from the library
	if rewritten == 0 {
		t.Fatalf("no rewritten packets received back (fwd tx=%d kicks=%d)",
			dp.TxPackets, st.Kicks)
	}
	t.Logf("forwarded %d (kicks %d, polls %d, %.1f pkts/poll); %d rewritten verified back",
		dp.TxPackets, st.Kicks, st.Polls, st.PacketsPerPoll(), rewritten)
}
