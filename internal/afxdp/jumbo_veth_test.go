package afxdp_test

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestVethForwardXDPJumbo pins the multi-buffer socket: a 9000-byte frame
// on a 4096-byte chunk crosses the RX ring as three chained descriptors,
// is gathered into ONE jumbo-tier pool buffer, forwarded, and scattered
// back over three TX chunks -- and comes out the far end byte-for-byte,
// TTL decremented. Then a frame the pool cannot hold is dropped whole and
// counted (RxOversize), never delivered short. Generic mode on a veth, so
// this is correctness only. Requires root.
func TestVethForwardXDPJumbo(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW/CAP_BPF + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "teraxdpj0", "teraxdpj1"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "type", "veth", "peer", "name", b)
	defer exec.Command("ip", "link", "del", a).Run()
	// 9500: room for the oversize case below (pool buffer 9344-64 = 9280).
	run("link", "set", a, "mtu", "9500")
	run("link", "set", b, "mtu", "9500")
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	time.Sleep(100 * time.Millisecond)

	peer, err := afpacket.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetTimeout(2 * time.Second)

	port, err := afxdp.Open(a, afxdp.Config{Generic: true, FrameSize: 4096, MultiBuffer: true})
	if err != nil {
		t.Skipf("multi-buffer socket unavailable: %v", err)
	}
	mp := afxdp.NewMultiPort(port)
	defer mp.Close()
	if !port.MultiBuffer() {
		t.Fatal("socket did not come up multi-buffer")
	}
	if port.MaxFrame() != 0 {
		t.Fatalf("MaxFrame %d on a multi-buffer port: the pool bounds it, want 0", port.MaxFrame())
	}

	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1, BufSize: 9344})
	dp.Sink = mp
	dp.SetInterfaceMTU(0, 9216)

	// One well-formed 9000-byte IPv4 packet: a template's headers, then a
	// payload that cannot be mistaken for a fragment of itself.
	const size = 9000
	jumbo := make([]byte, size)
	tmpl := memio.Templates(memio.Config{Flows: 1, Routes: 4, PacketSize: size, Templates: 1})[0]
	copy(jumbo, tmpl)
	for i := 34; i < size; i++ {
		jumbo[i] = byte(i * 7)
	}

	const count = 20
	sent := 0
	for i := 0; i < count; i++ {
		sent += peer.Send([][]byte{jumbo})
	}
	if sent == 0 {
		t.Skip("could not send a 9000-byte frame on the veth")
	}
	deadline := time.Now().Add(5 * time.Second)
	for dp.RxPackets < uint64(sent) && time.Now().Before(deadline) {
		dp.RunVector(mp, 64, 100)
	}
	if port.RxOversize != 0 || port.TxOversize != 0 {
		t.Fatalf("rx-oversize %d tx-oversize %d: a 9000-byte frame must fit the jumbo tier whole",
			port.RxOversize, port.TxOversize)
	}
	if dp.TxPackets == 0 {
		t.Fatalf("nothing forwarded: rx=%d drops=%v txdrop=%d", dp.RxPackets, dp.Drops, port.TxDropped)
	}

	bufs := make([][]byte, 64)
	for i := range bufs {
		bufs[i] = make([]byte, 16384)
	}
	lens := make([]int, 64)
	back := 0
	for back == 0 && time.Now().Before(deadline) {
		n := peer.Receive(bufs, lens)
		for i := 0; i < n; i++ {
			p := bufs[i][:lens[i]]
			if len(p) != size || p[12] != 0x08 || p[13] != 0x00 || p[14+8] != 63 {
				continue
			}
			if !dataplane.ChecksumValid(p[14:34]) {
				t.Fatal("forwarded jumbo has an invalid IPv4 checksum")
			}
			if !bytes.Equal(p[34:], jumbo[34:]) {
				t.Fatal("forwarded jumbo's payload differs from what was sent: the chain was not gathered or scattered in order")
			}
			back++
		}
	}
	if back == 0 {
		t.Fatalf("no 9000-byte frame came back whole (fwd tx=%d txdrop=%d)", dp.TxPackets, port.TxDropped)
	}
	t.Logf("forwarded %d jumbos, %d verified whole at the peer (tx bytes %d)", dp.TxPackets, back, port.TxBytes)

	// A frame past the pool buffer: gathered nowhere, dropped whole.
	over := make([]byte, 9300)
	copy(over, jumbo)
	rx0, tx0 := dp.RxPackets, dp.TxPackets
	if peer.Send([][]byte{over}) != 1 {
		t.Skip("could not send a 9300-byte frame on the veth")
	}
	deadline = time.Now().Add(2 * time.Second)
	for port.RxOversize == 0 && time.Now().Before(deadline) {
		dp.RunVector(mp, 64, 100)
	}
	if port.RxOversize != 1 {
		t.Fatalf("rx-oversize %d after a 9300-byte frame into a 9344-byte pool, want 1 (rx=%d)",
			port.RxOversize, dp.RxPackets-rx0)
	}
	if dp.TxPackets != tx0 {
		t.Fatalf("%d packets forwarded from an oversize frame; it must never be delivered short", dp.TxPackets-tx0)
	}
}

// Every queue of a multi-queue fleet carries the multi-buffer bind, and
// reports the pool -- not the chunk -- as its bound. (The single-queue Open
// and OpenMulti build their option lists separately; this pins the second.)
func TestOpenMultiIsMultiBuffer(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW/CAP_BPF + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "teraxdpm0", "teraxdpm1"
	exec.Command("ip", "link", "del", a).Run()
	if out, err := exec.Command("ip", "link", "add", a, "numrxqueues", "2", "numtxqueues", "2",
		"type", "veth", "peer", "name", b, "numrxqueues", "2", "numtxqueues", "2").CombinedOutput(); err != nil {
		t.Fatalf("ip link add: %v: %s", err, out)
	}
	defer exec.Command("ip", "link", "del", a).Run()
	exec.Command("ip", "link", "set", a, "up").Run()
	exec.Command("ip", "link", "set", b, "up").Run()

	ports, closeAll, err := afxdp.OpenMulti(a, 2, afxdp.Config{Generic: true, FrameSize: 4096, MultiBuffer: true})
	if err != nil {
		t.Skipf("multi-buffer fleet unavailable: %v", err)
	}
	defer closeAll()
	for _, p := range ports {
		if !p.MultiBuffer() || p.MaxFrame() != 0 {
			t.Fatalf("queue %d: multi-buffer %v, MaxFrame %d; want true and 0 on every queue",
				p.Queue(), p.MultiBuffer(), p.MaxFrame())
		}
	}
}

// A chain of chunks is not one buffer: multi-buffer and in-place transmit
// are refused together, before any NIC state is touched (so no root, and no
// interface, is needed to see it).
func TestMultiBufferExcludesInPlace(t *testing.T) {
	_, err := afxdp.Open("teranosuch0", afxdp.Config{MultiBuffer: true, TxReuseRxFrames: true})
	if err == nil || !strings.Contains(err.Error(), "exclusive") {
		t.Fatalf("Open(multi-buffer + in-place) = %v, want the exclusivity error", err)
	}
	_, _, err = afxdp.OpenMulti("teranosuch0", 2, afxdp.Config{MultiBuffer: true, TxReuseRxFrames: true})
	if err == nil || !strings.Contains(err.Error(), "exclusive") {
		t.Fatalf("OpenMulti(multi-buffer + in-place) = %v, want the exclusivity error", err)
	}
}
