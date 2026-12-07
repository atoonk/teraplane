package pktio_test

import (
	"bytes"
	"os"
	"os/exec"
	"testing"
	"time"

	pktafp "github.com/atoonk/packetio/afpacket"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
	"github.com/atoonk/teraplane/internal/pktio"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestVethForward is the packetio adapter's twin of internal/afpacket's test
// of the same name: templates in one end of a veth pair, Read/forward/Write on
// the other through pktio.Port, and the packets must come back rewritten with
// a decremented TTL and a valid checksum.
//
// The far end is deliberately this tree's OWN afpacket handle rather than a
// second packetio device: it is the implementation the adapter has to remain
// interoperable with, so a difference in what either puts on the wire fails
// here rather than in a lab.
func TestVethForward(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	const a, b = "pktiotest0", "pktiotest1"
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

	dev, err := pktafp.Open(a, pktafp.WithQueues(1))
	if err != nil {
		t.Fatal(err)
	}
	fwdPort := pktio.NewPort(a, dev)
	defer fwdPort.Close()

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

// TestPortAccountsEveryFrame pins the ownership rule the adapter has to keep:
// every descriptor Receive hands out goes back to the pool, whether or not the
// dataplane had a buffer for it. A frame kept back leaks, and a receive queue
// that leaks frames slowly stops receiving -- which looks like a NIC problem,
// not a software one.
func TestPortAccountsEveryFrame(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "pktiotest2", "pktiotest3"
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

	dev, err := pktafp.Open(a, pktafp.WithQueues(1))
	if err != nil {
		t.Fatal(err)
	}
	p := pktio.NewPort(a, dev)
	defer p.Close()

	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
	free0 := dp.Pool.NumFree()

	tmpls := memio.Templates(memio.Config{Flows: 4, Routes: 4, PacketSize: 96, Templates: 4})
	peer.Send(tmpls)
	time.Sleep(200 * time.Millisecond)

	f := &dataplane.Frame{}
	deadline := time.Now().Add(3 * time.Second)
	for f.N == 0 && time.Now().Before(deadline) {
		p.Sweep(dp, f, 64)
	}
	if f.N == 0 {
		t.Skip("no frames arrived on the veth; nothing to account for")
	}
	// Received frames must carry headroom: a packet at offset zero cannot
	// take a longer egress link-layer header (the VLAN-push rewrite computes
	// a negative offset and corrupts memory), and offset zero also puts the
	// transmit copy into the 4 KiB-aliasing window that serialized it -- the
	// +134 ns/packet mystery this package's results file documents.
	if off := dp.Pool.Meta(f.Buffers[0]).DataOff; off < dataplane.Headroom {
		t.Fatalf("received frame has DataOff=%d, want >= %d of headroom", off, dataplane.Headroom)
	}
	// Hand every buffer back, then the pool must be exactly as it started.
	dp.Pool.FreeChainN(f.Buffers[:f.N])
	if got := dp.Pool.NumFree(); got != free0 {
		t.Fatalf("pool leaked: %d free at start, %d after returning %d buffers",
			free0, got, f.N)
	}
}

// TestOffloadReceiveLosesNothing pins the invariant the multi-buffer receive
// path broke: every packet taken out of the ring is either delivered to the
// graph or counted. It used to ask for max*maxChainDescs descriptors so a
// super-frame's whole run was certain to fit one call -- but on
// single-descriptor traffic a descriptor IS a packet, so a 256-packet vector
// pulled up to 512 packets out of the ring, delivered 256, and recycled the
// rest. Recycling a frame the kernel already handed over destroys the packet,
// and no counter moved: an operator saw a clean forwarder losing half a burst.
//
// The flood is deliberately far more than one vector holds, because the bug
// only appears once the ring holds more than the frame has room for.
func TestOffloadReceiveLosesNothing(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "pktiotest4", "pktiotest5"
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

	// The shipping geometry: GSO with multi-buffer receive over small frames.
	dev, err := pktafp.Open(a, pktafp.WithQueues(1), pktafp.WithGSO(),
		pktafp.WithMultiBuffer(), pktafp.WithFrameSize(4096), pktafp.WithFrames(8192))
	if err != nil {
		t.Skipf("multi-buffer receive unavailable: %v", err)
	}
	p := pktio.NewPort(a, dev)
	defer p.Close()
	if !p.MultiBufReceive() {
		t.Skip("device did not come up multi-buffer; nothing to pin")
	}

	// More than twice one vector, so the ring holds a surplus when the first
	// sweep runs -- which is exactly the condition that used to lose packets.
	const want = 3 * dataplane.MaxFrame
	tmpls := memio.Templates(memio.Config{Flows: 8, Routes: 4, PacketSize: 96, Templates: 8})
	sent := 0
	for sent < want {
		n := peer.Send(tmpls)
		if n == 0 {
			break
		}
		sent += n
	}
	if sent == 0 {
		t.Skip("could not put packets on the veth")
	}
	time.Sleep(300 * time.Millisecond)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
	got := 0
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f := &dataplane.Frame{}
		n := p.Sweep(dp, f, dataplane.MaxFrame)
		if n == 0 {
			if got >= sent {
				break
			}
			time.Sleep(20 * time.Millisecond)
			if p.Sweep(dp, f, dataplane.MaxFrame) == 0 {
				break
			}
			n = f.N
		}
		if n > dataplane.MaxFrame {
			t.Fatalf("one sweep returned %d packets, more than the %d asked for",
				n, dataplane.MaxFrame)
		}
		got += n
		dp.Pool.FreeChainN(f.Buffers[:f.N])
	}

	// Every packet the kernel accepted is delivered, or counted somewhere.
	accounted := uint64(got) + p.RxNoBuffer + p.RxOversize + p.RxMalformed +
		p.KernelDrops()
	if accounted < uint64(sent) {
		t.Fatalf("silent loss: sent %d, delivered %d, counted %d (no_buffer=%d "+
			"oversize=%d malformed=%d kernel=%d) -- %d packets vanished",
			sent, got, accounted-uint64(got), p.RxNoBuffer, p.RxOversize,
			p.RxMalformed, p.KernelDrops(), uint64(sent)-accounted)
	}
}

// TestOffloadReceiveLinearizesUnmarkedChain pins the second half: a packet
// too big for one region frame that the kernel did NOT segment (a jumbo
// frame; gso_type NONE) is gathered into ONE pool buffer when the pool's
// tier holds it, and dropped and counted when it does not -- never assembled
// into a chain.
//
// GSOType is the graph's only chain discriminator, so a chain whose head says
// zero is a packet the rest of the tree cannot see: it goes out head-only,
// truncated on the wire, and is freed as a single buffer, leaking its tails
// until the pool runs dry. This is what the native backend does with a frame
// too big for one buffer, and the two paths must agree.
func TestOffloadReceiveLinearizesUnmarkedChain(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "pktiotest6", "pktiotest7"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "type", "veth", "peer", "name", b)
	defer exec.Command("ip", "link", "del", a).Run()
	run("link", "set", a, "mtu", "9000")
	run("link", "set", b, "mtu", "9000")
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	time.Sleep(100 * time.Millisecond)

	peer, err := afpacket.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	dev, err := pktafp.Open(a, pktafp.WithQueues(1), pktafp.WithGSO(),
		pktafp.WithMultiBuffer(), pktafp.WithFrameSize(4096), pktafp.WithFrames(1024))
	if err != nil {
		t.Skipf("multi-buffer receive unavailable: %v", err)
	}
	p := pktio.NewPort(a, dev)
	defer p.Close()
	if !p.MultiBufReceive() {
		t.Skip("device did not come up multi-buffer; nothing to pin")
	}

	// One 6000-byte frame: larger than the 4032 usable bytes of a receive
	// frame, and no GSO type, because nothing segmented it.
	jumbo := make([]byte, 6000)
	tmpls := memio.Templates(memio.Config{Flows: 1, Routes: 1, PacketSize: 96, Templates: 1})
	copy(jumbo, tmpls[0]) // a well-formed header, then payload
	for i := len(tmpls[0]); i < len(jumbo); i++ {
		jumbo[i] = byte(i)
	}

	for _, tc := range []struct {
		name    string
		bufSize int
		fits    bool
	}{
		{"default-tier-drops", 2048, false},
		{"jumbo-tier-linearizes", 9344, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if n := peer.Send([][]byte{jumbo}); n != 1 {
				t.Skipf("could not send a 6000-byte frame (sent %d)", n)
			}
			time.Sleep(300 * time.Millisecond)

			dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1, BufSize: tc.bufSize})
			free0 := dp.Pool.NumFree()
			over0 := p.RxOversize
			f := &dataplane.Frame{}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && f.N == 0 && p.RxOversize == over0 {
				p.Sweep(dp, f, dataplane.MaxFrame)
			}
			// Nothing the graph cannot describe may reach it: a delivered
			// buffer that spans several must say so in the one field
			// everything else reads.
			for i := 0; i < f.N; i++ {
				id := f.Buffers[i]
				if m := dp.Pool.Meta(id); m.GSOType == 0 && dp.Pool.Total(id) > int(m.Length) {
					t.Fatalf("a chain of %d bytes reached the graph with GSOType=0 and "+
						"Length=%d: the rest of the tree will treat it as one buffer",
						dp.Pool.Total(id), m.Length)
				}
			}
			if f.N == 0 && p.RxOversize == over0 {
				t.Skip("the jumbo frame never arrived; nothing to pin")
			}
			if !tc.fits {
				if p.RxOversize == over0 {
					t.Fatalf("the unsegmented jumbo frame was accepted (%d packets) by a %d-byte pool, "+
						"want it dropped and counted in RxOversize", f.N, tc.bufSize)
				}
			} else {
				if p.RxOversize != over0 {
					t.Fatalf("a %d-byte pool counted %d oversize: want the frame gathered whole",
						tc.bufSize, p.RxOversize-over0)
				}
				// The kernel chats on a fresh veth (MLD, RS), so pick the
				// jumbo out by size rather than expecting it alone.
				found := false
				for i := 0; i < f.N; i++ {
					id := f.Buffers[i]
					m := dp.Pool.Meta(id)
					got := dp.Pool.Data(id)[m.DataOff : int(m.DataOff)+int(m.Length)]
					if len(got) == len(jumbo) {
						if !bytes.Equal(got, jumbo) {
							t.Fatal("linearized frame differs from what was sent")
						}
						found = true
					}
				}
				if !found {
					t.Fatalf("no %d-byte frame among the %d delivered", len(jumbo), f.N)
				}
			}
			dp.Pool.FreeChainN(f.Buffers[:f.N])
			if got := dp.Pool.NumFree(); got != free0 {
				t.Fatalf("pool leaked: %d free at start, %d after", free0, got)
			}
		})
	}
}
