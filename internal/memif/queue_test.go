package memif

import (
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

func openMasterQueues(t *testing.T, name string, queues int) *Port {
	t.Helper()
	sock := filepath.Join(t.TempDir(), name+".sock")
	p, err := Open(Config{Name: name, Socket: sock, Mode: ModeEthernet, Queues: queues})
	if err != nil {
		t.Fatalf("open master: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func connectPeerQueues(t *testing.T, sock string, queues int) *Peer {
	t.Helper()
	pr, err := Connect(PeerConfig{Socket: sock, Mode: ModeEthernet, Log2RingSize: 8, Queues: queues})
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	t.Cleanup(func() { pr.Close() })
	return pr
}

// tagged is a frame whose TTL names the ring it was sent on.
func tagged(ring int) []byte {
	return v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9}, 0x0a000001, 0x0a000002, byte(10+ring))
}

// m2sCount is how many frames the master has published on the peer's M2S
// ring i and the peer has not yet consumed.
func (pr *Peer) m2sCount(i int) int { return int(pr.q[i].m2s.loadTail() - pr.q[i].m2sTailSeen) }

// TestQueuePerRing: with a ring pair per queue, queue q reads S2M ring q and
// nothing else, and writes M2S ring q, with no lock.
func TestQueuePerRing(t *testing.T) {
	const n = 4
	p := openMasterQueues(t, "mq", n)
	pr := connectPeerQueues(t, p.Socket(), n)
	waitConnected(t, p)
	if pr.Queues() != n {
		t.Fatalf("peer opened %d ring pairs, want %d", pr.Queues(), n)
	}
	if c := p.conn.Load(); c.txShared || len(c.rxRings) != n || len(c.txRings) != n {
		t.Fatalf("conn: %d rx, %d tx rings, shared %v; want %d, %d, false",
			len(c.rxRings), len(c.txRings), c.txShared, n, n)
	}
	// TxBurst rotates: burst i lands on S2M ring i.
	for i := 0; i < n; i++ {
		fr := tagged(i)
		if pr.TxBurst(1, func(_ int, b []byte) int { return copy(b, fr) }) != 1 {
			t.Fatalf("TxBurst %d sent nothing", i)
		}
	}
	for q := 0; q < n; q++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		dp.SetWorkerID(q)
		f := dp.GetFrame()
		if got := p.Queue(q).Read(dp, f, 16); got != 1 {
			t.Fatalf("queue %d read %d frames, want exactly its own ring's 1", q, got)
		}
		b := dp.Pool.Bytes(f.Buffers[0], dp.Pool.Meta(f.Buffers[0]))
		if ttl := int(b[14+8]) - 10; ttl != q {
			t.Fatalf("queue %d read the frame sent on ring %d", q, ttl)
		}
		p.Queue(q).Write(dp, f)
		for i := 0; i < n; i++ {
			want := 0
			if i == q {
				want = 1
			}
			if got := pr.m2sCount(i); got != want {
				t.Fatalf("after queue %d wrote: M2S ring %d holds %d, want %d", q, i, got, want)
			}
		}
		if got := pr.DrainCount(); got != 1 {
			t.Fatalf("peer drained %d, want 1", got)
		}
	}
}

// TestQueueFewerPeerRings: a peer may open fewer rings than the interface has
// queues (it is the peer's choice, as in VPP). Every queue still transmits --
// on ring q mod n, under that ring's lock -- and nothing is lost when all of
// them write at once. Run under -race this is also the test of the lock.
func TestQueueFewerPeerRings(t *testing.T) {
	const queues, rings, each = 4, 2, 50
	p := openMasterQueues(t, "mqfew", queues)
	pr := connectPeerQueues(t, p.Socket(), rings)
	waitConnected(t, p)
	if c := p.conn.Load(); !c.txShared {
		t.Fatal("two rings for four queues not marked shared")
	}
	var wg sync.WaitGroup
	for q := 0; q < queues; q++ {
		wg.Add(1)
		go func(q int) {
			defer wg.Done()
			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
			dp.SetWorkerID(q)
			for i := 0; i < each; i++ {
				f := dp.GetFrame()
				id, _ := dp.Pool.Alloc()
				fr := tagged(q)
				copy(dp.Pool.Data(id)[dataplane.Headroom:], fr)
				dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(fr)), 0)
				f.Buffers[0], f.N = id, 1
				p.Queue(q).Write(dp, f)
			}
		}(q)
	}
	wg.Wait()
	// 4 x 50 = 200 frames, 100 per ring, inside a 256-slot ring: none dropped.
	for i := 0; i < rings; i++ {
		if got := pr.m2sCount(i); got != queues/rings*each {
			t.Errorf("M2S ring %d holds %d, want %d", i, got, queues/rings*each)
		}
	}
	if d := p.TxDrops(); d != 0 {
		t.Errorf("TxDrops = %d, want 0", d)
	}
	// Queues above the peer's S2M rings have nothing to read and say so.
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	if got := p.Queue(3).Read(dp, dp.GetFrame(), 16); got != 0 || p.Queue(3).Pending() {
		t.Errorf("queue 3 with no S2M ring read %d", got)
	}
}

// TestQueueRingCeiling: HELLO advertises one ring per queue, a well-behaved
// peer clamps to it, and the master refuses a peer that ignores it -- a ring
// above the last queue would have no worker reading it.
func TestQueueRingCeiling(t *testing.T) {
	p := openMasterQueues(t, "mqceil", 4)
	if pr := connectPeerQueues(t, p.Socket(), 8); pr.Queues() != 4 {
		t.Fatalf("peer opened %d ring pairs against a 4-queue master", pr.Queues())
	}

	p2 := openMasterQueues(t, "mqceil2", 4)
	mc := rawDial(t, p2.Socket())
	defer mc.close()
	doInit(t, mc, 0)
	const regionSize = 1 << 16
	rfd := hostileMemfd(t, regionSize)
	if err := mc.send((&AddRegion{Index: 0, Size: regionSize}).encode(), rfd); err != nil {
		t.Fatal(err)
	}
	unix.Close(rfd)
	mc.recv() // ack
	accepted := 0
	for i := 0; i < 8; i++ {
		evfd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		err = mc.send((&AddRing{S2M: true, Index: uint16(i), Region: 0, Offset: 0, Log2RingSize: 8}).encode(), evfd)
		unix.Close(evfd)
		if err != nil {
			break
		}
		buf, _, rerr := mc.recv()
		if rerr != nil || msgTypeOf(buf) != MsgAck {
			break
		}
		accepted++
	}
	if accepted != 4 {
		t.Errorf("accepted %d S2M rings on a 4-queue master, want 4", accepted)
	}
}

// TestTxBurstSteered: each frame lands on the ring it is steered to, in
// order, and a full ring stops the burst there, so the count is a prefix.
func TestTxBurstSteered(t *testing.T) {
	p := openMasterQueues(t, "steer", 4)
	pr := connectPeerQueues(t, p.Socket(), 4)
	waitConnected(t, p)
	ringOf := func(i int) int { return i % 2 } // rings 0 and 1 only
	fill := func(i int, b []byte) int { return copy(b, tagged(i%2)) }
	if got := pr.TxBurstSteered(10, ringOf, fill); got != 10 {
		t.Fatalf("sent %d of 10", got)
	}
	for q, want := range []int{5, 5, 0, 0} {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		f := dp.GetFrame()
		if got := p.Queue(q).Read(dp, f, 64); got != want {
			t.Fatalf("queue %d read %d, want %d", q, got, want)
		}
		dp.Pool.FreeN(f.Buffers[:f.N])
	}
	// Fill ring 0 (256 slots; the master consumed the first five) and ask
	// for more: the burst stops at the first frame that would overflow it.
	if got := pr.TxBurstSteered(300, func(int) int { return 0 }, fill); got != 256 {
		t.Fatalf("sent %d into a 256-slot ring, want 256", got)
	}
	if got := pr.TxBurstSteered(5, func(i int) int { return 1 - i }, fill); got != 1 {
		t.Fatalf("sent %d with ring 0 full and frame 1 steered there, want 1 (frame 0 to ring 1)", got)
	}
}
