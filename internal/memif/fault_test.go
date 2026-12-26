package memif

import (
	"bytes"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/shmguard/shmtest"
)

// Tests of a peer whose shared memory goes away: it truncates the file, and
// the master's next access to a page that is gone faults.

func connectUnsealed(t *testing.T, p *Port, cfg PeerConfig) *Peer {
	t.Helper()
	cfg.Socket, cfg.ID, cfg.Mode, cfg.Unsealed = p.Socket(), p.cfg.ID, ModeEthernet, true
	if cfg.Log2RingSize == 0 {
		cfg.Log2RingSize = 8
	}
	pr, err := Connect(cfg)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { pr.Close() })
	return pr
}

func debugDP(worker int) *dataplane.Dataplane {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1, PoolSize: 1024})
	dp.Pool.EnableDebug()
	dp.SetWorkerID(worker)
	return dp
}

// bigFrame is a frame of n bytes, every one of them from seq, so that a frame
// which is short, mixed or overwritten shows.
func bigFrame(n, seq int) []byte {
	return bytes.Repeat([]byte{byte(seq + 1)}, n)
}

// txBatch puts n frames of ln bytes in pool buffers.
func txBatch(t *testing.T, dp *dataplane.Dataplane, n, ln int) []dataplane.BufferID {
	t.Helper()
	ids := make([]dataplane.BufferID, n)
	for i := range ids {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool empty")
		}
		copy(dp.Pool.Data(id)[dataplane.Headroom:], bigFrame(ln, i))
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), 0)
		ids[i] = id
	}
	return ids
}

// pageSize is what a file can be cut at.
var pageSize = os.Getpagesize()

// splitBuffer moves r's buffers so that a page begins in the middle of slot
// k's, whatever the page size, and returns where: a file cut there keeps k
// buffers whole. It comes before anything is written to the buffers.
func splitBuffer(pr *Peer, r *ring, k int) (cut int64) {
	at := int(r.descOffset(uint16(k))) + pr.bufSize/2
	page := (at + pageSize - 1) &^ (pageSize - 1)
	for s := 0; s < pr.ringSize; s++ {
		r.setDesc(uint16(s), 0, r.descOffset(uint16(s))+uint32(page-at), uint32(pr.bufSize), 0)
	}
	return int64(page)
}

// gone waits for the connection to be retired, and checks that it was one
// fault, said once, that nothing panicked and that the link fell once.
func gone(t *testing.T, p *Port, log *logged, gen uint64) {
	t.Helper()
	eventually(t, "the connection is retired", func() bool { up, _ := p.LinkState(); return !up && !p.Connected() })
	eventually(t, "the fault is logged", func() bool { return log.faults(p.cfg.Name) == 1 })
	if n := p.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
	if n := p.Panics(); n != 0 {
		t.Errorf("Panics = %d, want 0", n)
	}
	if up, g := p.LinkState(); up || g != gen {
		t.Errorf("link up=%v gen=%d, want down in generation %d", up, g, gen)
	}
}

func full(t *testing.T, dp *dataplane.Dataplane) {
	t.Helper()
	if n, want := dp.Pool.NumFree(), dp.Pool.Cap(); n != want {
		t.Errorf("pool has %d of %d buffers free", n, want)
	}
}

func armed() bool {
	v := debug.SetPanicOnFault(true)
	debug.SetPanicOnFault(v)
	return v
}

// TestRxFaultKeepsWhatWasDelivered: two interfaces fill one frame and the
// second one's memory goes away part way through its batch. The first
// interface's packets and the second one's completed packets are in the
// frame, whole and once each; the buffer being filled is back in the pool.
func TestRxFaultKeepsWhatWasDelivered(t *testing.T) {
	const ln, whole = 1500, 9
	log := captureLog(t)
	a, b := openMaster(t, "a", 0), openMaster(t, "b", 0)
	pa, pb := connectPeer(t, a.Socket(), 0), connectUnsealed(t, b, PeerConfig{})
	waitGen(t, a, 1)
	waitGen(t, b, 1)
	cut := splitBuffer(pb, pb.q[0].s2m, whole)
	for i := 0; i < 5; i++ {
		if err := pa.Inject(bigFrame(ln, 100+i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		if err := pb.Inject(bigFrame(ln, i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := pb.Truncate(cut); err != nil {
		t.Fatal(err)
	}
	dp := debugDP(1)
	mp := NewMultiPort(a, b)
	f := dp.GetFrame()
	if n := mp.Read(dp, f, 64); n != 5+whole || f.N != n {
		t.Fatalf("Read = %d with %d in the frame, want 5 + %d", n, f.N, whole)
	}
	seen := map[dataplane.BufferID]bool{}
	for i := 0; i < f.N; i++ {
		id := f.Buffers[i]
		if seen[id] {
			t.Fatalf("buffer %d is in the frame twice", id)
		}
		seen[id] = true
		want, from := bigFrame(ln, 100+i), uint16(0)
		if i >= 5 {
			want, from = bigFrame(ln, i-5), 1
		}
		m := dp.Pool.Meta(id)
		if !bytes.Equal(dp.Pool.Bytes(id, m), want) || m.InputIf != from {
			t.Fatalf("packet %d is not the one sent (from %d)", i, m.InputIf)
		}
	}
	if used := dp.Pool.Cap() - dp.Pool.NumFree(); used != f.N {
		t.Fatalf("%d buffers in use, %d in the frame", used, f.N)
	}
	dp.Pool.FreeN(f.Buffers[:f.N]) // a second free of one of them panics
	full(t, dp)
	if armed() {
		t.Error("the worker is left armed")
	}
	gone(t, b, log, 1)
	if up, _ := a.LinkState(); !up || a.PeerFaults() != 0 {
		t.Error("the other interface was touched")
	}
	f.N = 0
	if n := mp.Read(dp, f, 64); n != 0 {
		t.Errorf("a further Read returned %d", n)
	}
}

// TestTxFaultFreesTheBatchOnce: the memory goes away while a batch is copied
// into it. The batch was never published, so all of it is dropped, and freed
// once.
func TestTxFaultFreesTheBatchOnce(t *testing.T) {
	const ln, n = 1500, 20
	log := captureLog(t)
	p := openMaster(t, "m0", 0)
	pr := connectUnsealed(t, p, PeerConfig{})
	waitGen(t, p, 1)
	if err := pr.Truncate(splitBuffer(pr, pr.q[0].m2s, 9)); err != nil {
		t.Fatal(err)
	}
	dp := debugDP(1)
	p.writeIDs(dp, txBatch(t, dp, n, ln))
	full(t, dp)
	if d := p.TxDrops(); d != n {
		t.Errorf("TxDrops = %d, want %d", d, n)
	}
	if armed() {
		t.Error("the worker is left armed")
	}
	gone(t, p, log, 1)
}

// TestTxFaultWithSuperFrames: a batch with super-frames in it, which memif
// drops before it copies anything, still frees every buffer once when the
// copy of the rest faults.
func TestTxFaultWithSuperFrames(t *testing.T) {
	p := openMaster(t, "m0", 0)
	pr := connectUnsealed(t, p, PeerConfig{})
	waitGen(t, p, 1)
	if err := pr.Truncate(splitBuffer(pr, pr.q[0].m2s, 4)); err != nil {
		t.Fatal(err)
	}
	dp := debugDP(1)
	ids := txBatch(t, dp, 12, 1500)
	for _, i := range []int{0, 5, 11} {
		head, ok := dp.Pool.AllocChainFrom(bigFrame(6000, i))
		if !ok {
			t.Fatal("pool empty")
		}
		dp.Pool.Meta(head).GSOType = 1
		dp.Pool.Free(ids[i])
		ids[i] = head
	}
	p.writeIDs(dp, ids)
	full(t, dp)
	if d := p.TxDrops(); d != 12 {
		t.Errorf("TxDrops = %d, want 12", d)
	}
}

// TestSharedRingFault: two queues share a transmit ring. The one waiting for
// the ring's lock when the other found the memory gone writes nothing, frees
// its packets, and works again with the next peer.
func TestSharedRingFault(t *testing.T) {
	p := openMasterQueues(t, "mq", 2)
	pr := connectPeerQueues(t, p.Socket(), 1)
	waitGen(t, p, 1)
	c := p.conn.Load()
	if !c.txShared {
		t.Fatal("the ring is not shared")
	}
	// The first writer, inside the lock.
	if !c.acquire(1) {
		t.Fatal("acquire")
	}
	c.txLocks[0].Lock()
	dp := debugDP(2)
	ids := txBatch(t, dp, 8, 100)
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Queue(1).WriteIDs(dp, ids)
	}()
	eventually(t, "the second writer is in the connection", func() bool { return c.refs[2].n.Load() == 1 })
	time.Sleep(10 * time.Millisecond) // and at the lock
	p.connFaulted(c)
	c.txLocks[0].Unlock()
	<-done
	// The memory is still there, so what the second writer did in it shows.
	if n := pr.m2sCount(0); n != 0 {
		t.Errorf("the second writer put %d packets on a connection given up", n)
	}
	c.release(1)
	full(t, dp)
	if d := p.TxDrops(); d != 8 {
		t.Errorf("TxDrops = %d, want 8", d)
	}
	pr2 := connectPeerQueues(t, p.Socket(), 1)
	waitGen(t, p, 2)
	p.Queue(1).WriteIDs(dp, txBatch(t, dp, 8, 100))
	if n := pr2.m2sCount(0); n != 8 {
		t.Errorf("the next peer got %d packets, want 8", n)
	}
	full(t, dp)
	if n := p.PeerFaults(); n != 1 {
		t.Errorf("PeerFaults = %d, want 1", n)
	}
}

// TestSharedRingFaultReleasesTheLock: the writer that finds the memory gone
// holds the shared ring's lock, and another may be waiting for it.
func TestSharedRingFaultReleasesTheLock(t *testing.T) {
	log := captureLog(t)
	p := openMasterQueues(t, "mq", 2)
	pr := connectUnsealed(t, p, PeerConfig{Queues: 1})
	waitGen(t, p, 1)
	c := p.conn.Load()
	if err := pr.Truncate(0); err != nil {
		t.Fatal(err)
	}
	dp := debugDP(1)
	p.Queue(0).WriteIDs(dp, txBatch(t, dp, 8, 100))
	if c.txLocks[0].v.Load() != 0 {
		t.Fatal("the ring's lock is still held")
	}
	full(t, dp)
	gone(t, p, log, 1)
}

// TestPendingFault: an idle worker that only asks whether there is work finds
// the memory gone.
func TestPendingFault(t *testing.T) {
	for _, queues := range []int{1, 2} {
		t.Run(fmt.Sprint(queues, " queues"), func(t *testing.T) {
			log := captureLog(t)
			p := openMasterQueues(t, "m0", queues)
			pr := connectUnsealed(t, p, PeerConfig{Queues: queues})
			waitGen(t, p, 1)
			if err := pr.Truncate(0); err != nil {
				t.Fatal(err)
			}
			pending := p.Pending
			if queues > 1 {
				pending = p.Queue(1).Pending
			}
			for i := 0; i < 3; i++ {
				if pending() {
					t.Fatal("work is pending on memory that is gone")
				}
			}
			if armed() {
				t.Error("the worker is left armed")
			}
			gone(t, p, log, 1)
		})
	}
}

// TestHandshakeFault: the memory goes away between the last ADD_RING and
// CONNECT. The peer is refused, the refusal is counted and logged, and the
// next one is served.
func TestHandshakeFault(t *testing.T) {
	log := captureLog(t)
	p := openInitMaster(t, "", 0)
	s := dialRaw(t, p.Socket())
	for _, r := range s.do("", "init", "add-region", "add-ring-s2m", "add-ring-m2s") {
		if r.err != nil || r.typ != MsgAck {
			t.Fatalf("%v", r)
		}
	}
	if err := s.shm.Truncate(0); err != nil {
		t.Fatal(err)
	}
	r := s.do("", "connect")[0]
	if r.typ != MsgDisconnect || !strings.Contains(r.reason, "inaccessible") {
		t.Fatalf("%v, want a disconnect that says why", r)
	}
	eventually(t, "the fault is logged", func() bool { return log.faults("memif-init") == 1 })
	if up, gen := p.LinkState(); up || gen != 0 || p.PeerFaults() != 1 || p.Panics() != 0 {
		t.Fatalf("up=%v gen=%d faults=%d panics=%d", up, gen, p.PeerFaults(), p.Panics())
	}
	s.close()
	pr, err := Connect(PeerConfig{Socket: p.Socket(), ID: initTestID, Mode: ModeEthernet, Log2RingSize: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	waitGen(t, p, 1)
	roundTrip(t, p, pr)
}

// TestOtherPanicsAreNotThePeers: a panic that is not a fault in the
// connection's own memory, a fault at another address included, comes out of
// the driver and is not counted as the peer's. The buffers are back all the
// same, and the connection's reference is released.
func TestOtherPanicsAreNotThePeers(t *testing.T) {
	p := openMaster(t, "m0", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitGen(t, p, 1)
	c := p.conn.Load()
	elsewhere, fd := func() ([]byte, int) {
		fd, _ := unix.MemfdCreate("other", unix.MFD_CLOEXEC)
		_ = unix.Ftruncate(fd, int64(len(c.regions[0])))
		m, err := unix.Mmap(fd, 0, len(c.regions[0]), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			t.Fatal(err)
		}
		return m, fd
	}()
	defer unix.Munmap(elsewhere)
	defer unix.Close(fd)
	_ = unix.Ftruncate(fd, 0)

	dp := debugDP(1)
	must := func(what string, f func()) {
		t.Helper()
		defer func() {
			t.Helper()
			if recover() == nil {
				t.Errorf("%s: the panic was swallowed", what)
			}
			if armed() {
				t.Errorf("%s: left armed", what)
			}
			if n := c.refsHeld(); n != 0 {
				t.Errorf("%s: %d references held", what, n)
			}
		}()
		f()
	}
	rx, tx := c.rxRings[0].mem, c.txRings[0].mem
	c.rxRings[0].mem, c.txRings[0].mem = elsewhere, elsewhere
	must("receive from memory that is not the peer's", func() { p.Read(dp, dp.GetFrame(), 16) })
	must("pending in memory that is not the peer's", func() { p.Pending() })
	must("transmit to memory that is not the peer's", func() { p.writeIDs(dp, txBatch(t, dp, 4, 100)) })
	c.rxRings[0].mem, c.txRings[0].mem = rx, tx
	cur := c.rxCur
	c.rxCur = nil
	must("an index out of range", func() { p.Read(dp, dp.GetFrame(), 16) })
	c.rxCur = cur

	full(t, dp)
	if n := p.PeerFaults(); n != 0 {
		t.Errorf("PeerFaults = %d, want 0", n)
	}
	if up, _ := p.LinkState(); !up || !p.Connected() {
		t.Error("the peer was disconnected for it")
	}
	roundTrip(t, p, pr)
}

// feed keeps the peer sending and receiving on every ring until its own
// memory is gone, which on this side faults as well.
func feed(g *shmtest.Gate, pr *Peer, stop *atomic.Bool) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() { _ = recover() }()
	fr := bigFrame(1500, 7)
	for !stop.Load() {
		g.Use(func() {
			pr.TxBurst(16, func(_ int, b []byte) int { return copy(b, fr) })
			pr.DrainCount()
		})
	}
}

// openThings counts this process's descriptors and its shared mappings of the
// peer's memory.
func openThings(t *testing.T, mapping string) (fds, maps int) {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc/self/fd")
	}
	b, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents), strings.Count(string(b), mapping)
}

// TestTruncateUnderTraffic: workers forward between the peer's rings while it
// truncates its memory, a hundred peers in a row. Each time one connection is
// lost, no buffer is lost or freed twice, and no descriptor or mapping stays.
func TestTruncateUnderTraffic(t *testing.T) {
	huge := hugepageBacking(t)
	for name, tc := range map[string]struct {
		queues, rings int
		backing       func() (int, error)
	}{
		"single queue":  {1, 1, nil},
		"queue a ring":  {2, 2, nil},
		"shared rings":  {4, 2, nil},
		"ordinary file": {1, 1, func() (int, error) { return openRegularFile(t) }},
		"hugepages":     {2, 1, huge},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "hugepages" && huge == nil {
				t.Skip("no free hugepages")
			}
			rounds := 100
			if tc.backing != nil {
				rounds = 20
			}
			p := openMasterQueues(t, "m0", tc.queues)
			mapping := "memfd:"
			if name == "ordinary file" {
				mapping = "/region"
			}
			fds0, maps0 := openThings(t, mapping)
			dps := make([]*dataplane.Dataplane, tc.queues)
			for q := range dps {
				dps[q] = debugDP(q)
			}
			var g shmtest.Gate
			var stop atomic.Bool
			var wg sync.WaitGroup
			var moved atomic.Uint64
			for q, dp := range dps {
				wg.Add(1)
				go func() {
					defer wg.Done()
					var io interface {
						dataplane.Source
						dataplane.Sink
						Pending() bool
					} = p
					if tc.queues > 1 {
						io = p.Queue(q)
					}
					f := &dataplane.Frame{}
					for !stop.Load() {
						g.Use(func() {
							f.N = 0
							if n := io.Read(dp, f, 32); n > 0 {
								moved.Add(uint64(n))
								io.Write(dp, f)
							} else {
								io.Pending()
							}
						})
					}
				}()
			}
			for r := 1; r <= rounds; r++ {
				pr, err := Connect(PeerConfig{Socket: p.Socket(), Mode: ModeEthernet, Log2RingSize: 8,
					Queues: tc.rings, Unsealed: true, backing: tc.backing})
				if err != nil {
					t.Fatalf("round %d: %v", r, err)
				}
				waitGen(t, p, uint64(r))
				before := moved.Load()
				var quit atomic.Bool
				fed := make(chan struct{})
				go func() { defer close(fed); feed(&g, pr, &quit) }()
				eventually(t, "traffic flows", func() bool { return moved.Load() > before+64 })
				g.Take(func() { err = pr.Truncate(0) })
				if err != nil {
					t.Fatal(err)
				}
				eventually(t, "the fault is found", func() bool { return p.PeerFaults() == uint64(r) })
				eventually(t, "the link is down", func() bool { up, _ := p.LinkState(); return !up })
				quit.Store(true)
				<-fed
				pr.Close()
			}
			stop.Store(true)
			wg.Wait()
			p.Close()
			for q, dp := range dps {
				if dp.Pool.NumFree() != dp.Pool.Cap() {
					t.Errorf("queue %d: %d of %d buffers free", q, dp.Pool.NumFree(), dp.Pool.Cap())
				}
			}
			if n := p.PeerFaults(); n != uint64(rounds) {
				t.Errorf("PeerFaults = %d, want %d", n, rounds)
			}
			if _, gen := p.LinkState(); gen != uint64(rounds) || p.Panics() != 0 {
				t.Errorf("gen=%d panics=%d, want %d and 0", gen, p.Panics(), rounds)
			}
			fds, maps := openThings(t, mapping)
			if fds > fds0 || maps > maps0 {
				t.Errorf("descriptors %d -> %d, mappings %d -> %d", fds0, fds, maps0, maps)
			}
		})
	}
}
