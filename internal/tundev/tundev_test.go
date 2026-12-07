//go:build linux

package tundev

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/tailscale/wireguard-go/tun"
)

// mkIPv4 builds a minimal well-formed IPv4 packet (no L4) of total length n.
func mkIPv4(src, dst [4]byte, n int) []byte {
	if n < 20 {
		n = 20
	}
	p := make([]byte, n)
	p[0] = 0x45
	p[2] = byte(n >> 8)
	p[3] = byte(n)
	p[8] = 64 // TTL
	p[9] = 17 // UDP
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	return p
}

func newTestDevice(t *testing.T, injected *[][]byte) *Device {
	t.Helper()
	d, err := New(Config{
		Name: "ts-test",
		Inject: func(pkts [][]byte) {
			for _, p := range pkts { // copy: the caller reuses its buffers
				*injected = append(*injected, append([]byte(nil), p...))
			}
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

// TestDeviceContract: the tun.Device surface Tailscale relies on.
func TestDeviceContract(t *testing.T) {
	var got [][]byte
	d := newTestDevice(t, &got)

	if mtu, err := d.MTU(); err != nil || mtu != DefaultMTU {
		t.Errorf("MTU() = %d, %v; want %d, nil", mtu, err, DefaultMTU)
	}
	if name, err := d.Name(); err != nil || name != "ts-test" {
		t.Errorf("Name() = %q, %v; want ts-test, nil", name, err)
	}
	if d.BatchSize() != batchSize {
		t.Errorf("BatchSize() = %d, want %d", d.BatchSize(), batchSize)
	}
	if d.File() != nil {
		t.Error("File() should be nil: there is no kernel device")
	}
	// The device must come up so Tailscale can bring the node online.
	select {
	case ev := <-d.Events():
		if ev != tun.EventUp {
			t.Errorf("first event = %v, want EventUp", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("no EventUp from Events()")
	}
	// Without an Inject callback the device queues instead (the production
	// path: wireguard must never block on the forwarding worker).
	q, err := New(Config{Name: "q"})
	if err != nil {
		t.Fatalf("New without Inject: %v", err)
	}
	defer q.Close()
	inner := append(make([]byte, 16), mkIPv4([4]byte{100, 64, 0, 1}, [4]byte{10, 0, 0, 5}, 40)...)
	if _, err := q.Write([][]byte{inner}, 16); err != nil {
		t.Fatalf("Write: %v", err)
	}
	seen := 0
	n := q.DrainInbound(0, 16, func(p []byte) {
		seen++
		if len(p) != 40 {
			t.Errorf("drained packet len %d, want 40", len(p))
		}
	})
	if n != 1 || seen != 1 {
		t.Errorf("DrainInbound = %d (cb %d), want 1", n, seen)
	}
	if st := q.Stats(); st.RxQueued != 0 {
		t.Errorf("queue not emptied: %d", st.RxQueued)
	}
}

// TestWriteInjectsInner: wireguard -> dataplane. Decrypted inner packets reach
// the inject callback intact; runts and empty offsets are skipped.
func TestWriteInjectsInner(t *testing.T) {
	var got [][]byte
	d := newTestDevice(t, &got)

	const off = 16 // wireguard hands us buffers with a header offset
	p1 := mkIPv4([4]byte{100, 64, 0, 1}, [4]byte{10, 0, 0, 5}, 40)
	p2 := mkIPv4([4]byte{100, 64, 0, 2}, [4]byte{10, 0, 0, 6}, 60)
	runt := make([]byte, off+8) // too short to be an IP packet

	bufs := [][]byte{
		append(make([]byte, off), p1...),
		append(make([]byte, off), p2...),
		runt,
	}
	n, err := d.Write(bufs, off)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != len(bufs) {
		t.Errorf("Write returned %d, want %d (all buffers consumed)", n, len(bufs))
	}
	if len(got) != 2 {
		t.Fatalf("injected %d packets, want 2 (the runt must be dropped)", len(got))
	}
	if string(got[0]) != string(p1) || string(got[1]) != string(p2) {
		t.Error("injected bytes do not match the inner packets")
	}
	if st := d.Stats(); st.RxPackets != 2 || st.RxBytes != uint64(len(p1)+len(p2)) {
		t.Errorf("counters: RxPackets=%d RxBytes=%d, want 2 and %d",
			st.RxPackets, st.RxBytes, len(p1)+len(p2))
	}
}

// TestSinkToRead: dataplane -> wireguard. Packets the graph sends out the
// interface come back from Read, stripped to bare IP, in order.
func TestSinkToRead(t *testing.T) {
	var got [][]byte
	d := newTestDevice(t, &got)
	sink := d.Sink()

	// A real dataplane with a buffer pool; we hand the sink a frame directly,
	// which is exactly what the tx node does.
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})

	want := [][]byte{
		mkIPv4([4]byte{10, 0, 0, 5}, [4]byte{100, 64, 0, 1}, 40),
		mkIPv4([4]byte{10, 0, 0, 6}, [4]byte{100, 64, 0, 2}, 55),
	}
	// Build a frame carrying an L2 header ahead of L3, to prove the sink ships
	// from L3Off (peers must receive bare IP, not Ethernet).
	const l2 = 14
	f := dp.GetFrame()
	for _, w := range want {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		buf := dp.Pool.Data(id)
		copy(buf[dataplane.Headroom:], make([]byte, l2)) // dummy Ethernet
		copy(buf[dataplane.Headroom+l2:], w)
		m := dp.Pool.Meta(id)
		m.Reset(dataplane.Headroom, uint16(l2+len(w)), 0)
		m.L3Off = l2
		f.Buffers[f.N] = id
		f.N++
	}
	sink.Write(dp, f)

	if q := d.Stats().TxQueued; q != len(want) {
		t.Fatalf("queued %d packets, want %d", q, len(want))
	}
	bufs := [][]byte{make([]byte, maxFrame), make([]byte, maxFrame)}
	sizes := make([]int, 2)
	n, err := d.Read(bufs, sizes, 0)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if n != len(want) {
		t.Fatalf("Read returned %d packets, want %d", n, len(want))
	}
	for i := range want {
		if sizes[i] != len(want[i]) {
			t.Errorf("packet %d: size %d, want %d (L2 must be stripped)", i, sizes[i], len(want[i]))
		}
		if string(bufs[i][:sizes[i]]) != string(want[i]) {
			t.Errorf("packet %d bytes differ from what the graph sent", i)
		}
	}
	if st := d.Stats(); st.TxPackets != 2 {
		t.Errorf("TxPackets = %d, want 2", st.TxPackets)
	}
}

// TestReadOffsetRespected: wireguard passes a nonzero offset for its own header.
func TestReadOffsetRespected(t *testing.T) {
	var got [][]byte
	d := newTestDevice(t, &got)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})

	want := mkIPv4([4]byte{10, 0, 0, 1}, [4]byte{100, 64, 0, 9}, 48)
	f := dp.GetFrame()
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[dataplane.Headroom:], want)
	dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(want)), 0)
	f.Buffers[0], f.N = id, 1
	d.Sink().Write(dp, f)

	const off = 16
	bufs := [][]byte{make([]byte, maxFrame)}
	sizes := make([]int, 1)
	n, err := d.Read(bufs, sizes, off)
	if err != nil || n != 1 {
		t.Fatalf("Read = %d, %v; want 1, nil", n, err)
	}
	if string(bufs[0][off:off+sizes[0]]) != string(want) {
		t.Error("packet not written at the requested offset")
	}
}

// TestQueueFullDropsNotBlocks: a congested tunnel must never stall the
// forwarding worker.
func TestQueueFullDropsNotBlocks(t *testing.T) {
	d, err := New(Config{Name: "ts0", QueueLen: 4, Inject: func([][]byte) {}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})

	// Push well past QueueLen; Write must return promptly, dropping the excess.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			f := dp.GetFrame()
			id, ok := dp.Pool.Alloc()
			if !ok {
				return
			}
			pkt := mkIPv4([4]byte{10, 0, 0, 1}, [4]byte{100, 64, 0, 1}, 40)
			copy(dp.Pool.Data(id)[dataplane.Headroom:], pkt)
			dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), 0)
			f.Buffers[0], f.N = id, 1
			d.Sink().Write(dp, f)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Sink.Write blocked when the queue was full: it must drop instead")
	}
	if q := d.Stats().TxQueued; q > 4 {
		t.Errorf("queue grew to %d, beyond QueueLen 4", q)
	}
	if d.Stats().TxDrops == 0 {
		t.Error("expected TxDrops > 0 once the queue filled")
	}
}

// TestCloseUnblocksRead: Close must wake a blocked Read with net.ErrClosed, so
// wireguard's receive goroutine exits cleanly.
func TestCloseUnblocksRead(t *testing.T) {
	var got [][]byte
	d := newTestDevice(t, &got)

	errc := make(chan error, 1)
	go func() {
		bufs := [][]byte{make([]byte, maxFrame)}
		_, err := d.Read(bufs, make([]int, 1), 0)
		errc <- err
	}()
	time.Sleep(50 * time.Millisecond) // let Read block on an empty queue
	d.Close()

	select {
	case err := <-errc:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("Read after Close: err = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock Read")
	}
	// Events must be closed too (tun.Device contract).
	if _, open := <-d.Events(); open {
		// draining EventUp first is fine; the second receive must report closed
		if _, open2 := <-d.Events(); open2 {
			t.Error("Events channel still open after Close")
		}
	}
	if _, err := d.Write([][]byte{make([]byte, 40)}, 0); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Write after Close: err = %v, want net.ErrClosed", err)
	}
	d.Close() // idempotent
}

// TestConcurrentBothDirections is the shape real traffic takes: the dataplane
// worker fills the outbound queue while wireguard's goroutines drain it (Read)
// and push inner packets in (Write), all at once. Run with -race, this is what
// guards the seam's concurrency (the counters and the queue hand-off).
func TestConcurrentBothDirections(t *testing.T) {
	var injected atomic.Uint64
	d, err := New(Config{
		Name:     "ts0",
		QueueLen: 64,
		Inject:   func(pkts [][]byte) { injected.Add(uint64(len(pkts))) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	const rounds = 500
	var wg sync.WaitGroup
	stop := make(chan struct{})

	// dataplane worker: keeps sending frames out the interface
	wg.Add(1)
	go func() {
		defer wg.Done()
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		sink := d.Sink()
		pktBytes := mkIPv4([4]byte{10, 0, 0, 1}, [4]byte{100, 64, 0, 1}, 60)
		for i := 0; i < rounds; i++ {
			f := dp.GetFrame()
			id, ok := dp.Pool.Alloc()
			if !ok {
				dp.PutFrame(f)
				continue
			}
			copy(dp.Pool.Data(id)[dataplane.Headroom:], pktBytes)
			dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pktBytes)), 0)
			f.Buffers[0], f.N = id, 1
			sink.Write(dp, f)
		}
	}()

	// wireguard receive side: drains the queue
	wg.Add(1)
	go func() {
		defer wg.Done()
		bufs := make([][]byte, 16)
		for i := range bufs {
			bufs[i] = make([]byte, maxFrame)
		}
		sizes := make([]int, len(bufs))
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := d.Read(bufs, sizes, 0); err != nil {
				return
			}
		}
	}()

	// wireguard send side: hands us decrypted inner packets
	wg.Add(1)
	go func() {
		defer wg.Done()
		inner := append(make([]byte, 16), mkIPv4([4]byte{100, 64, 0, 2}, [4]byte{10, 0, 0, 9}, 48)...)
		for i := 0; i < rounds; i++ {
			if _, err := d.Write([][]byte{inner}, 16); err != nil {
				return
			}
		}
	}()

	// let the senders finish, then release the reader
	time.Sleep(300 * time.Millisecond)
	close(stop)
	d.Close() // unblocks a Read parked on an empty queue
	wg.Wait()

	st := d.Stats()
	if st.TxPackets == 0 {
		t.Error("no packets made it from the graph to wireguard")
	}
	if injected.Load() == 0 {
		t.Error("no inner packets were injected into the graph")
	}
	if st.TxPackets+st.TxDrops == 0 {
		t.Error("outbound accounting is empty")
	}
	t.Logf("tx=%d drops=%d injected=%d", st.TxPackets, st.TxDrops, injected.Load())
}

// TestClearWake: a stale wake signal (packet arrived mid-drain, consumed by
// that same drain) leaves the descriptor readable with an empty queue; the
// worker must be able to disarm it, or a level-triggered poll spins forever.
func TestClearWake(t *testing.T) {
	d, err := New(Config{Name: "clr0"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	inner := append(make([]byte, 16), mkIPv4([4]byte{100, 64, 0, 1}, [4]byte{10, 0, 0, 5}, 40)...)
	// Queue+signal, then drain WITHOUT consuming (max 0): DrainInbound's
	// clear-before-drain runs, then a second write re-signals mid-"drain".
	// After the real drain empties the queue, the second signal is stale.
	if _, err := d.Write([][]byte{inner}, 16); err != nil {
		t.Fatal(err)
	}
	d.DrainInbound(0, 0, func([]byte) {}) // clears, consumes nothing
	if _, err := d.Write([][]byte{inner}, 16); err != nil {
		t.Fatal(err)
	}
	for d.DrainInbound(0, 8, func([]byte) {}) > 0 {
	}
	d.ClearWake(0)
	fds := []unix.PollFd{{Fd: int32(d.WakeFD(0)), Events: unix.POLLIN}}
	if n, _ := unix.Poll(fds, 0); n != 0 {
		t.Fatal("wake descriptor still readable after ClearWake")
	}
}
