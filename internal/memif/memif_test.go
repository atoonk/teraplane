package memif

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// v4Frame builds an Ethernet+IPv4+UDP frame with a valid IP checksum.
func v4Frame(dstMAC, srcMAC [6]byte, src, dst uint32, ttl byte) []byte {
	p := make([]byte, 14+20+8)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(p[12:14], 0x0800)
	h := p[14:34]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], 28)
	h[8] = ttl
	h[9] = 17 // UDP
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], dataplane.ChecksumIPv4(h))
	binary.BigEndian.PutUint16(p[34:36], 1234)
	binary.BigEndian.PutUint16(p[36:38], 5678)
	binary.BigEndian.PutUint16(p[38:40], 8)
	return p
}

// connectDeadline is how long a handshake may take before a test calls it
// failed. It is generous on purpose: the loop returns the moment the peer is
// up, so a large value costs nothing when the box is idle, while a small one
// is a bet that it is -- and `go test ./...` runs every package at once, which
// is exactly when it is not. Two seconds lost this bet often enough to fail
// runs (TestReconnectChurnNoLeak, TestMemifGREKeyed) that passed alone.
const connectDeadline = 30 * time.Second

func waitConnected(t *testing.T, port *Port) {
	t.Helper()
	deadline := time.Now().Add(connectDeadline)
	for time.Now().Before(deadline) {
		if port.Connected() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("peer never connected")
}

func openMaster(t *testing.T, name string, id uint32) *Port {
	t.Helper()
	sock := filepath.Join(sockDir(t), name+".sock") // short: see sockDir
	p, err := Open(Config{Name: name, Socket: sock, ID: id, Mode: ModeEthernet})
	if err != nil {
		t.Fatalf("open master: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func connectPeer(t *testing.T, sock string, id uint32) *Peer {
	t.Helper()
	pr, err := Connect(PeerConfig{Socket: sock, ID: id, Mode: ModeEthernet, Log2RingSize: 8})
	if err != nil {
		t.Fatalf("connect peer: %v", err)
	}
	t.Cleanup(func() { pr.Close() })
	return pr
}

// A configured memif with no peer must not block anything: Open succeeds, the
// port reports not connected, Read is idle, Write drops.
func TestNoPeerIsIdle(t *testing.T) {
	p := openMaster(t, "memif0", 0)
	if p.Connected() {
		t.Fatal("connected with no peer")
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	f := dp.GetFrame()
	if n := p.Read(dp, f, 16); n != 0 {
		t.Fatalf("Read with no peer = %d, want 0", n)
	}
	// Write with no peer drops (and frees) the frame's buffers.
	id, _ := dp.Pool.Alloc()
	dp.Pool.Meta(id).Reset(dataplane.Headroom, 60, 0)
	f.Buffers[0] = id
	f.N = 1
	free0 := dp.Pool.NumFree()
	p.Write(dp, f)
	if p.TxDrops() != 1 {
		t.Fatalf("TxDrops = %d, want 1", p.TxDrops())
	}
	if dp.Pool.NumFree() != free0+1 {
		t.Fatal("Write with no peer leaked a buffer")
	}
}

// A frame injected by the peer arrives byte-identical via Read; a frame written
// via the port comes back byte-identical to the peer. Exercises the full ring
// protocol, SCM_RIGHTS, and buffer copies.
func TestRingLoopback(t *testing.T) {
	p := openMaster(t, "memif0", 7)
	pr := connectPeer(t, p.Socket(), 7)
	waitConnected(t, p)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	frames := [][]byte{
		v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9}, 0x0a000001, 0x0a000002, 64),
		v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9}, 0x0a000003, 0x0a000004, 32),
	}
	for _, fr := range frames {
		if err := pr.Inject(fr); err != nil {
			t.Fatalf("inject: %v", err)
		}
	}
	f := dp.GetFrame()
	if n := p.Read(dp, f, 16); n != len(frames) {
		t.Fatalf("Read = %d, want %d", n, len(frames))
	}
	for i := 0; i < f.N; i++ {
		got := dp.Pool.Bytes(f.Buffers[i], dp.Pool.Meta(f.Buffers[i]))
		if !bytes.Equal(got, frames[i]) {
			t.Fatalf("RX frame %d mismatch:\n got %x\nwant %x", i, got, frames[i])
		}
	}
	// send them straight back out; the peer must receive the same bytes.
	p.Write(dp, f)
	got := pr.RecvAll(len(frames), 2*time.Second)
	if len(got) != len(frames) {
		t.Fatalf("peer received %d, want %d", len(got), len(frames))
	}
	for i := range frames {
		if !bytes.Equal(got[i], frames[i]) {
			t.Fatalf("TX frame %d mismatch", i)
		}
	}
}

// TestPeerDropsWhatDoesNotFit: a peer that forwards takes a frame that fills its pool's
// buffer to the last byte. A longer one is dropped whole and counted, and its place in the
// ring is free again.
func TestPeerDropsWhatDoesNotFit(t *testing.T) {
	p := openMaster(t, "memif0", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitConnected(t, p)
	from := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1, PoolSize: 64, BufSize: 4096})
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1, PoolSize: 1024})
	room := dp.Pool.Capacity() - dataplane.Headroom

	const rounds = 300 // more than the ring has places
	in := dp.GetFrame()
	for range rounds { // nothing but one that is too long
		id, _ := from.Pool.Alloc()
		from.Pool.Meta(id).Reset(dataplane.Headroom, uint16(room+1), 0)
		f := from.GetFrame()
		f.Buffers[0], f.N = id, 1
		p.Write(from, f)
		if n := pr.Read(dp, in, 16); n != 0 || in.N != 0 {
			t.Fatalf("%d packets, want none", n)
		}
	}
	for i := range rounds {
		f := from.GetFrame()
		for _, size := range []int{room + 1, room, room + 1} {
			id, _ := from.Pool.Alloc()
			data := from.Pool.Data(id)[dataplane.Headroom:][:size]
			for k := range data {
				data[k] = byte(k ^ k>>8 ^ i)
			}
			from.Pool.Meta(id).Reset(dataplane.Headroom, uint16(size), 0)
			f.Buffers[f.N] = id
			f.N++
		}
		want := bytes.Clone(from.Pool.Data(f.Buffers[1])[dataplane.Headroom:][:room])
		p.Write(from, f)

		in.N = 0
		if n := pr.Read(dp, in, 16); n != 1 || in.N != 1 {
			t.Fatalf("round %d: %d packets, want the one that fits", i, n)
		}
		if got := dp.Pool.Bytes(in.Buffers[0], dp.Pool.Meta(in.Buffers[0])); !bytes.Equal(got, want) {
			t.Fatalf("round %d: another packet than was sent, %d bytes", i, len(got))
		}
		dp.Pool.FreeN(in.Buffers[:in.N])
	}
	if got := pr.RxDrops(); got != 3*rounds {
		t.Errorf("%d drops counted, want %d", got, 3*rounds)
	}
	if free := dp.Pool.NumFree(); free != dp.Pool.Cap() {
		t.Errorf("%d of %d buffers are free", free, dp.Pool.Cap())
	}
}

// Route an injected packet from one memif to another through the real graph
// (no daemon): assert egress interface, TTL decrement, checksum, and L2 rewrite.
func TestForwardingBetweenMemifs(t *testing.T) {
	p0 := openMaster(t, "memif0", 0)
	p1 := openMaster(t, "memif1", 0)
	mp := NewMultiPort(p0, p1) // assigns Port 0 and 1
	pr0 := connectPeer(t, p0.Socket(), 0)
	pr1 := connectPeer(t, p1.Socket(), 0)
	waitConnected(t, p0)
	waitConnected(t, p1)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.Sink = mp
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 0x10})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 0x11})
	nbrMAC := [6]byte{2, 0, 0, 0, 0, 0x22}
	dp.AddNeighborStatic(1, 0x0a000209, nbrMAC)  // 10.0.2.9 -> nbrMAC on port 1
	dp.AddRouteV4(0x0a000200, 24, 0x0a000209, 1) // 10.0.2.0/24 via 10.0.2.9 on port 1

	in := v4Frame([6]byte{2, 0, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 0x99}, 0x0a000105, 0x0a000209, 64)
	if err := pr0.Inject(in); err != nil {
		t.Fatalf("inject: %v", err)
	}
	dp.RunVector(mp, 64, 256)

	got := pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("peer1 received %d frames, want 1 (drops %+v)", len(got), dp.Drops)
	}
	out := got[0]
	if !bytes.Equal(out[0:6], nbrMAC[:]) {
		t.Fatalf("dst MAC not rewritten to neighbor: %x", out[0:6])
	}
	if !bytes.Equal(out[6:12], []byte{2, 0, 0, 0, 0, 0x11}) {
		t.Fatalf("src MAC not the egress port MAC: %x", out[6:12])
	}
	if out[14+8] != 63 {
		t.Fatalf("TTL = %d, want 63 (decremented)", out[14+8])
	}
	if !dataplane.ChecksumValid(out[14:34]) {
		t.Fatal("IPv4 checksum invalid after forward")
	}
	if pr0.RecvAll(1, 100*time.Millisecond) != nil {
		t.Fatal("frame leaked back to the ingress peer")
	}
}

// The RX path (ring hand-off + copy into the pool) must be allocation-free.
func TestReadAllocFree(t *testing.T) {
	p := openMaster(t, "memif0", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitConnected(t, p)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	frame := v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9}, 0x0a000001, 0x0a000002, 64)
	f := dp.GetFrame()
	// warm up
	for i := 0; i < 32; i++ {
		_ = pr.Inject(frame)
		f.N = 0
		p.Read(dp, f, 16)
		dp.Pool.FreeN(f.Buffers[:f.N])
	}
	allocs := testing.AllocsPerRun(2000, func() {
		_ = pr.Inject(frame)
		f.N = 0
		p.Read(dp, f, 16)
		dp.Pool.FreeN(f.Buffers[:f.N])
	})
	if allocs != 0 {
		t.Fatalf("memif Read allocated %.1f/op, want 0", allocs)
	}
}

// genFrames builds n distinct Ethernet/IPv4/UDP frames whose destinations all
// route via the given /8, with per-frame src/dst/port variation (flows), so a
// throughput run exercises the FIB and per-flow paths rather than one hot line.
func genFrames(n int, dstNet byte) [][]byte {
	out := make([][]byte, n)
	for i := 0; i < n; i++ {
		src := uint32(0x0a000100) | uint32(i&0xff)             // 10.0.1.i
		dst := uint32(dstNet)<<24 | uint32(i&0xffff)<<4 | 0x05 // dstNet.x.x.5
		out[i] = memifFrameUDP([6]byte{2, 0, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, byte(i)},
			src, dst, uint16(1000+i%64), uint16(2000+i%64))
	}
	return out
}

func memifFrameUDP(dstMAC, srcMAC [6]byte, src, dst uint32, sport, dport uint16) []byte {
	p := v4Frame(dstMAC, srcMAC, src, dst, 64)
	binary.BigEndian.PutUint16(p[34:36], sport)
	binary.BigEndian.PutUint16(p[36:38], dport)
	return p
}

// BenchmarkMemifThroughput is a hardware-free traffic-generator throughput
// benchmark: it pushes a batched, multi-flow stream through the real memif rings
// and the forwarding graph (memif0 -> route -> memif1) and reports Mpps. This is
// the software stand-in for the physical perf-suite — no NIC, root, or lab.
func BenchmarkMemifThroughput(b *testing.B) {
	dir := b.TempDir()
	s0, s1 := filepath.Join(dir, "0.sock"), filepath.Join(dir, "1.sock")
	p0, _ := Open(Config{Name: "memif0", Socket: s0, ID: 0, Mode: ModeEthernet})
	p1, _ := Open(Config{Name: "memif1", Socket: s1, ID: 0, Mode: ModeEthernet})
	defer p0.Close()
	defer p1.Close()
	mp := NewMultiPort(p0, p1)
	pr0, err := Connect(PeerConfig{Socket: s0, ID: 0, Mode: ModeEthernet, Log2RingSize: 10})
	if err != nil {
		b.Fatal(err)
	}
	defer pr0.Close()
	pr1, err := Connect(PeerConfig{Socket: s1, ID: 0, Mode: ModeEthernet, Log2RingSize: 10})
	if err != nil {
		b.Fatal(err)
	}
	defer pr1.Close()
	for i := 0; i < 200 && !(p0.Connected() && p1.Connected()); i++ {
		time.Sleep(time.Millisecond)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.Sink = mp
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 0x10})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 0x11})
	dp.AddNeighborStatic(1, 0x0a000202, [6]byte{2, 0, 0, 0, 0, 0x22})
	dp.AddRouteV4(0x14000000, 8, 0x0a000202, 1) // 20.0.0.0/8 via 10.0.2.2 on port 1

	frames := genFrames(256, 0x14) // 256 flows toward 20.0.0.0/8
	const batch = 32
	drive := func(count int) {
		i := 0
		for i < count {
			k := batch
			if i+k > count {
				k = count - i
			}
			for j := 0; j < k; j++ {
				_ = pr0.Inject(frames[(i+j)%len(frames)])
			}
			dp.RunVector(mp, 64, 4096)
			pr1.DrainCount()
			i += k
		}
	}
	drive(20000) // warm up pools/caches outside the timer
	if dp.TxPackets == 0 {
		b.Fatal("no packets forwarded — check the route/flows")
	}
	b.ReportAllocs()
	b.ResetTimer()
	drive(b.N)
	b.StopTimer()
	reportRates(b, b.N, len(frames[0]))
}

// reportRates emits networking-dialect throughput: Mpps and Gbps (bits/s of
// L2 frame bytes), instead of testing's bytes-based MB/s.
func reportRates(b *testing.B, pkts, frameBytes int) {
	s := b.Elapsed().Seconds()
	b.ReportMetric(float64(pkts)/s/1e6, "Mpps")
	b.ReportMetric(float64(pkts)*float64(frameBytes)*8/s/1e9, "Gbps")
}

// BenchmarkMemifForward measures the full memif→graph→memif forwarding cost per
// packet (RX ring + copy, the routing graph, TX ring + copy), driving real
// shared-memory rings. The peer drain is non-allocating (DrainCount).
func BenchmarkMemifForward(b *testing.B) {
	dir := b.TempDir()
	s0, s1 := filepath.Join(dir, "0.sock"), filepath.Join(dir, "1.sock")
	p0, _ := Open(Config{Name: "memif0", Socket: s0, ID: 0, Mode: ModeEthernet})
	p1, _ := Open(Config{Name: "memif1", Socket: s1, ID: 0, Mode: ModeEthernet})
	defer p0.Close()
	defer p1.Close()
	mp := NewMultiPort(p0, p1)
	pr0, err := Connect(PeerConfig{Socket: s0, ID: 0, Mode: ModeEthernet, Log2RingSize: 10})
	if err != nil {
		b.Fatal(err)
	}
	defer pr0.Close()
	pr1, err := Connect(PeerConfig{Socket: s1, ID: 0, Mode: ModeEthernet, Log2RingSize: 10})
	if err != nil {
		b.Fatal(err)
	}
	defer pr1.Close()
	for i := 0; i < 200 && !(p0.Connected() && p1.Connected()); i++ {
		time.Sleep(time.Millisecond)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.Sink = mp
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 0x10})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 0x11})
	dp.AddNeighborStatic(1, 0x0a000209, [6]byte{2, 0, 0, 0, 0, 0x22})
	dp.AddRouteV4(0x0a000200, 24, 0x0a000209, 1)
	frame := v4Frame([6]byte{2, 0, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 0x99}, 0x0a000105, 0x0a000209, 64)
	for i := 0; i < 2000; i++ { // warm up
		_ = pr0.Inject(frame)
		dp.RunVector(mp, 64, 8)
		pr1.DrainCount()
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pr0.Inject(frame)
		dp.RunVector(mp, 64, 8)
		pr1.DrainCount()
	}
	b.StopTimer()
	reportRates(b, b.N, len(frame))
}

// BenchmarkMemifRx measures the per-packet memif RX ring hand-off + copy cost.
func BenchmarkMemifRx(b *testing.B) {
	sock := filepath.Join(b.TempDir(), "m.sock")
	p, err := Open(Config{Name: "memif0", Socket: sock, ID: 0, Mode: ModeEthernet})
	if err != nil {
		b.Fatal(err)
	}
	defer p.Close()
	pr, err := Connect(PeerConfig{Socket: sock, ID: 0, Mode: ModeEthernet, Log2RingSize: 8})
	if err != nil {
		b.Fatal(err)
	}
	defer pr.Close()
	for i := 0; i < 200 && !p.Connected(); i++ {
		time.Sleep(time.Millisecond)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	frame := v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9}, 0x0a000001, 0x0a000002, 64)
	f := dp.GetFrame()
	// warm up the pool/frame free-lists outside the timer
	for i := 0; i < 1000; i++ {
		_ = pr.Inject(frame)
		f.N = 0
		p.Read(dp, f, 1)
		dp.Pool.FreeN(f.Buffers[:f.N])
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = pr.Inject(frame)
		f.N = 0
		p.Read(dp, f, 1)
		dp.Pool.FreeN(f.Buffers[:f.N])
	}
	b.StopTimer()
	reportRates(b, b.N, len(frame))
}
