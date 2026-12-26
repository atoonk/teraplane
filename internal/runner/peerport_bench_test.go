package runner

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// packetMember is a port that always has a batch of the same 64-byte packet,
// and copies what it is told to send into a ring of its own.
type packetMember struct {
	ringMember
	pkt [benchFrameBytes]byte
}

func (m *packetMember) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	n := 0
	for ; n < max; n++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		copy(dp.Pool.Data(id)[dataplane.Headroom:], m.pkt[:])
		dp.Pool.Meta(id).Reset(dataplane.Headroom, benchFrameBytes, 0)
		f.Buffers[f.N] = id
		f.N++
	}
	return n
}

func (m *packetMember) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	m.ringMember.Write(dp, f)
	dp.Pool.FreeN(f.Buffers[:f.N])
}

// sweepOnly is a workerPort that never parks: what a busy worker does.
type sweepOnly struct{ *workerPort }

func (s sweepOnly) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return s.Sweep(dp, f, max)
}

// benchPeerWorker is a worker with a busy port, a memif and a vhost-user port,
// both with a peer. Packets that arrive on the busy port go out of it again.
func benchPeerWorker(b *testing.B) (*workerPort, *dataplane.Dataplane) {
	b.Helper()
	dir := b.TempDir()
	m, err := memif.Open(memif.Config{Name: "m0", Socket: filepath.Join(dir, "m.sock"), Mode: memif.ModeEthernet, Port: 1})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { m.Close() })
	v, err := vhostuser.Open(vhostuser.Config{Socket: filepath.Join(dir, "v.sock"), Port: 2})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { v.Close() })
	p, err := memif.Connect(memif.PeerConfig{Socket: m.Socket(), Mode: memif.ModeEthernet})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { p.Close() })
	f, err := vhostuser.Connect(v.Socket(), vhostuser.FrontendConfig{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(f.Close)
	for !m.Connected() || !v.Connected() {
	}
	busy := &packetMember{ringMember: ringMember{fakeMember: &fakeMember{fd: -1}, ring: make([]byte, 4096*benchFrameBytes)}}
	dst := dataplane.RouteDst(0, 1)
	copy(busy.pkt[:], []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0,
		0x45, 0, 0, 50, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, byte(dst >> 24), byte(dst >> 16), byte(dst >> 8), byte(dst)})
	sum := uint32(0)
	for i := 14; i < 34; i += 2 {
		sum += uint32(busy.pkt[i])<<8 | uint32(busy.pkt[i+1])
	}
	sum = sum&0xffff + sum>>16
	busy.pkt[24], busy.pkt[25] = ^byte(sum>>8), ^byte(sum)

	members := []queueMember{busy, memifMember{m}, vhostMember{v}}
	wp := newWorkerPort(members, members)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 1, Outputs: 3}) // the route is through port 0
	dp.Sink = busy
	return wp, dp
}

// BenchmarkPeerPortsIdle: a busy port beside a memif and a vhost-user port
// that have a peer and no traffic. What the two add to the busy port's batch.
func BenchmarkPeerPortsIdle(b *testing.B) {
	for _, n := range []int{1, 8, 32, 64} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			wp, dp := benchPeerWorker(b)
			b.ReportAllocs()
			for b.Loop() {
				wp.rr = 0
				dp.RunVector(sweepOnly{wp}, n, n)
			}
			b.StopTimer()
			if tx := dp.TxPerIf[0]; tx == 0 || tx != dp.RxPackets {
				b.Fatalf("%d of %d packets forwarded", tx, dp.RxPackets)
			}
		})
	}
}

// BenchmarkPeerPortsEmptySweep: the sweep of a worker with nothing to do.
func BenchmarkPeerPortsEmptySweep(b *testing.B) {
	wp, dp := benchPeerWorker(b)
	wp = newWorkerPort(wp.ports[1:], wp.rx[1:])
	f := dp.GetFrame()
	b.ReportAllocs()
	for b.Loop() {
		f.N = 0
		wp.Sweep(dp, f, 256)
	}
}
