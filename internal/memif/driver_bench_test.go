package memif

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// The driver's own cost per call, with no peer running: the ring is filled
// once and the master's cursor is put back after each call, so that nothing
// but the call is measured.

func benchPort(b *testing.B, queues, rings int) (*Port, *Peer, *dataplane.Dataplane) {
	b.Helper()
	p, err := Open(Config{Name: "m0", Socket: filepath.Join(b.TempDir(), "m.sock"), Mode: ModeEthernet, Queues: queues})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { p.Close() })
	pr, err := Connect(PeerConfig{Socket: p.Socket(), Mode: ModeEthernet, Queues: rings})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { pr.Close() })
	for !p.Connected() {
	}
	return p, pr, dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
}

func benchBatch(b *testing.B, dp *dataplane.Dataplane, f *dataplane.Frame, n, ln int) {
	for f.N = 0; f.N < n; f.N++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			b.Fatal("pool empty")
		}
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), 0)
		f.Buffers[f.N] = id
	}
}

func BenchmarkDriverEmptyRead(b *testing.B) {
	p, _, dp := benchPort(b, 1, 1)
	f := dp.GetFrame()
	b.ReportAllocs()
	for b.Loop() {
		p.Read(dp, f, 64)
	}
}

func BenchmarkDriverPending(b *testing.B) {
	p, _, _ := benchPort(b, 1, 1)
	b.ReportAllocs()
	for b.Loop() {
		p.Pending()
	}
}

func BenchmarkDriverRead(b *testing.B) {
	for _, ln := range []int{64, 1500} {
		for _, n := range []int{1, 8, 32, 64} {
			b.Run(fmt.Sprintf("%dB/%d", ln, n), func(b *testing.B) {
				p, pr, dp := benchPort(b, 1, 1)
				pr.TxBurst(n, func(int, []byte) int { return ln })
				c, f := p.conn.Load(), dp.GetFrame()
				b.ReportAllocs()
				for b.Loop() {
					f.N = 0
					if p.Read(dp, f, 64) != n {
						b.Fatal("short read")
					}
					dp.Pool.FreeN(f.Buffers[:f.N])
					c.rxCur[0] -= uint16(n)
				}
			})
		}
	}
}

func BenchmarkDriverWrite(b *testing.B) {
	for _, q := range []struct {
		name          string
		queues, rings int
	}{{"single", 1, 1}, {"shared", 4, 2}} {
		for _, ln := range []int{64, 1500} {
			for _, n := range []int{1, 8, 32, 64} {
				b.Run(fmt.Sprintf("%s/%dB/%d", q.name, ln, n), func(b *testing.B) {
					p, _, dp := benchPort(b, q.queues, q.rings)
					var sink dataplane.Sink = p
					if q.queues > 1 {
						sink = p.Queue(0)
					}
					c, f := p.conn.Load(), dp.GetFrame()
					b.ReportAllocs()
					for b.Loop() {
						benchBatch(b, dp, f, n, ln)
						sink.Write(dp, f)
						c.txTail[0] -= uint16(n)
					}
				})
			}
		}
	}
}
