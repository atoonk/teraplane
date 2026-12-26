package vhostuser

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// The driver's own cost per call, with no guest running: the ring is filled
// once and the backend's cursors are put back after each call, so that
// nothing but the call is measured.

func benchPort(b *testing.B, cfg FrontendConfig) (*Port, *Frontend, *device, *dataplane.Dataplane) {
	b.Helper()
	s, err := Listen(Config{Socket: filepath.Join(b.TempDir(), "vu.sock")})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	f, err := Connect(s.Socket(), cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(f.Close)
	for s.Device() == nil {
	}
	for v := 0; v < 2; v++ { // no notifications: a system call each would be all there is to see
		storeU16(f.region[f.lay[v].availOff+4+int(f.num)*2:], 0x8000)
	}
	return s.QueuePort(0), f, s.Device(), dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
}

func benchAlloc(b *testing.B, dp *dataplane.Dataplane, ln int) dataplane.BufferID {
	id, ok := dp.Pool.Alloc()
	if !ok {
		b.Fatal("pool empty")
	}
	dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), 0)
	return id
}

// rewind puts a ring's cursors back where they were.
type rewind struct {
	v                           *vring
	lastAvail, usedIdx, lastPub uint16
}

func mark(v *vring) rewind { return rewind{v, v.lastAvail, v.usedIdx, v.lastPub} }
func (r rewind) back()     { r.v.lastAvail, r.v.usedIdx, r.v.lastPub = r.lastAvail, r.usedIdx, r.lastPub }

func BenchmarkDriverEmptyRead(b *testing.B) {
	p, _, _, dp := benchPort(b, FrontendConfig{})
	f := dp.GetFrame()
	b.ReportAllocs()
	for b.Loop() {
		p.Read(dp, f, 64)
	}
}

func BenchmarkDriverArmWait(b *testing.B) {
	p, _, _, _ := benchPort(b, FrontendConfig{})
	b.ReportAllocs()
	for b.Loop() {
		p.ArmWait()
	}
}

func benchRead(b *testing.B, p *Port, d *device, dp *dataplane.Dataplane, n int) {
	b.Helper()
	fr, m := dp.GetFrame(), mark(d.vrings[txVring(0)])
	b.ReportAllocs()
	for b.Loop() {
		fr.N = 0
		if p.Read(dp, fr, 64) != n {
			b.Fatal("short read")
		}
		dp.Pool.FreeChainN(fr.Buffers[:fr.N])
		m.back()
	}
}

func BenchmarkDriverRead(b *testing.B) {
	for _, ln := range []int{64, 1500} {
		for _, n := range []int{1, 8, 32, 64} {
			b.Run(fmt.Sprintf("%dB/%d", ln, n), func(b *testing.B) {
				p, f, d, dp := benchPort(b, FrontendConfig{})
				for i := 0; i < n; i++ {
					if err := f.Inject(make([]byte, ln)); err != nil {
						b.Fatal(err)
					}
				}
				benchRead(b, p, d, dp, n)
			})
		}
	}
}

func BenchmarkDriverReadGSO(b *testing.B) {
	for _, gathered := range []bool{false, true} {
		for _, n := range []int{1, 8} {
			b.Run(fmt.Sprintf("gathered=%v/%d", gathered, n), func(b *testing.B) {
				defer SetGSOPassthrough(SetGSOPassthrough(true))
				p, f, d, dp := benchPort(b, FrontendConfig{BufSize: 1 << 16, RingSize: 64})
				super, hdrLen, csumStart := buildTCP4(30000, 0x1000, tcpFlagACK)
				for i := 0; i < n; i++ {
					if gathered {
						injectSplitGSO(f, super, 1448, hdrLen, csumStart, 6)
					} else if err := f.InjectQGSO(0, super, virtioNetHdrGSOTCPV4, 1448, hdrLen, csumStart); err != nil {
						b.Fatal(err)
					}
				}
				benchRead(b, p, d, dp, n)
			})
		}
	}
}

func benchWrite(b *testing.B, p *Port, d *device, dp *dataplane.Dataplane, n int, fill func(i int) dataplane.BufferID) {
	b.Helper()
	fr, m := dp.GetFrame(), mark(d.vrings[rxVring(0)])
	b.ReportAllocs()
	for b.Loop() {
		for fr.N = 0; fr.N < n; fr.N++ {
			fr.Buffers[fr.N] = fill(fr.N)
		}
		p.Write(dp, fr)
		m.back()
	}
	if p.TxDrops() != 0 || p.TxOversize() != 0 {
		b.Fatal("frames were dropped")
	}
}

func BenchmarkDriverWrite(b *testing.B) {
	for _, ln := range []int{64, 1500} {
		for _, n := range []int{1, 8, 32, 64} {
			b.Run(fmt.Sprintf("%dB/%d", ln, n), func(b *testing.B) {
				p, _, d, dp := benchPort(b, FrontendConfig{})
				benchWrite(b, p, d, dp, n, func(int) dataplane.BufferID { return benchAlloc(b, dp, ln) })
			})
		}
	}
}

// BenchmarkDriverWriteMerged: frames larger than one of the guest's buffers.
func BenchmarkDriverWriteMerged(b *testing.B) {
	for _, n := range []int{1, 32} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			p, _, d, dp := benchPort(b, FrontendConfig{BufSize: 2048, RxBufSize: 512})
			benchWrite(b, p, d, dp, n, func(int) dataplane.BufferID { return benchAlloc(b, dp, 1500) })
		})
	}
}

// BenchmarkDriverWriteGSO: super-frames alone, and among ordinary frames.
func BenchmarkDriverWriteGSO(b *testing.B) {
	for _, every := range []int{1, 8} {
		for _, n := range []int{1, 8, 32} {
			b.Run(fmt.Sprintf("1in%d/%d", every, n), func(b *testing.B) {
				p, _, d, dp := benchPort(b, FrontendConfig{RingSize: 1024})
				_, hdrLen, csumStart := buildTCP4(9000, 0x1000, tcpFlagACK)
				src := make([]byte, 9054)
				benchWrite(b, p, d, dp, n, func(i int) dataplane.BufferID {
					if i%every != 0 {
						return benchAlloc(b, dp, 1500)
					}
					id, ok := dp.Pool.AllocChainFrom(src)
					if !ok {
						b.Fatal("pool empty")
					}
					dp.Pool.Meta(id).GSOType = virtioNetHdrGSOTCPV4
					dp.Pool.SetGSO(id, virtioNetHdrFNeedsCsum, 1448, hdrLen, csumStart, 16)
					return id
				})
			})
		}
	}
}
