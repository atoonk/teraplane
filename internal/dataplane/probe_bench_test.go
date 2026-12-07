package dataplane

import (
	"testing"
)

// Design probes: benchmarks that justify (or refute) the design rules —
// buffer IDs vs pointer frames, dynamic dispatch granularity, and channels
// in the hot path.

// ---- buffer IDs vs pointer frames -----------------------------------------

// ptrPacket models the "one Go object per packet" alternative: metadata and
// a data slice header in one heap object, frames as []*ptrPacket.
type ptrPacket struct {
	Data []byte
	PacketBuffer
}

const probeBufs = 8192

func probeTouch(length uint16, firstByte byte) uint32 {
	return uint32(length) + uint32(firstByte)
}

func BenchmarkFrameOfBufferIDs(b *testing.B) {
	pool := NewBufferPool(probeBufs, 2048)
	ids := make([]BufferID, probeBufs)
	for i := range ids {
		id, _ := pool.Alloc()
		pool.meta[id].Reset(0, 64, 0)
		pool.Data(id)[0] = byte(i)
		ids[i] = id
	}
	var sum uint32
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := ids[i&(probeBufs-1)]
		m := &pool.meta[id]
		sum += probeTouch(m.Length, pool.Bytes(id, m)[0])
	}
	if sum == 0 {
		b.Fatal("sum is zero")
	}
}

func BenchmarkFrameOfPointers(b *testing.B) {
	pkts := make([]*ptrPacket, probeBufs)
	for i := range pkts {
		p := &ptrPacket{Data: make([]byte, 2048)}
		p.Reset(0, 64, 0)
		p.Data[0] = byte(i)
		pkts[i] = p
	}
	var sum uint32
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p := pkts[i&(probeBufs-1)]
		sum += probeTouch(p.Length, p.Data[p.DataOff])
	}
	if sum == 0 {
		b.Fatal("sum is zero")
	}
}

// ---- dispatch granularity ---------------------------------------------------

type worker interface{ work(uint32) uint32 }

type concreteWorker struct{ acc uint32 }

//go:noinline
func (w *concreteWorker) work(x uint32) uint32 { w.acc += x; return w.acc }

//go:noinline
func directWork(acc *uint32, x uint32) uint32 { *acc += x; return *acc }

// BenchmarkDispatchDirect: static call per packet (baseline).
func BenchmarkDispatchDirect(b *testing.B) {
	var acc uint32
	for i := 0; i < b.N; i++ {
		directWork(&acc, uint32(i))
	}
	if acc == 1 {
		b.Fatal("unlikely")
	}
}

// package-level vars so the compiler cannot devirtualize the calls
var (
	probeWorker worker                       = &concreteWorker{}
	probeFn     func(*uint32, uint32) uint32 = directWork
)

// BenchmarkDispatchInterface: interface method call per packet — what a
// Node-interface-per-packet design would pay.
func BenchmarkDispatchInterface(b *testing.B) {
	w := probeWorker
	for i := 0; i < b.N; i++ {
		w.work(uint32(i))
	}
}

// BenchmarkDispatchFuncValue: func-value call per packet.
func BenchmarkDispatchFuncValue(b *testing.B) {
	var acc uint32
	f := probeFn
	for i := 0; i < b.N; i++ {
		f(&acc, uint32(i))
	}
	if acc == 1 {
		b.Fatal("unlikely")
	}
}

// ---- channels in the hot path ----------------------------------------------

// BenchmarkChanPerPacket: hand each packet ID to another goroutine through a
// buffered channel — the channel-per-packet anti-pattern.
func BenchmarkChanPerPacket(b *testing.B) {
	ch := make(chan BufferID, 1024)
	go func() {
		for i := 0; i < b.N; i++ {
			ch <- BufferID(i)
		}
		close(ch)
	}()
	var sum uint32
	for id := range ch {
		sum += uint32(id)
	}
	_ = sum
}

// BenchmarkChanPerFrame: hand frames of 256 IDs through a channel, with a
// recycle channel standing in for the frame free list — per-frame channel
// cost amortized over MaxFrame packets.
func BenchmarkChanPerFrame(b *testing.B) {
	frames := make(chan *Frame, 64)
	recycle := make(chan *Frame, 64)
	for i := 0; i < 64; i++ {
		recycle <- &Frame{}
	}
	go func() {
		sent := 0
		for sent < b.N {
			f := <-recycle
			f.N = MaxFrame
			if r := b.N - sent; r < f.N {
				f.N = r
			}
			for i := 0; i < f.N; i++ {
				f.Buffers[i] = BufferID(sent + i)
			}
			sent += f.N
			frames <- f
		}
		close(frames)
	}()
	var sum uint32
	for f := range frames {
		for i := 0; i < f.N; i++ {
			sum += uint32(f.Buffers[i])
		}
		recycle <- f
	}
	_ = sum
}
