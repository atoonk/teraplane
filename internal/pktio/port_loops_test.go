package pktio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/txretry"
)

// refReadBatch and refWriteIDs are the receive and transmit loops as they were
// when they took one buffer at a time, asked Region.Frame for every packet, and
// went over a transmit batch three times. TestLoopsMatchReference holds the
// loops in port_linux.go to them.
func refReadBatch(p *Port, dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	p.Sweeps++
	if p.rxq == nil {
		return 0
	}
	if room := dataplane.MaxFrame - f.N; max > room {
		max = room
	}
	if max <= 0 {
		return 0
	}
	descs := p.rxq.Receive(max)
	if len(descs) == 0 {
		p.fillRx()
		return 0
	}
	pool := dp.Pool
	n := 0
	for i := range descs {
		id, ok := pool.Alloc()
		if !ok {
			p.RxNoBuffer += uint64(len(descs) - i)
			break
		}
		src := p.reg.Frame(descs[i])
		buf := pool.Data(id)[dataplane.Headroom:]
		ln := len(src)
		if ln > len(buf) {
			p.RxOversize++
			pool.Free(id)
			continue
		}
		copy(buf[:ln], src)
		pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), p.Port)
		f.Buffers[f.N] = id
		f.N++
		n++
		p.RxBytes += uint64(ln)
	}
	p.rxq.Recycle(descs)
	p.fillRx()
	p.RxPackets += uint64(n)
	return n
}

// refTurn is a port's whole turn, in calls of the old loop: a second call when
// the first gave exactly 32 frames and there are buffers for the rest of the
// vector, and never a third.
func refTurn(p *Port, q *loopRx, dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	n := refReadBatch(p, dp, f, max)
	if q.last != 32 || max == 32 || f.N+dp.Pool.NumFree() < 256 {
		return n
	}
	p.Sweeps-- // one turn
	return n + refReadBatch(p, dp, f, min(max-32, 32))
}

func refWriteIDs(p *Port, dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	if len(ids) == 0 {
		return
	}
	pool := dp.Pool
	w := 0
	maxLen := uint16(p.maxFrame)
	for _, id := range ids {
		m := pool.Meta(id)
		if m.GSOType != 0 {
			p.TxDropped++
			pool.FreeChain(id)
			continue
		}
		if maxLen > 0 && m.Length > maxLen {
			p.TxOversize++
			p.TxDropped++
			pool.Free(id)
			continue
		}
		ids[w] = id
		w++
	}
	ids = ids[:w]
	if len(ids) == 0 {
		return
	}
	if p.txBuild == nil {
		p.txBuild = p.buildFrame
	}
	p.txPool = pool
	sent := 0
	for b := txretry.Begin(&p.TxRetry); b.Next(p.txq, len(ids)-sent); {
		rem := ids[sent:]
		p.txRem = rem
		n, err := p.txq.SendFunc(len(rem), p.txBuild)
		if err != nil {
			p.TxErrors++
		}
		if n < len(rem) {
			p.TxRingFull += uint64(len(rem) - n)
		}
		sent += n
		b.Took(n, err)
	}
	for _, id := range ids[:sent] {
		p.TxBytes += uint64(pool.Meta(id).Length)
	}
	p.TxPackets += uint64(sent)
	p.TxDropped += uint64(len(ids) - sent)
	p.txRem = nil // the ids belong to the caller's frame, not to the port
	pool.FreeN(ids)
}

// loopRegion is a region whose frames lie stride bytes apart.
type loopRegion struct {
	mem    []byte
	stride int
}

func (r *loopRegion) Bytes() []byte { return r.mem }
func (r *loopRegion) Frame(d packetio.Desc) []byte {
	if d.Addr >= uint64(len(r.mem)) || d.Addr+uint64(d.Len) > uint64(len(r.mem)) {
		return nil
	}
	return r.mem[d.Addr : d.Addr+uint64(d.Len) : d.Addr+uint64(d.Len)]
}
func (r *loopRegion) Writable(d packetio.Desc) []byte {
	return r.mem[d.Addr : (d.Addr/uint64(r.stride)+1)*uint64(r.stride)]
}
func (r *loopRegion) FrameSize() int { return r.stride }
func (r *loopRegion) NumFrames() int { return len(r.mem) / r.stride }

// loopRx gives out next, at most max at a time and at most burst, as a driver
// with a cap does. From call dead on (counted from 1) it gives nothing, like a
// queue that failed.
type loopRx struct {
	fakeRx
	reg      *loopRegion
	next     []packetio.Desc
	recycled []packetio.Desc
	fills    int
	burst    int  // 0: no cap
	eights   bool // see Receive
	stash    []packetio.Desc
	dead     int
	calls    int
	last     int             // what the last call gave
	later    []packetio.Desc // arrive after the first call
}

func (q *loopRx) Region() packetio.Region { return q.reg }
func (q *loopRx) Fill(int) int            { q.fills++; return 0 }

// Receive with eights asks the driver as packetio does with DPDK: for a multiple of eight, and
// when fewer are wanted for eight, of which the rest waits for the next call.
func (q *loopRx) Receive(max int) []packetio.Desc {
	if q.eights && max > 0 && (max < 8 || len(q.stash) > 0) {
		if len(q.stash) == 0 {
			q.stash = q.take(8)
		}
		n := min(max, len(q.stash))
		d := q.stash[:n]
		q.stash = q.stash[n:]
		return d
	}
	return q.take(max)
}

func (q *loopRx) take(max int) []packetio.Desc {
	q.calls++
	if q.eights && max > 8 {
		max -= max % 8
	}
	n := min(max, len(q.next))
	if q.burst != 0 {
		n = min(n, q.burst)
	}
	if q.dead != 0 && q.calls >= q.dead {
		n = 0
	}
	d := q.next[:n]
	q.next, q.last = q.next[n:], n
	q.next, q.later = append(q.next, q.later...), nil
	return d
}
func (q *loopRx) Recycle(d []packetio.Desc) { q.recycled = append(q.recycled, d...) }

// loopTx takes take[i] frames of call i (all, when it has run out of those) and
// keeps what it sent. Call fail takes its frames too, and returns an error.
type loopTx struct {
	fakeTx
	reg   *loopRegion
	take  []int
	fail  int // the call that returns an error, counted from 1
	why   error
	calls int
	busy  int // frames that the ring still holds
	keep  bool
	wire  [][]byte
	room  int // how much of a frame may be used
}

func (q *loopTx) Region() packetio.Region { return q.reg }
func (q *loopTx) NumInFlight() int        { return q.busy }
func (q *loopTx) SendFunc(count int, build func(int, []byte) int) (int, error) {
	n := count
	if q.calls < len(q.take) {
		n = min(n, q.take[q.calls])
	}
	q.calls++
	var err error
	if q.calls == q.fail {
		if err = q.why; err == nil {
			err = errors.New("the queue is closed")
		}
	}
	for i := 0; i < n; i++ {
		frame := q.reg.mem[i*q.reg.stride:][:q.room]
		ln := build(i, frame)
		if ln == 0 {
			return i, err
		}
		if q.keep {
			q.wire = append(q.wire, bytes.Clone(frame[:ln]))
		}
	}
	return n, err
}

type loopDevice struct {
	*fakeDevice
	rx *loopRx
	tx *loopTx
}

func (d *loopDevice) TxQueue(int) packetio.TxQueue { return d.tx }
func (d *loopDevice) RxQueue(int) packetio.RxQueue { return d.rx }

const loopStride = 4160 // as with DPDK: not a power of two

type loopRig struct {
	dp    *dataplane.Dataplane
	ports []*Port
	rx    []*loopRx
	tx    []*loopTx
}

func newLoopRig(ports, buffers, maxFrame int) *loopRig {
	g := &loopRig{dp: dataplane.NewForwarder(dataplane.Config{Routes: 1, Outputs: 1})}
	g.dp.Pool = dataplane.NewBufferPool(buffers, 2048)
	for i := 0; i < ports; i++ {
		dev := &loopDevice{
			fakeDevice: newFakeDevice(1, packetio.Capabilities{Backend: "loop", MaxFrameSize: maxFrame}),
			rx:         &loopRx{reg: &loopRegion{mem: make([]byte, 300*loopStride), stride: loopStride}},
			tx:         &loopTx{reg: &loopRegion{mem: make([]byte, 300*loopStride), stride: loopStride}, room: 2048},
		}
		p := NewPort("loop", dev)
		p.Port = uint16(i + 1)
		g.ports, g.rx, g.tx = append(g.ports, p), append(g.rx, dev.rx), append(g.tx, dev.tx)
	}
	return g
}

// spacedPool is NewBufferPool with buffers of 2048 bytes that lie stride apart, in memory
// that is not the pool's own. The test calls check when it is done with the pool: what is
// between the buffers must be as it was.
func spacedPool(t *testing.T, buffers, stride int) (pool *dataplane.BufferPool, check func()) {
	const capacity = 2048
	mem := bytes.Repeat([]byte{0xa5}, buffers*stride)
	pool, err := dataplane.NewExternalPool(mem, capacity, stride)
	if err != nil {
		t.Fatal(err)
	}
	for id := buffers - 1; id >= 0; id-- { // as in NewBufferPool: the first one is on top
		clear(pool.Data(dataplane.BufferID(id)))
		pool.Park(dataplane.BufferID(id))
	}
	return pool, func() {
		t.Helper()
		for id := range buffers {
			if gap := mem[id*stride+capacity : (id+1)*stride]; bytes.Count(gap, []byte{0xa5}) != len(gap) {
				t.Errorf("something was written behind buffer %d", id)
				return
			}
		}
	}
}

// counters are all that a port counts: every exported number it has, so that a new one
// is compared too.
func counters(p *Port) string {
	var b bytes.Buffer
	v := reflect.ValueOf(p).Elem()
	for i := range v.NumField() {
		if f := v.Type().Field(i); f.IsExported() && (f.Type.Kind() == reflect.Uint64 || f.Name == "TxRetry") {
			fmt.Fprint(&b, f.Name, " ", v.Field(i), " ")
		}
	}
	return b.String()
}

// state is everything the loops can have changed, but not what is in buffers
// that are free.
func (g *loopRig) state(f *dataplane.Frame) string {
	var b bytes.Buffer
	pool := g.dp.Pool
	for _, id := range f.Buffers[:f.N] {
		m := pool.Meta(id)
		fmt.Fprintf(&b, "%d %+v %x\n", id, *m, pool.Bytes(id, m))
	}
	for i, p := range g.ports {
		fmt.Fprintln(&b, i, counters(p), g.rx[i].recycled, g.rx[i].next, g.rx[i].fills, g.rx[i].calls, g.tx[i].calls)
		for _, w := range g.tx[i].wire {
			fmt.Fprintf(&b, "%x\n", w)
		}
	}
	// The free list, in its order.
	n := pool.NumFree()
	var free []dataplane.BufferID
	for range n {
		id, _ := pool.Alloc()
		free = append(free, id)
	}
	slices.Reverse(free)
	pool.FreeN(free)
	fmt.Fprintln(&b, free)
	return b.String()
}

// firstDiff is the first place where two states differ, with a little around it.
func firstDiff(got, want string) string {
	i := 0
	for i < len(got) && i < len(want) && got[i] == want[i] {
		i++
	}
	part := func(s string) string { return s[max(i-80, 0):min(i+80, len(s))] }
	return fmt.Sprintf("%q\nwant\n%q", part(got), part(want))
}

// TestLoopsMatchReference gives the same frames, pools and rings to the loops
// and to the old ones: everything that can be seen of them must be the same
// after every step.
func TestLoopsMatchReference(t *testing.T) {
	seen := map[string]int{}
	for seed := int64(0); seed < 600; seed++ {
		r := rand.New(rand.NewSource(seed))
		ports, buffers := 1+r.Intn(3), []int{4, 40, 300, 700}[r.Intn(4)]
		maxFrame := []int{0, 1000, 2048, 1 << 16}[r.Intn(4)]
		got, want := newLoopRig(ports, buffers, maxFrame), newLoopRig(ports, buffers, maxFrame)
		check := func() {}
		if seed%3 == 0 { // nothing of it shows
			got.dp.Pool, check = spacedPool(t, buffers, 4160)
		}
		rigs := []*loopRig{got, want}
		for i := range got.rx { // no two places in the region look alike
			mem := got.rx[i].reg.mem
			for at := 0; at < len(mem); at += 8 {
				binary.LittleEndian.PutUint64(mem[at:], uint64(at)<<8|uint64(i+1))
			}
			copy(want.rx[i].reg.mem, mem)
		}
		if seed%2 == 0 {
			got.dp.Pool.EnableDebug()
			want.dp.Pool.EnableDebug()
		}
		for step := 0; step < 6; step++ {
			// Receive: one sweep over the ports into one frame.
			for i := range got.ports {
				var descs []packetio.Desc
				for k := []int{0, r.Intn(270), r.Intn(270), 32, 64, 32 + r.Intn(32)}[r.Intn(6)]; k > 0; k-- {
					d := packetio.Desc{Addr: uint64(r.Intn(299)*loopStride + 128), Len: uint32(14 + r.Intn(1500))}
					switch r.Intn(25) {
					case 0:
						d.Len = 0
					case 1:
						d.Len = uint32(2048 - dataplane.Headroom + r.Intn(2)) // the last that fits, the first that does not
					case 2:
						d.Len = 3000
					case 3:
						d.Addr = uint64(300*loopStride - r.Intn(3)) // at the end of the region, or past it
						d.Len = uint32(r.Intn(4))
					case 4:
						d.Addr = ^uint64(0) - uint64(r.Intn(100))
					}
					descs = append(descs, d)
				}
				got.rx[i].next, want.rx[i].next = descs, slices.Clone(descs)
				burst, dead := []int{0, 20, 32, 32, 32, 64}[r.Intn(6)], r.Intn(3)*r.Intn(3)
				for _, g := range rigs {
					g.rx[i].burst, g.rx[i].dead, g.rx[i].calls = burst, dead, 0
				}
			}
			max := []int{0, 7, 32, 40, 256, 256}[r.Intn(6)]
			frames := []*dataplane.Frame{{}, {}}
			for i := range got.ports {
				a := got.ports[i].readBatch(got.dp, frames[0], max)
				b := refTurn(want.ports[i], want.rx[i], want.dp, frames[1], max)
				if q := want.rx[i]; q.calls == 1 && q.last == 32 && max > 32 {
					seen["second call left out for the pool"]++
				} else if q.calls == 2 {
					switch {
					case q.dead == 2:
						seen["failed between the calls"]++
					case q.last == 32:
						seen["two full calls"]++
					case q.last != 0:
						seen["short second call"]++
					}
				}
				if a != b {
					t.Fatalf("seed %d step %d port %d: received %d, want %d", seed, step, i, a, b)
				}
			}
			if a, b := got.state(frames[0]), want.state(frames[1]); a != b {
				t.Fatalf("seed %d step %d, after receiving:\n%s", seed, step, firstDiff(a, b))
			}
			// Transmit: what came in, some of it changed, by one of the ports.
			i := r.Intn(ports)
			var take []int
			for k := r.Intn(3); k > 0; k-- {
				take = append(take, r.Intn(40))
			}
			fail, busy, chains, hold := r.Intn(4), r.Intn(2)*r.Intn(50), r.Intn(4) == 0, r.Intn(3)
			change := r.Int63()
			for k, g := range rigs {
				g.tx[i].take, g.tx[i].fail, g.tx[i].busy, g.tx[i].calls, g.tx[i].keep, g.tx[i].wire = take, fail, busy, 0, true, nil
				c := rand.New(rand.NewSource(change))
				f, pool := frames[k], g.dp.Pool
				for _, id := range f.Buffers[:f.N] {
					switch m := pool.Meta(id); c.Intn(20) {
					case 0:
						m.Length = 0
					case 1:
						m.Length = uint16(998 + c.Intn(4))
						c.Read(pool.Bytes(id, m)) // all of it is written, as in a packet that is made here
					case 2:
						m.DataOff -= 4
						m.Length += 4
						copy(pool.Bytes(id, m), "head")
					}
				}
				if chains {
					if id, ok := pool.AllocChainFrom(make([]byte, 5000)); ok && f.N < dataplane.MaxFrame {
						pool.Meta(id).GSOType = 1
						at := c.Intn(f.N + 1)
						copy(f.Buffers[at+1:f.N+1], f.Buffers[at:f.N])
						f.Buffers[at] = id
						f.N++
					} else if ok {
						pool.FreeChain(id)
					}
				}
			}
			n := frames[0].N
			if hold == 0 { // some packets stay in the graph: the pool runs short sooner
				n = r.Intn(n + 1)
			}
			for _, id := range frames[0].Buffers[:n] {
				if got.dp.Pool.Meta(id).GSOType != 0 {
					seen["super-frames"]++
				}
			}
			before := want.ports[i].TxRetry.ErrorStops
			got.ports[i].writeIDs(got.dp, frames[0].Buffers[:n])
			refWriteIDs(want.ports[i], want.dp, frames[1].Buffers[:n])
			if want.ports[i].TxRetry.ErrorStops != before && len(want.tx[i].wire) != 0 {
				seen["part sent, then an error"]++
				if busy != 0 {
					seen["and frames outstanding"]++
				}
			}
			if want.ports[i].TxRetry.Waits != 0 {
				seen["waited for the ring"]++
			}
			if a, b := got.state(&dataplane.Frame{}), want.state(&dataplane.Frame{}); a != b {
				t.Fatalf("seed %d step %d, after transmitting:\n%s", seed, step, firstDiff(a, b))
			}
		}
		for _, p := range want.ports {
			for name, n := range map[string]uint64{"no buffer": p.RxNoBuffer, "received too long": p.RxOversize, "ring full": p.TxRingFull,
				"sent": p.TxPackets, "dropped": p.TxDropped, "too long to send": p.TxOversize, "errors": p.TxErrors} {
				if n != 0 {
					seen[name]++
				}
			}
		}
		check()
	}
	for _, name := range []string{"no buffer", "received too long", "ring full", "sent", "dropped", "too long to send", "errors", "super-frames",
		"part sent, then an error", "and frames outstanding", "waited for the ring",
		"failed between the calls", "second call left out for the pool", "two full calls", "short second call"} {
		if seen[name] < 20 {
			t.Errorf("%q happened %d times only: the test does not cover it", name, seen[name])
		}
	}
}

// TestAllocNMatchesAlloc: the same buffers in the same order as from Alloc, and
// as many as there are.
func TestAllocNMatchesAlloc(t *testing.T) {
	for _, n := range []int{0, 1, 5, 8, 9, 20} {
		a, b := dataplane.NewBufferPool(8, 2048), dataplane.NewBufferPool(8, 2048)
		ids := make([]dataplane.BufferID, n)
		ids = ids[:a.AllocN(ids)]
		var want []dataplane.BufferID
		for range n {
			if id, ok := b.Alloc(); ok {
				want = append(want, id)
			}
		}
		if len(ids) != len(want) || (len(want) > 0 && !reflect.DeepEqual(ids, want)) || a.NumFree() != b.NumFree() {
			t.Errorf("AllocN of %d: %v and %d left, want %v and %d", n, ids, a.NumFree(), want, b.NumFree())
		}
	}
}

// BenchmarkPort is one batch in and out again: the port's own loops and the
// copies, on a device that costs next to nothing. The old loops are there to
// compare with.
func BenchmarkPort(b *testing.B) {
	for _, batch := range []int{1, 4, 32, 256} {
		for _, old := range []bool{false, true} {
			b.Run(fmt.Sprintf("batch=%d/old=%v", batch, old), func(b *testing.B) {
				g := newLoopRig(1, 4096, 2048)
				p, rx := g.ports[0], g.rx[0]
				descs := make([]packetio.Desc, batch)
				for i := range descs {
					descs[i] = packetio.Desc{Addr: uint64(i*loopStride + 128), Len: 60}
				}
				f := &dataplane.Frame{}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i += batch {
					rx.next, rx.recycled, f.N = descs, rx.recycled[:0], 0
					if old {
						refReadBatch(p, g.dp, f, batch)
						refWriteIDs(p, g.dp, f.Buffers[:f.N])
					} else {
						p.readBatch(g.dp, f, batch)
						p.writeIDs(g.dp, f.Buffers[:f.N])
					}
				}
			})
		}
	}
}
