package pktio

import (
	"bytes"
	"fmt"
	"math/rand"
	"slices"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// intoRx is a loopRx that can copy into the caller's memory, 32 packets a burst until
// one comes back short.
type intoRx struct {
	*loopRx
	offers []int // how many buffers each call had
}

func (q *intoRx) ReceiveInto(mem []byte, into []packetio.Desc) (n, tooLong int, err error) {
	q.offers = append(q.offers, len(into))
	for _, d := range into {
		if d.Len == 0 || d.Addr >= uint64(len(mem)) || uint64(d.Len) > uint64(len(mem))-d.Addr {
			return 0, 0, packetio.ErrBadLength
		}
	}
	for left := len(into); left > 0; {
		want := min(left, 32)
		got := q.Receive(want)
		for _, d := range got {
			if to := &into[n]; d.Len > to.Len {
				tooLong++
			} else {
				copy(mem[to.Addr:], q.reg.Frame(d))
				to.Len, to.Options = d.Len, d.Options
				n++
			}
		}
		if left -= len(got); len(got) < want {
			break
		}
	}
	return n, tooLong, nil
}

type intoDevice struct {
	*loopDevice
	in *intoRx
}

func (d *intoDevice) RxQueue(int) packetio.RxQueue { return d.in }

// newIntoRig is newLoopRig with queues that copy by themselves.
func newIntoRig(ports, buffers, maxFrame int) (*loopRig, []*intoRx) {
	g := newLoopRig(ports, buffers, maxFrame)
	var in []*intoRx
	for i, p := range g.ports {
		dev := &intoDevice{p.dev.(*loopDevice), &intoRx{loopRx: g.rx[i]}}
		g.ports[i] = NewPort("into", dev)
		g.ports[i].Port = p.Port
		in = append(in, dev.in)
	}
	return g, in
}

// intoState is what the graph and the operator see of a rig: the packets with their
// metadata, the counters, the free buffers in their order, and what still waits.
func intoState(g *loopRig, f *dataplane.Frame) string {
	var b bytes.Buffer
	pool := g.dp.Pool
	for _, id := range f.Buffers[:f.N] {
		m := pool.Meta(id)
		fmt.Fprintf(&b, "%d %+v %x\n", id, *m, pool.Bytes(id, m))
	}
	for i, p := range g.ports {
		fmt.Fprintln(&b, i, p.Sweeps, p.RxPackets, p.RxBytes, p.RxNoBuffer, p.RxOversize, g.rx[i].next)
	}
	free := make([]dataplane.BufferID, pool.NumFree())
	pool.AllocN(free)
	fmt.Fprintln(&b, free)
	slices.Reverse(free)
	pool.FreeN(free)
	return b.String()
}

// TestReceiveIntoMatchesReceive gives the same traffic to ports that let the driver
// copy and to ports that do not: the same packets, metadata, counters and free
// buffers after every sweep.
func TestReceiveIntoMatchesReceive(t *testing.T) {
	seen := map[string]int{}
	for seed := int64(0); seed < 500; seed++ {
		r := rand.New(rand.NewSource(seed))
		ports, buffers := 1+r.Intn(6), []int{4, 40, 300, 1200, 1200}[r.Intn(5)]
		got, in := newIntoRig(ports, buffers, 2048)
		want := newLoopRig(ports, buffers, 2048)
		for i := range got.rx {
			r.Read(got.rx[i].reg.mem[:40*loopStride])
			copy(want.rx[i].reg.mem, got.rx[i].reg.mem)
			got.ports[i].SharesWorker(ports)
			want.ports[i].SharesWorker(ports)
			if ports > moreCallPorts {
				got.ports[i].intoLeft = recheckTurns // a look takes more packets than such a port gets otherwise
			}
			if r.Intn(6) == 0 {
				got.ports[i].hold.waiter, want.ports[i].hold.waiter = loopWaiter{}, loopWaiter{}
			}
		}
		if seed%2 == 0 {
			got.dp.Pool.EnableDebug()
			want.dp.Pool.EnableDebug()
		}
		for step := 0; step < 8; step++ {
			f := []*dataplane.Frame{{}, {}}
			max := []int{0, 7, 32, 40, 256, 256}[r.Intn(6)]
			for i := range got.ports {
				var descs []packetio.Desc
				allLong, odd := r.Intn(12) == 0, []int{25, 1000}[r.Intn(2)]
				for k := []int{0, 0, r.Intn(270), 1 + r.Intn(9), 32, 64, 32 + r.Intn(32)}[r.Intn(7)]; k > 0; k-- {
					d := packetio.Desc{Addr: uint64(r.Intn(39)*loopStride + 128), Len: uint32(14 + r.Intn(1500)), Options: r.Uint32() &^ packetio.OptContinued}
					switch r.Intn(odd) {
					case 0:
						d.Len = uint32(2048 - dataplane.Headroom + r.Intn(2)) // the last that fits, the first that does not
					case 1:
						d.Len = 3000
					}
					if allLong {
						d.Len = 2500
					}
					descs = append(descs, d)
				}
				for _, q := range []*loopRx{got.rx[i], want.rx[i]} {
					q.next, q.burst = append(slices.Clone(q.next), descs...), 32
				}
				light := got.ports[i].light
				calls := len(in[i].offers)
				a := got.ports[i].readBatch(got.dp, f[0], max)
				if b := want.ports[i].readBatch(want.dp, f[1], max); a != b {
					t.Fatalf("seed %d step %d port %d: received %d, want %d", seed, step, i, a, b)
				}
				if !light && len(in[i].offers) == calls && max > 0 && f[0].N < 256 {
					seen["too few buffers"]++
				}
				if light && a >= lightTurn {
					seen["many packets after a light turn"]++
				}
				if allLong && len(descs) > 0 {
					seen["only packets that are too long"]++
				}
				if a == 64 {
					seen["64"]++
				}
			}
			if a, b := intoState(got, f[0]), intoState(want, f[1]); a != b {
				t.Fatalf("seed %d step %d:\n%s", seed, step, firstDiff(a, b))
			}
			if r.Intn(3) > 0 { // otherwise they stay in the graph, and the pool runs short
				got.dp.Pool.FreeN(f[0].Buffers[:f[0].N])
				want.dp.Pool.FreeN(f[1].Buffers[:f[1].N])
			}
		}
	}
	for _, name := range []string{"too few buffers", "many packets after a light turn", "only packets that are too long", "64"} {
		if seen[name] < 50 {
			t.Errorf("%q happened %d times only", name, seen[name])
		}
	}
}

// TestReceiveIntoOffers: how many buffers a port offers in its turns.
func TestReceiveIntoOffers(t *testing.T) {
	for _, c := range []struct {
		name          string
		ports, have   int
		seen, held    bool // the port knows that the driver stops at 32; it has a receive hold
		buffers       int
		waiting, want []int // packets that arrive before each turn, and what is offered in it
	}{
		{"busy", 1, 0, false, false, 700, []int{100, 100, 100, 100, 100, 100, 100, 100}, []int{64, 64, 64, 64, 64}},
		{"exactly 32", 1, 0, false, false, 700, []int{32, 32, 32}, nil},
		{"32 and one", 1, 0, false, false, 700, []int{33, 0}, []int{64}},
		{"many ports, busy", 5, 0, false, false, 700, []int{100, 100, 100, 100, 100}, []int{32, 32, 32}},
		{"held, not seen", 1, 0, false, true, 700, []int{100, 100}, nil},
		{"light", 1, 0, true, false, 700, []int{32, 1, 15, 15}, []int{64}},
		{"goes quiet and comes back", 1, 0, true, false, 700, []int{32, 16, 15, 16, 16}, []int{64, 64, 64}},
		{"four ports", 4, 0, true, false, 700, []int{100, 100}, []int{64}},
		{"five ports", 5, 0, true, false, 700, []int{100, 0, 0}, []int{32, 32}},
		{"held", 1, 0, true, true, 700, []int{100, 0}, []int{32}},
		{"not enough buffers for the vector", 1, 0, true, false, 255, []int{100, 0}, []int{32}},
		{"just enough", 1, 0, false, false, 256, []int{100, 0}, []int{64}},
		{"the end of the vector", 1, 200, false, false, 700, []int{100, 0}, []int{56}},
		{"never asked for more than 32", 1, 224, false, false, 700, []int{100, 100, 100}, nil},
		{"packets that are too long are packets", 1, 0, true, false, 700, []int{-32, -20, 0}, []int{64, 64}},
		{"never 32 at once", 1, 0, false, false, 700, []int{31, 31, 31}, nil},
	} {
		g, in := newIntoRig(1, 700, 2048)
		p, q := g.ports[0], g.rx[0]
		p.SharesWorker(c.ports)
		if c.seen {
			p.intoLeft = recheckTurns
		}
		if c.held {
			p.hold.waiter = loopWaiter{}
		}
		for g.dp.Pool.NumFree() > c.buffers {
			g.dp.Pool.Alloc()
		}
		q.burst = 32
		for _, n := range c.waiting {
			ln := 60
			if n < 0 {
				n, ln = -n, 3000
			}
			q.next = append(q.next, waiting(n, ln)...)
			f := &dataplane.Frame{N: c.have}
			if c.ports > moreCallPorts {
				p.ReadLast()
			}
			p.readBatch(g.dp, f, 256)
			g.dp.Pool.FreeN(f.Buffers[c.have:f.N])
		}
		if !slices.Equal(in[0].offers, c.want) {
			t.Errorf("%s: offered %v, want %v", c.name, in[0].offers, c.want)
		}
	}
}

// TestTooFewBuffersMakeAnOrdinaryTurn: when the pool cannot fill a batch the port receives
// the other way, and learns from that turn as from any other of its kind.
func TestTooFewBuffersMakeAnOrdinaryTurn(t *testing.T) {
	for _, c := range []struct {
		name            string
		burst, wait     int  // what the driver gives in a call at most, and how many packets it has
		direct, forGood bool // whether the next turn lets the driver copy, and whether none will again
	}{
		{"few packets", 32, 2, false, false},
		{"none", 32, 0, false, false},
		{"one less than enough", 32, lightTurn - 1, false, false},
		{"enough", 32, lightTurn, true, false},
		{"a whole burst", 32, 40, true, false},
		{"more than a burst", 0, 40, false, true},
	} {
		g, in := newIntoRig(1, 300, 2048)
		p, q := g.ports[0], g.rx[0]
		turn := func(wait int) {
			q.next = waiting(wait, 60)
			f := &dataplane.Frame{}
			p.readBatch(g.dp, f, 256)
			g.dp.Pool.FreeN(f.Buffers[:f.N])
			q.recycled = q.recycled[:0]
		}
		q.burst = 32
		turn(40) // the driver stops at 32
		held := make([]dataplane.BufferID, 290)
		g.dp.Pool.AllocN(held)
		q.burst = c.burst
		turn(c.wait)
		if len(in[0].offers) != 0 {
			t.Fatalf("%s: ReceiveInto with 10 buffers", c.name)
		}
		g.dp.Pool.FreeN(held)
		if direct := p.into != nil && !p.light; direct != c.direct || (p.into == nil) != c.forGood {
			t.Errorf("%s: into %v, light %v", c.name, p.into, p.light)
		}
		q.burst = 32
		turn(100)
		if len(in[0].offers) != 0 != c.direct {
			t.Errorf("%s: the next turn offered %v", c.name, in[0].offers)
		}
	}
}

// TestSuperFramesAreNotCopiedByTheDriver: a port that carries segmentation offload
// keeps its own way in.
func TestSuperFramesAreNotCopiedByTheDriver(t *testing.T) {
	_, in := newIntoRig(1, 40, 2048)
	dev := &gsoIntoDevice{newFakeDevice(1, packetio.Capabilities{Backend: "loop", MaxFrameSize: 2048, Offload: true}), in[0]}
	if p := NewPort("gso", dev); !p.gso || p.into != nil {
		t.Errorf("gso %v, into %v", p.gso, p.into)
	}
}

type gsoIntoDevice struct {
	*fakeDevice
	in *intoRx
}

func (d *gsoIntoDevice) RxQueue(int) packetio.RxQueue { return &gsoIntoRx{d.in} }
func (d *gsoIntoDevice) TxQueue(int) packetio.TxQueue { return &gsoIntoTx{} }

type gsoIntoRx struct{ *intoRx }

func (*gsoIntoRx) ReceiveOffload(int) ([]packetio.Desc, []packetio.Offload) { return nil, nil }

type gsoIntoTx struct{ fakeTx }

func (*gsoIntoTx) TransmitOffload([]packetio.Desc, []packetio.Offload) (int, error) { return 0, nil }

// TestTurnsStayAsLarge: a driver that gives more than 32 packets a call goes on filling
// the whole vector, also if it happens to give 32 at first.
func TestTurnsStayAsLarge(t *testing.T) {
	for _, c := range []struct {
		name         string
		burst, first int
		small, into  int // turns of fewer than 256 packets, and turns by ReceiveInto, of 1000
	}{
		{"no limit", 0, 1000, 0, 0},
		{"no limit, 32 at first", 0, 32, 1, 0},
		{"64 a call", 64, 1000, 1000, 0},
		{"32 a call", 32, 1000, 1000, 979},
	} {
		g, in := newIntoRig(1, 700, 2048)
		p, q := g.ports[0], g.rx[0]
		q.burst = c.burst
		small := 0
		for turn := range 1000 {
			q.next, q.recycled = waiting(1000, 60), q.recycled[:0]
			if turn == 0 {
				q.next = q.next[:c.first]
			}
			f := &dataplane.Frame{}
			if p.readBatch(g.dp, f, 256) < 256 {
				small++
			}
			g.dp.Pool.FreeN(f.Buffers[:f.N])
		}
		if small != c.small || len(in[0].offers) != c.into {
			t.Errorf("%s: %d small turns and %d by ReceiveInto, want %d and %d", c.name, small, len(in[0].offers), c.small, c.into)
		}
	}
}

// TestOnceMoreThan32StaysWithReceive: a driver that has given more than 32 packets once
// is never asked for turns again, also when it stops at 32 from then on.
func TestOnceMoreThan32StaysWithReceive(t *testing.T) {
	for _, first := range []int{40, 32} {
		g, in := newIntoRig(1, 700, 2048)
		p, q := g.ports[0], g.rx[0]
		for turn := range 50 {
			q.next, q.recycled = waiting(100, 60), q.recycled[:0]
			if turn == 0 {
				q.next = q.next[:first]
			}
			f := &dataplane.Frame{}
			p.readBatch(g.dp, f, 256)
			g.dp.Pool.FreeN(f.Buffers[:f.N])
			q.burst = 32
		}
		if none := first > 32; (len(in[0].offers) == 0) != none {
			t.Errorf("%d packets at first: %d turns by ReceiveInto", first, len(in[0].offers))
		}
	}
}

// TestRoundedRequestSaysNothingAboutTheDriver: packetio asks DPDK for 32 packets when the
// vector has room for 39. A driver that then gives 32 has given all it was asked for, and
// may well fill a whole vector.
func TestRoundedRequestSaysNothingAboutTheDriver(t *testing.T) {
	for _, c := range []struct{ room, burst, into int }{
		{33, 0, 0}, {39, 0, 0}, // no limit
		{39, 32, 0}, {40, 32, 1}, // 32 a call, which only shows with room for 40
	} {
		g, in := newIntoRig(1, 700, 2048)
		p, q := g.ports[0], g.rx[0]
		q.burst, q.eights = c.burst, true
		for _, room := range []int{c.room, 32} {
			q.next, q.recycled = waiting(1000, 60), q.recycled[:0]
			f := &dataplane.Frame{}
			p.readBatch(g.dp, f, room)
			g.dp.Pool.FreeN(f.Buffers[:f.N])
		}
		if len(in[0].offers) != c.into {
			t.Errorf("room for %d, %d a call: %d turns by ReceiveInto, want %d", c.room, c.burst, len(in[0].offers), c.into)
		}
	}
}
