package pktio

import (
	"bytes"
	"errors"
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
	groups bool  // asks the driver for a multiple of eight, as packetio does with DPDK
	err    error // what every call returns with its packets
}

func (q *intoRx) ReceiveInto(mem []byte, into []packetio.Desc) (n, tooLong int, err error) {
	q.offers = append(q.offers, len(into))
	for _, d := range into {
		if d.Len == 0 || d.Addr >= uint64(len(mem)) || uint64(d.Len) > uint64(len(mem))-d.Addr {
			return 0, 0, packetio.ErrBadLength
		}
	}
	left := len(into)
	if q.groups && left > 8 {
		left -= left % 8
	}
	for left > 0 {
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
	return n, tooLong, q.err
}

// fromTx is a loopTx that can copy out of the caller's memory.
type fromTx struct {
	*loopTx
	batches int
}

func (q *fromTx) TransmitFrom(mem []byte, from []packetio.Desc) (int, error) {
	q.batches++
	// What is before the first bad entry goes out. The entry is only an error once it is
	// the next one.
	bad := slices.IndexFunc(from, func(d packetio.Desc) bool {
		return d.Len == 0 || d.Options != 0 || d.Addr+uint64(d.Len) > uint64(len(mem)) || int(d.Len) > q.room
	})
	if bad == 0 {
		return 0, packetio.ErrBadLength
	}
	good := from
	if bad > 0 {
		good = from[:bad]
	}
	n, err := q.SendFunc(len(good), func(i int, b []byte) int { return copy(b, mem[good[i].Addr:][:good[i].Len]) })
	if err == nil && n == bad {
		err = packetio.ErrBadLength
	}
	return n, err
}

type intoDevice struct {
	*loopDevice
	in  *intoRx
	out packetio.TxQueue
}

func (d *intoDevice) TxQueue(int) packetio.TxQueue { return d.out }

func (d *intoDevice) RxQueue(int) packetio.RxQueue { return d.in }

// newIntoRig is newLoopRig with queues that copy by themselves.
func newIntoRig(ports, buffers, maxFrame int) (*loopRig, []*intoRx) {
	g := newLoopRig(ports, buffers, maxFrame)
	var in []*intoRx
	for i, p := range g.ports {
		dev := &intoDevice{p.dev.(*loopDevice), &intoRx{loopRx: g.rx[i]}, g.tx[i]}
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
		fmt.Fprintln(&b, i, counters(p), g.rx[i].next)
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
		check := func() {}
		if seed%3 != 0 { // nothing of it shows
			got.dp.Pool, check = spacedPool(t, buffers, []int{2112, 4160}[seed%3-1])
		}
		for i := range got.rx {
			r.Read(got.rx[i].reg.mem[:40*loopStride])
			copy(want.rx[i].reg.mem, got.rx[i].reg.mem)
			got.ports[i].SharesWorker(ports)
			want.ports[i].SharesWorker(ports)
			got.ports[i].sharers = moreCallPorts // so it takes what an ordinary turn does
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
		check()
	}
	for _, name := range []string{"too few buffers", "many packets after a light turn", "only packets that are too long", "64"} {
		if seen[name] < 50 {
			t.Errorf("%q happened %d times only", name, seen[name])
		}
	}
}

// TestAFullTurnMatchesReceive: 256 packets in one turn arrive as they do from a driver that
// fills the vector, also with some that are too long for a buffer.
func TestAFullTurnMatchesReceive(t *testing.T) {
	for _, long := range []int{0, 1, 40} {
		r := rand.New(rand.NewSource(int64(long)))
		got, in := newIntoRig(1, 700, 2048)
		want := newLoopRig(1, 700, 2048)
		r.Read(got.rx[0].reg.mem)
		copy(want.rx[0].reg.mem, got.rx[0].reg.mem)
		descs := waiting(256, 60)
		for i := range descs {
			descs[i].Len = uint32(14 + r.Intn(1500))
		}
		for _, i := range r.Perm(256)[:long] {
			descs[i].Len = 3000
		}
		got.rx[0].next, got.rx[0].burst, want.rx[0].next = descs, 32, slices.Clone(descs)
		p := got.ports[0]
		p.ask, p.intoLeft, p.light = 256, recheckTurns, false
		f := []*dataplane.Frame{{}, {}}
		a, b := p.readBatch(got.dp, f[0], 256), want.ports[0].readBatch(want.dp, f[1], 256)
		if a != 256-long || a != b || !slices.Equal(in[0].offers, []int{256}) {
			t.Fatalf("%d too long: received %d, want %d; offered %v", long, a, b, in[0].offers)
		}
		if a, b := intoState(got, f[0]), intoState(want, f[1]); a != b {
			t.Fatalf("%d too long:\n%s", long, firstDiff(a, b))
		}
		if p.ask != 256 {
			t.Errorf("%d too long: the next turn asks for %d, but this one was full", long, p.ask)
		}
	}
}

func TestNextAsk(t *testing.T) {
	for _, c := range [][3]int{ // asked, took, next
		{64, 0, 64}, {64, 16, 64}, {64, 32, 64}, {64, 63, 64}, {64, 64, 128},
		{128, 15, 64}, {128, 16, 64}, {128, 64, 64}, {128, 65, 128}, {128, 127, 128}, {128, 128, 256},
		{256, 0, 64}, {256, 15, 64}, {256, 16, 128}, {256, 128, 128}, {256, 129, 256}, {256, 255, 256}, {256, 256, 256},
		{32, 32, 64}, {56, 56, 112}, {96, 56, 96}, // as much as there was room or buffers for
	} {
		if n := nextAsk(c[0], c[1]); n != c[2] {
			t.Errorf("asked for %d and got %d: the next turn asks for %d, want %d", c[0], c[1], n, c[2])
		}
	}
}

// TestAQuietLookStartsOver: a port that finds nothing in an ordinary turn asks for few
// packets again, too.
func TestAQuietLookStartsOver(t *testing.T) {
	g, in := newIntoRig(1, 700, 2048)
	p, q := g.ports[0], g.rx[0]
	q.burst, p.ask, p.light, p.trust = 32, 256, true, 1
	for _, n := range []int{lightTurn - 1, 100, 40} {
		q.next = append(q.next, waiting(n, 60)...)
		f := &dataplane.Frame{}
		p.readBatch(g.dp, f, 256)
		g.dp.Pool.FreeN(f.Buffers[:f.N])
	}
	if want := []int{64}; !slices.Equal(in[0].offers, want) {
		t.Errorf("offered %v, want %v", in[0].offers, want)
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
		{"busy", 1, 0, false, false, 700, []int{100, 100, 100, 100, 100, 100, 100, 100}, []int{64, 128, 256, 256, 256}},
		// The first turn is always an ordinary one, which takes 64.
		{"very busy", 1, 0, true, false, 700, []int{1000, 500, 500, 500, 500}, []int{64, 128, 256, 256}},
		{"busy beside another", 2, 0, true, false, 700, []int{1000, 500, 500, 500}, []int{64, 128, 128}},
		{"busy, one of three", 3, 0, true, false, 700, []int{1000, 500, 500, 500}, []int{64, 64, 64}},
		{"busy, then less", 1, 0, true, false, 700, []int{100, 28, 128, 129, 100, 64, 40}, []int{64, 128, 256, 256, 128, 64}},
		{"quiet starts over", 1, 0, true, false, 700, []int{100, 28, 128, 3, 40, 40}, []int{64, 128, 256, 64}},
		{"too long ones make a turn full", 1, 0, true, false, 700, []int{100, 28, -128, 200}, []int{64, 128, 256}},
		{"busy, then half as much", 1, 0, true, false, 700, []int{100, 28, 128, 128, 40}, []int{64, 128, 256, 128}},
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
			p.intoLeft, p.trust = recheckTurns, recheckTurns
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
// keeps its own way in and out.
func TestSuperFramesAreNotCopiedByTheDriver(t *testing.T) {
	_, in := newIntoRig(1, 40, 2048)
	dev := &gsoIntoDevice{newFakeDevice(1, packetio.Capabilities{Backend: "loop", MaxFrameSize: 2048, Offload: true}), in[0]}
	if p := NewPort("gso", dev); !p.gso || p.into != nil || p.from != nil {
		t.Errorf("gso %v, into %v, from %v", p.gso, p.into, p.from)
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

type gsoIntoTx struct{ fromTx }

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
		{"32 a call", 32, 1000, 23, 979},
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

// TestTransmitFromMatchesSendFunc gives the same packets to ports that let the driver
// copy them out and to ports that do not: the same goes on the wire, and the same
// counters and free buffers are left, whatever the ring takes and when it fails.
func TestTransmitFromMatchesSendFunc(t *testing.T) {
	seen := map[string]int{}
	for seed := int64(0); seed < 400; seed++ {
		r := rand.New(rand.NewSource(seed))
		maxFrame := []int{0, 1000, 2048, 1 << 16}[r.Intn(4)]
		got, want := newLoopRig(1, 700, maxFrame), newLoopRig(1, 700, maxFrame)
		check := func() {}
		if seed%3 != 0 { // nothing of it shows
			got.dp.Pool, check = spacedPool(t, 700, []int{2112, 4160}[seed%3-1])
		}
		out := &fromTx{loopTx: got.tx[0]}
		got.ports[0] = NewPort("from", &intoDevice{got.ports[0].dev.(*loopDevice), &intoRx{loopRx: got.rx[0]}, out})
		want.ports[0] = NewPort("func", want.ports[0].dev)
		rigs := []*loopRig{got, want}
		if seed%2 == 0 {
			got.dp.Pool.EnableDebug()
			want.dp.Pool.EnableDebug()
		}
		for step := range 6 {
			n := []int{0, 1, 5, 64, 256, 300}[r.Intn(6)]
			var take []int
			for k := r.Intn(4); k > 0; k-- {
				take = append(take, r.Intn(80))
			}
			fail, busy, odd, change := r.Intn(5), r.Intn(2)*r.Intn(50), []int{5, 1000}[r.Intn(2)], r.Int63()
			allLong := r.Intn(10) == 0
			for _, g := range rigs {
				tx, pool, c := g.tx[0], g.dp.Pool, rand.New(rand.NewSource(change))
				tx.take, tx.fail, tx.busy, tx.calls, tx.keep, tx.wire = take, fail, busy, 0, true, nil
				var ids []dataplane.BufferID
				for range n {
					if c.Intn(odd) == 0 {
						if id, ok := pool.AllocChainFrom(make([]byte, 5000)); ok {
							pool.Meta(id).GSOType = 1
							ids = append(ids, id)
							continue
						}
					}
					id, ok := pool.Alloc()
					if !ok {
						break
					}
					ln := uint16(1 + c.Intn(1200))
					if allLong {
						ln = 1001
					}
					pool.Meta(id).Reset(uint16(c.Intn(dataplane.Headroom+1)), ln, 1)
					c.Read(pool.Bytes(id, pool.Meta(id)))
					ids = append(ids, id)
				}
				g.ports[0].writeIDs(g.dp, ids)
				if tx.calls > 1 {
					seen["more than one call"]++
				}
			}
			if a, b := got.state(&dataplane.Frame{}), want.state(&dataplane.Frame{}); a != b {
				t.Fatalf("seed %d step %d:\n%s", seed, step, firstDiff(a, b))
			}
			if n > 256 {
				seen["more than a vector"]++
			}
		}
		p := got.ports[0]
		for name, n := range map[string]uint64{"sent": p.TxPackets, "too long": p.TxOversize, "errors": p.TxErrors,
			"dropped": p.TxDropped, "ring full": p.TxRingFull, "batches from memory": uint64(out.batches)} {
			if n != 0 {
				seen[name]++
			}
		}
		check()
	}
	for _, name := range []string{"more than one call", "more than a vector", "sent", "too long", "errors", "dropped", "ring full", "batches from memory"} {
		if seen[name] < 50 {
			t.Errorf("%q happened %d times only", name, seen[name])
		}
	}
}

// TestEachDirectionByItself: a driver may copy in one direction and not in the other.
func TestEachDirectionByItself(t *testing.T) {
	g := newLoopRig(1, 40, 2048)
	plain := g.ports[0].dev.(*loopDevice)
	for _, c := range []struct {
		dev        Device
		into, from bool
	}{
		{plain, false, false},
		{&intoDevice{plain, &intoRx{loopRx: g.rx[0]}, g.tx[0]}, true, false},
		{&fromDevice{plain, &fromTx{loopTx: g.tx[0]}}, false, true},
	} {
		if p := NewPort("p", c.dev); (p.into != nil) != c.into || (p.from != nil) != c.from {
			t.Errorf("into %v and from %v, want %v and %v", p.into, p.from, c.into, c.from)
		}
	}
}

// TestAFailedQueueIsLeftAlone: once a queue says that it has failed for good the port does
// not call it again, and does not wait for it. What would go out of it is dropped and
// counted. The other direction goes on.
func TestAFailedQueueIsLeftAlone(t *testing.T) {
	failed := fmt.Errorf("%w: a count that cannot be", packetio.ErrQueueFailed)
	for _, copies := range []bool{true, false} { // by the driver, or by the port
		const buffers = 100
		g, in := newIntoRig(1, buffers, 2048)
		out := &fromTx{loopTx: g.tx[0]}
		p := NewPort("both", &intoDevice{g.ports[0].dev.(*intoDevice).loopDevice, in[0], out})
		if !copies {
			p.into, p.from = nil, nil
		}
		p.light = false
		g.dp.Pool.EnableDebug()
		f := &dataplane.Frame{}
		arrive := func() {
			for i := range 20 {
				in[0].next = append(in[0].next, packetio.Desc{Addr: uint64(i*loopStride + 128), Len: uint32(60 + i)})
			}
		}
		arrive()
		in[0].burst = 32

		// It took 8 of 20 before it failed, and says so together with the error.
		if n := p.readBatch(g.dp, f, 256); n != 20 {
			t.Fatalf("received %d", n)
		}
		out.take, out.fail, out.why, out.busy = []int{8}, 1, failed, 50
		p.writeIDs(g.dp, f.Buffers[:f.N])
		if want := uint64(8*60 + 28); p.TxPackets != 8 || p.TxBytes != want || p.TxDropped != 12 || p.TxErrors != 1 {
			t.Errorf("%d packets and %d bytes sent, %d dropped, %d errors; want 8, %d, 12 and 1", p.TxPackets, p.TxBytes, p.TxDropped, p.TxErrors, want)
		}
		arrive()
		f = &dataplane.Frame{}
		if n := p.readBatch(g.dp, f, 256); n != 20 {
			t.Fatalf("received %d after the transmit queue failed", n)
		}
		p.writeIDs(g.dp, f.Buffers[:f.N])
		if out.calls != 1 || p.TxDropped != 32 || p.TxPackets != 8 || p.TxErrors != 1 || p.TxRetry.Waits != 0 {
			t.Errorf("%d calls, %d dropped, %d sent, %d errors, %d waits; want 1, 32, 8, 1 and 0", out.calls, p.TxDropped, p.TxPackets, p.TxErrors, p.TxRetry.Waits)
		}

		in[0].err, in[0].fakeRx.dead = failed, failed
		for range askTurns {
			p.readBatch(g.dp, &dataplane.Frame{}, 256) // finds out
		}
		calls := in[0].calls
		arrive()
		for range 3 {
			if n := p.readBatch(g.dp, &dataplane.Frame{}, 256); n != 0 {
				t.Errorf("%d packets from a queue that failed", n)
			}
		}
		in[0].filled = 1 // Poll says that something waits
		if in[0].calls != calls || p.Pending() || in[0].polls != 0 {
			t.Errorf("a queue that failed was called %d times and polled %d times", in[0].calls-calls, in[0].polls)
		}
		if n := g.dp.Pool.NumFree(); n != buffers {
			t.Errorf("%d buffers are free, want all %d", n, buffers)
		}
	}
}

// askedRx counts how often it is asked whether it has failed.
type askedRx struct {
	*intoRx
	asked int
}

func (q *askedRx) Err() error { q.asked++; return q.intoRx.Err() }

// TestHowAPortHearsOfAFailure: the call that ends a receive queue says so, and the port
// does not call it again. A closed queue has not failed. A quiet port asks now and then,
// because with DPDK the question takes a lock.
func TestHowAPortHearsOfAFailure(t *testing.T) {
	for _, c := range []struct {
		err    error
		failed bool
	}{
		{fmt.Errorf("%w: a count that cannot be", packetio.ErrQueueFailed), true},
		{packetio.ErrClosed, false},
	} {
		g, in := newIntoRig(1, 100, 2048)
		p := g.ports[0]
		p.light, in[0].err = false, c.err
		p.readBatch(g.dp, &dataplane.Frame{}, 256)
		if len(in[0].offers) != 1 || p.rxFailed != c.failed {
			t.Errorf("%v: after %d calls the port says failed %v, want %v", c.err, len(in[0].offers), p.rxFailed, c.failed)
		}
	}

	g, in := newIntoRig(1, 100, 2048)
	p, q := g.ports[0], &askedRx{intoRx: in[0]}
	p.rxq, p.into = q, nil
	for range 3 * askTurns {
		p.readBatch(g.dp, &dataplane.Frame{}, 256)
	}
	if q.asked != 3 {
		t.Errorf("asked %d times in %d turns, want 3", q.asked, 3*askTurns)
	}
}

// TestAFailedQueueFreesWholeChains: all buffers of a super-frame go back to the pool.
func TestAFailedQueueFreesWholeChains(t *testing.T) {
	g, _ := newIntoRig(1, 100, 2048)
	p, pool := g.ports[0], g.dp.Pool
	p.txFailed = true
	id, ok := pool.AllocChainFrom(make([]byte, 5000))
	if !ok {
		t.Fatal("no buffers")
	}
	pool.Meta(id).GSOType = 1
	p.writeIDs(g.dp, []dataplane.BufferID{id})
	if n := pool.NumFree(); n != 100 || p.TxDropped != 1 {
		t.Errorf("%d buffers are free and %d packets dropped, want 100 and 1", n, p.TxDropped)
	}
}

type fromDevice struct {
	*loopDevice
	out *fromTx
}

func (d *fromDevice) TxQueue(int) packetio.TxQueue { return d.out }

// TestGoodPacketsBesideAnError: a queue that fails says so together with the packets that
// came before. Those are received, and those that were sent are not sent again. Every
// buffer comes back once.
func TestGoodPacketsBesideAnError(t *testing.T) {
	const buffers = 100
	g, in := newIntoRig(1, buffers, 2048)
	out := &fromTx{loopTx: g.tx[0]}
	p := NewPort("both", &intoDevice{g.ports[0].dev.(*intoDevice).loopDevice, in[0], out})
	g.dp.Pool.EnableDebug()
	for i := range 20 {
		in[0].next = append(in[0].next, packetio.Desc{Addr: uint64(i*loopStride + 128), Len: uint32(60 + i)})
	}
	in[0].burst, in[0].err = 32, errors.New("the queue failed")
	p.light = false
	f := &dataplane.Frame{}
	if n := p.readBatch(g.dp, f, 256); n != 20 || f.N != 20 || p.RxPackets != 20 || len(in[0].offers) != 1 {
		t.Fatalf("received %d, and the frame has %d; want the 20 that came with the error, by ReceiveInto", n, f.N)
	}
	for i, id := range f.Buffers[:f.N] {
		if m := g.dp.Pool.Meta(id); int(m.Length) != 60+i {
			t.Errorf("packet %d has %d bytes, want %d", i, m.Length, 60+i)
		}
	}

	g.tx[0].take, g.tx[0].fail, g.tx[0].keep = []int{7}, 1, true
	p.writeIDs(g.dp, f.Buffers[:f.N])
	if out.batches != 1 || len(g.tx[0].wire) != 7 || p.TxPackets != 7 || p.TxDropped != 13 || p.TxErrors != 1 {
		t.Errorf("%d calls put %d packets on the wire; %d sent, %d dropped and %d errors counted; want 1, 7, 7, 13 and 1",
			out.batches, len(g.tx[0].wire), p.TxPackets, p.TxDropped, p.TxErrors)
	}
	for i, w := range g.tx[0].wire {
		if len(w) != 60+i {
			t.Errorf("packet %d on the wire has %d bytes, want %d", i, len(w), 60+i)
		}
	}
	if n := g.dp.Pool.NumFree(); n != buffers {
		t.Errorf("%d buffers are free, want all %d", n, buffers)
	}
}
