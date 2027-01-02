package pktio

import (
	"errors"
	"slices"
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/txretry"
)

// sharedCard is a card, its driver and the store of frames in one. It gives packets of these lengths.
type sharedCard struct {
	t        *testing.T
	metas    []dataplane.PacketBuffer
	free     []uint32
	lengths  []uint16
	tag      uint16
	tagged   int
	sent     []uint32
	accept   []int // what each Send takes, and then everything
	inFlight int
	fail     error
	asks     int  // calls of Send
	alone    bool // only the device has failed, the store has not
	dropped  uint64
	keeps    bool     // it has sent buffers back only at done
	out      []uint32 // what it keeps
}

// done gives back the first n buffers that the card still has.
func (c *sharedCard) done(n int) {
	c.free = append(c.free, c.out[:n]...)
	c.out = c.out[n:]
}

type badPacket struct{ at int }

func (b badPacket) Error() string        { return "bad packet" }
func (b badPacket) Index() int           { return b.at }
func (b badPacket) Is(target error) bool { return target == packetio.ErrBadLength }

func (c *sharedCard) Alloc(ids []uint32) (int, error) {
	n := min(len(ids), len(c.free))
	copy(ids, c.free[len(c.free)-n:])
	c.free = c.free[:len(c.free)-n]
	return n, c.fail
}
func (c *sharedCard) Release(ids []uint32) error { c.free = append(c.free, ids...); return c.fail }
func (c *sharedCard) Recover([]uint32) (int, error) {
	return 0, c.fail
}
func (c *sharedCard) SetTag(tag uint16) { c.tag = tag; c.tagged++ }
func (c *sharedCard) Dropped() uint64   { return c.dropped }
func (c *sharedCard) NumFree() int      { return len(c.free) }
func (c *sharedCard) Err() error {
	if c.alone {
		return nil
	}
	return c.fail
}
func (c *sharedCard) NumInFlight() int { return c.inFlight }

func (c *sharedCard) Receive(ids []uint32) (n int, bytes uint64, err error) {
	if c.fail != nil {
		return 0, 0, c.fail
	}
	n, _ = c.Alloc(ids[:min(len(ids), len(c.lengths))])
	for i, l := range c.lengths[:n] {
		c.metas[ids[i]] = dataplane.PacketBuffer{DataOff: 128, Length: l, InputIf: c.tag}
		bytes += uint64(l)
	}
	c.lengths = c.lengths[n:]
	return n, bytes, nil
}

func (c *sharedCard) Send(ids []uint32) (n int, bytes uint64, err error) {
	c.asks++
	if c.fail != nil {
		return 0, 0, c.fail
	}
	for i, id := range ids {
		if l := c.metas[id].Length; l == 0 || l > 1900 {
			return 0, 0, badPacket{i}
		}
	}
	n = len(ids)
	if len(c.accept) > 0 {
		n, c.accept = min(n, c.accept[0]), c.accept[1:]
	}
	for _, id := range ids[:n] {
		bytes += uint64(c.metas[id].Length)
	}
	c.sent = append(c.sent, ids[:n]...)
	if c.out = append(c.out, ids[:n]...); !c.keeps {
		c.done(len(c.out))
	}
	return n, bytes, nil
}

func newSharedCard(t *testing.T) (*sharedCard, *Port, *dataplane.Dataplane) {
	t.Helper()
	const n, stride = 2048, 2112
	c := &sharedCard{t: t, metas: make([]dataplane.PacketBuffer, n), inFlight: 1}
	for i := range n {
		c.free = append(c.free, uint32(i))
	}
	pool, err := dataplane.NewSharedPool(c.metas, make([]byte, n*stride), 2048, stride, c, 256)
	if err != nil {
		t.Fatal(err)
	}
	p := NewSharedPort("card0", 0, packetio.Capabilities{Backend: "dpdk", MaxFrameSize: 1900}, c, c, pool)
	p.Port = 5
	return c, p, &dataplane.Dataplane{Pool: pool}
}

func lengths(n int, l uint16) (out []uint16) {
	for range n {
		out = append(out, l)
	}
	return out
}

func (c *sharedCard) whole(pool *dataplane.BufferPool) {
	c.t.Helper()
	seen := make([]bool, len(c.metas))
	n := 0
	see := func(id uint32) {
		if seen[id] {
			c.t.Errorf("frame %d is there twice", id)
		}
		seen[id] = true
		n++
	}
	for _, id := range append(slices.Clone(c.free), c.out...) {
		see(id)
	}
	for id, ok := pool.PopFree(); ok; id, ok = pool.PopFree() {
		see(uint32(id))
	}
	if n != len(c.metas) {
		c.t.Errorf("%d of %d frames are there", n, len(c.metas))
	}
}

// Packets are sent out of the buffers they arrived in.
func TestSharedPort(t *testing.T) {
	c, p, dp := newSharedCard(t)
	c.lengths = lengths(300, 60)
	f := &dataplane.Frame{}
	const turn = dataplane.MaxFrame // a port on its own takes the whole vector
	if n := p.Sweep(dp, f, dataplane.MaxFrame); n != turn || f.N != n {
		t.Fatalf("%d packets, %d in the vector", n, f.N)
	}
	for _, id := range f.Buffers[:f.N] {
		if m := dp.Pool.Meta(id); m.InputIf != 5 || m.Length != 60 || m.OutputIf != 0 || m.NextHop != 0 {
			t.Fatalf("%+v", *m)
		}
	}
	first := f.Buffers[0]
	p.Write(dp, f)
	if len(c.sent) != turn || c.sent[0] != uint32(first) {
		t.Errorf("sent %d, the first out of %d and not %d", len(c.sent), c.sent[0], first)
	}
	f.N = 0
	p.Sweep(dp, f, dataplane.MaxFrame)
	p.Write(dp, f)
	if p.RxPackets != 300 || p.TxPackets != 300 || p.RxBytes != 18000 || p.TxBytes != 18000 || p.TxDropped != 0 || c.tagged != 1 {
		t.Errorf("%d and %d packets, %d and %d bytes, %d dropped, tagged %d times", p.RxPackets, p.TxPackets, p.RxBytes, p.TxBytes, p.TxDropped, c.tagged)
	}
	c.whole(dp.Pool)
	if !p.Receives() || !p.MustPoll() || !p.Pending() || p.Frames() != 2048 {
		t.Error("it does not say what it is")
	}
}

// A vector that has no room for a whole burst is left as it is, and nothing is written behind it.
func TestSharedPortFullVector(t *testing.T) {
	c, p, dp := newSharedCard(t)
	c.lengths = lengths(100, 60)
	for _, room := range []int{0, 10, driverBurst - 1} {
		f := &dataplane.Frame{N: dataplane.MaxFrame - room}
		if n := p.Sweep(dp, f, dataplane.MaxFrame); n != 0 || f.N != dataplane.MaxFrame-room {
			t.Errorf("room for %d: %d packets, %d in the vector", room, n, f.N)
		}
	}
	f := &dataplane.Frame{N: dataplane.MaxFrame - driverBurst}
	if n := p.Sweep(dp, f, dataplane.MaxFrame); n != driverBurst || f.N != dataplane.MaxFrame {
		t.Errorf("%d packets, %d in the vector", n, f.N)
	}
}

// At the end of a worker's turn an empty vector gets a whole burst, for the driver gives no less. One that has packets
// already does not grow beyond what was asked for.
func TestSharedPortSmallVector(t *testing.T) {
	c, p, dp := newSharedCard(t)
	c.lengths = lengths(64, 60)
	f := &dataplane.Frame{}
	if n := p.Sweep(dp, f, 0); n != 0 || f.N != 0 {
		t.Errorf("%d packets, and none were asked for", n)
	}
	for _, max := range []int{16, 1} {
		f.N = 0
		if n := p.Sweep(dp, f, max); n != driverBurst || f.N != n {
			t.Errorf("max %d: %d packets, %d in the vector", max, n, f.N)
		}
		if n := p.Sweep(dp, f, max); n != 0 || f.N != driverBurst {
			t.Errorf("max %d: %d more packets, %d in the vector", max, n, f.N)
		}
		p.Write(dp, f)
	}
	c.whole(dp.Pool)
}

// What the driver could not put into one buffer is counted.
func TestSharedPortCountsWhatIsTooLong(t *testing.T) {
	c, p, dp := newSharedCard(t)
	for _, dropped := range []uint64{0, 3, 3, 5} {
		c.dropped = dropped
		if p.Sweep(dp, &dataplane.Frame{}, 64); p.RxOversize != dropped {
			t.Errorf("%d, want %d", p.RxOversize, dropped)
		}
	}
}

// The ring takes a part, then nothing, and then the rest. What it does not take in the end is dropped once.
func TestSharedPortRingFull(t *testing.T) {
	for _, c := range []struct {
		accept   []int
		inFlight int
		sent     uint64
	}{{[]int{20, 0, 10}, 1, 64}, {[]int{20, 0}, 0, 20}} {
		card, p, dp := newSharedCard(t)
		card.accept, card.inFlight = c.accept, c.inFlight
		card.lengths = lengths(64, 60)
		f := &dataplane.Frame{}
		p.Sweep(dp, f, dataplane.MaxFrame)
		p.Write(dp, f)
		if p.TxPackets != c.sent || p.TxDropped != 64-c.sent || p.TxBytes != 60*c.sent {
			t.Errorf("%v: %d sent, %d dropped, %d bytes", c.accept, p.TxPackets, p.TxDropped, p.TxBytes)
		}
		card.whole(dp.Pool)
	}
}

// Batch after batch, with a ring that takes only a part of some, packets that cannot be sent, and buffers that come back
// late: what is sent is in the order in which it came, and no buffer is with two at a time.
func TestSharedPortKeepsTheOrder(t *testing.T) {
	c, p, dp := newSharedCard(t)
	c.keeps = true
	takes := []int{64, 20, 0, 7, 64, 1, 33, 0, 0, 64}
	var want, got []uint64
	next := uint64(1)
	for turn := range 500 {
		c.lengths = append(c.lengths, lengths(40+turn%50, 60)...)
		c.accept = []int{takes[turn%len(takes)], takes[turn*3%len(takes)]}
		f := &dataplane.Frame{}
		p.Sweep(dp, f, dataplane.MaxFrame)
		for i, id := range f.Buffers[:f.N] {
			if slices.Contains(c.out, uint32(id)) {
				t.Fatal("a buffer that the card still has")
			}
			m := dp.Pool.Meta(id)
			m.NextHop = uint32(next)
			if i == 5 && turn%7 == 0 {
				m.Length = 0
			} else {
				want = append(want, next)
			}
			next++
		}
		was := len(c.sent)
		dropped := p.TxDropped
		p.Write(dp, f)
		for _, id := range c.sent[was:] {
			got = append(got, uint64(c.metas[id].NextHop))
		}
		if p.TxDropped-dropped > 1 || turn%7 != 0 && p.TxDropped != dropped {
			t.Fatalf("turn %d: %d dropped", turn, p.TxDropped-dropped)
		}
		c.done(max(0, len(c.out)-300))
	}
	if !slices.Equal(got, want) {
		t.Errorf("%d packets sent, %d wanted, or not in their order", len(got), len(want))
	}
	c.whole(dp.Pool)
}

// A port takes its share of the vector in its turn, in whole calls to the driver, and never less than the 64 it
// took before. One of many takes no more than those that copy.
func TestSharedPortOfMany(t *testing.T) {
	for _, tc := range []struct{ vector, ports, want int }{
		{256, 1, 256}, {256, 2, 128}, {256, 3, 64}, {256, 4, 64}, {256, 5, 32}, {256, 16, 32},
		{128, 1, 128}, {128, 2, 64}, {128, 3, 64}, {128, 4, 64}, {128, 5, 32}, // 64 is what they took before
		{64, 1, 64}, {64, 2, 64}, {64, 4, 64}, {32, 1, 32}, {32, 2, 32},
	} {
		if got := sharedTurn(tc.vector, tc.ports, false); got != tc.want {
			t.Errorf("vector of %d, %d ports: a turn of %d, want %d", tc.vector, tc.ports, got, tc.want)
		}
		if tc.want > rxVector && tc.ports*tc.want > tc.vector { // a larger turn is never at another port's cost
			t.Errorf("vector of %d: %d ports with %d each do not fit", tc.vector, tc.ports, tc.want)
		}
		c, p, dp := newSharedCard(t)
		c.lengths = lengths(600, 60)
		p.SharesWorker(tc.ports)
		if n := p.Sweep(dp, &dataplane.Frame{}, tc.vector); n != tc.want {
			t.Errorf("vector of %d, %d ports: %d packets, want %d", tc.vector, tc.ports, n, tc.want)
		}
	}
}

// Beside a port that copies, a port takes what that one does.
func TestSharedPortBesideCopying(t *testing.T) {
	for _, tc := range []struct{ vector, ports, want int }{
		{256, 2, rxVector}, {256, 4, rxVector}, {256, 5, driverBurst}, {128, 2, rxVector}, {32, 2, driverBurst},
	} {
		c, p, dp := newSharedCard(t)
		c.lengths = lengths(600, 60)
		p.SharesWorker(tc.ports)
		p.BesideCopying(true)
		if n := p.Sweep(dp, &dataplane.Frame{}, tc.vector); n != tc.want {
			t.Errorf("vector of %d, %d ports: %d packets, want %d", tc.vector, tc.ports, n, tc.want)
		}
		p.BesideCopying(false)
		if n, want := p.Sweep(dp, &dataplane.Frame{}, tc.vector), sharedTurn(tc.vector, tc.ports, false); n != want {
			t.Errorf("vector of %d, %d ports, alone again: %d packets, want %d", tc.vector, tc.ports, n, want)
		}
	}
	// A set tells its ports: one that receives and does not share memory is one that copies.
	c, p, dp := newSharedCard(t)
	q := NewSharedPort("card1", 0, packetio.Capabilities{Backend: "dpdk", MaxFrameSize: 1900}, c, c, dp.Pool)
	if NewMultiPort(p, q); p.besideCopying || q.besideCopying {
		t.Error("two ports that share memory are told that one copies")
	}
	g, _ := newIntoRig(1, 1200, 2048) // a port that copies
	mp := &MultiPort{Ports: []*Port{p, g.ports[0]}, RX: []*Port{p, g.ports[0]}}
	if mp.refresh(); !p.besideCopying || p.workerPorts != 2 {
		t.Errorf("beside a port that copies: told %v, and that the worker reads %d ports", p.besideCopying, p.workerPorts)
	}
	if mp.RX = mp.RX[:1]; true {
		mp.Ports = mp.Ports[:1]
		if mp.refresh(); p.besideCopying || p.workerPorts != 1 {
			t.Errorf("alone again: told %v, and that the worker reads %d ports", p.besideCopying, p.workerPorts)
		}
	}
}

// Two busy ports of one worker each get their half of every vector, in the set as the worker reads it.
func TestSharedPortsShareTheVector(t *testing.T) {
	for _, vector := range []int{256, 128} {
		c, p, dp := newSharedCard(t)
		c.lengths = lengths(2000, 60)
		q := NewSharedPort("card1", 0, packetio.Capabilities{Backend: "dpdk", MaxFrameSize: 1900}, c, c, dp.Pool)
		mp := NewMultiPort(p, q)
		for sweep := range 3 {
			f := &dataplane.Frame{}
			before := [2]uint64{p.RxPackets, q.RxPackets}
			if n := mp.Sweep(dp, f, vector); n != vector || f.N != vector {
				t.Fatalf("vector of %d, sweep %d: %d packets, %d in the vector", vector, sweep, n, f.N)
			}
			if a, b := p.RxPackets-before[0], q.RxPackets-before[1]; a != uint64(vector/2) || b != a {
				t.Errorf("vector of %d, sweep %d: the ports took %d and %d, want %d each", vector, sweep, a, b, vector/2)
			}
			dp.Pool.FreeN(f.Buffers[:f.N])
		}
	}
}

// A ring that takes nothing for a while costs a port whose turns may be larger the 64 packets it would have cost
// before, not the vector: the rest has attempts of its own. Where turns are as they were, it costs the vector.
func TestSharedPortLargeBurstRingStalls(t *testing.T) {
	for ports, lost := range map[int]int{1: 64, 2: 64, 3: 256, -2: 128} { // -2: two ports and a vector of 128
		card, p, dp := newSharedCard(t)
		vector := dataplane.MaxFrame
		if ports < 0 {
			ports, vector = -ports, 128
		}
		p.SharesWorker(ports)
		for range txretry.Attempts {
			card.accept = append(card.accept, 0)
		}
		card.inFlight = 1
		card.lengths = lengths(vector, 60)
		f := &dataplane.Frame{}
		for f.N < vector { // a vector of this port's turns
			if p.Sweep(dp, f, vector-f.N) == 0 {
				t.Fatalf("rig: %d packets", f.N)
			}
		}
		want := append([]dataplane.BufferID(nil), f.Buffers[lost:f.N]...)
		p.Write(dp, f)
		if p.TxPackets != uint64(vector-lost) || p.TxDropped != uint64(lost) {
			t.Errorf("%d ports: %d sent and %d dropped, want %d dropped", ports, p.TxPackets, p.TxDropped, lost)
		}
		for i, id := range want {
			if i >= len(card.sent) || card.sent[i] != uint32(id) {
				t.Fatalf("%d ports: packet %d of those sent is not the one that came in its place", ports, i)
			}
		}
		card.whole(dp.Pool)
	}
}

// An exit that the worker does not read is sent by as the others are: a ring that takes nothing for a while costs
// it 64 packets of a vector that came in one turn, not all of it.
func TestSharedPortSendOnlyExit(t *testing.T) {
	c, p, dp := newSharedCard(t)
	c.lengths = lengths(dataplane.MaxFrame, 60)
	exit := &sharedCard{t: t, metas: c.metas, inFlight: 1, keeps: true}
	for range txretry.Attempts {
		exit.accept = append(exit.accept, 0)
	}
	q := NewSharedPort("card1", 0, packetio.Capabilities{Backend: "dpdk", MaxFrameSize: 1900}, nil, exit, dp.Pool)
	mp := &MultiPort{Ports: []*Port{p, q}, RX: []*Port{p}}
	mp.refresh()
	f := &dataplane.Frame{}
	if n := mp.Sweep(dp, f, dataplane.MaxFrame); n != dataplane.MaxFrame {
		t.Fatalf("rig: %d packets in one turn", n)
	}
	q.writeShared(f.Buffers[:f.N], true)
	if q.TxPackets != dataplane.MaxFrame-rxVector || q.TxDropped != rxVector {
		t.Errorf("%d sent and %d dropped, want %d dropped", q.TxPackets, q.TxDropped, rxVector)
	}
	// With three ports to read, turns are as they were, and so is what a stall costs.
	c, p, dp = newSharedCard(t)
	c.lengths = lengths(dataplane.MaxFrame, 60)
	exit = &sharedCard{t: t, metas: c.metas, inFlight: 1, keeps: true}
	for range txretry.Attempts {
		exit.accept = append(exit.accept, 0)
	}
	q = NewSharedPort("card1", 0, packetio.Capabilities{Backend: "dpdk", MaxFrameSize: 1900}, nil, exit, dp.Pool)
	mp = &MultiPort{Ports: []*Port{p, q}, RX: []*Port{p, p, p}}
	mp.refresh()
	f = &dataplane.Frame{}
	for f.N < dataplane.MaxFrame {
		if mp.Sweep(dp, f, dataplane.MaxFrame-f.N) == 0 {
			t.Fatalf("rig: %d packets", f.N)
		}
	}
	q.writeShared(f.Buffers[:f.N], true)
	if q.TxPackets != 0 || q.TxDropped != dataplane.MaxFrame {
		t.Errorf("three ports: %d sent and %d dropped, want all dropped", q.TxPackets, q.TxDropped)
	}
}

// A whole vector from one port, and a ring that takes eight at a time: all of it is sent, as it was in turns of 64.
func TestSharedPortLargeBurstRingFull(t *testing.T) {
	card, p, dp := newSharedCard(t)
	for range dataplane.MaxFrame / 8 {
		card.accept = append(card.accept, 8)
	}
	card.inFlight = 1
	card.lengths = lengths(dataplane.MaxFrame, 60)
	f := &dataplane.Frame{}
	if n := p.Sweep(dp, f, dataplane.MaxFrame); n != dataplane.MaxFrame {
		t.Fatalf("rig: %d packets", n)
	}
	want := append([]dataplane.BufferID(nil), f.Buffers[:f.N]...)
	p.Write(dp, f)
	if p.TxPackets != dataplane.MaxFrame || p.TxDropped != 0 || p.TxRetry.CapDrops != 0 {
		t.Errorf("%d sent, %d dropped, %d of them for want of attempts", p.TxPackets, p.TxDropped, p.TxRetry.CapDrops)
	}
	for i, id := range want {
		if i >= len(card.sent) || card.sent[i] != uint32(id) {
			t.Fatalf("packet %d is not sent in its place", i)
		}
	}
	card.whole(dp.Pool)

	// A ring with room takes the vector in one call. One that takes 64 at a time is offered the vector once, and
	// then the units: what it refused of each offer is counted.
	for _, c := range []struct {
		accept       []int
		asks         int
		full, bursts uint64
	}{{nil, 1, 0, 1}, {[]int{64, 64, 64, 64}, 4, 192, 4}, {[]int{100, 28, 64, 64}, 5, 192, 4}} {
		card, p, dp := newSharedCard(t)
		card.accept, card.inFlight = c.accept, 1
		card.lengths = lengths(dataplane.MaxFrame, 60)
		f := &dataplane.Frame{}
		p.Sweep(dp, f, dataplane.MaxFrame)
		p.Write(dp, f)
		if card.asks != c.asks || p.TxRingFull != c.full || p.TxRetry.Bursts != c.bursts || p.TxPackets != dataplane.MaxFrame {
			t.Errorf("%v: %d calls, %d refused, %d units, %d sent, want %d, %d, %d and all", c.accept, card.asks, p.TxRingFull, p.TxRetry.Bursts, p.TxPackets, c.asks, c.full, c.bursts)
		}
		card.whole(dp.Pool)
	}
}

// Packets that cannot be sent are dropped, and the others are sent in their order.
func TestSharedPortBadPackets(t *testing.T) {
	for _, inFlight := range []int{0, 1} { // of a ring that is idle nothing is waited for
		testSharedPortBadPackets(t, inFlight)
	}
}

func testSharedPortBadPackets(t *testing.T, inFlight int) {
	c, p, dp := newSharedCard(t)
	c.inFlight = inFlight
	c.lengths = lengths(8, 60)
	f := &dataplane.Frame{}
	p.Sweep(dp, f, dataplane.MaxFrame)
	want := []uint32{uint32(f.Buffers[0]), uint32(f.Buffers[2]), uint32(f.Buffers[4]), uint32(f.Buffers[6]), uint32(f.Buffers[7])}
	dp.Pool.Meta(f.Buffers[1]).Length = 0
	dp.Pool.Meta(f.Buffers[3]).Length = 5000
	dp.Pool.Meta(f.Buffers[5]).Length = 0
	p.Write(dp, f)
	if len(c.sent) != len(want) {
		t.Fatalf("sent %d, want %d", len(c.sent), len(want))
	}
	for i := range want {
		if c.sent[i] != want[i] {
			t.Errorf("packet %d is out of %d, want %d", i, c.sent[i], want[i])
		}
	}
	if p.TxPackets != 5 || p.TxDropped != 3 || p.TxOversize != 1 || p.TxBytes != 300 {
		t.Errorf("%d sent, %d dropped, %d too long, %d bytes", p.TxPackets, p.TxDropped, p.TxOversize, p.TxBytes)
	}
	c.whole(dp.Pool)
	if n, err := p.QueueErr(); n != 0 || err != nil {
		t.Errorf("a bad packet is not a failed queue: %v", err)
	}
}

// Memory that has ended is told once, and the port is left alone.
func TestSharedPortFails(t *testing.T) {
	c, p, dp := newSharedCard(t)
	c.lengths = lengths(64, 60)
	f := &dataplane.Frame{}
	p.Sweep(dp, f, dataplane.MaxFrame)
	c.fail = errors.Join(packetio.ErrQueueFailed, errors.New("why"))
	cards := &dp.Pool.Arena()[0]
	func() {
		defer func() {
			if _, ok := recover().(dataplane.StoreEnded); !ok {
				t.Error("the graph goes on with memory that a card may write to")
			}
		}()
		p.Write(dp, f)
	}()
	dp.ResetAfterPanic() // as the worker does
	if p.TxPackets != 0 || p.TxDropped != 64 || p.TxErrors != 1 {
		t.Errorf("%d sent, %d dropped, %d errors", p.TxPackets, p.TxDropped, p.TxErrors)
	}
	f.N = 0
	if n := p.Sweep(dp, f, dataplane.MaxFrame); n != 0 {
		t.Errorf("%d packets", n)
	}
	if p.Pending() {
		t.Error("a failed queue has work")
	}
	if n, err := p.QueueErr(); n != 1 || !errors.Is(err, packetio.ErrQueueFailed) {
		t.Errorf("%d, %v", n, err)
	}
	if &dp.Pool.Arena()[0] == cards || dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Error("the graph still has the memory that a card may write to")
	}
}

// When only the device has failed, the other ports go on sharing the memory.
func TestSharedPortFailsAlone(t *testing.T) {
	c, p, dp := newSharedCard(t)
	c.lengths = lengths(64, 60)
	f := &dataplane.Frame{}
	p.Sweep(dp, f, dataplane.MaxFrame)
	c.fail, c.alone = errors.New("closed"), true
	cards := &dp.Pool.Arena()[0]
	p.Write(dp, f)
	if &dp.Pool.Arena()[0] != cards {
		t.Error("the graph has left the memory that the others share")
	}
	if n, _ := p.QueueErr(); n != 1 || p.TxDropped != 64 {
		t.Errorf("%d failed, %d dropped", n, p.TxDropped)
	}
	c.whole(dp.Pool)
}

// A port of a worker without a receive queue on it only sends.
func TestSharedPortOnlySends(t *testing.T) {
	c, _, dp := newSharedCard(t)
	p := NewSharedPort("card0", 1, packetio.Capabilities{MaxFrameSize: 1900}, nil, c, dp.Pool)
	if p.Receives() || p.MustPoll() || p.Pending() || p.Sweep(dp, &dataplane.Frame{}, 64) != 0 {
		t.Error("it receives")
	}
}

// When the graph drops everything, its buffers go back to the card, which has to receive into them.
func TestSharedPortGivesBuffersBack(t *testing.T) {
	c, p, dp := newSharedCard(t)
	for turn := range 200 {
		c.lengths = lengths(64, 60)
		f := &dataplane.Frame{}
		if n := p.Sweep(dp, f, dataplane.MaxFrame); n != 64 {
			t.Fatalf("turn %d: %d packets, and the card has %d buffers", turn, n, len(c.free))
		}
		dp.Pool.FreeN(f.Buffers[:f.N])
	}
	c.whole(dp.Pool)
}

// What is noted beside a packet is gone when it is sent.
func TestSharedPortForgetsWhatWasNoted(t *testing.T) {
	c, p, dp := newSharedCard(t)
	c.lengths = lengths(64, 60)
	f := &dataplane.Frame{}
	p.Sweep(dp, f, dataplane.MaxFrame)
	id := f.Buffers[3]
	dp.Pool.MarkLocal(id)
	p.Write(dp, f)
	if dp.Pool.IsLocal(id) {
		t.Error("the next packet in this buffer counts as the router's own")
	}
}

// A graph that holds all buffers it can get, for example for neighbours that do not answer, does not stop the port from
// receiving what makes it let go.
func TestSharedPortReceivesWithoutBuffers(t *testing.T) {
	c, p, dp := newSharedCard(t)
	for _, ok := dp.Pool.Alloc(); ok; _, ok = dp.Pool.Alloc() {
	}
	for turn := range 3 {
		c.lengths = lengths(64, 60)
		if n := p.Sweep(dp, &dataplane.Frame{}, dataplane.MaxFrame); n != 64 {
			t.Errorf("turn %d: %d packets", turn, n)
		}
	}
}

// TestSharedPlainTooLong: nobody has looked at how long the packets of a plain run are. The driver refuses the first one
// that is too long, and then all of them are dropped and counted, the others go out in order, and no buffer is lost. One
// that is wrong in another way is dropped, too.
func TestSharedPlainTooLong(t *testing.T) {
	for _, c := range []struct {
		name               string
		lengths            []uint16
		took               []int // by each Send
		tooLong, bad, asks int
	}{
		{"none", []uint16{60, 1900, 60}, nil, 0, 0, 1},
		{"some", []uint16{60, 1901, 70, 2000, 2000, 80}, nil, 3, 0, 2},
		{"all", []uint16{1901, 1902}, nil, 2, 0, 1},
		{"one, and one without a byte", []uint16{60, 0, 70, 1901, 80}, nil, 1, 1, 3},
		{"some, and a ring with little room", []uint16{60, 70, 1901, 80, 90, 1901}, []int{1, 2}, 2, 0, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			card, p, dp := newSharedCard(t)
			card.accept = c.took
			ids := make([]dataplane.BufferID, len(c.lengths))
			dp.Pool.AllocN(ids)
			var want []uint32
			for i, id := range ids {
				*dp.Pool.Meta(id) = dataplane.PacketBuffer{DataOff: 128, Length: c.lengths[i]}
				if l := c.lengths[i]; l > 0 && l <= 1900 {
					want = append(want, uint32(id))
				}
			}
			p.WritePlain(dp, 0, ids)
			if !slices.Equal(card.sent, want) {
				t.Errorf("sent %d, want %d", card.sent, want)
			}
			if p.TxOversize != uint64(c.tooLong) || p.TxErrors != uint64(c.bad) || p.TxDropped != uint64(c.tooLong+c.bad) || p.TxPackets != uint64(len(want)) {
				t.Errorf("%d too long, %d errors, %d dropped, %d sent", p.TxOversize, p.TxErrors, p.TxDropped, p.TxPackets)
			}
			if card.asks != c.asks {
				t.Errorf("the driver was asked %d times, want %d", card.asks, c.asks)
			}
			card.whole(dp.Pool)
		})
	}
}
