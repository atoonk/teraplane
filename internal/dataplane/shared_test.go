package dataplane

import (
	"errors"
	"testing"
)

// frameStore is a store that knows who has each frame, and says so when somebody gives back what he does not have.
type frameStore struct {
	t     *testing.T
	free  []uint32
	ours  map[uint32]bool // the graph's
	fail  error
	calls int
}

func (s *frameStore) Alloc(ids []uint32) (int, error) {
	s.calls++
	if s.fail != nil {
		return 0, s.fail
	}
	n := min(len(ids), len(s.free))
	for i := range n {
		ids[i] = s.free[len(s.free)-1]
		s.free = s.free[:len(s.free)-1]
		s.ours[ids[i]] = true
	}
	return n, nil
}

func (s *frameStore) Release(ids []uint32) error {
	s.calls++
	if s.fail != nil {
		return s.fail
	}
	for _, id := range ids {
		if !s.ours[id] {
			s.t.Errorf("frame %d is given back and is not the graph's", id)
		}
		delete(s.ours, id)
		s.free = append(s.free, id)
	}
	return nil
}

func (s *frameStore) Recover(kept []uint32) (int, error) {
	n := len(s.ours)
	for id := range s.ours {
		s.free = append(s.free, id)
	}
	clear(s.ours)
	return n, s.fail
}

func (s *frameStore) NumFree() int { return len(s.free) }

func (s *frameStore) Err() error { return s.fail }

func newFrameStore(t *testing.T, n int) (*frameStore, *BufferPool) {
	t.Helper()
	const capacity, stride = 2048, 2048 + 64
	s := &frameStore{t: t, ours: map[uint32]bool{}}
	for i := range n {
		s.free = append(s.free, uint32(i))
	}
	p, err := NewSharedPool(make([]PacketBuffer, n), make([]byte, n*stride), capacity, stride, s, 0)
	if err != nil {
		t.Fatal(err)
	}
	return s, p
}

// The pool keeps some buffers at hand, and the store has all others.
func TestSharedPoolKeepsAStock(t *testing.T) {
	s, p := newFrameStore(t, 4096)
	if p.NumFree() != stockFull || len(s.free) != 4096-stockFull {
		t.Fatalf("%d at hand, %d in the store", p.NumFree(), len(s.free))
	}
	// Buffers that come and go in turn cost no call.
	was := s.calls
	ids := make([]BufferID, MaxFrame)
	for range 100 {
		p.Settle()
		if n := p.AllocN(ids); n != len(ids) {
			t.Fatal(n)
		}
		p.FreeN(ids)
	}
	if s.calls != was {
		t.Errorf("%d calls", s.calls-was)
	}
	// One that takes more than there are at hand gets them, one at a time or together.
	var many []BufferID
	for range stockFull + 1 {
		id, ok := p.Alloc()
		if !ok {
			t.Fatal("no buffer, and the store has some")
		}
		many = append(many, id)
	}
	more := make([]BufferID, stockFull+100)
	if n := p.AllocN(more); n != len(more) {
		t.Errorf("%d of %d", n, len(more))
	}
	p.FreeN(many)
	p.FreeN(more)
	p.Settle()
	if p.NumFree() != stockFull || len(s.free)+p.NumFree() != 4096 {
		t.Errorf("%d at hand, %d in the store", p.NumFree(), len(s.free))
	}
}

func TestSharedPoolRunsDry(t *testing.T) {
	_, p := newFrameStore(t, 100)
	ids := make([]BufferID, MaxFrame)
	if n := p.AllocN(ids); n != 100 {
		t.Fatal(n)
	}
	if _, ok := p.Alloc(); ok {
		t.Fatal("a buffer out of nothing")
	}
}

// After a panic every frame that the graph had is back.
func TestSharedPoolAfterAPanic(t *testing.T) {
	s, p := newFrameStore(t, 1024)
	dp := NewForwarder(Config{Outputs: 1, Pool: p})
	ids := make([]BufferID, 64)
	p.AllocN(ids)
	p.chain[ids[0]].next = ids[1] + 1
	p.steerLookup(p.Meta(ids[2]), 3)
	p.setWaits(ids[3], waitsV4)
	dp.Adj[1].pending = append(dp.Adj[1].pending, ids[4])
	dp.ResetAfterPanic()
	if len(s.ours) != 0 || len(s.free) != 1024 || p.NumFree() != 0 {
		t.Errorf("the graph has %d, the store %d, %d are at hand", len(s.ours), len(s.free), p.NumFree())
	}
	if p.steeredLive != 0 || p.waitsLive != 0 || p.chain[ids[0]].next != 0 || len(dp.Adj[1].pending) != 0 {
		t.Error("something of the old packets is left")
	}
	if n := p.AllocN(ids); n != 64 {
		t.Errorf("%d buffers afterwards", n)
	}
}

// What is noted beside a packet does not outlive it when a driver takes the frame.
func TestSharedPoolLeft(t *testing.T) {
	_, p := newFrameStore(t, 1024)
	ids := make([]BufferID, 4)
	p.AllocN(ids)
	p.steerLookup(p.Meta(ids[1]), 3)
	p.setWaits(ids[2], waitsV6)
	p.Left(ids[:2])
	if p.steeredLive != 0 || p.waitsLive != 1 {
		t.Errorf("%d and %d", p.steeredLive, p.waitsLive)
	}
}

func TestSharedPoolRefuses(t *testing.T) {
	if _, err := NewSharedPool(make([]PacketBuffer, 4), make([]byte, 4*2048), 2048, 2112, nil, 0); err == nil {
		t.Error("memory that is too short")
	}
	if _, err := NewSharedPool(nil, nil, 2048, 2112, nil, 0); err == nil {
		t.Error("no buffers")
	}
}

// A panic after the store has ended, and before a port has noticed: the ports that copy have all buffers.
func TestSharedPoolPanicAfterFailure(t *testing.T) {
	s, p := newFrameStore(t, 1024)
	dp := NewForwarder(Config{Outputs: 1, Pool: p})
	cards := &p.data[0]
	p.AllocN(make([]BufferID, 100))
	s.fail = errors.New("ended")
	dp.ResetAfterPanic()
	if p.NumFree() != p.Cap() || &p.data[0] == cards {
		t.Errorf("%d of %d buffers are free, in the cards' memory: %v", p.NumFree(), p.Cap(), &p.data[0] == cards)
	}
}

type panicSink struct{ resets int }

func (s *panicSink) Write(*Dataplane, *Frame) {}
func (s *panicSink) Close() error             { return nil }
func (s *panicSink) ResetAfterPanic()         { s.resets++ }

// What a tunnel or the sink had begun to collect is not sent after a panic, for the pool has the buffers back.
func TestResetAfterPanicForgetsWhatIsCollected(t *testing.T) {
	sink := &panicSink{}
	dp := NewForwarder(Config{Outputs: 1})
	dp.Sink = sink
	pkt := make([]byte, 40)
	pkt[0], pkt[3] = 0x45, 40
	dp.DirectTunnelAdd(1, pkt)
	if dp.directRx == nil {
		t.Fatal("nothing is collected")
	}
	dp.ResetAfterPanic()
	if n := dp.FlushDirectTunnel(); n != 0 || dp.Pool.NumFree() != dp.Pool.Cap() || sink.resets != 1 {
		t.Errorf("%d packets, %d of %d buffers free, the sink was told %d times", n, dp.Pool.NumFree(), dp.Pool.Cap(), sink.resets)
	}
}

// Whatever the graph takes, the store keeps its reserve, and gets it back from what the graph has at hand.
func TestSharedPoolLeavesAReserve(t *testing.T) {
	s, p := newFrameStore(t, 4096)
	p.reserve = 200
	var held []BufferID
	for id, ok := p.Alloc(); ok; id, ok = p.Alloc() {
		held = append(held, id)
	}
	if n := p.AllocN(make([]BufferID, 64)); n != 0 || len(held) != 4096-200 || len(s.free) != 200 {
		t.Fatalf("the graph has %d and then %d, the store %d", len(held), n, len(s.free))
	}
	s.free = s.free[:50] // the cards took some
	p.FreeN(held[:700])
	for range 256 {
		p.Settle()
	}
	if len(s.free) < 200 || p.NumFree()+len(s.free) != 50+700 {
		t.Errorf("%d at hand, %d in the store", p.NumFree(), len(s.free))
	}
}

// Packets that wait for a neighbour do not use up what the cards receive into, although the cards took the frames
// themselves. The pool gives back nearly all it has at hand.
func TestSharedPoolParkedPacketsLeaveAReserve(t *testing.T) {
	s, p := newFrameStore(t, 4096)
	p.reserve = 3700 // of 4096, so this counts before parkedShare does
	dp := NewForwarder(Config{Outputs: 1, Pool: p})
	dp.Adj = append(dp.Adj, make([]Adjacency, 1000)...)
	parked, received := 0, make([]uint32, 1)
	for ai := range dp.Adj {
		for range adjPendCap {
			if n, _ := s.Alloc(received); n == 0 {
				t.Fatalf("nothing to receive into after %d packets", parked)
			}
			if dp.parkPending(uint32(ai), BufferID(received[0])) {
				parked++
			} else {
				p.Free(BufferID(received[0]))
			}
			p.Settle()
		}
	}
	if len(s.free) < 3700-1 || parked < 300 || parked >= p.Cap()/parkedShare {
		t.Errorf("%d packets wait, and the store has %d", parked, len(s.free))
	}
	s.free = s.free[:0] // the cards took them all
	for range 256 {
		p.Settle()
	}
	if p.NumFree() > stockShort {
		t.Errorf("%d at hand, %d in the store", p.NumFree(), len(s.free))
	}
}

// ended is what a panic says, if it is that the store has ended.
func ended(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = r.(StoreEnded).Err
		}
	}()
	f()
	return nil
}

// Once the store has ended nothing in the graph goes on. After the reset every buffer is there, in memory that no card knows,
// and the pool does not ask the store any more.
func TestSharedPoolStoreFailed(t *testing.T) {
	why := errors.New("ended")
	for _, c := range []struct {
		what string
		at   int // buffers at hand
		do   func(*BufferPool)
	}{
		{"a port says so", 512, (*BufferPool).StoreFailed},
		{"giving back", stockHigh + 1, (*BufferPool).Settle},
		{"taking", 0, (*BufferPool).Settle},
		{"a packet", 0, func(p *BufferPool) { p.Alloc() }},
		{"some packets", 3, func(p *BufferPool) { p.AllocN(make([]BufferID, 4)) }},
		{"a chain, of which only the head is there", 1, func(p *BufferPool) { p.AllocChainFrom(make([]byte, 3000)) }},
	} {
		s, p := newFrameStore(t, 4096)
		dp := NewForwarder(Config{Outputs: 1, Pool: p})
		cards, metas := &p.data[0], &p.meta[0]
		if err := ended(p.StoreFailed); err != nil {
			t.Fatalf("%s: the store has not ended: %v", c.what, err)
		}
		ids := make([]BufferID, 1024)
		p.AllocN(ids)
		p.free = append(p.free[:0], ids[:c.at]...)
		dp.Adj[1].pending = append(dp.Adj[1].pending, ids[1000])
		s.fail = why
		err := ended(func() { c.do(p) })
		if err == nil {
			t.Fatalf("%s: the graph goes on", c.what)
		}
		if _, ok := p.Alloc(); ok {
			t.Errorf("%s: a buffer in memory that a card may write to", c.what)
		}
		dp.ResetAfterPanic()
		if p.NumFree() != p.Cap() || &p.data[0] == cards || &p.meta[0] == metas || len(dp.Adj[1].pending) != 0 {
			t.Errorf("%s: %d of %d buffers, in other memory: %v", c.what, p.NumFree(), p.Cap(), &p.data[0] != cards)
		}
		calls := s.calls
		if err := ended(func() { p.Settle(); p.StoreFailed(); p.AllocN(ids) }); err != nil || s.calls != calls {
			t.Errorf("%s: the pool still asks the store: %v", c.what, err)
		}
	}
}
