package dataplane

import (
	"math/rand"
	"reflect"
	"testing"
)

// wholeSink takes every frame through Write.
type wholeSink struct {
	ids   [5][]BufferID // for each port
	plain int           // calls of WritePlain
	whole int           // packets that came through Write
	t     *testing.T
}

func (s *wholeSink) Write(dp *Dataplane, f *Frame) {
	for _, id := range f.Buffers[:f.N] {
		port := dp.Pool.Meta(id).OutputIf
		s.ids[port] = append(s.ids[port], id)
	}
	s.whole += f.N
}
func (s *wholeSink) Close() error { return nil }

// plainSink takes ordinary frames through WritePlain, and checks what it is told.
type plainSink struct{ wholeSink }

func (s *plainSink) WritePlain(dp *Dataplane, port uint16, ids []BufferID) {
	s.plain++
	s.ids[port] = append(s.ids[port], ids...)
	for i, id := range ids {
		m := dp.Pool.Meta(id)
		if m.OutputIf != port || m.GSOType != 0 {
			s.t.Fatalf("packet %d is for port %d with GSO type %d, in an ordinary frame for port %d", i, m.OutputIf, m.GSOType, port)
		}
	}
}

// TestTxPlainCountsAlike: the tx node hands on the same packets for each port in
// the same order and counts the same, whether or not the sink takes ordinary frames
// apart from the others.
func TestTxPlainCountsAlike(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	type counts struct {
		Packets, Bytes uint64
		PerIf, BytesIf []uint64
	}
	run := func(sink Sink, frame []PacketBuffer, chains []uint32) counts {
		dp := NewForwarder(Config{Routes: 1})
		dp.Sink = sink
		in := &Frame{N: len(frame)}
		for i := range frame {
			id, ok := dp.Pool.Alloc()
			if !ok {
				t.Fatal("no buffer")
			}
			in.Buffers[i] = id
			*dp.Pool.Meta(id) = frame[i]
			if frame[i].GSOType != 0 {
				dp.Pool.chain[id].total = chains[i]
			}
		}
		txFn(dp, nil, in)
		return counts{dp.TxPackets, dp.TxBytes, append([]uint64(nil), dp.TxPerIf[:]...), append([]uint64(nil), dp.TxBytesPerIf[:]...)}
	}
	plain, others := 0, 0
	for round := 0; round < 400; round++ {
		n := 1 + r.Intn(MaxFrame)
		if round%8 == 0 {
			n = 1
		}
		frame, chains := make([]PacketBuffer, n), make([]uint32, n)
		port := uint16(r.Intn(3)) // the forwarder has four
		for i := range frame {
			frame[i] = PacketBuffer{OutputIf: port, Length: uint16(60 + r.Intn(1450))}
		}
		odd := []int{0, n - 1, r.Intn(n)}[r.Intn(3)] // at the start, at the end or in between
		switch r.Intn(5) {
		case 0:
			frame[odd].OutputIf = port + 1
		case 1:
			frame[odd].GSOType = GSOTypeTCPv4
			chains[odd] = 40000
		case 2:
			for i := range frame {
				frame[i].OutputIf = uint16(r.Intn(4))
			}
			if r.Intn(2) == 0 {
				frame[odd].GSOType = GSOTypeTCPv4
				chains[odd] = 40000
			}
		case 3: // both directions of a router: a part of the vector for each port
			for i := range frame[:odd] {
				frame[i].OutputIf = port + 1
			}
		}
		a, b := &wholeSink{t: t}, &plainSink{wholeSink{t: t}}
		want, got := run(a, frame, chains), run(b, frame, chains)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d: counted %+v, not %+v", round, got, want)
		}
		if !reflect.DeepEqual(a.ids, b.ids) {
			t.Fatalf("round %d: other packets for a port, or in another order", round)
		}
		plain += b.plain
		if b.plain == 0 {
			others++
		}
	}
	if plain < 50 || others < 50 {
		t.Fatalf("%d runs were ordinary and %d frames had none: the test needs both", plain, others)
	}
}

// eatingSink keeps which packets each port got, and frees them as a driver does.
type eatingSink struct {
	ids   [4][]BufferID
	plain int
}

func (s *eatingSink) Write(dp *Dataplane, f *Frame) {
	for _, id := range f.Buffers[:f.N] {
		port := dp.Pool.Meta(id).OutputIf
		s.ids[port] = append(s.ids[port], id)
		dp.Pool.FreeChain(id)
	}
}
func (s *eatingSink) WritePlain(dp *Dataplane, port uint16, ids []BufferID) {
	s.plain += len(ids)
	s.ids[port] = append(s.ids[port], ids...)
	dp.Pool.FreeN(ids)
}
func (s *eatingSink) Close() error { return nil }

// TestTxPlainEachBufferOnce: over many frames on one dataplane, each port gets its own packets, once and in the order
// in which they came, the counters say so, and no buffer is lost. What is expected is worked out from the frame alone.
func TestTxPlainEachBufferOnce(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	dp := NewForwarder(Config{Routes: 1})
	s := &eatingSink{}
	dp.Sink = s
	free := dp.Pool.NumFree()
	var pkts, bytes [4]uint64
	chains := 0
	for round := range 2000 {
		var want [4][]BufferID
		in := &Frame{N: 1 + r.Intn(MaxFrame)}
		run, super := 1+r.Intn(40), r.Intn(3) == 0
		port := uint16(0)
		for i := range in.Buffers[:in.N] {
			if r.Intn(run) == 0 {
				port = uint16(r.Intn(4))
			}
			size := 60 + r.Intn(1400)
			if super && r.Intn(16) == 0 {
				size = 3000 + r.Intn(3000)
				chains++
			}
			id, ok := dp.Pool.AllocChainFrom(make([]byte, size))
			if !ok {
				t.Fatal("no buffers")
			}
			m := dp.Pool.Meta(id)
			m.OutputIf = port
			if size > 1500 {
				m.GSOType = GSOTypeTCPv4
			}
			in.Buffers[i] = id
			want[port] = append(want[port], id)
			pkts[port]++
			bytes[port] += uint64(size)
		}
		s.ids = [4][]BufferID{}
		txFn(dp, nil, in)
		if !reflect.DeepEqual(s.ids, want) {
			t.Fatalf("round %d: the ports got %v, want %v", round, s.ids, want)
		}
		if n := dp.Pool.NumFree(); n != free {
			t.Fatalf("round %d: %d buffers are free, %d were", round, n, free)
		}
	}
	for i := range pkts {
		if dp.TxPerIf[i] != pkts[i] || dp.TxBytesPerIf[i] != bytes[i] {
			t.Errorf("port %d: %d packets and %d bytes counted, want %d and %d", i, dp.TxPerIf[i], dp.TxBytesPerIf[i], pkts[i], bytes[i])
		}
	}
	if s.plain == 0 || chains == 0 {
		t.Errorf("%d packets went directly and %d were super-frames: the test needs both", s.plain, chains)
	}
}

// TestTxPlainRuns: both directions of a router go by WritePlain, a call for each
// port, also if a port comes back after another one.
func TestTxPlainRuns(t *testing.T) {
	for _, c := range []struct {
		name        string
		port        func(i int) uint16
		plain, rest int // calls of WritePlain, packets by Write
	}{
		{"one port", func(int) uint16 { return 1 }, 1, 0},
		{"half each", func(i int) uint16 { return uint16(i / 64) }, 2, 0},
		{"alternating", func(i int) uint16 { return uint16(i & 1) }, 2, 0},
		{"alternating from the middle", func(i int) uint16 { return uint16(i / 64 * (i & 1)) }, 2, 0},
		{"16 for each, again and again", func(i int) uint16 { return uint16(i / 16 & 1) }, 2, 0},
		{"32 for each of four", func(i int) uint16 { return uint16(i / 32) }, 4, 0},
		{"a short end", func(i int) uint16 { return uint16(i / 125) }, 2, 0},
	} {
		dp := NewForwarder(Config{Routes: 1})
		s := &plainSink{wholeSink{t: t}}
		dp.Sink = s
		in := &Frame{N: 128}
		for i := range in.Buffers[:in.N] {
			in.Buffers[i], _ = dp.Pool.Alloc()
			*dp.Pool.Meta(in.Buffers[i]) = PacketBuffer{OutputIf: c.port(i), Length: 60}
		}
		txFn(dp, nil, in)
		if s.plain != c.plain || s.whole != c.rest || dp.TxPackets != 128 {
			t.Errorf("%s: %d ordinary runs and %d other packets, not %d and %d; %d counted", c.name, s.plain, s.whole, c.plain, c.rest, dp.TxPackets)
		}
	}
}

// TestTxPlainWatched: with a hook, a capture or a bond the node does not look for
// super-frames, so it does not call the frame ordinary.
func TestTxPlainWatched(t *testing.T) {
	dp := NewForwarder(Config{Routes: 1})
	s := &plainSink{wholeSink{t: t}}
	dp.Sink = s
	seen := 0
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) { seen++ }
	in := &Frame{N: 32}
	for i := range in.Buffers[:in.N] {
		in.Buffers[i], _ = dp.Pool.Alloc()
		*dp.Pool.Meta(in.Buffers[i]) = PacketBuffer{OutputIf: 1, Length: 60}
	}
	dp.Pool.Meta(in.Buffers[7]).GSOType = GSOTypeTCPv4
	dp.Pool.chain[in.Buffers[7]].total = 40000
	txFn(dp, nil, in)
	if s.plain != 0 || s.whole != 32 || seen != 32 || dp.TxBytes != 31*60+40000 {
		t.Errorf("%d calls of WritePlain, %d packets by Write, %d seen, %d bytes", s.plain, s.whole, seen, dp.TxBytes)
	}
}
