package dataplane

import (
	"math/rand"
	"testing"
)

// orderSink keeps what it is given, in order.
type orderSink struct {
	ids  []BufferID
	runs int // how often the port changes, plus one
}

func (s *orderSink) Write(dp *Dataplane, f *Frame) {
	for i, id := range f.Buffers[:f.N] {
		if i == 0 || dp.Pool.Meta(id).OutputIf != dp.Pool.Meta(f.Buffers[i-1]).OutputIf {
			s.runs++
		}
	}
	s.ids = append(s.ids, f.Buffers[:f.N]...)
}
func (s *orderSink) Close() error { return nil }

// TestTxGroupsByPort: a sink gets the packets for a port next to each other,
// all of them, in the order they came in, and they are counted for their port.
func TestTxGroupsByPort(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	dp := NewForwarder(Config{Routes: 1})
	nports := len(dp.TxPerIf)
	if nports < 3 {
		t.Fatalf("%d ports are too few", nports)
	}
	for round := 0; round < 2000; round++ {
		watched := round%3 == 0
		dp.TxHook = nil
		if watched { // each packet by itself, and the hook is told in the order of arrival
			dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}
		}
		sink := &orderSink{}
		dp.Sink = sink
		in := &Frame{N: 1 + r.Intn(MaxFrame)}
		if round%5 == 0 {
			in.N = MaxFrame
		}
		ports, length := 1+r.Intn(nports), 1+r.Intn(4)*r.Intn(20) // of a run: often one packet
		want := make([][]BufferID, nports)
		before := append([]uint64(nil), dp.TxPerIf...)
		port := 0
		for i := range in.Buffers[:in.N] {
			if i%length == 0 {
				port = r.Intn(ports)
			}
			id, ok := dp.Pool.Alloc()
			if !ok {
				t.Fatal("no buffer")
			}
			*dp.Pool.Meta(id) = PacketBuffer{DataOff: Headroom, Length: 60, OutputIf: uint16(port)}
			in.Buffers[i] = id
			want[port] = append(want[port], id)
		}
		n := in.N
		txFn(dp, nil, in)

		got, used := make([][]BufferID, nports), 0
		for _, id := range sink.ids {
			p := dp.Pool.Meta(id).OutputIf
			got[p] = append(got[p], id)
		}
		for p := range want {
			if len(want[p]) != 0 {
				used++
			}
			if len(got[p]) != len(want[p]) || dp.TxPerIf[p]-before[p] != uint64(len(want[p])) {
				t.Fatalf("round %d: port %d gets %d packets and counts %d, not %d", round, p, len(got[p]), dp.TxPerIf[p]-before[p], len(want[p]))
			}
			for i := range want[p] {
				if got[p][i] != want[p][i] {
					t.Fatalf("round %d: packet %d for port %d is another one", round, i, p)
				}
			}
		}
		if len(sink.ids) != n || sink.runs != used {
			t.Fatalf("round %d: %d packets of %d, in %d runs for %d ports", round, len(sink.ids), n, sink.runs, used)
		}
		dp.Pool.FreeN(sink.ids)
	}
}

// TestTxGroupsNewPort: a port that is added later is grouped as well.
func TestTxGroupsNewPort(t *testing.T) {
	dp := NewForwarder(Config{Routes: 1})
	for _, high := range []uint16{2, uint16(len(dp.TxPerIf) + 40)} {
		dp.EnsurePortCounters(high)
		sink := &orderSink{}
		dp.Sink = sink
		in := &Frame{N: 8}
		for i := range in.Buffers[:in.N] {
			in.Buffers[i], _ = dp.Pool.Alloc()
			*dp.Pool.Meta(in.Buffers[i]) = PacketBuffer{Length: 60, OutputIf: high * uint16(i&1)}
		}
		txFn(dp, nil, in)
		if sink.runs != 2 || dp.TxPerIf[high] != 4 {
			t.Errorf("port %d: %d runs, %d counted", high, sink.runs, dp.TxPerIf[high])
		}
	}
}

// TestTxGroupsBondMembers: the packets of a bond are grouped by the member they
// leave by, which is known only in the tx node.
func TestTxGroupsBondMembers(t *testing.T) {
	dp := NewForwarder(Config{Routes: 1})
	bond := dp.AddBond([6]byte{2}, []uint16{1, 2})
	sink := &orderSink{}
	dp.Sink = sink
	in := &Frame{N: 64}
	for i := range in.Buffers[:in.N] {
		in.Buffers[i], _ = dp.Pool.Alloc()
		pkt := mkL4(0x0a000001, 0x14000001, protoUDP, uint16(1000+i), 53)
		copy(dp.Pool.Data(in.Buffers[i])[Headroom:], pkt)
		m := dp.Pool.Meta(in.Buffers[i])
		m.Reset(Headroom, uint16(len(pkt)), 0)
		m.L3Off, m.OutputIf = EthHeaderLen, bond
	}
	txFn(dp, nil, in)
	if sink.runs != 2 || dp.TxPerIf[1] == 0 || dp.TxPerIf[2] == 0 {
		t.Errorf("%d runs; %d and %d packets by the members", sink.runs, dp.TxPerIf[1], dp.TxPerIf[2])
	}
}

// TestPortRuns: only a port that comes back is a reason to group.
func TestPortRuns(t *testing.T) {
	many := make([]uint16, 17)
	for i := range many {
		many[i] = uint16(i)
	}
	for _, c := range []struct {
		ports []uint16
		want  bool
	}{
		{nil, false}, {[]uint16{4}, false}, {[]uint16{4, 5}, false}, {[]uint16{4, 5, 6}, false},
		{[]uint16{4, 5, 4}, true}, {[]uint16{4, 5, 6, 7, 5}, true}, {many[:16], false},
		{append(many[:15:15], 0), true}, {append(many[:15:15], 13), true}, {many, true}, // 17: too many to tell
	} {
		var r portRuns
		for _, port := range c.ports {
			r.add(port, 0)
		}
		if got := r.scattered(); got != c.want {
			t.Errorf("%v: %v", c.ports, got)
		}
	}
}

// BenchmarkTxAlternating is the tx node for packets that alternate between two
// ports, and for a frame with a part for each of two or three.
func BenchmarkTxAlternating(b *testing.B) {
	for name, port := range map[string]func(i int) uint16{
		"alternating": func(i int) uint16 { return uint16(i & 1) },
		"half-each":   func(i int) uint16 { return uint16(i / 64) },
		"three-parts": func(i int) uint16 { return uint16(i / 43) },
	} {
		b.Run(name, func(b *testing.B) {
			dp := NewForwarder(Config{Routes: 1})
			dp.Sink = retainSink{}
			var ids [128]BufferID
			for i := range ids {
				ids[i], _ = dp.Pool.Alloc()
				*dp.Pool.Meta(ids[i]) = PacketBuffer{Length: 60, OutputIf: port(i)}
			}
			in := &Frame{}
			for n := 0; n < b.N; n += len(ids) {
				in.N = copy(in.Buffers[:], ids[:])
				txFn(dp, nil, in)
			}
		})
	}
}
