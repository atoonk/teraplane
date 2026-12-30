package dataplane

import "testing"

type countSink struct{ n int }

func (s *countSink) Close() error { return nil }
func (s *countSink) Write(dp *Dataplane, f *Frame) {
	s.n += f.N
	dp.Pool.FreeChainN(f.Buffers[:f.N])
}

// TestTxRawAccountsOnThePort: an injected control-plane frame bypasses the tx
// node, so TxRaw has to do the port accounting itself -- otherwise the router's
// own OSPF/BGP/ICMP egress is invisible in `show interfaces` (lab 445 saw a
// linux-cp port with 41 rx and 3 tx after answering every one of them).
func TestTxRawAccountsOnThePort(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, PoolSize: 64, BufSize: 9344, Outputs: 2})
	sink := &countSink{}
	dp.Sink = sink
	frame := make([]byte, 9014)
	frame[12], frame[13] = 0x08, 0x00
	dp.TxRaw(1, frame)
	if sink.n != 1 {
		t.Fatalf("sink got %d frames, want 1", sink.n)
	}
	if dp.TxPackets != 1 || dp.TxBytes != 9014 {
		t.Fatalf("TxPackets=%d TxBytes=%d, want 1/9014", dp.TxPackets, dp.TxBytes)
	}
	if dp.TxPerIf[1] != 1 || dp.TxBytesPerIf[1] != 9014 || dp.TxPerIf[0] != 0 {
		t.Fatalf("per-port: TxPerIf=%v TxBytesPerIf=%v", dp.TxPerIf, dp.TxBytesPerIf)
	}
}

// portSink records every sink write as the run of ports it carried, so a test
// can see both how many times the sink was written and what each write held.
type portSink struct{ writes [][]uint16 }

func (s *portSink) Close() error { return nil }
func (s *portSink) Write(dp *Dataplane, f *Frame) {
	ports := make([]uint16, f.N)
	for i := 0; i < f.N; i++ {
		ports[i] = dp.Pool.Meta(f.Buffers[i]).OutputIf
	}
	s.writes = append(s.writes, ports)
	dp.Pool.FreeChainN(f.Buffers[:f.N])
}

// TestTxRawBatchOneSinkWrite: a batch of injected frames is one sink write
// (that is the point of batching -- one port TX call per drained backlog),
// each buffer addressed to its own port and those of a port together, a runt dropped and counted without
// disturbing its neighbours, and a batch past MaxFrame split at the boundary.
func TestTxRawBatchOneSinkWrite(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, PoolSize: 1024, Outputs: 3})
	sink := &portSink{}
	dp.Sink = sink
	frame := func(n int) []byte {
		b := make([]byte, n)
		if n >= 14 {
			b[12], b[13] = 0x08, 0x00
		}
		return b
	}
	dp.TxRawBatch([]RawFrame{
		{Port: 1, Data: frame(100)},
		{Port: 2, Data: frame(200)},
		{Port: 1, Data: frame(10)}, // runt: dropped, counted
		{Port: 1, Data: frame(300)},
	})
	if len(sink.writes) != 1 {
		t.Fatalf("sink written %d times, want 1: %v", len(sink.writes), sink.writes)
	}
	if got, want := sink.writes[0], []uint16{1, 1, 2}; len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("ports in the write: %v, want %v", got, want)
	}
	if dp.Drops[ErrBadLength] != 1 || dp.TxPackets != 3 || dp.TxBytes != 600 {
		t.Fatalf("drops=%d TxPackets=%d TxBytes=%d, want 1/3/600", dp.Drops[ErrBadLength], dp.TxPackets, dp.TxBytes)
	}
	if dp.TxPerIf[1] != 2 || dp.TxPerIf[2] != 1 || dp.TxBytesPerIf[1] != 400 {
		t.Fatalf("per-port: TxPerIf=%v TxBytesPerIf=%v", dp.TxPerIf, dp.TxBytesPerIf)
	}
	if free := len(dp.Pool.free); free != 1024 {
		t.Fatalf("pool: %d free after the batch, want 1024 (a leak)", free)
	}

	sink.writes = nil
	big := make([]RawFrame, MaxFrame+5)
	for i := range big {
		big[i] = RawFrame{Port: 1, Data: frame(64)}
	}
	dp.TxRawBatch(big)
	if len(sink.writes) != 2 || len(sink.writes[0]) != MaxFrame || len(sink.writes[1]) != 5 {
		t.Fatalf("a batch past MaxFrame: %d writes of %v, want 2 of [%d 5]", len(sink.writes), lensOf(sink.writes), MaxFrame)
	}

	// No sink: the buffers come back, nothing leaks.
	dp.Sink = nil
	dp.TxRawBatch(big[:7])
	if free := len(dp.Pool.free); free != 1024 {
		t.Fatalf("pool: %d free after a sink-less batch, want 1024", free)
	}
}

func lensOf(w [][]uint16) []int {
	out := make([]int, len(w))
	for i := range w {
		out[i] = len(w[i])
	}
	return out
}
