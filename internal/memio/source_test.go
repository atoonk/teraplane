package memio

import (
	"fmt"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestTrafficMix checks that the generated template stream matches the
// configured class percentages when pushed through a real forwarder.
func TestTrafficMix(t *testing.T) {
	const total = 20_000
	cfg := Config{
		Flows: 100, Routes: 10, PacketSize: 64,
		PctNonIP: 20, PctBadHeader: 10, PctTTL1: 10, PctNoRoute: 10,
		Divergence: 100, Templates: 1000,
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 10})
	src := New(cfg)
	dp.RunVector(src, 256, total)

	approx := func(name string, got uint64, wantPct int) {
		wantN := uint64(total * wantPct / 100)
		if got != wantN { // template counts are exact multiples of the stream
			t.Errorf("%s = %d, want %d", name, got, wantN)
		}
	}
	approx("non-ip drops", dp.Drops[dataplane.ErrNotIPv4], 20)
	approx("bad-header drops",
		dp.Drops[dataplane.ErrBadChecksum]+dp.Drops[dataplane.ErrBadVersion], 10)
	approx("ttl drops", dp.Drops[dataplane.ErrTTLExpired], 10)
	approx("no-route drops", dp.Drops[dataplane.ErrNoRoute], 10)
	approx("forwarded", dp.TxPackets, 50)
}

// TestReadResetsMetadata makes sure recycled buffers don't leak state
// between packets.
func TestReadResetsMetadata(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{PoolSize: 8})
	src := New(Config{})
	f := dp.GetFrame()
	n := src.Read(dp, f, 4)
	if n != 4 {
		t.Fatalf("fill = %d, want 4", n)
	}
	for i := 0; i < n; i++ {
		m := dp.Pool.Meta(f.Buffers[i])
		m.Error = 99
		m.NextHop = 12345
		m.OutputIf = 7
	}
	dp.Pool.FreeN(f.Buffers[:f.N])
	f.N = 0
	src.Read(dp, f, 4)
	for i := 0; i < 4; i++ {
		m := dp.Pool.Meta(f.Buffers[i])
		if m.Error != 0 || m.NextHop != 0 || m.OutputIf != 0 {
			t.Fatalf("buffer %d metadata not reset: %+v", i, *m)
		}
	}
}

// TestPacketsThatDoNotFit: a packet may fill its buffer to the last byte. One byte more is
// a mistake in the program, and said so rather than sent with a neighbor's bytes at its end.
func TestPacketsThatDoNotFit(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 1, PoolSize: 8})
	room := dp.Pool.Capacity() - dataplane.Headroom
	read := func(size int) (n int, said any) {
		defer func() { said = recover() }()
		return New(Config{Flows: 1, Routes: 1, PacketSize: size}).Read(dp, dp.GetFrame(), 4), nil
	}
	if n, said := read(room); n != 4 || said != nil {
		t.Errorf("%d bytes: %d packets, %v", room, n, said)
	}
	if _, said := read(room + 1); said != fmt.Sprintf("memio: packets of %d bytes, and a buffer has room for %d", room+1, room) {
		t.Errorf("%d bytes: %v", room+1, said)
	}
	if free := dp.Pool.NumFree(); free != dp.Pool.Cap()-4 {
		t.Errorf("%d buffers are free, want all but the 4 packets", free)
	}
}
