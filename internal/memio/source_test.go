package memio

import (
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
