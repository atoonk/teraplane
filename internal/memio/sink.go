package memio

import "github.com/atoonk/teraplane/internal/dataplane"

// CountSink is a dataplane.Sink that counts and frees. Functionally
// identical to the forwarder's built-in tx accounting; it exists to (a) show
// where a real TX backend plugs in and (b) let benchmarks measure the cost
// of the Sink interface indirection against the built-in direct path.
type CountSink struct {
	Packets uint64
	Bytes   uint64
}

var _ dataplane.Sink = (*CountSink)(nil)

func (s *CountSink) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	pool := dp.Pool
	bytes := uint64(0)
	for i := 0; i < f.N; i++ {
		bytes += uint64(pool.Meta(f.Buffers[i]).Length)
	}
	s.Packets += uint64(f.N)
	s.Bytes += bytes
	pool.FreeN(f.Buffers[:f.N])
}

// Close implements dataplane.Sink; nothing to release.
func (s *CountSink) Close() error { return nil }
