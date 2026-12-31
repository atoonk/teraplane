package runner

import (
	"errors"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// endedStore is packet memory that ends when a card fails.
type endedStore struct {
	n    uint32
	fail error
}

func (s *endedStore) Alloc(ids []uint32) (int, error) {
	if s.fail != nil {
		return 0, s.fail
	}
	for i := range ids {
		ids[i], s.n = s.n, s.n+1
	}
	return len(ids), nil
}
func (s *endedStore) Release([]uint32) error        { return s.fail }
func (s *endedStore) Recover([]uint32) (int, error) { return 0, s.fail }
func (s *endedStore) NumFree() int                  { return 2048 - int(s.n) }
func (s *endedStore) Err() error                    { return s.fail }

// failingPort is a port whose card fails at the first read.
type failingPort struct {
	s     *endedStore
	reads int
}

func (p *failingPort) Read(dp *dataplane.Dataplane, _ *dataplane.Frame, _ int) int {
	if p.reads++; p.reads == 1 {
		p.s.fail = errors.New("the card is gone")
		dp.Pool.StoreFailed()
	}
	return 0
}
func (p *failingPort) Write(*dataplane.Dataplane, *dataplane.Frame) {}
func (p *failingPort) Close() error                                 { return nil }

// TestWorkerGoesOnWithoutTheSharedMemory: the end of the memory costs a worker what it has in hand, and nothing else. It is
// no panic of the graph's, and is not counted as one.
func TestWorkerGoesOnWithoutTheSharedMemory(t *testing.T) {
	s := &endedStore{}
	pool, err := dataplane.NewSharedPool(make([]dataplane.PacketBuffer, 2048), make([]byte, 2048*2112), 2048, 2112, s, 0)
	if err != nil {
		t.Fatal(err)
	}
	port := &failingPort{s: s}
	w := &Worker{io: port, dp: dataplane.NewForwarder(dataplane.Config{Outputs: 1, Pool: pool})}
	iter := 0
	for range 2 {
		w.forwardOnce(256, &iter, w.lastTick)
	}
	if port.reads != 2 || w.dp.Panics != 0 || pool.NumFree() != pool.Cap() {
		t.Errorf("%d reads, %d panics, %d of %d buffers", port.reads, w.dp.Panics, pool.NumFree(), pool.Cap())
	}
}
