package afxdp

import (
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// allocRegion and allocTx are the least a copy-mode Port needs to transmit:
// one frame to build into, and a ring that takes everything it is offered.
type allocRegion struct{ frame []byte }

func (r *allocRegion) Bytes() []byte                 { return r.frame }
func (r *allocRegion) Frame(packetio.Desc) []byte    { return r.frame }
func (r *allocRegion) Writable(packetio.Desc) []byte { return r.frame }
func (r *allocRegion) FrameSize() int                { return len(r.frame) }
func (r *allocRegion) NumFrames() int                { return 1 }

type allocTx struct {
	region *allocRegion
	sent   int
	short  int // frames built below the wire minimum
}

func (q *allocTx) Region() packetio.Region                      { return q.region }
func (q *allocTx) Alloc(int) []packetio.Desc                    { return nil }
func (q *allocTx) Transmit([]packetio.Desc) int                 { return 0 }
func (q *allocTx) Err() error                                   { return nil }
func (q *allocTx) Complete(int) int                             { return 0 }
func (q *allocTx) Reclaim(int, []packetio.Desc) []packetio.Desc { return nil }
func (q *allocTx) Free([]packetio.Desc)                         {}
func (q *allocTx) NumCompleted() int                            { return 0 }
func (q *allocTx) NumInFlight() int                             { return 0 }
func (q *allocTx) NumFreeSlots() int                            { return 0 }
func (q *allocTx) NumFreeFrames() int                           { return 0 }
func (q *allocTx) Stats() (packetio.TxStats, error)             { return packetio.TxStats{}, nil }
func (q *allocTx) Close() error                                 { return nil }
func (q *allocTx) SendFunc(count int, build func(int, []byte) int) (int, error) {
	for i := 0; i < count; i++ {
		if build(i, q.region.frame) < minTxFrame {
			q.short++
		}
	}
	q.sent += count
	return count, nil
}

// TestCopyWriteDoesNotAllocate is the AF_XDP twin of the packetio port's
// TestWriteDoesNotAllocate: copy mode (what every multi-interface router
// opens) built its SendFunc callback as a closure per call, one heap
// allocation per transmit burst on every worker.
func TestCopyWriteDoesNotAllocate(t *testing.T) {
	reg := &allocRegion{frame: make([]byte, 2048)}
	tx := &allocTx{region: reg}
	p := &Port{txq: tx, reg: reg}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
	src := make([]byte, 42) // a runt: the callback has to pad it
	ids := make([]dataplane.BufferID, 0, 32)
	burst := func() {
		ids = ids[:0]
		for i := 0; i < 32; i++ {
			id, ok := dp.Pool.AllocChainFrom(src)
			if !ok {
				t.Fatal("pool exhausted")
			}
			ids = append(ids, id)
		}
		p.writeIDs(dp, ids)
	}
	burst() // anything built once per port is built here
	if got := testing.AllocsPerRun(200, burst); got != 0 {
		t.Fatalf("one transmit burst made %v heap allocations, want 0", got)
	}
	if want := 202 * 32; tx.sent != want || int(p.TxPackets) != want || p.TxDropped != 0 {
		t.Fatalf("ring took %d, port counted %d sent and %d dropped, want %d and none dropped",
			tx.sent, p.TxPackets, p.TxDropped, want)
	}
	if tx.short != 0 {
		t.Fatalf("%d frames went out below the %d-byte wire minimum", tx.short, minTxFrame)
	}
	if want := uint64(202 * 32 * minTxFrame); p.TxBytes != want {
		t.Fatalf("TxBytes = %d, want %d (runts count at the padded length)", p.TxBytes, want)
	}
}
