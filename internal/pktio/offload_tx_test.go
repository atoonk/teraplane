package pktio

import (
	"testing"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// offTx is a fakeTx with the two offload transmit paths: TransmitOffload for
// the copy-into-a-frame path and TransmitGather for the zero-copy one. Both
// take what fakeTx's script allows on that call.
type offTx struct {
	*fakeTx
	freed int
}

func (q *offTx) Alloc(n int) []packetio.Desc { return make([]packetio.Desc, n) }
func (q *offTx) Free(d []packetio.Desc)      { q.freed += len(d) }

func (q *offTx) take(want int) int {
	q.calls++
	n := q.take0()
	if n > want {
		n = want
	}
	q.sent += n
	q.inFlight += n
	return n
}

func (q *offTx) take0() int {
	if len(q.script) > 0 {
		return q.script[min(q.calls-1, len(q.script)-1)]
	}
	return q.fakeTx.take
}

func (q *offTx) TransmitOffload(d []packetio.Desc, _ []packetio.Offload) (int, error) {
	return q.take(len(d)), q.err
}

func (q *offTx) TransmitGather(_ [][]byte, counts []int, _ []packetio.Offload) (int, error) {
	return q.take(len(counts)), q.err
}

// offloadPort is a port on the offload path; gather picks the zero-copy
// transmit, otherwise the frame-copy one.
func offloadPort(t *testing.T, gather bool, script []int, inFlight int, err error) (*Port, *offTx, *dataplane.Dataplane) {
	t.Helper()
	p, tx, dp := fakePort(t, 0)
	tx.script, tx.inFlight, tx.err = script, inFlight, err
	q := &offTx{fakeTx: tx}
	p.txq, p.offTx, p.gso = q, q, true
	if gather {
		p.gatherTx = q
	}
	return p, q, dp
}

// The offload paths follow the same policy as SendFunc: a progressing short
// send is retried at once, an empty one with frames in flight waits once,
// and an error ends the burst.
func TestOffloadPathsFollowTheRetryPolicy(t *testing.T) {
	for _, gather := range []bool{false, true} {
		name := map[bool]string{false: "frame-copy", true: "gather"}[gather]
		t.Run(name+"/progress", func(t *testing.T) {
			p, q, dp := offloadPort(t, gather, []int{5, 5, 5}, 1000, nil)
			p.writeIDsOffload(dp, txBurst(t, dp, 12, 64))
			if q.calls != 3 || p.TxPackets != 12 || p.TxDropped != 0 || p.TxRetry.Waits != 0 {
				t.Errorf("%d calls, sent %d dropped %d, stats %+v; want 3 calls, 12 sent, no wait",
					q.calls, p.TxPackets, p.TxDropped, p.TxRetry)
			}
		})
		t.Run(name+"/stalled", func(t *testing.T) {
			p, q, dp := offloadPort(t, gather, []int{5, 0, 64}, 1000, nil)
			p.writeIDsOffload(dp, txBurst(t, dp, 12, 64))
			if q.calls != 3 || p.TxPackets != 12 || p.TxRetry.Waits != 1 {
				t.Errorf("%d calls, sent %d, stats %+v; want 3 calls, 12 sent, one wait",
					q.calls, p.TxPackets, p.TxRetry)
			}
		})
		t.Run(name+"/error", func(t *testing.T) {
			p, q, dp := offloadPort(t, gather, []int{0}, 1000, packetio.ErrClosed)
			p.writeIDsOffload(dp, txBurst(t, dp, 12, 64))
			if q.calls != 1 || p.TxErrors != 1 || p.TxDropped != 12 || p.TxRetry.ErrorStops != 1 {
				t.Errorf("%d calls, %d errors, dropped %d, stats %+v; want 1 call, 1 error, 12 dropped",
					q.calls, p.TxErrors, p.TxDropped, p.TxRetry)
			}
		})
	}
}
