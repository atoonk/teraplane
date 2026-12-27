package pktio

import (
	"time"

	"github.com/atoonk/packetio"
)

// A fake device, so the adapter's queue plumbing can be tested on any machine.
// The paths it covers -- an unfilled receive queue, a spinning backend's idle
// wait, one device driven as several queues -- belong to backends that need a
// NIC, which is why they were only ever exercised by hand on one card in one
// datacentre, and why two of their defects shipped.

type fakeRegion struct{ frame []byte }

func (r *fakeRegion) Bytes() []byte                   { return r.frame }
func (r *fakeRegion) Frame(d packetio.Desc) []byte    { return r.frame[:d.Len] }
func (r *fakeRegion) Writable(d packetio.Desc) []byte { return r.frame }
func (r *fakeRegion) FrameSize() int                  { return len(r.frame) }
func (r *fakeRegion) NumFrames() int                  { return 1 }

// fakeRx models the one behaviour that matters here: a queue the hardware
// writes into delivers nothing until buffers have been posted to it. Receive
// returns packets only while filled > 0.
type fakeRx struct {
	region   fakeRegion
	filled   int
	polls    int // Poll calls, to see whether an idle wait looked at the queue
	receives int
	dead     error // what Err says
}

func (q *fakeRx) Region() packetio.Region { return &q.region }
func (q *fakeRx) Fill(n int) int          { q.filled += n; return n }
func (q *fakeRx) Poll(time.Duration) (int, error) {
	q.polls++
	return q.filled, nil
}
func (q *fakeRx) Receive(max int) []packetio.Desc {
	q.receives++
	if q.filled == 0 || max <= 0 {
		return nil
	}
	q.filled--
	return []packetio.Desc{{Len: uint32(len(q.region.frame))}}
}
func (q *fakeRx) Err() error                       { return q.dead }
func (q *fakeRx) Recycle([]packetio.Desc)          {}
func (q *fakeRx) NumFreeFillSlots() int            { return 4 - q.filled }
func (q *fakeRx) NumReceived() int                 { return q.filled }
func (q *fakeRx) NumFreeFrames() int               { return 4 }
func (q *fakeRx) Stats() (packetio.RxStats, error) { return packetio.RxStats{}, nil }
func (q *fakeRx) Close() error                     { return nil }

// fakeTx models a transmit ring that takes at most `take` frames per call,
// the way ixgbe does when its driver frees descriptors 32 at a time: a burst
// bigger than that comes back short and the rest has to be offered again.
// take 0 is a ring that takes nothing (dead, or wedged).
type fakeTx struct {
	region   fakeRegion
	take     int
	calls    int
	sent     int
	inFlight int   // frames the "NIC" holds; the port waits for a retry only while this is nonzero
	script   []int // when set, call i takes script[i] (the last entry repeats) instead of take
	err      error // returned by every SendFunc
	dead     error // what Err says
}

func (q *fakeTx) Region() packetio.Region                      { return &q.region }
func (q *fakeTx) Alloc(n int) []packetio.Desc                  { return nil }
func (q *fakeTx) Transmit([]packetio.Desc) int                 { return 0 }
func (q *fakeTx) Err() error                                   { return q.dead }
func (q *fakeTx) Complete(int) int                             { return 0 }
func (q *fakeTx) Reclaim(int, []packetio.Desc) []packetio.Desc { return nil }
func (q *fakeTx) Free([]packetio.Desc)                         {}
func (q *fakeTx) NumCompleted() int                            { return 0 }
func (q *fakeTx) NumInFlight() int                             { return q.inFlight }
func (q *fakeTx) NumFreeSlots() int                            { return 0 }
func (q *fakeTx) NumFreeFrames() int                           { return 0 }
func (q *fakeTx) SendFunc(count int, build func(int, []byte) int) (int, error) {
	q.calls++
	n, take := count, q.take
	if len(q.script) > 0 {
		take = q.script[min(q.calls-1, len(q.script)-1)]
	}
	if n > take {
		n = take
	}
	built := 0
	for i := 0; i < n; i++ {
		if build(i, q.region.frame) <= 0 {
			break
		}
		built++
	}
	q.sent += built
	q.inFlight += built
	return built, q.err
}
func (q *fakeTx) Stats() (packetio.TxStats, error) { return packetio.TxStats{}, nil }
func (q *fakeTx) Close() error                     { return nil }

type fakeDevice struct {
	caps   packetio.Capabilities
	rx     []*fakeRx
	tx     []*fakeTx
	closed int
}

func newFakeDevice(queues int, caps packetio.Capabilities) *fakeDevice {
	d := &fakeDevice{caps: caps}
	for i := 0; i < queues; i++ {
		d.rx = append(d.rx, &fakeRx{region: fakeRegion{frame: make([]byte, 128)}})
		d.tx = append(d.tx, &fakeTx{region: fakeRegion{frame: make([]byte, 128)}})
	}
	return d
}

func (d *fakeDevice) Capabilities() packetio.Capabilities { return d.caps }
func (d *fakeDevice) NumTxQueues() int                    { return len(d.tx) }
func (d *fakeDevice) NumRxQueues() int                    { return len(d.rx) }
func (d *fakeDevice) TxQueue(i int) packetio.TxQueue {
	if i >= len(d.tx) {
		return nil
	}
	return d.tx[i]
}
func (d *fakeDevice) RxQueue(i int) packetio.RxQueue {
	if i >= len(d.rx) {
		return nil
	}
	return d.rx[i]
}
func (d *fakeDevice) Close() error { d.closed++; return nil }
