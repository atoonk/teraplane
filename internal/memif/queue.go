package memif

import "github.com/atoonk/teraplane/internal/dataplane"

// Queue is one queue of a multi-queue memif (Config.Queues > 1): ring pair q,
// driven by one worker. It is how a memif stops being one ring that every
// worker takes turns on. VPP's memif has had this from the start (`create
// interface memif ... rx-queues N tx-queues N`): one ring per thread, and a
// lock only where there are fewer rings than threads.
//
// Receive reads S2M ring q alone, so its owner is that ring's only consumer.
// Transmit writes M2S ring q mod n, where n is how many M2S rings the peer
// opened: the peer chooses, up to the queue count HELLO advertised. When n
// equals the queue count each ring has one writer and nothing is locked;
// when the peer opened fewer, rings are shared and each write takes that
// ring's lock (conn.txShared). The two sides of a ring pair touch disjoint
// state, so a queue's owner may read while other workers write.
type Queue struct {
	p   *Port
	q   int
	ctr counters
}

var (
	_ dataplane.Source = (*Queue)(nil)
	_ dataplane.Sink   = (*Queue)(nil)
)

// Queue returns queue q of a port opened with Config.Queues above 1, or nil
// when there is no such queue.
func (p *Port) Queue(q int) *Queue {
	if q < 0 || q >= len(p.queues) {
		return nil
	}
	return p.queues[q]
}

// Read drains S2M ring q. A peer that opened fewer S2M rings than there are
// queues leaves the higher queues with nothing to read, which is correct:
// nothing is ever produced there.
func (q *Queue) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	c := q.p.conn.Load()
	if c == nil || q.q >= len(c.rxRings) {
		return 0
	}
	if !c.acquire(dp.WorkerID()) {
		return 0
	}
	defer c.release(dp.WorkerID())
	start := f.N
	q.p.readRings(dp, c, q.q, q.q+1, f, max, &q.ctr)
	return f.N - start
}

// Write sends the frame on this queue's M2S ring.
func (q *Queue) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	q.WriteIDs(dp, f.Buffers[:f.N])
}

// WriteIDs sends ids on this queue's M2S ring and frees them.
func (q *Queue) WriteIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	ids = dropChains(dp, ids, &q.ctr)
	c := q.p.acquireTx(dp, ids, &q.ctr)
	if c == nil {
		return
	}
	defer c.release(dp.WorkerID())
	ri := q.q % len(c.txRings)
	if c.txShared {
		c.txLocks[ri].Lock()
		defer c.txLocks[ri].Unlock()
		// The worker that held the lock may have found the peer's memory gone
		// and given c up while this one waited.
		if c.closing.Load() {
			q.ctr.txDrops.Add(uint64(len(ids)))
			dp.Pool.FreeN(ids)
			return
		}
	}
	q.p.writeRing(dp, c, ri, ids, &q.ctr)
}

// Pending reports whether S2M ring q holds frames Read has not consumed.
func (q *Queue) Pending() bool {
	c := q.p.conn.Load()
	if c == nil || q.q >= len(c.rxRings) {
		return false
	}
	if !c.acquire(0) {
		return false
	}
	defer c.release(0)
	return q.p.pending(c, q.q, q.q+1)
}

// Connected reports whether the interface has a peer.
func (q *Queue) Connected() bool { return q.p.Connected() }

// LinkState reports the interface's link (see Port.LinkState).
func (q *Queue) LinkState() (up bool, gen uint64) { return q.p.LinkState() }

// Port returns the interface this queue belongs to.
func (q *Queue) Port() *Port { return q.p }

// Close does nothing: the queue's interface is closed once, by its owner
// (Port.Close), not by each worker that drove one of its queues.
func (q *Queue) Close() error { return nil }
