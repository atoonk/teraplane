package pktio

import (
	"errors"
	"math"
	"sync/atomic"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/txretry"
)

// SmallestSharedVector is the smallest vector that a worker may have whose ports share its memory. Larger ones are a multiple
// of it.
const SmallestSharedVector = driverBurst

// A SharedRx is a receive queue whose driver puts packets into buffers of the graph's pool.
type SharedRx interface {
	// Receive returns the buffers of packets, and how many bytes the packets have together.
	Receive(ids []uint32) (n int, bytes uint64, err error)
	// SetTag is what each packet has in InputIf from now on.
	SetTag(tag uint16)
	// Dropped is how many packets did not fit into one buffer.
	Dropped() uint64
}

// A SharedTx is a send queue that takes the buffers themselves. They come back to the pool's store.
type SharedTx interface {
	// Send returns how many it took, the first ones. With a packet that cannot be sent it takes none, and the
	// error is a packetio.ErrBadLength.
	Send(ids []uint32) (n int, bytes uint64, err error)
	NumInFlight() int
}

// sharedQueues are a port's queues when it shares the pool's memory. Nothing is copied: a packet is the graph's from
// Receive until Send has taken it.
type sharedQueues struct {
	rx     SharedRx // nil if the port only sends
	tx     SharedTx
	pool   *dataplane.BufferPool // the only one whose buffers they take
	frames int
	lost   uint64 // what rx.Dropped has said
	tagged bool
	err    atomic.Pointer[error] // why they have failed. If the shared memory has ended, too, the worker drops all it has: StoreFailed
}

// NewSharedPort is a port with these queues, for the one worker that has this pool. caps are the device's. No Port closes
// the device.
func NewSharedPort(ifName string, q int, caps packetio.Capabilities, rx SharedRx, tx SharedTx, pool *dataplane.BufferPool) *Port {
	return &Port{ifName: ifName, queue: q, caps: caps, fd: -1, maxFrame: caps.MaxFrameSize,
		shared: &sharedQueues{rx: rx, tx: tx, pool: pool, frames: pool.Cap()}}
}

func (s *sharedQueues) queueErr() (int, error) {
	if e := s.err.Load(); e != nil {
		return 1, forOperator{*e}
	}
	return 0, nil
}

func (s *sharedQueues) fail(err error) { s.err.CompareAndSwap(nil, &err) }

// NumInFlight is for txretry.
func (s *sharedQueues) NumInFlight() int { return s.tx.NumInFlight() }

func (p *Port) readShared(f *dataplane.Frame, max int) int {
	s := p.shared
	s.pool.Settle()
	if s.rx == nil || p.rxFailed {
		return 0
	}
	if !s.tagged {
		s.rx.SetTag(p.Port)
		s.tagged = true
	}
	// As many as other drivers are asked for in a turn, or a driver that has more would make the next port wait.
	most := min(max, rxVector)
	if p.oneCall { // one of many ports: see moreCallPorts
		most = min(max, driverBurst)
	}
	// The driver may give driverBurst whatever it is asked for. When a worker's turn ends with fewer, an empty vector takes that
	// many all the same, for no vector is smaller (SmallestSharedVector). One that has packets does not grow beyond its size.
	if f.N == 0 && max > 0 && most < driverBurst {
		most = driverBurst
	}
	room := f.Buffers[f.N:min(f.N+most, dataplane.MaxFrame)]
	if len(room) < driverBurst { // there is room again in the next sweep
		return 0
	}
	n, bytes, err := s.rx.Receive(dataplane.StoreIDs(room))
	if err != nil {
		p.rxFailed = true
		s.fail(err)
		s.pool.StoreFailed()
		return 0
	}
	if lost := s.rx.Dropped(); lost != s.lost {
		p.RxOversize += lost - s.lost
		s.lost = lost
	}
	f.N += n
	p.RxPackets += uint64(n)
	p.RxBytes += bytes
	return n
}

// writeShared sends packets. plain says that each is a single buffer. How long they are only the driver looks at, as it
// has to in any case, and it says so if one is too long.
func (p *Port) writeShared(ids []dataplane.BufferID, plain bool) {
	s := p.shared
	pool := s.pool
	if p.txFailed {
		p.TxDropped += uint64(len(ids))
		pool.FreeChainN(ids)
		return
	}
	looked := !plain
	if looked {
		ids = p.fitting(ids)
	}
	sent := 0
	for b := txretry.Begin(&p.TxRetry); b.Next(s, len(ids)-sent); {
		n, bytes, err := s.tx.Send(dataplane.StoreIDs(ids[sent:]))
		if errors.Is(err, packetio.ErrBadLength) {
			if !looked { // then most likely one is too long, and maybe not the only one
				looked = true
				ids = ids[:sent+len(p.fitting(ids[sent:]))]
				continue // the ring was not asked, so this was no attempt
			}
			// The graph makes no such packet. Without the check the card would send what is not a packet's.
			p.TxErrors++
			p.TxDropped++
			ids = p.withoutBad(ids, sent, err)
			continue
		}
		if err != nil {
			p.TxErrors++
			p.txFailed = true
			s.fail(err)
			break
		}
		if n < len(ids)-sent {
			p.TxRingFull += uint64(len(ids) - sent - n)
		}
		pool.Left(ids[sent : sent+n])
		sent += n
		p.TxBytes += bytes
		b.Took(n, err)
	}
	p.TxPackets += uint64(sent)
	p.TxDropped += uint64(len(ids) - sent)
	if p.txFailed {
		pool.StoreFailed()
	}
	pool.FreeN(ids[sent:])
}

// fitting drops the packets that are longer than the port may send or not a single buffer, and returns the others.
func (p *Port) fitting(ids []dataplane.BufferID) []dataplane.BufferID {
	pool := p.shared.pool
	maxLen := uint16(p.maxFrame)
	if maxLen == 0 {
		maxLen = math.MaxUint16
	}
	w, _ := pool.PlainRun(ids, maxLen)
	for _, id := range ids[w:] { // nearly always none, see writeIDs
		if m := pool.Meta(id); m.GSOType != 0 || m.Length > maxLen {
			if m.GSOType == 0 {
				p.TxOversize++
			}
			p.TxDropped++
			pool.FreeChain(id)
			continue
		}
		ids[w] = id
		w++
	}
	return ids[:w]
}

// withoutBad drops the packet that Send has refused, and returns the others.
func (p *Port) withoutBad(ids []dataplane.BufferID, sent int, err error) []dataplane.BufferID {
	at := sent
	var bad interface{ Index() int }
	if errors.As(err, &bad) {
		at += bad.Index()
	}
	p.shared.pool.Free(ids[at])
	return append(ids[:at], ids[at+1:]...)
}
