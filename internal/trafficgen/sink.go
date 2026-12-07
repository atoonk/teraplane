package trafficgen

import (
	"context"
	"runtime"
	"sync/atomic"
	"time"
)

// Sink receives frames and, for every one that speaks the trafficgen format,
// tracks per-flow sequence numbers to count loss, duplication, and reordering.
// Frames that don't parse (wrong magic / too short / not IPv4) are counted as
// corrupt. Counters are read-safe from another goroutine.
type Sink struct {
	rx RxBackend

	recv    uint64 // atomic
	bytes   uint64 // atomic
	loss    uint64 // atomic
	dup     uint64 // atomic
	reorder uint64 // atomic
	corrupt uint64 // atomic

	// active window: unix-nanos of the first and last received frame. Written
	// only by Run; read after Run returns. 0 start = nothing received.
	activeStart int64
	activeEnd   int64

	// last[flow] = highest seq seen for that flow (-1 before any). Touched only
	// by the single Run goroutine, so it needs no synchronisation.
	last []int64

	// One-way delay, for the packets that carry a send timestamp. Same
	// single-goroutine contract as last: read it after Run returns.
	lat latHist
}

func NewSink(rx RxBackend) *Sink {
	s := &Sink{rx: rx, last: make([]int64, 1<<16)}
	for i := range s.last {
		s.last[i] = -1
	}
	return s
}

func (s *Sink) Received() uint64 { return atomic.LoadUint64(&s.recv) }
func (s *Sink) Bytes() uint64    { return atomic.LoadUint64(&s.bytes) }
func (s *Sink) Loss() uint64     { return atomic.LoadUint64(&s.loss) }
func (s *Sink) Dup() uint64      { return atomic.LoadUint64(&s.dup) }
func (s *Sink) Reorder() uint64  { return atomic.LoadUint64(&s.reorder) }
func (s *Sink) Corrupt() uint64  { return atomic.LoadUint64(&s.corrupt) }

// Latency is the one-way delay distribution, valid once Run has returned.
// Count is 0 when the generator did not stamp send timestamps.
func (s *Sink) Latency() LatencyStats { return s.lat.stats() }

// handle validates one frame. rxNanos is the backend's arrival timestamp, or 0
// to fall back to reading the clock here. Split out so tests can drive it
// directly.
func (s *Sink) handle(frame []byte, rxNanos int64) {
	atomic.AddUint64(&s.recv, 1)
	atomic.AddUint64(&s.bytes, uint64(len(frame)))
	mag, flow, seq, _, ts, ok := parsePacket(frame)
	if !ok || mag != benchMag {
		// TLS payload mode sends payload-less SYN/FIN frames (a DPI engine
		// downstream needs realistic control packets — payload_tls.go). They
		// carry no bench header by design: received, not corrupt.
		if isTCPCtrl(frame) {
			return
		}
		atomic.AddUint64(&s.corrupt, 1)
		return
	}
	// Only look at the clock when there is a send timestamp to subtract it from.
	// A generator that was not asked to stamp (the default, so that a max-pps
	// run pays nothing for a measurement it is not taking) leaves this zero and
	// this path stays free.
	if ts != 0 {
		arrived := rxNanos
		if arrived == 0 {
			arrived = time.Now().UnixNano()
		}
		s.lat.add(arrived - int64(ts))
	}
	last := s.last[flow]
	exp := last + 1
	sq := int64(seq)
	switch {
	case sq == exp: // in order
		s.last[flow] = sq
	case sq > exp: // gap: packets were lost; resync forward
		atomic.AddUint64(&s.loss, uint64(sq-exp))
		s.last[flow] = sq
	case sq < last: // an older packet arrived after a newer one
		atomic.AddUint64(&s.reorder, 1)
	default: // sq == last: a repeat of the most recent
		atomic.AddUint64(&s.dup, 1)
	}
}

// Run receives and validates until dur elapses or ctx is cancelled.
func (s *Sink) Run(ctx context.Context, dur time.Duration) error {
	if dur > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dur)
		defer cancel()
	}
	var prevValid uint64
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		if s.rx.Recv(s.handle) == 0 {
			// nothing available: yield (backends that can block already have;
			// poll-mode ones like memif would otherwise busy-spin).
			runtime.Gosched()
			continue
		}
		// Advance the active window only when new *valid* (non-corrupt) traffic
		// arrives, so background noise on the link doesn't stretch it.
		if v := s.Received() - s.Corrupt(); v > prevValid {
			now := time.Now().UnixNano()
			if s.activeStart == 0 {
				s.activeStart = now
			}
			s.activeEnd = now
			prevValid = v
		}
	}
}

// ActiveSeconds is the span from the first received frame to the last — the
// window traffic was actually flowing. Averaging a rate over this instead of
// the sink's whole runtime avoids diluting it with idle time before the
// generator started or after it stopped. Returns 0 if nothing was received.
func (s *Sink) ActiveSeconds() float64 {
	if s.activeStart == 0 || s.activeEnd <= s.activeStart {
		return 0
	}
	return float64(s.activeEnd-s.activeStart) / 1e9
}
