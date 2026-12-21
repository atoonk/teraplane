// Package txretry is the one policy every port backend applies when a
// transmit ring takes only part of a burst. It follows VPP's DPDK output
// (src/plugins/dpdk/device/device.c, tx_burst_vector_internal), plus one
// bounded wait:
//
//	previous attempt                       next step
//	whole burst accepted                   done
//	some frames accepted                   retry at once
//	nothing accepted, frames outstanding   wait Wait, then retry
//	nothing accepted, nothing outstanding  stop; the remainder is dropped
//	the queue returned an error            stop; the remainder is dropped
//	Attempts made                          stop; the remainder is dropped
//
// Why retry at all: ixgbe frees transmit descriptors 32 at a time, and
// packetio counts a frame as in flight until the driver frees it. A ring that
// refuses part of a burst on one call usually has room on the next, because
// that next call frees another 32. Dropping the refused part instead cost a
// WireGuard tunnel on the X550 10203 frames in a short iperf run, and TCP
// backed off to 0.55 Gbit/s on a 10G link (encrypt batches from four workers
// land on one transmit queue).
//
// Why at once while the ring is taking frames: that is the common case, and
// it is cheap -- the next call is what frees room. An earlier version waited
// before every retry. At 64-byte frames on ixgbe the lazy free made about one
// write in two come back short with room to spare, so the worker spent two
// thirds of its time waiting while its receive ring overflowed: 3.1 Mpps on
// one worker instead of 9.3.
//
// Why wait when an attempt took nothing but frames are outstanding: the ring
// will have room once the hardware finishes with what it holds, usually
// because the wire is the bottleneck. It is not proof of that: a link that
// went down with frames in the ring also takes nothing, and then the waits
// run to the cap.
// At 10G a 1500-byte frame leaves every 1.2 us, so 32 descriptors come back
// every ~40 us; immediate retries alone still dropped 2202 frames in the
// WireGuard run. With nothing outstanding the ring will never free anything,
// so waiting on it would only turn a dead queue into a stall.
//
// The cost is bounded in calls, not in time: at most Attempts calls per
// burst, and at most Attempts-1 waits of at least Wait each. A wait yields
// the worker (runtime.Gosched), so it can take longer than Wait: about 13 us
// was measured on the X550 rig, some 200 us for a burst that uses every wait.
package txretry

import (
	"runtime"
	"time"
)

const (
	// Attempts is how many times one burst is offered, progressing attempts
	// included.
	Attempts = 16
	// Wait is the pause before an attempt that follows one which took
	// nothing while frames were in flight.
	Wait = 10 * time.Microsecond
)

// InFlight is the one thing a ring has to report: how many frames it holds
// that the hardware has not finished with. Every packetio.TxQueue does.
type InFlight interface{ NumInFlight() int }

// Stats counts what the policy did on one port. A port is written by the one
// worker that owns it, so the fields are plain counters, like the port's own
// TX counters next to them.
type Stats struct {
	// Bursts is how many bursts were offered to the ring.
	Bursts uint64
	// ByAttempts[k-1] is how many bursts ended after k attempts.
	ByAttempts [Attempts]uint64
	// MaxAttempts is the most attempts one burst took.
	MaxAttempts uint64
	// ZeroProgress is attempts that took nothing (error or not).
	ZeroProgress uint64
	// Waits is how many times a worker waited for the wire to free room.
	Waits uint64
	// IdleStops is bursts given up because an attempt took nothing and the
	// ring had nothing in flight to free.
	IdleStops uint64
	// ErrorStops is bursts given up because the queue returned an error.
	ErrorStops uint64
	// CapDrops is frames still unsent when a burst ran out of attempts.
	CapDrops uint64
}

// Add accumulates o into s, for summing a port's queues.
func (s *Stats) Add(o *Stats) {
	s.Bursts += o.Bursts
	for i := range s.ByAttempts {
		s.ByAttempts[i] += o.ByAttempts[i]
	}
	if o.MaxAttempts > s.MaxAttempts {
		s.MaxAttempts = o.MaxAttempts
	}
	s.ZeroProgress += o.ZeroProgress
	s.Waits += o.Waits
	s.IdleStops += o.IdleStops
	s.ErrorStops += o.ErrorStops
	s.CapDrops += o.CapDrops
}

// Burst is the state of one burst's attempts. Use it as
//
//	b := txretry.Begin(&port.TxRetry)
//	for b.Next(q, len(frames)-sent) {
//		n, err := q.Send(frames[sent:])
//		sent += n
//		b.Took(n, err)
//	}
//
// The common case -- the first attempt takes the whole burst -- reads no
// clock, calls no interface method and allocates nothing.
type Burst struct {
	s     *Stats
	tries int
	last  int  // frames the previous attempt took
	err   bool // the previous attempt returned an error
}

// Begin starts a burst whose outcome is counted in s.
func Begin(s *Stats) Burst { return Burst{s: s} }

// Took records an attempt: it took n frames, and err is what the queue
// returned.
func (b *Burst) Took(n int, err error) {
	b.tries++
	b.last = n
	b.err = err != nil
	if n == 0 {
		b.s.ZeroProgress++
	}
}

// Next reports whether to make another attempt, with left frames still
// unsent. When the previous attempt took nothing but q has frames in flight,
// it waits Wait before saying yes. It spins rather than sleeps: a timer sleep
// on this kernel is a millisecond, which is 250 to 500 arrivals at line rate.
func (b *Burst) Next(q InFlight, left int) bool {
	switch {
	case b.tries == 0:
		return left > 0
	case left <= 0:
	case b.err:
		b.s.ErrorStops++
	case b.tries >= Attempts:
		b.s.CapDrops += uint64(left)
	case b.last > 0:
		return true
	case q.NumInFlight() == 0:
		b.s.IdleStops++
	default:
		b.s.Waits++
		spin(Wait)
		return true
	}
	b.s.Bursts++
	b.s.ByAttempts[b.tries-1]++
	if uint64(b.tries) > b.s.MaxAttempts {
		b.s.MaxAttempts = uint64(b.tries)
	}
	return false
}

// spin is a variable so a test can count the waits without paying for them.
var spin = func(d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		runtime.Gosched()
	}
}
