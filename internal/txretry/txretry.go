// Package txretry is the one policy every port backend applies when a
// transmit ring takes only part of a burst: offer the remainder again, a
// bounded number of times, waiting briefly in between while the ring still
// has frames in flight.
//
// One call is not enough on ixgbe, whose driver frees transmit descriptors
// 32 at a time: a 128-frame burst into a nearly full ring gets 32 taken and
// 96 refused, and a moment later the ring has room again. Measured through a
// WireGuard tunnel on the X550 (encrypt batches from four workers land on one
// transmit queue): 10203 frames dropped this way in a short iperf run, and
// TCP backed off to 0.55 Gbit/s on a 10G link. The packetio-wireguard gateway
// met the same thing on the same card and retries.
//
// Retrying at once is not enough either. The ring frees nothing in the
// nanoseconds between two calls; at 10G a 1500-byte frame leaves every
// 1.2 us, so 32 descriptors come back every ~40 us. Four immediate retries
// still dropped 2202 frames in a run. So between attempts the worker waits
// Wait, but only while frames are in flight: a ring with nothing outstanding
// will never free anything, and waiting on it would turn a dead queue into a
// stall. The wait is paid only when the wire is the bottleneck, where the
// alternative is to drop what the wire would have carried a few
// microseconds later. Worst case per burst: Attempts x Wait = 160 us.
package txretry

import (
	"runtime"
	"time"
)

const (
	// Attempts is how many times a burst's unsent remainder is offered.
	Attempts = 16
	// Wait is the pause between two attempts while frames are in flight.
	Wait = 10 * time.Microsecond
)

// InFlight is the one thing a ring has to report: whether it holds frames
// the hardware has not finished with. Every packetio.TxQueue does.
type InFlight interface{ NumInFlight() int }

// Again reports whether another attempt is worth making, and if so waits
// first. It spins rather than sleeps: a timer sleep on this kernel is a
// millisecond, which is 250 to 500 arrivals at line rate.
func Again(q InFlight) bool {
	if q.NumInFlight() == 0 {
		return false
	}
	deadline := time.Now().Add(Wait)
	for time.Now().Before(deadline) {
		runtime.Gosched()
	}
	return true
}
