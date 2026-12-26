package dataplane

import "time"

// The session clock: the one time the DNAT store and the policy conntrack
// know. Every stamp in them (a session's last packet, when it was answered,
// when it ended) and every "now" they are asked with (a packet's, the expiry
// timer's, a snapshot's) is a reading of it, so every age they compute is a
// difference of two readings of one clock.
//
// It is monotonic: nanoseconds since this process started, from the
// runtime's monotonic clock. The wall clock is not used, because it steps
// (NTP, an operator, a VM resumed): a step back would make every session
// look younger than it is and keep the idle ones for as long as the step,
// and a step forward would expire every session at once.
var sessionEpoch = time.Now()

// SessionNowNS returns the session clock. It is never zero: zero is how the
// tables say "no time" (sessCore.retryAt with no note left), and no reading
// of the clock is to be mistaken for that.
func SessionNowNS() int64 { return time.Since(sessionEpoch).Nanoseconds() + 1 }

// sessionNow is the session clock as the session nodes read it: once per
// vector, never per packet. SessionClock replaces it in tests.
func (dp *Dataplane) sessionNow() int64 {
	if dp.SessionClock != nil {
		return dp.SessionClock()
	}
	return SessionNowNS()
}
