//go:build linux

package dataplane

import (
	"time"

	"golang.org/x/sys/unix"
)

var cgPaceEpoch = time.Now()

// cgPaceClock is a clock that cannot be set, in nanoseconds.
func cgPaceClock() int64 { return int64(time.Since(cgPaceEpoch)) }

// cgPaceSleep sleeps for ns nanoseconds with a nanosleep system call, see
// nat_pace.go for why. A signal can end the call early (the runtime sends them to
// preempt); it then sleeps for what is left.
func cgPaceSleep(ns int64) {
	ts := unix.NsecToTimespec(ns)
	for {
		var left unix.Timespec
		if err := unix.Nanosleep(&ts, &left); err != unix.EINTR {
			return
		}
		ts = left
	}
}
