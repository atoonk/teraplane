package runner

import (
	"errors"
	"sync/atomic"
)

// A test hook. It is compiled into the binary and does nothing unless a test
// sets it: one atomic read in a start that recovers from a failed port
// restart (StartRecovering), and nowhere else.
//
// A test in another package uses it to see what the engine does when that
// start fails: the next one fails once, after the configuration it was given
// has been read and its queue counts filled in, before any port opens.
var faultRecoveryStart atomic.Bool

// FailNextRecoveryStart makes the next StartRecovering fail, once.
func FailNextRecoveryStart() { faultRecoveryStart.Store(true) }

// ClearRecoveryStartFault takes back a FailNextRecoveryStart that no start
// has used.
func ClearRecoveryStartFault() { faultRecoveryStart.Store(false) }

// recoveryStartFault is the injected failure of a recovering start, if set.
func recoveryStartFault() error {
	if faultRecoveryStart.CompareAndSwap(true, false) {
		return errors.New("injected: the recovering runner could not be started")
	}
	return nil
}
