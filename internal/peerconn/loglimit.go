package peerconn

import (
	"sync"
	"time"
)

// logEvery is how often a LogLimit lets a line through.
const logEvery = time.Minute

// LogLimit decides which of a repeated event's occurrences are logged: the
// first at once, and after that one a minute, which says how many there were
// in between. The zero value is ready to use, from any goroutine.
type LogLimit struct {
	Now func() time.Time // the clock; nil is time.Now

	mu         sync.Mutex
	last       time.Time // when a line was last let through
	suppressed uint64    // events since then that were not
}

// Allow counts one event and reports whether to log it, and how many were
// not logged since the last one that was. The caller logs, so no lock is
// held meanwhile.
func (l *LogLimit) Allow() (suppressed uint64, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	t := now()
	if !l.last.IsZero() && t.Sub(l.last) < logEvery {
		l.suppressed++
		return 0, false
	}
	suppressed, l.suppressed, l.last = l.suppressed, 0, t
	return suppressed, true
}
