package runner

import "time"

// linkObservation is what the reads of a port's device said last, as the
// tests look at them.
type linkObservation struct {
	Index       int
	Dev, DevNow string // the device's name when the port was opened, and now
	Read        bool   // a read worked
	Gone        bool
	Unreadable  bool // the last read failed
	ObservedAt  time.Time
	LastGoodAt  time.Time
	ReadErrors  uint64
}

// linkObservationOf is the last raw observation of a configured interface's
// device; ok is false for one the monitor does not follow.
func (r *Runner) linkObservationOf(name string) (o linkObservation, ok bool) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if w := r.linkWatches[name]; w != nil {
		return linkObservation{Index: w.index, Dev: w.dev, DevNow: w.devNow, Read: w.read,
			Gone: w.gone, Unreadable: w.unreadable, ObservedAt: w.observedAt, LastGoodAt: w.lastGoodAt, ReadErrors: w.readErrors}, true
	}
	return linkObservation{}, false
}
