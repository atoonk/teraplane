package runner

import "github.com/atoonk/teraplane/internal/config"

// Readers of the link follower that only tests use.

// OperSnapshot is OperLinks without the stamps: the eligibility of every
// interface as of the moment it was taken.
func (r *Runner) OperSnapshot() func(config.LogicalIf) bool {
	v := r.operView.Load()
	return func(lif config.LogicalIf) bool { return operEligibleIn(v, lif) }
}

// OperRevision is operRev.
func (r *Runner) OperRevision() uint64 { return r.operRev.Load() }

// OperStatusOf is operStatusLocked under linkMu. It is one moment of the
// machine, and Link is another call and another moment: PortStateOf takes
// both of one.
func (r *Runner) OperStatusOf(name string) (s OperStatus, ok bool) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	return r.operStatusLocked(name)
}
