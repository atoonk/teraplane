package runner

// Go's thread slots (GOMAXPROCS) beside workers that poll.
//
// A worker that polls never gives its slot back. When such workers hold them
// all, timers, BFD packets and the steps of a commit can wait roughly 10 ms per
// handoff for Go to interrupt a worker, and that is enough to drop a BFD session with
// short timers on a router without traffic. With one slot more the kernel
// shares the CPUs out, and it lets a thread that was asleep run almost at once.
//
// The slot is no CPU: how many queues to take by default, and whether to warn,
// is judged by the number from before the raise (unraisedProcs). A runner gives
// it back when it stops, so a restart of the ports starts from what Go or the
// operator chose, and the number cannot climb.
//
// While it is raised Go does not follow a changed CPU quota by itself. The next
// restart of the ports does, because the count goes back to automatic first.
//
// A GOMAXPROCS from the environment is raised too, and comes back after. It
// says how much CPU to use, which holds for the default queue count; it does
// not ask for late timers.
//
// This assumes one running Runner per process, as in the daemon: the engine
// stops the old one before it starts the next. What two need at once does not
// add up.

import (
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"sync"
)

var goProcs struct {
	sync.Mutex
	before  int // GOMAXPROCS before the raise; 0 when it is not raised
	runners int // how many runners need the raise: one, or several in tests
}

// unraisedProcs is GOMAXPROCS without what raiseProcs added.
func unraisedProcs() int {
	goProcs.Lock()
	defer goProcs.Unlock()
	return unraisedProcsLocked()
}

func unraisedProcsLocked() int {
	if goProcs.before > 0 {
		return goProcs.before
	}
	return runtime.GOMAXPROCS(0)
}

// raiseProcs makes room for everything else beside polling workers, when they
// fill every slot. Before the workers start: changing the number stops all
// goroutines for a moment.
func (r *Runner) raiseProcs(polling int) {
	goProcs.Lock()
	defer goProcs.Unlock()
	before := unraisedProcsLocked()
	if polling < before || r.procsRaised {
		return
	}
	r.procsRaised = true
	goProcs.before = before
	goProcs.runners++
	if want := polling + 1; runtime.GOMAXPROCS(0) < want {
		runtime.GOMAXPROCS(want)
		slog.Info("worker-idle: one Go thread more than there are polling workers, so that timers and commits need not wait for one",
			"polling_workers", polling, "gomaxprocs", want, "before", before)
	}
}

// releaseProcs undoes raiseProcs. After the workers have ended; idempotent.
func (r *Runner) releaseProcs() {
	goProcs.Lock()
	defer goProcs.Unlock()
	if !r.procsRaised {
		return
	}
	r.procsRaised = false
	if goProcs.runners--; goProcs.runners > 0 {
		return
	}
	if n, err := strconv.Atoi(os.Getenv("GOMAXPROCS")); err == nil && n > 0 {
		runtime.GOMAXPROCS(goProcs.before)
	} else {
		runtime.SetDefaultGOMAXPROCS() // and Go follows the CPU quota again
	}
	goProcs.before = 0
}
