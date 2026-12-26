// Package peerconn has what the shared-memory drivers (memif, vhostuser) have
// in common around a connection: releasing one that ended, going on accepting
// when accept fails, and limiting what a peer can make them log.
package peerconn

import (
	"runtime"
	"sync"
	"time"
)

const (
	stuckAfter = 2 * time.Second // a worker still inside after this is worth a warning
	stuckPoll  = 250 * time.Millisecond
)

// Retirer releases the resources of connections that ended, each as soon as
// no worker is inside it. The zero value is ready to use.
type Retirer struct {
	mu      sync.Mutex
	waiting int           // connections a goroutine is waiting for
	none    chan struct{} // closed when waiting falls to 0; nil while it is 0
}

// Retire calls release once, when held reports that no worker is inside the
// connection. The caller has marked the connection closing before, so that
// once held is false no worker is inside or will be: one that comes late
// finds the mark and leaves without touching anything.
//
// It never waits: with no worker inside, release has run when Retire returns,
// and otherwise a goroutine waits and calls it. The caller can serve the next
// peer in the meantime. A worker is inside for one batch, which is
// microseconds; when it takes much longer, stuck is called once and the wait
// goes on, at a low rate. There is no point at which releasing memory a
// worker is still in would be right.
func (r *Retirer) Retire(held func() bool, release, stuck func()) {
	if !held() {
		release()
		return
	}
	r.mu.Lock()
	if r.waiting++; r.waiting == 1 {
		r.none = make(chan struct{})
	}
	r.mu.Unlock()
	go func() {
		wait(held, stuck)
		release()
		r.mu.Lock()
		if r.waiting--; r.waiting == 0 {
			close(r.none)
			r.none = nil
		}
		r.mu.Unlock()
	}()
}

func wait(held func() bool, stuck func()) {
	for i := 0; i < 1000; i++ {
		if !held() {
			return
		}
		runtime.Gosched()
	}
	pause, warnAt := time.Millisecond, time.Now().Add(stuckAfter)
	for held() {
		// The longer pause also says that stuck has been called.
		if pause < stuckPoll && time.Now().After(warnAt) {
			stuck()
			pause = stuckPoll
		}
		time.Sleep(pause)
	}
}

// Drain waits until everything retired has been released, for at most limit,
// and reports whether it has. What is left is still released later.
func (r *Retirer) Drain(limit time.Duration) bool {
	r.mu.Lock()
	none := r.none
	r.mu.Unlock()
	if none == nil {
		return true
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-none:
		return true
	case <-t.C:
		return false
	}
}
