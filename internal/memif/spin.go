package memif

import (
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// spinLock serializes writers on one M2S ring when the peer opened fewer
// rings than the interface has queues, so two queues map to one ring. It is
// the runner's queueLock (internal/runner/workerport.go, where the measured
// case against a parking mutex is written down) for the same reason: pinned
// workers that hold it for one batch. VPP does the same thing in the same
// place, a clib_spinlock taken only when a memif has fewer queues than
// threads (plugins/memif/device.c).
type spinLock struct {
	v atomic.Int32
	_ [60]byte // one lock per cache line: the locks of neighbouring rings are written by different workers
}

const spinLimit = 4096

func (l *spinLock) Lock() {
	for !l.v.CompareAndSwap(0, 1) {
		for n := 0; l.v.Load() != 0; n++ {
			if n == spinLimit {
				// A preempted holder: give the CPU up rather than burn the
				// timeslice it needs (see queueLock).
				_, _, _ = unix.RawSyscall(unix.SYS_SCHED_YIELD, 0, 0, 0)
				n = 0
			}
		}
	}
}

func (l *spinLock) Unlock() { l.v.Store(0) }
