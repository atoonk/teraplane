package runner

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// ringMember stands in for a copy-mode transmit queue: Write copies each
// frame's bytes into the member's own ring the way an XSK copy-mode send
// does. The copy is what makes the critical section a realistic size; a lock
// around an empty Write would flatter the mechanism. The chain is NOT freed,
// so a worker can hand the same batch in again and the timing is the write
// alone, not the pool churn around it.
type ringMember struct {
	*fakeMember
	ring []byte
	head int
}

const benchFrameBytes = 64 // the size the rig floods with

func (m *ringMember) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	for i := 0; i < f.N; i++ {
		id := f.Buffers[i]
		src := dp.Pool.Data(id)[dataplane.Headroom : dataplane.Headroom+benchFrameBytes]
		if m.head+benchFrameBytes > len(m.ring) {
			m.head = 0
		}
		copy(m.ring[m.head:], src)
		m.head += benchFrameBytes
	}
}

// BenchmarkSharedTX is the cost of sharedMember's lock, isolated from any
// device: W workers each writing full 256-frame batches, either into a
// transmit queue of their own (nothing shared, the txIndependent shape) or
// into Q shared queues with worker k on queue k mod Q (the TX-tied shape).
// The reported ns/frame is per worker, so the shared figure includes the
// wait for the other W/Q - 1 workers on the same queue.
func BenchmarkSharedTX(b *testing.B) {
	for _, tc := range []struct {
		name       string
		workers, q int
		shared     bool
	}{
		{"unshared-1w", 1, 1, false},
		{"shared-1q-1w", 1, 1, true}, // uncontended lock, pure overhead
		{"unshared-8w", 8, 8, false},
		{"shared-2q-8w", 8, 2, true},
		{"shared-1q-8w", 8, 1, true},
		{"unshared-16w", 16, 16, false},
		{"shared-4q-16w", 16, 4, true}, // the rig shape: 4-queue afxdp beside 16-queue mlx5
		{"shared-1q-16w", 16, 1, true}, // the memif shape: one queue for everyone
	} {
		b.Run(tc.name, func(b *testing.B) { benchSharedTX(b, tc.workers, tc.q, tc.shared) })
	}
}

func benchSharedTX(b *testing.B, workers, q int, shared bool) {
	if workers > runtime.NumCPU() {
		b.Skipf("%d workers on %d CPUs would measure the scheduler", workers, runtime.NumCPU())
	}
	members := make([]*ringMember, q)
	locks := make([]*queueLock, q)
	for i := range members {
		members[i] = &ringMember{fakeMember: &fakeMember{name: fmt.Sprint("q", i), fd: -1}, ring: make([]byte, 4096*benchFrameBytes)}
		locks[i] = new(queueLock)
	}
	ports := make([]*workerPort, workers)
	for k := range ports {
		var m queueMember = members[k%q]
		if shared {
			m = sharedMember{members[k%q], locks[k%q]}
		}
		ports[k] = newWorkerPort([]queueMember{m}, nil)
	}
	const batch = 256
	perWorker := b.N / workers
	if perWorker == 0 {
		perWorker = 1
	}
	// Each worker's batch is allocated once, untimed, and written repeatedly.
	frames := make([]*dataplane.Frame, workers)
	dps := make([]*dataplane.Dataplane, workers)
	for k := range frames {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
		f := new(dataplane.Frame)
		for f.N = 0; f.N < batch; f.N++ {
			id, ok := dp.Pool.Alloc()
			if !ok {
				b.Fatal("pool exhausted")
			}
			dp.Pool.Meta(id).Reset(dataplane.Headroom, benchFrameBytes, 0)
			f.Buffers[f.N] = id
		}
		dps[k], frames[k] = dp, f
	}
	run := func(n int) {
		var wg sync.WaitGroup
		for k := 0; k < workers; k++ {
			wg.Add(1)
			go func(wp *workerPort, dp *dataplane.Dataplane, f *dataplane.Frame) {
				defer wg.Done()
				for i := 0; i < n; i++ {
					f.N = batch // Write consumes the frame; the batch is the same buffers again
					wp.Write(dp, f)
				}
			}(ports[k], dps[k], frames[k])
		}
		wg.Wait()
	}
	run(1000) // warm: page in the rings, spin the goroutines up
	// The pools just allocated are large enough that the collector they
	// trigger runs INTO the timed region and stalls the workers -- with it
	// on, eight workers measured as one. The loop itself allocates nothing.
	runtime.GC()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	b.ResetTimer()
	run(perWorker)
	b.StopTimer()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/(float64(perWorker)*batch), "ns/frame")
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(perWorker), "ns/batch")
}
