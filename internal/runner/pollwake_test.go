package runner

// The control-plane wake for backends that park INSIDE their own Read.
//
// AF_XDP's Port.Read sits in a 100ms poll(2) when its queue is idle. Until the
// worker's wake eventfd was handed to it via AddWaitFD, post()'s kick went
// nowhere and the mailbox was serviced only when that park expired — ~100ms p50
// on a 12-queue box, measured on hardware. ExecEach waits on EVERY worker, so
// the Linux-CP inject path (one frame = one round-trip) capped out near 20
// frames/s and a 50 pps control-plane ping saw 100% loss.
//
// These use a stub with the same SHAPE as Port.Read — batch, then poll over the
// socket fd plus whatever AddWaitFD registered, then batch — because a real
// afxdp.Port needs an XSK bind (root and a NIC).

import (
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// pollIO parks in a real poll(2) exactly as afxdp's Port.Read does.
//
// The timeout is deliberately enormous. At a realistic 100ms a missed wake
// would still let the test pass a moment later and the regression would come
// back unnoticed; at 10s a missed wake is a hang, which is unmissable.
const pollIOTimeoutMs = 10000

type pollIO struct {
	reads    atomic.Int64
	extra    []int32
	idleR    int // never-written pipe: stands in for the quiet socket fd
	idleW    int
	registry atomic.Int64 // how many fds AddWaitFD was given
}

func newPollIO(t *testing.T) *pollIO {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatalf("pipe2: %v", err)
	}
	p := &pollIO{idleR: fds[0], idleW: fds[1]}
	t.Cleanup(func() { unix.Close(p.idleR); unix.Close(p.idleW) })
	return p
}

// AddWaitFD is the pollSource hook newWorker uses to deliver the wake fd.
func (p *pollIO) AddWaitFD(fd int) {
	p.extra = append(p.extra, int32(fd))
	p.registry.Add(1)
}

func (p *pollIO) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	p.reads.Add(1)
	set := []unix.PollFd{{Fd: int32(p.idleR), Events: unix.POLLIN}}
	for _, fd := range p.extra {
		set = append(set, unix.PollFd{Fd: fd, Events: unix.POLLIN})
	}
	_, _ = unix.Poll(set, pollIOTimeoutMs)
	return 0
}
func (p *pollIO) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {}
func (p *pollIO) Close() error                                      { return nil }

func startPollWorker(t *testing.T) (*pollIO, *Worker, func()) {
	t.Helper()
	io := newPollIO(t)
	w, stop := runWorker(dataplane.NewForwarder(dataplane.Config{Routes: -1}), io)
	if w.wakefd.Load() < 0 {
		t.Fatal("no wake eventfd: a backend that parks in its own Read got no way to be woken")
	}
	if io.registry.Load() == 0 {
		t.Fatal("the wake eventfd was never handed to the backend via AddWaitFD")
	}
	return io, w, stop
}

// TestPollWakeCommandWhileParked is the bug. A worker asleep in its Read must
// service a posted command promptly, not when its park expires.
func TestPollWakeCommandWhileParked(t *testing.T) {
	_, w, stop := startPollWorker(t)
	defer stop()
	time.Sleep(50 * time.Millisecond) // let it reach the park

	done := make(chan struct{})
	go func() { ask(w, func(*dataplane.Dataplane) {}); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("a command posted to a parked worker was not serviced within 1s; "+
			"it is waiting out the %dms poll instead of being woken", pollIOTimeoutMs)
	}
}

// TestPollWakeNoBusySpinAfterDrain: the wake eventfd is a counter that stays
// readable until read, so a consumed kick MUST be drained or every later poll
// returns instantly and the worker spins a core forever.
func TestPollWakeNoBusySpinAfterDrain(t *testing.T) {
	io, w, stop := startPollWorker(t)
	defer stop()
	time.Sleep(50 * time.Millisecond)
	ask(w, func(*dataplane.Dataplane) {})

	time.Sleep(50 * time.Millisecond) // let it settle back into the park
	before := io.reads.Load()
	time.Sleep(300 * time.Millisecond)
	if d := io.reads.Load() - before; d > 5 {
		t.Fatalf("%d Read calls in 300ms of idle: the wake eventfd was left readable, "+
			"so the poll returns immediately every time and the worker busy-spins", d)
	}
}

// TestPollWakePromptStop: stop is posted the same way, so it must unpark too.
func TestPollWakePromptStop(t *testing.T) {
	io, w, _ := startPollWorker(t)
	_ = io
	time.Sleep(50 * time.Millisecond)
	w.requestStop()
	select {
	case <-w.done:
	case <-time.After(time.Second):
		t.Fatalf("stop took longer than 1s: it is waiting out the %dms poll", pollIOTimeoutMs)
	}
	w.closeWake()
}
