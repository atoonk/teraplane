package runner

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// wakeIO is a port with no packets that takes a wake descriptor and never
// waits on it: its worker sees a stop by the pend flag alone.
type wakeIO struct{ busyPort }

func (wakeIO) AddWaitFD(int) {}

func wakeWorker(t *testing.T) (w *Worker, fd int) {
	t.Helper()
	w = newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1}), wakeIO{}, -1)
	if fd = int(w.wakefd.Load()); fd < 0 {
		t.Fatal("rig: the worker has no wake eventfd")
	}
	return w, fd
}

// TestLateStopKick: a worker can leave before the stop has written its wake.
// Whatever the process opens in between must not get that write.
func TestLateStopKick(t *testing.T) {
	w, fd := wakeWorker(t)
	go w.run(64)
	// requestStop, held up between reading the descriptor and the write.
	close(w.stop)
	w.pend.Store(true)
	<-w.done
	// The lowest free number goes to the next file: enough of them to fill
	// every gap up to fd.
	var opened []int
	defer func() {
		for _, n := range opened {
			unix.Close(n)
		}
	}()
	for {
		n, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		opened = append(opened, n)
		if n >= fd {
			break
		}
	}
	if _, err := unix.Write(fd, []byte{1, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Errorf("the late kick: %v, want the worker's eventfd still open", err)
	}
	for _, n := range opened {
		var b [8]byte
		if _, err := unix.Read(n, b[:]); err != unix.EAGAIN {
			t.Errorf("the kick went to descriptor %d, which another part of the process had opened (worker's was %d)", n, fd)
		}
	}
	w.closeWake()
}

// TestRunnerClosesWakeFDs: Stop closes them, and so does a Start that fails
// before its workers run.
func TestRunnerClosesWakeFDs(t *testing.T) {
	for name, end := range map[string]func(*Runner){
		"stop": func(r *Runner) {
			for _, w := range r.Workers {
				go w.run(64)
			}
			r.Stop()
		},
		"failed start": func(r *Runner) { r.close() },
	} {
		t.Run(name, func(t *testing.T) {
			a, fa := wakeWorker(t)
			b, fb := wakeWorker(t)
			end(&Runner{Workers: []*Worker{a, b}})
			for _, fd := range []int{fa, fb} {
				if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != unix.EBADF {
					t.Errorf("descriptor %d: %v, want it closed", fd, err)
				}
			}
			if a.wakefd.Load() != -1 || b.wakefd.Load() != -1 {
				t.Error("a closed descriptor's number is still kept")
			}
		})
	}
}
