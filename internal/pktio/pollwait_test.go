package pktio

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/packetio"
)

// eventRx is a receive queue with a descriptor that poll reports on whatever
// is done to it -- the read end of a pipe whose write end is closed, POLLHUP
// for ever -- and a SocketEvents that says so, or forgives it.
type eventRx struct {
	fakeRx
	fd     int
	err    error
	events int
}

func (q *eventRx) Fd() int { return q.fd }
func (q *eventRx) SocketEvents(revents int16) error {
	q.events++
	return q.err
}

func hungUpPort(t *testing.T, err error) (*Port, *eventRx) {
	t.Helper()
	var p [2]int
	if e := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); e != nil {
		t.Fatal(e)
	}
	unix.Close(p[1])
	t.Cleanup(func() { unix.Close(p[0]) })
	rx := &eventRx{fakeRx: fakeRx{region: fakeRegion{frame: make([]byte, 128)}}, fd: p[0], err: err}
	d := newFakeDevice(1, packetio.Capabilities{BlockingPoll: true})
	d.rx[0] = nil
	port := newPort("hup0", &rxOverride{fakeDevice: d, rx: rx}, 0, true)
	return port, rx
}

// rxOverride hands out the event queue in place of the fake one.
type rxOverride struct {
	*fakeDevice
	rx packetio.RxQueue
}

func (d *rxOverride) RxQueue(int) packetio.RxQueue { return d.rx }

// A descriptor that reports a condition reading does not clear is left out of
// the rest of the wait: the wait lasts its timeout instead of spinning, the
// port counts it, and the descriptor is back in the set for the next wait.
func TestWaitLeavesOutADescriptorThatKeepsReporting(t *testing.T) {
	p, rx := hungUpPort(t, errors.New("hung up"))
	waits := 0
	t0 := time.Now()
	for time.Since(t0) < 100*time.Millisecond {
		waits++
		if p.Wait(5 * time.Millisecond) {
			t.Fatalf("a hung-up descriptor woke the wait")
		}
	}
	if waits > 25 {
		t.Fatalf("%d waits of 5 ms in 100 ms: the wait does not wait", waits)
	}
	if p.RxSocketErrors == 0 || rx.events == 0 {
		t.Fatalf("the error was not handed to the queue or not counted: %d events, %d errors", rx.events, p.RxSocketErrors)
	}
	if p.pfds[0].Fd != int32(rx.fd) {
		t.Fatalf("the descriptor was not put back after the wait: %d", p.pfds[0].Fd)
	}
}

// A condition the queue answers for (a link gone down) does not end the wait
// either, and is not an error; a wake descriptor still ends it at once.
func TestWaitGoesOnPastALinkGoneDown(t *testing.T) {
	p, rx := hungUpPort(t, nil)
	t0 := time.Now()
	if p.Wait(20 * time.Millisecond) {
		t.Fatalf("an event the queue forgave woke the wait")
	}
	if el := time.Since(t0); el < 15*time.Millisecond {
		t.Fatalf("the wait ended after %v of 20 ms", el)
	}
	// Reported again after it was answered for, it is a condition the answer
	// did not clear: left out after the second report, not polled on.
	if p.RxSocketErrors != 0 || rx.events != 2 {
		t.Fatalf("%d events handed over (want 2), %d errors counted", rx.events, p.RxSocketErrors)
	}
	// A wake descriptor ends the wait.
	efd, err := unix.Eventfd(1, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(efd)
	p.AddWaitFD(efd)
	t0 = time.Now()
	if !p.Wait(500 * time.Millisecond) {
		t.Fatalf("a raised wake descriptor did not end the wait")
	}
	if el := time.Since(t0); el > 100*time.Millisecond {
		t.Fatalf("the woken wait took %v", el)
	}
}
