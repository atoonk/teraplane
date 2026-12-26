package pktio

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/packetio"
)

// The wait of the two port sets of this package: a set with a queue that
// nothing wakes the worker for (mlx5, DPDK) does not wait, and every other set
// waits.

var (
	nicCaps    = packetio.Capabilities{Backend: "nic", MaxFrameSize: 128}
	socketCaps = packetio.Capabilities{Backend: "socket", MaxFrameSize: 128, BlockingPoll: true}
)

// waitReturns runs Wait with a timeout nobody can sit out, so that it comes
// back only if it does not park. It reports what Wait answered.
func waitReturns(t *testing.T, wait func(time.Duration) bool) bool {
	t.Helper()
	got := make(chan bool, 1)
	go func() { got <- wait(time.Hour) }()
	select {
	case v := <-got:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("the wait parked")
		return false
	}
}

// parks runs a short Wait and fails unless it lasted.
func parks(t *testing.T, wait func(time.Duration) bool) {
	t.Helper()
	start := time.Now()
	if wait(20 * time.Millisecond) {
		t.Fatal("the wait reported work with nothing there")
	}
	if el := time.Since(start); el < 15*time.Millisecond {
		t.Fatalf("the wait lasted %v, want the 20ms it was given", el)
	}
}

func TestPortIdlePoll(t *testing.T) {
	dev := newFakeDevice(1, nicCaps)
	p := NewPort("nic0", dev)
	p.AddWaitFD(mustEventFD(t))
	polls := dev.rx[0].polls
	if !p.IdlePolls() || waitReturns(t, p.Wait) {
		t.Fatal("a NIC port does not poll, or found work in an empty wait")
	}
	if dev.rx[0].polls != polls {
		t.Fatal("the wait looked at the queue by Poll, which takes packets out of the ring and sets them aside; the sweep does the looking")
	}

	// A socket raises its descriptor, and a port that only transmits has
	// nothing to look at.
	sock := NewPort("sock0", newFakeDevice(1, socketCaps))
	sock.AddWaitFD(mustEventFD(t))
	txDev := newFakeDevice(1, nicCaps)
	txDev.rx = nil
	tx := NewPort("nic1", txDev)
	tx.rxq = nil // the fake's nil is a typed one
	tx.AddWaitFD(mustEventFD(t))
	for _, p := range []*Port{sock, tx} {
		if p.MustPoll() || p.IdlePolls() {
			t.Fatalf("%s must be polled (%v) and polls (%v), want neither", p.Name(), p.MustPoll(), p.IdlePolls())
		}
		parks(t, p.Wait)
	}
}

// TestMultiPortIdlePoll: one such port decides for the whole set, and the
// answer follows the ports as they come and go.
func TestMultiPortIdlePoll(t *testing.T) {
	nic := func() *Port { return NewPort("nic0", newFakeDevice(1, nicCaps)) }
	sock := func() *Port { return NewPort("sock0", newFakeDevice(1, socketCaps)) }

	mp := NewMultiPort(nic(), nic())
	mp.AddWaitFD(mustEventFD(t))
	if !mp.IdlePolls() || waitReturns(t, mp.Wait) {
		t.Fatal("two NIC ports do not poll, or found work in an empty wait")
	}

	lan := sock()
	lan.fd = mustEventFD(t)
	mp = NewMultiPort(lan)
	fd := mustEventFD(t)
	mp.AddWaitFD(fd)
	if mp.IdlePolls() {
		t.Fatal("a set of sockets polls")
	}
	parks(t, mp.Wait)

	mp.AddPort(nic(), 1)
	if !mp.IdlePolls() || waitReturns(t, mp.Wait) {
		t.Fatal("a NIC port was added and the set does not poll")
	}
	mp.RemovePort(1)
	if mp.IdlePolls() {
		t.Fatal("the NIC port is gone and the set still polls")
	}
	parks(t, mp.Wait)
	// And a park ends with the worker's wake descriptor, and with that of the
	// port that is left.
	one := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	if _, err := unix.Write(fd, one); err != nil {
		t.Fatal(err)
	}
	if !waitReturns(t, mp.Wait) {
		t.Fatal("the wake descriptor did not end the park")
	}
	if _, err := unix.Read(fd, make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Write(lan.fd, one); err != nil {
		t.Fatal(err)
	}
	if !waitReturns(t, mp.Wait) {
		t.Fatal("the remaining socket's descriptor did not end the park")
	}
}
