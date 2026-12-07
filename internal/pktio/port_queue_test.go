package pktio

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestReadBatchFillsAnEmptyQueue pins the deadlock that kept the first mlx5
// bring-up receiving nothing: a queue the NIC writes into delivers nothing
// until buffers have been posted, and the receive path used to fill it only
// AFTER a successful receive. Empty, return, empty, forever.
func TestReadBatchFillsAnEmptyQueue(t *testing.T) {
	dev := newFakeDevice(1, packetio.Capabilities{Backend: "fake", MaxFrameSize: 128})
	p := NewPort("fake0", dev)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1})
	f := &dataplane.Frame{}

	// The queue starts empty, exactly as an mlx5 queue does at open.
	if n := p.readBatch(dp, f, 16); n != 0 {
		t.Fatalf("first sweep returned %d packets from an empty queue", n)
	}
	if dev.rx[0].filled == 0 {
		t.Fatal("an empty receive left the queue unfilled: nothing will ever arrive")
	}
	if n := p.readBatch(dp, f, 16); n == 0 {
		t.Fatal("the queue was filled but the next sweep still received nothing")
	}
	dp.Pool.FreeChainN(f.Buffers[:f.N])
}

// TestWaitSweepsWhenTheBackendCannotBlock: a backend with no descriptor for
// packet arrival (mlx5, DPDK) must have its queue looked at during an idle
// wait. Parking on the wake descriptors alone means packets sit in the queue
// for the whole timeout -- a millisecond of latency on every idle-to-busy
// edge, invisible at line rate because a saturated queue never goes idle.
func TestWaitSweepsWhenTheBackendCannotBlock(t *testing.T) {
	dev := newFakeDevice(1, packetio.Capabilities{Backend: "fake", MaxFrameSize: 128})
	p := NewPort("fake0", dev)
	p.AddWaitFD(mustEventFD(t))

	before := dev.rx[0].polls
	p.Wait(2 * time.Millisecond)
	if dev.rx[0].polls == before {
		t.Fatal("an idle wait never looked at the receive queue")
	}
}

// A blocking backend keeps the descriptor park it always had.
func TestWaitParksWhenTheBackendCanBlock(t *testing.T) {
	dev := newFakeDevice(1, packetio.Capabilities{Backend: "fake", MaxFrameSize: 128, BlockingPoll: true})
	p := NewPort("fake0", dev)
	p.AddWaitFD(mustEventFD(t))

	before := dev.rx[0].polls
	start := time.Now()
	p.Wait(2 * time.Millisecond)
	if d := time.Since(start); d < time.Millisecond {
		t.Fatalf("returned after %v without parking", d)
	}
	if dev.rx[0].polls != before {
		t.Fatal("a blocking backend should park on its descriptor, not spin on the queue")
	}
}

// TestPortsOnQueuesShareOneDevice: the multi-queue shape gives each worker its
// own queue of one device, and NO port may close it -- the opener does that
// once, after every worker has stopped. A port that closed the device would
// pull the rings out from under its siblings.
func TestPortsOnQueuesShareOneDevice(t *testing.T) {
	const queues = 4
	dev := newFakeDevice(queues, packetio.Capabilities{Backend: "fake", MaxFrameSize: 128})
	ports := make([]*Port, queues)
	for q := range ports {
		ports[q] = NewPortOnQueue("fake0", dev, q)
	}
	// Each port drives its own queue, not queue 0.
	for q, p := range ports {
		if p.rxq != packetio.RxQueue(dev.rx[q]) {
			t.Fatalf("port %d is not bound to queue %d", q, q)
		}
	}
	for _, p := range ports {
		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if dev.closed != 0 {
		t.Fatalf("a shared device was closed %d times by its ports; the opener closes it", dev.closed)
	}
	// The single-queue constructor still owns its device, as every existing
	// caller expects.
	own := NewPort("fake1", newFakeDevice(1, packetio.Capabilities{Backend: "fake"}))
	if err := own.Close(); err != nil {
		t.Fatal(err)
	}
	if d := own.dev; d != nil {
		t.Fatal("NewPort's device was not released on Close")
	}
}

// mustEventFD is a descriptor that never becomes readable, standing in for the
// worker's wake eventfd: the idle wait has something to park on, and nothing
// will raise it during the test.
func mustEventFD(t *testing.T) int {
	t.Helper()
	fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return fd
}
