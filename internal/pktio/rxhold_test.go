package pktio

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// holdRx is a receive queue that is ready from its first packet and can say
// what is waiting: the two properties of packetio's low-latency ring that the
// hold is built on. Its descriptor is an eventfd the test makes readable, so
// the wait really parks on it.
type holdRx struct {
	fakeRx
	fd     int
	queued int
	super  bool // the packet at the head is a super-frame: a batch by itself
	asked  int
}

func (q *holdRx) Fd() int { return q.fd }
func (q *holdRx) Waiting(n int) bool {
	q.asked++
	return q.queued > 0 && (q.super || q.queued >= n)
}
func (q *holdRx) Receive(max int) []packetio.Desc {
	q.receives++
	n := min(max, q.queued)
	if n <= 0 {
		return nil
	}
	q.queued -= n
	q.super = false
	descs := make([]packetio.Desc, n)
	for i := range descs {
		descs[i].Len = 64
	}
	return descs
}

type holdDevice struct {
	rx []*holdRx
	tx []*fakeTx
}

func (d *holdDevice) Capabilities() packetio.Capabilities {
	return packetio.Capabilities{Backend: "fake", MaxFrameSize: 128, BlockingPoll: true}
}
func (d *holdDevice) NumTxQueues() int               { return len(d.tx) }
func (d *holdDevice) NumRxQueues() int               { return len(d.rx) }
func (d *holdDevice) TxQueue(i int) packetio.TxQueue { return d.tx[i] }
func (d *holdDevice) RxQueue(i int) packetio.RxQueue { return d.rx[i] }
func (d *holdDevice) Close() error                   { return nil }

// holdPort is one low-latency port and the queue behind it.
func holdPort(t *testing.T, name string) (*Port, *holdRx) {
	t.Helper()
	q := &holdRx{fakeRx: fakeRx{region: fakeRegion{frame: make([]byte, 128)}}, fd: mustEventFD(t)}
	dev := &holdDevice{rx: []*holdRx{q}, tx: []*fakeTx{{region: fakeRegion{frame: make([]byte, 128)}}}}
	p := NewPort(name, dev)
	if !p.HoldUnderLoad() {
		t.Fatal("a queue with Waiting was not accepted for the hold")
	}
	return p, q
}

// arrive queues n packets and raises the descriptor, as the kernel does.
func (q *holdRx) arrive(t *testing.T, n int) {
	t.Helper()
	q.queued += n
	one := [8]byte{1}
	if _, err := unix.Write(q.fd, one[:]); err != nil {
		t.Fatal(err)
	}
}

type holdRig struct {
	t  *testing.T
	mp *MultiPort
	dp *dataplane.Dataplane
	f  *dataplane.Frame
}

func newHoldRig(t *testing.T, hold HoldConfig, ports ...*Port) *holdRig {
	mp := NewMultiPort(ports...)
	if !mp.Blocking() {
		t.Fatal("the rig's ports must be able to park, or the hold is off by design")
	}
	mp.Hold = hold
	return &holdRig{t: t, mp: mp,
		dp: dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1}), f: &dataplane.Frame{}}
}

// sweep is one non-blocking pass; the packets go straight back to the pool.
func (r *holdRig) sweep() int {
	n := r.mp.Sweep(r.dp, r.f, dataplane.MaxFrame)
	r.dp.Pool.FreeChainN(r.f.Buffers[:r.f.N])
	r.f.N = 0
	return n
}

// heat makes the port look as it does in the middle of a flood: over the
// rate, and read a moment ago.
func heat(p *Port) {
	p.hold.hot = true
	p.hold.lastRx = mono()
	p.hold.winStart = p.hold.lastRx
}

// A test hold long enough that a scheduler hiccup cannot pass for it.
var testHold = HoldConfig{Hold: 40 * time.Millisecond, Rate: 100, Batch: 16}

// The point of the low-latency ring: a port that is not under load is read
// the moment it has a packet, hold or no hold.
func TestHoldLeavesAQuietPortAlone(t *testing.T) {
	p, q := holdPort(t, "pod0")
	r := newHoldRig(t, testHold, p)
	for i := 0; i < 50; i++ {
		q.arrive(t, 1)
		if n := r.sweep(); n != 1 {
			t.Fatalf("packet %d: a sweep of a quiet port took %d packets, want 1", i, n)
		}
	}
	if p.RxHolds != 0 {
		t.Fatalf("a quiet port was held %d times", p.RxHolds)
	}
}

// The rate is measured, not assumed: a port becomes hot by carrying the rate
// through real sweeps, and stops being hot once it goes quiet.
func TestHoldFollowsTheMeasuredRate(t *testing.T) {
	p, q := holdPort(t, "pod0")
	r := newHoldRig(t, testHold, p)

	q.arrive(t, 1) // opens the first window
	r.sweep()
	for i := 0; i < 4; i++ { // a sweep takes at most a frame's worth
		q.arrive(t, 250)
		r.sweep()
	}
	// A sleep this short overshoots, sometimes by a millisecond or two; a
	// thousand packets keeps the window over the rate for ten.
	time.Sleep(1100 * time.Microsecond)
	q.arrive(t, 1) // the read that closes a window which carried 1000
	r.sweep()
	if !p.hold.hot {
		t.Fatal("1000 packets in a millisecond or two did not make the port hot (rate is 100 a millisecond)")
	}
	q.arrive(t, 3)
	holds := p.RxHolds
	if n := r.sweep(); n != 0 || p.RxHolds != holds+1 {
		t.Fatalf("a hot port just read gave up %d packets (held %d times more); want it held",
			n, p.RxHolds-holds)
	}

	// Quiet for longer than the hold: what waited is read at once, and the
	// window that read closes was slow, so the port is cold again. (On a slow
	// machine the port turns hot one sweep early and the packet above waits
	// too, hence "whatever is queued" and not "3".)
	time.Sleep(testHold.Hold + 5*time.Millisecond)
	waiting := q.queued
	if n := r.sweep(); n != waiting || n < 3 {
		t.Fatalf("after the hold ran out the sweep took %d packets, want the %d that waited", n, waiting)
	}
	if p.hold.hot {
		t.Fatal("a port that carried a handful of packets in 45 ms is still hot")
	}
	for i := 0; i < 5; i++ {
		q.arrive(t, 1)
		if n := r.sweep(); n != 1 {
			t.Fatalf("cold again, but a sweep took %d packets, want 1", n)
		}
	}
}

// The scaling in the rate test: a window is judged by how long it really ran.
func TestHoldRateScalesWithTheWindow(t *testing.T) {
	c := HoldConfig{Hold: 50 * time.Microsecond, Rate: 100, Batch: 16}
	ms := int64(time.Millisecond)
	for _, tc := range []struct {
		pkts    int
		elapsed int64
		hot     bool
	}{
		{100, ms, true},
		{99, ms, false},
		{150, ms + ms/2, true},
		{149, ms + ms/2, false},
		{500, 1000 * ms, false}, // a burst, then a second of nothing
		{0, ms, false},
	} {
		var h rxHold
		h.took(10*ms, tc.pkts, &c) // opens a window at 10 ms holding pkts
		h.took(10*ms+tc.elapsed, 1, &c)
		if h.hot != tc.hot {
			t.Errorf("%d packets in %v: hot=%v, want %v", tc.pkts, time.Duration(tc.elapsed), h.hot, tc.hot)
		}
	}
}

// A held port's ring is ready, and its descriptor says so. The wait must sit
// out the hold anyway, and then report that there is something to sweep.
func TestHoldWaitsOutTheDeadline(t *testing.T) {
	p, q := holdPort(t, "pod0")
	r := newHoldRig(t, testHold, p)
	heat(p)
	q.arrive(t, 3)

	start := time.Now()
	if n := r.sweep(); n != 0 {
		t.Fatalf("a hot port read a moment ago gave up %d packets; want it held", n)
	}
	if !r.mp.Wait(time.Second) {
		t.Fatal("the wait reported a timeout; a hold running out is work to sweep")
	}
	waited := time.Since(start)
	if waited < testHold.Hold-2*time.Millisecond {
		t.Fatalf("the wait ended after %v with the held port's descriptor readable; the hold is %v",
			waited, testHold.Hold)
	}
	if waited > 4*testHold.Hold {
		t.Fatalf("the wait took %v; it should end when the %v hold does", waited, testHold.Hold)
	}
	if n := r.sweep(); n != 3 {
		t.Fatalf("the sweep after the hold took %d packets, want 3", n)
	}
	for i, pf := range r.mp.pfds {
		if pf.Fd < 0 {
			t.Fatalf("poll set entry %d was left masked after the wait", i)
		}
	}
}

// The wait's own timeout still applies when it is the shorter of the two,
// and then it is a timeout.
func TestHoldDoesNotOutlastTheCallersTimeout(t *testing.T) {
	p, q := holdPort(t, "pod0")
	r := newHoldRig(t, testHold, p)
	heat(p)
	q.arrive(t, 3)
	r.sweep()
	start := time.Now()
	if r.mp.Wait(2 * time.Millisecond) {
		t.Fatal("the wait reported work; nothing was readable and the hold had not run out")
	}
	if d := time.Since(start); d > 20*time.Millisecond {
		t.Fatalf("a 2 ms wait took %v", d)
	}
}

// Only the port is held. Another port, or a wake descriptor, ends the wait
// at once: a flood on one pod must not put its hold on its neighbour.
func TestHoldDoesNotDelayOtherPorts(t *testing.T) {
	for _, via := range []string{"another port", "a wake descriptor"} {
		t.Run(via, func(t *testing.T) {
			hotPort, hq := holdPort(t, "pod0")
			quiet, qq := holdPort(t, "pod1")
			r := newHoldRig(t, HoldConfig{Hold: 2 * time.Second, Rate: 100, Batch: 16}, hotPort, quiet)
			wake := mustEventFD(t)
			r.mp.AddWaitFD(wake)
			heat(hotPort)
			hq.arrive(t, 3)
			if n := r.sweep(); n != 0 {
				t.Fatalf("sweep took %d packets, want the hot port held and the quiet one empty", n)
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				time.Sleep(5 * time.Millisecond)
				one := [8]byte{1}
				fd := wake
				if via == "another port" {
					qq.queued++ // the worker is parked in poll: nothing else reads this
					fd = qq.fd
				}
				unix.Write(fd, one[:])
			}()
			start := time.Now()
			if !r.mp.Wait(time.Second) {
				t.Fatal("the wait timed out; " + via + " was readable")
			}
			if d := time.Since(start); d > 500*time.Millisecond {
				t.Fatalf("the wait took %v with %s readable after 5 ms; the hold on the other port delayed it", d, via)
			}
			<-done
			if via == "another port" {
				if n := r.sweep(); n != 1 {
					t.Fatalf("the sweep took %d packets, want the quiet port's 1 (the hot port is still held)", n)
				}
			}
		})
	}
}

// A batch already waiting is not held for more, and neither is a super-frame.
func TestHoldEndsEarlyForABatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		queued int
		super  bool
		want   int
	}{
		{"fewer than a batch", 15, false, 0},
		{"a batch", 16, false, 16},
		{"one super-frame", 1, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, q := holdPort(t, "pod0")
			r := newHoldRig(t, testHold, p)
			heat(p)
			q.arrive(t, tc.queued)
			q.super = tc.super
			if n := r.sweep(); n != tc.want {
				t.Fatalf("sweep took %d packets, want %d", n, tc.want)
			}
		})
	}
}

// Hold zero is the ring without the hold; a port never marked for it is never
// asked; and a set that cannot park has no deadline to wait for, so it does
// not hold either.
func TestHoldIsOffWhenItShouldBe(t *testing.T) {
	t.Run("hold zero", func(t *testing.T) {
		p, q := holdPort(t, "pod0")
		r := newHoldRig(t, HoldConfig{}, p)
		heat(p)
		q.arrive(t, 3)
		if n := r.sweep(); n != 3 || q.asked != 0 {
			t.Fatalf("sweep took %d packets and asked the queue %d times; want 3 and 0", n, q.asked)
		}
	})
	t.Run("port not marked", func(t *testing.T) {
		p, q := holdPort(t, "pod0")
		p.hold.waiter = nil
		r := newHoldRig(t, testHold, p)
		p.hold.hot, p.hold.lastRx = true, mono()
		q.arrive(t, 3)
		if n := r.sweep(); n != 3 {
			t.Fatalf("sweep took %d packets from a port not marked for the hold, want 3", n)
		}
	})
	t.Run("set cannot park", func(t *testing.T) {
		p, q := holdPort(t, "pod0")
		spin := NewPort("nic0", newFakeDevice(1, packetio.Capabilities{Backend: "fake", MaxFrameSize: 128}))
		mp := NewMultiPort(p, spin)
		if mp.Blocking() {
			t.Fatal("a set with a descriptor-less port reports that it can park")
		}
		mp.Hold = testHold
		r := &holdRig{t: t, mp: mp,
			dp: dataplane.NewForwarder(dataplane.Config{Routes: 4, Outputs: 1}), f: &dataplane.Frame{}}
		heat(p)
		q.arrive(t, 3)
		// The spinning fake delivers one packet per sweep once filled.
		if n := r.sweep(); n < 3 {
			t.Fatalf("sweep took %d packets; the hot port's 3 were held in a set that cannot wait out a hold", n)
		}
	})
}

// Hot-plug while a port is held: the poll set is rebuilt, the held port stays
// out of the wait, the new one is in it.
func TestHoldSurvivesHotPlug(t *testing.T) {
	hotPort, hq := holdPort(t, "pod0")
	r := newHoldRig(t, HoldConfig{Hold: 2 * time.Second, Rate: 100, Batch: 16}, hotPort)
	heat(hotPort)
	hq.arrive(t, 3)
	r.sweep()

	added, aq := holdPort(t, "pod1")
	r.mp.AddPort(added, r.mp.FreeSlot())
	if n := r.sweep(); n != 0 {
		t.Fatalf("sweep took %d packets; the hot port should still be held", n)
	}
	aq.arrive(t, 1)
	start := time.Now()
	if !r.mp.Wait(time.Second) {
		t.Fatal("the wait timed out with the hot-plugged port readable")
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("the wait took %v", d)
	}
	if n := r.sweep(); n != 1 {
		t.Fatalf("sweep took %d packets, want the new port's 1", n)
	}

	// And out again, with the other port now the held one.
	r.mp.RemovePort(added.Port)
	start = time.Now()
	if r.mp.Wait(10 * time.Millisecond) {
		t.Fatal("the wait reported work after the only readable port was removed")
	}
	if d := time.Since(start); d < 5*time.Millisecond {
		t.Fatalf("the wait returned after %v; the held port's descriptor ended it", d)
	}
}

// Under a steady stream the hold turns one-packet reads into batches, and
// loses nothing doing it.
func TestHoldBatchesASteadyStream(t *testing.T) {
	// 20,000 packets a second is 20 a millisecond: over this rate of 10, and
	// 40 packets to a 2 ms hold.
	hold := HoldConfig{Hold: 2 * time.Millisecond, Rate: 10, Batch: 64}
	p, q := holdPort(t, "pod0")
	r := newHoldRig(t, hold, p)

	// One goroutine plays both sender and reader, in turns: the fake queue
	// is not a ring and has no memory ordering to share between two.
	const total = 4000
	sent, reads, got := 0, 0, 0
	next := time.Now()
	for got < total {
		for sent < total && !time.Now().Before(next) {
			q.arrive(t, 1)
			sent++
			next = next.Add(50 * time.Microsecond) // 20,000 packets a second
		}
		if n := r.sweep(); n > 0 {
			reads++
			got += n
			var buf [8]byte
			unix.Read(q.fd, buf[:]) // the ring is empty again
			continue
		}
		if sent == total && q.queued == 0 {
			break
		}
		r.mp.Wait(50 * time.Microsecond)
	}
	if got != total {
		t.Fatalf("received %d of %d packets", got, total)
	}
	if p.RxHolds == 0 {
		t.Fatal("a 20,000 packet a second stream was never held")
	}
	// 2 ms at 20,000 a second is 40 packets a read; one a read is 4000.
	if reads > total/8 {
		t.Fatalf("%d packets took %d reads (%.1f a read); the hold should gather about 40",
			total, reads, float64(total)/float64(reads))
	}
	t.Logf("%d packets in %d reads, %.1f a read, held %d sweeps", total, reads, float64(total)/float64(reads), p.RxHolds)
}
