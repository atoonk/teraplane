package runner

import (
	"bytes"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pktio"
)

// idleDev is a packetio device that never receives anything and counts the
// looks at its receive queue.
type idleDev struct {
	caps  packetio.Capabilities
	noRx  bool
	looks atomic.Int64
	polls atomic.Int64
}

func (d *idleDev) Capabilities() packetio.Capabilities { return d.caps }
func (d *idleDev) NumTxQueues() int                    { return 1 }
func (d *idleDev) NumRxQueues() int                    { return 1 }
func (d *idleDev) TxQueue(int) packetio.TxQueue        { return nil }
func (d *idleDev) Close() error                        { return nil }
func (d *idleDev) RxQueue(int) packetio.RxQueue {
	if d.noRx {
		return nil
	}
	return &idleRx{d: d}
}

type idleRx struct {
	packetio.RxQueue // nil: a method this test does not expect panics
	d                *idleDev
}

func (q *idleRx) Region() packetio.Region          { return nil }
func (q *idleRx) Err() error                       { return nil }
func (q *idleRx) Fill(int) int                     { return 0 }
func (q *idleRx) NumFreeFillSlots() int            { return 0 }
func (q *idleRx) Receive(int) []packetio.Desc      { q.d.looks.Add(1); return nil }
func (q *idleRx) Poll(time.Duration) (int, error)  { q.d.polls.Add(1); return 0, nil }
func (q *idleRx) Stats() (packetio.RxStats, error) { return packetio.RxStats{}, nil }

var (
	nicCaps    = packetio.Capabilities{Backend: "dpdk", MaxFrameSize: 1600}
	socketCaps = packetio.Capabilities{Backend: "afpacket", MaxFrameSize: 1600, BlockingPoll: true}
)

func pktioTestMember(caps packetio.Capabilities, noRx bool) pktioMember {
	return pktioMember{pktio.NewPort("p", &idleDev{caps: caps, noRx: noRx})}
}

// TestWorkerIdlePolicy: which workers poll, by the drivers whose receive
// queues they own, with the members the drivers really get.
func TestWorkerIdlePolicy(t *testing.T) {
	var (
		dpdk     = pktioTestMember(nicCaps, false)
		mlx5Caps = nicCaps
	)
	mlx5Caps.Backend = "mlx5"
	mlx5 := pktioTestMember(mlx5Caps, false)
	dpdkTx := pktioTestMember(nicCaps, true)
	afpacket := pktioTestMember(socketCaps, false)
	oneDriver := map[string]string{"dpdk": "dpdk", "mlx5": "mlx5", "afxdp": "afxdp",
		"afpacket": "afpacket", "vhost-user": "vhostuser", "memif": "memif"}
	for _, tc := range []struct {
		name   string
		rx, tx []queueMember
		polls  bool
	}{
		{"dpdk", []queueMember{dpdk}, nil, true},
		{"mlx5", []queueMember{mlx5}, nil, true},
		{"afxdp", []queueMember{afxdpMember{}}, nil, false},
		{"afpacket", []queueMember{afpacket}, nil, false},
		{"vhost-user", []queueMember{vhostMember{}}, nil, false},
		{"memif", []queueMember{memifMember{}}, nil, false},
		{"memif and afxdp", []queueMember{memifMember{}, afxdpMember{}}, nil, false},
		{"dpdk and afxdp", []queueMember{afxdpMember{}, dpdk}, nil, true},
		{"dpdk and memif", []queueMember{memifMember{}, dpdk}, nil, true},
		{"dpdk and mlx5", []queueMember{dpdk, mlx5}, nil, true},
		{"mlx5 and afpacket", []queueMember{mlx5, afpacket}, nil, true},
		{"afxdp, transmits on dpdk", []queueMember{afxdpMember{}}, []queueMember{dpdk}, false},
		{"memif, transmits on dpdk", []queueMember{memifMember{}}, []queueMember{dpdkTx}, false},
		{"no receive queue, transmits on dpdk", nil, []queueMember{dpdk}, false},
	} {
		// The queue defaults go by the driver's name, before any port is open.
		if _, known := oneDriver[tc.name]; known && config.DriverPolls(oneDriver[tc.name]) != tc.polls {
			t.Errorf("%s: config.DriverPolls says %v, want %v", tc.name, !tc.polls, tc.polls)
		}
		wp := newWorkerPort(append(tc.tx, tc.rx...), tc.rx)
		if wp.IdlePolls() != tc.polls {
			t.Errorf("%s: polls %v, want %v", tc.name, wp.IdlePolls(), tc.polls)
		}
	}
	if dpdk.ArmWait() || mlx5.ArmWait() || !afpacket.ArmWait() {
		t.Errorf("armed for a sleep: dpdk %v, mlx5 %v, afpacket %v; nothing wakes a worker for the first two",
			dpdk.ArmWait(), mlx5.ArmWait(), afpacket.ArmWait())
	}
}

// TestWorkerPortIdlePollDoesNotWait: the wait of a mixed set returns at once
// and arms nothing; without the NIC it sleeps, and wakes by a socket's
// descriptor; and a memif alone sleeps.
func TestWorkerPortIdlePollDoesNotWait(t *testing.T) {
	nic := newFakeMember(t, "nic", false)
	nic.mustPoll = true
	sock := newFakeMember(t, "sock", true)
	wp := newWorkerPort([]queueMember{nic, sock}, []queueMember{nic, sock})
	got := make(chan bool, 1)
	go func() { got <- wp.Wait(time.Hour) }()
	select {
	case work := <-got:
		if work || len(wp.fds) != 0 {
			t.Fatalf("the wait said %v and collected descriptors %v; it has nothing to do", work, wp.fds)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a worker with a NIC queue parked")
	}

	wp = newWorkerPort([]queueMember{nic, sock}, []queueMember{sock})
	go func() { got <- wp.Wait(time.Hour) }()
	sock.raise(t)
	select {
	case work := <-got:
		if !work {
			t.Fatal("the socket's descriptor was raised and the wait said nothing came")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the socket's descriptor did not end the park")
	}

	m := newFakeMember(t, "memif", false)
	wp = newWorkerPort([]queueMember{m}, []queueMember{m})
	wp.AddWaitFD(sock.fd)
	sock.Sweep(nil, nil, 0) // take the raise back
	start := time.Now()
	if wp.Wait(20*time.Millisecond) || time.Since(start) < 15*time.Millisecond {
		t.Fatalf("a memif worker's wait ended after %v, want the 20ms it was given", time.Since(start))
	}
}

// threadUse is what a worker's thread has done so far: how often it slept, and
// how many read(2) calls it made.
type threadUse struct{ sleeps, reads int64 }

func useOf(t *testing.T, w *Worker) threadUse {
	t.Helper()
	var u threadUse
	var ru unix.Rusage
	var io []byte
	done := make(chan struct{})
	go w.post(func(*dataplane.Dataplane) { // on the worker's own thread
		defer close(done)
		unix.Getrusage(unix.RUSAGE_THREAD, &ru)
		io, _ = os.ReadFile("/proc/thread-self/io")
	})
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the worker does not serve its mailbox")
	}
	u.sleeps = ru.Nvcsw
	u.reads = -1
	for _, l := range strings.Split(string(io), "\n") {
		if n, ok := strings.CutPrefix(l, "syscr: "); ok {
			u.reads, _ = strconv.ParseInt(n, 10, 64)
		}
	}
	return u
}

// TestIdleWorkerLoop runs a worker with no traffic over each port set that has
// a wait of its own, and over one behind the tunnel wrapper. It looks at its
// queue without sleeping and without a system call per turn, and serves
// commands and a stop, under either setting.
func TestIdleWorkerLoop(t *testing.T) {
	for _, tc := range []struct {
		name string
		io   func(d *idleDev) ioPort
	}{
		{"port", func(d *idleDev) ioPort { return pktio.NewPort("nic0", d) }},
		{"multiport", func(d *idleDev) ioPort { return pktio.NewMultiPort(pktio.NewPort("nic0", d)) }},
		{"workerport", func(d *idleDev) ioPort {
			m := []queueMember{pktioMember{pktio.NewPort("nic0", d)}, pktioTestMember(socketCaps, false)}
			return newWorkerPort(m, m)
		}},
		{"under a tunnel", func(d *idleDev) ioPort {
			base := pktio.NewPort("nic0", d)
			return &tunnelIOPort{ioPort: base, src: newTunnelSource(base)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dev := &idleDev{caps: nicCaps}
			w := newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1}), tc.io(dev), -1)
			r := &Runner{Workers: []*Worker{w}}
			r.initWorkerIdle(&config.Config{})
			go w.run(64)
			t.Cleanup(func() {
				w.requestStop()
				select {
				case <-w.done:
					w.closeWake()
					r.releaseProcs()
				case <-time.After(10 * time.Second):
					t.Error("the worker does not stop")
				}
			})

			polls := func(phase string) {
				t.Helper()
				const turns = 200_000
				before := useOf(t, w)
				looks, stashed := dev.looks.Load(), dev.polls.Load()
				eventually(t, phase+": the queue looked at", func() bool { return dev.looks.Load() > looks+turns })
				after := useOf(t, w)
				// A few of each are the measurement's own (reading /proc) and
				// the Go runtime's.
				if n := after.sleeps - before.sleeps; n > 100 {
					t.Errorf("%s: the worker slept %d times in %d idle turns", phase, n, turns)
				}
				if n := after.reads - before.reads; before.reads >= 0 && n > 100 {
					t.Errorf("%s: the worker made %d read calls in %d idle turns", phase, n, turns)
				}
				if n := dev.polls.Load() - stashed; n != 0 {
					t.Errorf("%s: the queue was polled aside from the sweep %d times", phase, n)
				}
			}
			polls("at start")

			// SetWorkerIdle goes through the mailbox of the running worker.
			r.SetWorkerIdle(&config.Config{System: config.System{WorkerIdle: config.WorkerIdlePoll}})
			polls("worker-idle poll")
			r.SetWorkerIdle(&config.Config{})
			polls("worker-idle auto")
		})
	}
}

// TestIdlePollNeighborTick: a worker that polls does not walk its neighbors at
// the rate it turns, and still expires them.
func TestIdlePollNeighborTick(t *testing.T) {
	dev := &idleDev{caps: nicCaps}
	w := newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1}), pktio.NewPort("nic0", dev), -1)
	t.Cleanup(w.closeWake) // it never runs
	// One neighbor of each family whose time was up an hour ago.
	w.dp.Clock = func() time.Time { return time.Now().Add(-time.Hour) }
	if n := w.dp.PrimeNeighbors(0, []uint32{0x0a000002}, []dataplane.IP6{{0xfe, 0x80, 15: 2}}, true, false); n != 2 {
		t.Fatalf("rig: %d neighbors made, want 2", n)
	}
	w.dp.Clock = nil
	if n4, n6 := len(w.dp.Neighbors()), len(w.dp.Neighbors6Debug()); n4 != 1 || n6 != 1 {
		t.Fatalf("rig: %d IPv4 and %d IPv6 neighbors, want one of each", n4, n6)
	}
	iter, ticks := 0, 0
	last, start := w.lastTick, time.Now()
	for ticks < 3 {
		w.forwardOnce(64, &iter, start)
		if w.lastTick != last {
			last = w.lastTick
			ticks++
			if n4, n6 := len(w.dp.Neighbors()), len(w.dp.Neighbors6Debug()); n4 != 0 || n6 != 0 {
				t.Fatalf("%d IPv4 and %d IPv6 neighbors left after tick %d, want them expired", n4, n6, ticks)
			}
		}
	}
	// The first comes at once, the others an interval apart.
	if el := time.Since(start); el < 2*idlePollTick || el > 2*idlePollTick+sleeperTick/2 {
		t.Fatalf("three neighbor ticks in %v, want them %v apart", el, idlePollTick)
	}
}

// steadyPort always has a packet by the time a read has waited a little, so a
// worker that reads from it never finds it empty.
type steadyPort struct {
	*pktio.Port
	reads int
	each  int           // packets in a read; 0 is one
	wait  time.Duration // before a read returns; 0 is 5 ms, negative none
}

func (p *steadyPort) Read(dp *dataplane.Dataplane, f *dataplane.Frame, want int) int {
	p.reads++
	if p.wait == 0 {
		time.Sleep(5 * time.Millisecond)
	} else if p.wait > 0 {
		time.Sleep(p.wait)
	}
	n := min(max(p.each, 1), want)
	return (&sweepSource{n: n}).Read(dp, f, n)
}

// TestSleepingWorkerNeighborTick: a worker that sleeps expires neighbors by the
// clock, whether it is idle, turns fast or has a packet in every read. In the
// last case it used to do 4096 of them in a turn, and 1024 turns before a tick.
func TestSleepingWorkerNeighborTick(t *testing.T) {
	for name, steady := range map[string]bool{"idle": false, "steady": true} {
		t.Run(name, func(t *testing.T) {
			port := pktio.NewPort("lan0", &idleDev{caps: socketCaps})
			var io ioPort = port
			if steady {
				io = &steadyPort{Port: port}
			}
			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
			w := newWorker(0, dp, io, -1)
			t.Cleanup(w.closeWake) // it never runs
			// A packet waits for a host that never answers. Only a tick lets it go.
			dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
			dp.SetInterfaceAddr(0, 0x0a000001)
			dp.AddConnectedV4(0x0a000000, 24, 0)
			free := dp.Pool.NumFree()
			if dp.RunVector(&sweepSource{n: 1}, 64, 64); dp.Pool.NumFree() != free-1 {
				t.Fatalf("rig: %d buffers free of %d, want one waiting", dp.Pool.NumFree(), free)
			}
			// And a neighbor whose time was up an hour ago. Only a tick takes it out.
			dp.Clock = func() time.Time { return time.Now().Add(-time.Hour) }
			if n := dp.PrimeNeighbors(0, []uint32{0x0a00004d}, nil, true, false); n != 1 {
				t.Fatalf("rig: %d neighbors made, want 1", n)
			}
			dp.Clock = nil
			old := func() bool {
				for _, nb := range dp.Neighbors() {
					if nb.IP == 0x0a00004d {
						return true
					}
				}
				return false
			}
			if !old() {
				t.Fatal("rig: the old neighbor is not there")
			}
			iter, ticks, last, start := 0, 0, w.lastTick, time.Now()
			for time.Since(start) < 5*sleeperTick+sleeperTick/2 {
				w.forwardOnce(64, &iter, start)
				if w.lastTick != last {
					last = w.lastTick
					ticks++
				}
			}
			if port, ok := io.(*steadyPort); ok && port.reads != iter {
				t.Errorf("%d reads in %d turns, want one in each", port.reads, iter)
			}
			if ticks < 5 || ticks > 6 { // one at once, and one every sleeperTick
				t.Errorf("%d neighbor ticks in %v and %d turns, want 6", ticks, time.Since(start), iter)
			}
			if !steady && dp.Pool.NumFree() != free {
				t.Errorf("%d buffers free of %d: the packet still waits", dp.Pool.NumFree(), free)
			}
			if old() {
				t.Error("the neighbor whose time was up is still there")
			}
		})
	}
}

// TestPollingWorkerTurn: a worker that polls goes on reading in a turn while
// there are packets, up to 16 frames.
func TestPollingWorkerTurn(t *testing.T) {
	port := &steadyPort{Port: pktio.NewPort("nic0", &idleDev{caps: nicCaps})}
	w := newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1}), port, -1)
	t.Cleanup(w.closeWake) // it never runs
	iter := 0
	// Frames of 16: a worker that may sleep would stop after a read of one packet.
	if w.forwardOnce(16, &iter, time.Now()); port.reads != 16*16 { // of one packet each
		t.Errorf("%d reads in a turn, want 256", port.reads)
	}
}

// countingIdle says that the worker polls, and counts how often it is asked.
type countingIdle struct{ asked int }

func (c *countingIdle) IdlePolls() bool { c.asked++; return true }

// TestPollingWorkerAsksRarely: a worker that polls has millions of turns a second
// with nothing to forward. forwardOnce asks whether it still polls in the first
// and then once in 1,024 of them, not in each, does not time them, and ticks no
// more often than every idlePollTick. (The loop around it asks too, in a turn
// that brought nothing, if the worker has something to wake it.)
func TestPollingWorkerAsksRarely(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	w := newWorker(0, dp, pktio.NewPort("nic0", &idleDev{caps: nicCaps}), -1)
	t.Cleanup(w.closeWake) // it never runs
	idle := &countingIdle{}
	w.idle = idle
	iter := 0
	start := time.Now()
	w.lastTick = start
	const turns = 8 * 1024
	for range turns {
		w.forwardOnce(64, &iter, start)
	}
	if want := 1 + turns/1024; idle.asked != want {
		t.Errorf("asked %d times in %d turns, want %d", idle.asked, turns, want)
	}
	if !w.lastTurn.IsZero() {
		t.Error("a worker that polls timed its turns")
	}
	if ticked := !w.lastTick.Equal(start); ticked && time.Since(start) < idlePollTick {
		t.Errorf("it ticked after %v", time.Since(start))
	}
}

// TestBusySleepingWorkerTurn: a worker that may sleep goes on in a turn while its
// reads bring more than an eighth of a frame, up to 16 frames, and no longer
// than sleeperTurn: bursts with pauses between them end the turn, however
// large they are.
func TestBusySleepingWorkerTurn(t *testing.T) {
	defer func(d time.Duration) { sleeperTurn = d }(sleeperTurn)
	for _, tc := range []struct {
		frame, each int
		wait, turn  time.Duration
		reads       int
	}{
		{1, 1, 0, time.Hour, 16}, {7, 1, 0, time.Hour, 16 * 7}, {8, 1, 0, time.Hour, 1}, {16, 1, 0, time.Hour, 1},
		{256, 32, -1, time.Hour, 1}, {256, 33, -1, time.Hour, 125}, // 125 reads of 33 are 16 frames
		{256, 40, 5 * time.Millisecond, time.Millisecond, 1}, {256, 256, 5 * time.Millisecond, time.Millisecond, 1},
	} {
		port := &steadyPort{Port: pktio.NewPort("lan0", &idleDev{caps: socketCaps}), each: tc.each, wait: tc.wait}
		w := newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1}), port, -1)
		sleeperTurn = tc.turn
		iter := 0
		w.lastTurn = time.Now()
		if w.forwardOnce(tc.frame, &iter, time.Now()); port.reads != tc.reads {
			t.Errorf("frames of %d, reads of %d after %v: %d reads in a turn, want %d", tc.frame, tc.each, tc.wait, port.reads, tc.reads)
		}
		w.closeWake() // it never runs
	}
	// The time is that of the whole turn, not of one read: reads of 2 ms that all
	// bring much end a turn of 9 ms with the fifth, or the fourth if they were slow.
	port := &steadyPort{Port: pktio.NewPort("lan0", &idleDev{caps: socketCaps}), each: 40, wait: 2 * time.Millisecond}
	w := newWorker(0, dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1}), port, -1)
	defer w.closeWake()
	sleeperTurn = 9 * time.Millisecond
	iter := 0
	w.lastTurn = time.Now()
	if w.forwardOnce(256, &iter, time.Now()); port.reads < 2 || port.reads > 5 {
		t.Errorf("reads of 2 ms in a turn of 9 ms: %d reads, want 4 or 5", port.reads)
	}
}

// sweepSource sends one UDP packet to each of n addresses from 10.0.0.2 on.
type sweepSource struct{ n int }

func (*sweepSource) Close() error { return nil }

func (s *sweepSource) Read(dp *dataplane.Dataplane, f *dataplane.Frame, want int) int {
	for f.N = 0; f.N < want && s.n > 0; s.n-- {
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		pkt := dp.Pool.Data(id)[dataplane.Headroom:][:60]
		clear(pkt)
		copy(pkt, []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 9, 8, 0, 0x45, 0, 0, 46, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 9, 10, 0, byte((s.n + 1) >> 8), byte(s.n + 1)})
		sum := uint32(0)
		for i := 14; i < 34; i += 2 {
			sum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
		}
		sum = sum>>16 + sum&0xffff
		pkt[24], pkt[25] = ^byte(sum>>8), ^byte(sum)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(pkt)), 0)
		f.Buffers[f.N] = id
		f.N++
	}
	return f.N
}

// TestWorkerReapsGleans: a worker takes out a few of the routes that are due in
// every turn, not only in those that tick.
func TestWorkerReapsGleans(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	w := newWorker(0, dp, pktio.NewPort("lan0", &idleDev{caps: socketCaps}), -1)
	t.Cleanup(w.closeWake) // it never runs
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.AddConnectedV4(0x0a000000, 24, 0)
	dp.RunVector(&sweepSource{n: 200}, 64, 1000)
	now := time.Now()
	dp.NeighborTick(now)
	left := len(dp.Neighbors())
	if left != 200 {
		t.Fatalf("rig: %d neighbors, want 200", left)
	}
	dp.NeighborTick(now.Add(time.Minute))
	iter := 0
	w.lastTurn = time.Now()
	for left = len(dp.Neighbors()); left > 0; {
		if w.forwardOnce(64, &iter, now); len(dp.Neighbors()) >= left {
			t.Fatalf("a turn leaves %d neighbors of %d", len(dp.Neighbors()), left)
		}
		left = len(dp.Neighbors())
	}
	if iter < 5 || iter > 100 {
		t.Errorf("they went in %d turns", iter)
	}
}

// TestLongTurnReapsMore: a worker with few, long turns takes out the routes that
// are due in as little time as one with many, but not too many at once: 256 after
// the longest turn, and 272 if a tick is due in it. These are routes that nothing
// else uses; see NeighborTick for a next hop of other routes.
func TestLongTurnReapsMore(t *testing.T) {
	for _, tc := range []struct {
		turn  time.Duration
		tick  bool // a tick is due too, and takes out 16 of its own
		most  int  // routes that go in a turn
		slack int  // more that may go if the turn took longer than it was set to
	}{{0, false, 16, 16}, {10 * time.Millisecond, false, 10 * 16, 16}, {time.Minute, false, 16 * 16, 0}, {time.Minute, true, 17 * 16, 0}} {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		w := newWorker(0, dp, pktio.NewPort("lan0", &idleDev{caps: socketCaps}), -1)
		t.Cleanup(w.closeWake) // it never runs
		dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
		dp.SetInterfaceAddr(0, 0x0a000001)
		dp.AddConnectedV4(0x0a000000, 16, 0)
		now := time.Now()
		dp.RunVector(&sweepSource{n: 2000}, 64, 2000)
		dp.NeighborTick(now)
		dp.NeighborTick(now.Add(time.Minute))
		before, iter := len(dp.Neighbors()), 0
		if before < 1900 {
			t.Fatalf("rig: %d neighbors", before)
		}
		w.lastTick = time.Now()
		w.lastTurn = w.lastTick.Add(-tc.turn)
		if tc.tick {
			w.lastTick = w.lastTick.Add(-2 * sleeperTick)
		}
		w.forwardOnce(64, &iter, time.Now())
		if gone := before - len(dp.Neighbors()); gone < tc.most || gone > tc.most+tc.slack {
			t.Errorf("turn of %v, tick %v: %d of %d routes gone, want %d and at most %d more", tc.turn, tc.tick, gone, before, tc.most, tc.slack)
		}
		// The next turn is a short one, whatever the first one took out, and takes
		// out 16 again: unless this test was kept from the CPU in between.
		for try := 0; ; try++ {
			before, start := len(dp.Neighbors()), time.Now()
			w.forwardOnce(64, &iter, start)
			if gone := before - len(dp.Neighbors()); gone == 16 {
				break
			} else if time.Since(w.lastTurn) < time.Millisecond/2 && time.Since(start) < time.Millisecond/2 || try == 20 {
				t.Fatalf("after a turn of %v: %d routes gone in the next, want 16", tc.turn, gone)
			}
		}
	}
}

// TestIdlePollLog: one line for each worker that polls, naming its core and
// its queues, one for those that sleep, each with the setting and the reason,
// and a warning only when the pollers leave no CPU.
func TestIdlePollLog(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	nic := func(name string) *pktio.Port { return pktio.NewPort(name, &idleDev{caps: nicCaps}) }
	sock := pktio.NewPort("lan0", &idleDev{caps: socketCaps})
	wp := newWorkerPort(nil, []queueMember{pktioMember{nic("x")}})
	workers := []*Worker{
		{ID: 0, core: 4, io: pktio.NewMultiPort(nic("wan0"), nic("wan1"))},
		{ID: 1, core: -1, io: sock},
		{ID: 2, core: -1, io: wp, queues: []string{"wan0:q2", "lan0:q2"}},
		{ID: 3, core: 5, io: &tunnelIOPort{ioPort: nic("wan2")}},
	}
	for _, w := range workers {
		w.idle = idlePollerOf(w.io)
	}
	r := &Runner{Workers: workers}
	t.Cleanup(func() { r.releaseProcs() })
	for _, tc := range []struct{ setting, polls string }{
		{"", `setting=auto why="it would lose packets on a dpdk or mlx5 queue while it slept" `},
		{config.WorkerIdlePoll, `setting=poll why="configured for dpdk and mlx5 queues" `},
	} {
		log.Reset()
		r.initWorkerIdle(&config.Config{System: config.System{WorkerIdle: tc.setting}})
		var got []string
		for _, l := range strings.Split(log.String(), "\n") {
			if _, rest, ok := strings.Cut(l, "worker polls and uses a whole CPU\" "); ok {
				got = append(got, rest)
			} else if _, rest, ok := strings.Cut(l, "workers sleep when no packets arrive\" "); ok {
				got = append(got, rest)
			}
		}
		want := []string{
			tc.polls + `worker=0 core=4 receive_queues="[wan0:q0 wan1:q0]"`,
			tc.polls + `worker=2 core=unpinned receive_queues="[wan0:q2 lan0:q2]"`,
			tc.polls + `worker=3 core=5 receive_queues=[wan2:q0]`,
			`why="they have no dpdk or mlx5 receive queue, which is what worker-idle is about" workers=[1]`,
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("logged\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}

	// Three of these workers poll.
	none := math.Inf(1)
	for _, tc := range []struct {
		limits cpuLimits
		warn   string
	}{
		{cpuLimits{4, 4, none}, ""},
		{cpuLimits{4, 4, 3.5}, ""},
		{cpuLimits{3, 3, none}, "take every CPU"},
		{cpuLimits{8, 2, none}, "take every CPU"},
		{cpuLimits{8, 3, 3}, "drop BFD sessions with short timers"},
		{cpuLimits{8, 2, 0.5}, "drop BFD sessions with short timers"},
	} {
		log.Reset()
		r.logWorkerIdle(&config.Config{}, []bool{true, false, true, true}, tc.limits)
		if n := strings.Count(log.String(), "level=WARN"); (n == 1) != (tc.warn != "") || !strings.Contains(log.String(), tc.warn) {
			t.Errorf("%+v: logged %q, want a warning with %q", tc.limits, log.String(), tc.warn)
		}
	}
	log.Reset()
	r.logWorkerIdle(&config.Config{}, make([]bool, 4), cpuLimits{1, 1, 0.5})
	if strings.Contains(log.String(), "level=WARN") {
		t.Errorf("a warning with no worker that polls: %s", log.String())
	}
}

func TestAvailableCPUs(t *testing.T) {
	for _, tc := range []struct {
		limits cpuLimits
		want   float64
	}{
		{cpuLimits{8, 8, math.Inf(1)}, 8},
		{cpuLimits{4, 8, math.Inf(1)}, 4},
		{cpuLimits{8, 3, math.Inf(1)}, 3}, // GOMAXPROCS from the environment
		{cpuLimits{8, 2, 0.5}, 0.5},       // Go does not go below 2 for a quota
		{cpuLimits{2, 8, 5}, 2},
	} {
		if got := tc.limits.available(); got != tc.want {
			t.Errorf("%+v: %v CPUs, want %v", tc.limits, got, tc.want)
		}
	}
}

// TestStartSaysWhatWorkersDo: a runner that starts goes through initWorkerIdle.
func TestStartSaysWhatWorkersDo(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	r, err := Start(&config.Config{}, 64) // no interface, one worker
	if err == nil {
		r.Stop()
	}
	slog.SetDefault(old)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "worker-idle: workers sleep") {
		t.Errorf("the start did not say what its worker does when idle:\n%s", log.String())
	}
}

func TestCgroupCPUs(t *testing.T) {
	root := t.TempDir()
	self := filepath.Join(root, "self")
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "a/b/cpu.max"), "max 100000\n")
	write(filepath.Join(root, "a/cpu.max"), "150000 100000\n")
	write(filepath.Join(root, "c/cpu.max"), "400000 100000\n")
	for _, tc := range []struct {
		self string
		want float64
	}{
		{"0::/a/b\n", 1.5}, // the parent's quota holds for the child
		{"0::/c\n", 4},
		{"0::/\n", math.Inf(1)},
		{"4:cpu:/a\n", math.Inf(1)}, // cgroup v1
	} {
		write(self, tc.self)
		if got := cgroupCPUs(self, root); got != tc.want {
			t.Errorf("%q: %v CPUs, want %v", tc.self, got, tc.want)
		}
	}
	if got := cgroupCPUs(filepath.Join(root, "none"), root); !math.IsInf(got, 1) {
		t.Errorf("no cgroup file: %v CPUs", got)
	}
}
