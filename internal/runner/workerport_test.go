package runner

// workerPort's contract, driven with fake members so that none of it depends
// on a NIC: which queues a worker sweeps versus transmits on, how it waits
// for a mixed set (an fd to park on beside a queue that has none), and what
// happens to a frame whose OutputIf names no port. The real members are
// covered by the topology tests beside this file.

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// fakeMember is one queue: pending work is a counter of buffers Sweep will
// hand over; fd, when non-negative, is an eventfd the test raises to stand in
// for packet arrival on a Blocking member.
type fakeMember struct {
	name     string
	fd       int
	blocking bool
	armOK    bool
	mustPoll bool
	pending  int
	sweeps   int
	written  int
}

func newFakeMember(t *testing.T, name string, blocking bool) *fakeMember {
	t.Helper()
	m := &fakeMember{name: name, fd: -1, blocking: blocking, armOK: true}
	if blocking {
		fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		if err != nil {
			t.Fatalf("eventfd: %v", err)
		}
		m.fd = fd
		t.Cleanup(func() { unix.Close(fd) })
	}
	return m
}

// raise makes the member's fd readable, as a packet landing would.
func (m *fakeMember) raise(t *testing.T) {
	t.Helper()
	if _, err := unix.Write(m.fd, []byte{1, 0, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatalf("raise %s: %v", m.name, err)
	}
}

func (m *fakeMember) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	m.sweeps++
	if m.fd >= 0 {
		// Level-triggered like a real ring: readable until swept.
		var b [8]byte
		unix.Read(m.fd, b[:])
	}
	n := 0
	for m.pending > 0 && n < max {
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		dp.Pool.Meta(id).Reset(dataplane.Headroom, 64, 0)
		f.Buffers[f.N] = id
		f.N++
		m.pending--
		n++
	}
	return n
}

func (m *fakeMember) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	m.written += f.N
	dp.Pool.FreeChainN(f.Buffers[:f.N])
	f.N = 0
}

func (m *fakeMember) Close() error   { return nil }
func (m *fakeMember) Blocking() bool { return m.blocking }
func (m *fakeMember) MustPoll() bool { return m.mustPoll }
func (m *fakeMember) ArmWait() bool  { return m.armOK }
func (m *fakeMember) Pending() bool  { return m.pending > 0 }
func (m *fakeMember) WaitFDs(dst []int32) []int32 {
	if m.fd < 0 {
		return dst
	}
	return append(dst, int32(m.fd))
}

// TestWorkerPortSweepsOnlyOwnedQueues: a member that is in ports but not in
// rx -- an interface with fewer receive queues than there are workers -- is
// transmitted on and never swept.
func TestWorkerPortSweepsOnlyOwnedQueues(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	a := newFakeMember(t, "a", true)
	b := newFakeMember(t, "b", true)
	wp := newWorkerPort([]queueMember{a, b}, []queueMember{a})
	a.pending, b.pending = 3, 3

	f := dp.GetFrame()
	if n := wp.Read(dp, f, 64); n != 3 {
		t.Fatalf("read %d buffers, want 3 (a's only)", n)
	}
	if b.sweeps != 0 || b.pending != 3 {
		t.Fatalf("b was swept (%d sweeps, %d pending) although this worker does not own its receive queue",
			b.sweeps, b.pending)
	}
	// Transmit reaches b all the same, by dataplane port index.
	for i := 0; i < f.N; i++ {
		dp.Pool.Meta(f.Buffers[i]).OutputIf = 1
	}
	wp.Write(dp, f)
	if b.written != 3 || a.written != 0 {
		t.Fatalf("written a=%d b=%d, want 0/3", a.written, b.written)
	}
	if wp.Drops != 0 || dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("drops %d, free %d/%d: a delivered run must leave no buffers behind",
			wp.Drops, dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// TestWorkerPortDropsUnknownPortAsChains: a run whose OutputIf names no port
// is counted and every buffer returns to the pool, tails included -- a GSO
// super-frame dropped here must not leak its chain.
func TestWorkerPortDropsUnknownPortAsChains(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	a := newFakeMember(t, "a", true)
	wp := newWorkerPort([]queueMember{a}, []queueMember{a})
	free := dp.Pool.NumFree()

	f := dp.GetFrame()
	segs := make([][]byte, 3)
	for i := range segs {
		segs[i] = make([]byte, 1500)
	}
	head, ok := dp.Pool.AllocChainFromSegs(segs, 0, 4500)
	if !ok {
		t.Fatal("chain alloc")
	}
	dp.Pool.Meta(head).OutputIf = 7 // no such port
	f.Buffers[0] = head
	f.N = 1
	wp.Write(dp, f)
	if wp.Drops != 1 {
		t.Fatalf("drops %d, want 1", wp.Drops)
	}
	if dp.Pool.NumFree() != free {
		t.Fatalf("free %d, want %d: the dropped chain's tails leaked", dp.Pool.NumFree(), free)
	}
}

// TestWorkerPortWaitWakesOnFD: a Blocking member's fd ends the park.
func TestWorkerPortWaitWakesOnFD(t *testing.T) {
	a := newFakeMember(t, "a", true)
	wp := newWorkerPort([]queueMember{a}, []queueMember{a})
	done := make(chan bool, 1)
	go func() { done <- wp.Wait(500 * time.Millisecond) }()
	time.Sleep(5 * time.Millisecond)
	start := time.Now()
	a.raise(t)
	if !<-done {
		t.Fatal("Wait timed out although the member's fd was raised")
	}
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Fatalf("Wait took %v to notice the fd", el)
	}
}

// TestWorkerPortWaitTimesOut: nothing raised, the wait returns false and
// takes about the timeout -- it must not spin the whole time.
func TestWorkerPortWaitTimesOut(t *testing.T) {
	a := newFakeMember(t, "a", true)
	wp := newWorkerPort([]queueMember{a}, []queueMember{a})
	start := time.Now()
	if wp.Wait(20 * time.Millisecond) {
		t.Fatal("Wait reported work with nothing raised")
	}
	if el := time.Since(start); el < 15*time.Millisecond || el > 200*time.Millisecond {
		t.Fatalf("Wait returned after %v, want about 20ms", el)
	}
}

// TestWorkerPortMixedWaitSpinsThenParks: one fd-less member (memif) beside a
// Blocking one. Work pending on the fd-less member is found by the spin
// without touching the fd; with none, the worker parks on the fd and that
// still wakes it.
func TestWorkerPortMixedWaitSpinsThenParks(t *testing.T) {
	hw := newFakeMember(t, "hw", false)
	sk := newFakeMember(t, "sk", true)
	wp := newWorkerPort([]queueMember{hw, sk}, []queueMember{hw, sk})
	if !wp.spinning {
		t.Fatal("a set with an fd-less member must spin")
	}

	hw.pending = 1
	start := time.Now()
	if !wp.Wait(20 * time.Millisecond) {
		t.Fatal("Wait missed work pending on the fd-less member")
	}
	if el := time.Since(start); el > 5*time.Millisecond {
		t.Fatalf("pending work on the fd-less member took %v to notice, want within the spin budget", el)
	}

	hw.pending = 0
	done := make(chan bool, 1)
	go func() { done <- wp.Wait(500 * time.Millisecond) }()
	time.Sleep(5 * time.Millisecond) // past the spin budget: it is parked now
	sk.raise(t)
	if !<-done {
		t.Fatal("parked on the fd after the spin, the raise was not seen")
	}

	// And with nothing at all -- the raise swept -- the spin ends and the
	// park times out.
	wp.Sweep(dataplane.NewForwarder(dataplane.Config{Routes: -1}), &dataplane.Frame{}, 1)
	start = time.Now()
	if wp.Wait(10 * time.Millisecond) {
		t.Fatal("Wait reported work with nothing pending")
	}
	if el := time.Since(start); el > 100*time.Millisecond {
		t.Fatalf("idle mixed wait took %v", el)
	}
}

// TestWorkerPortFDLessOnlyWaitIsBounded: every member fd-less (memif
// alone) -- there is nothing to park on, so Wait is the spin and returns
// false promptly rather than sleeping a full timeout it can never be woken
// from.
func TestWorkerPortFDLessOnlyWaitIsBounded(t *testing.T) {
	hw := newFakeMember(t, "hw", false)
	wp := newWorkerPort([]queueMember{hw}, []queueMember{hw})
	start := time.Now()
	if wp.Wait(20 * time.Millisecond) {
		t.Fatal("Wait reported work with nothing pending")
	}
	if el := time.Since(start); el > 5*time.Millisecond {
		t.Fatalf("fd-less wait took %v, want about the %v spin budget", el, spinBudget)
	}
}

// TestWorkerPortArmRefusalEndsWait: a member whose ArmWait says no (a vhost
// queue with work that landed between sweep and arm) ends the wait at once.
func TestWorkerPortArmRefusalEndsWait(t *testing.T) {
	a := newFakeMember(t, "a", true)
	a.armOK = false
	wp := newWorkerPort([]queueMember{a}, []queueMember{a})
	start := time.Now()
	if !wp.Wait(200 * time.Millisecond) {
		t.Fatal("Wait slept through an arm refusal")
	}
	if el := time.Since(start); el > 5*time.Millisecond {
		t.Fatalf("arm refusal took %v to end the wait", el)
	}
}

// TestWorkerPortExtraFDWakes: a descriptor added with AddWaitFD (the worker's
// mailbox wake) ends the park like a member's would, and adding it twice
// polls it once.
func TestWorkerPortExtraFDWakes(t *testing.T) {
	a := newFakeMember(t, "a", true)
	wp := newWorkerPort([]queueMember{a}, []queueMember{a})
	fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatalf("eventfd: %v", err)
	}
	defer unix.Close(fd)
	wp.AddWaitFD(fd)
	wp.AddWaitFD(fd)
	if len(wp.extraFDs) != 1 {
		t.Fatalf("extra fds %v, want the one fd once", wp.extraFDs)
	}
	done := make(chan bool, 1)
	go func() { done <- wp.Wait(500 * time.Millisecond) }()
	time.Sleep(5 * time.Millisecond)
	unix.Write(fd, []byte{1, 0, 0, 0, 0, 0, 0, 0})
	if !<-done {
		t.Fatal("the extra fd did not wake the wait")
	}
	if len(wp.fds) != 2 {
		t.Fatalf("polled %v, want the member's fd and the extra one", wp.fds)
	}
}

// TestWorkerPortSweepRotates: the sweep starts one queue further along each
// call, so with a full vector no queue is always the one left for next time.
func TestWorkerPortSweepRotates(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	a := newFakeMember(t, "a", true)
	b := newFakeMember(t, "b", true)
	wp := newWorkerPort([]queueMember{a, b}, []queueMember{a, b})
	a.pending, b.pending = 100, 100

	f := dp.GetFrame()
	wp.Sweep(dp, f, 4) // a first: a gives 4, b none
	dp.Pool.FreeN(f.Buffers[:f.N])
	f.N = 0
	wp.Sweep(dp, f, 4) // b first this time
	dp.Pool.FreeN(f.Buffers[:f.N])
	if a.pending != 96 || b.pending != 96 {
		t.Fatalf("a %d b %d pending, want 96/96: the second sweep must start on b", a.pending, b.pending)
	}
}

// TestSharedMemberSerializesWrites: two workers transmitting on one queue
// through the same sharedMember never run its Write at the same time, and
// the owner's sweep is not behind the lock. The member counts overlapping
// writers with its own check rather than trusting the race detector alone,
// so the test fails deterministically if the lock is dropped.
func TestSharedMemberSerializesWrites(t *testing.T) {
	m := &overlapMember{fakeMember: newFakeMember(t, "shared", true)}
	mu := new(queueLock)
	// Two workers, each with the shared queue as its only port; worker 0
	// also owns its receive side and sweeps it bare.
	w0 := newWorkerPort([]queueMember{sharedMember{m, mu}}, []queueMember{m})
	w1 := newWorkerPort([]queueMember{sharedMember{m, mu}}, nil)
	if _, bare := w0.rx[0].(sharedMember); bare {
		t.Fatal("the owner's receive member is behind the transmit lock")
	}

	const rounds = 2000
	var wg sync.WaitGroup
	for _, wp := range []*workerPort{w0, w1} {
		wg.Add(1)
		go func(wp *workerPort) {
			defer wg.Done()
			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
			var f dataplane.Frame
			for i := 0; i < rounds; i++ {
				for f.N = 0; f.N < 8; f.N++ {
					id, ok := dp.Pool.Alloc()
					if !ok {
						t.Error("pool exhausted")
						return
					}
					dp.Pool.Meta(id).Reset(dataplane.Headroom, 64, 0)
					f.Buffers[f.N] = id
				}
				wp.Write(dp, &f)
			}
			if got := dp.Pool.NumFree(); got != dp.Pool.Cap() {
				t.Errorf("worker leaked %d buffers", dp.Pool.Cap()-got)
			}
		}(wp)
	}
	wg.Wait()
	if m.overlaps.Load() != 0 {
		t.Fatalf("%d writes overlapped on a shared queue", m.overlaps.Load())
	}
	if m.written != 2*rounds*8 {
		t.Errorf("member received %d frames, want %d", m.written, 2*rounds*8)
	}
}

// overlapMember detects two Writes in flight at once.
type overlapMember struct {
	*fakeMember
	inWrite  atomic.Int32
	overlaps atomic.Int32
	pins     int
}

func (m *overlapMember) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	if m.inWrite.Add(1) != 1 {
		m.overlaps.Add(1)
	}
	time.Sleep(time.Microsecond) // widen the window
	m.fakeMember.Write(dp, f)
	m.inWrite.Add(-1)
}

func (m *overlapMember) Pin() { m.pins++ }

// TestWorkerPortPinsOwnedQueuesOnly: the owner claims its swept queues'
// placement; a queue a worker only transmits on is left to its owner.
func TestWorkerPortPinsOwnedQueuesOnly(t *testing.T) {
	own := &overlapMember{fakeMember: newFakeMember(t, "own", true)}
	other := &overlapMember{fakeMember: newFakeMember(t, "other", true)}
	wp := newWorkerPort([]queueMember{own, sharedMember{other, new(queueLock)}}, []queueMember{own})
	wp.pin()
	if own.pins != 1 || other.pins != 0 {
		t.Errorf("pins: own %d other %d, want 1 and 0", own.pins, other.pins)
	}
}

// recordMember records each Write call's buffers, in order.
type recordMember struct {
	fakeMember
	calls [][]dataplane.BufferID
}

func (m *recordMember) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	m.calls = append(m.calls, append([]dataplane.BufferID(nil), f.Buffers[:f.N]...))
	m.written += f.N
	dp.Pool.FreeChainN(f.Buffers[:f.N])
	f.N = 0
}

// TestWorkerPortMixedFrameOneWritePerPort: a frame for two ports reaches each
// port in ONE Write, with that port's packets in their original order, and a
// packet for no port is dropped. Packets that alternate between the ports are
// grouped by the graph before that. A write for each run of them would be a
// write for each packet, and every write on a shared queue is a lock and, on
// memif, a kick syscall: 16 workers feeding two memif sinks moved 3.5 Mpps
// against 35 into one.
func TestWorkerPortMixedFrameOneWritePerPort(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	a := &recordMember{fakeMember: fakeMember{name: "a", fd: -1}}
	b := &recordMember{fakeMember: fakeMember{name: "b", fd: -1}}
	wp := newWorkerPort([]queueMember{a, b}, nil)

	f := dp.GetFrame()
	outs := []uint16{0, 0, 0, 0, 7, 1, 1, 1, 1} // as the graph groups them; 7 names no port
	var wantA, wantB []dataplane.BufferID
	for _, o := range outs {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool empty")
		}
		dp.Pool.Meta(id).Reset(dataplane.Headroom, 64, 0)
		dp.Pool.Meta(id).OutputIf = o
		f.Buffers[f.N] = id
		f.N++
		switch o {
		case 0:
			wantA = append(wantA, id)
		case 1:
			wantB = append(wantB, id)
		}
	}
	wp.Write(dp, f)
	if len(a.calls) != 1 || len(b.calls) != 1 {
		t.Fatalf("writes a=%d b=%d, want one each", len(a.calls), len(b.calls))
	}
	eq := func(x, y []dataplane.BufferID) bool {
		if len(x) != len(y) {
			return false
		}
		for i := range x {
			if x[i] != y[i] {
				return false
			}
		}
		return true
	}
	if !eq(a.calls[0], wantA) || !eq(b.calls[0], wantB) {
		t.Fatalf("a got %v want %v; b got %v want %v: order within a port must hold",
			a.calls[0], wantA, b.calls[0], wantB)
	}
	if wp.Drops != 1 {
		t.Fatalf("drops %d, want 1 (the packet for port 7)", wp.Drops)
	}
	if f.N != 0 || dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("f.N %d, free %d/%d: every buffer must be handed on or freed", f.N, dp.Pool.NumFree(), dp.Pool.Cap())
	}
	// Alternating packets, by way of the graph.
	dp.Sink = wp
	var raw []dataplane.RawFrame
	for i := range 8 {
		raw = append(raw, dataplane.RawFrame{Port: uint16(i & 1), Data: make([]byte, 60)})
	}
	dp.TxRawBatch(raw)
	if len(a.calls) != 2 || len(a.calls[1]) != 4 || len(b.calls) != 2 || len(b.calls[1]) != 4 {
		t.Fatalf("alternating packets: a=%v b=%v, want one more write of four each", a.calls, b.calls)
	}
	a.calls, b.calls = a.calls[:1], b.calls[:1]
	// A second mixed frame starts clean.
	for _, o := range []uint16{1, 0} {
		id, _ := dp.Pool.Alloc()
		dp.Pool.Meta(id).Reset(dataplane.Headroom, 64, 0)
		dp.Pool.Meta(id).OutputIf = o
		f.Buffers[f.N] = id
		f.N++
	}
	wp.Write(dp, f)
	if len(a.calls) != 2 || len(a.calls[1]) != 1 || len(b.calls) != 2 || len(b.calls[1]) != 1 {
		t.Fatalf("second frame: a=%v b=%v, want one packet each in one write", a.calls, b.calls)
	}
}

// plainFake also takes ordinary frames.
type plainFake struct {
	*fakeMember
	plain int
}

func (m *plainFake) WritePlain(dp *dataplane.Dataplane, _ uint16, ids []dataplane.BufferID) {
	m.plain += len(ids)
	dp.Pool.FreeN(ids)
}

// TestWorkerPortWritePlain: an ordinary frame goes to the port it is for, by
// WritePlain if the port has it. Without the port it is dropped and counted.
func TestWorkerPortWritePlain(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	a := newFakeMember(t, "a", true)
	b := &plainFake{fakeMember: newFakeMember(t, "b", true)}
	wp := newWorkerPort([]queueMember{a, b, nil}, []queueMember{a})
	free := dp.Pool.NumFree()
	for port := uint16(0); port < 4; port++ { // the third is not there, and there is no fourth
		ids := make([]dataplane.BufferID, 10)
		for i := range ids {
			ids[i], _ = dp.Pool.Alloc()
			dp.Pool.Meta(ids[i]).Reset(dataplane.Headroom, 64, 0)
		}
		wp.WritePlain(dp, port, ids)
	}
	if a.written != 10 || b.plain != 10 || b.written != 0 || wp.Drops != 20 {
		t.Errorf("a %d, b %d and %d, %d dropped", a.written, b.plain, b.written, wp.Drops)
	}
	if n := dp.Pool.NumFree(); n != free {
		t.Errorf("%d buffers are free, %d were", n, free)
	}
}
