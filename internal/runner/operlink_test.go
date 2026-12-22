package runner

import (
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// operClock is the clock of a test of the machines' deadlines: the reads are
// timed by it (linkNow) and the monitor waits on it (operAt), and it moves
// only when the test moves it. Made before the monitor starts.
type operClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []operWaiting
}

type operWaiting struct {
	at time.Time
	ch chan time.Time
}

func newOperClock(t *testing.T) *operClock {
	t.Helper()
	c := &operClock{now: time.Unix(1_700_000_000, 0)}
	now, at := linkNow, operAt
	t.Cleanup(func() { linkNow, operAt = now, at })
	linkNow, operAt = c.Now, c.at
	return c
}

func (c *operClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *operClock) at(at time.Time) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	if !at.After(c.now) {
		ch <- c.now
	} else {
		c.waits = append(c.waits, operWaiting{at, ch})
	}
	return ch
}

// advance moves the clock on by d, and wakes whatever waited for a time it
// has reached.
func (c *operClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	late := c.waits[:0]
	for _, w := range c.waits {
		if w.at.After(c.now) {
			late = append(late, w)
		} else {
			w.ch <- c.now
		}
	}
	c.waits = late
}

var (
	operEth0 = config.LogicalIf{Device: "eth0"}
	operUnit = config.LogicalIf{Device: "eth0", VLAN: 100}
)

// operMonitor is a runner that has eth0 open with driver on the device at
// index, started as StartCarrying starts one with carry (nil: none), on the
// fake kernel; it follows the marker device too (fakeKernel.processed). Its
// monitor is past its first reads. No read is made again for a failed one:
// the tests say when a device is read.
func operMonitor(t *testing.T, k *fakeKernel, driver string, index int, carry *DHCPCarry) *Runner {
	t.Helper()
	linkRetryMin = time.Hour // the fake kernel's cleanup puts it back
	r := &Runner{}
	if carry != nil {
		r.takeLinkCarry(carry.links, carry.linkOwed)
		r.takeOperCarry(carry.oper)
	}
	told, mark := k.toldOf(index), k.toldOf(linkMark)
	r.runLinkMonitor(map[int]*linkWatch{
		index:    {name: "eth0", driver: driver, index: index, dev: "eth0"},
		linkMark: {name: "mark0", driver: "afpacket", index: linkMark, dev: "mark0"},
	})
	t.Cleanup(r.stopLinkMonitor)
	eventually(t, "read at start and by the monitor", func() bool {
		return k.toldOf(index) >= told+2 && k.toldOf(linkMark) >= mark+2
	})
	return r
}

// operKernel is a fake kernel with eth0 at ifindex 7, up or down, and the
// marker device.
func operKernel(t *testing.T, up bool) *fakeKernel {
	t.Helper()
	return newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", up), linkMark: rawLink("mark0", true)})
}

// operSet sets eth0's device (ifindex 7) on the fake kernel, tells the monitor
// and returns once it has read it.
func operSet(t *testing.T, k *fakeKernel, up bool) {
	t.Helper()
	k.set(func() { k.dev[7] = rawLink("eth0", up) })
	k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
	k.processed(t)
}

// operRings counts the calls of r's hook, and fails the test if one is made
// with the monitor's lock held: the hook takes it, as the engine's may.
func operRings(t *testing.T, r *Runner) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	r.SetOperHook(func() {
		n.Add(1)
		// Nothing else takes the lock while a test's hook runs (the tests
		// read the runner with no lock, or once the monitor is idle), so one
		// that is held is held by the caller.
		if !r.linkMu.TryLock() {
			t.Error("the hook was called with linkMu held")
			return
		}
		r.linkMu.Unlock()
		r.Link("eth0")
		r.OperStatusOf("eth0")
	})
	return &n
}

// carriedOf is what a carry has of eth0's machine on the device at index.
func carriedOf(t *testing.T, c *DHCPCarry, index int) operEvidence {
	t.Helper()
	got, ok := c.oper["eth0"]
	if !ok || !got.sameDevice(linkNetdev(index)) {
		t.Fatalf("nothing is handed over of eth0 on the device at index %d: %+v", index, c.oper)
	}
	return got.Evidence
}

func operStatus(t *testing.T, r *Runner) OperStatus {
	t.Helper()
	s, ok := r.OperStatusOf("eth0")
	if !ok {
		t.Fatal("eth0 has no operational state")
	}
	return s
}

// A port whose link goes down is out of routing at once. One that comes back
// is read up at once and is back in routing only after the up hold, by a read
// made at or after its end: the read is the monitor's, made when the machine
// says it is due. Every change is one revision and one call of the hook, and
// a VLAN unit has its port's answer.
func TestOperEligibleFollowsTheLink(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	r := operMonitor(t, k, "afpacket", 7, nil)
	rings := operRings(t, r)
	rev := r.OperRevision()
	if rev != 1 || !r.OperEligible(operEth0) || !r.OperEligible(operUnit) {
		t.Fatalf("at start: revision %d, eligible %v, unit %v; want 1 (the first reads), true, true", rev, r.OperEligible(operEth0), r.OperEligible(operUnit))
	}
	if s := operStatus(t, r); s.Observed != OperUp || !s.TxReady || s.Reason != OperReasonNone || s.Attachment == 0 {
		t.Fatalf("at start: %+v", s)
	}

	operSet(t, k, false)
	if r.OperEligible(operEth0) || r.OperEligible(operUnit) {
		t.Fatalf("down: eligible %v, unit %v", r.OperEligible(operEth0), r.OperEligible(operUnit))
	}
	if got := r.OperRevision(); got != rev+1 || rings.Load() != 1 {
		t.Fatalf("down: revision %d (was %d), %d rings; want one of each", got, rev, rings.Load())
	}
	if s := operStatus(t, r); s.Reason != OperReasonCarrier || s.Observed != OperDown || !s.Since.Equal(clk.Now()) {
		t.Fatalf("down: %+v", s)
	}

	clk.advance(5 * time.Second)
	operSet(t, k, true)
	up := clk.Now()
	if st, _, _ := linkOf(r, "eth0"); st != "up" {
		t.Fatalf("the link reads %q after it came back", st)
	}
	if s := operStatus(t, r); s.Eligible || s.Reason != OperReasonHoldUp || !s.HoldUntil.Equal(up.Add(time.Second)) || !s.TxReady {
		t.Fatalf("back up: %+v, want not eligible, hold-up until +1s, and ready to send", s)
	}
	if r.OperEligible(operEth0) || r.OperRevision() != rev+1 || rings.Load() != 1 {
		t.Fatalf("back up: eligible %v, revision %d, %d rings: nothing is to change before the hold ends", r.OperEligible(operEth0), r.OperRevision(), rings.Load())
	}
	// A read before the end of the hold, however close, is not the one.
	clk.advance(999 * time.Millisecond)
	operSet(t, k, true)
	if r.OperEligible(operEth0) {
		t.Fatal("eligible 1 ms before the end of the up hold")
	}
	// The end of the hold: the monitor reads the link, told by nothing else.
	reads := k.readsOf(7)
	clk.advance(time.Millisecond)
	eventually(t, "eligible at the end of the up hold", func() bool { return r.OperEligible(operEth0) })
	k.processed(t)
	if got := k.readsOf(7); got != reads+1 {
		t.Fatalf("%d reads of the port at the end of the hold, want 1", got-reads)
	}
	if !r.OperEligible(operUnit) || r.OperRevision() != rev+2 || rings.Load() != 2 {
		t.Fatalf("recovered: unit %v, revision %d (was %d), %d rings", r.OperEligible(operUnit), r.OperRevision(), rev, rings.Load())
	}
	if s := operStatus(t, r); s.Reason != OperReasonNone || !s.HoldUntil.IsZero() || s.Flaps != 2 || !s.Since.Equal(up.Add(time.Second)) {
		t.Fatalf("recovered: %+v", s)
	}
}

// A read that is under way when the up hold ends, and is answered after it,
// is the read the hold waited for: the port is back with no other read.
func TestOperReadInFlightAnswersTheDeadline(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	r := operMonitor(t, k, "afpacket", 7, nil)
	operSet(t, k, false)
	clk.advance(2 * time.Second)
	operSet(t, k, true)
	began, answer := make(chan struct{}), make(chan struct{})
	k.set(func() {
		k.hook = func(i int) {
			if i == 7 {
				close(began)
				<-answer
			}
		}
	})
	reads := k.readsOf(7)
	k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
	<-began
	k.set(func() { k.hook = nil })
	clk.advance(time.Second) // the hold ends while the kernel has not answered
	close(answer)
	k.processed(t)
	if !r.OperEligible(operEth0) {
		t.Fatalf("not eligible after a read answered at the end of the hold: %+v", operStatus(t, r))
	}
	if got := k.readsOf(7); got != reads+1 {
		t.Fatalf("%d reads of the port, want the one that was under way", got-reads)
	}
}

// A read that fails says nothing of the link, and changes no decision either
// way. It does end an up hold: the link has to be seen up for all of it.
func TestOperFailedReadRetains(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	r := operMonitor(t, k, "afpacket", 7, nil)
	rings := operRings(t, r)
	rev := r.OperRevision()
	fail := func(failing bool) {
		k.set(func() {
			if failing {
				k.err[7] = syscall.EMFILE
			} else {
				delete(k.err, 7)
			}
		})
	}
	read := func() {
		k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
		k.processed(t)
	}

	fail(true)
	read()
	if s := operStatus(t, r); !s.Eligible || s.Reason != OperReasonUnreadable || s.Observed != OperUnknown || s.ReadErrors != 1 || !s.TxReady {
		t.Fatalf("up, then unreadable: %+v, want eligible still", s)
	}
	if st, _, _ := linkOf(r, "eth0"); st != "unknown" {
		t.Fatalf("the link reads %q while it cannot be read", st)
	}
	if !r.OperEligible(operEth0) || r.OperRevision() != rev || rings.Load() != 0 {
		t.Fatalf("up, then unreadable: eligible %v, revision %d (was %d), %d rings", r.OperEligible(operEth0), r.OperRevision(), rev, rings.Load())
	}

	fail(false)
	clk.advance(2 * time.Second)
	operSet(t, k, false)
	fail(true)
	clk.advance(2 * time.Second)
	read()
	if s := operStatus(t, r); s.Eligible || r.OperEligible(operEth0) || r.OperRevision() != rev+1 {
		t.Fatalf("down, then unreadable: %+v, revision %d (was %d), want not eligible still", s, r.OperRevision(), rev)
	}

	// Up again, and the read at the end of the hold fails.
	fail(false)
	operSet(t, k, true)
	if s := operStatus(t, r); s.Reason != OperReasonHoldUp {
		t.Fatalf("back up: %+v", s)
	}
	fail(true)
	errs := operStatus(t, r).ReadErrors
	clk.advance(time.Second)
	eventually(t, "the link is read at the end of the hold", func() bool { return operStatus(t, r).ReadErrors == errs+1 })
	k.processed(t)
	if s := operStatus(t, r); s.Eligible || s.Reason != OperReasonUnreadable || !s.HoldUntil.IsZero() {
		t.Fatalf("the read at the end of the hold failed: %+v, want not eligible and no hold", s)
	}
	// The hold starts over at the next read up.
	fail(false)
	read()
	clk.advance(999 * time.Millisecond)
	read()
	if r.OperEligible(operEth0) {
		t.Fatal("eligible before the second hold ended")
	}
	clk.advance(time.Millisecond)
	eventually(t, "eligible at the end of the second hold", func() bool { return r.OperEligible(operEth0) })
	k.processed(t)
	// The two changes of the decision, and two of what the reason says of
	// the link with the decision unchanged: in its up hold, then unreadable
	// (which says nothing of it), then in its hold again.
	if r.OperRevision() != rev+4 || rings.Load() != 4 {
		t.Fatalf("revision %d (was %d), %d rings; want four changes", r.OperRevision(), rev, rings.Load())
	}
}

// A device that was deleted is out of routing, for good: by the kernel's
// announcement, or by a read that finds no device. What appears at its index
// later is not the port's.
func TestOperDeletedIsIneligible(t *testing.T) {
	for _, tc := range []struct {
		what   string
		delete func(k *fakeKernel)
	}{
		{"announced", func(k *fakeKernel) { k.notify(linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown)) }},
		{"a read finds none", func(k *fakeKernel) {
			k.set(func() { delete(k.dev, 7) })
			k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			k := operKernel(t, true)
			clk := newOperClock(t)
			r := operMonitor(t, k, "afpacket", 7, nil)
			rings := operRings(t, r)
			rev := r.OperRevision()
			tc.delete(k)
			k.processed(t)
			if s := operStatus(t, r); s.Eligible || s.TxReady || s.Reason != OperReasonGone {
				t.Fatalf("deleted: %+v", s)
			}
			if r.OperEligible(operEth0) || r.OperEligible(operUnit) || r.OperRevision() != rev+1 || rings.Load() != 1 {
				t.Fatalf("deleted: eligible %v, unit %v, revision %d (was %d), %d rings", r.OperEligible(operEth0), r.OperEligible(operUnit), r.OperRevision(), rev, rings.Load())
			}
			reads := k.readsOf(7)
			clk.advance(5 * time.Second)
			operSet(t, k, true) // a device at that index, up
			clk.advance(5 * time.Second)
			k.processed(t)
			if r.OperEligible(operEth0) || r.OperRevision() != rev+1 || k.readsOf(7) != reads {
				t.Fatalf("a device at the index of the deleted one: eligible %v, revision %d (was %d), %d reads of it", r.OperEligible(operEth0), r.OperRevision(), rev+1, k.readsOf(7)-reads)
			}
		})
	}
}

// A deadline that is the time's alone is served by the monitor with a tick,
// once: a decision with no read for operStaleAfter is marked stale then, with
// no read made for it and nothing told to routing, and the monitor has nothing
// left to wait for. A deadline that is not served stays due, and a monitor
// that waits on one that is due goes round without end.
func TestOperStatusDeadlineIsServedOnce(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	var rounds atomic.Int64 // the waits the monitor began: one for every round it makes with something due
	wait := operAt
	operAt = func(at time.Time) <-chan time.Time {
		rounds.Add(1)
		return wait(at)
	}
	r := operMonitor(t, k, "afpacket", 7, nil)
	rings := operRings(t, r)
	k.processed(t)
	rev, reads, before := r.OperRevision(), k.readsOf(7), rounds.Load()
	if at, kind := func() (time.Time, operDue) {
		r.linkMu.Lock()
		defer r.linkMu.Unlock()
		return r.operMachines["eth0"].nextDeadline()
	}(); kind != operDueStatus || !at.Equal(clk.Now().Add(operStaleAfter)) {
		t.Fatalf("the port's next deadline is %v (kind %d), want the status deadline %v from now", at, kind, operStaleAfter)
	}
	clk.advance(operStaleAfter)
	for deadline := time.Now().Add(3 * time.Second); !operStatus(t, r).Stale; time.Sleep(time.Millisecond) {
		if n := rounds.Load() - before; n > 50 || time.Now().After(deadline) {
			t.Fatalf("the status deadline was not served: not stale after %d rounds of the monitor", n)
		}
	}
	time.Sleep(20 * time.Millisecond) // a monitor that goes round makes thousands in this
	// One wait may have begun after the count was taken (the monitor going
	// back to wait after the marker's read), and none after the tick.
	if n := rounds.Load() - before; n > 2 {
		t.Fatalf("the monitor went round %d times after a deadline it had served", n)
	}
	if s := operStatus(t, r); !s.Eligible || s.Reason != OperReasonStale || k.readsOf(7) != reads || r.OperRevision() != rev || rings.Load() != 0 {
		t.Fatalf("stale: %+v, %d reads, revision %d (was %d), %d rings; want the decision kept, no read and routing told nothing",
			s, k.readsOf(7)-reads, r.OperRevision(), rev, rings.Load())
	}
	r.linkMu.Lock()
	_, kind := r.operMachines["eth0"].nextDeadline()
	r.linkMu.Unlock()
	if kind != operDueNone {
		t.Fatalf("after the tick the port still has a deadline (kind %d)", kind)
	}
}

// The hook is rung for a change whichever of the monitor's reads found it:
// not only the read a notification asked for, but the periodic one, the one
// made again after a read failed, the one made when the subscription is lost,
// and the one that follows a new subscription. None of these has a
// notification behind it, and nothing else would ring.
func TestOperChangeFoundByAnyReadRings(t *testing.T) {
	// answered does what makes the monitor read the port, and returns once a
	// read begun after it was answered.
	answered := func(t *testing.T, k *fakeKernel, do func()) {
		t.Helper()
		n := k.readsOf(7)
		do()
		eventually(t, "the port is read", func() bool { return k.toldOf(7) > n })
	}
	down := func(k *fakeKernel) { k.dev[7] = rawLink("eth0", false) }
	for _, tc := range []struct {
		what  string
		setup func()                            // before the monitor starts
		lose  func(t *testing.T, k *fakeKernel) // the link goes down, with no notification of it
	}{
		{"the periodic read", func() { linkReconcileEvery = 10 * time.Millisecond }, func(t *testing.T, k *fakeKernel) {
			k.set(func() { down(k) })
		}},
		{"the read made again after one failed", func() { linkRetryMin = 5 * time.Millisecond }, func(t *testing.T, k *fakeKernel) {
			k.set(func() { k.err[7] = syscall.EMFILE })
			// The read that fails: the ones after it are the monitor's own.
			answered(t, k, func() { k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp)) })
			k.set(func() {
				delete(k.err, 7)
				down(k)
			})
		}},
		{"the read made when the subscription is lost", func() {}, func(t *testing.T, k *fakeKernel) {
			k.set(func() {
				down(k)
				k.subErr = syscall.ENOBUFS // and no new one
			})
			k.lose()
		}},
		{"the read after subscribing again", func() { linkResubscribeEvery = 5 * time.Millisecond }, func(t *testing.T, k *fakeKernel) {
			k.set(func() { k.subErr = syscall.ENOBUFS })
			answered(t, k, k.lose) // the read at the loss: the link is still up
			k.set(func() {
				if k.reads[7] != k.told[7] {
					t.Errorf("a read of the port is under way as it changes: %d begun, %d answered", k.reads[7], k.told[7])
				}
				down(k)
				k.subErr = nil
			})
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
			tc.setup() // the fake kernel's cleanup puts the times back
			r := fakeMonitor(t, k)
			rings := operRings(t, r)
			rev := r.OperRevision()
			if !r.OperEligible(operEth0) || rev == 0 {
				t.Fatalf("at start: eligible %v, revision %d", r.OperEligible(operEth0), rev)
			}
			tc.lose(t, k)
			eventually(t, "not eligible, by a read no notification asked for", func() bool { return !r.OperEligible(operEth0) })
			eventually(t, "the hook is rung for it", func() bool { return rings.Load() == 1 })
			if got := r.OperRevision(); got != rev+1 {
				t.Fatalf("revision %d (was %d), want one change", got, rev)
			}
		})
	}
}

// A deletion that was announced and not read when the monitor stops is
// recorded as it stops, with no read: the port is out of routing, and the
// hook is rung for that too, by the monitor on its way out.
func TestOperDeletionAtStopRings(t *testing.T) {
	k := operKernel(t, true)
	r := operMonitor(t, k, "afpacket", 7, nil)
	rings := operRings(t, r)
	rev := r.OperRevision()
	r.linkMu.Lock()
	stop := r.linkStop // closed when Stop is asked for
	r.linkMu.Unlock()
	held := make(chan struct{})
	once := sync.OnceFunc(func() { close(held) })
	k.set(func() {
		k.hook = func(i int) {
			if i == linkMark {
				once()
				<-stop
			}
		}
	})
	k.notify(linkUpdate(unix.RTM_NEWLINK, linkMark, netlink.OperUp))
	<-held // the monitor is in the marker's read: what comes now stays queued
	reads := k.readsOf(7)
	k.notify(linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown))
	r.stopLinkMonitor()
	if s := operStatus(t, r); r.OperEligible(operEth0) || s.Reason != OperReasonGone || r.OperRevision() != rev+1 || k.readsOf(7) != reads {
		t.Fatalf("stopped with a deletion queued: eligible %v, %+v, revision %d (was %d), %d reads; want the port gone with no read",
			r.OperEligible(operEth0), s, r.OperRevision(), rev, k.readsOf(7)-reads)
	}
	if rings.Load() != 1 {
		t.Fatalf("%d rings for the deletion recorded as the monitor stopped, want 1", rings.Load())
	}
}

// The link as Link has it and the status as the machine has it are of the
// same read at any one time: every read is recorded in both under one hold of
// the lock. So a link that reads up is in routing or in its up hold, and is
// never shown down for a reason; that pair can only come of asking the two at
// different times, across a change.
func TestOperAndLinkAreOfTheSameRead(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	r := linkRunner()
	r.linkMu.Lock()
	r.operAttachLocked(t0)
	r.linkMu.Unlock()
	now := t0
	check := func(what, link string, observed OperState, eligible bool, reason OperReason) {
		t.Helper()
		st, _, _ := linkOf(r, "eth0")
		if s := operStatus(t, r); st != link || s.Observed != observed || s.Eligible != eligible || s.Reason != reason {
			t.Fatalf("%s: link %q, %+v; want link %q, observed %v, eligible %v, reason %v", what, st, s, link, observed, eligible, reason)
		}
	}
	read := func(after time.Duration, up bool) {
		now = now.Add(after)
		r.linkSeen(7, rawLink("eth0", up), now)
	}
	read(0, true)
	check("up", "up", OperUp, true, OperReasonNone)
	read(time.Second, false)
	check("down", "down", OperDown, false, OperReasonCarrier)
	// Back up, and through the up hold: hold-up at every read, never carrier.
	for i := range 10 {
		read(100*time.Millisecond, true)
		check(fmt.Sprintf("%d ms into the up hold", 100*i), "up", OperUp, false, OperReasonHoldUp)
	}
	read(100*time.Millisecond, true)
	check("after the up hold", "up", OperUp, true, OperReasonNone)
	read(time.Second, false)
	// The pair the API showed once: the link asked while it was up, the status
	// after it went down. Two calls can give it; PortStateOf, one call, never.
	read(time.Second, true)
	link, _, _ := linkOf(r, "eth0")
	read(time.Millisecond, false)
	if s := operStatus(t, r); link != "up" || s.Eligible || s.Reason != OperReasonCarrier || s.Observed != OperDown {
		t.Fatalf("link %q asked before the loss, status %+v after it", link, s)
	}
	if p := r.PortStateOf("eth0"); !p.LinkOK || !p.OperOK || p.Link.State != LinkStateDown || p.Oper.Reason != OperReasonCarrier {
		t.Fatalf("one moment: %+v", p)
	}

	// And while the link changes under it, read after read, from another
	// goroutine: every answer is one read's.
	done := make(chan struct{})
	go func() {
		defer close(done)
		up := false
		for i := range 20000 {
			up = !up
			r.linkSeen(7, rawLink("eth0", up), t0.Add(time.Hour+time.Duration(i)*time.Millisecond))
		}
	}()
	pairs := 0
	for {
		select {
		case <-done:
			if pairs < 100 {
				t.Fatalf("only %d answers while the link changed", pairs)
			}
			return
		default:
		}
		p := r.PortStateOf("eth0")
		pairs++
		if (p.Link.State == LinkStateUp) != (p.Oper.Observed == OperUp) || p.Link.State == LinkStateUp && p.Oper.Reason == OperReasonCarrier {
			t.Fatalf("answer %d: link %v and %+v: not of one read", pairs, p.Link.State, p.Oper)
		}
	}
}

// The machines are given their inputs in the order of their times: a read is
// timed before the monitor's lock is taken, and one that is recorded after
// another with a later time is given to the machine at that later time. A
// machine that went back in time would begin an up hold before the loss the
// hold is for.
func TestOperInputsAreInTimeOrder(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	r := linkRunner()
	r.linkMu.Lock()
	r.operAttachLocked(t0)
	r.linkMu.Unlock()
	r.linkSeen(7, rawLink("eth0", true), t0.Add(time.Second))
	r.linkSeen(7, rawLink("eth0", false), t0.Add(10*time.Second))
	r.linkSeen(7, rawLink("eth0", true), t0.Add(5*time.Second)) // timed before the loss was, recorded after it
	s := operStatus(t, r)
	if s.Eligible || s.Reason != OperReasonHoldUp || !s.ObservedAt.Equal(t0.Add(10*time.Second)) || !s.HoldUntil.Equal(t0.Add(11*time.Second)) || !s.Since.Equal(t0.Add(10*time.Second)) {
		t.Fatalf("%+v; want the read given at the time of the last input (+10 s), and the up hold from there", s)
	}
	r.linkUnreadable(7, t0.Add(6*time.Second), syscall.EMFILE)
	r.linkDeleted(7, t0.Add(7*time.Second))
	if s := operStatus(t, r); !s.ObservedAt.Equal(t0.Add(10*time.Second)) || s.Reason != OperReasonGone {
		t.Fatalf("after a failed read and a deletion timed earlier: %+v", s)
	}
}

// Every loss believed takes a stamp greater than any before, and the stamp
// stays when the port is back: a reader of the view after the recovery sees
// that it was lost. A VLAN unit has its port's, and a port that is not
// followed has none.
func TestOperLinksStampEveryLoss(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	r := linkRunner()
	r.linkMu.Lock()
	r.operAttachLocked(t0)
	r.linkMu.Unlock()
	unit := operUnit
	at := t0
	read := func(up bool, after time.Duration) OperLink {
		t.Helper()
		at = at.Add(after)
		r.linkSeen(7, rawLink("eth0", up), at)
		v := r.OperLinks()
		if u := v(unit); u != v(operEth0) {
			t.Fatalf("the unit %+v, its port %+v", u, v(operEth0))
		}
		return v(operEth0)
	}
	if l := read(true, time.Second); !l.Eligible || l.LossRev != 0 {
		t.Fatalf("up and never lost: %+v", l)
	}
	lost := read(false, time.Second)
	if lost.Eligible || lost.LossRev == 0 {
		t.Fatalf("lost: %+v, want a stamp", lost)
	}
	if l := read(false, time.Second); l != lost {
		t.Fatalf("still down: %+v, was %+v", l, lost)
	}
	read(true, time.Second)
	back := read(true, defaultOperHold.up)
	if !back.Eligible || back.LossRev != lost.LossRev {
		t.Fatalf("back: %+v, want eligible with the stamp of the loss (%d)", back, lost.LossRev)
	}
	if again := read(false, time.Second); again.Eligible || again.LossRev <= lost.LossRev {
		t.Fatalf("a second loss: %+v, want a stamp greater than %d", again, lost.LossRev)
	}
	if l := r.OperLinks()(config.LogicalIf{Device: "other"}); !l.Eligible || l.LossRev != 0 {
		t.Fatalf("a port not followed: %+v", l)
	}
	if l := (&Runner{}).OperLinks()(operEth0); !l.Eligible || l.LossRev != 0 {
		t.Fatalf("a runner that follows nothing: %+v", l)
	}
}

// Routing may use whatever the monitor does not follow, and a name the runner
// has never heard of; a VLAN unit goes with its port either way.
func TestOperEligibleOfTheOthers(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    p0 { driver afpacket; address 192.0.2.1/24; vlan 100 { address 203.0.113.193/26; } }
    x0 { driver afxdp; address 198.51.100.1/24; }
    m0 { driver memif; memif { socket /run/m0.sock; id 0; } mac 02:00:00:00:00:01; address 203.0.113.1/26; }
    d0 { driver dpdk; address 203.0.113.65/26; }
    closed0 { driver afpacket; address 203.0.113.129/26; }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	newFakeKernel(t, map[int]linkRaw{11: rawLink("p0", false), 12: rawLink("x0", true), 14: rawLink("d0", false)})
	r := &Runner{}
	r.runLinkMonitor(linkWatchOf(cfg, map[string]uint16{"p0": 0, "x0": 1, "m0": 2, "d0": 3}, []int{11, 12, 0, 14}))
	t.Cleanup(r.stopLinkMonitor)
	snapshot := r.OperSnapshot()
	for lif, want := range map[config.LogicalIf]bool{
		{Device: "p0"}:                      false, // followed, and down
		{Device: "p0", VLAN: 100}:           false,
		{Device: "x0"}:                      true, // followed, and up
		{Device: "m0"}:                      true,
		{Device: "m0", VLAN: 5}:             true,
		{Device: "d0"}:                      true, // dpdk: its netdev is down, and is not what the port is
		{Device: "closed0"}:                 true, // configured, not opened
		{Device: "bond0"}:                   true,
		{Device: config.IRBDevice}:          true,
		{Device: "irb", VLAN: 10}:           true,
		{Device: "gre1"}:                    true,
		{Device: "lo0"}:                     true,
		{Device: "never-heard-of"}:          true,
		{Device: "never-heard-of", VLAN: 7}: true,
		{}:                                  true,
	} {
		if got := r.OperEligible(lif); got != want {
			t.Errorf("%+v: eligible %v, want %v", lif, got, want)
		}
		if got := snapshot(lif); got != want {
			t.Errorf("%+v: eligible %v in a snapshot, want %v", lif, got, want)
		}
	}
	for name, want := range map[string]bool{"p0": true, "x0": true, "m0": false, "d0": false, "closed0": false, "nothing": false} {
		if _, ok := r.OperStatusOf(name); ok != want {
			t.Errorf("OperStatusOf(%s): ok %v, want %v", name, ok, want)
		}
	}
	// A runner with no port to follow: everything, and no revision.
	none := &Runner{}
	none.runLinkMonitor(nil)
	if !none.OperEligible(config.LogicalIf{Device: "p0"}) || !none.OperSnapshot()(config.LogicalIf{Device: "p0"}) || none.OperRevision() != 0 {
		t.Fatalf("a runner that follows nothing: eligible %v, revision %d", none.OperEligible(config.LogicalIf{Device: "p0"}), none.OperRevision())
	}
}

// A snapshot is one moment: a link that changes between two questions asked
// of it changes neither answer, so a port and its VLAN unit agree, where two
// calls of OperEligible around the change do not. The change is in the next
// snapshot.
func TestOperSnapshotIsOneMoment(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	r := operMonitor(t, k, "afpacket", 7, nil)
	for _, to := range []bool{false, true} {
		snapshot := r.OperSnapshot()
		port, live := snapshot(operEth0), r.OperEligible(operEth0)
		if port == to || live == to {
			t.Fatalf("before the link goes %v: eligible %v in the snapshot, %v live", to, port, live)
		}
		// The link changes, and routing is told, between the question about the
		// port and the one about its VLAN unit.
		rev := r.OperRevision()
		operSet(t, k, to)
		clk.advance(defaultOperHold.up) // a recovery is believed after the up hold, by a read then
		eventually(t, "the change is published", func() bool { return r.OperEligible(operEth0) == to })
		k.processed(t)
		if r.OperRevision() != rev+1 {
			t.Fatalf("revision %d (was %d), want one change", r.OperRevision(), rev)
		}
		if unit := snapshot(operUnit); unit != port {
			t.Fatalf("the link went %v between two questions of one snapshot: port %v, unit %v", to, port, unit)
		}
		if again := snapshot(operEth0); again != port {
			t.Fatalf("a snapshot changed its answer for the port: %v, then %v", port, again)
		}
		if unit := r.OperEligible(operUnit); unit != to {
			t.Fatalf("OperEligible after the change: unit %v, want %v", unit, to)
		}
		if next := r.OperSnapshot(); next(operEth0) != to || next(operUnit) != to {
			t.Fatalf("the next snapshot: port %v, unit %v, want %v", next(operEth0), next(operUnit), to)
		}
	}
}

// What routing may use is decided from a read of every port before the
// monitor's start returns, with a revision for it: the runner's caller does
// not have to wait for the monitor's goroutine.
func TestOperDecidedWhenStartReturns(t *testing.T) {
	k := operKernel(t, false)
	var reads atomic.Int32
	release := make(chan struct{})
	k.hook = func(i int) {
		if i == 7 && reads.Add(1) > 1 {
			<-release // the monitor's own reads wait: only the one at start is answered
		}
	}
	r := &Runner{}
	t.Cleanup(r.stopLinkMonitor)
	defer close(release)
	r.runLinkMonitor(map[int]*linkWatch{7: {name: "eth0", driver: "afpacket", index: 7, dev: "eth0"}})
	if r.OperEligible(operEth0) || r.OperRevision() == 0 {
		t.Fatalf("as start returns, over a link that is down: eligible %v, revision %d", r.OperEligible(operEth0), r.OperRevision())
	}
	if s := operStatus(t, r); s.Reason != OperReasonCarrier || s.Flaps != 0 {
		t.Fatalf("as start returns: %+v", s)
	}
}

// A port restart on the same device keeps the decision. An AF_XDP bind
// darkens the link: the port reads down when the next runner opens it, and
// routing is not told, because it is back within the grace. After that a loss
// is a loss. The grace is the next runner's, from when it has the port open:
// the runner that stops begins none.
func TestOperRestartKeepsTheDecision(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	a := operMonitor(t, k, "afxdp", 7, nil)
	carry := a.DHCPHandOver()
	if s := operStatus(t, a); !s.Eligible || s.TxReady || s.Reason != OperReasonNotOpen || !s.HoldUntil.IsZero() || !a.OperEligible(operEth0) {
		t.Fatalf("the runner that stopped: %+v, want the decision kept, nothing sent and no grace begun", s)
	}
	if ev := carriedOf(t, carry, 7); !ev.graceFrom.IsZero() || !ev.graceUntil.IsZero() {
		t.Fatalf("the runner that stopped handed over a grace: %+v", ev)
	}
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	clk.advance(100 * time.Millisecond)
	opened := clk.Now()
	b := operMonitor(t, k, "afxdp", 7, carry)
	rings := operRings(t, b)
	rev := b.OperRevision()
	s := operStatus(t, b)
	if !b.OperEligible(operEth0) || rev != 1 || !s.Eligible || s.Reason != OperReasonRestarting || !s.HoldUntil.Equal(opened.Add(operGraceAFXDP)) || s.Observed != OperDown {
		t.Fatalf("dark after the restart: eligible %v, revision %d, %+v; want eligible, restarting until the grace ends", b.OperEligible(operEth0), rev, s)
	}
	if was := operStatus(t, a).Attachment; s.Attachment == was {
		t.Fatalf("both runners are attachment %d", was)
	}
	if st, _, _ := linkOf(b, "eth0"); st != "down" {
		t.Fatalf("the link reads %q", st)
	}
	clk.advance(operGraceAFXDP / 2)
	operSet(t, k, true)
	if s := operStatus(t, b); !s.Eligible || s.Reason != OperReasonNone || !s.HoldUntil.IsZero() || s.Flaps != 0 {
		t.Fatalf("back within the grace: %+v", s)
	}
	if !b.OperEligible(operEth0) || b.OperRevision() != rev || rings.Load() != 0 {
		t.Fatalf("back within the grace: eligible %v, revision %d (was %d), %d rings; routing is to hear nothing", b.OperEligible(operEth0), b.OperRevision(), rev, rings.Load())
	}
	// The grace was the restart's, and that is over: still inside its
	// length, a loss is believed at once.
	clk.advance(operGraceAFXDP / 4)
	operSet(t, k, false)
	if b.OperEligible(operEth0) || b.OperRevision() != rev+1 || rings.Load() != 1 {
		t.Fatalf("a loss after the recovery: eligible %v, revision %d (was %d), %d rings", b.OperEligible(operEth0), b.OperRevision(), rev, rings.Load())
	}
}

// A link that is still dark when the grace ends is a loss, by the read the
// monitor makes then. While that read fails it is asked for again, at the
// machine's pace and no faster, and the decision waits for it.
func TestOperRestartGraceEnds(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	a := operMonitor(t, k, "afxdp", 7, nil)
	carry := a.DHCPHandOver()
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	clk.advance(100 * time.Millisecond)
	b := operMonitor(t, k, "afxdp", 7, carry)
	rings := operRings(t, b)
	rev := b.OperRevision()
	reads := k.readsOf(7)
	clk.advance(operGraceAFXDP - time.Millisecond) // 1 ms before the grace ends: it began as the second runner started
	k.processed(t)
	if !b.OperEligible(operEth0) || k.readsOf(7) != reads {
		t.Fatalf("1 ms before the grace ends: eligible %v, %d reads", b.OperEligible(operEth0), k.readsOf(7)-reads)
	}
	// The grace ends, and the kernel cannot be read.
	k.set(func() { k.err[7] = syscall.EMFILE })
	clk.advance(time.Millisecond)
	eventually(t, "the link is read when the grace ends", func() bool { return k.toldOf(7) == reads+1 })
	k.processed(t)
	k.processed(t)
	if s := operStatus(t, b); !s.Eligible || k.readsOf(7) != reads+1 {
		t.Fatalf("the read at the end of the grace failed: %+v, %d reads; want eligible still, and one read", s, k.readsOf(7)-reads)
	}
	clk.advance(operRereadAfter - time.Millisecond)
	k.processed(t)
	if k.readsOf(7) != reads+1 {
		t.Fatalf("%d reads before the next one is due", k.readsOf(7)-reads)
	}
	clk.advance(time.Millisecond)
	eventually(t, "the link is read again", func() bool { return k.toldOf(7) == reads+2 })
	k.processed(t)
	if !b.OperEligible(operEth0) || b.OperRevision() != rev {
		t.Fatalf("two reads failed: eligible %v, revision %d (was %d)", b.OperEligible(operEth0), b.OperRevision(), rev)
	}
	// It can be read, and is down.
	k.set(func() { delete(k.err, 7) })
	clk.advance(operRereadAfter)
	eventually(t, "not eligible once a read says down after the grace", func() bool { return !b.OperEligible(operEth0) })
	k.processed(t)
	if k.readsOf(7) != reads+3 || b.OperRevision() != rev+1 || rings.Load() != 1 {
		t.Fatalf("%d reads, revision %d (was %d), %d rings; want three reads and one change", k.readsOf(7)-reads, b.OperRevision(), rev, rings.Load())
	}
	if s := operStatus(t, b); s.Reason != OperReasonCarrier {
		t.Fatalf("after the grace: %+v", s)
	}
}

// AF_PACKET opens a port without touching its link: there is no grace, and a
// link that reads down after the restart is down as the runner starts.
func TestOperRestartWithoutGrace(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	a := operMonitor(t, k, "afpacket", 7, nil)
	carry := a.DHCPHandOver()
	if s := operStatus(t, a); !s.Eligible || s.Reason != OperReasonNotOpen || !s.HoldUntil.IsZero() {
		t.Fatalf("the runner that stopped: %+v", s)
	}
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	clk.advance(100 * time.Millisecond)
	b := operMonitor(t, k, "afpacket", 7, carry)
	if s := operStatus(t, b); b.OperEligible(operEth0) || s.Reason != OperReasonCarrier || s.Flaps != 1 {
		t.Fatalf("down after an afpacket restart: eligible %v, %+v", b.OperEligible(operEth0), s)
	}
}

// A decision is the device's. It crosses a restart to the same device, and a
// read that fails there leaves it standing; it does not follow the port's
// name to another device, nor to one that took the index of a deleted one:
// those start cold, and routing may use them until a read says otherwise.
func TestOperRestartOnAnotherDevice(t *testing.T) {
	for _, tc := range []struct {
		what     string
		deleted  bool // the first runner's device was deleted before it stopped
		index    int  // the device the second runner opens
		eligible bool
		reason   OperReason
	}{
		{"the same device", false, 7, false, OperReasonCarrier}, // what was read of it last, by the first runner
		{"another device", false, 8, true, OperReasonUnverified},
		{"the index of a deleted device", true, 7, true, OperReasonUnverified},
	} {
		t.Run(tc.what, func(t *testing.T) {
			k := operKernel(t, false)
			clk := newOperClock(t)
			a := operMonitor(t, k, "afpacket", 7, nil)
			if tc.deleted {
				k.notify(linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown))
				k.processed(t)
			}
			if a.OperEligible(operEth0) {
				t.Fatal("the first runner: eligible over a link that is down")
			}
			carry := a.DHCPHandOver()
			// Whatever the second runner opened cannot be read yet: what it
			// says is what it was handed, or nothing.
			k.set(func() { k.dev[8], k.err[7], k.err[8] = rawLink("eth0", true), syscall.EMFILE, syscall.EMFILE })
			clk.advance(time.Second)
			b := operMonitor(t, k, "afpacket", tc.index, carry)
			if s := operStatus(t, b); b.OperEligible(operEth0) != tc.eligible || s.Eligible != tc.eligible || s.Reason != tc.reason {
				t.Fatalf("eligible %v, %+v; want eligible %v, %v", b.OperEligible(operEth0), s, tc.eligible, tc.reason)
			}
		})
	}
}

// A port that was down going into a restart is out of routing when the next
// runner starts, and stays out until that runner has seen the link up for
// the up hold: the restart is not a way around it.
func TestOperRestartCarriesDown(t *testing.T) {
	k := operKernel(t, false)
	clk := newOperClock(t)
	a := operMonitor(t, k, "afpacket", 7, nil)
	since := operStatus(t, a).Since
	carry := a.DHCPHandOver()
	k.set(func() { k.dev[7] = rawLink("eth0", true) })
	clk.advance(10 * time.Second)
	b := operMonitor(t, k, "afpacket", 7, carry)
	rings := operRings(t, b)
	rev := b.OperRevision()
	up := clk.Now()
	if s := operStatus(t, b); b.OperEligible(operEth0) || rev != 1 || s.Reason != OperReasonHoldUp || !s.HoldUntil.Equal(up.Add(time.Second)) || !s.Since.Equal(since) {
		t.Fatalf("up after the restart: eligible %v, revision %d, %+v; want not eligible since %v, hold-up", b.OperEligible(operEth0), rev, s, since)
	}
	clk.advance(999 * time.Millisecond)
	operSet(t, k, true)
	if b.OperEligible(operEth0) {
		t.Fatal("eligible before the hold ended")
	}
	clk.advance(time.Millisecond)
	eventually(t, "eligible at the end of the hold", func() bool { return b.OperEligible(operEth0) })
	k.processed(t)
	if b.OperRevision() != rev+1 || rings.Load() != 1 {
		t.Fatalf("revision %d (was %d), %d rings", b.OperRevision(), rev, rings.Load())
	}
}

// What a runner hands over is not changed by the runner that takes it. A
// restart whose new runner fails to start restores the old configuration from
// the same carry, and that runner resumes from what the first one knew: the
// decision, and a grace that was running with the beginning and the deadline
// its restart gave it, not ones of its own.
func TestOperRestoreHasTheOriginalEvidence(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	first := operMonitor(t, k, "afxdp", 7, nil)
	clk.advance(time.Second)
	// A restart: the runner that takes the port begins its grace, and is
	// itself restarted half a second into it.
	t0 := clk.Now()
	a := operMonitor(t, k, "afxdp", 7, first.DHCPHandOver())
	clk.advance(500 * time.Millisecond)
	carry := a.DHCPHandOver()
	want := carriedOf(t, carry, 7)
	if !want.eligible || !want.graceFrom.Equal(t0) || !want.graceUntil.Equal(t0.Add(operGraceAFXDP)) {
		t.Fatalf("handed over: %+v, want eligible and the grace of the restart at %v", want, t0)
	}
	// A runner takes the carry and lives on it: dark, a loss that waits, a
	// restart of its own.
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	clk.advance(500 * time.Millisecond)
	b := operMonitor(t, k, "afxdp", 7, carry)
	clk.advance(200 * time.Millisecond)
	operSet(t, k, false)
	if got := carriedOf(t, b.DHCPHandOver(), 7); got == want {
		t.Fatal("the second runner learned nothing: the test proves nothing")
	}
	if got := carriedOf(t, carry, 7); got != want {
		t.Fatalf("the carry was changed by the runner that took it:\n got %+v\nwant %+v", got, want)
	}
	// The machine a runner makes from it, before any read: the restart it is
	// told of is inside the grace that was running, and moves nothing but
	// the onset of its own bind.
	fresh := netdevRunner(map[int]*linkWatch{7: {name: "eth0", driver: "afxdp", index: 7, dev: "eth0"}})
	fresh.takeLinkCarry(carry.links, carry.linkOwed)
	fresh.takeOperCarry(carry.oper)
	fresh.linkMu.Lock()
	fresh.operAttachLocked(clk.Now())
	got := fresh.operMachines["eth0"].carry()
	fresh.linkMu.Unlock()
	resumed := want
	resumed.bindFrom = clk.Now()
	if got != resumed {
		t.Fatalf("resumed from\n     %+v\nwant %+v", got, resumed)
	}
	// And the runner restored from it, on a link that is still dark: 1.5 s
	// after the restart whose grace it is, so in its onset.
	clk.advance(300 * time.Millisecond)
	c := operMonitor(t, k, "afxdp", 7, carry)
	s := operStatus(t, c)
	if !c.OperEligible(operEth0) || s.Reason != OperReasonRestarting || !s.HoldUntil.Equal(t0.Add(operGraceAFXDP)) {
		t.Fatalf("restored: eligible %v, %+v; want eligible, restarting until the first restart's grace ends", c.OperEligible(operEth0), s)
	}
	if ab, bb := operStatus(t, a).Attachment, operStatus(t, b).Attachment; s.Attachment == ab || s.Attachment == bb || ab == bb {
		t.Fatalf("attachments %d, %d, %d: want one each", ab, bb, s.Attachment)
	}
	clk.advance(t0.Add(operGraceAFXDP).Sub(clk.Now()))
	eventually(t, "not eligible when that grace ends", func() bool { return !c.OperEligible(operEth0) })
}

// The grace of a port restart is the longer of the graces of the driver that
// had the port and of the one that opens it next: the bind of the one darkens
// the link, and so may the close of the other. A port that goes from AF_PACKET
// to AF_XDP has AF_XDP's, though the runner that stopped had none to give; one
// that goes the other way has it too. Only AF_PACKET to AF_PACKET has none.
func TestOperRestartGraceIsTheLongerOfBoth(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		grace    bool
	}{
		{"afpacket", "afxdp", true},
		{"afxdp", "afxdp", true},
		{"afxdp", "afpacket", true},
		{"afpacket", "afpacket", false},
	} {
		t.Run(tc.from+" to "+tc.to, func(t *testing.T) {
			k := operKernel(t, true)
			clk := newOperClock(t)
			a := operMonitor(t, k, tc.from, 7, nil)
			carry := a.DHCPHandOver()
			k.set(func() { k.dev[7] = rawLink("eth0", false) }) // dark as the port is opened again
			clk.advance(700 * time.Millisecond)
			opened := clk.Now()
			b := operMonitor(t, k, tc.to, 7, carry)
			s := operStatus(t, b)
			if s.TxReady || s.Observed != OperDown {
				t.Fatalf("dark after the restart: %+v", s)
			}
			if !tc.grace {
				if b.OperEligible(operEth0) || s.Reason != OperReasonCarrier || s.Flaps != 1 {
					t.Fatalf("a driver that opens without touching the link: eligible %v, %+v; want the loss believed", b.OperEligible(operEth0), s)
				}
				return
			}
			if !b.OperEligible(operEth0) || s.Reason != OperReasonRestarting || !s.HoldUntil.Equal(opened.Add(operGraceAFXDP)) {
				t.Fatalf("eligible %v, %+v; want eligible, restarting until %v after the port was opened", b.OperEligible(operEth0), s, operGraceAFXDP)
			}
			// Back inside the grace: routing heard nothing.
			rev := b.OperRevision()
			clk.advance(operGraceAFXDP - time.Millisecond)
			operSet(t, k, true)
			if s := operStatus(t, b); !b.OperEligible(operEth0) || b.OperRevision() != rev || s.Flaps != 0 || !s.HoldUntil.IsZero() {
				t.Fatalf("back inside the grace: eligible %v, revision %d (was %d), %+v", b.OperEligible(operEth0), b.OperRevision(), rev, s)
			}
		})
	}
}

// The runner before hands over how it opened the port (operOpening), not a
// length, and the runner that takes it over works the grace out by its own
// policy: the longer of what that opening's close and its own bind are given
// now. A port that was AF_XDP on a NIC and is AF_PACKET now gets the AF_XDP
// grace and no more; one that was AF_XDP on a veth gets none; a carry from
// an LACP bond's member list is the bond's, whatever its members are.
func TestOperCarriedGraceIsTheCurrentPolicy(t *testing.T) {
	for _, tc := range []struct {
		what   string
		opened operOpening
		want   time.Duration
	}{
		{"afxdp on a NIC", operOpening{src: linkSrcNetdev, driver: "afxdp", kdrv: "ixgbe"}, operGraceAFXDP},
		{"afxdp on a veth", operOpening{src: linkSrcNetdev, driver: "afxdp", kdrv: "veth"}, 0},
		{"afpacket", operOpening{src: linkSrcNetdev, driver: "afpacket"}, 0},
		{"an LACP bond", operOpening{src: linkSrcBond, driver: "bond", lacp: true,
			members: []operOpening{{src: linkSrcNetdev, driver: "afpacket"}}}, operGraceLACP},
		{"a static bond over afxdp on a NIC", operOpening{src: linkSrcBond, driver: "bond",
			members: []operOpening{{src: linkSrcNetdev, driver: "afpacket"}, {src: linkSrcNetdev, driver: "afxdp", kdrv: "ice"}}}, operGraceAFXDP},
	} {
		t.Run(tc.what, func(t *testing.T) {
			k := operKernel(t, true)
			clk := newOperClock(t)
			a := operMonitor(t, k, "afpacket", 7, nil)
			carry := a.DHCPHandOver()
			c := carry.oper["eth0"]
			c.Opened = tc.opened
			carry.oper["eth0"] = c
			clk.advance(100 * time.Millisecond)
			opened := clk.Now()
			r := netdevRunner(map[int]*linkWatch{7: {name: "eth0", driver: "afpacket", index: 7, dev: "eth0"}})
			r.takeOperCarry(carry.oper)
			r.linkMu.Lock()
			r.operAttachLocked(opened)
			ev := r.operMachines["eth0"].carry()
			r.linkMu.Unlock()
			if tc.want == 0 {
				if !ev.graceUntil.IsZero() {
					t.Fatalf("a grace until %v, want none", ev.graceUntil)
				}
				return
			}
			if !ev.graceFrom.Equal(opened) || !ev.graceUntil.Equal(opened.Add(tc.want)) {
				t.Fatalf("grace %v to %v, want %v from %v", ev.graceFrom, ev.graceUntil, tc.want, opened)
			}
		})
	}
}

// A NIC's bind may darken the link after a first read that still said up: a
// link read up when the port was opened again that goes dark inside the
// grace may be the bind's doing, and waits to the end of the grace. At its
// end the loss is believed at once. (The AF_XDP grace is no longer than the
// bind's onset, operBindOnset, so a loss inside it is always in the onset;
// the onset's own end is the machine's, TestOperMachineRules.)
func TestOperRestartGraceIsForTheBind(t *testing.T) {
	for _, tc := range []struct {
		what    string
		after   time.Duration
		covered bool
	}{
		{"1.5 s after the port was opened", 1500 * time.Millisecond, true},
		{"just before the grace ends", operGraceAFXDP - time.Millisecond, true},
		{"as the grace ends", operGraceAFXDP, false},
	} {
		t.Run(tc.what, func(t *testing.T) {
			k := operKernel(t, true)
			clk := newOperClock(t)
			a := operMonitor(t, k, "afxdp", 7, nil)
			carry := a.DHCPHandOver()
			clk.advance(200 * time.Millisecond)
			opened := clk.Now()
			b := operMonitor(t, k, "afxdp", 7, carry)
			rings := operRings(t, b)
			if s := operStatus(t, b); !s.Eligible || s.Observed != OperUp || !s.HoldUntil.Equal(opened.Add(operGraceAFXDP)) {
				t.Fatalf("up after the restart: %+v, want the grace running", s)
			}
			clk.advance(tc.after)
			operSet(t, k, false)
			s := operStatus(t, b)
			if !tc.covered {
				if b.OperEligible(operEth0) || s.Reason != OperReasonCarrier || rings.Load() != 1 {
					t.Fatalf("a carrier lost %v into the grace: eligible %v, %d rings, %+v; want it believed at once", tc.after, b.OperEligible(operEth0), rings.Load(), s)
				}
				return
			}
			if !b.OperEligible(operEth0) || s.Reason != OperReasonRestarting || !s.HoldUntil.Equal(opened.Add(operGraceAFXDP)) {
				t.Fatalf("dark %v after the port was opened: eligible %v, %+v; want it covered to the end of the grace", tc.after, b.OperEligible(operEth0), s)
			}
			clk.advance(opened.Add(operGraceAFXDP).Sub(clk.Now()))
			eventually(t, "out at the read the monitor makes when the grace ends", func() bool { return !b.OperEligible(operEth0) })
			k.processed(t) // the ring comes after the answer is published
			if rings.Load() != 1 {
				t.Fatalf("%d rings, want 1", rings.Load())
			}
		})
	}
}

// A second restart inside the grace binds again, and that bind darkens the
// link as the first one's did: a loss in it is the restart's doing, and is
// held to the end of the first restart's grace, not to one of its own. (A
// loss past the first restart's onset but in the second's needs a grace
// longer than the onset, which AF_XDP's is not: the machine's,
// TestOperMachineRules.)
func TestOperSecondBindInTheGraceHasItsOnset(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	a := operMonitor(t, k, "afxdp", 7, nil)
	first := clk.Now()
	b := operMonitor(t, k, "afxdp", 7, a.DHCPHandOver())
	clk.advance(operGraceAFXDP * 3 / 4)
	carry := b.DHCPHandOver()
	// The second bind darkens the link as it binds.
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	c := operMonitor(t, k, "afxdp", 7, carry)
	s := operStatus(t, c)
	if !c.OperEligible(operEth0) || s.Reason != OperReasonRestarting || !s.HoldUntil.Equal(first.Add(operGraceAFXDP)) {
		t.Fatalf("dark in the second bind's onset: eligible %v, %+v; want eligible, restarting until the first restart's grace ends", c.OperEligible(operEth0), s)
	}
	clk.advance(first.Add(operGraceAFXDP).Sub(clk.Now()))
	eventually(t, "out at the read the monitor makes when the grace ends", func() bool { return !c.OperEligible(operEth0) })
}

// What a runner knew of a device crosses to the next runner on that device
// whether or not it ever read it: a runner whose every read failed hands on
// what it had (the decision it was handed or began with, and how old the
// news is), and the next one goes on from it, with the restart's grace. That
// is the evidence's own identity, the port and the device it was open on, and
// it ends where the device does: on another device, at the index of a
// deleted one, and after a runner in between that had the port elsewhere.
func TestOperRestartCarriesWhatWasNeverRead(t *testing.T) {
	unreadable := func(k *fakeKernel, index int, failing bool) {
		k.set(func() {
			if failing {
				k.err[index] = syscall.EMFILE
			} else {
				delete(k.err, index)
			}
		})
	}
	// first is a runner that has eth0 open on the device at ifindex 7 and has
	// never read it; opened is when it started.
	first := func(t *testing.T) (k *fakeKernel, clk *operClock, a *Runner, opened time.Time) {
		k = operKernel(t, true)
		clk = newOperClock(t)
		unreadable(k, 7, true)
		opened = clk.Now()
		a = operMonitor(t, k, "afxdp", 7, nil)
		if s := operStatus(t, a); !s.LastGoodAt.IsZero() || s.ReadErrors == 0 || !s.Eligible {
			t.Fatalf("the first runner read its device: %+v", s)
		}
		if o, _ := a.linkObservationOf("eth0"); o.Read {
			t.Fatalf("the first runner has a reading of its device: %+v", o)
		}
		return k, clk, a, opened
	}

	t.Run("the same device goes on", func(t *testing.T) {
		k, clk, a, opened := first(t)
		clk.advance(10 * time.Second)
		carry := a.DHCPHandOver()
		if _, has := carry.links["eth0"]; has {
			t.Fatalf("a link reading was handed over of a device never read: %+v", carry.links)
		}
		if ev := carriedOf(t, carry, 7); !ev.freshUntil.Equal(opened.Add(operStaleAfter)) {
			t.Fatalf("handed over: %+v", ev)
		}
		// The AF_XDP bind's dark, and it can be read now.
		unreadable(k, 7, false)
		k.set(func() { k.dev[7] = rawLink("eth0", false) })
		clk.advance(time.Second)
		restarted := clk.Now()
		b := operMonitor(t, k, "afxdp", 7, carry)
		s := operStatus(t, b)
		if !b.OperEligible(operEth0) || s.TxReady || s.Reason != OperReasonRestarting || !s.HoldUntil.Equal(restarted.Add(operGraceAFXDP)) {
			t.Fatalf("eligible %v, %+v; want the bind's dark covered by the grace: the machine went on from the one before", b.OperEligible(operEth0), s)
		}
	})
	t.Run("the news is as old as the device's first opening", func(t *testing.T) {
		k, clk, a, _ := first(t)
		clk.advance(10 * time.Second)
		carry := a.DHCPHandOver()
		clk.advance(time.Second)
		b := operMonitor(t, k, "afpacket", 7, carry) // still not readable; in the grace the AF_XDP runner's close leaves
		if s := operStatus(t, b); s.Stale || !s.Eligible || s.Reason != OperReasonRestarting {
			t.Fatalf("11 s after the device was first opened: %+v", s)
		}
		clk.advance(4 * time.Second)
		eventually(t, "stale 15 s after the device was first opened, not after this runner started", func() bool { return operStatus(t, b).Stale })
	})
	for _, tc := range []struct {
		what  string
		other func(t *testing.T, k *fakeKernel, clk *operClock, a *Runner) (carry *DHCPCarry, index int)
	}{
		{"another device starts cold", func(t *testing.T, k *fakeKernel, clk *operClock, a *Runner) (*DHCPCarry, int) {
			return a.DHCPHandOver(), 8
		}},
		{"the index of a deleted device starts cold", func(t *testing.T, k *fakeKernel, clk *operClock, a *Runner) (*DHCPCarry, int) {
			k.notify(linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown))
			k.processed(t)
			if s := operStatus(t, a); s.Reason != OperReasonGone {
				t.Fatalf("deleted: %+v", s)
			}
			carry := a.DHCPHandOver()
			if c := carry.oper["eth0"]; !c.Gone || c.sameDevice(linkNetdev(7)) {
				t.Fatalf("a deleted device was handed over as one to go on from: %+v", carry.oper)
			}
			return carry, 7
		}},
		{"the first device again, after a runner on another, starts cold", func(t *testing.T, k *fakeKernel, clk *operClock, a *Runner) (*DHCPCarry, int) {
			k.set(func() { k.dev[8] = rawLink("eth0", true) })
			unreadable(k, 8, true)
			between := operMonitor(t, k, "afxdp", 8, a.DHCPHandOver())
			clk.advance(time.Second)
			return between.DHCPHandOver(), 7
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			k, clk, a, _ := first(t)
			clk.advance(10 * time.Second)
			carry, index := tc.other(t, k, clk, a)
			// Dark, and readable: a machine that had gone on would take this
			// for the bind's dark and keep the port in routing.
			unreadable(k, 7, false)
			unreadable(k, 8, false)
			k.set(func() { k.dev[index] = rawLink("eth0", false) })
			clk.advance(time.Second)
			b := operMonitor(t, k, "afxdp", index, carry)
			if s := operStatus(t, b); b.OperEligible(operEth0) || s.Reason != OperReasonCarrier || s.Flaps != 0 || !s.HoldUntil.IsZero() {
				t.Fatalf("eligible %v, %+v; want a cold start: the first read decides, with no grace", b.OperEligible(operEth0), s)
			}
		})
	}
}

// Once the monitor has stopped no machine is told anything: what it knew then
// is what is handed over and what the stopped runner goes on answering, with
// the link changing, reads failing and readers asking all the while. Run
// under -race.
func TestOperNoInputAfterStop(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
	// A clock that moves at every look, so every input has a time of its own
	// and a hold or a grace ends within a few reads; a deadline is waited for
	// a millisecond, whenever it is.
	var looks atomic.Int64
	t0 := time.Unix(1_700_000_000, 0)
	now, at := linkNow, operAt
	t.Cleanup(func() { linkNow, operAt = now, at })
	linkNow = func() time.Time { return t0.Add(time.Duration(looks.Add(1)) * 500 * time.Millisecond) }
	operAt = func(time.Time) <-chan time.Time { return time.After(time.Millisecond) }
	linkReconcileEvery, linkRetryMin = time.Millisecond, time.Millisecond

	r := &Runner{}
	var rings atomic.Int64
	r.SetOperHook(func() {
		rings.Add(1)
		r.Link("eth0")
	})
	r.runLinkMonitor(map[int]*linkWatch{7: {name: "eth0", driver: "afxdp", index: 7, dev: "eth0"}})
	t.Cleanup(r.stopLinkMonitor)
	var (
		wg   sync.WaitGroup
		done = make(chan struct{})
	)
	busy := func(f func(i int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
					f(i)
				}
			}
		}()
	}
	busy(func(i int) {
		k.set(func() {
			k.dev[7] = rawLink("eth0", i%2 == 0)
			if i%5 == 0 {
				k.err[7] = syscall.EMFILE
			} else {
				delete(k.err, 7)
			}
		})
		time.Sleep(2 * time.Millisecond)
	})
	busy(func(int) {
		r.OperEligible(operEth0)
		r.OperRevision()
		r.OperStatusOf("eth0")
		r.Link("eth0")
	})
	// The first read, a loss, a recovery and a loss: a link that flaps this
	// fast is damped after that (operDampHold), and changes routing seldom.
	eventually(t, "the decision changed a few times", func() bool { return rings.Load() >= 4 })

	carry := r.DHCPHandOver()
	status, _ := r.OperStatusOf("eth0")
	rev, rung, eligible := r.OperRevision(), rings.Load(), r.OperEligible(operEth0)
	// What could still come: a read that was slow, a deletion, the scheduler,
	// a second hand-over.
	r.linkSeen(7, rawLink("eth0", !status.Eligible), linkNow())
	r.linkUnreadable(7, linkNow(), syscall.EMFILE)
	r.operService(nil)
	r.operRestarting()
	r.linkDeleted(7, linkNow())
	time.Sleep(20 * time.Millisecond)
	close(done)
	wg.Wait()
	if got, _ := r.OperStatusOf("eth0"); got != status {
		t.Fatalf("the machine was told something after the monitor stopped:\n got %+v\nwant %+v", got, status)
	}
	if r.OperRevision() != rev || rings.Load() != rung || r.OperEligible(operEth0) != eligible {
		t.Fatalf("after the stop: revision %d (was %d), %d rings (were %d), eligible %v (was %v)", r.OperRevision(), rev, rings.Load(), rung, r.OperEligible(operEth0), eligible)
	}
	if got, want := r.operHandOver()["eth0"].Evidence, carriedOf(t, carry, 7); got != want {
		t.Fatalf("what is handed over changed after the stop:\n got %+v\nwant %+v", got, want)
	}
}

// The carry through a real port restart, on a veth: a port that was out of
// routing when its runner stopped is out of routing when StartCarrying
// returns, though its link came up meanwhile, and comes back by the up hold.
// A Start that fails in between takes nothing from the carry: the runner
// started after it, as the restore of the previous configuration is, has the
// same decision.
func TestOperCarriedByStartCarrying(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (veth + AF_PACKET)")
	}
	tag := fmt.Sprintf("%x", os.Getpid()&0xffff)
	a, b := "toa"+tag, "tob"+tag
	for _, n := range []string{a, b} {
		if _, err := netlink.LinkByName(n); err == nil {
			t.Skipf("%s exists: not ours to touch", n)
		}
	}
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}); err != nil {
		t.Skipf("veth: %v", err)
	}
	link := func(n string) netlink.Link {
		t.Helper()
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	made := link(a).Attrs().Index
	t.Cleanup(func() {
		if l, err := netlink.LinkByName(a); err == nil && l.Attrs().Index == made {
			_ = netlink.LinkDel(l)
		}
	})
	if err := netlink.LinkSetUp(link(a)); err != nil { // the peer's end stays down: no carrier
		t.Fatal(err)
	}
	parse := func(extra string) *config.Config {
		t.Helper()
		cfg, err := config.Parse("oper.conf", fmt.Sprintf(`
system { hostname oper; }
interfaces { %s { driver afpacket; address 192.0.2.1/24; vlan 100 { address 198.51.100.1/24; } } %s }
routing { table main { } }
`, a, extra))
		if err != nil {
			t.Fatalf("config: %v", err)
		}
		if err := config.Validate(cfg); err != nil {
			t.Fatalf("validate: %v", err)
		}
		return cfg
	}
	cfg := parse("")
	port, unit := config.LogicalIf{Device: a}, config.LogicalIf{Device: a, VLAN: 100}

	r, err := Start(cfg, 64)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			r.Stop()
		}
	})
	if r.OperEligible(port) || r.OperEligible(unit) || r.OperRevision() == 0 {
		t.Fatalf("as Start returns over a link with no carrier: eligible %v, unit %v, revision %d", r.OperEligible(port), r.OperEligible(unit), r.OperRevision())
	}
	carry := r.DHCPHandOver()
	r.Stop()
	stopped = true
	if err := netlink.LinkSetUp(link(b)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the kernel has the link up", func() bool { return link(a).Attrs().OperState == netlink.OperUp })

	// The new configuration cannot start: a port on a netdev that is not there.
	if bad, err := StartCarrying(parse("toz"+tag+" { driver afpacket; address 203.0.113.1/24; }"), 64, carry); err == nil {
		bad.Stop()
		t.Fatal("a runner started over a netdev that does not exist")
	}
	back, err := StartCarrying(cfg, 64, carry)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	t.Cleanup(back.Stop)
	s, ok := back.OperStatusOf(a)
	if !ok || back.OperEligible(port) || back.OperEligible(unit) || s.Reason != OperReasonHoldUp || s.Observed != OperUp {
		t.Fatalf("as StartCarrying returns, the link up again: eligible %v, unit %v, %+v; want what was carried (not eligible), in its up hold", back.OperEligible(port), back.OperEligible(unit), s)
	}
	rev := back.OperRevision()
	eventually(t, "eligible after the up hold", func() bool { return back.OperEligible(port) })
	if s, _ := back.OperStatusOf(a); !back.OperEligible(unit) || back.OperRevision() != rev+1 || s.Since.Sub(s.LastGoodAt) > 0 || time.Since(s.Since) > 3*time.Second {
		t.Fatalf("recovered: unit %v, revision %d (was %d), %+v", back.OperEligible(unit), back.OperRevision(), rev, s)
	}
}

// An AF_XDP port's grace runs from its own bind (linkOpenAt), not from when
// the runner began to open its first port (linkStartAt): opening the ports
// before it, which took 1.5 s here, does not use up its 2 s. With no time of
// its own the grace is what is left from the runner's start, and the same
// dark is a loss half a second after the monitor starts.
func TestOperAFXDPGraceRunsFromItsOwnBind(t *testing.T) {
	for _, own := range []bool{true, false} {
		t.Run(map[bool]string{true: "its own bind", false: "the runner's start"}[own], func(t *testing.T) {
			k := operKernel(t, true)
			clk := newOperClock(t)
			a := operMonitor(t, k, "afxdp", 7, nil)
			carry := a.DHCPHandOver()
			k.set(func() { k.dev[7] = rawLink("eth0", false) }) // the bind's dark
			started := clk.Now()
			clk.advance(1500 * time.Millisecond) // the ports before it
			bound := clk.Now()
			clk.advance(100 * time.Millisecond) // its own bind
			linkRetryMin = time.Hour
			b := &Runner{linkStartAt: started}
			if own {
				b.linkOpenAt = map[string]time.Time{"eth0": bound}
			}
			b.takeLinkCarry(carry.links, carry.linkOwed)
			b.takeOperCarry(carry.oper)
			told, mark := k.toldOf(7), k.toldOf(linkMark)
			b.runLinkMonitor(map[int]*linkWatch{
				7:        {name: "eth0", driver: "afxdp", index: 7, dev: "eth0"},
				linkMark: {name: "mark0", driver: "afpacket", index: linkMark, dev: "mark0"},
			})
			t.Cleanup(b.stopLinkMonitor)
			eventually(t, "read at start and by the monitor", func() bool {
				return k.toldOf(7) >= told+2 && k.toldOf(linkMark) >= mark+2
			})
			from := started
			if own {
				from = bound
			}
			s := operStatus(t, b)
			if !b.OperEligible(operEth0) || s.Reason != OperReasonRestarting || !s.HoldUntil.Equal(from.Add(operGraceAFXDP)) {
				t.Fatalf("eligible %v, %+v; want restarting until %v after %v", b.OperEligible(operEth0), s, operGraceAFXDP, from)
			}
			clk.advance(started.Add(operGraceAFXDP).Sub(clk.Now()))
			if own {
				k.processed(t)
				if !b.OperEligible(operEth0) {
					t.Fatal("out when the runner's grace would have ended: the time spent opening the ports before it used up its own")
				}
				clk.advance(from.Add(operGraceAFXDP).Sub(clk.Now()))
			}
			eventually(t, "out at the end of the grace", func() bool { return !b.OperEligible(operEth0) })
		})
	}
}

// The AF_XDP openers record each port's own physical restart before anything
// is done to it (markLinkOpen), as the dpdk opener does: the one that opens
// a port per socket (openMulti) and the one that opens a port's queues
// (openMultiQueue). The names are not netdevs, so the bind fails, after the
// mark.
func TestAFXDPOpenMarksItsOwnRestart(t *testing.T) {
	clk := newOperClock(t)
	cfg, err := config.Parse("t", `interfaces {
    nx0 { driver afxdp; address 192.0.2.1/24; }
    nx1 { driver afxdp; queues 2; address 198.51.100.1/24; }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{poolBufSize: config.PoolBufSize(cfg)}
	if _, err := r.openMulti(cfg, []string{"nx0"}); err == nil {
		t.Fatal("opened an AF_XDP port on a netdev that does not exist")
	}
	clk.advance(time.Second)
	if _, err := r.openMultiQueue(cfg, "nx1", 2, 1, false); err == nil {
		t.Fatal("opened AF_XDP queues on a netdev that does not exist")
	}
	if at := r.linkOpenAt["nx0"]; !at.Equal(clk.Now().Add(-time.Second)) {
		t.Fatalf("nx0 open began at %v, want %v", at, clk.Now().Add(-time.Second))
	}
	if at := r.linkOpenAt["nx1"]; !at.Equal(clk.Now()) {
		t.Fatalf("nx1 open began at %v, want %v", at, clk.Now())
	}
	r.close()
}
