package runner

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/packetio"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/vhostuser"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// fakeSource is a polled link (a PMD, a memif or vhost-user port) whose
// answer the test sets. block, when set, holds every read until it is closed.
type fakeSource struct {
	mu    sync.Mutex
	up    bool
	gen   uint64
	speed uint32
	err   error
	reads int
	block chan struct{}
	stuck int // reads that waited on block
}

func (f *fakeSource) pollLink() linkPoll {
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil {
		f.mu.Lock()
		f.stuck++
		f.mu.Unlock()
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	return linkPoll{up: f.up, gen: f.gen, speed: f.speed, err: f.err}
}

func (f *fakeSource) set(up bool, gen uint64, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.up, f.gen, f.err = up, gen, err
}

func (f *fakeSource) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// waiting is whether something waits for the clock to reach at.
func (c *operClock) waiting(at time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, w := range c.waits {
		if w.at.Equal(at) {
			return true
		}
	}
	return false
}

var (
	pciA   = linkIdentity{kind: linkIDDpdk, device: dpdkCanonicalDevice("0000:03:00.0", "")}
	pciB   = linkIdentity{kind: linkIDDpdk, device: dpdkCanonicalDevice("0000:03:00.1", "")}
	memifA = linkIdentity{kind: linkIDMemif, device: "/run/a.sock", id: 0}
	vhostA = linkIdentity{kind: linkIDVhost, device: "/run/v.sock"}
	operD0 = config.LogicalIf{Device: "d0"}
)

// polled is a runner following one polled port, d0, read from f, with the
// given source and identity; its poller reads only when the test calls
// pollRound or when the monitor hands it a read (no ticker). carry is what
// the runner before it handed over (nil: none), and openAt when its open of
// d0 began (zero: none).
func polled(t *testing.T, src linkSource, id linkIdentity, f *fakeSource, carry map[string]operCarried, openAt time.Time) *Runner {
	t.Helper()
	tick := linkPollTicker
	t.Cleanup(func() { linkPollTicker = tick })
	linkPollTicker = func() (<-chan time.Time, func()) { return nil, func() {} }
	r := &Runner{}
	if carry != nil {
		r.takeOperCarry(carry)
	}
	if !openAt.IsZero() {
		r.linkOpenAt = map[string]time.Time{"d0": openAt}
	}
	r.runWatches([]*linkWatch{{name: "d0", driver: "dpdk", src: src, id: id, poll: f}})
	t.Cleanup(r.stopLinkMonitor)
	return r
}

func operOf(t *testing.T, r *Runner, name string) OperStatus {
	t.Helper()
	s, ok := r.OperStatusOf(name)
	if !ok {
		t.Fatalf("%s has no operational state", name)
	}
	return s
}

// handOver is a port restart of r: what it hands the runner after it.
func handOver(r *Runner) map[string]operCarried {
	r.operRestarting()
	r.linkHandOver()
	return r.operHandOver()
}

// Every polled source feeds its port's machine: up is routed, down is
// withdrawn at once and recovers after the up hold, with the reason of the
// source (no carrier for a PMD, disconnected for memif and vhost-user). A
// read that gives no answer (ErrLinkUnknown, a device closed under the read)
// changes nothing either way.
func TestLinkPolledSourcesFeedTheMachine(t *testing.T) {
	for _, tc := range []struct {
		src    linkSource
		id     linkIdentity
		reason OperReason
	}{
		{linkSrcPMD, pciA, OperReasonCarrier},
		{linkSrcMemif, memifA, OperReasonDisconnected},
		{linkSrcVhost, vhostA, OperReasonDisconnected},
	} {
		t.Run(tc.src.String(), func(t *testing.T) {
			clk := newOperClock(t)
			f := &fakeSource{up: true, gen: 1}
			r := polled(t, tc.src, tc.id, f, nil, time.Time{})
			if !r.OperEligible(operD0) || f.readCount() != 1 {
				t.Fatalf("at start: eligible %v after %d reads, want eligible after one read", r.OperEligible(operD0), f.readCount())
			}
			f.set(false, 1, nil)
			r.pollRound(nil)
			if s := operOf(t, r, "d0"); s.Eligible || s.Reason != tc.reason {
				t.Fatalf("down: %+v, want withdrawn for %v", s, tc.reason)
			}
			// No answer: neither a recovery nor a loss.
			for _, err := range []error{errLinkUnknownForTest, packetio.ErrClosed} {
				f.set(true, 2, err)
				r.pollRound(nil)
				if s := operOf(t, r, "d0"); s.Eligible || s.Observed != OperUnknown {
					t.Fatalf("%v while down: %+v, want still withdrawn, nothing read", err, s)
				}
			}
			f.set(true, 2, nil)
			r.pollRound(nil)
			if s := operOf(t, r, "d0"); s.Eligible || s.Reason != OperReasonHoldUp {
				t.Fatalf("back up: %+v, want the up hold", s)
			}
			clk.advance(time.Second)
			r.pollRound(nil)
			if !r.OperEligible(operD0) {
				t.Fatalf("a read up after the hold: %+v", operOf(t, r, "d0"))
			}
			for _, err := range []error{errLinkUnknownForTest, packetio.ErrClosed} {
				f.set(false, 2, err)
				r.pollRound(nil)
				if s := operOf(t, r, "d0"); !s.Eligible {
					t.Fatalf("%v while up: %+v, a read with no answer withdrew the port", err, s)
				}
			}
		})
	}
}

var errLinkUnknownForTest = errors.New("dpdk: link state could not be read")

// A device closed while its link is being read answers ErrClosed (packetio),
// which is no loss: the port stays as it was.
func TestLinkPolledCloseRacingARead(t *testing.T) {
	newOperClock(t)
	f := &fakeSource{up: true}
	r := polled(t, linkSrcPMD, pciA, f, nil, time.Time{})
	f.mu.Lock()
	f.block = make(chan struct{})
	f.mu.Unlock()
	done := make(chan struct{})
	go func() { r.pollRound(nil); close(done) }()
	f.set(false, 0, packetio.ErrClosed) // closed while the read waits
	f.mu.Lock()
	close(f.block)
	f.block = nil
	f.mu.Unlock()
	<-done
	if s := operOf(t, r, "d0"); !s.Eligible || s.ReadErrors != 1 {
		t.Fatalf("%+v: a read of a closed device is no answer", s)
	}
}

// An identity is the device: one PCI address in either spelling is one
// device, devargs make another, and nothing is never the same as anything.
func TestLinkIdentitySame(t *testing.T) {
	for _, tc := range []struct {
		a, b linkIdentity
		same bool
	}{
		{pciA, linkIdentity{kind: linkIDDpdk, device: dpdkCanonicalDevice("03:00.0", "")}, true},
		{pciA, linkIdentity{kind: linkIDDpdk, device: dpdkCanonicalDevice("0000:03:00.0", "")}, true},
		{pciA, linkIdentity{kind: linkIDDpdk, device: dpdkCanonicalDevice("0000:03:00.0", "rxq_cqe_comp_en=0")}, false},
		{pciA, linkIdentity{kind: linkIDDpdk, device: dpdkCanonicalDevice("0000:03:00.1", "")}, false},
		{linkNetdev(7), linkNetdev(7), true},
		{linkNetdev(7), linkNetdev(8), false},
		{linkIdentity{kind: linkIDMemif, device: "/run/a.sock"}, linkIdentity{kind: linkIDMemif, device: "/run/a.sock", id: 1}, false},
		{linkIdentity{kind: linkIDVhost, device: "/run/v.sock"}, linkIdentity{kind: linkIDVhost, device: "/run/v.sock"}, true},
		{linkIdentity{kind: linkIDVhost, device: "/run/v.sock"}, linkIdentity{kind: linkIDMemif, device: "/run/v.sock"}, false},
		{linkIdentity{}, linkIdentity{}, false},
	} {
		if got := tc.a.same(tc.b); got != tc.same {
			t.Errorf("%v same as %v: %v, want %v", tc.a, tc.b, got, tc.same)
		}
	}
}

// What crosses a port restart is the device's, by its identity: the same PCI
// address (in any spelling), memif socket and id, or vhost-user socket goes
// on; another one starts cold; and a port that went to another device and
// came back does not get the first device's evidence again.
func TestLinkIdentityCarry(t *testing.T) {
	for _, tc := range []struct {
		name        string
		src         linkSource
		a, b        linkIdentity
		otherSocket linkIdentity
	}{
		{"pmd", linkSrcPMD, pciA, pciB, linkIdentity{}},
		{"memif", linkSrcMemif, memifA, linkIdentity{kind: linkIDMemif, device: "/run/a.sock", id: 1}, linkIdentity{kind: linkIDMemif, device: "/run/b.sock"}},
		{"vhost", linkSrcVhost, vhostA, linkIdentity{kind: linkIDVhost, device: "/run/w.sock"}, linkIdentity{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newOperClock(t)
			f := &fakeSource{up: false, gen: 0}
			a := polled(t, tc.src, tc.a, f, nil, time.Time{})
			if a.OperEligible(operD0) {
				t.Fatal("read down at start: eligible")
			}
			carryA := handOver(a)
			clk.advance(10 * time.Second) // past any grace: what is decided is the carried evidence
			f.set(true, 1, nil)
			// The same device: what was known goes on, and its recovery waits the up hold.
			same := polled(t, tc.src, tc.a, f, carryA, time.Time{})
			if same.OperEligible(operD0) || operOf(t, same, "d0").Reason != OperReasonHoldUp {
				t.Fatalf("the same device: %+v, want the loss carried and the up hold", operOf(t, same, "d0"))
			}
			// Another device: cold, and the first read up decides at once.
			other := polled(t, tc.src, tc.b, f, carryA, time.Time{})
			if !other.OperEligible(operD0) {
				t.Fatalf("another device: %+v, want a cold start", operOf(t, other, "d0"))
			}
			// A -> B -> A: the runner back on A finds B's evidence, not A's.
			carryB := handOver(other)
			back := polled(t, tc.src, tc.a, f, carryB, time.Time{})
			if !back.OperEligible(operD0) {
				t.Fatalf("back on the first device: %+v, its evidence came back through another", operOf(t, back, "d0"))
			}
			if tc.otherSocket.kind != linkIDNone {
				if sock := polled(t, tc.src, tc.otherSocket, f, carryA, time.Time{}); !sock.OperEligible(operD0) {
					t.Fatalf("another socket: %+v, want a cold start", operOf(t, sock, "d0"))
				}
			}
		})
	}
}

// A dpdk port is followed by what packetio says is under it, not by its name:
// a net_af_packet vdev whose iface= is a veth named otherwise than the
// interface follows that veth's carrier; a PCI device with no netdev, its
// PMD; a virtual device with neither has no link signal, and stays eligible.
func TestDpdkLinkSourceSelection(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    d0 { driver dpdk; dpdk { device "net_af_packet0,iface=vx-peer"; } mac 02:00:00:00:00:10; address 192.0.2.1/24; }
    d1 { driver dpdk; dpdk { device 0000:03:00.0; } address 198.51.100.1/24; }
    d2 { driver dpdk; dpdk { device net_null0; } mac 02:00:00:00:00:12; address 203.0.113.1/26; }
}
system { dpdk { hugepages on; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	newOperClock(t)
	k := newFakeKernel(t, map[int]linkRaw{21: rawLink("vx-peer", true), linkMark: rawLink("mark0", true)})
	pmd := &fakeSource{up: true}
	r := &Runner{Ports: map[string]uint16{"d0": 0, "d1": 1, "d2": 2}, dpdkLinks: map[string]dpdkLink{
		"d0": {device: "net_af_packet0,iface=vx-peer,qpairs=1", driver: "net_af_packet", kernelIfIndex: 21},
		"d1": {device: "0000:03:00.0", driver: "net_ixgbe", read: func() (bool, uint32, error) { p := pmd.pollLink(); return p.up, p.speed, p.err }},
		"d2": {device: "net_null0", driver: "net_null"},
	}}
	ws := r.driverWatchesOf(cfg)
	got := map[string]*linkWatch{}
	for _, w := range ws {
		got[w.name] = w
	}
	if w := got["d0"]; w == nil || w.src != linkSrcNetdev || w.index != 21 || !w.id.same(linkNetdev(21)) {
		t.Fatalf("d0: %+v, want the veth at ifindex 21 through netlink", w)
	}
	if w := got["d1"]; w == nil || w.src != linkSrcPMD || !w.id.same(pciA) || w.poll == nil || w.kdrv != "net_ixgbe" {
		t.Fatalf("d1: %+v, want the PMD, net_ixgbe", w)
	}
	if g := operGraceFor(got["d1"]); g != operGracePMD {
		t.Fatalf("d1 on net_ixgbe: grace %v, want %v", g, operGracePMD)
	}
	if w := got["d2"]; w == nil || w.src != linkSrcUnsupported || w.poll != nil {
		t.Fatalf("d2: %+v, want no link signal", w)
	}
	tick := linkPollTicker
	t.Cleanup(func() { linkPollTicker = tick })
	linkPollTicker = func() (<-chan time.Time, func()) { return nil, func() {} }
	ws = append(ws, &linkWatch{name: "mark0", driver: "afpacket", index: linkMark, dev: "mark0", id: linkNetdev(linkMark)})
	r.runWatches(ws)
	t.Cleanup(r.stopLinkMonitor)
	eventually(t, "subscribed and read", func() bool { return k.subscriptions() == 1 && k.toldOf(21) >= 2 })
	for _, lif := range []config.LogicalIf{{Device: "d0"}, {Device: "d1"}, {Device: "d2"}} {
		if !r.OperEligible(lif) {
			t.Fatalf("%s at start: not eligible", lif.Device)
		}
	}
	// The veth under d0 loses its carrier: d0 is withdrawn, by name.
	k.set(func() { k.dev[21] = rawLink("vx-peer", false) })
	k.notify(linkUpdate(unix.RTM_NEWLINK, 21, netlink.OperDown))
	k.processed(t)
	if s := operOf(t, r, "d0"); s.Eligible || s.Reason != OperReasonCarrier {
		t.Fatalf("d0 after its veth lost carrier: %+v", s)
	}
	// The PMD of d1 reads down.
	pmd.set(false, 0, nil)
	r.pollRound(nil)
	if r.OperEligible(config.LogicalIf{Device: "d1"}) {
		t.Fatal("d1: the PMD reads down and the port is eligible")
	}
	// d2 has nothing to read and stays as policy has it.
	if s := operOf(t, r, "d2"); !s.Eligible || s.Reason != OperReasonUnsupported {
		t.Fatalf("d2: %+v", s)
	}
}

// Several ports on one netdev (a dpdk vdev and an afpacket port on one veth)
// each follow it: one read is given to all of them.
func TestLinkSeveralPortsOnOneNetdev(t *testing.T) {
	newOperClock(t)
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true), linkMark: rawLink("mark0", true)})
	r := &Runner{}
	r.runWatches([]*linkWatch{
		{name: "eth0", driver: "afpacket", index: 7, dev: "eth0", id: linkNetdev(7)},
		{name: "d0", driver: "dpdk", index: 7, id: linkNetdev(7)},
		{name: "mark0", driver: "afpacket", index: linkMark, dev: "mark0", id: linkNetdev(linkMark)},
	})
	t.Cleanup(r.stopLinkMonitor)
	eventually(t, "subscribed", func() bool { return k.subscriptions() == 1 })
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	n := k.readsOf(7)
	k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperDown))
	k.processed(t)
	if r.OperEligible(operEth0) || r.OperEligible(operD0) {
		t.Fatalf("eth0 %v, d0 %v: both are on the netdev that went down", r.OperEligible(operEth0), r.OperEligible(operD0))
	}
	if got := k.readsOf(7) - n; got != 1 {
		t.Fatalf("%d reads of the netdev for one notification, want 1", got)
	}
	// Each port's change is noted once, by the runner: d0's as eth0's.
	if notes := r.DrainNotices(); len(notes) != 2 || notes[0] != (LinkChange{"d0", "dpdk", false}) || notes[1] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("notes %+v, want one each for d0 and eth0", notes)
	}
}

// A runner with only polled ports (dpdk on vfio, no netdev anywhere) follows
// them: the poller runs on its own clock, and the monitor owns the deadlines
// without a netlink subscription.
func TestLinkDpdkOnlyRunner(t *testing.T) {
	k := newFakeKernel(t, nil)
	every := linkPollEvery
	t.Cleanup(func() { linkPollEvery = every })
	linkPollEvery = time.Millisecond
	f := &fakeSource{up: true}
	r := &Runner{}
	r.runWatches([]*linkWatch{{name: "d0", driver: "dpdk", src: linkSrcPMD, id: pciA, poll: f}})
	t.Cleanup(r.stopLinkMonitor)
	if !r.OperEligible(operD0) {
		t.Fatal("at start")
	}
	f.set(false, 0, nil)
	eventually(t, "the poller reads d0 down", func() bool { return !r.OperEligible(operD0) })
	f.set(true, 0, nil)
	eventually(t, "d0 back after the hold, on the monitor's deadline and the poller's read", func() bool { return r.OperEligible(operD0) })
	if k.subscriptions() != 0 {
		t.Fatalf("%d netlink subscriptions with no netdev to follow", k.subscriptions())
	}
}

// When a read of the poller moves a deadline (a recovery begins its up hold),
// the monitor is woken to wait for the new one: at its end it hands the
// poller the read, which ends the hold. While that read is outstanding the
// monitor neither hands it again nor waits on it.
func TestLinkPollerWakesTheScheduler(t *testing.T) {
	clk := newOperClock(t)
	f := &fakeSource{up: true}
	r := polled(t, linkSrcPMD, pciA, f, nil, time.Time{})
	// The monitor waits for the only deadline there is: the read at start
	// going stale. Nothing else wakes it below but the poller.
	eventually(t, "the monitor waits", func() bool { return clk.waiting(clk.Now().Add(operStaleAfter)) })
	f.set(false, 0, nil)
	r.pollRound(nil)
	f.set(true, 0, nil)
	r.pollRound(nil) // the up hold begins: a read is due a second from now
	due := clk.Now().Add(time.Second)
	eventually(t, "the monitor waits for the end of the up hold", func() bool { return clk.waiting(due) })
	reads := f.readCount()
	clk.advance(time.Second)
	eventually(t, "the read at the end of the hold, by the poller", func() bool { return r.OperEligible(operD0) })
	if f.readCount() <= reads {
		t.Fatal("eligible with no read after the hold")
	}

	// An outstanding read is not waited on, nor handed again.
	r.linkMu.Lock()
	r.linkWatches["d0"].owed = true
	r.linkMu.Unlock()
	if ch := r.operWait(); ch != nil {
		t.Fatal("the monitor waits on a machine whose read the poller has")
	}
}

// A port restart of a dpdk port on a NIC has no grace (operGracePMD):
// packetio's Open waits up to 9 s for a carrier, so a link still down when it
// returns is down, and the first read of it is believed, however long Open
// took. One that came up in Open is routed at once: the decision was kept.
func TestLinkPMDRestartHasNoGrace(t *testing.T) {
	for _, tc := range []struct {
		name     string
		openTook time.Duration
		up       bool
	}{
		{"open waited for a carrier that never came", 9 * time.Second, false},
		{"open took a second, still dark", time.Second, false},
		{"open took a second, up", time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newOperClock(t)
			f := &fakeSource{up: true}
			a := polled(t, linkSrcPMD, pciA, f, nil, time.Time{})
			carry := handOver(a)
			openAt := clk.Now()
			clk.advance(tc.openTook)
			f.set(tc.up, 0, nil)
			b := polled(t, linkSrcPMD, pciA, f, carry, openAt)
			s := operOf(t, b, "d0")
			if tc.up {
				if !s.Eligible || s.Reason != OperReasonNone || !s.HoldUntil.IsZero() {
					t.Fatalf("%+v: up after the open, want routed with no grace running", s)
				}
				return
			}
			if s.Eligible || s.Reason != OperReasonCarrier {
				t.Fatalf("%+v: a dpdk NIC dark after its open, want the loss believed", s)
			}
		})
	}
}

// A memif or vhost-user peer that went away and came back between two reads
// (the connection generation moved, both reads up) is a loss for what the
// workers learned of their neighbors, though routing never saw it: the stamp
// changes, eligibility does not. A generation that does not move changes
// nothing, nor does a PMD (no generation).
func TestLinkReconnectBetweenPollsIsALoss(t *testing.T) {
	for _, tc := range []struct {
		src  linkSource
		id   linkIdentity
		loss bool
	}{
		{linkSrcMemif, memifA, true},
		{linkSrcVhost, vhostA, true},
		{linkSrcPMD, pciA, false},
	} {
		t.Run(tc.src.String(), func(t *testing.T) {
			newOperClock(t)
			f := &fakeSource{up: true, gen: 3}
			r := polled(t, tc.src, tc.id, f, nil, time.Time{})
			rev, stamp := r.OperRevision(), r.OperLinks()(operD0).LossRev
			r.pollRound(nil)
			if l := r.OperLinks()(operD0); l.LossRev != stamp || r.OperRevision() != rev {
				t.Fatalf("the same generation: %+v, revision %d (was %d)", l, r.OperRevision(), rev)
			}
			f.set(true, 4, nil)
			r.pollRound(nil)
			l := r.OperLinks()(operD0)
			if !l.Eligible {
				t.Fatal("a reconnect between reads withdrew the port")
			}
			if moved := l.LossRev != stamp; moved != tc.loss {
				t.Fatalf("stamp %d (was %d): moved %v, want %v", l.LossRev, stamp, moved, tc.loss)
			}
			if tc.loss && r.OperRevision() != rev+1 {
				t.Fatalf("revision %d, want %d: the stamp is published like a change", r.OperRevision(), rev+1)
			}
		})
	}
}

// A second reconnect between reads within operLossCoalesce of the first owes
// its stamp for the end of that window, and the monitor must be woken to
// wait for it: no other deadline is due, and the poller's next read may be a
// second away. The read that made the stamp owed used to wake the monitor
// only for a machine deadline it moved, so the stamp waited for that read.
func TestLinkOwedPeerStampKeepsItsDeadline(t *testing.T) {
	clk := newOperClock(t)
	f := &fakeSource{up: true, gen: 1}
	r := polled(t, linkSrcMemif, memifA, f, nil, time.Time{})
	settle := func() { time.Sleep(20 * time.Millisecond) } // the monitor is parked in its wait
	settle()
	f.set(true, 2, nil)
	r.pollRound(nil)
	first := r.OperLinks()(operD0).LossRev
	if first == 0 {
		t.Fatal("the first reconnect was not stamped")
	}
	settle()
	clk.advance(90 * time.Millisecond)
	f.set(true, 3, nil)
	r.pollRound(nil)
	r.linkMu.Lock()
	due, owed := r.operMachines["d0"].operStampDue()
	r.linkMu.Unlock()
	if !owed || r.OperLinks()(operD0).LossRev != first {
		t.Fatalf("the second reconnect, 90ms on, was not owed (owed %v, stamp %d)", owed, r.OperLinks()(operD0).LossRev)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !clk.waiting(due) {
		if time.Now().After(deadline) {
			t.Fatal("the monitor does not wait for the owed stamp")
		}
		time.Sleep(time.Millisecond)
	}
	clk.advance(30 * time.Millisecond)
	reads := f.readCount()
	for r.OperLinks()(operD0).LossRev == first {
		if time.Now().After(deadline) {
			t.Fatal("the owed stamp was not issued at the end of its window")
		}
		time.Sleep(time.Millisecond)
	}
	if f.readCount() != reads {
		t.Fatal("the stamp waited for a read")
	}
}

// memif and vhost-user: down at boot until the peer is ready, and back after
// the up hold once it is. A restart on the same socket gets the grace while
// the peer reconnects; a peer that goes away in normal operation gets none.
func TestLinkMemifVhostPeer(t *testing.T) {
	for _, tc := range []struct {
		src linkSource
		id  linkIdentity
	}{{linkSrcMemif, memifA}, {linkSrcVhost, vhostA}} {
		t.Run(tc.src.String(), func(t *testing.T) {
			clk := newOperClock(t)
			f := &fakeSource{}
			a := polled(t, tc.src, tc.id, f, nil, time.Time{})
			if s := operOf(t, a, "d0"); s.Eligible || s.Reason != OperReasonDisconnected {
				t.Fatalf("at boot with no peer: %+v", s)
			}
			f.set(true, 1, nil)
			a.pollRound(nil)
			clk.advance(time.Second)
			a.pollRound(nil)
			if !a.OperEligible(operD0) {
				t.Fatal("the peer connected and the hold passed: not eligible")
			}
			// A restart: the socket is listened on again, the peer is not back yet.
			carry := handOver(a)
			openAt := clk.Now()
			f.set(false, 1, nil)
			b := polled(t, tc.src, tc.id, f, carry, openAt)
			if s := operOf(t, b, "d0"); !s.Eligible || s.Reason != OperReasonRestarting {
				t.Fatalf("a restart on the same socket: %+v, want the grace", s)
			}
			f.set(true, 2, nil)
			clk.advance(2 * time.Second)
			b.pollRound(nil)
			if !b.OperEligible(operD0) {
				t.Fatal("the peer reconnected inside the grace")
			}
			// Past the grace, a peer that goes away is believed at once.
			clk.advance(10 * time.Second)
			f.set(false, 2, nil)
			b.pollRound(nil)
			if s := operOf(t, b, "d0"); s.Eligible || s.Reason != OperReasonDisconnected {
				t.Fatalf("a disconnect in normal operation: %+v", s)
			}
		})
	}
}

// A memif or vhost-user restart whose peer is back before the first read:
// the restart is over then, and a peer that goes away after it, inside the
// bind's onset too, is gone and believed at once, with a loss stamp that a
// quick reconnect keeps. (A NIC's bind is not like that: an AF_XDP port read
// up after its restart keeps the grace for a loss in the onset,
// TestOperRestartGraceIsForTheBind.)
func TestLinkPeerReadyEndsTheGrace(t *testing.T) {
	for _, tc := range []struct {
		src linkSource
		id  linkIdentity
	}{
		{linkSrcMemif, memifA},
		{linkSrcVhost, vhostA},
	} {
		t.Run(tc.src.String(), func(t *testing.T) {
			clk := newOperClock(t)
			f := &fakeSource{up: true, gen: 1}
			a := polled(t, tc.src, tc.id, f, nil, time.Time{})
			carry := handOver(a)
			openAt := clk.Now()
			clk.advance(100 * time.Millisecond)
			b := polled(t, tc.src, tc.id, f, carry, openAt)
			if s := operOf(t, b, "d0"); s.Observed != OperUp || !s.Eligible {
				t.Fatalf("read up after the restart: %+v", s)
			}
			clk.advance(500 * time.Millisecond)
			f.set(false, 1, nil)
			b.pollRound(nil)
			s := operOf(t, b, "d0")
			if s.Eligible || s.Reason != OperReasonDisconnected {
				t.Fatalf("the peer went after it was read ready: %+v, want withdrawn at once", s)
			}
			f.set(true, 2, nil)
			clk.advance(100 * time.Millisecond)
			b.pollRound(nil)
			if b.OperLinks()(operD0).LossRev == 0 {
				t.Fatal("a peer that went and came back quickly left no loss stamp")
			}
		})
	}
}

// A peer that is replaced while its port waits out the up hold: the old peer
// was read up for 900 ms, went away and a new one came between two reads.
// The new peer is a loss (the stamp) and waits out an up hold of its own from
// its first read; it does not inherit what was left of the old one's.
func TestLinkNewPeerBeginsItsOwnHold(t *testing.T) {
	for _, tc := range []struct {
		src linkSource
		id  linkIdentity
	}{{linkSrcMemif, memifA}, {linkSrcVhost, vhostA}} {
		t.Run(tc.src.String(), func(t *testing.T) {
			clk := newOperClock(t)
			f := &fakeSource{}
			r := polled(t, tc.src, tc.id, f, nil, time.Time{})
			f.set(true, 1, nil)
			r.pollRound(nil) // the up hold begins
			clk.advance(900 * time.Millisecond)
			r.pollRound(nil)
			stamp := r.OperLinks()(operD0).LossRev
			f.set(true, 2, nil)
			clk.advance(100 * time.Millisecond)
			r.pollRound(nil)
			s := operOf(t, r, "d0")
			if s.Eligible || s.Reason != OperReasonHoldUp || !s.HoldUntil.Equal(clk.Now().Add(time.Second)) {
				t.Fatalf("a new peer, read up once: %+v, want its own up hold until %v", s, clk.Now().Add(time.Second))
			}
			if r.OperLinks()(operD0).LossRev == stamp {
				t.Fatal("the peer replaced between two reads took no loss stamp")
			}
			clk.advance(time.Second)
			r.pollRound(nil)
			if !r.OperEligible(operD0) {
				t.Fatal("the new peer waited out its hold: not eligible")
			}
		})
	}
}

// A PMD read that hangs holds up no peer, nor what the reads before it
// changed: a PMD read down just before it is withdrawn and rung for at once,
// and two memif and vhost-user peers that go away while it is blocked are
// withdrawn, and the engine is rung for them, without waiting for it. Stop
// joins the PMD's poller once its read returns.
func TestLinkBlockedPMDStallsNoPeer(t *testing.T) {
	tick := linkPollTicker
	t.Cleanup(func() { linkPollTicker = tick })
	linkPollTicker = func() (<-chan time.Time, func()) { return nil, func() {} }
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	reads := 0 // the PMD's poller is its only reader after the first, synchronous, read
	pmd := pmdPoller{read: func() (bool, uint32, error) {
		if reads++; reads == 1 {
			return true, 0, nil
		}
		once.Do(func() { close(started) })
		<-release
		return true, 0, nil
	}}
	a, z := &fakeSource{up: true, gen: 1}, &fakeSource{up: true, gen: 1}
	l := &fakeSource{up: true}
	r := &Runner{}
	r.runWatches([]*linkWatch{
		{name: "a", src: linkSrcMemif, id: memifA, poll: a},
		{name: "l", src: linkSrcPMD, id: linkIdentity{kind: linkIDDpdk, device: "0000:04:00.0"}, poll: l},
		{name: "m", src: linkSrcPMD, id: pciA, poll: pmd},
		{name: "z", src: linkSrcVhost, id: vhostA, poll: z},
	})
	t.Cleanup(func() {
		close(release)
		r.stopLinkMonitor()
	})
	rung := make(chan struct{}, 1)
	r.SetOperHook(func() {
		select {
		case rung <- struct{}{}:
		default:
		}
	})
	rev := r.OperRevision()
	l.set(false, 0, nil)
	r.pollKick()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("the PMD was not read")
	}
	if operOf(t, r, "l").Eligible || len(rung) == 0 || r.OperRevision() == rev {
		t.Fatalf("the PMD read down before the one that hangs: eligible %v, rung %v, revision %d (was %d)",
			operOf(t, r, "l").Eligible, len(rung) > 0, r.OperRevision(), rev)
	}
	for len(rung) > 0 {
		<-rung
	}
	rev = r.OperRevision()
	a.set(false, 1, nil)
	z.set(false, 1, nil)
	r.pollKick()
	deadline := time.Now().Add(350 * time.Millisecond)
	for (operOf(t, r, "a").Eligible || operOf(t, r, "z").Eligible || len(rung) == 0) && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if aUp, zUp := operOf(t, r, "a").Eligible, operOf(t, r, "z").Eligible; aUp || zUp || len(rung) == 0 || r.OperRevision() == rev {
		t.Errorf("with a PMD read blocked: a eligible %v, z eligible %v, rung %v, revision %d (was %d)", aUp, zUp, len(rung) > 0, r.OperRevision(), rev)
	}
}

// The restart grace by what the opening does to the link, leaning to
// failover: AF_PACKET and a netdev under dpdk never darken it; AF_XDP gets a
// short one on a NIC and on a driver that cannot be read, none on a virtual
// device; a dpdk PMD none, its Open having waited for the carrier; memif and
// vhost-user the long one, ended early by the peer's reconnect.
func TestOperGraceFor(t *testing.T) {
	for _, tc := range []struct {
		w    linkWatch
		want time.Duration
	}{
		{linkWatch{driver: "afpacket", kdrv: "ixgbe"}, 0},
		{linkWatch{driver: "afpacketmmap"}, 0},
		{linkWatch{driver: "mlx5", kdrv: "mlx5_core"}, 0},
		{linkWatch{driver: "afxdp", kdrv: "veth"}, 0},
		{linkWatch{driver: "afxdp", kdrv: "dummy"}, 0},
		{linkWatch{driver: "afxdp", kdrv: "tun"}, 0},
		{linkWatch{driver: "afxdp", kdrv: "virtio_net"}, 0},
		{linkWatch{driver: "afxdp", kdrv: "ixgbe"}, operGraceAFXDP},
		{linkWatch{driver: "afxdp", kdrv: "mlx5_core"}, operGraceAFXDP},
		{linkWatch{driver: "afxdp", kdrv: "ice"}, operGraceAFXDP},
		{linkWatch{driver: "afxdp"}, operGraceAFXDP}, // unknown: taken for a NIC
		{linkWatch{driver: "dpdk", kdrv: "veth"}, 0},
		{linkWatch{driver: "dpdk", src: linkSrcPMD}, operGracePMD}, // unknown: taken for a NIC
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_ixgbe"}, operGracePMD},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_i40e"}, operGracePMD},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_ice"}, operGracePMD},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_e1000_igb"}, operGracePMD},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "mlx5_pci"}, operGracePMD},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_ena"}, operGracePMD},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_something_new"}, operGracePMD},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_virtio"}, 0},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_vhost"}, 0},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_memif"}, 0},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_af_packet"}, 0},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_tap"}, 0},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_null"}, 0},
		{linkWatch{driver: "dpdk", src: linkSrcPMD, kdrv: "net_ring"}, 0},
		{linkWatch{driver: "memif", src: linkSrcMemif}, operGracePeer},
		{linkWatch{driver: "vhostuser", src: linkSrcVhost}, operGracePeer},
		{linkWatch{driver: "dpdk", src: linkSrcUnsupported}, 0},
	} {
		if got := operGraceFor(&tc.w); got != tc.want {
			t.Errorf("%s on %q (%v): grace %v, want %v", tc.w.driver, tc.w.kdrv, tc.w.src, got, tc.want)
		}
	}
}

// An AF_XDP port on a veth restarts with no grace: the veth's carrier is its
// peer's, and a loss read after the restart is the peer's doing.
func TestOperAFXDPOnVethHasNoGrace(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	a := operMonitor(t, k, "afxdp", 7, nil)
	a.linkMu.Lock()
	a.linkWatches["eth0"].kdrv = "veth"
	a.linkMu.Unlock()
	carry := a.DHCPHandOver()
	if c := carry.oper["eth0"]; c.Opened.grace() != 0 {
		t.Fatalf("handed over an opening with a grace of %v for AF_XDP on a veth", c.Opened.grace())
	}
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	clk.advance(time.Millisecond)
	drv := netdevDriverOf
	t.Cleanup(func() { netdevDriverOf = drv })
	netdevDriverOf = func(string) string { return "veth" }
	cfg, err := config.Parse("t", `interfaces { eth0 { driver afxdp; address 192.0.2.1/24; } }
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	b := &Runner{Ports: map[string]uint16{"eth0": 0}}
	pif := []int{7}
	b.portIfIndex.Store(&pif)
	b.takeOperCarry(carry.oper)
	b.startLinkMonitor(cfg)
	t.Cleanup(b.stopLinkMonitor)
	if s := operOf(t, b, "eth0"); s.Eligible || s.Reason != OperReasonCarrier {
		t.Fatalf("%+v: a loss read after an AF_XDP restart on a veth is believed", s)
	}
}

// A runner with a real memif or vhost-user port follows its peer: the port is
// out of routing at boot, in after the up hold once the peer (a memif slave, a
// vhost-user frontend with queue pair 0 ready) is there, and out at once when
// it goes. A reconnect is a new connection generation.
func TestLinkFollowsARealPeer(t *testing.T) {
	for _, kind := range []string{"memif", "vhostuser"} {
		t.Run(kind, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "p.sock")
			ifc := fmt.Sprintf("p0 { driver memif; memif { socket %s; id 0; } mac 02:fe:00:00:00:10; address 192.0.2.1/24; }", sock)
			if kind == "vhostuser" {
				ifc = fmt.Sprintf("p0 { driver vhostuser; vhost-user { socket %s; } mac 02:fe:00:00:00:10; address 192.0.2.1/24; }", sock)
			}
			c, err := config.Parse("t", "interfaces {\n    "+ifc+"\n}\nrouting { table main { } }\n")
			if err != nil {
				t.Fatal(err)
			}
			if err := config.Validate(c.Effective()); err != nil {
				t.Fatal(err)
			}
			r, err := Start(c.Effective(), 64)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Stop()
			p0 := config.LogicalIf{Device: "p0"}
			if s := operOf(t, r, "p0"); s.Eligible || s.Reason != OperReasonDisconnected {
				t.Fatalf("at boot with no peer: %+v", s)
			}
			connect := func() func() {
				if kind == "memif" {
					p, err := memif.Connect(memif.PeerConfig{Socket: sock, ID: 0, Mode: memif.ModeEthernet, Name: "t"})
					if err != nil {
						t.Fatal(err)
					}
					return func() { p.Close() }
				}
				fe, err := vhostuser.Connect(sock, vhostuser.FrontendConfig{})
				if err != nil {
					t.Fatal(err)
				}
				return fe.Close
			}
			bye := connect()
			eventually(t, "in routing after the peer came and the hold passed", func() bool { return r.OperEligible(p0) })
			stamp := r.OperLinks()(p0).LossRev
			bye()
			eventually(t, "out of routing when the peer went", func() bool { return !r.OperEligible(p0) })
			if s := operOf(t, r, "p0"); s.Reason != OperReasonDisconnected {
				t.Fatalf("after the peer went: %+v", s)
			}
			if r.OperLinks()(p0).LossRev == stamp {
				t.Fatal("the loss took no stamp")
			}
			bye = connect()
			defer bye()
			eventually(t, "back in routing after a reconnect", func() bool { return r.OperEligible(p0) })
		})
	}
}

// A real memif or vhost-user peer replaced while its port waits out the up
// hold: the reconnect is a new connection generation, and the new peer waits
// out a hold of its own. The poller is driven by hand, on the test's clock.
func TestLinkRealPeerReplacedInItsHold(t *testing.T) {
	for _, kind := range []string{"memif", "vhostuser"} {
		t.Run(kind, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "p.sock")
			ifc := fmt.Sprintf("p0 { driver memif; memif { socket %s; id 0; } mac 02:fe:00:00:00:10; address 192.0.2.1/24; }", sock)
			if kind == "vhostuser" {
				ifc = fmt.Sprintf("p0 { driver vhostuser; vhost-user { socket %s; } mac 02:fe:00:00:00:10; address 192.0.2.1/24; }", sock)
			}
			c, err := config.Parse("t", "interfaces {\n    "+ifc+"\n}\nrouting { table main { } }\n")
			if err != nil {
				t.Fatal(err)
			}
			if err := config.Validate(c.Effective()); err != nil {
				t.Fatal(err)
			}
			clk := newOperClock(t)
			tick := linkPollTicker
			t.Cleanup(func() { linkPollTicker = tick })
			linkPollTicker = func() (<-chan time.Time, func()) { return nil, func() {} }
			r, err := Start(c.Effective(), 64)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Stop()
			p0 := config.LogicalIf{Device: "p0"}
			if s := operOf(t, r, "p0"); s.Eligible || s.Reason != OperReasonDisconnected {
				t.Fatalf("at boot with no peer: %+v", s)
			}
			connect := func() func() {
				if kind == "memif" {
					p, err := memif.Connect(memif.PeerConfig{Socket: sock, ID: 0, Mode: memif.ModeEthernet, Name: "t"})
					if err != nil {
						t.Fatal(err)
					}
					return func() { p.Close() }
				}
				fe, err := vhostuser.Connect(sock, vhostuser.FrontendConfig{})
				if err != nil {
					t.Fatal(err)
				}
				return fe.Close
			}
			r.linkMu.Lock()
			read := r.linkWatches["p0"].poll
			r.linkMu.Unlock()
			bye := connect()
			eventually(t, "the peer ready", func() bool { return read.pollLink().up })
			r.pollRound(nil) // the up hold begins
			clk.advance(900 * time.Millisecond)
			r.pollRound(nil)
			first := read.pollLink()
			bye()
			eventually(t, "the peer gone", func() bool { return !read.pollLink().up })
			bye = connect()
			defer bye()
			eventually(t, "the new peer ready", func() bool { return read.pollLink().up })
			if second := read.pollLink(); second.gen == first.gen {
				t.Fatalf("the reconnect kept generation %d", first.gen)
			}
			clk.advance(100 * time.Millisecond)
			r.pollRound(nil)
			if r.OperEligible(p0) {
				t.Fatal("the new peer, 100 ms after its first read, has the old peer's hold")
			}
			clk.advance(time.Second)
			r.pollRound(nil)
			if !r.OperEligible(p0) {
				t.Fatal("the new peer waited out its own hold: not eligible")
			}
		})
	}
}

// hang makes f's reads wait until the returned release is called (once; the
// test's cleanup calls it too, so no read is left waiting).
func (f *fakeSource) hang(t *testing.T) (release func()) {
	t.Helper()
	ch := make(chan struct{})
	f.mu.Lock()
	f.block = ch
	f.mu.Unlock()
	var once sync.Once
	release = func() {
		once.Do(func() {
			f.mu.Lock()
			f.block = nil
			f.mu.Unlock()
			close(ch)
		})
	}
	t.Cleanup(release)
	return release
}

func (f *fakeSource) stuckCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stuck
}

// A PMD read that hangs (the driver never answers Device.Link) holds up
// neither the start nor the stop of the monitor for longer than
// linkPMDJoin: the start goes on with the port unread, and the stop leaves
// the read behind. What it answers once it does is the port's first read if
// the monitor still runs, and is ignored after the stop: nothing is recorded
// of a port this runner no longer follows. (Security review F3.)
func TestLinkPMDHungReadIsBounded(t *testing.T) {
	join := linkPMDJoin
	t.Cleanup(func() { linkPMDJoin = join })
	linkPMDJoin = 50 * time.Millisecond

	t.Run("start", func(t *testing.T) {
		newOperClock(t)
		f := &fakeSource{up: false}
		release := f.hang(t)
		started := make(chan *Runner, 1)
		go func() { started <- polled(t, linkSrcPMD, pciA, f, nil, time.Time{}) }()
		var r *Runner
		select {
		case r = <-started:
		case <-time.After(5 * time.Second):
			release()
			t.Fatal("the start waited on a PMD read that hangs")
		}
		if s := operOf(t, r, "d0"); !s.Eligible || s.Reason != OperReasonUnverified {
			t.Fatalf("started with the read hung: %+v, want unverified", s)
		}
		// The poller does not read the PMD again while the first read waits.
		r.pollKick()
		time.Sleep(20 * time.Millisecond)
		if n := f.stuckCount(); n != 1 {
			t.Fatalf("%d reads of the PMD at once, want 1", n)
		}
		release()
		eventually(t, "the first read, once it answers", func() bool { return !r.OperEligible(operD0) })
	})

	t.Run("stop", func(t *testing.T) {
		newOperClock(t)
		f := &fakeSource{up: true}
		r := polled(t, linkSrcPMD, pciA, f, nil, time.Time{})
		release := f.hang(t)
		r.pollKick()
		eventually(t, "the poller in its read", func() bool { return f.stuckCount() == 1 })
		stopped := make(chan struct{})
		go func() { r.stopLinkMonitor(); close(stopped) }()
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
			release()
			t.Fatal("the stop waited on a PMD read that hangs")
		}
		reads := f.readCount()
		f.set(false, 0, nil)
		release()
		eventually(t, "the late read answered", func() bool { return f.readCount() > reads })
		time.Sleep(20 * time.Millisecond) // for its answer to be given, were it to be
		if s := operOf(t, r, "d0"); !s.Eligible || s.Observed != OperUp {
			t.Fatalf("after the stop, a late read down: %+v, want it ignored", s)
		}
		r.linkMu.Lock()
		l, w := r.link["d0"], r.linkWatches["d0"]
		r.linkMu.Unlock()
		if !l.up || w.readErrors != 0 {
			t.Fatalf("after the stop, a late read down: reading %+v, want it ignored", l)
		}
	})
}
