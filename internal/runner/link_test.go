package runner

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

func TestLinkWatchOf(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    p0 { driver afpacket; address 192.0.2.1/24; }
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
	ports := map[string]uint16{"p0": 0, "x0": 1, "m0": 2, "d0": 3}
	pif := []int{11, 12, 0, 14}
	got := linkWatchOf(cfg, ports, pif)
	if len(got) != 2 || *got[11] != (linkWatch{name: "p0", driver: "afpacket", index: 11, dev: "p0", id: linkNetdev(11)}) || *got[12] != (linkWatch{name: "x0", driver: "afxdp", index: 12, dev: "x0", id: linkNetdev(12)}) {
		t.Fatalf("got %+v", got)
	}
}

func TestOperUp(t *testing.T) {
	for s, want := range map[netlink.LinkOperState]bool{netlink.OperUp: true, netlink.OperUnknown: true,
		netlink.OperDown: false, netlink.OperLowerLayerDown: false, netlink.OperNotPresent: false, netlink.OperDormant: false} {
		if operUp(s) != want {
			t.Errorf("%v: %v", s, !want)
		}
	}
}

func state(up bool) string {
	if up {
		return "up"
	}
	return "down"
}

// linkOf is r.Link as the state's name, since and ok, for short checks.
func linkOf(r *Runner, name string) (string, time.Time, bool) {
	s, ok := r.Link(name)
	return map[LinkState]string{LinkStateUnknown: "unknown", LinkStateUp: "up", LinkStateDown: "down"}[s.State], s.Since, ok
}

func linkRunner() *Runner {
	r := &Runner{}
	r.testWatch(&linkWatch{name: "eth0", driver: "afpacket", index: 7, dev: "eth0"})
	return r
}

// netdevRunner is a runner that follows the netdevs w, by ifindex, without
// a machine or a monitor.
func netdevRunner(w map[int]*linkWatch) *Runner {
	r := &Runner{}
	for _, i := range slices.Sorted(maps.Keys(w)) {
		r.testWatch(w[i])
	}
	return r
}

// testWatch follows w as runWatches does, without a machine or a monitor: a
// netdev's identity is its index.
func (r *Runner) testWatch(w *linkWatch) {
	if w.id.kind == linkIDNone && w.src == linkSrcNetdev {
		w.id = linkNetdev(w.index)
	}
	if r.linkWatches == nil {
		r.linkWatches, r.linkByIndex = map[string]*linkWatch{}, map[int][]string{}
	}
	r.addWatchLocked(w)
}

// rawLink is a read of a device named dev that is administratively up, with
// or without carrier.
func rawLink(dev string, up bool) linkRaw {
	if up {
		return linkRaw{dev: dev, flags: unix.IFF_UP, oper: netlink.OperUp}
	}
	return linkRaw{dev: dev, flags: unix.IFF_UP, oper: netlink.OperDown}
}

// linkObserved is what a read of the device at index found, the short way:
// carrier or none, or that the device is deleted.
func (r *Runner) linkObserved(index int, up, deleted bool, now time.Time) {
	if deleted {
		r.linkDeleted(index, now)
		return
	}
	r.linkSeen(index, rawLink("", up), now)
}

// A port is the device it was opened on, by ifindex: its changes are followed,
// and once deleted it stays down, whatever comes back under its index.
func TestLinkObserved(t *testing.T) {
	r := linkRunner()
	t0 := time.Unix(1_700_000_000, 0)
	r.linkObserved(7, true, false, t0) // first reading: state, no event
	if st, since, ok := linkOf(r, "eth0"); !ok || st != "up" || !since.Equal(t0) {
		t.Fatalf("first: %v %v %v", st, since, ok)
	}
	if n := r.DrainNotices(); len(n) != 0 {
		t.Fatalf("first reading noted: %+v", n)
	}
	r.linkObserved(7, true, false, t0.Add(time.Second)) // a re-read with nothing new (resync)
	if _, since, _ := linkOf(r, "eth0"); !since.Equal(t0) {
		t.Fatalf("since moved without a change: %v", since)
	}
	r.linkObserved(7, false, false, t0.Add(2*time.Second)) // carrier lost
	if st, since, _ := linkOf(r, "eth0"); st != "down" || !since.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("down: %v %v", st, since)
	}
	if n := r.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("notes: %+v", n)
	}
	r.linkObserved(7, true, false, t0.Add(3*time.Second))
	r.linkObserved(7, false, true, t0.Add(4*time.Second)) // deleted
	r.linkObserved(7, true, false, t0.Add(5*time.Second)) // the index again (namespace round trip, reuse)
	if st, since, _ := linkOf(r, "eth0"); st != "down" || !since.Equal(t0.Add(4*time.Second)) {
		t.Fatalf("after the device was deleted: %v %v", st, since)
	}
	r.linkObserved(3, false, false, t0) // not a port's device
	if _, _, ok := linkOf(r, "other0"); ok {
		t.Fatal("followed a device that is no port")
	}
	if _, _, ok := linkOf((&Runner{}), "eth0"); ok {
		t.Fatal("a runner with no monitor answered")
	}
}

// The runner that replaces another on a port restart reads each port's link
// against what the other last saw: a change in between is a change, and no
// change keeps its time.
func TestLinkCarriedAcrossARestart(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	r := linkRunner()
	r.linkCarry = map[string]linkCarried{"eth0": {linkReading: linkReading{up: true, since: t0}, noted: true, id: linkNetdev(7), read: true}}
	r.linkObserved(7, true, false, t0.Add(time.Hour))
	if _, since, _ := linkOf(r, "eth0"); !since.Equal(t0) {
		t.Fatalf("unchanged across the restart, since %v, want %v", since, t0)
	}
	if n := r.DrainNotices(); len(n) != 0 {
		t.Fatalf("no change noted: %+v", n)
	}
	r = linkRunner()
	r.linkCarry = map[string]linkCarried{"eth0": {linkReading: linkReading{up: true, since: t0}, noted: true, id: linkNetdev(7), read: true}}
	r.linkObserved(7, false, false, t0.Add(time.Hour))
	if n := r.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("down during the restart: notes %+v", n)
	}
}

// A change still waiting to be noted when the runner stops for a port restart
// is owed, and the next runner notes it: down noted, up within the gap, then
// the restart, leaves no subscriber believing the port is down.
func TestLinkPendingNoteCarried(t *testing.T) {
	r := linkRunner()
	now := time.Now()
	r.linkObserved(7, true, false, now)
	r.linkObserved(7, false, false, now.Add(time.Millisecond))  // noted at once
	r.linkObserved(7, true, false, now.Add(2*time.Millisecond)) // waits for the gap
	if n := r.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("before the restart: %+v", n)
	}
	carry, owed := r.linkHandOver()
	// linkHandOver stopped the monitor and cancelled the waiting note.
	if len(owed) != 0 {
		t.Fatalf("owed %+v: everything noted was drained", owed)
	}
	next := linkRunner()
	next.linkCarry = carry
	next.linkObserved(7, true, false, now.Add(3*time.Millisecond))
	if n := next.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", true}) {
		t.Fatalf("after the restart: %+v, want the owed up", n)
	}
	if _, since, _ := linkOf(next, "eth0"); !since.Equal(now.Add(2 * time.Millisecond)) {
		t.Fatalf("since %v, want the time of the change", since)
	}
	next.stopLinkMonitor()
}

// A change noted but not yet drained when the runner stops for a port restart
// goes to the next runner's queue, once, ahead of its own notes; other
// notices stay where they were.
func TestLinkUndrainedNoteCarried(t *testing.T) {
	r := linkRunner()
	now := time.Now()
	r.linkObserved(7, true, false, now)
	r.note("other")
	r.linkObserved(7, false, false, now.Add(time.Millisecond)) // noted, not drained
	carry, owed := r.linkHandOver()
	if n := r.DrainNotices(); len(n) != 1 || n[0] != "other" {
		t.Fatalf("left in the stopping runner: %+v", n)
	}
	nr := linkRunner()
	nr.takeLinkCarry(carry, owed)
	nr.linkObserved(7, false, false, now.Add(2*time.Millisecond)) // still down: nothing new
	if n := nr.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("next runner: %+v, want the down once", n)
	}
	nr.stopLinkMonitor()
}

// A port flapping faster than linkNoteGap has its first change noted at once
// and the state it is left in noted when the gap ends; nothing in between.
func TestLinkNotesCoalesce(t *testing.T) {
	r := linkRunner()
	now := time.Now()
	r.linkObserved(7, true, false, now)
	for i := 1; i <= 49; i++ { // ends up
		r.linkObserved(7, i%2 == 1, false, now.Add(time.Duration(i)*time.Millisecond)) // up (no change), down, up, ...: 48 changes
	}
	if n := r.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("during the burst: notes %+v, want the first change only", n)
	}
	var after []any
	eventually(t, "the state it was left in is noted", func() bool { after = append(after, r.DrainNotices()...); return len(after) > 0 })
	if len(after) != 1 || after[0] != (LinkChange{"eth0", "afpacket", true}) {
		t.Fatalf("after the burst: notes %+v, want the state it was left in (up)", after)
	}
	r.stopLinkMonitor()
}

// Readers (the API's withLinks) and the monitor at once; run under -race.
func TestLinkStateConcurrent(t *testing.T) {
	r := linkRunner()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := range 400 {
			r.linkObserved(7, i%2 == 0, false, time.Now())
		}
	}()
	for range 400 {
		linkOf(r, "eth0")
	}
	wg.Wait()
	r.stopLinkMonitor()
	r.DrainNotices()
}

// The monitor against the kernel, on a real veth: carrier, a rename, leaving a
// bridge, a deletion and a device re-created under the same name and index,
// and a Stop that returns.
func TestLinkMonitorKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (creates a veth)")
	}
	// Names of this process's own, and never a device that was there before.
	tag := fmt.Sprintf("%x", os.Getpid()&0xffff)
	a, b, renamed, br := "tla"+tag, "tlb"+tag, "tlx"+tag, "tlr"+tag
	for _, n := range []string{a, b, renamed, br} {
		if _, err := netlink.LinkByName(n); err == nil {
			t.Skipf("%s exists: not ours to touch", n)
		}
	}
	var made []int // ifindexes of the devices this test created
	del := func(n string) {
		if l, err := netlink.LinkByName(n); err == nil && slices.Contains(made, l.Attrs().Index) {
			_ = netlink.LinkDel(l)
		}
	}
	add := func(l netlink.Link, n string) error {
		if err := netlink.LinkAdd(l); err != nil {
			return err
		}
		if got, err := netlink.LinkByName(n); err == nil {
			made = append(made, got.Attrs().Index)
		}
		return nil
	}
	if err := add(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}, a); err != nil {
		t.Skipf("veth: %v", err)
	}
	t.Cleanup(func() {
		for _, n := range []string{a, renamed, br} {
			del(n)
		}
	})
	link := func(n string) netlink.Link {
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	set := func(n string, up bool) {
		t.Helper()
		var err error
		if up {
			err = netlink.LinkSetUp(link(n))
		} else {
			err = netlink.LinkSetDown(link(n))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	set(a, true)
	set(b, true)
	idx := link(a).Attrs().Index

	r := &Runner{}
	r.runLinkMonitor(map[int]*linkWatch{idx: {name: "p0", driver: "afpacket", index: idx, dev: a}})
	t.Cleanup(r.stopLinkMonitor)
	want := func(what string, up bool) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if got, _, _ := linkOf(r, "p0"); got == state(up) {
				return
			}
			if time.Now().After(deadline) {
				got, _, ok := linkOf(r, "p0")
				t.Fatalf("%s: link %q (known %v), want %q", what, got, ok, state(up))
			}
		}
	}
	// stays is for a port that is gone, which nothing can mark as taken: no
	// read of it is made again to wait for.
	stays := func(what string, up bool) {
		t.Helper()
		time.Sleep(300 * time.Millisecond)
		if got, _, _ := linkOf(r, "p0"); got != state(up) {
			t.Fatalf("%s: link %q, want it to stay %q", what, got, state(up))
		}
	}
	want("both ends up", true)
	set(b, false)
	want("peer down", false)
	set(b, true)
	want("peer up", true)

	// Our own end set down: down as before.
	set(a, false)
	want("set down", false)
	set(a, true)
	want("set up", true)
	if o, _ := r.linkObservationOf("p0"); o.Dev != a || o.DevNow != a {
		t.Fatalf("set up: %+v", o)
	}

	// Renamed while up: still the port's device, followed under its new name.
	if err := netlink.LinkSetName(link(a), renamed); err != nil {
		t.Fatal(err)
	}
	set(b, false)
	want("peer down after a rename", false)
	set(b, true)
	want("peer up after a rename", true)
	if o, _ := r.linkObservationOf("p0"); o.Gone || o.Dev != a || o.DevNow != renamed {
		t.Fatalf("after a rename: %+v, want the same device under its new name", o)
	}

	// Into a bridge and out again: the bridge's RTM_DELLINK is not a deletion.
	if err := add(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: br}}, br); err != nil {
		t.Fatal(err)
	}
	set(br, true)
	if err := netlink.LinkSetMaster(link(renamed), link(br)); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNoMaster(link(renamed)); err != nil {
		t.Fatal(err)
	}
	// The peer down and up again is told after the bridge's messages: once it
	// is seen, they were taken, and the port is still its device.
	set(b, false)
	want("peer down after leaving a bridge", false)
	set(b, true)
	want("peer up after leaving a bridge", true)
	if o, _ := r.linkObservationOf("p0"); o.Gone {
		t.Fatalf("after leaving a bridge: %+v, want the device still there", o)
	}

	// Deleted, then a device under the same name and index: not the port's.
	del(renamed)
	want("deleted", false)
	if err := add(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a, Index: idx}, PeerName: b}, a); err != nil {
		t.Fatalf("re-create with index %d: %v", idx, err)
	}
	if got := link(a).Attrs().Index; got != idx {
		t.Fatalf("re-created with index %d, want %d", got, idx)
	}
	set(a, true)
	set(b, true)
	stays("re-created under the same name and index", false)

	done := make(chan struct{})
	go func() { r.stopLinkMonitor(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop did not return")
	}
}

// The next runner notes its first reading against what the event stream was
// last given, not against the stopping runner's reading: down noted, up
// waiting (not noted), the restart, down again is no change to a subscriber.
func TestLinkCarryAgainstNoted(t *testing.T) {
	r := linkRunner()
	now := time.Now()
	r.linkObserved(7, true, false, now)
	r.linkObserved(7, false, false, now.Add(time.Millisecond))  // noted
	r.linkObserved(7, true, false, now.Add(2*time.Millisecond)) // waits
	r.DrainNotices()
	carry, owed := r.linkHandOver()
	nr := linkRunner()
	nr.takeLinkCarry(carry, owed)
	nr.linkObserved(7, false, false, now.Add(3*time.Millisecond))
	if n := nr.DrainNotices(); len(n) != 0 {
		t.Fatalf("notes %+v: the stream already has down", n)
	}
	if st, _, _ := linkOf(nr, "eth0"); st != "down" {
		t.Fatalf("reads %s", st)
	}
	nr.stopLinkMonitor()
}

// A runner whose monitor stopped (a port restart in progress, a restore that
// failed) reports its ports' links unknown: not the frozen last reading.
func TestLinkStateAfterStop(t *testing.T) {
	r := linkRunner()
	r.linkObserved(7, true, false, time.Now())
	r.linkHandOver()
	if st, since, ok := linkOf(r, "eth0"); !ok || st != "unknown" || !since.IsZero() {
		t.Fatalf("a stopped monitor: %q %v %v, want unknown with no time", st, since, ok)
	}
}

// A read that fails reads unknown, and is read again until it works: a failure
// that passes (out of file descriptors) leaves no notification to say so. The
// periodic read is far off here: it is the retry that reads.
func TestLinkReadRetried(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (creates a veth)")
	}
	tag := fmt.Sprintf("%x", os.Getpid()&0xffff)
	a, b := "tra"+tag, "trb"+tag
	if _, err := netlink.LinkByName(a); err == nil {
		t.Skipf("%s exists: not ours to touch", a)
	}
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}); err != nil {
		t.Skipf("veth: %v", err)
	}
	l, err := netlink.LinkByName(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(l) })
	p, err := netlink.LinkByName(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(p); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if l2, _ := netlink.LinkByIndex(l.Attrs().Index); l2 != nil && operUp(l2.Attrs().OperState) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the veth never came up")
		}
	}
	var mu sync.Mutex
	fails := 2 // the read at start and the one after subscribing; the backoff retry works
	readOper = func(i int) (linkRaw, bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if fails > 0 {
			fails--
			return linkRaw{}, false, syscall.EMFILE
		}
		return readLinkOper(i)
	}
	every := linkReconcileEvery
	linkReconcileEvery = time.Hour
	t.Cleanup(func() { readOper, linkReconcileEvery = readLinkOper, every })
	r := &Runner{}
	r.runLinkMonitor(map[int]*linkWatch{l.Attrs().Index: {name: "p0", driver: "afpacket"}})
	t.Cleanup(r.stopLinkMonitor)
	if st, _, _ := linkOf(r, "p0"); st != "unknown" {
		t.Fatalf("after a failed read: %q, want unknown", st)
	}
	for deadline := time.Now().Add(4 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if st, _, _ := linkOf(r, "p0"); st == "up" {
			return
		}
		if time.Now().After(deadline) {
			st, _, _ := linkOf(r, "p0")
			t.Fatalf("still %q: the failed read was not retried", st)
		}
	}
}

// The same on the fake kernel, for each of the two reads that can fail: a
// round of all the devices, and the read a notification asked for. Nothing
// but the retry reads again: no periodic read, no notification.
func TestLinkFailedReadIsReadAgain(t *testing.T) {
	t.Run("a round", func(t *testing.T) {
		k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
		linkRetryMin = 5 * time.Millisecond
		k.err[7] = syscall.EMFILE
		r := fakeMonitor(t, k)
		if s, _ := r.Link("eth0"); s.State != LinkStateUnknown || s.Reason != LinkReasonUnreadable {
			t.Fatalf("after failed reads: %+v, want unknown, unreadable", s)
		}
		k.set(func() { delete(k.err, 7) })
		eventually(t, "up, read again after the reads that failed", func() bool { st, _, _ := linkOf(r, "eth0"); return st == "up" })
	})
	t.Run("a notification's read", func(t *testing.T) {
		k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
		linkRetryMin = 5 * time.Millisecond
		r := fakeMonitor(t, k)
		k.set(func() { k.err[7] = syscall.EMFILE })
		k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
		eventually(t, "unknown after a read that failed", func() bool { s, _ := r.Link("eth0"); return s.Reason == LinkReasonUnreadable })
		k.set(func() {
			delete(k.err, 7)
			k.dev[7] = rawLink("eth0", false)
		})
		eventually(t, "down, read again after the read that failed", func() bool { st, _, _ := linkOf(r, "eth0"); return st == "down" })
	})
}

// A read that fails is not a change: no event, and the port keeps its reading
// and time for when a read works again.
func TestLinkUnreadableIsNoChange(t *testing.T) {
	r := linkRunner()
	t0 := time.Unix(1_700_000_000, 0)
	r.linkObserved(7, true, false, t0)
	r.linkUnreadable(7, t0.Add(time.Minute), syscall.EMFILE)
	if s, ok := r.Link("eth0"); !ok || s.State != LinkStateUnknown || s.Reason != LinkReasonUnreadable || !s.Since.IsZero() {
		t.Fatalf("unreadable: %+v %v", s, ok)
	}
	r.linkObserved(7, true, false, t0.Add(time.Hour))
	if s, _ := r.Link("eth0"); s.State != LinkStateUp || !s.Since.Equal(t0) || s.Reason != LinkReasonNone {
		t.Fatalf("read again: %+v, want up since %v", s, t0)
	}
	if n := r.DrainNotices(); len(n) != 0 {
		t.Fatalf("notes %+v: nothing changed", n)
	}
}

// A port whose netdev was deleted says so.
func TestLinkReasonGone(t *testing.T) {
	r := linkRunner()
	r.linkObserved(7, true, false, time.Now())
	r.linkObserved(7, false, true, time.Now())
	if s, _ := r.Link("eth0"); s.State != LinkStateDown || s.Reason != LinkReasonGone {
		t.Fatalf("%+v, want down, netdev gone", s)
	}
}

// When no runner takes the hand-over (the restart and its restore failed), the
// notes it took go back on the runner the sampler still drains.
func TestKeepLinkNotes(t *testing.T) {
	r := linkRunner()
	now := time.Now()
	r.linkObserved(7, true, false, now)
	r.linkObserved(7, false, false, now.Add(time.Millisecond))
	carry, owed := r.linkHandOver()
	r.KeepLinkNotes(&DHCPCarry{links: carry, linkOwed: owed})
	if n := r.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("%+v, want the down", n)
	}
}

func TestTakeNotes(t *testing.T) {
	r := &Runner{}
	for _, n := range []any{1, "a", 2, "b", 3} {
		r.note(n)
	}
	got := r.takeNotes(func(n any) bool { _, ok := n.(string); return ok })
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("taken %v", got)
	}
	if left := r.DrainNotices(); len(left) != 3 || left[0] != 1 || left[1] != 2 || left[2] != 3 {
		t.Fatalf("left %v", left)
	}
}

// The hand-over carries a port this runner followed, and nothing of a port the
// configuration no longer has: re-added later on a new netdev, it starts
// afresh rather than with the old device's time.
func TestLinkCarryDropsRemovedPorts(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	r := linkRunner() // follows eth0 only
	r.linkCarry = map[string]linkCarried{
		"eth0": {linkReading: linkReading{up: true, since: t0}, noted: true, id: linkNetdev(7), read: true},
		"old0": {linkReading: linkReading{up: true, since: t0}, noted: true}, // removed by this runner's config
	}
	r.linkUnreadable(7, t0, syscall.EMFILE) // eth0 never read: its carry goes on
	carry, _ := r.linkHandOver()
	if _, ok := carry["old0"]; ok {
		t.Fatalf("a removed port's link was carried: %+v", carry)
	}
	if c, ok := carry["eth0"]; !ok || !c.since.Equal(t0) {
		t.Fatalf("eth0, followed and unread, lost its carry: %+v", carry)
	}
}

// fakeKernel answers the monitor's reads and takes its subscriptions, for
// tests of what the monitor does with them.
type fakeKernel struct {
	mu     sync.Mutex
	dev    map[int]linkRaw // the devices; none at an index is ENODEV
	err    map[int]error   // reads that fail
	hook   func(i int)     // called by every read as it starts, before it is answered; it may block
	reads  map[int]int     // reads begun, by ifindex
	told   map[int]int     // reads answered, by ifindex: what the device was then is what the read says
	subErr error           // subscribing fails
	subs   int             // subscriptions made
	ch     chan<- netlink.LinkUpdate
	closed *sync.Once // closes ch: the test (the socket died) or the monitor (done)
}

// linkMark is the ifindex of the marker device (fakeKernel.processed).
const linkMark = 99

// newFakeKernel puts a fake kernel in place of the real one for the test, and
// sets the monitor's periodic read and resubscription far off: a test that
// wants either, or a shorter retry, shortens it (before the monitor starts).
func newFakeKernel(t *testing.T, dev map[int]linkRaw) *fakeKernel {
	t.Helper()
	k := &fakeKernel{dev: dev, err: map[int]error{}, reads: map[int]int{}, told: map[int]int{}}
	read, sub, every, resub, retry := readOper, linkSubscribe, linkReconcileEvery, linkResubscribeEvery, linkRetryMin
	t.Cleanup(func() {
		readOper, linkSubscribe, linkReconcileEvery, linkResubscribeEvery, linkRetryMin = read, sub, every, resub, retry
	})
	linkReconcileEvery, linkResubscribeEvery = time.Hour, time.Hour
	readOper = func(i int) (linkRaw, bool, error) {
		k.mu.Lock()
		k.reads[i]++
		hook := k.hook
		k.mu.Unlock()
		if hook != nil {
			hook(i)
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		k.told[i]++ // with the answer: a change made after this is not in it
		if err := k.err[i]; err != nil {
			return linkRaw{}, false, err
		}
		d, ok := k.dev[i]
		return d, !ok, nil
	}
	linkSubscribe = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ bool) error {
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.subErr != nil {
			return k.subErr
		}
		once := &sync.Once{}
		k.subs, k.ch, k.closed = k.subs+1, ch, once
		go func() {
			<-done
			once.Do(func() { close(ch) })
		}()
		return nil
	}
	return k
}

// set changes the kernel's state with no notification.
func (k *fakeKernel) set(f func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	f()
}

func (k *fakeKernel) readsOf(i int) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reads[i]
}

// toldOf is how many reads of the device at i were answered. A read is
// counted in readsOf when it begins, which is before it looks at the device:
// a test that changes the device, and needs a read not to have seen the
// change, waits for this.
func (k *fakeKernel) toldOf(i int) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.told[i]
}

func (k *fakeKernel) subscriptions() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.subs
}

// notify queues an update on the subscription.
func (k *fakeKernel) notify(u netlink.LinkUpdate) {
	k.mu.Lock()
	ch := k.ch
	k.mu.Unlock()
	ch <- u
}

// processed returns once the monitor has taken every notification queued
// before the call, read what they asked for and recorded it. For a kernel
// with the marker device (linkMark), which fakeMonitor then follows, and no
// periodic read: the marker is read when it is notified and at no other time.
//
// Two rounds: the monitor takes what is queued as one batch and reads its
// devices in the order of their index, so the first marker's read can come
// before a read of the same batch (of a device after the marker). The second
// marker is queued after that read began, which puts it in a later batch, and
// its read after the first batch is done.
func (k *fakeKernel) processed(t *testing.T) {
	t.Helper()
	for range 2 {
		n := k.readsOf(linkMark)
		k.notify(linkUpdate(unix.RTM_NEWLINK, linkMark, netlink.OperUp))
		eventually(t, "the marker is read", func() bool { return k.readsOf(linkMark) > n })
	}
}

// lose closes the subscription's channel, as the library does when its socket
// dies (ENOBUFS).
func (k *fakeKernel) lose() {
	k.mu.Lock()
	ch, once := k.ch, k.closed
	k.mu.Unlock()
	once.Do(func() { close(ch) })
}

// linkUpdate is a notification of msgType about the device at index, carrying
// the state oper.
func linkUpdate(msgType uint16, index int, oper netlink.LinkOperState) netlink.LinkUpdate {
	return netlink.LinkUpdate{
		Header: unix.NlMsghdr{Type: msgType},
		Link:   &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: index, OperState: oper}},
	}
}

// eventually waits for ok, and fails with what after 3 s.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within 3 s", what)
		}
	}
}

// fakeMonitor is a runner following eth0 (ifindex 7) on the fake kernel, and
// the marker device when the kernel has one, its monitor subscribed (when the
// kernel lets it) and past its first reads.
func fakeMonitor(t *testing.T, k *fakeKernel) *Runner {
	t.Helper()
	r := &Runner{}
	w := map[int]*linkWatch{7: {name: "eth0", driver: "afpacket", index: 7, dev: "eth0"}}
	if _, ok := k.dev[linkMark]; ok {
		w[linkMark] = &linkWatch{name: "mark0", driver: "afpacket", index: linkMark, dev: "mark0"}
	}
	r.runLinkMonitor(w)
	t.Cleanup(r.stopLinkMonitor)
	// The read at start and the monitor's own first, both answered: what a
	// test changes after this is not found by either.
	eventually(t, "subscribed and read", func() bool {
		k.mu.Lock()
		defer k.mu.Unlock()
		return (k.subs == 1 || k.subErr != nil) && k.told[7] >= 2 && (w[linkMark] == nil || k.told[linkMark] >= 2)
	})
	return r
}

// A notification is a hint to read the device, and the state is what the read
// says: an update that was queued before a newer reading, and carries the
// state of its own time, puts nothing over it.
func TestLinkUpdateIsAHint(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true), linkMark: rawLink("mark0", true)})
	r := fakeMonitor(t, k)
	if st, _, _ := linkOf(r, "eth0"); st != "up" {
		t.Fatalf("at start: %q", st)
	}
	// An update from when the device was down; it is up now.
	n := k.readsOf(7)
	k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperDown))
	k.processed(t)
	if got := k.readsOf(7); got != n+1 {
		t.Fatalf("%d reads of the port after one update, want 1", got-n)
	}
	if st, _, _ := linkOf(r, "eth0"); st != "up" {
		t.Fatalf("after a stale update saying down: %q, want the reading (up)", st)
	}
	if notes := r.DrainNotices(); len(notes) != 0 {
		t.Fatalf("a stale update was noted: %+v", notes)
	}
	// And the other way: the device went down, the update says up.
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
	eventually(t, "down after an update saying up", func() bool { st, _, _ := linkOf(r, "eth0"); return st == "down" })
	// A bridge's messages are not about the device, and no read follows them.
	n = k.readsOf(7)
	u := linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown)
	u.IfInfomsg.Family = unix.AF_BRIDGE
	k.notify(u)
	k.notify(linkUpdate(unix.RTM_NEWLINK, 9, netlink.OperDown)) // nor is another device's
	k.processed(t)
	if got := k.readsOf(7); got != n || k.readsOf(9) != 0 {
		t.Fatalf("%d reads of the port and %d of a device that is no port after messages that are not about the port", got-n, k.readsOf(9))
	}
	if o, _ := r.linkObservationOf("eth0"); o.Gone {
		t.Fatal("leaving a bridge read as a deletion")
	}
	// An RTM_DELLINK of any other family than the device's own (AF_UNSPEC) is
	// not its deletion either: a hint to read, and the read finds the device.
	u = linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown)
	u.IfInfomsg.Family = unix.AF_INET6
	k.notify(u)
	k.processed(t)
	if got := k.readsOf(7); got != n+1 {
		t.Fatalf("%d reads of the port after an RTM_DELLINK of another family, want 1", got-n)
	}
	if o, _ := r.linkObservationOf("eth0"); o.Gone {
		t.Fatal("an RTM_DELLINK of another family read as the device's deletion")
	}
	if st, _, _ := linkOf(r, "eth0"); st != "down" {
		t.Fatalf("the link reads %q, want what the read found (down)", st)
	}
	// The device's own is: gone, whatever the read finds.
	k.notify(linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown))
	k.processed(t)
	if o, _ := r.linkObservationOf("eth0"); !o.Gone {
		t.Fatal("the device's own RTM_DELLINK is not its deletion")
	}
}

// A burst of updates is one read of each device it is about.
func TestLinkBurstIsOneRead(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true), 8: rawLink("eth1", false)})
	r := linkRunner()
	r.testWatch(&linkWatch{name: "eth1", driver: "afxdp", index: 8, dev: "eth1"})
	ch := make(chan netlink.LinkUpdate, 256)
	for i := range 120 {
		ch <- linkUpdate(unix.RTM_NEWLINK, 7+i%3, netlink.LinkOperState(i%7)) // 9 is no port
	}
	dirty := map[int]bool{}
	r.linkHints(<-ch, ch, dirty)
	if len(ch) != 0 {
		t.Fatalf("%d updates left queued", len(ch))
	}
	if r.linkReadDirty(dirty, nil) {
		t.Fatal("a read failed")
	}
	if k.readsOf(7) != 1 || k.readsOf(8) != 1 || k.readsOf(9) != 0 || len(dirty) != 0 {
		t.Fatalf("reads %v, still dirty %v: want one of each port and none of the other device", k.reads, dirty)
	}
	if a, _, _ := linkOf(r, "eth0"); a != "up" {
		t.Fatalf("eth0 %q", a)
	}
	if b, _, _ := linkOf(r, "eth1"); b != "down" {
		t.Fatalf("eth1 %q", b)
	}
}

// A round reads its devices in the order of their ifindex, whether it is of
// the notified devices or of all of them: the same order every time, so what
// a stop leaves unread does not depend on the order of a map.
func TestLinkRoundsAreInIndexOrder(t *testing.T) {
	dev, w := map[int]linkRaw{}, map[int]*linkWatch{}
	var want []int
	for i := 3; i <= 60; i += 3 {
		name := fmt.Sprintf("eth%d", i)
		dev[i], w[i] = rawLink(name, true), &linkWatch{name: name, driver: "afpacket", index: i, dev: name}
		want = append(want, i)
	}
	k := newFakeKernel(t, dev)
	var got []int
	k.hook = func(i int) { got = append(got, i) } // one goroutine reads here
	r := netdevRunner(w)
	for round, read := range map[string]func(){
		"every device": func() { r.linkReadAll(nil) },
		"the notified devices": func() {
			dirty := map[int]bool{}
			for _, i := range []int{33, 6, 60, 3, 48, 12, 27, 9, 54, 21, 15, 39, 57, 18, 45, 30, 24, 51, 36, 42} {
				r.linkHint(linkUpdate(unix.RTM_NEWLINK, i, netlink.OperUp), dirty)
			}
			r.linkReadDirty(dirty, nil)
		},
	} {
		got = nil
		read()
		if !slices.Equal(got, want) {
			t.Errorf("a round of %s read the devices in the order %v, want %v", round, got, want)
		}
	}
}

// linkClock sets the clock the reads are timed by, for the test. Not with a
// monitor running: it reads the clock.
func linkClock(t *testing.T, now func() time.Time) {
	t.Helper()
	old := linkNow
	linkNow = now
	t.Cleanup(func() { linkNow = old })
}

// linkMsg is the body of an RTM_NEWLINK message.
func linkMsg(index int, flags uint32, name string, oper ...byte) []byte {
	ifi := nl.NewIfInfomsg(unix.AF_UNSPEC)
	ifi.Index, ifi.Flags = int32(index), flags
	b := ifi.Serialize()
	b = append(b, nl.NewRtAttr(unix.IFLA_IFNAME, nl.ZeroTerminated(name)).Serialize()...)
	if len(oper) > 0 {
		b = append(b, nl.NewRtAttr(unix.IFLA_OPERSTATE, oper).Serialize()...)
	}
	return b
}

// Only the kernel's "no such device" is a device that is gone. A reply that
// is not the one asked for (empty, another device's, of another type, which
// arrives here as empty) is a read that failed: the port is unknown, not down
// for good.
func TestLinkReadReplies(t *testing.T) {
	reply := func(msgs [][]byte, err error) {
		linkRequest = func(int) ([][]byte, error) { return msgs, err }
	}
	old := linkRequest
	t.Cleanup(func() { linkRequest = old })

	reply([][]byte{linkMsg(7, unix.IFF_UP|unix.IFF_RUNNING, "eth0", byte(netlink.OperUp))}, nil)
	raw, gone, err := readLinkOper(7)
	if err != nil || gone || raw != (linkRaw{dev: "eth0", flags: unix.IFF_UP | unix.IFF_RUNNING, oper: netlink.OperUp}) {
		t.Fatalf("a good reply: %+v gone=%v err=%v", raw, gone, err)
	}
	for what, msgs := range map[string][][]byte{
		"empty":          nil,
		"two messages":   {linkMsg(7, unix.IFF_UP, "eth0", 6), linkMsg(7, unix.IFF_UP, "eth0", 6)},
		"another device": {linkMsg(8, unix.IFF_UP, "eth1", 6)},
		"no operstate":   {linkMsg(7, unix.IFF_UP, "eth0")},
		"short":          {{1, 2, 3}},
	} {
		reply(msgs, nil)
		if _, gone, err := readLinkOper(7); gone || err == nil {
			t.Errorf("%s reply: gone=%v err=%v, want an error and not gone", what, gone, err)
		}
	}
	reply(nil, syscall.EMFILE)
	if _, gone, err := readLinkOper(7); gone || !errors.Is(err, syscall.EMFILE) {
		t.Errorf("EMFILE: gone=%v err=%v", gone, err)
	}

	// What the monitor makes of them.
	r := linkRunner()
	t0 := time.Unix(1_700_000_000, 0)
	now := t0
	linkClock(t, func() time.Time { return now })
	r.linkSeen(7, rawLink("eth0", true), t0)
	reply(nil, nil)
	now = t0.Add(time.Second)
	if !r.linkRead(7, false) {
		t.Fatal("an empty reply was not a failed read")
	}
	if s, _ := r.Link("eth0"); s.State != LinkStateUnknown || s.Reason != LinkReasonUnreadable {
		t.Fatalf("after an empty reply: %+v, want unknown, unreadable", s)
	}
	if o, _ := r.linkObservationOf("eth0"); o.Gone {
		t.Fatal("an empty reply latched the port gone")
	}
	reply(nil, fmt.Errorf("netlink: %w", unix.ENODEV))
	if _, gone, err := readLinkOper(7); !gone || err != nil {
		t.Fatalf("ENODEV: gone=%v err=%v", gone, err)
	}
	now = t0.Add(2 * time.Second)
	if r.linkRead(7, false) {
		t.Fatal("ENODEV was a failed read")
	}
	if s, _ := r.Link("eth0"); s.State != LinkStateDown || s.Reason != LinkReasonGone || !s.Since.Equal(t0.Add(2*time.Second)) {
		t.Fatalf("after ENODEV: %+v, want down, gone", s)
	}
	reply([][]byte{linkMsg(7, unix.IFF_UP, "eth0", byte(netlink.OperUp))}, nil) // something at the index again
	now = t0.Add(3 * time.Second)
	r.linkRead(7, false)
	if s, _ := r.Link("eth0"); s.State != LinkStateDown || s.Reason != LinkReasonGone {
		t.Fatalf("after the index answered again: %+v, want it to stay gone", s)
	}
}

// A deletion the kernel announces is read up: the port is gone when the read
// finds no device, and also when it finds one, which is then another device
// at the port's index.
func TestLinkDeletionAnnounced(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
	r := fakeMonitor(t, k)
	k.set(func() { delete(k.dev, 7) })
	k.notify(linkUpdate(unix.RTM_DELLINK, 7, netlink.OperUp))
	eventually(t, "gone", func() bool { s, _ := r.Link("eth0"); return s.State == LinkStateDown && s.Reason == LinkReasonGone })
	if notes := r.DrainNotices(); len(notes) != 1 || notes[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("notes %+v, want the down", notes)
	}

	k = newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true), linkMark: rawLink("mark0", true)})
	r = fakeMonitor(t, k)
	k.notify(linkUpdate(unix.RTM_DELLINK, 7, netlink.OperUp)) // deleted, and the index taken again before the read
	eventually(t, "gone with the index in use", func() bool { s, _ := r.Link("eth0"); return s.State == LinkStateDown && s.Reason == LinkReasonGone })
	n := k.readsOf(7)
	k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
	k.processed(t)
	if k.readsOf(7) != n {
		t.Fatal("a port that is gone was read again")
	}
}

// A read that fails leaves the port unknown and what was read before as it
// was: the reading, its time, and the time of the last read that worked.
func TestLinkUnreadableKeepsTheLastRead(t *testing.T) {
	r := linkRunner()
	t0 := time.Unix(1_700_000_000, 0)
	if o, ok := r.linkObservationOf("eth0"); !ok || o.Read || !o.LastGoodAt.IsZero() || o.Index != 7 || o.Dev != "eth0" {
		t.Fatalf("before any read: %+v %v", o, ok)
	}
	if _, ok := r.linkObservationOf("other0"); ok {
		t.Fatal("an observation of a device that is no port")
	}
	r.linkSeen(7, rawLink("eth0", true), t0)
	r.linkUnreadable(7, t0.Add(time.Second), syscall.EMFILE)
	r.linkUnreadable(7, t0.Add(2*time.Second), syscall.EMFILE)
	o, _ := r.linkObservationOf("eth0")
	if !o.Unreadable || !o.Read || !o.LastGoodAt.Equal(t0) || !o.ObservedAt.Equal(t0.Add(2*time.Second)) || o.ReadErrors != 2 {
		t.Fatalf("after two failed reads: %+v", o)
	}
	if s, _ := r.Link("eth0"); s.State != LinkStateUnknown || s.Reason != LinkReasonUnreadable {
		t.Fatalf("link %+v, want unknown, unreadable", s)
	}
	r.linkSeen(7, rawLink("eth0", true), t0.Add(3*time.Second))
	o, _ = r.linkObservationOf("eth0")
	if o.Unreadable || !o.LastGoodAt.Equal(t0.Add(3*time.Second)) || !o.ObservedAt.Equal(t0.Add(3*time.Second)) || o.ReadErrors != 2 {
		t.Fatalf("after a read that worked: %+v", o)
	}
	if s, _ := r.Link("eth0"); s.State != LinkStateUp || !s.Since.Equal(t0) {
		t.Fatalf("link %+v, want up since the first read", s)
	}
	if notes := r.DrainNotices(); len(notes) != 0 {
		t.Fatalf("notes %+v: nothing changed", notes)
	}
}

// Every device is read again periodically: a change no notification told of
// is found.
func TestLinkReconciled(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
	linkReconcileEvery = 20 * time.Millisecond
	r := fakeMonitor(t, k)
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	eventually(t, "down with no notification", func() bool { st, _, _ := linkOf(r, "eth0"); return st == "down" })
	if notes := r.DrainNotices(); len(notes) != 1 || notes[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("notes %+v, want the down", notes)
	}
}

// With no subscription at all (the kernel refuses it) the periodic read is
// what there is, and it is enough.
func TestLinkReconciledWithoutSubscription(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
	k.subErr = syscall.ENOBUFS
	linkReconcileEvery = 20 * time.Millisecond
	r := fakeMonitor(t, k)
	if st, _, _ := linkOf(r, "eth0"); st != "up" {
		t.Fatalf("at start: %q", st)
	}
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	eventually(t, "down with no subscription", func() bool { st, _, _ := linkOf(r, "eth0"); return st == "down" })
}

// A subscription that is lost is a read of every device at once: not after
// the next subscription, which here never comes.
func TestLinkReadWhenSubscriptionLost(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
	r := fakeMonitor(t, k)
	k.set(func() { // the change whose notification the overflow lost
		k.dev[7] = rawLink("eth0", false)
		k.subErr = syscall.ENOBUFS
	})
	k.lose()
	eventually(t, "down after the subscription was lost", func() bool { st, _, _ := linkOf(r, "eth0"); return st == "down" })
	if n := k.subscriptions(); n != 1 {
		t.Fatalf("%d subscriptions: the read waited for a new one", n)
	}
}

// A subscription that is lost is made again, and every device read after it:
// a change made while there was none, after the read that followed the loss,
// is found by that read, with no notification of it ever sent.
//
// The read that follows the loss has to be answered before the device is
// changed, not merely begun: a read that has begun has not looked at the
// device yet, and would find the change itself, with no read after the
// subscription at all. Once it is answered nothing reads the device until
// there is a subscription again (no periodic read here, and a subscription
// that is refused reads nothing), so the read after subscribing is the only
// one that can find it.
func TestLinkResubscribed(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
	linkResubscribeEvery = 5 * time.Millisecond
	r := fakeMonitor(t, k)
	n := k.toldOf(7)
	k.set(func() { k.subErr = syscall.ENOBUFS }) // no new subscription yet
	k.lose()
	eventually(t, "read when the subscription was lost", func() bool { return k.toldOf(7) > n })
	if st, _, _ := linkOf(r, "eth0"); st != "up" {
		t.Fatalf("after the subscription was lost: %q", st)
	}
	var begun int
	k.set(func() { // with no subscription: nobody is told
		if k.reads[7] != k.told[7] {
			t.Errorf("a read of the device is under way as it changes: %d begun, %d answered", k.reads[7], k.told[7])
		}
		begun = k.reads[7]
		k.dev[7] = rawLink("eth0", false)
		k.subErr = nil
	})
	eventually(t, "subscribed again", func() bool { return k.subscriptions() == 2 })
	eventually(t, "down, read after subscribing again", func() bool { st, _, _ := linkOf(r, "eth0"); return st == "down" })
	if k.readsOf(7) <= begun {
		t.Fatalf("down with no read begun after the device changed")
	}
}

// A renamed device is the same device: the port follows it, and knows both
// names.
func TestLinkRenameKeepsTheWatch(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true)})
	r := fakeMonitor(t, k)
	_, since, _ := linkOf(r, "eth0")
	k.set(func() { k.dev[7] = rawLink("wan0", true) })
	k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
	eventually(t, "the new name", func() bool { o, _ := r.linkObservationOf("eth0"); return o.DevNow == "wan0" })
	if o, _ := r.linkObservationOf("eth0"); o.Gone || o.Dev != "eth0" || o.Index != 7 {
		t.Fatalf("after a rename: %+v", o)
	}
	if s, ok := r.Link("eth0"); !ok || s.State != LinkStateUp || !s.Since.Equal(since) {
		t.Fatalf("after a rename: %+v, want up as before", s)
	}
	k.set(func() { k.dev[7] = rawLink("wan0", false) })
	k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperDown))
	eventually(t, "down under the new name", func() bool { st, _, _ := linkOf(r, "eth0"); return st == "down" })
	if notes := r.DrainNotices(); len(notes) != 1 || notes[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("notes %+v, want the one down", notes)
	}
}

// A device is up only when it is administratively up and its operstate is up
// or unknown, and a device set down is down as it was, with no reason shown
// in Link: a second way of being down after it changes nothing.
func TestLinkRawUp(t *testing.T) {
	for _, c := range []struct {
		raw linkRaw
		up  bool
	}{
		{linkRaw{flags: unix.IFF_UP, oper: netlink.OperUp}, true},
		{linkRaw{flags: unix.IFF_UP, oper: netlink.OperUnknown}, true},
		{linkRaw{flags: unix.IFF_UP, oper: netlink.OperDown}, false},
		{linkRaw{flags: unix.IFF_UP, oper: netlink.OperDormant}, false},
		{linkRaw{flags: unix.IFF_UP, oper: netlink.OperTesting}, false},
		{linkRaw{flags: unix.IFF_UP, oper: netlink.OperLowerLayerDown}, false},
		{linkRaw{flags: unix.IFF_UP, oper: netlink.OperNotPresent}, false},
		{linkRaw{oper: netlink.OperDown}, false},
		{linkRaw{oper: netlink.OperUp}, false}, // the kernel never says so; the flag wins
	} {
		if up := c.raw.up(); up != c.up {
			t.Errorf("%+v: up=%v, want %v", c.raw, up, c.up)
		}
	}
	r := linkRunner()
	t0 := time.Unix(1_700_000_000, 0)
	r.linkSeen(7, rawLink("eth0", true), t0)
	r.linkSeen(7, linkRaw{dev: "eth0", oper: netlink.OperDown}, t0.Add(time.Second)) // ip link set eth0 down
	if s, _ := r.Link("eth0"); s != (LinkStatus{State: LinkStateDown, Since: t0.Add(time.Second)}) {
		t.Fatalf("set down: %+v, want down with no reason", s)
	}
	r.linkSeen(7, rawLink("eth0", false), t0.Add(2*time.Second)) // set up, no carrier: still down, no change
	if s, _ := r.Link("eth0"); !s.Since.Equal(t0.Add(time.Second)) {
		t.Fatalf("since %v moved with the reason", s.Since)
	}
	if notes := r.DrainNotices(); len(notes) != 1 {
		t.Fatalf("notes %+v, want the one down", notes)
	}
}

// What a runner hands on of a port's link is of the device it read: the next
// runner, when it opened another device under the port's name, keeps the
// event stream and not the old device's time.
func TestLinkCarryIsOfTheDevice(t *testing.T) {
	r := linkRunner()
	t0 := time.Unix(1_700_000_000, 0)
	r.linkSeen(7, rawLink("eth0", true), t0)
	carry, owed := r.linkHandOver()
	if !carry["eth0"].id.same(linkNetdev(7)) {
		t.Fatalf("carried %+v, want the device's index", carry)
	}
	same := linkRunner()
	same.takeLinkCarry(carry, owed)
	same.linkSeen(7, rawLink("eth0", true), t0.Add(time.Hour))
	if _, since, _ := linkOf(same, "eth0"); !since.Equal(t0) {
		t.Fatalf("the same device: since %v, want %v", since, t0)
	}
	other := netdevRunner(map[int]*linkWatch{9: {name: "eth0", driver: "afpacket", index: 9, dev: "eth0"}})
	other.takeLinkCarry(carry, owed)
	other.linkSeen(9, rawLink("eth0", true), t0.Add(time.Hour))
	if _, since, _ := linkOf(other, "eth0"); !since.Equal(t0.Add(time.Hour)) {
		t.Fatalf("another device under the name: since %v, want its own first reading", since)
	}
	if notes := other.DrainNotices(); len(notes) != 0 {
		t.Fatalf("notes %+v: up was the last the stream was given", notes)
	}
	down := netdevRunner(map[int]*linkWatch{9: {name: "eth0", driver: "afpacket", index: 9, dev: "eth0"}})
	down.takeLinkCarry(carry, owed)
	down.linkSeen(9, rawLink("eth0", false), t0.Add(time.Hour))
	if notes := down.DrainNotices(); len(notes) != 1 || notes[0] != (LinkChange{"eth0", "afpacket", false}) {
		t.Fatalf("notes %+v: the stream is the port's, and it had up", notes)
	}
}

// A device that was deleted hands nothing of its reading to what the next
// runner opens, though that has its name and its index: the replacement's
// link is since its own first reading. The event stream is the port's and
// goes on: it had the down.
func TestLinkGoneIsNotCarried(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	gone := func() (map[string]linkCarried, []LinkChange) {
		r := linkRunner()
		r.linkSeen(7, rawLink("eth0", true), t0)
		r.linkDeleted(7, t0.Add(100*time.Millisecond)) // noted: the stream has down
		r.DrainNotices()
		return r.linkHandOver()
	}
	carry, owed := gone()
	if c := carry["eth0"]; !c.gone || !c.id.same(linkNetdev(7)) || c.up || c.noted {
		t.Fatalf("carried %+v, want the device at 7, gone, down, down noted", c)
	}
	opened := t0.Add(10 * time.Second)

	down := linkRunner() // the same name, the same index
	down.takeLinkCarry(carry, owed)
	down.linkSeen(7, rawLink("eth0", false), opened)
	if s, _ := down.Link("eth0"); s != (LinkStatus{State: LinkStateDown, Since: opened}) {
		t.Fatalf("the replacement, down: %+v, want down since its own first reading (%v) and not gone", s, opened)
	}
	if notes := down.DrainNotices(); len(notes) != 0 {
		t.Fatalf("notes %+v: down was the last the stream was given", notes)
	}
	// And what it hands on in turn is its own, of a device that is there.
	next, _ := down.linkHandOver()
	if c := next["eth0"]; c.gone || !c.since.Equal(opened) {
		t.Fatalf("the replacement carried %+v, want its own reading, not gone", c)
	}
	same := linkRunner()
	same.takeLinkCarry(next, nil)
	same.linkSeen(7, rawLink("eth0", false), opened.Add(time.Hour))
	if s, _ := same.Link("eth0"); !s.Since.Equal(opened) {
		t.Fatalf("the replacement across a restart: since %v, want %v", s.Since, opened)
	}

	up := linkRunner()
	up.takeLinkCarry(carry, owed)
	up.linkSeen(7, rawLink("eth0", true), opened)
	if s, _ := up.Link("eth0"); s != (LinkStatus{State: LinkStateUp, Since: opened}) {
		t.Fatalf("the replacement, up: %+v, want up since %v", s, opened)
	}
	if notes := up.DrainNotices(); len(notes) != 1 || notes[0] != (LinkChange{"eth0", "afpacket", true}) {
		t.Fatalf("notes %+v: the stream had down, and the port is up", notes)
	}
	up.stopLinkMonitor()

	// A runner that never read its device hands on what it was handed, the
	// deletion with it.
	unread := linkRunner()
	unread.takeLinkCarry(carry, owed)
	unread.linkUnreadable(7, opened, syscall.EMFILE)
	again, _ := unread.linkHandOver()
	if c := again["eth0"]; !c.gone {
		t.Fatalf("handed on by a runner that read nothing: %+v, want it still gone", c)
	}
	last := linkRunner()
	last.takeLinkCarry(again, nil)
	last.linkSeen(7, rawLink("eth0", false), opened.Add(time.Minute))
	if s, _ := last.Link("eth0"); !s.Since.Equal(opened.Add(time.Minute)) {
		t.Fatalf("after a runner that read nothing: since %v, want the first reading (%v)", s.Since, opened.Add(time.Minute))
	}
}

// A reply cut short anywhere, or with any byte of it wrong, is an error or a
// reading, never a panic; cut short, it is always an error: every attribute
// has to be there whole, its padding too.
func TestLinkReplyMalformed(t *testing.T) {
	parse := func(what string, m []byte) (raw linkRaw, err error) {
		t.Helper()
		defer func() {
			if v := recover(); v != nil {
				t.Errorf("%s: linkReply panicked: %v", what, v)
				err = errors.New("panic")
			}
		}()
		return linkReply(7, [][]byte{m})
	}
	for _, name := range []string{"a", "ab", "abc", "abcd", "eth0", "a-name-of-15-ch"} { // every padding of the name
		whole := linkMsg(7, unix.IFF_UP, name, byte(netlink.OperUp))
		want := linkRaw{dev: name, flags: unix.IFF_UP, oper: netlink.OperUp}
		if raw, err := parse(name, whole); err != nil || raw != want {
			t.Fatalf("%s, whole: %+v %v", name, raw, err)
		}
		for n := range len(whole) {
			if raw, err := parse(fmt.Sprintf("%s cut to %d of %d bytes", name, n, len(whole)), whole[:n]); err == nil {
				t.Errorf("%s cut to %d of %d bytes: read as %+v, want an error", name, n, len(whole), raw)
			}
		}
		for i := range whole {
			for _, v := range []byte{0, 1, 3, 4, 5, 0x7f, 0xff} {
				m := slices.Clone(whole)
				m[i] = v
				_, _ = parse(fmt.Sprintf("%s with byte %d set to %#x", name, i, v), m)
			}
		}
	}
	// The last attribute without its padding, alone: what the library's
	// parser steps past the end of.
	whole := linkMsg(7, unix.IFF_UP, "eth0", byte(netlink.OperUp))
	if _, err := parse("no padding after the last attribute", whole[:len(whole)-1]); err == nil {
		t.Error("a last attribute without its padding was read")
	}
	if _, err := parse("bytes after the last attribute", append(slices.Clone(whole), 0, 0)); err == nil {
		t.Error("two bytes after the last attribute were read over")
	}
	// What the monitor makes of it: unknown, not a crash and not gone.
	old := linkRequest
	t.Cleanup(func() { linkRequest = old })
	linkRequest = func(int) ([][]byte, error) { return [][]byte{whole[:len(whole)-1]}, nil }
	r := linkRunner()
	if !r.linkRead(7, false) {
		t.Fatal("a malformed reply was not a failed read")
	}
	if s, _ := r.Link("eth0"); s.State != LinkStateUnknown || s.Reason != LinkReasonUnreadable {
		t.Fatalf("after a malformed reply: %+v, want unknown, unreadable", s)
	}
}

// What a read says is timed when that read is done, each by itself: a slow
// read does not put the time the round began on the ones after it.
func TestLinkReadsTimedEach(t *testing.T) {
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true), 8: rawLink("eth1", true)})
	t0 := time.Unix(1_700_000_000, 0)
	now := t0
	linkClock(t, func() time.Time { return now })
	done := map[int]time.Time{} // when the last read of each device was answered
	read := readOper
	readOper = func(i int) (linkRaw, bool, error) {
		now = now.Add(time.Second) // every read takes a second
		done[i] = now
		return read(i)
	}
	r := linkRunner()
	r.testWatch(&linkWatch{name: "eth1", driver: "afxdp", index: 8, dev: "eth1"})
	check := func(what string) {
		t.Helper()
		for i, name := range map[int]string{7: "eth0", 8: "eth1"} {
			if o, _ := r.linkObservationOf(name); !o.ObservedAt.Equal(done[i]) {
				t.Errorf("%s: %s observed at +%v, its read was answered at +%v", what, name, o.ObservedAt.Sub(t0), done[i].Sub(t0))
			}
		}
	}
	if r.linkReadAll(nil) {
		t.Fatal("a read failed")
	}
	check("a round")
	if done[7].Equal(done[8]) || now != t0.Add(2*time.Second) {
		t.Fatalf("the reads were answered at %v", done)
	}
	for i, name := range map[int]string{7: "eth0", 8: "eth1"} {
		if o, _ := r.linkObservationOf(name); !o.LastGoodAt.Equal(done[i]) {
			t.Errorf("%s last read well at +%v, want +%v", name, o.LastGoodAt.Sub(t0), done[i].Sub(t0))
		}
		if s, _ := r.Link(name); !s.Since.Equal(done[i]) {
			t.Errorf("%s up since +%v, want its own read (+%v)", name, s.Since.Sub(t0), done[i].Sub(t0))
		}
	}
	// The reads a notification asks for, one of them finding a change, and
	// one that fails.
	k.set(func() { k.dev[7] = rawLink("eth0", false) })
	if r.linkReadDirty(map[int]bool{7: false, 8: false}, nil) {
		t.Fatal("a read failed")
	}
	check("notified")
	if s, _ := r.Link("eth0"); s.State != LinkStateDown || !s.Since.Equal(done[7]) {
		t.Errorf("eth0 %+v, want down since its read (+%v)", s, done[7].Sub(t0))
	}
	good := done[8]
	k.set(func() { k.err[8] = syscall.EMFILE })
	if !r.linkReadDirty(map[int]bool{7: false, 8: false}, nil) {
		t.Fatal("no read failed")
	}
	check("a read that failed")
	if o, _ := r.linkObservationOf("eth1"); !o.LastGoodAt.Equal(good) {
		t.Errorf("eth1 last read well at +%v, want +%v: the failed read is not one", o.LastGoodAt.Sub(t0), good.Sub(t0))
	}
	// A deletion found by a read is since that read.
	k.set(func() {
		delete(k.err, 8)
		delete(k.dev, 8) // eth1 was up
	})
	r.linkReadAll(nil)
	if s, _ := r.Link("eth1"); s.Reason != LinkReasonGone || !s.Since.Equal(done[8]) {
		t.Errorf("eth1 %+v, want gone since its read (+%v)", s, done[8].Sub(t0))
	}
	r.stopLinkMonitor()
}

// A read of a device is bounded: its socket gives up after linkRequestTimeout
// (the library's would wait a minute), and the request made on it is answered
// by the kernel as before.
func TestLinkRequestBounded(t *testing.T) {
	old := linkRequestTimeout
	t.Cleanup(func() { linkRequestTimeout = old })
	linkRequestTimeout = 50 * time.Millisecond
	s, err := linkSocket()
	if err != nil {
		t.Skipf("netlink: %v", err)
	}
	defer s.Close()
	if send, recv := s.GetTimeouts(); send != linkRequestTimeout || recv != linkRequestTimeout {
		t.Fatalf("timeouts %v and %v, want %v", send, recv, linkRequestTimeout)
	}
	start := time.Now()
	_, _, err = s.Receive() // nothing was asked: nothing comes
	if took := time.Since(start); !errors.Is(err, unix.EAGAIN) || took < linkRequestTimeout || took > 5*time.Second {
		t.Fatalf("a receive with no answer: %v after %v, want EAGAIN after %v", err, took, linkRequestTimeout)
	}
	// Against the kernel: the loopback device, and an index it has no device at.
	linkRequestTimeout = old
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Skipf("no loopback device: %v", err)
	}
	raw, gone, err := readLinkOper(lo.Attrs().Index)
	if err != nil || gone || raw.dev != "lo" || raw.flags&unix.IFF_LOOPBACK == 0 {
		t.Fatalf("lo: %+v gone=%v err=%v, want the loopback device", raw, gone, err)
	}
	if _, gone, err := readLinkOper(1<<31 - 2); !gone || err != nil {
		t.Fatalf("an index with no device: gone=%v err=%v, want gone", gone, err)
	}
}

// The readings of one device end at the first runner that opens the port on
// another, though that runner reads nothing: a third runner, back on the
// first index, starts its own time. Through a runner that read nothing of the
// same device, they go on. The event stream is the port's either way.
func TestLinkCarryEndsAtAnotherDevice(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	at := func(index int) *Runner {
		return netdevRunner(map[int]*linkWatch{index: {name: "wan", driver: "afpacket", index: index, dev: "wan"}})
	}
	for _, tc := range []struct {
		what   string
		middle int       // the device the runner in the middle opened, and never read
		read   bool      // what it hands on is a reading
		since  time.Time // the third runner's, up at t0+2s on the first device
	}{
		{"the same device, unread", 7, true, t0},
		{"another device, unread", 9, false, t0.Add(2 * time.Second)},
	} {
		through := func() map[string]linkCarried {
			a := at(7)
			a.linkSeen(7, rawLink("wan", true), t0)
			b := at(tc.middle)
			b.takeLinkCarry(a.linkHandOver())
			b.linkUnreadable(tc.middle, t0.Add(time.Second), syscall.EMFILE)
			carry, _ := b.linkHandOver()
			return carry
		}
		carry := through()
		if c := carry["wan"]; !c.id.same(linkNetdev(tc.middle)) || c.read != tc.read || !c.noted || c.gone {
			t.Errorf("%s: handed on %+v, want index %d, read %v, up noted, not gone", tc.what, c, tc.middle, tc.read)
		}
		up := at(7)
		up.takeLinkCarry(carry, nil)
		up.linkSeen(7, rawLink("wan", true), t0.Add(2*time.Second))
		if s, _ := up.Link("wan"); s != (LinkStatus{State: LinkStateUp, Since: tc.since}) {
			t.Errorf("%s: %+v, want up since +%v", tc.what, s, tc.since.Sub(t0))
		}
		if notes := up.DrainNotices(); len(notes) != 0 {
			t.Errorf("%s: notes %+v: up was the last the stream was given", tc.what, notes)
		}
		// And what the third hands on is its own reading, of its device.
		next, _ := up.linkHandOver()
		if c := next["wan"]; !c.id.same(linkNetdev(7)) || !c.read || !c.since.Equal(tc.since) {
			t.Errorf("%s: the third runner handed on %+v, want its reading of 7 since +%v", tc.what, c, tc.since.Sub(t0))
		}
		down := at(7)
		down.takeLinkCarry(through(), nil)
		down.linkSeen(7, rawLink("wan", false), t0.Add(2*time.Second))
		if notes := down.DrainNotices(); len(notes) != 1 || notes[0] != (LinkChange{"wan", "afpacket", false}) {
			t.Errorf("%s: notes %+v: the stream is the port's, and it had up", tc.what, notes)
		}
		down.stopLinkMonitor()
	}
	// Two unread runners in a row on the other device hand on no reading
	// either, and their own index.
	c := linkCarried{linkReading: linkReading{up: true, since: t0}, noted: true, id: linkNetdev(7), read: true}
	if got := c.handedOn(linkNetdev(9)).handedOn(linkNetdev(9)); got != (linkCarried{noted: true, id: linkNetdev(9)}) {
		t.Errorf("handed on twice at 9: %+v", got)
	}
	if got := c.handedOn(linkNetdev(9)).handedOn(linkNetdev(7)); got.continues(linkNetdev(7)) || got.read {
		t.Errorf("handed on through 9 and back to 7: %+v, want no reading", got)
	}
}

// Stop waits for the read the monitor is in and no more: no read of a device
// is started once the stop is asked for, in a round of every device or of the
// notified ones.
func TestLinkStopStartsNoRead(t *testing.T) {
	const devices = 16
	for _, tc := range []struct {
		what  string
		round func(k *fakeKernel, wait func(what string, c <-chan struct{}), first, release chan struct{})
		held  int // the read of the round that is under way when Stop is asked for
	}{
		{"every device", func(k *fakeKernel, _ func(string, <-chan struct{}), _, _ chan struct{}) {
			k.lose() // the subscription is lost: every device is read at once
		}, 1},
		{"the notified devices", func(k *fakeKernel, wait func(string, <-chan struct{}), first, release chan struct{}) {
			// One notification, and while its read is held, one for every
			// device: they are all queued when the monitor comes back, and
			// are one round.
			k.notify(linkUpdate(unix.RTM_NEWLINK, 1, netlink.OperUp))
			wait("the first notified read", first)
			for i := 1; i <= devices; i++ {
				k.notify(linkUpdate(unix.RTM_NEWLINK, i, netlink.OperUp))
			}
			close(release)
		}, 2},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dev, w := map[int]linkRaw{}, map[int]*linkWatch{}
			for i := 1; i <= devices; i++ {
				name := fmt.Sprintf("eth%d", i)
				dev[i], w[i] = rawLink(name, true), &linkWatch{name: name, driver: "afpacket", index: i, dev: name}
			}
			k := newFakeKernel(t, dev)
			r := &Runner{}
			r.runLinkMonitor(w)
			t.Cleanup(r.stopLinkMonitor)
			eventually(t, "subscribed and read", func() bool {
				k.mu.Lock()
				defer k.mu.Unlock()
				for i := 1; i <= devices; i++ {
					if k.reads[i] < 2 { // the read at start and the monitor's own first
						return false
					}
				}
				return k.subs == 1
			})
			r.linkMu.Lock()
			stop := r.linkStop // closed when Stop is asked for
			r.linkMu.Unlock()
			wait := func(what string, c <-chan struct{}) {
				t.Helper()
				select {
				case <-c:
				case <-time.After(10 * time.Second):
					t.Fatalf("%s: not within 10 s", what)
				}
			}
			// The reads from here on, counted as they start. The one before
			// the round (the notified round has one) waits for the test; the
			// round's first waits for the stop to be asked for, so every read
			// counted after it started after that.
			var (
				mu      sync.Mutex
				started int
				first   = make(chan struct{})
				release = make(chan struct{})
				held    = make(chan struct{})
			)
			k.set(func() {
				k.hook = func(int) {
					mu.Lock()
					started++
					n := started
					mu.Unlock()
					switch {
					case n < tc.held:
						close(first)
						<-release
					case n == tc.held:
						close(held)
						<-stop
					}
				}
			})
			tc.round(k, wait, first, release)
			wait("the round's first read", held)
			stopped := make(chan struct{})
			go func() {
				defer close(stopped)
				r.stopLinkMonitor()
			}()
			wait("Stop, after the one read under way", stopped)
			mu.Lock()
			defer mu.Unlock()
			if started != tc.held {
				t.Fatalf("%d reads started after Stop was asked for, want none", started-tc.held)
			}
		})
	}
}

// A deletion the monitor was told of is not lost to a Stop that comes before
// the device is read: no read is started after the stop, and none is needed,
// since an announced deletion of a followed device is the port's own. Two
// ways it could be lost: the notification was taken, with others, and the
// stop came before that device's turn to be read; or it was still queued on
// the subscription, behind a read that was under way. Either way the runner
// hands the device on as gone, and the next one, which opens whatever is at
// that index now, starts its own reading.
func TestLinkStopKeepsAnnouncedDeletion(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	// handsOnGone is the hand-over of a runner that had eth0, on the device at
	// index, up since since, and what the next runner makes of it.
	handsOnGone := func(t *testing.T, r *Runner, index int, since time.Time) {
		t.Helper()
		carry, owed := r.linkHandOver()
		if c := carry["eth0"]; !c.gone || c.continues(linkNetdev(index)) {
			t.Fatalf("carried %+v: the deletion the monitor was told of is not in it", c)
		}
		if len(owed) != 1 || owed[0] != (LinkChange{"eth0", "afpacket", false}) {
			t.Fatalf("notes handed on %+v, want the down of the deletion", owed)
		}
		next, opened := netdevRunner(map[int]*linkWatch{index: {name: "eth0", driver: "afpacket", index: index, dev: "eth0"}}), since.Add(time.Hour)
		next.takeLinkCarry(carry, nil)
		next.linkSeen(index, rawLink("eth0", true), opened)
		if s, _ := next.Link("eth0"); s != (LinkStatus{State: LinkStateUp, Since: opened}) {
			t.Fatalf("the device opened at that index next: %+v, want up since its own first reading (%v)", s, opened)
		}
	}

	t.Run("taken and not read", func(t *testing.T) {
		read := readOper
		t.Cleanup(func() { readOper = read })
		readOper = func(i int) (linkRaw, bool, error) {
			t.Errorf("ifindex %d read after the stop", i)
			return linkRaw{}, false, syscall.EIO
		}
		r := linkRunner()
		r.testWatch(&linkWatch{name: "eth1", driver: "afpacket", index: 8, dev: "eth1"})
		r.testWatch(&linkWatch{name: "eth2", driver: "afpacket", index: 9, dev: "eth2"})
		r.testWatch(&linkWatch{name: "eth3", driver: "afpacket", index: 10, dev: "eth3"})
		for i, dev := range map[int]string{7: "eth0", 8: "eth1", 9: "eth2", 10: "eth3"} {
			r.linkSeen(i, rawLink(dev, true), t0)
		}
		dirty := map[int]bool{}
		r.linkHint(linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown), dirty)
		r.linkHint(linkUpdate(unix.RTM_NEWLINK, 8, netlink.OperDown), dirty) // a change: a hint to read, no more
		left := linkUpdate(unix.RTM_DELLINK, 9, netlink.OperDown)            // eth2 leaves a bridge: it lives on
		left.IfInfomsg.Family = unix.AF_BRIDGE
		r.linkHint(left, dirty)
		other := linkUpdate(unix.RTM_DELLINK, 10, netlink.OperDown) // not eth3's own message: a hint to read, no more
		other.IfInfomsg.Family = unix.AF_INET6
		r.linkHint(other, dirty)
		if len(dirty) != 3 || !dirty[7] || dirty[8] || dirty[10] {
			t.Fatalf("taken from the notifications: %v, want 7 deleted, and 8 and 10 to read", dirty)
		}
		stop := make(chan struct{})
		close(stop)
		r.linkReadDirty(dirty, stop)
		if len(dirty) != 0 {
			t.Fatalf("left after the round: %v", dirty)
		}
		for _, name := range []string{"eth1", "eth2", "eth3"} {
			if o, _ := r.linkObservationOf(name); o.Gone || !o.ObservedAt.Equal(t0) {
				t.Fatalf("%s: %+v, want it as it was last read", name, o)
			}
		}
		handsOnGone(t, r, 7, t0)
	})

	// stopped is a monitor following eth0, on the device at ifindex eth, and
	// the marker, stopped (by the hand-over the caller makes) while a read is
	// under way. Before the
	// round, one notified read of the marker is held while batch puts its
	// notifications on the subscription, so the monitor takes them together;
	// the first read of that batch (of which device, the caller is told) is
	// held until the stop is asked for, and behind puts its notifications on
	// the subscription while it is, where nothing takes them. after is the
	// reads begun after that one: there must be none.
	type stoppedMonitor struct {
		r     *Runner
		since time.Time
		held  int
		after func() int
	}
	stopped := func(t *testing.T, eth int, batch, behind []netlink.LinkUpdate) stoppedMonitor {
		t.Helper()
		k := newFakeKernel(t, map[int]linkRaw{eth: rawLink("eth0", true), linkMark: rawLink("mark0", true)})
		r := &Runner{}
		r.runLinkMonitor(map[int]*linkWatch{
			eth:      {name: "eth0", driver: "afpacket", index: eth, dev: "eth0"},
			linkMark: {name: "mark0", driver: "afpacket", index: linkMark, dev: "mark0"},
		})
		t.Cleanup(r.stopLinkMonitor)
		eventually(t, "subscribed and read", func() bool {
			return k.subscriptions() == 1 && k.toldOf(eth) >= 2 && k.toldOf(linkMark) >= 2
		})
		was, _ := r.Link("eth0")
		r.linkMu.Lock()
		stop := r.linkStop // closed when Stop is asked for
		r.linkMu.Unlock()
		var (
			mu      sync.Mutex
			begun   int
			heldIdx int
			first   = make(chan struct{})
			release = make(chan struct{})
			held    = make(chan struct{})
		)
		let := sync.OnceFunc(func() { close(release) })
		t.Cleanup(let) // before the monitor is stopped, if the test failed early
		k.set(func() {
			k.hook = func(i int) {
				mu.Lock()
				begun++
				n := begun
				if n == 2 {
					heldIdx = i
				}
				mu.Unlock()
				switch n {
				case 1:
					close(first)
					<-release
				case 2:
					close(held)
					<-stop
				}
			}
		})
		wait := func(what string, c <-chan struct{}) {
			t.Helper()
			select {
			case <-c:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: not within 10 s", what)
			}
		}
		k.notify(linkUpdate(unix.RTM_NEWLINK, linkMark, netlink.OperUp))
		wait("the read before the round", first)
		for _, u := range batch {
			k.notify(u)
		}
		let()
		wait("the round's first read", held)
		for _, u := range behind {
			k.notify(u)
		}
		mu.Lock()
		defer mu.Unlock()
		return stoppedMonitor{r: r, since: was.Since, held: heldIdx, after: func() int {
			mu.Lock()
			defer mu.Unlock()
			return begun - 2
		}}
	}

	mark := linkUpdate(unix.RTM_NEWLINK, linkMark, netlink.OperUp)
	// The deletion and a change of the marker are one batch, read in the order
	// of the index: with eth0 on a device after the marker, the marker's read
	// comes first and the stop finds eth0 not read; with eth0 before it, the
	// stop comes during the read of eth0, which was announced as deleted and is
	// gone whatever that read finds.
	for _, tc := range []struct {
		what      string
		eth, held int
	}{
		{"taken with others and not read", linkMark + 1, linkMark},
		{"taken with others, its read under way", 7, 7},
	} {
		t.Run(tc.what, func(t *testing.T) {
			m := stopped(t, tc.eth, []netlink.LinkUpdate{linkUpdate(unix.RTM_DELLINK, tc.eth, netlink.OperDown), mark}, nil)
			if m.held != tc.held {
				t.Fatalf("the read held is of ifindex %d, want %d: a round is read in the order of the index", m.held, tc.held)
			}
			handsOnGone(t, m.r, tc.eth, m.since)
			if n := m.after(); n != 0 {
				t.Fatalf("%d reads begun after Stop was asked for, want none", n)
			}
		})
	}

	t.Run("still queued", func(t *testing.T) {
		// The deletion, and the device made at that index after it, come
		// while the marker is read.
		m := stopped(t, 7, []netlink.LinkUpdate{mark},
			[]netlink.LinkUpdate{linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown), linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp)})
		if m.held != linkMark {
			t.Fatalf("the read held is of ifindex %d, want the marker", m.held)
		}
		handsOnGone(t, m.r, 7, m.since)
		if n := m.after(); n != 0 {
			t.Fatalf("%d reads begun after Stop was asked for, want none", n)
		}
	})

	// Leaving a bridge is an RTM_DELLINK too, of the membership, and so is
	// whatever another family says with one: only the device's own message
	// (AF_UNSPEC) is its deletion. Queued behind the read under way, the others
	// delete nothing.
	for what, family := range map[string]uint8{"a bridge's is not one": unix.AF_BRIDGE, "another family's is not one": unix.AF_INET6} {
		t.Run(what, func(t *testing.T) {
			left := linkUpdate(unix.RTM_DELLINK, 7, netlink.OperDown)
			left.IfInfomsg.Family = family
			m := stopped(t, 7, []netlink.LinkUpdate{mark}, []netlink.LinkUpdate{left})
			carry, owed := m.r.linkHandOver()
			if c := carry["eth0"]; c.gone || !c.continues(linkNetdev(7)) || !c.up || !c.since.Equal(m.since) || len(owed) != 0 {
				t.Fatalf("carried %+v, notes %+v: want the reading it had, of a device that is there", c, owed)
			}
			if n := m.after(); n != 0 {
				t.Fatalf("%d reads begun after Stop was asked for, want none", n)
			}
		})
	}
}
