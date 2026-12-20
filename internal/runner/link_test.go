package runner

import (
	"fmt"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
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
	if len(got) != 2 || *got[11] != (linkWatch{name: "p0", driver: "afpacket"}) || *got[12] != (linkWatch{name: "x0", driver: "afxdp"}) {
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
	return &Runner{linkWatches: map[int]*linkWatch{7: {name: "eth0", driver: "afpacket"}}}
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
	r.linkCarry = map[string]linkCarried{"eth0": {linkReading: linkReading{up: true, since: t0}, noted: true}}
	r.linkObserved(7, true, false, t0.Add(time.Hour))
	if _, since, _ := linkOf(r, "eth0"); !since.Equal(t0) {
		t.Fatalf("unchanged across the restart, since %v, want %v", since, t0)
	}
	if n := r.DrainNotices(); len(n) != 0 {
		t.Fatalf("no change noted: %+v", n)
	}
	r = linkRunner()
	r.linkCarry = map[string]linkCarried{"eth0": {linkReading: linkReading{up: true, since: t0}, noted: true}}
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
	time.Sleep(linkNoteGap + 200*time.Millisecond)
	if n := r.DrainNotices(); len(n) != 1 || n[0] != (LinkChange{"eth0", "afpacket", true}) {
		t.Fatalf("after the burst: notes %+v, want the state it was left in (up)", n)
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
	r.runLinkMonitor(map[int]*linkWatch{idx: {name: "p0", driver: "afpacket"}})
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

	// Renamed while up: still the port's device, followed under its new name.
	if err := netlink.LinkSetName(link(a), renamed); err != nil {
		t.Fatal(err)
	}
	set(b, false)
	want("peer down after a rename", false)
	set(b, true)
	want("peer up after a rename", true)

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
	stays("after leaving a bridge", true)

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
// that passes (out of file descriptors) leaves no notification to say so.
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
	readOper = func(i int) (netlink.LinkOperState, bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if fails > 0 {
			fails--
			return 0, false, syscall.EMFILE
		}
		return readLinkOper(i)
	}
	t.Cleanup(func() { readOper = readLinkOper })
	r := &Runner{}
	r.runLinkMonitor(map[int]*linkWatch{l.Attrs().Index: {name: "p0", driver: "afpacket"}})
	t.Cleanup(r.stopLinkMonitor)
	if st, _, _ := linkOf(r, "p0"); st != "unknown" {
		t.Fatalf("after a failed read: %q, want unknown", st)
	}
	for deadline := time.Now().Add(6 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if st, _, _ := linkOf(r, "p0"); st == "up" {
			return
		}
		if time.Now().After(deadline) {
			st, _, _ := linkOf(r, "p0")
			t.Fatalf("still %q: the failed read was not retried", st)
		}
	}
}

// A read that fails is not a change: no event, and the port keeps its reading
// and time for when a read works again.
func TestLinkUnreadableIsNoChange(t *testing.T) {
	r := linkRunner()
	t0 := time.Unix(1_700_000_000, 0)
	r.linkObserved(7, true, false, t0)
	r.linkUnreadable(7)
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
		"eth0": {linkReading: linkReading{up: true, since: t0}, noted: true},
		"old0": {linkReading: linkReading{up: true, since: t0}, noted: true}, // removed by this runner's config
	}
	r.linkUnreadable(7) // eth0 never read: its carry goes on
	carry, _ := r.linkHandOver()
	if _, ok := carry["old0"]; ok {
		t.Fatalf("a removed port's link was carried: %+v", carry)
	}
	if c, ok := carry["eth0"]; !ok || !c.since.Equal(t0) {
		t.Fatalf("eth0, followed and unread, lost its carry: %+v", carry)
	}
}
