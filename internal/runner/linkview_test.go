package runner

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// LinkReading is the raw reading of a port, whatever its source: up or down as the last read said it (with the PMD's
// speed while up), unknown again for a read that fails and once the monitor
// stops. A hook set by OnLinkChange rings for every change of it, and for
// nothing else.
func TestLinkReadingAndItsBell(t *testing.T) {
	newOperClock(t)
	f := &fakeSource{}
	r := polled(t, linkSrcPMD, pciA, f, nil, time.Time{})
	var rings atomic.Int32
	remove := r.OnLinkChange(func() { rings.Add(1) })
	read := func(what string, wantUp, wantKnown bool, wantSpeed uint32, wantRings int32) {
		t.Helper()
		if up, known, speed := r.LinkReading("d0"); up != wantUp || known != wantKnown || speed != wantSpeed {
			t.Fatalf("%s: up %v known %v speed %d, want %v %v %d", what, up, known, speed, wantUp, wantKnown, wantSpeed)
		}
		// The API's one read of a port has the same speed (PortStateOf).
		if p := r.PortStateOf("d0"); p.SpeedMbps != wantSpeed || (p.LinkOK && p.Link.State == LinkStateUp) != wantUp {
			t.Fatalf("%s: PortStateOf %+v, want up %v speed %d", what, p, wantUp, wantSpeed)
		}
		if n := rings.Load(); n != wantRings {
			t.Fatalf("%s: the hook rang %d times, want %d", what, n, wantRings)
		}
	}
	read("the first read, as the monitor starts", false, true, 0, 0)
	f.mu.Lock()
	f.up, f.speed = true, 10000
	f.mu.Unlock()
	r.pollRound(nil)
	read("read up", true, true, 10000, 1)
	r.pollRound(nil)
	read("read up again", true, true, 10000, 1)
	f.set(false, 0, nil)
	r.pollRound(nil)
	read("read down", false, true, 0, 2)
	f.set(false, 0, errors.New("no answer"))
	r.pollRound(nil)
	read("a read that failed", false, false, 0, 3)
	f.set(true, 0, nil)
	r.pollRound(nil)
	read("read up after the failure", true, true, 10000, 4) // readable again, and up: one round, one ring
	if _, known, _ := r.LinkReading("nosuch"); known {
		t.Fatal("a port the monitor does not follow has a known reading")
	}
	remove()
	f.set(false, 0, nil)
	r.pollRound(nil)
	if n := rings.Load(); n != 4 {
		t.Fatalf("a removed hook rang: %d", n)
	}
	r.stopLinkMonitor()
	read("monitor stopped", false, false, 0, 4)
}

// A dpdk PMD, a memif and a vhost-user port each have their link changes
// noted by the runner, once per change, like a netdev's: the event stream's
// one publisher of a port's link. A read that only repeats what was read, or
// that fails, notes nothing.
func TestLinkPolledChangesAreNotedOnce(t *testing.T) {
	for _, tc := range []struct {
		src    linkSource
		id     linkIdentity
		driver string
	}{
		{linkSrcPMD, pciA, "dpdk"},
		{linkSrcMemif, memifA, "memif"},
		{linkSrcVhost, vhostA, "vhostuser"},
	} {
		t.Run(tc.src.String(), func(t *testing.T) {
			c := newOperClock(t)
			f := &fakeSource{up: true, gen: 1}
			r := polled(t, tc.src, tc.id, f, nil, time.Time{})
			r.linkMu.Lock()
			r.linkWatches["d0"].driver = tc.driver
			r.linkMu.Unlock()
			links := func() []LinkChange {
				var out []LinkChange
				for _, n := range r.DrainNotices() {
					if l, ok := n.(LinkChange); ok {
						out = append(out, l)
					}
				}
				return out
			}
			if got := links(); len(got) != 0 {
				t.Fatalf("the first read noted %+v: a runner that starts did not see a change", got)
			}
			step := func(up bool, err error, want []LinkChange) {
				t.Helper()
				c.advance(2 * linkNoteGap)
				f.set(up, 1, err)
				r.pollRound(nil)
				r.pollRound(nil)
				if got := links(); !slices.Equal(got, want) {
					t.Fatalf("up %v err %v: noted %+v, want %+v", up, err, got, want)
				}
			}
			step(false, nil, []LinkChange{{Interface: "d0", Driver: tc.driver, Up: false}})
			step(false, nil, nil)
			step(false, errors.New("no answer"), nil)
			step(true, nil, []LinkChange{{Interface: "d0", Driver: tc.driver, Up: true}})
		})
	}
}

// setLinkReading gives r a raw reading of the port name from a source src, as
// if its monitor had read it now: what LinkReading answers.
func setLinkReading(r *Runner, name string, src linkSource, up bool) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if r.linkWatches == nil {
		r.linkWatches = map[string]*linkWatch{}
	}
	w := r.linkWatches[name]
	if w == nil {
		w = &linkWatch{name: name, src: src}
		r.linkWatches[name] = w
	}
	w.read, w.unreadable = true, false
	r.linkRecordLocked(w, up, linkNow())
}

// clearLinkReading makes the reading of the port name unknown, as a read
// that failed does.
func clearLinkReading(r *Runner, name string) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	r.linkWatches[name].unreadable = true
}
