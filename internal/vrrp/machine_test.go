package vrrp

import (
	"math/rand"
	"net/netip"
	"testing"
	"time"
)

var t0 = time.Unix(1_000_000, 0)

const ms = time.Millisecond

func at(d time.Duration) time.Time { return t0.Add(d) }

// backup4 is a router that does not own the address: 192.0.2.<host>.
func backup4(host, prio uint8) Config {
	return Config{VRID: 10, Priority: prio, Source: netip.AddrFrom4([4]byte{192, 0, 2, host}), Addrs: addrs("192.0.2.1")}
}

func adv(prio uint8) Advert {
	return Advert{Version: 3, VRID: 10, Priority: prio, Interval: time.Second, Addrs: addrs("192.0.2.1")}
}

func kinds(acts []Action) string {
	s := ""
	for _, a := range acts {
		switch {
		case a.Kind == Announce:
			s += "N"
		case a.Advert.Priority == 0:
			s += "0"
		default:
			s += "A"
		}
	}
	return s
}

func wantState(t *testing.T, i *Instance, s State) {
	t.Helper()
	if i.State() != s {
		t.Fatalf("state %v, want %v", i.State(), s)
	}
}

func wantDeadline(t *testing.T, i *Instance, d time.Duration) {
	t.Helper()
	got, ok := i.Deadline()
	if !ok || !got.Equal(at(d)) {
		t.Fatalf("deadline %v (%v), want %v", got.Sub(t0), ok, d)
	}
}

func wantOut(t *testing.T, i *Instance, want string) []Action {
	t.Helper()
	acts := i.Drain()
	if got := kinds(acts); got != want {
		t.Fatalf("sent %q, want %q", got, want)
	}
	return acts
}

func TestDefaults(t *testing.T) {
	i := New(Config{VRID: 1, Source: addr("192.0.2.2"), Addrs: addrs("192.0.2.1")})
	c := i.Config()
	if c.Version != 3 || c.Priority != 100 || c.Interval != time.Second || c.NoPreempt {
		t.Errorf("defaults %+v", c)
	}
	if _, ok := i.Deadline(); ok || i.State() != Init {
		t.Error("a new instance is not idle")
	}
	// Nothing happens to an instance that was not started.
	i.Advance(at(time.Hour))
	i.Receive(Advert{Version: 3, VRID: 1, Priority: 200, Interval: time.Second, Addrs: addrs("192.0.2.1")}, addr("192.0.2.3"), at(time.Hour))
	i.Shutdown(at(time.Hour))
	wantOut(t, i, "")
	if st := i.Status(); st.AdvertsRx != 0 || st.State != Init {
		t.Errorf("status %+v", st)
	}
	for s, w := range map[State]string{Init: "init", Backup: "backup", Active: "active"} {
		if s.String() != w {
			t.Errorf("%d prints %q", s, s.String())
		}
	}
}

// The router that owns the addresses is Active the moment it starts, and
// nothing another router says moves it.
func TestOwner(t *testing.T) {
	i := New(Config{VRID: 10, Priority: 255, Source: addr("192.0.2.1"), Addrs: addrs("192.0.2.1")})
	i.Start(at(0))
	wantState(t, i, Active)
	acts := wantOut(t, i, "AN")
	if a := acts[0].Advert; a.Priority != 255 || a.VRID != 10 || a.Version != 3 || a.Interval != time.Second || len(a.Addrs) != 1 {
		t.Errorf("first advertisement %+v", a)
	}
	wantDeadline(t, i, time.Second)

	// A second owner is not answered: the two would answer each other for
	// good.
	i.Receive(adv(255), addr("192.0.2.9"), at(100*ms))
	wantState(t, i, Active)
	wantOut(t, i, "")
	if st := i.Status(); st.OwnerDiscards != 1 || st.AdvertsRx != 0 {
		t.Errorf("counters %+v", st.Counters)
	}

	i.Start(at(200 * ms)) // a second Start is not a restart
	wantOut(t, i, "")
	wantDeadline(t, i, time.Second)
}

// A Backup that hears nobody takes over after three intervals and its skew:
// 3 s + (256-100)/256 s for the default priority.
func TestBackupTakesOver(t *testing.T) {
	i := New(backup4(2, 100))
	i.Start(at(0))
	wantState(t, i, Backup)
	wantOut(t, i, "")
	const down = 3*time.Second + 609375*time.Microsecond
	wantDeadline(t, i, down)
	if st := i.Status(); st.DownInterval != down || st.ActiveAddr.IsValid() {
		t.Errorf("status %+v", st)
	}

	i.Advance(at(down - time.Nanosecond))
	wantState(t, i, Backup)
	wantOut(t, i, "")

	i.Advance(at(down))
	wantState(t, i, Active)
	acts := wantOut(t, i, "AN")
	if acts[0].Advert.Priority != 100 {
		t.Errorf("advertised priority %d", acts[0].Advert.Priority)
	}
	wantDeadline(t, i, down+time.Second)
	st := i.Status()
	if st.BecameActive != 1 || st.ActiveAddr != addr("192.0.2.2") || st.ActivePriority != 100 || !st.Since.Equal(at(down)) {
		t.Errorf("status %+v", st)
	}
}

func TestSkewByPriority(t *testing.T) {
	for _, tc := range []struct {
		prio uint8
		want time.Duration
	}{
		{254, 3*time.Second + 2*time.Second/256},
		{200, 3*time.Second + 56*time.Second/256},
		{1, 3*time.Second + 255*time.Second/256},
	} {
		i := New(backup4(2, tc.prio))
		i.Start(at(0))
		wantDeadline(t, i, tc.want)
	}
}

func TestBackupHearsActive(t *testing.T) {
	i := New(backup4(2, 100))
	i.Start(at(0))

	// An equal or better router: the timer starts again.
	i.Receive(adv(100), addr("192.0.2.3"), at(time.Second))
	wantDeadline(t, i, time.Second+3609375*time.Microsecond)
	i.Receive(adv(200), addr("192.0.2.4"), at(2*time.Second))
	wantDeadline(t, i, 2*time.Second+3609375*time.Microsecond)
	st := i.Status()
	if st.ActiveAddr != addr("192.0.2.4") || st.ActivePriority != 200 || st.AdvertsRx != 2 {
		t.Errorf("status %+v", st)
	}

	// A lesser one is not heard: this router preempts, the timer runs on.
	i.Receive(adv(50), addr("192.0.2.5"), at(3*time.Second))
	wantDeadline(t, i, 2*time.Second+3609375*time.Microsecond)
	if st := i.Status(); st.ActiveAddr != addr("192.0.2.4") {
		t.Errorf("a lesser router became the known Active: %+v", st)
	}

	// The Active router says it is stopping: only the skew is left.
	i.Receive(adv(0), addr("192.0.2.4"), at(4*time.Second))
	wantDeadline(t, i, 4*time.Second+609375*time.Microsecond)
	if i.Status().PriorityZeroRx != 1 {
		t.Error("priority 0 not counted")
	}
	wantState(t, i, Backup)
	wantOut(t, i, "")
}

func TestNoPreempt(t *testing.T) {
	c := backup4(2, 200)
	c.NoPreempt = true
	i := New(c)
	i.Start(at(0))
	// A lesser router is Active; without preemption that is respected.
	i.Receive(adv(50), addr("192.0.2.5"), at(3*time.Second))
	wantDeadline(t, i, 3*time.Second+3*time.Second+56*time.Second/256)
	if i.Status().Preempt {
		t.Error("status says preempt")
	}

	// In place: with preempt on the same advertisement is ignored.
	i.SetPreempt(true)
	i.Receive(adv(50), addr("192.0.2.5"), at(4*time.Second))
	wantDeadline(t, i, 3*time.Second+3*time.Second+56*time.Second/256)
}

func active(t *testing.T, c Config) *Instance {
	t.Helper()
	i := New(c)
	i.Start(at(0))
	d, _ := i.Deadline()
	i.Advance(d)
	wantState(t, i, Active)
	i.Drain()
	return i
}

func TestActiveAdvertises(t *testing.T) {
	i := active(t, backup4(2, 100))
	start, _ := i.Deadline() // the second advertisement
	rel := func(d time.Duration) time.Time { return start.Add(d) }

	i.Advance(rel(-time.Nanosecond))
	wantOut(t, i, "")
	i.Advance(rel(0))
	wantOut(t, i, "A")

	// A late tick does not stretch the period.
	i.Advance(rel(time.Second + 50*ms))
	wantOut(t, i, "A")
	if d, _ := i.Deadline(); !d.Equal(rel(2 * time.Second)) {
		t.Errorf("after a late tick the next is due at +%v, want +2s", d.Sub(start))
	}

	// Away for ten intervals: one advertisement, not ten.
	i.Advance(rel(12 * time.Second))
	wantOut(t, i, "A")
	if d, _ := i.Deadline(); !d.Equal(rel(13 * time.Second)) {
		t.Errorf("after a stall the next is due at +%v, want +13s", d.Sub(start))
	}
	i.Advance(rel(12 * time.Second))
	wantOut(t, i, "")
	if got := i.Status().AdvertsTx; got != 4 {
		t.Errorf("%d advertisements counted, want 4", got)
	}
}

func TestActiveYields(t *testing.T) {
	// To a higher priority.
	i := active(t, backup4(2, 100))
	now, _ := i.Deadline()
	now = now.Add(-500 * ms)
	i.Receive(adv(101), addr("192.0.2.1"), now)
	wantState(t, i, Backup)
	wantOut(t, i, "")
	if d, _ := i.Deadline(); !d.Equal(now.Add(3609375 * time.Microsecond)) {
		t.Errorf("down timer %v", d.Sub(now))
	}
	if st := i.Status(); st.ActiveAddr != addr("192.0.2.1") || st.ActivePriority != 101 || !st.Since.Equal(now) {
		t.Errorf("status %+v", st)
	}

	// To the same priority from a greater address.
	i = active(t, backup4(2, 100))
	i.Receive(adv(100), addr("192.0.2.3"), now)
	wantState(t, i, Backup)

	// The comparison is of the whole address, as a number.
	i = active(t, backup4(2, 100))
	i.Receive(adv(100), addr("192.0.10.1"), now)
	wantState(t, i, Backup)
	i = active(t, backup4(200, 100))
	i.Receive(adv(100), addr("192.0.2.99"), now)
	wantState(t, i, Active)
}

func TestActiveStands(t *testing.T) {
	i := active(t, backup4(5, 100))
	last, _ := i.Deadline()
	last = last.Add(-time.Second) // when it became Active and advertised

	// A lesser router that thinks it is Active is told at once.
	i.Receive(adv(99), addr("192.0.2.9"), last.Add(500*ms))
	wantState(t, i, Active)
	acts := wantOut(t, i, "A")
	if acts[0].Advert.Priority != 100 {
		t.Errorf("answered with priority %d", acts[0].Advert.Priority)
	}
	// The regular timer is not moved by it.
	if d, _ := i.Deadline(); !d.Equal(last.Add(time.Second)) {
		t.Errorf("the answer moved the timer to %v", d.Sub(last))
	}

	// The same priority from a smaller address: also lesser.
	i.Receive(adv(100), addr("192.0.2.4"), last.Add(700*ms))
	wantState(t, i, Active)
	wantOut(t, i, "A")

	// But a flood of them is answered at most ten times an interval.
	for k := 0; k < 1000; k++ {
		i.Receive(adv(99), addr("192.0.2.9"), last.Add(700*ms+time.Duration(k)*200*time.Microsecond))
	}
	if n := len(i.Drain()); n != 1 {
		t.Errorf("1000 advertisements in the 200 ms after an answer were answered %d times, want 1", n)
	}

	// The other router stopping (it was never Active for us): advertise and
	// restart the timer.
	i.Receive(adv(0), addr("192.0.2.9"), last.Add(900*ms))
	wantOut(t, i, "A")
	if d, _ := i.Deadline(); !d.Equal(last.Add(1900 * ms)) {
		t.Errorf("timer after a priority 0: %v", d.Sub(last))
	}
}

func TestShutdown(t *testing.T) {
	i := active(t, backup4(2, 100))
	d, _ := i.Deadline()
	i.Shutdown(d.Add(-100 * ms))
	wantState(t, i, Init)
	acts := wantOut(t, i, "0")
	if a := acts[0].Advert; a.Priority != 0 || len(a.Addrs) != 1 || a.VRID != 10 {
		t.Errorf("leaving advertisement %+v", a)
	}
	if _, ok := i.Deadline(); ok {
		t.Error("a stopped instance has a deadline")
	}
	if st := i.Status(); st.PriorityZeroTx != 1 || st.AdvertsTx != 2 {
		t.Errorf("counters %+v", st.Counters)
	}
	i.Advance(d.Add(time.Hour))
	wantOut(t, i, "")

	// A Backup leaves without a word.
	b := New(backup4(2, 100))
	b.Start(at(0))
	b.Shutdown(at(time.Second))
	wantState(t, b, Init)
	wantOut(t, b, "")

	// And starts again from nothing: it has forgotten the Active router.
	b.Start(at(0))
	b.Receive(adv(200), addr("192.0.2.4"), at(time.Second))
	b.Shutdown(at(2 * time.Second))
	b.Start(at(10 * time.Second))
	if st := b.Status(); st.ActiveAddr.IsValid() || st.State != Backup {
		t.Errorf("after a restart: %+v", st)
	}
	wantDeadline(t, b, 10*time.Second+3609375*time.Microsecond)

	// Also its interval: a restart times out by this router's own again.
	fast := adv(200)
	fast.Interval = 100 * ms
	b.Receive(fast, addr("192.0.2.4"), at(11*time.Second))
	b.Shutdown(at(12 * time.Second))
	b.Start(at(20 * time.Second))
	wantDeadline(t, b, 20*time.Second+3609375*time.Microsecond)
}

// Version 3 carries the Active router's interval, and a Backup times it out
// by that, not by its own.
func TestIntervalFollowsActive(t *testing.T) {
	i := New(backup4(2, 100))
	i.Start(at(0))
	fast := adv(200)
	fast.Interval = 100 * ms
	i.Receive(fast, addr("192.0.2.4"), at(time.Second))
	want := 300*ms + 156*100*ms/256
	wantDeadline(t, i, time.Second+want)
	st := i.Status()
	if st.ActiveInterval != 100*ms || st.DownInterval != want || st.Interval != time.Second || st.IntervalMismatch != 1 {
		t.Errorf("status %+v", st)
	}
	// A priority 0 from it: the skew of the adopted interval.
	i.Receive(func() Advert { a := fast; a.Priority = 0; return a }(), addr("192.0.2.4"), at(2*time.Second))
	wantDeadline(t, i, 2*time.Second+156*100*ms/256)

	// When it takes over, it advertises at its own.
	d, _ := i.Deadline()
	i.Advance(d)
	wantState(t, i, Active)
	acts := wantOut(t, i, "AN")
	if acts[0].Advert.Interval != time.Second {
		t.Errorf("advertised interval %v", acts[0].Advert.Interval)
	}
	if nd, _ := i.Deadline(); !nd.Equal(d.Add(time.Second)) {
		t.Errorf("next advertisement in %v", nd.Sub(d))
	}
	if st := i.Status(); st.ActiveInterval != time.Second {
		t.Errorf("active interval %v after taking over", st.ActiveInterval)
	}

	// Yielding to a faster router adopts its interval too.
	i.Receive(fast, addr("192.0.2.4"), d.Add(10*ms))
	wantState(t, i, Backup)
	if nd, _ := i.Deadline(); !nd.Equal(d.Add(10*ms + want)) {
		t.Errorf("down timer after yielding: %v", nd.Sub(d))
	}
}

// An interval of zero on the wire is nobody's interval: the Backup keeps its
// own, and does not take over on the spot.
func TestZeroIntervalOnTheWire(t *testing.T) {
	i := New(backup4(2, 100))
	i.Start(at(0))
	zero := adv(200)
	zero.Interval = 0
	i.Receive(zero, addr("192.0.2.4"), at(time.Second))
	wantDeadline(t, i, time.Second+3609375*time.Microsecond)
	if st := i.Status(); st.ActiveInterval != time.Second || st.ActivePriority != 200 {
		t.Errorf("status %+v", st)
	}
}

// The owner drops what it hears, but not unheard: it takes the checksum form
// of the sender and tells a router that believes it is Active who is.
func TestOwnerHearsItsPeers(t *testing.T) {
	owner := Config{VRID: 10, Priority: 255, Source: addr("192.0.2.1"), Addrs: addrs("192.0.2.1")}
	i := New(owner)
	i.Start(at(0))
	wantOut(t, i, "AN")
	if i.Status().Pseudo {
		t.Fatal("an owner starts with the pseudo-header")
	}

	// A lesser router that believes it is Active, with the pseudo-header: it
	// may accept nothing else, and may never say so twice. The answer is
	// immediate, at 255, in its form, and the next one due does not move.
	a := adv(100)
	a.Pseudo = true
	i.Receive(a, addr("192.0.2.9"), at(300*ms))
	wantState(t, i, Active)
	acts := wantOut(t, i, "A")
	if got := acts[0].Advert; got.Priority != 255 || !got.Pseudo {
		t.Errorf("answered with %+v", got)
	}
	wantDeadline(t, i, time.Second)
	if st := i.Status(); !st.Pseudo || st.OwnerDiscards != 1 || st.AdvertsRx != 0 || st.AdvertsTx != 2 {
		t.Errorf("status %+v", st)
	}

	// Never more often than ten times an interval, whatever it hears.
	i.Receive(a, addr("192.0.2.9"), at(399*ms))
	wantOut(t, i, "")
	i.Receive(a, addr("192.0.2.9"), at(400*ms))
	wantOut(t, i, "A")
	i.Advance(at(time.Second))
	if acts := wantOut(t, i, "A"); !acts[0].Advert.Pseudo {
		t.Error("the periodic advertisement is in the other form")
	}

	// One advertisement of another router in the RFC's form: answered, and
	// the form stays. Any host can send one.
	b := adv(100)
	i.Receive(b, addr("192.0.2.8"), at(1300*ms))
	if acts := wantOut(t, i, "A"); !acts[0].Advert.Pseudo {
		t.Error("one advertisement in the RFC's form changed the form back")
	}

	// A router that says it is stopping was Active for someone: the same,
	// and its form says nothing.
	z := adv(0)
	i.Receive(z, addr("192.0.2.9"), at(1500*ms))
	if acts := wantOut(t, i, "A"); acts[0].Advert.Priority != 255 || !acts[0].Advert.Pseudo {
		t.Errorf("answered a priority 0 with %+v", acts[0].Advert)
	}
	if st := i.Status(); st.PriorityZeroRx != 0 || st.PriorityZeroTx != 0 {
		t.Errorf("counters %+v", st.Counters)
	}
	i.Advance(at(2 * time.Second))
	if acts := wantOut(t, i, "A"); !acts[0].Advert.Pseudo {
		t.Error("the periodic advertisement went back to the other form")
	}

	// That router claims again an interval after its first: it did not hear
	// the answer. The owner takes its form, and answers in it.
	i.Receive(b, addr("192.0.2.8"), at(2300*ms))
	if acts := wantOut(t, i, "A"); acts[0].Advert.Priority != 255 || acts[0].Advert.Pseudo {
		t.Errorf("the second claim was answered with %+v", acts[0].Advert)
	}

	// Not from the other version, which has no such form, and not from its
	// own advertisement come back: neither changes the form or is answered.
	v2 := Advert{Version: 2, VRID: 10, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}
	i.Receive(v2, addr("192.0.2.9"), at(2500*ms))
	a.Pseudo = true
	i.Receive(a, addr("192.0.2.1"), at(2500*ms))
	wantOut(t, i, "")
	if st := i.Status(); st.Pseudo || st.VersionMismatch != 1 || st.OwnSource != 1 || st.OwnerDiscards != 6 {
		t.Errorf("status %+v", st)
	}

	// IPv6 has one form.
	j := New(Config{VRID: 10, Priority: 255, Source: addr("fe80::1"), Addrs: addrs("fe80::1", "2001:db8::1")})
	j.Start(at(0))
	wantOut(t, j, "AN")
	a6 := Advert{Version: 3, VRID: 10, Priority: 100, Interval: time.Second, Addrs: addrs("fe80::1", "2001:db8::1"), Pseudo: true}
	j.Receive(a6, addr("fe80::9"), at(300*ms))
	wantState(t, j, Active)
	wantOut(t, j, "A")
	if j.Status().Pseudo {
		t.Error("an IPv6 owner took a checksum form")
	}

	// A version 2 owner answers too, and has no form to take.
	c := owner
	c.Version = 2
	k := New(c)
	k.Start(at(0))
	wantOut(t, k, "AN")
	v2.Pseudo = true
	k.Receive(v2, addr("192.0.2.9"), at(300*ms))
	if acts := wantOut(t, k, "A"); acts[0].Advert.Version != 2 || acts[0].Advert.Priority != 255 {
		t.Errorf("version 2 answered with %+v", acts[0].Advert)
	}
	if k.Status().Pseudo {
		t.Error("a version 2 owner took a checksum form")
	}
}

// Version 2 has no such thing: an advertisement with another interval is a
// misconfiguration and is dropped (RFC 3768 section 7.1).
func TestVersion2(t *testing.T) {
	c := backup4(2, 100)
	c.Version = 2
	i := New(c)
	i.Start(at(0))
	a := Advert{Version: 2, VRID: 10, Priority: 200, Interval: 2 * time.Second, Addrs: addrs("192.0.2.1")}
	i.Receive(a, addr("192.0.2.4"), at(time.Second))
	wantDeadline(t, i, 3609375*time.Microsecond)
	if st := i.Status(); st.IntervalMismatch != 1 || st.AdvertsRx != 0 {
		t.Errorf("counters %+v", st.Counters)
	}
	a.Interval = time.Second
	i.Receive(a, addr("192.0.2.4"), at(time.Second))
	wantDeadline(t, i, time.Second+3609375*time.Microsecond)

	// The other version is not ours to interpret.
	i.Receive(adv(250), addr("192.0.2.4"), at(2*time.Second))
	wantDeadline(t, i, time.Second+3609375*time.Microsecond)
	if st := i.Status(); st.VersionMismatch != 1 || st.AdvertsRx != 1 {
		t.Errorf("counters %+v", st.Counters)
	}

	d, _ := i.Deadline()
	i.Advance(d)
	acts := wantOut(t, i, "AN")
	if acts[0].Advert.Version != 2 {
		t.Errorf("advertised version %d", acts[0].Advert.Version)
	}
	// And a version 3 router ignores version 2.
	j := active(t, backup4(2, 100))
	j.Receive(Advert{Version: 2, VRID: 10, Priority: 250, Interval: time.Second, Addrs: addrs("192.0.2.1")}, addr("192.0.2.4"), d)
	wantState(t, j, Active)
	wantOut(t, j, "")
}

func TestReceiveFilters(t *testing.T) {
	i := active(t, backup4(2, 100))
	now, _ := i.Deadline()

	// Another virtual router.
	other := adv(250)
	other.VRID = 11
	i.Receive(other, addr("192.0.2.4"), now)
	// The other address family.
	i.Receive(adv(250), addr("fe80::1"), now)
	wantState(t, i, Active)
	if st := i.Status(); st.AdvertsRx != 0 {
		t.Errorf("counted %d", st.AdvertsRx)
	}

	// Its own advertisement, back from the wire: neither yielded to (equal
	// priority, equal address) nor answered.
	i.Receive(adv(100), addr("192.0.2.2"), now)
	i.Receive(adv(250), addr("192.0.2.2"), now)
	wantState(t, i, Active)
	wantOut(t, i, "")
	if st := i.Status(); st.OwnSource != 2 || st.AdvertsRx != 0 {
		t.Errorf("counters %+v", st.Counters)
	}

	// Another address list is worth a counter, and nothing more.
	wrong := adv(250)
	wrong.Addrs = addrs("192.0.2.77")
	i.Receive(wrong, addr("192.0.2.4"), now)
	wantState(t, i, Backup)
	if st := i.Status(); st.AddressMismatch != 1 || st.AdvertsRx != 1 {
		t.Errorf("counters %+v", st.Counters)
	}
	more := adv(250)
	more.Addrs = addrs("192.0.2.1", "192.0.2.77")
	i.Receive(more, addr("192.0.2.4"), now)
	i.Receive(adv(250), addr("192.0.2.4"), now)
	if st := i.Status(); st.AddressMismatch != 2 || st.AdvertsRx != 3 {
		t.Errorf("counters %+v", st.Counters)
	}
	// A list with one of our two addresses missing; the order does not matter.
	two := backup4(2, 100)
	two.Addrs = addrs("192.0.2.1", "192.0.2.77")
	j := New(two)
	j.Start(at(0))
	j.Receive(adv(250), addr("192.0.2.4"), at(ms))
	swapped := adv(250)
	swapped.Addrs = addrs("192.0.2.77", "192.0.2.1")
	j.Receive(swapped, addr("192.0.2.4"), at(2*ms))
	if st := j.Status(); st.AddressMismatch != 1 || st.AdvertsRx != 2 {
		t.Errorf("counters %+v", st.Counters)
	}
}

// The IPv4 checksum of version 3 has two forms in the field. A router takes
// the form of the router it defers to at once, and the form of a lesser one
// only when that one shows it does not hear this router.
func TestChecksumFormFollowsPeer(t *testing.T) {
	// A Backup takes the form of its Active Router, and takes over in it.
	i := New(backup4(2, 100))
	i.Start(at(0))
	if i.Status().Pseudo {
		t.Fatal("the default form is not the RFC's")
	}
	g := adv(200)
	g.Pseudo = true
	i.Receive(g, addr("192.0.2.9"), at(time.Second))
	if !i.Status().Pseudo {
		t.Fatal("a Backup did not take the form of its Active Router")
	}
	d, _ := i.Deadline()
	i.Advance(d)
	if acts := wantOut(t, i, "AN"); !acts[0].Advert.Pseudo {
		t.Error("took over in another form than the router it followed")
	}

	// An Active Router and a lesser router that claims with the
	// pseudo-header: taken from the first, answered in it.
	j := active(t, backup4(2, 100))
	jd, _ := j.Deadline() // the second advertisement
	rel := func(d time.Duration) time.Time { return jd.Add(d) }
	a := adv(50)
	a.Pseudo = true
	j.Receive(a, addr("192.0.2.9"), rel(-500*ms))
	if acts := wantOut(t, j, "A"); !acts[0].Advert.Pseudo || !j.Status().Pseudo {
		t.Fatal("the pseudo-header was not taken from the first claim of a lesser router")
	}
	// Back to the RFC's form is another matter. One advertisement of a
	// lesser router in it (any host can send one): answered, the form stays.
	r := adv(50)
	j.Receive(r, addr("192.0.2.9"), rel(0))
	if acts := wantOut(t, j, "A"); !acts[0].Advert.Pseudo || !j.Status().Pseudo {
		t.Fatal("one advertisement changed the form back")
	}
	// A second one from somewhere else is a first one from there.
	j.Receive(r, addr("192.0.2.8"), rel(500*ms))
	if acts := wantOut(t, j, "A"); !acts[0].Advert.Pseudo || !j.Status().Pseudo {
		t.Fatal("two advertisements of two routers changed the form back")
	}
	// And one long after the first proves nothing about that first.
	j.Receive(r, addr("192.0.2.8"), rel(3501*ms))
	if acts := wantOut(t, j, "A"); !acts[0].Advert.Pseudo || !j.Status().Pseudo {
		t.Fatal("a claim more than three intervals after the last changed the form back")
	}
	// The same router an interval later did not hear the answer: its form
	// is taken, and the answer is in it.
	j.Receive(r, addr("192.0.2.8"), rel(4501*ms))
	if acts := wantOut(t, j, "A"); acts[0].Advert.Pseudo || j.Status().Pseudo {
		t.Fatal("the form of a router that does not hear this one is not taken")
	}
	// It yields to a greater router and takes that one's form at once.
	g2 := adv(200)
	g2.Pseudo = true
	j.Receive(g2, addr("192.0.2.7"), rel(4600*ms))
	wantState(t, j, Backup)
	if !j.Status().Pseudo {
		t.Error("the form of the router it yielded to is not taken")
	}

	// A Backup that will preempt a lesser Active Router: the same rules,
	// before it takes over.
	k := New(backup4(2, 100))
	k.Start(at(0))
	k.Receive(a, addr("192.0.2.9"), at(time.Second))
	if !k.Status().Pseudo {
		t.Error("a Backup did not take the pseudo-header from the router it will preempt")
	}
	k.Receive(r, addr("192.0.2.9"), at(1500*ms))
	if !k.Status().Pseudo {
		t.Error("a Backup took the RFC's form back from one advertisement it ignores")
	}
	k.Receive(r, addr("192.0.2.9"), at(2500*ms))
	kd, _ := k.Deadline()
	k.Advance(kd)
	if acts := wantOut(t, k, "AN"); acts[0].Advert.Pseudo {
		t.Error("preempted a router in a form that router showed twice it does not send")
	}

	// Configured to start with the other form.
	c := backup4(2, 100)
	c.Pseudo = true
	m := active(t, c)
	md, _ := m.Deadline()
	m.Advance(md)
	if acts := wantOut(t, m, "A"); !acts[0].Advert.Pseudo {
		t.Error("Config.Pseudo is not used")
	}
}

// A configured form is the form, whatever is heard.
func TestChecksumFormFixed(t *testing.T) {
	c := backup4(2, 100)
	c.FixedForm = true
	i := New(c)
	i.Start(at(0))
	g := adv(200)
	g.Pseudo = true
	i.Receive(g, addr("192.0.2.9"), at(time.Second))
	if i.Status().Pseudo {
		t.Fatal("a fixed form followed the Active Router")
	}
	d, _ := i.Deadline()
	i.Advance(d)
	wantOut(t, i, "AN")
	a := adv(50)
	a.Pseudo = true
	for n := 1; n <= 4; n++ {
		i.Receive(a, addr("192.0.2.8"), d.Add(time.Duration(n)*time.Second-500*ms))
		i.Advance(d.Add(time.Duration(n) * time.Second))
	}
	for _, act := range i.Drain() {
		if act.Kind == SendAdvert && act.Advert.Pseudo {
			t.Fatal("a fixed form followed a lesser router")
		}
	}

	// In place: fixed to the other, then following again from there.
	i.SetForm(true, true)
	if !i.Status().Pseudo {
		t.Error("SetForm did not set the form")
	}
	i.SetForm(true, false)
	a.Pseudo = false
	i.Receive(a, addr("192.0.2.8"), d.Add(5*time.Second))
	i.Receive(a, addr("192.0.2.8"), d.Add(6*time.Second))
	if i.Status().Pseudo {
		t.Error("a form no longer fixed does not follow")
	}
}

// Advertisements at priority 0 are answered as often as a lesser router's,
// and no more: whoever sends them, and however many.
func TestPriorityZeroAnswersAreLimited(t *testing.T) {
	i := active(t, backup4(2, 100))
	d, _ := i.Deadline()
	i.Advance(d)
	wantOut(t, i, "A")
	z := adv(0)
	n := 0
	for k := 1; k <= 1000; k++ { // one a millisecond, for a second
		i.Receive(z, addr("192.0.2.9"), d.Add(time.Duration(k)*ms))
		n += len(i.Drain())
	}
	if n != 10 {
		t.Errorf("%d advertisements in a second in answer to priority 0, want 10", n)
	}
	if st := i.Status(); st.PriorityZeroRx != 1000 {
		t.Errorf("counted %d", st.PriorityZeroRx)
	}
	// And it still advertises on time after the last of them.
	next, _ := i.Deadline()
	if next.After(d.Add(2 * time.Second)) {
		t.Errorf("next advertisement due %v after the flood began", next.Sub(d))
	}
}

func TestSetInPlace(t *testing.T) {
	// A Backup whose priority drops waits longer; the running timer is not
	// touched, the next one is.
	i := New(backup4(2, 200))
	i.Start(at(0))
	i.SetPriority(50)
	wantDeadline(t, i, 3*time.Second+56*time.Second/256)
	i.Receive(adv(60), addr("192.0.2.4"), at(time.Second))
	wantDeadline(t, i, time.Second+3*time.Second+206*time.Second/256)
	if i.Status().Priority != 50 {
		t.Error("status priority")
	}

	// An Active router advertises the new priority, and yields by it.
	a := active(t, backup4(2, 200))
	d, _ := a.Deadline()
	a.SetPriority(50)
	a.Advance(d)
	if acts := wantOut(t, a, "A"); acts[0].Advert.Priority != 50 {
		t.Errorf("advertised %d after SetPriority(50)", acts[0].Advert.Priority)
	}
	if a.Status().ActivePriority != 50 {
		t.Error("status active priority")
	}
	a.Receive(adv(60), addr("192.0.2.4"), d.Add(ms))
	wantState(t, a, Backup)
	a.SetPriority(0)
	if a.Status().Priority != 100 {
		t.Error("priority 0 is not the default")
	}

	// The interval: from the next advertisement on.
	b := active(t, backup4(2, 100))
	d, _ = b.Deadline()
	b.SetInterval(200 * ms)
	b.Advance(d)
	if acts := wantOut(t, b, "A"); acts[0].Advert.Interval != 200*ms {
		t.Errorf("advertised interval %v", acts[0].Advert.Interval)
	}
	if nd, _ := b.Deadline(); !nd.Equal(d.Add(200 * ms)) {
		t.Errorf("next advertisement in %v", nd.Sub(d))
	}
	b.SetInterval(0)
	if b.Status().Interval != time.Second {
		t.Error("interval 0 is not the default")
	}
}

func TestInstanceFrames(t *testing.T) {
	i := New(Config{VRID: 9, Priority: 255, Source: addr("fe80::1"), Addrs: addrs("fe80::9", "2001:db8::1")})
	i.Start(at(0))
	fr := i.Frames(100)
	if len(fr) != 3 {
		t.Fatalf("%d frames, want an advertisement and two neighbor advertisements", len(fr))
	}
	a, src, err := ParsePacket(fr[0][18:])
	if err != nil || src != addr("fe80::1") || a.Priority != 255 || len(a.Addrs) != 2 {
		t.Errorf("advertisement: %v %+v from %v", err, a, src)
	}
	for k, want := range []string{"fe80::9", "2001:db8::1"} {
		f := fr[1+k]
		ip := addr(want).As16()
		if f[18+40] != 136 || string(f[18+48:18+64]) != string(ip[:]) {
			t.Errorf("frame %d is not a neighbor advertisement for %s", 1+k, want)
		}
	}
	if len(i.Frames(100)) != 0 {
		t.Error("Frames did not drain")
	}
	if !i.Status().V6 {
		t.Error("status family")
	}
}

// ---- several routers on one LAN, on a clock the test owns ----

type lan struct {
	t         *testing.T
	now       time.Time
	inst      []*Instance
	cut       []bool                  // not connected: sends and hears nothing
	loss      func(from, to int) bool // drop this delivery
	strict    bool                    // fail if two routers are Active at once
	maxActive int
}

func newLAN(t *testing.T, cfgs ...Config) *lan {
	l := &lan{t: t, now: t0, cut: make([]bool, len(cfgs)), strict: true}
	for _, c := range cfgs {
		l.inst = append(l.inst, New(c))
	}
	return l
}

// deliver carries every queued advertisement, as wire bytes, to every other
// connected router, until nobody has anything more to say.
func (l *lan) deliver() {
	l.t.Helper()
	for again := true; again; {
		again = false
		for i, in := range l.inst {
			for _, act := range in.Drain() {
				again = true
				if act.Kind != SendAdvert || l.cut[i] {
					continue
				}
				pkt := act.Advert.Packet(in.Config().Source)
				for j, peer := range l.inst {
					if j == i || l.cut[j] || l.loss != nil && l.loss(i, j) {
						continue
					}
					a, src, err := ParsePacket(pkt)
					if err != nil {
						l.t.Fatalf("router %d sent what does not parse: %v", i, err)
					}
					peer.Receive(a, src, l.now)
				}
			}
		}
	}
	n := len(l.actives())
	if n > l.maxActive {
		l.maxActive = n
	}
	if l.strict && n > 1 {
		l.t.Fatalf("at +%v routers %v are all Active", l.now.Sub(t0), l.actives())
	}
}

// run lets d pass.
func (l *lan) run(d time.Duration) {
	l.t.Helper()
	end := l.now.Add(d)
	for steps := 0; ; steps++ {
		if steps > 1_000_000 {
			l.t.Fatal("the simulation does not advance")
		}
		l.deliver()
		next := end
		for _, in := range l.inst {
			if at, ok := in.Deadline(); ok && at.Before(next) {
				next = at
			}
		}
		l.now = next
		if !next.Before(end) {
			return
		}
		for _, in := range l.inst {
			in.Advance(l.now)
		}
	}
}

func (l *lan) actives() []int {
	var out []int
	for i, in := range l.inst {
		if in.State() == Active {
			out = append(out, i)
		}
	}
	return out
}

func (l *lan) wantActive(want ...int) {
	l.t.Helper()
	got := l.actives()
	if len(got) != len(want) {
		l.t.Fatalf("at +%v Active routers are %v, want %v", l.now.Sub(t0), got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			l.t.Fatalf("at +%v Active routers are %v, want %v", l.now.Sub(t0), got, want)
		}
	}
}

// until runs until the Active set is want, and returns how long that took.
func (l *lan) until(limit time.Duration, want ...int) time.Duration {
	l.t.Helper()
	start := l.now
	for l.now.Sub(start) < limit {
		got := l.actives()
		if len(got) == len(want) {
			same := true
			for i := range got {
				same = same && got[i] == want[i]
			}
			if same {
				return l.now.Sub(start)
			}
		}
		l.run(ms)
	}
	l.wantActive(want...)
	return l.now.Sub(start)
}

func TestLANElection(t *testing.T) {
	l := newLAN(t, backup4(2, 200), backup4(3, 150), backup4(4, 100))
	for _, in := range l.inst {
		in.Start(l.now)
	}
	// Nobody is Active until the best one's timer runs out; then only it.
	l.run(3*time.Second + 218*ms)
	l.wantActive()
	l.run(ms)
	l.wantActive(0)
	l.run(time.Minute)
	l.wantActive(0)
	for i, in := range l.inst {
		st := in.Status()
		if want := map[int]uint64{0: 1}[i]; st.BecameActive != want {
			t.Errorf("router %d became Active %d times, want %d", i, st.BecameActive, want)
		}
		if i != 0 && (st.ActiveAddr != addr("192.0.2.2") || st.ActivePriority != 200) {
			t.Errorf("router %d thinks the Active router is %v priority %d", i, st.ActiveAddr, st.ActivePriority)
		}
	}
	if n := l.inst[0].Status().AdvertsTx; n < 60 || n > 62 {
		t.Errorf("%d advertisements in a minute at one a second", n)
	}

	// The Active router stops and says so: the next best has the addresses
	// after its skew time, (256-150)/256 s, and the third never moves.
	l.inst[0].Shutdown(l.now)
	if took := l.until(time.Second, 1); took < 410*ms || took > 420*ms {
		t.Errorf("takeover after a graceful stop took %v, want the skew time (414 ms)", took)
	}
	l.run(10 * time.Second)
	l.wantActive(1)
	if l.inst[2].Status().BecameActive != 0 {
		t.Error("the third router was Active on the way")
	}

	// It comes back, listens for three intervals, and preempts.
	l.inst[0].Start(l.now)
	l.run(3 * time.Second)
	l.wantActive(1)
	l.run(300 * ms)
	l.wantActive(0)

	// The Active router dies without a word: three intervals and the skew.
	l.cut[0] = true
	l.inst[0].Shutdown(l.now)
	if took := l.until(5*time.Second, 1); took < 2400*ms || took > 3420*ms {
		t.Errorf("takeover after a silent death took %v", took)
	}
	// And the next: the last one standing serves.
	l.cut[1] = true
	l.inst[1].Shutdown(l.now)
	l.until(5*time.Second, 2)
}

// Equal priorities: every router times out in the same instant, and the one
// with the greatest address keeps the role.
func TestLANEqualPriority(t *testing.T) {
	l := newLAN(t, backup4(2, 100), backup4(4, 100), backup4(3, 100))
	l.strict = false // they are all Active for that instant, before any frame is heard
	for _, in := range l.inst {
		in.Start(l.now)
	}
	l.run(3609 * ms)
	l.wantActive()
	l.strict = true
	l.run(ms)
	l.wantActive(1)
	l.run(time.Minute)
	l.wantActive(1)
}

// A partition makes two Active routers. That is VRRP. When it heals there is
// one again within an advertisement interval.
func TestLANPartitionHeals(t *testing.T) {
	l := newLAN(t, backup4(2, 200), backup4(3, 150))
	for _, in := range l.inst {
		in.Start(l.now)
	}
	l.run(10 * time.Second)
	l.wantActive(0)

	l.strict = false
	l.cut[0] = true
	l.run(10 * time.Second)
	l.wantActive(0, 1)

	l.cut[0] = false
	if took := l.until(2*time.Second, 0); took > time.Second {
		t.Errorf("two Active routers for %v after the partition healed", took)
	}
	l.strict = true
	l.run(time.Minute)
	l.wantActive(0)

	// The same with the lesser router cut off and brought back.
	l.strict = false
	l.cut[1] = true
	l.run(10 * time.Second)
	l.wantActive(0, 1)
	l.cut[1] = false
	if took := l.until(2*time.Second, 0); took > time.Second {
		t.Errorf("two Active routers for %v after the partition healed", took)
	}
}

func TestLANNoPreempt(t *testing.T) {
	strong := backup4(2, 200)
	strong.NoPreempt = true
	l := newLAN(t, strong, backup4(3, 100))
	l.inst[1].Start(l.now)
	l.run(10 * time.Second)
	l.wantActive(1)
	// The better router arrives and leaves the role where it is.
	l.inst[0].Start(l.now)
	l.run(time.Minute)
	l.wantActive(1)
	if l.inst[0].Status().BecameActive != 0 {
		t.Error("a router without preempt took over from a live one")
	}
	// Until that one is gone.
	l.inst[1].Shutdown(l.now)
	l.until(time.Second, 0)
}

// Routers with different intervals: the Backups follow the Active router's,
// so a fast Active router is given up fast.
func TestLANMixedIntervals(t *testing.T) {
	fast := backup4(2, 200)
	fast.Interval = 100 * ms
	l := newLAN(t, fast, backup4(3, 100))
	for _, in := range l.inst {
		in.Start(l.now)
	}
	l.run(10 * time.Second)
	l.wantActive(0)
	l.cut[0] = true
	l.inst[0].Shutdown(l.now)
	if took := l.until(5*time.Second, 1); took > 361*ms {
		t.Errorf("a router advertising every 100 ms was given up after %v", took)
	}
}

func TestLANVersion2AndIPv6(t *testing.T) {
	a, b := backup4(2, 200), backup4(3, 100)
	a.Version, b.Version = 2, 2
	l := newLAN(t, a, b)
	for _, in := range l.inst {
		in.Start(l.now)
	}
	l.run(10 * time.Second)
	l.wantActive(0)
	l.inst[0].Shutdown(l.now)
	l.until(time.Second, 1)

	v6 := func(src string, prio uint8) Config {
		return Config{VRID: 10, Priority: prio, Source: addr(src), Addrs: addrs("fe80::10", "2001:db8::1")}
	}
	// Equal priority: the greater link-local address.
	l = newLAN(t, v6("fe80::a", 100), v6("fe80::b", 100))
	l.strict = false
	for _, in := range l.inst {
		in.Start(l.now)
	}
	l.run(10 * time.Second)
	l.wantActive(1)
}

// A version 3 router that starts with the RFC's checksum next to one that
// starts with the other ends up speaking one form, whoever is Active.
func TestLANChecksumFormsConverge(t *testing.T) {
	a, b := backup4(2, 200), backup4(3, 100)
	b.Pseudo = true
	l := newLAN(t, a, b)
	for _, in := range l.inst {
		in.Start(l.now)
	}
	l.run(10 * time.Second)
	l.wantActive(0)
	if l.inst[1].Status().Pseudo {
		t.Error("the Backup did not take the Active router's form")
	}
}

// Thirty percent of all advertisements lost for ten minutes: roles may move,
// but once the loss ends the best router is Active and alone.
func TestLANLoss(t *testing.T) {
	for seed := int64(1); seed <= 20; seed++ {
		rng := rand.New(rand.NewSource(seed))
		l := newLAN(t, backup4(2, 200), backup4(3, 150), backup4(4, 150), backup4(5, 100))
		l.strict = false
		l.loss = func(from, to int) bool { return rng.Intn(100) < 30 }
		for _, in := range l.inst {
			in.Start(l.now)
		}
		l.run(10 * time.Minute)
		l.loss = nil
		l.run(4 * time.Second)
		l.strict = true
		l.wantActive(0)
		l.run(time.Minute)
		l.wantActive(0)
	}
}

// An Active router that answers a lesser router and then, in the same turn,
// yields to a greater one must not send that answer: it leaves with the
// virtual MAC as its source after the switches have learned the MAC on the
// greater router's port, and takes the gateway's traffic to a Backup.
func TestYieldingDropsWhatWasQueued(t *testing.T) {
	i := active(t, backup4(2, 150))
	now, _ := i.Deadline()
	now = now.Add(-500 * ms)
	i.Receive(adv(100), addr("192.0.2.3"), now) // a lesser router: answered
	i.Receive(adv(200), addr("192.0.2.4"), now) // a greater one, before anything was sent
	wantState(t, i, Backup)
	wantOut(t, i, "")
	if f := i.Frames(0); len(f) != 0 {
		t.Errorf("%d frames to send after yielding", len(f))
	}
	// The answer alone still goes out.
	i = active(t, backup4(2, 150))
	i.Receive(adv(100), addr("192.0.2.3"), now)
	wantState(t, i, Active)
	wantOut(t, i, "A")
}

// Version 2's skew is (256 - priority)/256 seconds whatever the interval
// (RFC 3768 section 6.1); only version 3 scales it by the interval.
func TestVersion2SkewIsInSeconds(t *testing.T) {
	c := backup4(2, 100)
	c.Version, c.Interval = 2, 10*time.Second
	i := New(c)
	i.Start(at(0))
	wantDeadline(t, i, 30*time.Second+609375*time.Microsecond)
	a := Advert{Version: 2, VRID: 10, Priority: 200, Interval: 10 * time.Second, Addrs: addrs("192.0.2.1")}
	i.Receive(a, addr("192.0.2.4"), at(time.Second))
	wantDeadline(t, i, 31*time.Second+609375*time.Microsecond)
	// The Active router stops: the Backup waits the skew, not ten times it.
	a.Priority = 0
	i.Receive(a, addr("192.0.2.4"), at(2*time.Second))
	wantDeadline(t, i, 2*time.Second+609375*time.Microsecond)

	// Version 3 at the same interval: the skew scales.
	c.Version = 3
	j := New(c)
	j.Start(at(0))
	wantDeadline(t, j, 30*time.Second+6093750*time.Microsecond)
}
