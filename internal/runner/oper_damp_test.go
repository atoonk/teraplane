package runner

import (
	"testing"
	"time"
)

// flapLink drives a machine the way the link monitor does: a read at every
// change of the link (the kernel announces it), and whatever nextDeadline asks
// for in between (a read of the link as it is then, or a tick). link(t) is the
// link at t. It returns the changes of Eligible from..to, with their times.
// undamped forgets every loss counted, as if there were no damping.
func flapLink(m *operMachine, from, to time.Time, link func(time.Time) bool, edges []time.Time, undamped bool) (changes []time.Time) {
	now, steps := from, 0
	read := func(t time.Time) {
		var c operChange
		if link(t) {
			c = m.observe(t, OperUp, OperReasonNone)
		} else {
			c = m.observe(t, OperDown, OperReasonCarrier)
		}
		if undamped {
			m.ev.dampLevel = 0
		}
		if c.eligible {
			changes = append(changes, t)
		}
	}
	for _, e := range edges {
		if e.Before(from) || e.After(to) {
			continue
		}
		for {
			d, kind := m.nextDeadline()
			if kind == operDueNone || !d.Before(e) {
				break
			}
			if steps++; steps > 100000 {
				panic("the deadlines do not advance")
			}
			if d.Before(now) {
				d = now
			}
			now = d
			if kind == operDueRead {
				read(now)
			} else if m.tick(now).eligible {
				panic("a tick changed eligibility")
			}
		}
		now = e
		read(now)
	}
	for {
		d, kind := m.nextDeadline()
		if kind == operDueNone || d.After(to) {
			break
		}
		if steps++; steps > 100000 {
			panic("the deadlines do not advance")
		}
		if d.Before(now) {
			d = now
		}
		now = d
		if kind == operDueRead {
			read(now)
		} else {
			m.tick(now)
		}
	}
	return changes
}

// cycle is a link that is up for up and down for down, over and over, from
// start (up first), until end: the link at t, and the times it changes.
func cycle(start, end time.Time, up, down time.Duration) (func(time.Time) bool, []time.Time) {
	period := up + down
	link := func(t time.Time) bool {
		if t.Before(start) || !t.Before(end) {
			return true
		}
		return t.Sub(start)%period < up
	}
	var edges []time.Time
	for t := start; t.Before(end); t = t.Add(period) {
		edges = append(edges, t.Add(up)) // down
		if u := t.Add(period); u.Before(end) {
			edges = append(edges, u) // up again
		}
	}
	edges = append(edges, end) // up, for good
	return link, edges
}

// QA's pattern: a link up 1.3 s and down 0.2 s. Without damping every cycle
// would be a recovery after the 1 s hold and a loss: two changes of routing
// per 1.5 s, 20 in 15 s. With it the second loss gives a 2 s hold, which a
// link up for 1.3 s at a time never completes: routing stops changing until
// the link holds still, and then follows it after that hold.
func TestOperDampingQAPattern(t *testing.T) {
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	start, end := at(1000), at(16000)
	link, edges := cycle(start, end, 1300*time.Millisecond, 200*time.Millisecond)
	changes := flapLink(m, at(0), end.Add(-time.Nanosecond), link, edges[:len(edges)-1], false)
	t.Logf("QA pattern (1.3 s up, 0.2 s down) for 15 s: %d changes of eligibility, at %v", len(changes), changes)
	if len(changes) > 4 {
		t.Fatalf("%d changes of eligibility in 15 s of flapping, want at most 4: %v", len(changes), changes)
	}
	// Two losses (the second one in the first two cycles) and the recovery
	// between them; nothing after.
	if len(changes) < 3 || changes[len(changes)-1].After(at(5000)) {
		t.Fatalf("changes %v: want the first two losses and one recovery, early, and then none", changes)
	}
	s := m.status()
	if s.Eligible || s.DampLevel != 2 || s.UpHold != 2*time.Second {
		t.Fatalf("after 15 s of flapping: %+v", s)
	}
	// The link holds still: after the 2 s hold it is believed, by a read.
	more := flapLink(m, end, end.Add(5*time.Second), func(time.Time) bool { return true }, []time.Time{end}, false)
	if len(more) != 1 || !more[0].Equal(end.Add(2*time.Second)) {
		t.Fatalf("the link up for good was believed at %v, want once, 2 s after it came up (%v)", more, end.Add(2*time.Second))
	}
}

// The same with every loss forgotten, as with no damping: the count the
// damping is to be compared with.
func TestOperDampingQAPatternUndamped(t *testing.T) {
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	start, end := at(1000), at(16000)
	link, edges := cycle(start, end, 1300*time.Millisecond, 200*time.Millisecond)
	changes := flapLink(m, at(0), end.Add(-time.Nanosecond), link, edges[:len(edges)-1], true)
	t.Logf("undamped: %d changes of eligibility in 15 s", len(changes))
	if len(changes) < 15 {
		t.Fatalf("undamped, only %d changes: the comparison is not what it says", len(changes))
	}
}

// The up hold escalates per loss believed, 1 2 4 8 16 s; each recovery waits
// its hold out (a read at the end of it), shown as hold-up until then. A link
// that fails again as soon as it is believed settles at 16 s: its own 16 s
// hold is a decay of one level (10 s with no read dark), and the next loss
// puts it back. The levels above are reached only with a longer configured
// hold (TestOperDampingCap).
func TestOperDampingEscalates(t *testing.T) {
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	now := 1000
	for i, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 16 * time.Second, 16 * time.Second} {
		if c := m.observe(at(now), OperDown, OperReasonCarrier); !c.eligible {
			t.Fatalf("loss %d not believed at once", i+1)
		}
		lvl := min(i+1, 5)
		if s := m.status(); int(s.DampLevel) != lvl || s.UpHold != want {
			t.Fatalf("after loss %d: level %d, up hold %v, want %d and %v", i+1, s.DampLevel, s.UpHold, lvl, want)
		}
		now += 100
		m.observe(at(now), OperUp, OperReasonNone)
		s := m.status()
		if s.Reason != OperReasonHoldUp || !s.HoldUntil.Equal(at(now).Add(want)) || s.UpHold != want {
			t.Fatalf("recovery %d: %+v, want hold-up until %v", i+1, s, at(now).Add(want))
		}
		// Kept fresh by reads up every 5 s, as the monitor's periodic read does.
		for r := now + 5000; r < now+int(want/time.Millisecond); r += 5000 {
			if c := m.observe(at(r), OperUp, OperReasonNone); c.eligible {
				t.Fatalf("recovery %d believed at %d ms, before its %v hold", i+1, r-now, want)
			}
		}
		if c := m.observe(at(now+int(want/time.Millisecond)-1), OperUp, OperReasonNone); c.eligible {
			t.Fatalf("recovery %d believed a millisecond early", i+1)
		}
		now += int(want / time.Millisecond)
		if c := m.observe(at(now), OperUp, OperReasonNone); !c.eligible {
			t.Fatalf("recovery %d not believed at the end of its %v hold: %+v", i+1, want, m.status())
		}
		now += 100
	}
}

// The levels stop at the cap, and the doubling is from max(hold, 1 s): the
// default (1 s) and no hold go 1 2 4 8 16 20; a configured 5 s goes 5 10 20;
// one of 30 s is never damped, nor shortened.
func TestOperDampingCap(t *testing.T) {
	for _, c := range []struct {
		up    time.Duration
		holds []time.Duration // after each loss counted
	}{
		{time.Second, []time.Duration{1, 2, 4, 8, 16, 20, 20}},
		{0, []time.Duration{0, 2, 4, 8, 16, 20, 20}},
		{5 * time.Second, []time.Duration{5, 10, 20, 20}},
		{30 * time.Second, []time.Duration{30, 30}},
	} {
		m := newOperMachine(operHold{up: c.up}, 1, operT0)
		for i, want := range c.holds {
			m.damp(at(i))
			if got := m.upHold(); got != want*time.Second {
				t.Fatalf("up hold %v, loss %d: %v, want %v", c.up, i+1, got, want*time.Second)
			}
		}
		if top := m.ev.dampLevel; operDampHold(c.up, top-1) >= operDampMax && c.up < operDampMax {
			t.Fatalf("up hold %v: level %d is past the first that reaches the cap", c.up, top)
		}
	}
}

// atLevel puts a machine at damping level level, its link last read dark at
// ms: a level that flaps of a link with the default hold do not reach by
// themselves (TestOperDampingEscalates), set for what comes after it.
func atLevel(m *operMachine, level uint8, ms int) {
	m.ev.dampLevel, m.ev.dampFrom = level, at(ms)
}

// From the cap, a link not read dark decays one level per 10 s: about 50 s
// back to the configured hold of 1 s, 60 s to no damping at all. The decay is
// a tick (it changes what is shown and nothing else), and is in nextDeadline.
func TestOperDampingDecays(t *testing.T) {
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	last := 1700 // the last read dark
	atLevel(m, 6, last)
	ticked := map[time.Time]bool{}
	defer func() {
		for l := 1; l <= 6; l++ {
			if d := at(last + l*10000); !ticked[d] {
				t.Errorf("no deadline at the decay at %v", d)
			}
		}
	}()
	if s := m.status(); s.DampLevel != 6 || s.UpHold != 20*time.Second {
		t.Fatalf("at the cap: %+v", s)
	}
	for _, c := range []struct {
		ms    int
		level uint8
		hold  time.Duration
	}{
		{last + 9999, 6, 20 * time.Second}, {last + 10000, 5, 16 * time.Second}, {last + 20000, 4, 8 * time.Second},
		{last + 30000, 3, 4 * time.Second}, {last + 40000, 2, 2 * time.Second}, {last + 49999, 2, 2 * time.Second},
		{last + 50000, 1, time.Second}, {last + 60000, 0, time.Second},
	} {
		// Ticked as the monitor would, at each deadline up to then.
		for d, kind := m.nextDeadline(); kind == operDueStatus && !d.After(at(c.ms)); d, kind = m.nextDeadline() {
			if ticked[d] {
				t.Fatalf("a tick at the deadline %v left it due", d)
			}
			ticked[d] = true
			if ch := m.tick(d); ch.eligible {
				t.Fatalf("a decay changed eligibility")
			}
		}
		m.tick(at(c.ms))
		if s := m.status(); s.DampLevel != c.level || s.UpHold != c.hold || !s.Eligible {
			t.Fatalf("%d ms after the last loss: level %d, up hold %v, want %d and %v", c.ms-last, s.DampLevel, s.UpHold, c.level, c.hold)
		}
	}
}

// A read of the link dark restarts the decay, believed or not: a link that is
// kept out of routing by its hold and keeps flapping does not decay while it
// does. A link that stays dark is not going dark again: its periodic reads do
// not hold the decay back.
func TestOperDampingDecayClock(t *testing.T) {
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	m.observe(at(1000), OperDown, OperReasonCarrier)
	m.observe(at(1100), OperUp, OperReasonNone)
	m.observe(at(2100), OperUp, OperReasonNone)
	m.observe(at(3000), OperDown, OperReasonCarrier) // level 2
	if s := m.status(); s.DampLevel != 2 {
		t.Fatalf("%+v", s)
	}
	// Flapping inside the 2 s hold, never long enough: none of these is
	// believed, and each keeps the level.
	for ms := 3000; ms < 30000; ms += 1500 {
		m.observe(at(ms+200), OperUp, OperReasonNone)
		m.observe(at(ms+1500), OperDown, OperReasonCarrier)
	}
	if s := m.status(); s.DampLevel != 2 || s.Eligible {
		t.Fatalf("a link still flapping decayed: %+v", s)
	}
	// Dark for good, read every 5 s: it decays from the read it went dark at.
	darkAt := 30000
	for ms := darkAt + 5000; ms <= darkAt+20000; ms += 5000 {
		m.observe(at(ms), OperDown, OperReasonCarrier)
	}
	if s := m.status(); s.DampLevel != 0 {
		t.Fatalf("a link dark for 20 s, read every 5 s, kept level %d", s.DampLevel)
	}
}

// The hold of a recovery is fixed when it begins: a decay while it runs does
// not shorten it.
func TestOperDampingHoldIsFrozen(t *testing.T) {
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	atLevel(m, 5, 700)
	m.observe(at(800), OperDown, OperReasonCarrier) // level 6: 20 s
	m.observe(at(1000), OperUp, OperReasonNone)
	if s := m.status(); s.UpHold != 20*time.Second || !s.HoldUntil.Equal(at(21000)) {
		t.Fatalf("%+v", s)
	}
	m.observe(at(11000), OperUp, OperReasonNone) // the level has decayed to 5 by now
	m.tick(at(18000))
	if s := m.status(); s.DampLevel != 5 || s.UpHold != 20*time.Second || !s.HoldUntil.Equal(at(21000)) || s.Reason != OperReasonHoldUp {
		t.Fatalf("a decay shortened the running hold: %+v", s)
	}
	if c := m.observe(at(20999), OperUp, OperReasonNone); c.eligible {
		t.Fatalf("believed before the frozen hold ended")
	}
	if c := m.observe(at(21000), OperUp, OperReasonNone); !c.eligible {
		t.Fatalf("not believed at the end of the frozen hold")
	}
}

// What a loss of the link is not: the first decision, admin-down, a deletion,
// a driver with no link signal, darkness while the port cannot send, while
// the device is in doubt, or inside a running restart grace. A loss believed
// at the end of its grace is one.
func TestOperDampingWhatCounts(t *testing.T) {
	believedUp := func() *operMachine {
		m := cold()
		m.observe(at(0), OperUp, OperReasonNone)
		return m
	}
	cases := []struct {
		name  string
		m     func() *operMachine
		do    func(m *operMachine)
		level uint8
	}{
		{"a first read down", cold, func(m *operMachine) { m.observe(at(10), OperDown, OperReasonCarrier) }, 0},
		{"a loss of carrier", believedUp, func(m *operMachine) { m.observe(at(10), OperDown, OperReasonCarrier) }, 1},
		{"a dormant link", believedUp, func(m *operMachine) { m.observe(at(10), OperDown, OperReasonDormant) }, 1},
		{"admin-down", believedUp, func(m *operMachine) { m.observe(at(10), OperDown, OperReasonAdminDown) }, 0},
		{"deleted", believedUp, func(m *operMachine) { m.deleted(at(10)) }, 0},
		{"while closed", believedUp, func(m *operMachine) {
			m.closed(at(5))
			m.observe(at(10), OperDown, OperReasonCarrier)
		}, 0},
		{"identity in doubt", believedUp, func(m *operMachine) {
			m.identityUncertain(at(5))
			m.observe(at(10), OperDown, OperReasonCarrier)
		}, 0},
		{"inside a running grace, after its onset", believedUp, func(m *operMachine) {
			m.restart(at(5), at(5), testGrace)
			m.observe(at(3000), OperDown, OperReasonCarrier)
			if m.status().Eligible {
				t.Fatalf("the late loss in the grace was not believed")
			}
		}, 1},
		{"in the onset of a restart whose grace is over, believed in the next one's", believedUp, func(m *operMachine) {
			m.restart(at(5), at(5), testGrace)
			m.observe(at(500), OperDown, OperReasonCarrier)
			m.restart(at(9000), at(9000), testGrace)
			m.observe(at(12000), OperDown, OperReasonCarrier)
			if m.status().Eligible || m.status().HoldUntil.IsZero() {
				t.Fatalf("the first bind's loss was not believed in the second grace: %+v", m.status())
			}
		}, 1},
		{"in the onset, still inside the grace", believedUp, func(m *operMachine) {
			m.restart(at(5), at(5), testGrace)
			m.observe(at(500), OperDown, OperReasonCarrier)
			m.observe(at(3000), OperDown, OperReasonCarrier)
			if !m.status().Eligible {
				t.Fatalf("the bind's dark was believed inside its grace")
			}
		}, 0},
		{"a loss in the onset, believed at the end of its grace", believedUp, func(m *operMachine) {
			m.restart(at(5), at(5), testGrace)
			m.observe(at(500), OperDown, OperReasonCarrier)
			m.observe(at(8005), OperDown, OperReasonCarrier)
			if m.status().Eligible {
				t.Fatalf("the loss was not believed at the end of the grace")
			}
		}, 1},
		{"unsupported", believedUp, func(m *operMachine) { m.unsupportedDriver(at(10)) }, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := c.m()
			c.do(m)
			if s := m.status(); s.DampLevel != c.level {
				t.Fatalf("level %d, want %d: %+v", s.DampLevel, c.level, s)
			}
		})
	}
}

// The level is the device's: it crosses a restart on the same device with
// the rest of the evidence, and another device starts with none.
func TestOperDampingIsDeviceEvidence(t *testing.T) {
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	m.observe(at(100), OperDown, OperReasonCarrier)
	m.observe(at(200), OperUp, OperReasonNone)
	m.observe(at(1200), OperUp, OperReasonNone)
	m.observe(at(1300), OperDown, OperReasonCarrier) // level 2
	same := resumeOperMachine(m.hold, 2, at(1400), m.carry(), true)
	other := resumeOperMachine(m.hold, 2, at(1400), m.carry(), false)
	if s := same.status(); s.DampLevel != 2 || s.UpHold != 2*time.Second {
		t.Fatalf("same device: %+v", s)
	}
	if s := other.status(); s.DampLevel != 0 {
		t.Fatalf("another device: %+v", s)
	}
	// And the decay clock crosses with it: the time that passed counts.
	later := resumeOperMachine(m.hold, 3, at(11300), m.carry(), true)
	if s := later.status(); s.DampLevel != 1 {
		t.Fatalf("10 s later on the same device: level %d, want 1", s.DampLevel)
	}
}

// pastStatus ticks m at its deadlines until one is not a tick's, and returns
// that one.
func pastStatus(t *testing.T, m *operMachine) (time.Time, operDue) {
	t.Helper()
	for range 20 {
		d, kind := m.nextDeadline()
		if kind != operDueStatus {
			return d, kind
		}
		m.tick(d)
	}
	t.Fatalf("the tick deadlines do not advance")
	return time.Time{}, operDueNone
}

// A 20 s hold outlasts the 15 s the evidence stays fresh: the machine asks
// for the read that keeps it (before freshUntil, with time to make it), and a
// hold whose evidence goes stale mid-run is over, and starts again from the
// next read up.
func TestOperDampingLongHoldKeepAlive(t *testing.T) {
	capped := func() *operMachine {
		m := cold()
		m.observe(at(0), OperUp, OperReasonNone)
		atLevel(m, 5, 700)
		m.observe(at(800), OperDown, OperReasonCarrier) // level 6
		m.observe(at(1000), OperUp, OperReasonNone)     // a 20 s hold, until 21000
		return m
	}
	m := capped()
	d, kind := m.nextDeadline()
	d, kind = pastStatus(t, m) // the decay of the level
	if kind != operDueRead || !d.Equal(at(1000).Add(operStaleAfter-operRereadAfter)) {
		t.Fatalf("a 20 s hold asks for %v %v, want the read that keeps it at %v", d, kind, at(1000).Add(operStaleAfter-operRereadAfter))
	}
	m.observe(d, OperUp, OperReasonNone)
	d, kind = pastStatus(t, m)
	if kind != operDueRead || !d.Equal(at(21000)) {
		t.Fatalf("after the keep-alive read: %v %v", d, kind)
	}
	if c := m.observe(at(21000), OperUp, OperReasonNone); !c.eligible {
		t.Fatalf("not believed at the end of the 20 s hold: %+v", m.status())
	}

	// No keep-alive read: the evidence goes stale at 16000, which ends the run.
	m = capped()
	m.tick(at(16000))
	if s := m.status(); !s.Stale || s.Reason == OperReasonHoldUp || !s.HoldUntil.IsZero() || s.Eligible {
		t.Fatalf("stale mid-run: %+v", s)
	}
	if c := m.observe(at(21000), OperUp, OperReasonNone); c.eligible {
		t.Fatalf("a read up at the old deadline, after the run went stale, was believed")
	}
	if s := m.status(); !s.HoldUntil.Equal(at(21000).Add(s.UpHold)) {
		t.Fatalf("the run did not start again from the read: %+v", s)
	}
}
