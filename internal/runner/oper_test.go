package runner

import (
	"fmt"
	"math/rand"
	"reflect"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// operT0 is where every test's clock starts; at(ms) is that many milliseconds
// later. Nothing here sleeps or reads a clock.
var operT0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func at(ms int) time.Time { return operT0.Add(time.Duration(ms) * time.Millisecond) }

const (
	chgNone = iota
	chgTx
	chgEl
	chgBoth
)

func chgOf(c operChange) int {
	switch {
	case c.txReady && c.eligible:
		return chgBoth
	case c.txReady:
		return chgTx
	case c.eligible:
		return chgEl
	}
	return chgNone
}

// operStep is one input at one time, and what must be true after it.
type operStep struct {
	ms   int
	do   string // up, down, admin, dormant, fail, absent, odd, gone, close, open, restart, ready, reconnect, unsupported, uncertain, tick
	chg  int    // what the input must report it changed (TxReady, Eligible)
	tx   bool
	el   bool
	why  OperReason
	more func(t *testing.T, s OperStatus)
}

const testGrace = 8 * time.Second

func operDo(m *operMachine, now time.Time, do string) operChange {
	switch do {
	case "up":
		return m.observe(now, OperUp, OperReasonNone)
	case "down":
		return m.observe(now, OperDown, OperReasonCarrier)
	case "admin":
		return m.observe(now, OperDown, OperReasonAdminDown)
	case "dormant":
		return m.observe(now, OperDown, OperReasonDormant)
	case "fail":
		return m.readFailed(now)
	case "absent": // the kernel says not-present, as classifyLink hands it on
		return m.observe(now, OperUnknown, OperReasonNotPresent)
	case "odd": // an operstate nobody knows
		return m.observe(now, OperUnknown, OperReasonUnreadable)
	case "gone":
		return m.deleted(now)
	case "close":
		return m.closed(now)
	case "open":
		return m.opened(now)
	case "restart":
		return m.restart(now, now, testGrace)
	case "ready": // a memif or vhost-user peer read ready, after the read
		return m.peerReady(now)
	case "reconnect": // a new memif or vhost-user connection, before the read
		return m.reconnected(now)
	case "unsupported":
		return m.unsupportedDriver(now)
	case "uncertain":
		return m.identityUncertain(now)
	case "tick":
		return m.tick(now)
	}
	panic("unknown step " + do)
}

func runOperSteps(t *testing.T, m *operMachine, steps []operStep) {
	t.Helper()
	for i, st := range steps {
		before := m.status()
		c := operDo(m, at(st.ms), st.do)
		got := chgOf(c)
		s := m.status()
		if c.status != shownChanged(before, s) {
			t.Fatalf("step %d (%s at %d ms): status change reported %v\nbefore %+v\nafter  %+v", i, st.do, st.ms, c.status, before, s)
		}
		if got != st.chg || s.TxReady != st.tx || s.Eligible != st.el || s.Reason != st.why {
			t.Fatalf("step %d (%s at %d ms): change %d tx %v eligible %v reason %v, want change %d tx %v eligible %v reason %v",
				i, st.do, st.ms, got, s.TxReady, s.Eligible, s.Reason, st.chg, st.tx, st.el, st.why)
		}
		if st.more != nil {
			st.more(t, s)
		}
	}
}

// shownChanged is what operChange.status has to say: something that is shown
// changed, the clocks and counters of the reads aside.
func shownChanged(a, b OperStatus) bool {
	return a.TxReady != b.TxReady || a.Eligible != b.Eligible || a.Observed != b.Observed ||
		a.Reason != b.Reason || a.Stale != b.Stale || !a.HoldUntil.Equal(b.HoldUntil)
}

func cold() *operMachine { return newOperMachine(defaultOperHold, 1, operT0) }

func TestOperMachineRules(t *testing.T) {
	holdDown := operHold{up: time.Second, down: 2 * time.Second}
	cases := []struct {
		name  string
		m     func() *operMachine
		steps []operStep
	}{
		{"cold start is usable and unverified", cold, []operStep{
			{0, "tick", chgNone, true, true, OperReasonUnverified, func(t *testing.T, s OperStatus) {
				if s.Observed != OperUnknown || !s.LastGoodAt.IsZero() || s.Flaps != 0 || s.Attachment != 1 || !s.Since.Equal(operT0) {
					t.Fatalf("cold status %+v", s)
				}
			}},
			// A read that fails at a cold start leaves it as it was.
			{10, "fail", chgNone, true, true, OperReasonUnverified, func(t *testing.T, s OperStatus) {
				if s.ReadErrors != 1 || !s.LastGoodAt.IsZero() || !s.ObservedAt.Equal(at(10)) {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"a first read up is eligible at once: no up hold without a loss", cold, []operStep{
			{5, "up", chgNone, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Observed != OperUp || !s.HoldUntil.IsZero() || s.Flaps != 0 || !s.LastGoodAt.Equal(at(5)) {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"a first read down is a decision, not a flap; its recovery is held", cold, []operStep{
			{5, "down", chgBoth, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 || !s.Since.Equal(at(5)) || s.Observed != OperDown {
					t.Fatalf("status %+v", s)
				}
			}},
			{100, "up", chgTx, true, false, OperReasonHoldUp, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(1100)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			{1099, "tick", chgNone, true, false, OperReasonHoldUp, nil},
			// The end of the hold grants nothing by itself: the last read of
			// it up was a second ago. The read does.
			{1100, "tick", chgNone, true, false, OperReasonHoldUp, nil},
			{5000, "tick", chgNone, true, false, OperReasonHoldUp, nil},
			{5100, "up", chgEl, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 1 || !s.Since.Equal(at(5100)) || !s.HoldUntil.IsZero() {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"a first read down is out at once, whatever the down hold: there is no decision to protect", func() *operMachine {
			return newOperMachine(operHold{down: 3 * time.Second}, 1, operT0)
		}, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 || !s.HoldUntil.IsZero() {
					t.Fatalf("status %+v", s)
				}
			}},
			// Its recovery is a decision made: the next loss is held.
			{100, "up", chgBoth, true, true, OperReasonNone, nil},
			{200, "down", chgTx, false, true, OperReasonHoldDown, nil},
			// The end of the hold withdraws nothing by itself; the read does.
			{3200, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{3200, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"a first read down after failed reads is out at once too", func() *operMachine {
			return newOperMachine(operHold{down: 3 * time.Second}, 1, operT0)
		}, []operStep{
			{0, "fail", chgNone, true, true, OperReasonUnverified, nil},
			{10, "odd", chgNone, true, true, OperReasonUnverified, nil},
			{20, "dormant", chgBoth, false, false, OperReasonDormant, nil},
		}},
		{"a loss is believed at once, a recovery after the up hold; later up reads do not restart it", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{200, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{900, "up", chgNone, true, false, OperReasonHoldUp, nil},
			// The read at the deadline is itself the fresh evidence.
			{1200, "up", chgEl, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 2 {
					t.Fatalf("flaps %d", s.Flaps)
				}
			}},
		}},
		{"the up hold is cancelled by a loss and starts over", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{100, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{600, "down", chgTx, false, false, OperReasonCarrier, nil},
			{700, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{1100, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{1699, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{1700, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"the up hold is cancelled by a failed read: fresh evidence at expiry", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{100, "up", chgTx, true, false, OperReasonHoldUp, nil},
			// The read at the very deadline fails: not believed.
			{1100, "fail", chgNone, true, false, OperReasonUnreadable, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.IsZero() || s.Observed != OperUnknown {
					t.Fatalf("status %+v", s)
				}
			}},
			{5000, "tick", chgNone, true, false, OperReasonUnreadable, nil},
			{6000, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{7000, "tick", chgNone, true, false, OperReasonHoldUp, nil},
			{7000, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"the up hold is cancelled by a port restart", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{100, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{200, "restart", chgNone, true, false, OperReasonNone, nil},
			{1100, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{2100, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"the up hold is cancelled when the backend closes", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{100, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{200, "close", chgTx, false, false, OperReasonNotOpen, nil},
			{300, "open", chgTx, true, false, OperReasonNone, nil},
			{2000, "tick", chgNone, true, false, OperReasonNone, nil},
			{2100, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{3100, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"no up hold begins or ends while the backend is closed", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{100, "close", chgNone, false, false, OperReasonNotOpen, nil},
			{200, "up", chgNone, false, false, OperReasonNotOpen, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.IsZero() {
					t.Fatalf("a hold began while closed: %+v", s)
				}
			}},
			{1200, "up", chgNone, false, false, OperReasonNotOpen, nil},
			{9000, "up", chgNone, false, false, OperReasonNotOpen, nil},
			// Open: the hold begins at the next read, not at the ones before.
			{9100, "open", chgTx, true, false, OperReasonNone, nil},
			{9200, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{10200, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"failed reads after up keep it eligible and do not refresh the last good read", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "fail", chgNone, true, true, OperReasonUnreadable, nil},
			{6000, "fail", chgNone, true, true, OperReasonUnreadable, func(t *testing.T, s OperStatus) {
				if !s.LastGoodAt.Equal(at(0)) || !s.ObservedAt.Equal(at(6000)) || s.ReadErrors != 2 || s.Observed != OperUnknown || s.Stale {
					t.Fatalf("status %+v", s)
				}
			}},
			{7000, "up", chgNone, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.LastGoodAt.Equal(at(7000)) || s.ReadErrors != 2 || s.Flaps != 0 {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"failed reads after down keep it out, and not sendable", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{1000, "fail", chgNone, false, false, OperReasonCarrier, nil},
			{6000, "fail", chgNone, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if !s.LastGoodAt.Equal(at(100)) || s.ReadErrors != 2 {
					t.Fatalf("status %+v", s)
				}
			}},
			{9000, "tick", chgNone, false, false, OperReasonCarrier, nil},
		}},
		{"stale after 15 s without a good read marks it and flips nothing (up)", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{5000, "fail", chgNone, true, true, OperReasonUnreadable, nil},
			{14999, "tick", chgNone, true, true, OperReasonUnreadable, func(t *testing.T, s OperStatus) {
				if s.Stale {
					t.Fatal("stale early")
				}
			}},
			{15000, "tick", chgNone, true, true, OperReasonStale, func(t *testing.T, s OperStatus) {
				if !s.Stale || s.Flaps != 0 || !s.Since.Equal(operT0) {
					t.Fatalf("status %+v", s)
				}
			}},
			{60000, "fail", chgNone, true, true, OperReasonStale, nil},
			{61000, "up", chgNone, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Stale {
					t.Fatal("still stale after a good read")
				}
			}},
		}},
		{"stale flips nothing (down), and a silent monitor is stale too", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{15000, "tick", chgNone, false, false, OperReasonStale, func(t *testing.T, s OperStatus) {
				if !s.Stale {
					t.Fatal("not stale")
				}
			}},
			{90000, "tick", chgNone, false, false, OperReasonStale, nil},
		}},
		{"a cold start that never reads is stale, and still usable", cold, []operStep{
			{15000, "tick", chgNone, true, true, OperReasonStale, nil},
		}},
		{"old news is no evidence for a recovery", func() *operMachine {
			return newOperMachine(operHold{up: 20 * time.Second}, 1, operT0)
		}, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{1000, "up", chgTx, true, false, OperReasonHoldUp, nil},
			// Nothing read for 15 s: the hold is dropped, not completed.
			{16000, "tick", chgNone, true, false, OperReasonStale, nil},
			{21000, "tick", chgNone, true, false, OperReasonStale, nil},
			{22000, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{30000, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{42000, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"a down hold delays the decision, never the transmit gate", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(2100)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			// Later down reads do not restart it.
			{1000, "down", chgNone, false, true, OperReasonHoldDown, nil},
			{2099, "down", chgNone, false, true, OperReasonHoldDown, nil},
			// The end of the hold is a reason to read, and decides nothing.
			{2100, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{2100, "down", chgEl, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 1 || !s.Since.Equal(at(2100)) {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"a link that came back inside the down hold, the notification missed, is not withdrawn at its end", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{2100, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9100, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 || !s.Since.Equal(operT0) || !s.HoldUntil.IsZero() {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"a failed read does not end a down hold; the next read down is measured from the first", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{1500, "fail", chgNone, false, true, OperReasonHoldDown, nil},
			{1800, "down", chgNone, false, true, OperReasonHoldDown, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(2100)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			{2100, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"a down hold that ends on a failed read waits for a read down, and is not sent on meanwhile", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{1500, "fail", chgNone, false, true, OperReasonHoldDown, nil},
			{2100, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{2150, "fail", chgNone, false, true, OperReasonHoldDown, nil},
			// Confirmed: out at once, the hold having run from 100.
			{2200, "down", chgEl, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 1 || !s.Since.Equal(at(2200)) {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"a down hold that ends on a failed read is dropped by a read up", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{1500, "fail", chgNone, false, true, OperReasonHoldDown, nil},
			{2100, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{2200, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 {
					t.Fatalf("flaps %d", s.Flaps)
				}
			}},
		}},
		{"a loss whose evidence went stale inside the down hold is not believed without a read", func() *operMachine {
			return newOperMachine(operHold{down: 20 * time.Second}, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{200, "fail", chgNone, false, true, OperReasonHoldDown, nil},
			{15100, "tick", chgNone, false, true, OperReasonStale, nil},
			{20100, "fail", chgNone, false, true, OperReasonStale, nil},
			{25000, "tick", chgNone, false, true, OperReasonStale, nil},
			{26000, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"stale evidence with no failed read is not believed either", func() *operMachine {
			return newOperMachine(operHold{down: 20 * time.Second}, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{20100, "tick", chgNone, false, true, OperReasonStale, nil},
			{20200, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"a blip shorter than the down hold is not a flap", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{900, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 || !s.HoldUntil.IsZero() {
					t.Fatalf("status %+v", s)
				}
			}},
			{5000, "tick", chgNone, true, true, OperReasonNone, nil},
		}},
		{"admin-down and deletion do not wait out a down hold", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "admin", chgBoth, false, false, OperReasonAdminDown, nil},
			{200, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{1200, "up", chgEl, true, true, OperReasonNone, nil},
			{1300, "gone", chgBoth, false, false, OperReasonGone, nil},
		}},
		{"every kind of down is down", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "dormant", chgBoth, false, false, OperReasonDormant, nil},
			{200, "admin", chgNone, false, false, OperReasonAdminDown, nil},
		}},
		{"a deleted device is final", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "gone", chgBoth, false, false, OperReasonGone, func(t *testing.T, s OperStatus) {
				if s.Observed != OperDown || s.Flaps != 1 {
					t.Fatalf("status %+v", s)
				}
			}},
			{200, "up", chgNone, false, false, OperReasonGone, nil},
			{300, "restart", chgNone, false, false, OperReasonGone, nil},
			{400, "open", chgNone, false, false, OperReasonGone, nil},
			{99000, "tick", chgNone, false, false, OperReasonGone, func(t *testing.T, s OperStatus) {
				if s.Stale || s.Flaps != 1 {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"a backend not open cannot send, and routing keeps its decision", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "close", chgTx, false, true, OperReasonNotOpen, nil},
			// A read is of the netdev: it does not open the backend.
			{200, "up", chgNone, false, true, OperReasonNotOpen, nil},
			{300, "fail", chgNone, false, true, OperReasonNotOpen, nil},
			{400, "open", chgTx, true, true, OperReasonUnreadable, nil},
		}},
		{"an unsupported driver is eligible for good, and sends when its backend is open", cold, []operStep{
			{0, "unsupported", chgNone, true, true, OperReasonUnsupported, nil},
			{100, "down", chgNone, true, true, OperReasonUnsupported, nil},
			{200, "close", chgTx, false, true, OperReasonNotOpen, nil},
			{250, "up", chgNone, false, true, OperReasonNotOpen, nil},
			{280, "open", chgTx, true, true, OperReasonUnsupported, nil},
			{300, "gone", chgNone, true, true, OperReasonUnsupported, nil},
			{99000, "tick", chgNone, true, true, OperReasonUnsupported, func(t *testing.T, s OperStatus) {
				if s.Stale || s.Flaps != 0 {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"an unsupported driver that was closed first is still closed", cold, []operStep{
			{0, "close", chgTx, false, true, OperReasonNotOpen, nil},
			{1, "unsupported", chgNone, false, true, OperReasonNotOpen, nil},
			{2, "open", chgTx, true, true, OperReasonUnsupported, nil},
			{3, "uncertain", chgTx, false, true, OperReasonIdentityUncertain, nil},
		}},
		{"an uncertain identity keeps the decision, sends nothing and believes no recovery", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{100, "uncertain", chgNone, false, false, OperReasonIdentityUncertain, nil},
			{200, "up", chgNone, false, false, OperReasonIdentityUncertain, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.IsZero() {
					t.Fatalf("a hold began on a device not known: %+v", s)
				}
			}},
			{5000, "up", chgNone, false, false, OperReasonIdentityUncertain, nil},
		}},
		{"an uncertain identity sends nothing, and still believes a loss", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "uncertain", chgTx, false, true, OperReasonIdentityUncertain, nil},
			{150, "up", chgNone, false, true, OperReasonIdentityUncertain, nil},
			{200, "down", chgEl, false, false, OperReasonIdentityUncertain, nil},
		}},
		{"not-present is not a loss until it is verified: kept, and not sent on", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1, "absent", chgTx, false, true, OperReasonNotPresent, func(t *testing.T, s OperStatus) {
				if s.Observed != OperUnknown || s.ReadErrors != 1 || !s.LastGoodAt.Equal(at(0)) {
					t.Fatalf("status %+v", s)
				}
			}},
			// A failed read after it knows no better.
			{2, "fail", chgNone, false, true, OperReasonNotPresent, nil},
			{3, "up", chgTx, true, true, OperReasonNone, nil},
			{4, "absent", chgTx, false, true, OperReasonNotPresent, nil},
			{5, "gone", chgEl, false, false, OperReasonGone, nil},
		}},
		{"an operstate nobody knows is a read with no answer", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1, "odd", chgNone, true, true, OperReasonUnreadable, func(t *testing.T, s OperStatus) {
				if s.Observed != OperUnknown || s.ReadErrors != 1 {
					t.Fatalf("status %+v", s)
				}
			}},
			{2, "down", chgBoth, false, false, OperReasonCarrier, nil},
			// Nor is it a recovery, and it ends the up hold as a failed read does.
			{3, "odd", chgNone, false, false, OperReasonCarrier, nil},
			{4, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{1004, "odd", chgNone, true, false, OperReasonUnreadable, nil},
		}},

		// Restart grace.
		{"an up link survives a restart darker than nothing but shorter than the grace", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(9000)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			{1100, "close", chgTx, false, true, OperReasonRestarting, nil},
			{1500, "open", chgTx, true, true, OperReasonNone, nil},
			// The bind darkens the link: seen, sent nowhere, decided nothing.
			{1600, "down", chgTx, false, true, OperReasonRestarting, nil},
			{4000, "fail", chgNone, false, true, OperReasonRestarting, nil},
			{6000, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 || !s.Since.Equal(operT0) || !s.HoldUntil.IsZero() {
					t.Fatalf("status %+v", s)
				}
			}},
			// Recovered: the grace is over, and a loss now is a loss.
			{6500, "down", chgBoth, false, false, OperReasonCarrier, nil},
		}},
		{"a link still down when the grace ends is out", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1600, "down", chgTx, false, true, OperReasonRestarting, nil},
			{8999, "down", chgNone, false, true, OperReasonRestarting, nil},
			// The grace ends: that is a reason to read, and decides nothing.
			{9000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9000, "down", chgEl, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 1 || !s.Since.Equal(at(9000)) {
					t.Fatalf("status %+v", s)
				}
			}},
			// Out by a loss: back only when up, and held.
			{9500, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{10500, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"a link that came back inside the grace, the notification missed, is not withdrawn at its end", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			// The bind's dark is read, and read again; the recovery is not.
			{1600, "down", chgTx, false, true, OperReasonRestarting, nil},
			{6200, "down", chgNone, false, true, OperReasonRestarting, nil},
			{9000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{20000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{20100, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 || !s.Since.Equal(operT0) {
					t.Fatalf("status %+v", s)
				}
			}},
		}},
		{"a grace that ends on failed reads withdraws nothing from a read inside it", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1600, "down", chgTx, false, true, OperReasonRestarting, nil},
			{5300, "fail", chgNone, false, true, OperReasonRestarting, nil},
			// The grace is over, and the only loss read was the bind's dark.
			{9000, "fail", chgNone, false, true, OperReasonHoldDown, nil},
			{9100, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9600, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 {
					t.Fatalf("flaps %d", s.Flaps)
				}
			}},
		}},
		{"a grace that ends on failed reads is out at the read that confirms the loss", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1600, "down", chgTx, false, true, OperReasonRestarting, nil},
			{5300, "fail", chgNone, false, true, OperReasonRestarting, nil},
			{9000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9400, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"repeated restarts keep the first deadline", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1600, "down", chgTx, false, true, OperReasonRestarting, nil},
			{5000, "restart", chgNone, false, true, OperReasonRestarting, nil},
			{8000, "restart", chgNone, false, true, OperReasonRestarting, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(9000)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			{9000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9000, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"a restart that arrives after the grace ended does not cover the old loss", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1600, "down", chgTx, false, true, OperReasonRestarting, nil},
			// Nobody ticked at 9000. The restart at 9500 begins a grace of its
			// own, which is not this loss's: its deadline is still 9000, and
			// the next read down is past it.
			{9500, "restart", chgNone, false, true, OperReasonHoldDown, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(9000)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			{9600, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"a restart after the grace ended gets a grace of its own", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{9000, "tick", chgNone, true, true, OperReasonNone, nil},
			{20000, "up", chgNone, true, true, OperReasonNone, nil},
			{20000, "restart", chgNone, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(28000)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			{21000, "down", chgTx, false, true, OperReasonRestarting, nil},
			{27000, "up", chgTx, true, true, OperReasonNone, nil},
		}},
		{"admin-down overrides the grace", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1600, "admin", chgBoth, false, false, OperReasonAdminDown, nil},
			{2000, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{3000, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"deletion overrides the grace", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1600, "gone", chgBoth, false, false, OperReasonGone, nil},
		}},
		{"a grace does not bring a down link back", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{1000, "restart", chgNone, false, false, OperReasonCarrier, nil},
			{1100, "close", chgNone, false, false, OperReasonRestarting, nil},
			{1500, "open", chgNone, false, false, OperReasonCarrier, nil},
			{9000, "tick", chgNone, false, false, OperReasonCarrier, nil},
			{9500, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{10500, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"a recovery inside the grace ends it: the next loss is a loss", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{100, "restart", chgNone, false, false, OperReasonCarrier, nil},
			{300, "down", chgNone, false, false, OperReasonCarrier, nil},
			{500, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{1500, "up", chgEl, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.IsZero() {
					t.Fatalf("the grace outlived the recovery: %+v", s)
				}
			}},
			{2000, "down", chgBoth, false, false, OperReasonCarrier, nil},
		}},
		{"a grace that ends with nothing read keeps the decision", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{2000, "fail", chgNone, true, true, OperReasonRestarting, nil},
			{9000, "tick", chgNone, true, true, OperReasonUnreadable, nil},
		}},
		{"a loss read before the restart is not covered by its grace", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{500, "restart", chgNone, false, true, OperReasonHoldDown, nil},
			{2100, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"a recovery from a loss read before the restart does not end its grace", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{100, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{500, "restart", chgNone, false, true, OperReasonHoldDown, nil},
			{600, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(8500)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			// Dark now is the bind's.
			{700, "down", chgTx, false, true, OperReasonRestarting, nil},
			{8500, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"the down hold and the grace: the later of the two", func() *operMachine {
			return newOperMachine(operHold{up: time.Second, down: 9 * time.Second}, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1500, "down", chgTx, false, true, OperReasonRestarting, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(10500)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			{9000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9100, "down", chgNone, false, true, OperReasonHoldDown, nil},
			{10500, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{10500, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},

		// The grace is for the bind's dark, which begins as the port binds: a
		// loss that begins within operBindOnset of the restart. Not for a
		// carrier lost later inside the grace.
		{"a loss 1.5 s after the restart, the link read up in between, is in its onset: covered to the end of the grace", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			// A bind can darken the link after a first read up: that read does
			// not end the grace.
			{1100, "up", chgNone, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(9000)) {
					t.Fatalf("the grace ended at a read up in the onset: %+v", s)
				}
			}},
			{2500, "down", chgTx, false, true, OperReasonRestarting, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(9000)) {
					t.Fatalf("hold until %v, want the end of the grace", s.HoldUntil)
				}
			}},
			{8999, "down", chgNone, false, true, OperReasonRestarting, nil},
			{9000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9000, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"a loss 3 s after the restart, the link read up in between, is past its onset: believed at once", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1100, "up", chgNone, true, true, OperReasonNone, nil},
			{4000, "down", chgBoth, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 1 || !s.Since.Equal(at(4000)) {
					t.Fatalf("status %+v", s)
				}
			}},
			// The grace is not what brings it back either: up, and held.
			{4500, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{5500, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"the onset ends operBindOnset after the restart: a loss at its last moment is covered, one a millisecond later is not", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{3000, "down", chgTx, false, true, OperReasonRestarting, nil},
			{3500, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.IsZero() {
					t.Fatalf("dark and back in the grace did not end it: %+v", s)
				}
			}},
			{10000, "restart", chgNone, true, true, OperReasonNone, nil},
			{12001, "down", chgBoth, false, false, OperReasonCarrier, nil},
		}},
		{"a loss past the onset with nothing read since the restart is believed at once too", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1500, "fail", chgNone, true, true, OperReasonRestarting, nil},
			{3100, "down", chgBoth, false, false, OperReasonCarrier, nil},
		}},
		{"past the onset the down hold is all a loss waits for", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{4000, "down", chgTx, false, true, OperReasonHoldDown, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(6000)) {
					t.Fatalf("hold until %v, want the end of the down hold", s.HoldUntil)
				}
			}},
			{6000, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"a recovery from a loss past the onset does not end the grace, and gives the next loss none", func() *operMachine {
			return newOperMachine(holdDown, 1, operT0)
		}, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{4000, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{4500, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(9000)) {
					t.Fatalf("status %+v, want the grace still running", s)
				}
			}},
			{5000, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{7000, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		// A second restart binds again: a loss in its onset is its doing,
		// held to the end of the first restart's grace, not to one of its own.
		{"a second restart inside the grace opens an onset of its own, and keeps the first one's end", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{4000, "restart", chgNone, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(9000)) {
					t.Fatalf("hold until %v, want the first restart's", s.HoldUntil)
				}
			}},
			{4100, "down", chgTx, false, true, OperReasonRestarting, nil},
			{8999, "down", chgNone, false, true, OperReasonRestarting, nil},
			{9000, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		{"past the onset of the second restart a loss is believed at once", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{4000, "restart", chgNone, true, true, OperReasonNone, nil},
			{6100, "down", chgBoth, false, false, OperReasonCarrier, nil},
		}},
		{"a second restart does not forgive a loss read before it", func() *operMachine {
			m := newOperMachine(operHold{down: 500 * time.Millisecond}, 1, at(0))
			m.observe(at(0), OperUp, OperReasonNone)
			return m
		}, []operStep{
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{4000, "down", chgTx, false, true, OperReasonHoldDown, nil},
			{4200, "restart", chgNone, false, true, OperReasonHoldDown, nil},
			{4500, "down", chgEl, false, false, OperReasonCarrier, nil},
		}},
		// QA's timeline: a commit restarted an AF_XDP port, the link read up as
		// the new runner started, and its carrier was really lost afterwards;
		// routing kept the port for the rest of the 8 s. A carrier lost in the
		// first operBindOnset cannot be told from a bind that darkens the link
		// late, and is still covered (the case above); the same loss from there
		// on is out at the read that finds it.
		{"a carrier lost after the restart's onset is out at once (QA's timeline, past the onset)", cold, []operStep{
			{0, "up", chgNone, true, true, OperReasonNone, nil},
			{1000, "restart", chgNone, true, true, OperReasonNone, nil},
			{1000, "close", chgTx, false, true, OperReasonRestarting, nil},
			{1200, "open", chgTx, true, true, OperReasonNone, nil},
			{1200, "up", chgNone, true, true, OperReasonNone, nil},
			{3200, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{9000, "tick", chgNone, false, false, OperReasonCarrier, nil},
		}},
		{"a read up that comes after the evidence expired begins a hold and completes none", cold, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{1000, "up", chgTx, true, false, OperReasonHoldUp, nil},
			// Nobody ticked at 16000: the caller is late, and what it brings
			// is 16 s after the only read up.
			{17000, "up", chgNone, true, false, OperReasonHoldUp, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(18000)) || s.Stale {
					t.Fatalf("status %+v", s)
				}
			}},
			{18000, "up", chgEl, true, true, OperReasonNone, nil},
		}},
		{"a read at the very moment the evidence expires keeps the up hold; a tick there ends it", func() *operMachine {
			return newOperMachine(operHold{up: 20 * time.Second}, 1, operT0)
		}, []operStep{
			{0, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{1000, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{16000, "up", chgNone, true, false, OperReasonHoldUp, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.Equal(at(21000)) {
					t.Fatalf("hold until %v", s.HoldUntil)
				}
			}},
			{21000, "up", chgEl, true, true, OperReasonNone, nil},
			{21100, "down", chgBoth, false, false, OperReasonCarrier, nil},
			{22000, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{37000, "tick", chgNone, true, false, OperReasonStale, nil},
			{42000, "up", chgNone, true, false, OperReasonHoldUp, nil},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { runOperSteps(t, c.m(), c.steps) })
	}
}

// A port restart replaces the attachment: the decision crosses, the readings
// do not.
func TestOperCarry(t *testing.T) {
	upThenRestart := func() operEvidence {
		m := cold()
		m.observe(at(0), OperUp, OperReasonNone)
		m.observe(at(100), OperDown, OperReasonCarrier)
		m.observe(at(200), OperUp, OperReasonNone)
		m.observe(at(1200), OperUp, OperReasonNone) // two flaps, eligible since 1200
		m.restart(at(2000), at(2000), testGrace)
		m.closed(at(2001))
		return m.carry()
	}
	downThenRestart := func() operEvidence {
		m := cold()
		m.observe(at(0), OperUp, OperReasonNone)
		m.observe(at(100), OperDown, OperReasonCarrier)
		m.restart(at(2000), at(2000), testGrace)
		return m.carry()
	}

	t.Run("carried up survives the dark of the bind, on a new generation", func(t *testing.T) {
		m := resumeOperMachine(defaultOperHold, 2, at(2500), upThenRestart(), true)
		s := m.status()
		if !s.Eligible || !s.TxReady || s.Reason != OperReasonRestarting || s.Attachment != 2 || s.Flaps != 2 ||
			!s.Since.Equal(at(1200)) || !s.HoldUntil.Equal(at(10000)) || !s.LastGoodAt.IsZero() || s.Observed != OperUnknown {
			t.Fatalf("resumed status %+v", s)
		}
		runOperSteps(t, m, []operStep{
			{2600, "down", chgTx, false, true, OperReasonRestarting, nil},
			{7000, "up", chgTx, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 2 || !s.Since.Equal(at(1200)) {
					t.Fatalf("status %+v", s)
				}
			}},
		})
	})
	t.Run("the second restart keeps the deadline of the first, across attachments", func(t *testing.T) {
		m := resumeOperMachine(defaultOperHold, 2, at(2500), upThenRestart(), true)
		m.observe(at(2600), OperDown, OperReasonCarrier)
		m.restart(at(6000), at(6000), testGrace)
		m3 := resumeOperMachine(defaultOperHold, 3, at(6500), m.carry(), true)
		// The loss read on the attachment before is still pending, and still
		// dark; nothing was read here yet, so its deadline asks for a read.
		if d, k := m3.nextDeadline(); k != operDueRead || !d.Equal(at(10000)) {
			t.Fatalf("next deadline %v %v, want a read at the first restart's (10000 ms)", d, k)
		}
		if s := m3.status(); s.TxReady || !s.Eligible || s.Reason != OperReasonRestarting {
			t.Fatalf("resumed status %+v", s)
		}
		runOperSteps(t, m3, []operStep{
			{6600, "down", chgNone, false, true, OperReasonRestarting, nil},
			{9999, "tick", chgNone, false, true, OperReasonRestarting, nil},
			{10000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{10000, "down", chgEl, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 3 || s.Attachment != 3 {
					t.Fatalf("status %+v", s)
				}
			}},
		})
	})
	t.Run("carried down stays down until up, and held", func(t *testing.T) {
		m := resumeOperMachine(defaultOperHold, 2, at(2500), downThenRestart(), true)
		s := m.status()
		// Known down on the same device: not sent on until it is read up,
		// though nothing was read on this attachment (Observed, LastGoodAt).
		if s.Eligible || s.TxReady || !s.Since.Equal(at(100)) || s.Flaps != 1 || s.Reason != OperReasonCarrier ||
			s.Observed != OperUnknown || !s.LastGoodAt.IsZero() {
			t.Fatalf("resumed status %+v", s)
		}
		runOperSteps(t, m, []operStep{
			{3000, "fail", chgNone, false, false, OperReasonCarrier, nil},
			{10000, "tick", chgNone, false, false, OperReasonCarrier, nil},
			{11000, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{11999, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{12000, "up", chgEl, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 2 {
					t.Fatalf("flaps %d", s.Flaps)
				}
			}},
		})
	})
	t.Run("carried down inside the grace still waits for up", func(t *testing.T) {
		m := resumeOperMachine(defaultOperHold, 2, at(2500), downThenRestart(), true)
		runOperSteps(t, m, []operStep{
			{2600, "down", chgNone, false, false, OperReasonCarrier, nil},
			{3000, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{4000, "up", chgEl, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if !s.HoldUntil.IsZero() {
					t.Fatalf("the grace (to 10000 ms) outlived the recovery: %+v", s)
				}
			}},
			// Recovered and verified: the grace does not cover this.
			{4500, "down", chgBoth, false, false, OperReasonCarrier, nil},
		})
	})
	t.Run("nothing is carried to another device", func(t *testing.T) {
		m := resumeOperMachine(defaultOperHold, 2, at(2500), downThenRestart(), false)
		s := m.status()
		if !s.Eligible || s.Flaps != 0 || !s.Since.Equal(at(2500)) || s.Reason != OperReasonUnverified || !s.HoldUntil.IsZero() || s.Attachment != 2 {
			t.Fatalf("status %+v", s)
		}
		// And no grace: its first reading decides.
		runOperSteps(t, m, []operStep{{2600, "down", chgBoth, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
			if s.Flaps != 0 {
				t.Fatalf("flaps %d", s.Flaps)
			}
		}}})
	})
	t.Run("a grace already over when the attachment resumes is over", func(t *testing.T) {
		m := resumeOperMachine(defaultOperHold, 2, at(10000), upThenRestart(), true)
		runOperSteps(t, m, []operStep{{10100, "down", chgBoth, false, false, OperReasonCarrier, nil}})
	})
	t.Run("an undecided attachment carries no first decision", func(t *testing.T) {
		m := cold()
		m.readFailed(at(10))
		m.restart(at(100), at(100), testGrace)
		m2 := resumeOperMachine(defaultOperHold, 2, at(200), m.carry(), true)
		runOperSteps(t, m2, []operStep{
			{300, "down", chgTx, false, true, OperReasonRestarting, nil},
			{8100, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{8100, "down", chgEl, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 {
					t.Fatalf("flaps %d: the first decision is not a flap", s.Flaps)
				}
			}},
		})
	})
}

// What is known of the device crosses a restart with its age: a restart gives
// a pending loss no new deadline, old news no new youth, and a wire known
// dark no light.
func TestOperCarryContinuity(t *testing.T) {
	t.Run("a loss read before the restart keeps its deadline on the next attachment", func(t *testing.T) {
		m := newOperMachine(operHold{down: 2 * time.Second}, 1, at(0))
		m.observe(at(0), OperUp, OperReasonNone)
		m.observe(at(100), OperDown, OperReasonCarrier)
		m.restart(at(500), at(500), testGrace)
		b := resumeOperMachine(m.hold, 2, at(600), m.carry(), true)
		if s := b.status(); !s.Eligible || s.TxReady || s.Reason != OperReasonHoldDown || !s.HoldUntil.Equal(at(2100)) {
			t.Fatalf("resumed status %+v", s)
		}
		if d, k := b.nextDeadline(); k != operDueRead || !d.Equal(at(2100)) {
			t.Fatalf("next deadline %v %v, want a read at 2100 ms", d, k)
		}
		runOperSteps(t, b, []operStep{
			{600, "down", chgNone, false, true, OperReasonHoldDown, nil},
			{2099, "down", chgNone, false, true, OperReasonHoldDown, nil},
			{2100, "down", chgEl, false, false, OperReasonCarrier, func(t *testing.T, s OperStatus) {
				if s.Flaps != 1 || !s.Since.Equal(at(2100)) {
					t.Fatalf("status %+v", s)
				}
			}},
		})
	})
	t.Run("restarts more often than the down hold do not keep a dark link in", func(t *testing.T) {
		m := newOperMachine(operHold{down: 3 * time.Second}, 1, at(0))
		m.observe(at(0), OperUp, OperReasonNone)
		m.observe(at(100), OperDown, OperReasonCarrier)
		for i := 1; i <= 3; i++ {
			ms := i * 2000
			m.restart(at(ms), at(ms), testGrace)
			m = resumeOperMachine(m.hold, uint64(i+1), at(ms+1), m.carry(), true)
			m.observe(at(ms+2), OperDown, OperReasonCarrier)
			m.tick(at(ms + 1000))
		}
		// Due at 3100: decided by the first read down after it, at 4002. The
		// restart at 4000 is not a read.
		if s := m.status(); s.Eligible || s.TxReady || !s.Since.Equal(at(4002)) || s.Flaps != 1 {
			t.Fatalf("after 7 s down across three restarts: %+v", s)
		}
	})
	t.Run("a restart does not make old news young", func(t *testing.T) {
		m := cold()
		m.observe(at(0), OperUp, OperReasonNone)
		m.readFailed(at(100))
		m.tick(at(15000))
		if !m.status().Stale {
			t.Fatal("not stale after 15 s")
		}
		m.restart(at(16000), at(16000), testGrace)
		b := resumeOperMachine(m.hold, 2, at(16001), m.carry(), true)
		if s := b.status(); !s.Stale || !s.Eligible || !s.LastGoodAt.IsZero() || s.ReadErrors != 0 {
			t.Fatalf("resumed status %+v", s)
		}
		b.readFailed(at(16002))
		if !b.status().Stale {
			t.Fatal("stale cleared by a restart and a failed read")
		}
		// And one not yet stale becomes so 15 s after its last good read,
		// not 15 s after the restart.
		m = cold()
		m.observe(at(0), OperUp, OperReasonNone)
		m.restart(at(10000), at(10000), testGrace)
		b = resumeOperMachine(m.hold, 2, at(10001), m.carry(), true)
		if d, k := b.nextDeadline(); k != operDueStatus || !d.Equal(at(15000)) {
			t.Fatalf("next deadline %v %v, want stale at 15000 ms", d, k)
		}
		if b.tick(at(15000)); !b.status().Stale {
			t.Fatal("not stale 15 s after the last good read")
		}
		if b.observe(at(15001), OperUp, OperReasonNone); b.status().Stale {
			t.Fatal("still stale after a good read")
		}
	})
	t.Run("a device known down is not sent on through an unreadable restart", func(t *testing.T) {
		m := cold()
		m.observe(at(0), OperDown, OperReasonCarrier)
		m.restart(at(50), at(50), testGrace)
		b := resumeOperMachine(m.hold, 2, at(100), m.carry(), true)
		runOperSteps(t, b, []operStep{
			{101, "fail", chgNone, false, false, OperReasonCarrier, nil},
			{9000, "fail", chgNone, false, false, OperReasonCarrier, nil},
			{9100, "up", chgTx, true, false, OperReasonHoldUp, nil},
		})
	})
	t.Run("not-present crosses every restart until something is read", func(t *testing.T) {
		m := cold()
		m.observe(at(0), OperUp, OperReasonNone)
		operDo(m, at(10), "absent")
		for i := 1; i <= 3; i++ {
			m.restart(at(i*100-80), at(i*100-80), testGrace)
			m.closed(at(i*100 - 80))
			m = resumeOperMachine(m.hold, uint64(i+1), at(i*100), m.carry(), true)
			if s := m.status(); s.TxReady || !s.Eligible || s.Reason != OperReasonNotPresent {
				t.Fatalf("restart %d: %+v", i, s)
			}
			m.readFailed(at(i*100 + 1))
			if s := m.status(); s.TxReady || !s.Eligible || s.Reason != OperReasonNotPresent {
				t.Fatalf("restart %d, after a failed read: %+v", i, s)
			}
		}
		runOperSteps(t, m, []operStep{{400, "up", chgTx, true, true, OperReasonNone, nil}})
	})
	t.Run("a link that came back inside the grace on the next attachment is not withdrawn at its end", func(t *testing.T) {
		m := cold()
		m.observe(at(0), OperUp, OperReasonNone)
		m.restart(at(1000), at(1000), testGrace)
		b := resumeOperMachine(m.hold, 2, at(1200), m.carry(), true)
		b.observe(at(1200), OperDown, OperReasonCarrier)
		b.observe(at(6200), OperDown, OperReasonCarrier)
		// The end of the grace asks for a read, and is not one.
		if d, k := b.nextDeadline(); k != operDueRead || !d.Equal(at(9000)) {
			t.Fatalf("next deadline %v %v, want a read at 9000 ms", d, k)
		}
		runOperSteps(t, b, []operStep{
			{9000, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{9000, "up", chgTx, true, true, OperReasonNone, nil},
			{11200, "up", chgNone, true, true, OperReasonNone, nil},
			{12200, "up", chgNone, true, true, OperReasonNone, func(t *testing.T, s OperStatus) {
				if s.Flaps != 0 || !s.Since.Equal(operT0) {
					t.Fatalf("status %+v", s)
				}
			}},
		})
	})
	t.Run("a caller that is late ends where a timely one does", func(t *testing.T) {
		m := newOperMachine(operHold{up: 20 * time.Second}, 1, operT0)
		m.observe(at(0), OperDown, OperReasonCarrier)
		m.observe(at(1000), OperUp, OperReasonNone)
		timely := *m
		timely.tick(at(16000)) // the only read up is 15 s old: the hold is over
		timely.observe(at(22000), OperUp, OperReasonNone)
		m.observe(at(22000), OperUp, OperReasonNone)
		if m.status() != timely.status() || m.status().Eligible || !m.status().HoldUntil.Equal(at(42000)) {
			t.Fatalf("late %+v\ntimely %+v", m.status(), timely.status())
		}
	})
	t.Run("a loss, a recovery and a doubt across a chain of restarts", func(t *testing.T) {
		h := operHold{up: time.Second, down: 7 * time.Second}
		m := newOperMachine(h, 1, operT0)
		m.observe(at(0), OperUp, OperReasonNone)
		m.observe(at(50), OperDown, OperReasonCarrier)
		for i := 1; i <= 9; i++ {
			m.restart(at(1000*i), at(1000*i), testGrace)
			m.closed(at(1000 * i))
			m = resumeOperMachine(h, uint64(i+1), at(1000*i+5), m.carry(), true)
			if m.status().TxReady {
				t.Fatalf("restart %d: sent on a wire known dark: %+v", i, m.status())
			}
			m.observe(at(1000*i+10), OperDown, OperReasonCarrier)
			if i == 4 {
				// The hold shortened: measured from the first read of the
				// loss (50), so due at 5050, by a read.
				h.down = 5 * time.Second
				m.setHold(at(4100), h)
			}
			if m.status().Eligible != (i < 6) {
				t.Fatalf("restart %d: %+v", i, m.status())
			}
		}
		runOperSteps(t, m, []operStep{
			{10000, "up", chgTx, true, false, OperReasonHoldUp, nil},
			{10500, "close", chgTx, false, false, OperReasonRestarting, nil},
			{10900, "open", chgTx, true, false, OperReasonNone, nil},
			// A second after the first read up, but not a second of it open.
			{11000, "up", chgNone, true, false, OperReasonHoldUp, nil},
			{12000, "up", chgEl, true, true, OperReasonNone, nil},
			{13000, "uncertain", chgTx, false, true, OperReasonIdentityUncertain, nil},
			{14000, "down", chgNone, false, true, OperReasonIdentityUncertain, nil},
			{20000, "down", chgEl, false, false, OperReasonIdentityUncertain, nil},
			{25000, "up", chgNone, false, false, OperReasonIdentityUncertain, nil},
			{28000, "up", chgNone, false, false, OperReasonIdentityUncertain, nil},
			// Eligible by policy; still not the device that was opened.
			{29000, "unsupported", chgEl, false, true, OperReasonIdentityUncertain, nil},
			{30000, "close", chgNone, false, true, OperReasonNotOpen, nil},
			{31000, "open", chgNone, false, true, OperReasonIdentityUncertain, nil},
		})
	})
	t.Run("a loss carried and never read again waits for a read when its deadline passes", func(t *testing.T) {
		m := newOperMachine(operHold{down: 2 * time.Second}, 1, at(0))
		m.observe(at(0), OperUp, OperReasonNone)
		m.observe(at(100), OperDown, OperReasonCarrier)
		m.restart(at(500), at(500), testGrace)
		b := resumeOperMachine(m.hold, 2, at(600), m.carry(), true)
		runOperSteps(t, b, []operStep{
			{2100, "tick", chgNone, false, true, OperReasonHoldDown, nil},
			{3000, "fail", chgNone, false, true, OperReasonHoldDown, nil},
			{3100, "down", chgEl, false, false, OperReasonCarrier, nil},
		})
	})
}

// Everything known of the device crosses a restart, by being one record that
// is handed on whole: a field added to it is carried, or this fails. Nothing
// of it crosses to another device.
func TestOperCarryIsWhole(t *testing.T) {
	var c operEvidence
	v := reflect.ValueOf(&c).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		f = reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem() // not exported: settable this way only
		switch f.Interface().(type) {
		case bool:
			f.SetBool(true)
		case uint64, uint8:
			f.SetUint(uint64(7 + i))
		case OperState:
			f.Set(reflect.ValueOf(OperDown))
		case OperReason:
			f.Set(reflect.ValueOf(OperReasonDormant))
		case time.Time:
			f.Set(reflect.ValueOf(at(3600_000 + i))) // later than the resume: nothing has expired
		default:
			t.Fatalf("operEvidence.%s: a %s, which this test cannot fill: teach it", v.Type().Field(i).Name, f.Type())
		}
		if f.IsZero() {
			t.Fatalf("operEvidence.%s was left zero", v.Type().Field(i).Name)
		}
	}
	got := resumeOperMachine(defaultOperHold, 2, at(0), c, true).carry()
	for i := 0; i < v.NumField(); i++ {
		if g := reflect.ValueOf(got).Field(i); fmt.Sprint(g) != fmt.Sprint(v.Field(i)) {
			t.Errorf("operEvidence.%s does not cross a restart: %v became %v", v.Type().Field(i).Name, v.Field(i), g)
		}
	}
	if got != c {
		t.Errorf("carried %+v\nresumed %+v", c, got)
	}
	if other, fresh := resumeOperMachine(defaultOperHold, 2, at(0), c, false), cold(); other.carry() != fresh.carry() {
		t.Errorf("another device took evidence: %+v, a cold start has %+v", other.carry(), fresh.carry())
	}
	// And only that record crosses: the rest of a resumed machine is a new one's.
	old := cold()
	for _, do := range []string{"down", "up", "absent", "close", "uncertain", "restart"} {
		operDo(old, at(100), do)
	}
	next, fresh := *resumeOperMachine(old.hold, 2, at(100), old.carry(), true), *newOperMachine(old.hold, 2, at(100))
	next.ev, fresh.ev = operEvidence{}, operEvidence{}
	if next != fresh {
		t.Errorf("something of the old opening crossed: %+v, a new one has %+v", next, fresh)
	}
}

func TestOperSetHold(t *testing.T) {
	m := cold()
	m.observe(at(0), OperDown, OperReasonCarrier)
	m.observe(at(100), OperUp, OperReasonNone)
	// A running hold is measured against the new time from when it began:
	// nothing changes but what is shown of the hold.
	if c := m.setHold(at(500), operHold{up: 3 * time.Second}); c != (operChange{status: true}) {
		t.Fatalf("change %+v", c)
	}
	if s := m.status(); !s.HoldUntil.Equal(at(3100)) {
		t.Fatalf("hold until %v", s.HoldUntil)
	}
	// Shortened to before now, it has ended, and still needs its read: the
	// link was last read up before the end of it.
	if c := m.setHold(at(600), operHold{up: 200 * time.Millisecond}); c.eligible || m.status().Eligible {
		t.Fatalf("a hold shortened past its end granted eligibility with no read: %+v", c)
	}
	// The read is due where the hold now ends, which is before now: at once.
	if d, k := m.nextDeadline(); k != operDueRead || !d.Equal(at(300)) {
		t.Fatalf("next deadline %v %v", d, k)
	}
	if c := m.observe(at(700), OperUp, OperReasonNone); !c.eligible || !m.status().Eligible {
		t.Fatalf("the read after the hold ended is not believed: %+v", c)
	}
	// No hold at all: a recovery is believed as it is read. Negative is none.
	m.setHold(at(800), operHold{up: -time.Second, down: -time.Second})
	m.observe(at(900), OperDown, OperReasonCarrier)
	if c := m.observe(at(1000), OperUp, OperReasonNone); !c.eligible || !c.txReady {
		t.Fatalf("change %+v", c)
	}
}

func TestOperNextDeadline(t *testing.T) {
	const none, status, read = operDueNone, operDueStatus, operDueRead
	want := func(t *testing.T, m *operMachine, ms int, kind operDue) {
		t.Helper()
		d, k := m.nextDeadline()
		if k != kind || (kind != none && !d.Equal(at(ms))) {
			t.Fatalf("deadline %v kind %d, want %v kind %d", d, k, at(ms), kind)
		}
	}
	reread := int(operRereadAfter / time.Millisecond)

	m := newOperMachine(operHold{up: time.Second, down: 2 * time.Second}, 1, operT0)
	want(t, m, 15000, status) // stale, from the start
	m.observe(at(1000), OperUp, OperReasonNone)
	want(t, m, 16000, status) // stale, from the read
	m.readFailed(at(2000))
	want(t, m, 16000, status) // a failed read moves nothing
	m.observe(at(3000), OperDown, OperReasonCarrier)
	want(t, m, 5000, read) // the down hold ends in a read: the one that began it cannot speak for then
	m.restart(at(3500), at(3500), testGrace)
	want(t, m, 5000, read) // a loss from before the restart is not covered by its grace
	m.observe(at(4000), OperUp, OperReasonNone)
	want(t, m, 11500, status) // the grace, which that recovery did not end: the loss was not its doing
	m.observe(at(4100), OperDown, OperReasonCarrier)
	want(t, m, 11500, read) // a loss inside the grace waits for its end, and then for a read
	m.readFailed(at(4200))
	want(t, m, 11500, read)
	m.observe(at(6200), OperUp, OperReasonNone)
	want(t, m, 21200, status) // dark and back: the grace is over, stale is what is left
	m.observe(at(6300), OperDown, OperReasonCarrier)
	want(t, m, 8300, read)
	if c := m.tick(at(8300)); c != (operChange{}) || !m.status().Eligible {
		t.Fatalf("the end of the down hold withdrew eligibility by itself: %+v", c)
	}
	want(t, m, 8300, read) // not read: due still
	if c := m.observe(at(8400), OperDown, OperReasonCarrier); !c.eligible {
		t.Fatalf("the read after the end of the down hold is not believed: %+v", c)
	}
	want(t, m, 18400, status) // the damping level that loss raised decays (operDampDecay), before stale

	// An up hold ends in a read, never in a tick.
	m.observe(at(8500), OperUp, OperReasonNone)
	want(t, m, 9500, read)
	if c := m.tick(at(9500)); c != (operChange{}) || m.status().Eligible {
		t.Fatalf("the end of the up hold granted eligibility by itself: %+v", c)
	}
	want(t, m, 9500, read) // owed: the tick was no read
	m.tick(at(9600))
	want(t, m, 9500, read) // nor is another: nothing but a read puts it off
	m.closed(at(9700))
	m.opened(at(9701))
	want(t, m, 18400, status) // the hold is over with the backend closed: nothing is owed but the decay
	m.observe(at(9800), OperUp, OperReasonNone)
	want(t, m, 10800, read)
	m.tick(at(10800))
	m.tick(at(10800 + reread))
	want(t, m, 10800, read)
	// The read fails: the hold is over, not due for ever.
	m.readFailed(at(10800 + 2*reread))
	want(t, m, 18400, status)
	m.observe(at(12000), OperUp, OperReasonNone)
	want(t, m, 13000, read)
	if c := m.observe(at(13000), OperUp, OperReasonNone); !c.eligible {
		t.Fatalf("the read at the end of the up hold is not believed: %+v", c)
	}
	want(t, m, 18400, status)
	m.tick(at(28000))
	want(t, m, 0, none) // stale already: nothing is pending

	// A loss whose confirmation fails stays owed, at the same cadence.
	m.observe(at(30000), OperUp, OperReasonNone)
	m.observe(at(30100), OperDown, OperReasonCarrier)
	m.readFailed(at(30200))
	want(t, m, 32100, read)
	if c := m.tick(at(32100)); c != (operChange{}) || !m.status().Eligible {
		t.Fatalf("a loss not confirmed was believed at its deadline: %+v", c)
	}
	want(t, m, 32100, read)
	m.readFailed(at(32200))
	want(t, m, 32200+reread, read) // tried: again in a while
	m.tick(at(32300))
	m.readFailed(at(32400))
	want(t, m, 32200+reread, read) // asked for already: neither puts it off
	m.readFailed(at(32200 + reread))
	want(t, m, 32200+2*reread, read)
	if c := m.observe(at(33000), OperDown, OperReasonCarrier); !c.eligible {
		t.Fatalf("the read that confirms the loss is not believed: %+v", c)
	}
	want(t, m, 43000, status) // the decay of the level that loss raised

	// A grace that ends before the down hold does is a tick; the hold is a read.
	m.observe(at(49000), OperUp, OperReasonNone)
	m.observe(at(50000), OperUp, OperReasonNone)
	m.setHold(at(50000), operHold{up: time.Second, down: 9 * time.Second})
	m.restart(at(50000), at(50000), testGrace)
	m.observe(at(50500), OperDown, OperReasonCarrier) // in the restart's onset: held to 58000 by the grace, to 59500 by the hold
	want(t, m, 58000, status)
	m.tick(at(58000))
	want(t, m, 59500, read)
	// A hold whose time was changed to before now is owed its read, and the
	// change decides nothing.
	if c := m.setHold(at(58100), operHold{up: time.Second}); c.eligible || !m.status().Eligible {
		t.Fatalf("a down hold shortened past its end withdrew with no read: %+v", c)
	}
	want(t, m, 58000, read) // where the loss's grace ended: due at once

	m.deleted(at(60000))
	want(t, m, 0, none)
	u := cold()
	u.unsupportedDriver(at(0))
	want(t, u, 0, none)

	// An up hold longer than the evidence stays fresh asks for the read that
	// keeps it, or it would never complete.
	l := newOperMachine(operHold{up: 20 * time.Second}, 1, operT0)
	l.observe(at(0), OperDown, OperReasonCarrier)
	l.observe(at(1000), OperUp, OperReasonNone)
	want(t, l, 15000-reread+1000, read) // before the read at 1000 is old news, with time for the read to be made
	l.observe(at(15600), OperUp, OperReasonNone)
	want(t, l, 21000, read)
	if c := l.observe(at(21000), OperUp, OperReasonNone); !c.eligible {
		t.Fatalf("an up hold of 20 s, read at every deadline, did not complete: %+v", c)
	}
}

// A confirmation that keeps failing keeps the loss owed, for as long as it
// takes: asked for every operRereadAfter, never believed without the read,
// never forgotten, and believed at the read that comes.
func TestOperFailedConfirmationKeepsTheDebt(t *testing.T) {
	m := newOperMachine(operHold{down: 15 * time.Second}, 1, operT0)
	m.observe(at(0), OperUp, OperReasonNone)
	m.observe(at(100), OperDown, OperReasonCarrier)
	m.readFailed(at(200))
	due, k := m.nextDeadline()
	if k != operDueRead || !due.Equal(at(15100)) {
		t.Fatalf("next deadline %v %v, want a read at 15100 ms", due, k)
	}
	for i := 0; i < 120; i++ {
		do := []string{"fail", "odd", "absent"}[i%3]
		operDo(m, due, do)
		if s := m.status(); !s.Eligible || s.TxReady {
			t.Fatalf("attempt %d (%s): %+v", i, do, s)
		}
		next, k := m.nextDeadline()
		if k != operDueRead || next.Sub(due) != operRereadAfter {
			t.Fatalf("attempt %d (%s): next deadline %v %v, want a read %v after %v", i, do, next, k, operRereadAfter, due)
		}
		due = next
	}
	far := due.Add(240 * time.Hour)
	if c := m.tick(far); c.eligible || !m.status().Eligible || !m.status().Stale {
		t.Fatalf("after ten days unread: %+v", m.status())
	}
	if c := m.observe(far.Add(time.Millisecond), OperDown, OperReasonCarrier); !c.eligible || m.status().Eligible {
		t.Fatalf("the read that confirms the loss is not believed: %+v", m.status())
	}
}

// reopened is a port restart at ms: the restart begins, the backend closes,
// and the attachment that replaces this one on the same device is there 50 ms
// later.
func reopened(m *operMachine, ms int) *operMachine {
	m.restart(at(ms), at(ms), testGrace)
	m.closed(at(ms))
	return resumeOperMachine(m.hold, m.attachment+1, at(ms+50), m.carry(), true)
}

// A grace is its own restart's. A loss that began in the grace of one restart
// and was never confirmed (the read at the end of that grace failed) is still
// pending when a second restart begins its own grace. The link read up then
// ends that old loss and nothing else: the second restart's bind has not
// darkened the link yet, and when it does, the grace that is running covers
// it, to its end.
func TestOperGraceIsItsOwnRestarts(t *testing.T) {
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	m = reopened(m, 1000) // grace to 9000
	runOperSteps(t, m, []operStep{
		{ms: 1400, do: "down", chg: chgTx, el: true, why: OperReasonRestarting},
		{ms: 9000, do: "fail", el: true, why: OperReasonHoldDown}, // the confirmation: no answer, the loss stays owed
	})
	m = reopened(m, 9100) // the first grace is over: this one is to 17100
	runOperSteps(t, m, []operStep{
		{ms: 9160, do: "up", chg: chgTx, tx: true, el: true, why: OperReasonNone, more: func(t *testing.T, s OperStatus) {
			if !s.HoldUntil.Equal(at(17100)) {
				t.Fatalf("the recovery of the first restart's loss ended the second restart's grace: it runs until %v, want %v", s.HoldUntil, at(17100))
			}
		}},
		{ms: 9400, do: "down", chg: chgTx, el: true, why: OperReasonRestarting, more: func(t *testing.T, s OperStatus) {
			if !s.HoldUntil.Equal(at(17100)) {
				t.Fatalf("the second bind's loss is due at %v, want the end of its grace, %v", s.HoldUntil, at(17100))
			}
		}},
		{ms: 12000, do: "down", el: true, why: OperReasonRestarting},
		// Dark and back inside the grace that is running: that one is over.
		{ms: 14500, do: "up", chg: chgTx, tx: true, el: true, why: OperReasonNone, more: func(t *testing.T, s OperStatus) {
			if !s.HoldUntil.IsZero() || s.Flaps != 0 {
				t.Fatalf("after the second bind: %+v, want no grace left and no flap", s)
			}
		}},
		{ms: 15500, do: "up", tx: true, el: true, why: OperReasonNone},
		// And a loss after it is a loss.
		{ms: 15600, do: "down", chg: chgBoth, why: OperReasonCarrier},
	})

	// The control: a loss from before the first restart, in no grace at all.
	// Its recovery in the second restart's grace does not end that either.
	m = newOperMachine(operHold{up: time.Second, down: 9 * time.Second}, 1, operT0)
	m.observe(at(0), OperUp, OperReasonNone)
	m.observe(at(500), OperDown, OperReasonCarrier) // due at 9500, grace or none
	m = reopened(m, 1000)
	m.observe(at(1400), OperDown, OperReasonCarrier)
	m.readFailed(at(9000))
	m = reopened(m, 9100)
	m.observe(at(9160), OperUp, OperReasonNone)
	m.setHold(at(9170), defaultOperHold)
	m.observe(at(9400), OperDown, OperReasonCarrier)
	if s := m.status(); !s.Eligible || !s.HoldUntil.Equal(at(17100)) || s.Reason != OperReasonRestarting {
		t.Fatalf("a loss from before any restart, recovered in a grace: %+v, want the grace still running to %v", s, at(17100))
	}
	m.observe(at(14500), OperUp, OperReasonNone)
	if s := m.status(); !s.Eligible || s.Flaps != 0 || !s.HoldUntil.IsZero() {
		t.Fatalf("after the bind: %+v", s)
	}
}

// A read that is owed is put off by nothing but an attempt to read. A loss
// whose confirmation failed is asked for again operRereadAfter later; a hold
// time that is changed just after that fell due, and again and again, each
// time just after the time the read is due, leaves it due where it was.
func TestOperOwedReadIsNotPutOff(t *testing.T) {
	hold := operHold{down: time.Second}
	m := newOperMachine(hold, 1, operT0)
	m.observe(at(0), OperUp, OperReasonNone)
	m.observe(at(100), OperDown, OperReasonCarrier)
	m.readFailed(at(1100)) // the confirmation, at the end of the down hold
	due := func(what string, ms int) {
		t.Helper()
		if d, k := m.nextDeadline(); k != operDueRead || !d.Equal(at(ms)) {
			t.Fatalf("%s: next deadline %v (kind %d), want the read at %v", what, d, k, at(ms))
		}
		if s := m.status(); !s.Eligible {
			t.Fatalf("%s: the loss was believed with no read: %+v", what, s)
		}
	}
	due("after the failed confirmation", 1600)
	for i, ms := range []int{1601, 2102, 2603, 3104, 3605, 4106} {
		hold.up = time.Duration(i+1) * time.Second // the up hold: nothing of the loss's
		m.setHold(at(ms), hold)
		due(fmt.Sprintf("the up hold changed at %d ms", ms), 1600)
	}
	// Nor does any other input that is no read of the link.
	m.tick(at(4200))
	due("a tick", 1600)
	m.closed(at(4300))
	due("the backend closed", 1600)
	m.opened(at(4400))
	due("the backend opened", 1600)
	m.restart(at(4500), at(4500), testGrace)
	due("a restart", 1600) // and its grace is not this loss's
	// The read is what moves it: one that fails, by operRereadAfter, and one
	// that says down settles it.
	m.readFailed(at(4600))
	due("a read that failed", 5100)
	m.setHold(at(5101), operHold{down: time.Second})
	due("the up hold changed after that", 5100)
	if c := m.observe(at(5102), OperDown, OperReasonCarrier); !c.eligible || m.status().Eligible {
		t.Fatalf("the read that confirms the loss is not believed: %+v", m.status())
	}

	// A hold time made longer is the one change that moves a read: to the end
	// of the hold as it now is, from when the loss began. Made shorter again,
	// the read is due at once, and no sooner than the last attempt allows.
	m = newOperMachine(operHold{down: time.Second}, 1, operT0)
	m.observe(at(0), OperUp, OperReasonNone)
	m.observe(at(100), OperDown, OperReasonCarrier)
	m.readFailed(at(1100))
	m.setHold(at(1200), operHold{down: 5 * time.Second})
	due("the down hold made longer", 5100)
	m.setHold(at(1300), operHold{down: time.Second})
	due("and shorter again", 1600)
}

// A driver with no link signal is what an attachment is, said once when it is
// set up: eligible by policy, whatever was read before (admin-down, or
// not-present), and able to send with the backend open and the device known.
// That is why it is never to be used for a read that failed: it would put a
// link known down back into routing.
func TestOperUnsupportedIsWhatTheAttachmentIs(t *testing.T) {
	for _, before := range []string{"", "admin", "absent", "down", "fail"} {
		m := cold()
		if before != "" {
			operDo(m, at(1), before)
		}
		wasEligible := m.status().Eligible
		c := m.unsupportedDriver(at(2))
		s := m.status()
		if !s.Eligible || !s.TxReady || s.Reason != OperReasonUnsupported || c.eligible == wasEligible {
			t.Fatalf("after %q: %+v (change %+v), want eligible, able to send, unsupported", before, s, c)
		}
		if _, k := m.nextDeadline(); k != operDueNone {
			t.Fatalf("after %q: something is due (kind %d) for a driver nothing is read of", before, k)
		}
		// Nothing read of it afterwards is heard.
		for i, do := range []string{"down", "admin", "absent", "fail", "restart", "tick"} {
			if c := operDo(m, at(10+i), do); c != (operChange{}) || m.status() != s {
				t.Fatalf("after %q, then %s: %+v", before, do, m.status())
			}
		}
		// Sending is the backend's and the identity's still.
		if c := m.closed(at(20)); !c.txReady || m.status().TxReady || !m.status().Eligible {
			t.Fatalf("after %q, closed: %+v", before, m.status())
		}
		if c := m.opened(at(21)); !c.txReady || !m.status().TxReady {
			t.Fatalf("after %q, opened: %+v", before, m.status())
		}
		if c := m.identityUncertain(at(22)); !c.txReady || m.status().TxReady || !m.status().Eligible {
			t.Fatalf("after %q, identity uncertain: %+v", before, m.status())
		}
	}
}

func TestOperStrings(t *testing.T) {
	for r := OperReasonNone; r <= OperReasonIdentityUncertain; r++ {
		if s := r.String(); s == "" || s == "invalid" {
			t.Fatalf("reason %d has no name", r)
		}
	}
	if OperReason(200).String() != "invalid" || OperReasonLowerLayerDown.String() != "lower-layer-down" {
		t.Fatal("reason names")
	}
	if OperUp.String() != "up" || OperDown.String() != "down" || OperUnknown.String() != "unknown" {
		t.Fatal("state names")
	}
}

func TestClassifyLink(t *testing.T) {
	const upFlags = unix.IFF_UP | unix.IFF_BROADCAST | unix.IFF_MULTICAST
	cases := []struct {
		name   string
		flags  uint32
		oper   netlink.LinkOperState
		state  OperState
		reason OperReason
	}{
		{"up", upFlags, netlink.OperUp, OperUp, OperReasonNone},
		{"unknown is up", upFlags, netlink.OperUnknown, OperUp, OperReasonNone},
		{"down", upFlags, netlink.OperDown, OperDown, OperReasonCarrier},
		{"lower layer down", upFlags, netlink.OperLowerLayerDown, OperDown, OperReasonLowerLayerDown},
		{"dormant", upFlags, netlink.OperDormant, OperDown, OperReasonDormant},
		{"testing", upFlags, netlink.OperTesting, OperDown, OperReasonTesting},
		{"not present is no answer until verified", upFlags, netlink.OperNotPresent, OperUnknown, OperReasonNotPresent},
		{"an operstate nobody knows is no answer", upFlags, netlink.LinkOperState(42), OperUnknown, OperReasonUnreadable},
		{"not IFF_UP, operstate down", unix.IFF_BROADCAST, netlink.OperDown, OperDown, OperReasonAdminDown},
		{"not IFF_UP wins over operstate up", unix.IFF_BROADCAST | unix.IFF_RUNNING, netlink.OperUp, OperDown, OperReasonAdminDown},
		{"not IFF_UP wins over unknown", 0, netlink.OperUnknown, OperDown, OperReasonAdminDown},
		{"not IFF_UP wins over not present", 0, netlink.OperNotPresent, OperDown, OperReasonAdminDown},
		{"not IFF_UP wins over an operstate nobody knows", 0, netlink.LinkOperState(42), OperDown, OperReasonAdminDown},
	}
	for _, c := range cases {
		if s, r := classifyLink(c.flags, c.oper); s != c.state || r != c.reason {
			t.Errorf("%s: %v/%v, want %v/%v", c.name, s, r, c.state, c.reason)
		}
	}
	// The other readers of operstate in this package (operUp) call the same
	// codes up.
	for o := netlink.LinkOperState(0); o < 64; o++ {
		if s, _ := classifyOper(o); (s == OperUp) != operUp(o) {
			t.Errorf("operstate %d: classifyOper %v, operUp %v", o, s, operUp(o))
		}
	}
	// What classifyLink calls no answer, the machine takes as one.
	m := cold()
	m.observe(at(0), OperUp, OperReasonNone)
	for i, o := range []netlink.LinkOperState{netlink.OperNotPresent, netlink.LinkOperState(42)} {
		s, r := classifyLink(upFlags, o)
		if c := m.observe(at(1+i), s, r); c.eligible || !m.status().Eligible || m.status().Observed != OperUnknown {
			t.Errorf("operstate %d decided something: %+v", o, m.status())
		}
	}
}

// operModel is what the inputs say, kept by the test and by none of the
// machine's code: the reads that said up or down, in order, and what each may
// do. take returns the word that may change Eligible at this input, or "".
type operModel struct {
	hold operHold

	// Of the device, across restarts on it.
	el, decided bool      // routing may use it; and that was decided from a reading
	phys        string    // the last read that said up or down: "", up, down
	absent      bool      // not-present, and nothing said up or down since
	fresh       time.Time // that read, or when the device was first opened
	lossFrom    time.Time // the first read down since it was last eligible and read up
	lossFloor   time.Time // the end of the restart grace, when the loss began in that restart's onset
	grace       time.Time // the restart grace
	restarted   time.Time // when the latest restart in that grace began: its bind's onset is from then
	rebound     bool      // that restart came inside a grace that was running, and kept its end
	inRebound   int       // losses in the onset of such a restart, given the grace it kept
	graces      int       // the restart graces begun so far: the one running, if one is, is the last
	crossed     int       // recoveries, in a later grace, of a loss that began in an earlier one
	lossIn      int       // which of them the loss is taken for the doing of; 0 for none
	inOnset     int       // losses that began in the onset of a restart, and were given its grace
	pastOnset   int       // losses that began in a grace after the onset, and were given none
	level       int       // flap damping: losses counted, less one per 10 s with no read dark
	decayFrom   time.Time // the last read dark, or the last change of level
	damped      int       // recoveries that waited a hold longer than the configured one
	readyEnded  int       // graces a peer read ready ended
	newPeer     int       // up holds a new connection ended

	// Of the attachment.
	closed, unsure, gone, unsup bool
	obs                         string    // its latest attempt: "", up, down, none (no answer)
	lastGood                    time.Time // its last read that said up or down
	upRun                       time.Time // the first of the reads up, fresh and one after another, with the port able to send
	upLevel                     int       // the damping level when that run began
}

// modelUpHold is the up hold at a damping level, as D1 words it: the
// configured hold for the first loss, then doubling from max(hold, 1 s),
// never past 20 s unless the configured hold is.
func modelUpHold(up time.Duration, level int) time.Duration {
	h := up
	if level >= 2 {
		h = time.Second
		if up > h {
			h = up
		}
		for i := 1; i < level && h < 20*time.Second; i++ {
			h *= 2
		}
		if h > 20*time.Second {
			h = 20 * time.Second
		}
		if up > h {
			h = up
		}
	}
	return h
}

// decay is what the time does to the damping level by now.
func (o *operModel) decay(now time.Time) {
	for o.level > 0 && !now.Before(o.decayFrom.Add(10*time.Second)) {
		o.level--
		o.decayFrom = o.decayFrom.Add(10 * time.Second)
	}
}

func (o *operModel) take(now time.Time, do string) (word string) {
	if o.gone {
		return ""
	}
	said := !o.unsup && (do == "up" || do == "down" || do == "dormant" || do == "admin")
	if !o.unsup {
		// Time first: what has expired is no evidence for what comes now.
		if exp := o.fresh.Add(operStaleAfter); now.After(exp) || (now.Equal(exp) && !said) {
			o.upRun = time.Time{}
		}
		if !o.grace.IsZero() && !now.Before(o.grace) {
			o.grace = time.Time{}
		}
		o.decay(now)
	}
	switch do {
	case "close":
		o.closed, o.upRun = true, time.Time{}
	case "open":
		o.closed = false
	case "uncertain":
		o.unsure, o.upRun = true, time.Time{}
	}
	if o.unsup {
		return ""
	}
	if said && do != "up" && o.phys != "down" {
		o.decayFrom = now // it went dark
	}
	if said || do == "gone" {
		o.obs, o.phys, o.absent, o.fresh, o.lastGood = "down", "down", false, now, now
	}
	settled := func(el bool) {
		o.el, o.decided = el, true
		o.upRun, o.lossFrom, o.lossFloor, o.lossIn = time.Time{}, time.Time{}, time.Time{}, 0
	}
	switch do {
	case "unsupported":
		o.unsup, o.grace = true, time.Time{}
		settled(true)
		return "unsupported"
	case "gone":
		o.gone, o.grace = true, time.Time{}
		settled(false)
		return "deleted"
	case "admin":
		o.grace = time.Time{}
		settled(false)
		return "admin-down"
	case "up":
		o.obs, o.phys = "up", "up"
		if o.closed || o.unsure {
			o.upRun = time.Time{}
		} else if o.upRun.IsZero() {
			o.upRun, o.upLevel = now, o.level
		}
		switch {
		case o.el:
			// Dark and back inside one grace ends that grace. The loss of an
			// earlier restart, recovered in a later one's grace, does not end
			// the later one: which restart a loss belongs to is counted here,
			// from the restarts and the losses in the order they came.
			if o.lossIn != 0 && !o.grace.IsZero() {
				if o.lossIn == o.graces {
					o.grace = time.Time{}
				} else {
					o.crossed++
				}
			}
			o.decided, o.lossFrom, o.lossFloor, o.lossIn = true, time.Time{}, time.Time{}, 0
		case !o.upRun.IsZero() && !now.Before(o.upRun.Add(modelUpHold(o.hold.up, o.upLevel))): // E1
			if modelUpHold(o.hold.up, o.upLevel) > o.hold.up {
				o.damped++
			}
			o.grace = time.Time{}
			settled(true)
			return "up"
		}
	case "down", "dormant":
		o.upRun = time.Time{}
		if !o.el {
			break
		}
		if o.lossFrom.IsZero() {
			// A loss begins. It is the restart's doing, and waits for the end
			// of the grace, only when it begins within operBindOnset of the
			// restart: later in the grace it is a loss like any other.
			o.lossFrom, o.lossFloor, o.lossIn = now, time.Time{}, 0
			switch {
			case o.grace.IsZero():
			case now.Sub(o.restarted) <= operBindOnset:
				o.lossFloor, o.lossIn = o.grace, o.graces
				o.inOnset++
				if o.rebound {
					o.inRebound++
				}
			default:
				o.pastOnset++
			}
		}
		due := o.lossFrom
		if o.decided {
			due = due.Add(o.hold.down)
		}
		if o.lossFloor.After(due) {
			due = o.lossFloor
		}
		if !now.Before(due) { // E2
			// A loss counts for damping: not the first decision, and not one
			// the port's own state may explain. A running grace is none: a
			// loss is believed inside one only when the grace was not its.
			counts := o.decided && !o.closed && !o.unsure
			if counts && modelUpHold(o.hold.up, o.level) < 20*time.Second {
				o.level++
			}
			if counts {
				o.decayFrom = now
			}
			settled(false)
			return "down"
		}
	case "fail", "odd", "absent":
		o.obs, o.upRun = "none", time.Time{}
		o.absent = o.absent || do == "absent"
	case "reconnect":
		// A new peer: the up hold of the one before is not its.
		if !o.upRun.IsZero() {
			o.upRun = time.Time{}
			o.newPeer++
		}
	case "ready":
		// A peer read ready has reconnected: the restart is over.
		if o.obs == "up" && !o.closed && !o.unsure && !o.grace.IsZero() {
			o.grace = time.Time{}
			o.readyEnded++
		}
	case "restart":
		// Every restart binds, and a loss in the onset of its bind is its
		// doing; one inside a grace keeps that grace's end.
		o.upRun = time.Time{}
		o.rebound = !o.grace.IsZero()
		if o.grace.IsZero() {
			o.grace = now.Add(testGrace)
			o.graces++
		}
		o.restarted = now
	}
	return ""
}

// resume is the port opened again, on the same device or on another.
func (o *operModel) resume(now time.Time, same bool) {
	if !same {
		*o = operModel{hold: o.hold, el: true, fresh: now, crossed: o.crossed, inOnset: o.inOnset, inRebound: o.inRebound, pastOnset: o.pastOnset, damped: o.damped, readyEnded: o.readyEnded, newPeer: o.newPeer}
		return
	}
	o.closed, o.unsure, o.gone, o.unsup, o.obs, o.lastGood, o.upRun = false, false, false, false, "", time.Time{}, time.Time{}
	if !o.grace.IsZero() && !now.Before(o.grace) {
		o.grace = time.Time{}
	}
	o.decay(now)
}

// The six things the machine must never do, whatever the inputs, their order
// and the lateness of the caller, each checked against operModel:
//
//	E1  Eligible turns true only at a read up, at or after the end of the up
//	    hold, with every read since the hold began fresh and up (or at a cold
//	    start, or by policy for a driver with no link signal);
//	E2  it turns false only at a read down at or after the loss's deadline, at
//	    admin-down, at a verified deletion, or at a cold first read down. The
//	    deadline is the end of the down hold, and the end of the restart grace
//	    for a loss that began within operBindOnset of the latest restart in
//	    that grace (a restart inside a running grace binds again, and keeps
//	    its end) and for no other: one that begins later is not held by it;
//	E3  never at a tick, nor at any input that is not such a read;
//	E4  everything known of the device crosses a restart on it, nothing does
//	    to another device;
//	E5  a read that comes after the evidence expired completes no hold begun
//	    before (the model ends its up run first, whoever is late);
//	E6  TxReady is false whenever the backend is closed, the identity is
//	    uncertain, the device is gone, the last word on the wire is down, or
//	    a not-present is not resolved.
//
// Nothing ticks before an input here: deadlines fall due inside the inputs,
// as a late scheduler leaves them. And nextDeadline is honest: nothing
// happens before it; a tick deadline is in the future after any input, and a
// read deadline after any attempt to read; a read that is due stays due,
// where it was, through every input that is no attempt to read; and a caller
// that does what it says (serviceOper) gets somewhere.
//
// The restart graces come one after another here (a step is often longer than
// a grace), with losses that outlive the grace they began in: the model knows
// which grace a loss belongs to by counting them, and the run fails if the
// case never came up. So it does if the losses inside a grace were not of both
// kinds, in the restart's onset and after it, or if none began in the onset
// of a second restart inside a running grace.
func TestOperInvariants(t *testing.T) {
	inputs := []string{"up", "up", "up", "down", "down", "admin", "dormant", "fail", "fail", "absent", "odd", "close", "open", "restart", "ready", "reconnect",
		"tick", "tick", "sethold", "resume", "resume", "replace", "uncertain", "gone", "unsupported"}
	rare := map[string]bool{"gone": true, "unsupported": true, "uncertain": true, "replace": true}
	steps := []time.Duration{0, 0, time.Millisecond, 300 * time.Millisecond, time.Second, time.Second, 3 * time.Second, 9 * time.Second, 15 * time.Second, 20 * time.Second, 5 * time.Minute}
	holds := []operHold{defaultOperHold, {}, {up: 2 * time.Second, down: 500 * time.Millisecond}, {up: 30 * time.Second, down: 10 * time.Second}, {down: 4 * time.Second}, {up: 15 * time.Second, down: 20 * time.Second}}
	shown := map[string]string{"": "unknown", "none": "unknown", "up": "up", "down": "down"}
	type scripted struct {
		do    string
		after time.Duration
	}
	// A restart, the link dark in its grace, the grace over with the loss
	// not confirmed (the read fails), a second restart, and the link up and
	// dark again in the grace of that one.
	twoGraces := []scripted{{"up", time.Second}, {"restart", time.Second}, {"down", 300 * time.Millisecond}, {"fail", 9 * time.Second},
		{"restart", 100 * time.Millisecond}, {"up", 60 * time.Millisecond}, {"down", 300 * time.Millisecond}}
	// A restart, the link read up after it, and its carrier lost three seconds
	// in: inside the grace, and past the onset.
	lateLoss := []scripted{{"up", time.Second}, {"restart", time.Second}, {"up", 300 * time.Millisecond}, {"down", 3 * time.Second}, {"tick", time.Second}}
	// A restart, the link read up after it, a second restart past the first
	// one's onset, and the link dark in the second one's onset and still dark
	// after the first one's grace: held by it to its end, and no longer.
	rebind := []scripted{{"up", time.Second}, {"restart", time.Second}, {"up", 300 * time.Millisecond}, {"restart", 3 * time.Second},
		{"down", 300 * time.Millisecond}, {"down", 5 * time.Second}, {"tick", time.Second}}
	// A link that flaps: lost, back, lost again, and back for long enough to
	// wait out a damped hold, with the reads up that keep it.
	flapping := []scripted{{"up", time.Second}, {"down", 300 * time.Millisecond}, {"up", 300 * time.Millisecond}, {"up", 1300 * time.Millisecond},
		{"down", 200 * time.Millisecond}, {"up", 200 * time.Millisecond}, {"up", time.Second}, {"up", time.Second}, {"up", 2 * time.Second}, {"up", 2 * time.Second}}
	// A memif or vhost-user restart: the peer is read ready, and goes away
	// again in the bind's onset: the grace is over, and the loss is the
	// peer's.
	peerBack := []scripted{{"up", time.Second}, {"restart", time.Second}, {"up", 100 * time.Millisecond}, {"ready", 0},
		{"down", 300 * time.Millisecond}, {"tick", time.Second}}
	// A peer that recovers, and is replaced by another before its up hold
	// is over: the new one waits out a hold of its own.
	replaced := []scripted{{"down", time.Second}, {"up", 300 * time.Millisecond}, {"up", 900 * time.Millisecond}, {"reconnect", 100 * time.Millisecond},
		{"up", 0}, {"up", 100 * time.Millisecond}, {"up", time.Second}}
	attempt := map[string]bool{"up": true, "down": true, "admin": true, "dormant": true, "fail": true, "absent": true, "odd": true}
	crossed, kept, inOnset, inRebound, pastOnset, damped, readyEnded, newPeer := 0, 0, 0, 0, 0, 0, 0, 0

	for seed := int64(1); seed <= 600; seed++ {
		rng := rand.New(rand.NewSource(seed))
		now := operT0
		hold := holds[rng.Intn(len(holds))]
		m := newOperMachine(hold, uint64(seed), now)
		o := &operModel{hold: hold, el: true, fresh: now}
		var script []scripted
		for i := 0; i < 250; i++ {
			do := inputs[rng.Intn(len(inputs))]
			// The final states are rare inputs, or no run would get far.
			if rare[do] && rng.Intn(10) != 0 {
				do = "tick"
			}
			step := steps[rng.Intn(len(steps))]
			// Now and then, two restarts with a loss that outlives the grace
			// of the first: what comes after is by chance again.
			if len(script) == 0 && rng.Intn(40) == 0 {
				script = append(script[:0], twoGraces...)
				if rng.Intn(3) == 0 {
					script = append(script[:0], lateLoss...)
				} else if rng.Intn(2) == 0 {
					script = append(script[:0], flapping...)
				} else if rng.Intn(2) == 0 {
					script = append(script[:0], rebind...)
				} else if rng.Intn(2) == 0 {
					script = append(script[:0], peerBack...)
				} else if rng.Intn(2) == 0 {
					script = append(script[:0], replaced...)
				}
			}
			if len(script) > 0 {
				do, step = script[0].do, script[0].after
				script = script[1:]
			}
			last := now
			now = now.Add(step)

			before := m.status()
			wasFinal := o.gone
			dueWas, kindWas := m.nextDeadline()
			upRunWas, lossWas, holdWas := m.upRunFrom, m.ev.downFrom, o.hold
			var chg operChange
			word := ""
			fail := func(format string, args ...any) {
				t.Helper()
				t.Fatalf("seed %d step %d (%s): "+format+"\nbefore %+v\nafter  %+v\nmodel  %+v", append([]any{seed, i, do}, append(args, before, m.status(), *o)...)...)
			}
			switch do {
			case "resume", "replace":
				// E4. The port is opened again: on the same device every
				// field crosses (taken up at once, no time has passed for any
				// to expire), on another none does. A deleted device and a
				// driver with no link signal have no evidence that ages.
				same, c := do == "resume", m.carry()
				if got := resumeOperMachine(o.hold, 0, last, c, true).carry(); got != c && !o.gone && !o.unsup {
					fail("E4: carried %+v, resumed %+v", c, got)
				}
				m = resumeOperMachine(o.hold, m.attachment+1000, now, c, same) // the hold is the configuration's, not the old port's
				if !same && m.carry() != newOperMachine(o.hold, 0, now).carry() {
					fail("E4: another device took %+v", m.carry())
				}
				o.resume(now, same)
				after := m.status()
				chg = operChange{txReady: before.TxReady != after.TxReady, eligible: before.Eligible != after.Eligible, status: shownChanged(before, after)}
				if same && (after.Since != before.Since || after.Flaps != before.Flaps) {
					fail("a restart on the same device changed the decision's history")
				}
				before.Since, before.Flaps, before.ReadErrors = after.Since, after.Flaps, 0
				wasFinal = false
			case "sethold":
				o.hold = holds[rng.Intn(len(holds))]
				chg = m.setHold(now, o.hold)
				o.take(now, do)
			default:
				chg = operDo(m, now, do)
				word = o.take(now, do)
			}
			after := m.status()

			if chg.eligible != (before.Eligible != after.Eligible) || chg.txReady != (before.TxReady != after.TxReady) || chg.status != shownChanged(before, after) {
				fail("reported change %+v does not match the status", chg)
			}
			if wasFinal && after != before {
				fail("a final state changed")
			}

			// Eligible.
			switch {
			case !chg.eligible:
			case do == "replace" && after.Eligible:
				// Another device: a cold start, which nothing was read of.
			case do == "tick":
				fail("E3: a tick changed Eligible")
			case do != "up" && do != "down" && do != "dormant" && do != "admin" && do != "gone" && do != "unsupported":
				fail("E3: an input that is no read of the link up or down changed Eligible")
			case after.Eligible && word != "up" && word != "unsupported":
				fail("E1: became eligible, and the reads up do not make an up hold (unbroken since %v, hold %v, closed %v, unsure %v)", o.upRun, o.hold.up, o.closed, o.unsure)
			case !after.Eligible && word == "":
				fail("E2: left routing before a read down at or after the deadline (loss since %v, hold %v, grace then %v)", o.lossFrom, o.hold.down, o.lossFloor)
			}
			if after.Eligible != o.el {
				fail("Eligible %v, and what was read says %v (word %q)", after.Eligible, o.el, word)
			}

			// E6. TxReady: the backend, the identity, and the last word on the wire.
			if tx := !o.closed && !o.unsure && !o.gone && (o.unsup || (o.phys != "down" && !o.absent)); after.TxReady != tx {
				fail("E6: TxReady %v with closed %v, unsure %v, gone %v, last word %q, not-present %v, unsupported %v", after.TxReady, o.closed, o.unsure, o.gone, o.phys, o.absent, o.unsup)
			}

			// The clocks and the counters.
			live := !o.gone && !o.unsup
			if !after.LastGoodAt.Equal(o.lastGood) {
				fail("LastGoodAt %v, the attachment's last good read was at %v", after.LastGoodAt, o.lastGood)
			}
			if stale := !now.Before(o.fresh.Add(operStaleAfter)); live && after.Stale != stale {
				fail("Stale %v, the last good read of the device was at %v", after.Stale, o.fresh)
			}
			if live && after.Observed.String() != shown[o.obs] {
				fail("Observed %v, the latest attempt was %q", after.Observed, o.obs)
			}
			// What is shown agrees with itself. A link last read up is never
			// said to be down for what a read down gives as the reason; and
			// one that waits out its up hold says so, with the hold's end.
			if after.Observed == OperUp {
				switch after.Reason {
				case OperReasonCarrier, OperReasonAdminDown, OperReasonDormant, OperReasonTesting, OperReasonLowerLayerDown, OperReasonNotPresent, OperReasonGone:
					fail("read up, and the reason shown is %v", after.Reason)
				}
			}
			if live && (int(after.DampLevel) != o.level || after.UpHold != modelUpHold(o.hold.up, map[bool]int{true: o.level, false: o.upLevel}[o.el || o.upRun.IsZero()])) {
				fail("damping level %d, up hold %v; the model has level %d (run at %d, since %v)", after.DampLevel, after.UpHold, o.level, o.upLevel, o.upRun)
			}
			if live && !o.el && !o.upRun.IsZero() && (after.Reason != OperReasonHoldUp || !after.HoldUntil.Equal(o.upRun.Add(modelUpHold(o.hold.up, o.upLevel)))) {
				fail("in its up hold since %v: reason %v until %v, want hold-up until the end of the hold", o.upRun, after.Reason, after.HoldUntil)
			}
			if after.Flaps < before.Flaps || after.Flaps > before.Flaps+1 || after.ReadErrors < before.ReadErrors {
				fail("counters went wrong")
			}
			if after.Flaps != before.Flaps && !chg.eligible {
				fail("a flap with no change of Eligible")
			}
			if do != "resume" && do != "replace" && (chg.eligible && !after.Since.Equal(now) || !chg.eligible && !after.Since.Equal(before.Since)) {
				fail("Since must move exactly when Eligible does")
			}
			if c := m.carry(); c.eligible && !m.upRunFrom.IsZero() || !c.eligible && !c.downFrom.IsZero() || c.downFrom.IsZero() && !c.lossGraceUntil.IsZero() {
				fail("pending: an up run while eligible, or a loss while not: %+v", c)
			}
			if c := m.carry(); c.graceFrom.IsZero() != c.graceUntil.IsZero() || c.graceUntil.Before(c.graceFrom) {
				fail("a grace with a beginning and no end, or an end and no beginning: %+v", c)
			}
			if c := m.carry(); c.bindFrom.IsZero() != c.graceUntil.IsZero() || c.bindFrom.Before(c.graceFrom) || c.bindFrom.After(c.graceUntil) {
				fail("a bind's onset outside the grace it is in: %+v", c)
			}

			// Time: a second look at the same moment changes nothing; after
			// an input the next tick deadline is later than it, and so is
			// the next read after an attempt to read (a read due at or
			// before now is one owed, which only an input that was no
			// attempt can leave); nothing changes before the deadline, and
			// with none nothing changes ever; a tick at a tick deadline
			// leaves a later one, a tick at a read deadline leaves the read
			// due where it was, and neither changes a decision.
			probe := *m
			if c := probe.tick(now); c != (operChange{}) || probe.status() != after {
				fail("a tick right after the input changed something: %+v", c)
			}
			d, kind := m.nextDeadline()
			if kind != operDueNone && !d.After(now) && (kind != operDueRead || attempt[do]) {
				fail("next deadline %v (%v) is not after now %v", d, kind, now)
			}
			// A read that was due before an input that is no attempt to read
			// is due after it, at the same time, as long as the decision it
			// is for is the one pending and its hold time was not changed.
			same := m.upRunFrom.Equal(upRunWas) && m.ev.downFrom.Equal(lossWas) &&
				(lossWas.IsZero() || o.hold.down == holdWas.down) && (upRunWas.IsZero() || o.hold.up == holdWas.up)
			if kindWas == operDueRead && !dueWas.After(now) && same && !attempt[do] && do != "resume" && do != "replace" {
				if kind != operDueRead || !d.Equal(dueWas) {
					fail("a read due at %v was put off to %v (%v) by an input that is no read", dueWas, d, kind)
				}
				kept++
			}
			probe = *m
			until := now.Add(time.Hour)
			if kind != operDueNone {
				until = d.Add(-time.Nanosecond)
			}
			if until.After(now) {
				if c := probe.tick(until); c != (operChange{}) || probe.status() != after {
					fail("something changed at %v, before the next deadline (%v, %v): %+v", until, d, kind, probe.status())
				}
			}
			if kind != operDueNone {
				probe = *m
				at := d
				if at.Before(now) {
					at = now
				}
				c := probe.tick(at)
				d2, k2 := probe.nextDeadline()
				if kind == operDueStatus && k2 != operDueNone && !d2.After(d) {
					fail("a tick at the deadline %v left it due (%v)", d, d2)
				}
				if kind == operDueRead && (k2 != operDueRead || !d2.Equal(d)) {
					fail("a tick at the read deadline %v moved it (%v, %v): only a read does", d, d2, k2)
				}
				if c.eligible || probe.carry().since != m.carry().since || probe.carry().flaps != m.carry().flaps || probe.carry().decided != m.carry().decided {
					fail("E3: a tick at the deadline (%v, %v) changed the decision", d, kind)
				}
			}
			if rng.Intn(8) == 0 {
				serviceOper(t, *m, now, []string{"up", "down", "fail", "any"}[rng.Intn(4)], rng, fail)
			}
		}
		crossed, inOnset, pastOnset, damped = crossed+o.crossed, inOnset+o.inOnset, pastOnset+o.pastOnset, damped+o.damped
		inRebound += o.inRebound
		readyEnded += o.readyEnded
		newPeer += o.newPeer
	}
	// The cases this is here for came up, and often.
	t.Logf("%d recoveries across graces, %d owed reads kept, %d losses in a restart's onset (%d of a restart inside a grace), %d in a grace after it, %d damped recoveries, %d graces ended by a peer ready, %d up holds ended by a new peer",
		crossed, kept, inOnset, inRebound, pastOnset, damped, readyEnded, newPeer)
	if newPeer < 20 {
		t.Fatalf("%d up holds ended by a new connection (want 20 or more)", newPeer)
	}
	if readyEnded < 20 {
		t.Fatalf("%d restart graces ended by a peer read ready (want 20 or more)", readyEnded)
	}
	if damped < 100 {
		t.Fatalf("%d recoveries waited a damped up hold (want 100 or more)", damped)
	}
	if crossed < 20 || kept < 200 {
		t.Fatalf("%d recoveries of an earlier grace's loss inside a later grace (want 20 or more), %d owed reads kept through an input that is no read (want 200 or more)", crossed, kept)
	}
	if inRebound < 50 {
		t.Fatalf("%d losses in the onset of a restart inside a running grace (want 50 or more)", inRebound)
	}
	if inOnset < 200 || pastOnset < 200 {
		t.Fatalf("%d losses in the onset of a restart, %d in a grace after it (want 200 or more of each)", inOnset, pastOnset)
	}
}

// serviceOper is a caller that does what nextDeadline says, from now on: tick
// at a status deadline, one read at a read deadline. The link is what truth
// says ("any": a different thing at every read). Each tick deadline is later
// than the input before it, and so is each read after a read; the reads are
// not a storm, and a link that keeps saying one thing is believed in the end:
// a pending loss of a link that is down is withdrawn, one of a link that is
// up is dropped, and a pending recovery of a link that is up is granted.
//
// The configuration races it: when a read falls due, other inputs often get
// in first (the other direction's hold time changed, a tick), at that moment
// or just after, once or several times. None of them is a read, so the read
// is due after each exactly where it was, and the caller still gets there.
func serviceOper(t *testing.T, m operMachine, now time.Time, truth string, rng *rand.Rand, fail func(string, ...any)) {
	t.Helper()
	lossPending, upPending := !m.ev.downFrom.IsZero(), !m.upRunFrom.IsZero()
	var reads []time.Time
	kind := operDueNone
	for n := 0; n < 400; n++ {
		var d time.Time
		if d, kind = m.nextDeadline(); kind == operDueNone {
			break
		}
		if !d.After(now) && (kind != operDueRead || n > 0) { // the first may be a read owed from before
			fail("servicing (%s): deadline %v (%v) is not after the last input %v", truth, d, kind, now)
		}
		if d.After(now) {
			now = d
		}
		if kind == operDueStatus {
			if c := m.tick(now); c.eligible {
				fail("E3: servicing (%s): the tick at %v changed Eligible", truth, now)
			}
			continue
		}
		for rng.Intn(2) == 0 {
			now = now.Add(time.Duration(rng.Intn(2)) * time.Millisecond)
			if rng.Intn(4) == 0 {
				m.tick(now)
			} else {
				h, other := m.hold, []time.Duration{0, time.Second, 7 * time.Second, 40 * time.Second}[rng.Intn(4)]
				if m.upRunFrom.IsZero() {
					h.up = other // a loss is pending: the up hold is not its
				} else {
					h.down = other
				}
				m.setHold(now, h)
			}
			if d2, k2 := m.nextDeadline(); k2 != operDueRead || !d2.Equal(d) {
				fail("servicing (%s): the read due at %v was put off to %v (%v) by an input that is no read, at %v", truth, d, d2, k2, now)
			}
		}
		do := truth
		if do == "any" {
			do = []string{"up", "down", "fail", "absent", "odd", "admin"}[rng.Intn(6)]
		}
		operDo(&m, now, do)
		if d2, k2 := m.nextDeadline(); k2 != operDueNone && !d2.After(now) {
			fail("servicing (%s): after the read at %v the next deadline is %v (%v)", truth, now, d2, k2)
		}
		if reads = append(reads, now); len(reads) > 3 && now.Sub(reads[len(reads)-4]) < operRereadAfter {
			fail("servicing (%s): a read storm: four reads in %v, at %v", truth, now.Sub(reads[len(reads)-4]), reads[len(reads)-4:])
		}
	}
	s := m.status()
	switch {
	case truth == "any":
	case truth == "fail":
		// Never read: a loss stays owed for ever, and anything else comes to rest.
		if (kind != operDueNone) != (lossPending && !m.gone && !m.unsupported) || s.Eligible != m.ev.eligible {
			fail("servicing (fail): ended with deadline kind %v, a loss was pending: %v", kind, lossPending)
		}
	case kind != operDueNone:
		fail("servicing (%s): still not at rest after 400 deadlines: %+v", truth, s)
	case truth == "down" && lossPending && s.Eligible:
		fail("servicing (down): the loss that was pending was never believed: %+v", s)
	case truth == "up" && (lossPending || upPending) && !s.Eligible:
		fail("servicing (up): %+v, with a loss pending (%v) or a recovery (%v) at the start", s, lossPending, upPending)
	}
}

// peerReady ends a restart grace only when the read before it said up, on a
// port that can send and whose device is not in doubt: a peer that is not
// ready, or a port that cannot carry it, has not reconnected.
func TestOperPeerReadyNeedsAReadUp(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(m *operMachine)
		ends  bool
	}{
		{"read up", func(m *operMachine) { m.observe(at(1100), OperUp, OperReasonNone) }, true},
		{"read down", func(m *operMachine) { m.observe(at(1100), OperDown, OperReasonCarrier) }, false},
		{"read failed", func(m *operMachine) { m.readFailed(at(1100)) }, false},
		{"closed", func(m *operMachine) { m.observe(at(1100), OperUp, OperReasonNone); m.closed(at(1150)) }, false},
		{"uncertain", func(m *operMachine) { m.observe(at(1100), OperUp, OperReasonNone); m.identityUncertain(at(1150)) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOperMachine(defaultOperHold, 1, at(0))
			m.observe(at(0), OperUp, OperReasonNone)
			m.restart(at(1000), at(1000), testGrace)
			tc.setup(m)
			m.peerReady(at(1200))
			if ended := m.ev.graceUntil.IsZero(); ended != tc.ends {
				t.Fatalf("grace ended %v, want %v: %+v", ended, tc.ends, m.status())
			}
		})
	}
}
