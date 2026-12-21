package engine

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// What an operator is told when an interface's eligibility changes: one
// route event per sync, with the connected networks that left or came back
// beside the routes that moved, and one log line per interface.

// lifString names a logical interface as the CLI does: "eth0", "eth0.100",
// and "irb.0" for unit 0 of the irb, which is not the irb itself.
func lifString(lif config.LogicalIf) string {
	if lif.VLAN == 0 && lif.Device != config.IRBDevice {
		return lif.Device
	}
	return fmt.Sprintf("%s.%d", lif.Device, lif.VLAN)
}

// connectedChanges is what a sync did to the connected networks, as lines in
// the form of a route op: a network that stopped being installed ("del"), one
// that started, and one that moved to another interface. A connected network
// is not in the RIB's ops (the workers are given the slots apart), so without
// these a link that took a subnet away published nothing, or only the routes
// through it.
func connectedChanges(was, now []rib.ConnectedSlot) []string {
	type key struct {
		table string
		pfx   netip.Prefix
	}
	before := make(map[key]rib.ConnectedSlot, len(was))
	for _, s := range was {
		before[key{s.Table, s.Prefix}] = s
	}
	type change struct {
		slot rib.ConnectedSlot
		line string
	}
	var out []change
	add := func(s rib.ConnectedSlot, line string) { out = append(out, change{s, line}) }
	seen := make(map[key]bool, len(now))
	for _, s := range now {
		k := key{s.Table, s.Prefix}
		seen[k] = true
		b, had := before[k]
		switch {
		case s.Active && (!had || !b.Active):
			add(s, fmt.Sprintf("add %s %s dev %s (connected)", s.Table, s.Prefix, lifString(s.Owner)))
		case s.Active && b.Owner != s.Owner:
			add(s, fmt.Sprintf("add %s %s dev %s (connected, was %s)", s.Table, s.Prefix, lifString(s.Owner), lifString(b.Owner)))
		case !s.Active && had && b.Active:
			add(s, fmt.Sprintf("del %s %s (connected %s)", s.Table, s.Prefix, lifString(b.Owner)))
		}
	}
	for _, b := range was {
		if !seen[key{b.Table, b.Prefix}] && b.Active {
			add(b, fmt.Sprintf("del %s %s (connected %s)", b.Table, b.Prefix, lifString(b.Owner)))
		}
	}
	// In table and prefix order, whatever order the RIB walked its tables in.
	slices.SortFunc(out, func(x, y change) int {
		if c := cmp.Compare(x.slot.Table, y.slot.Table); c != 0 {
			return c
		}
		if c := x.slot.Prefix.Addr().Compare(y.slot.Prefix.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(x.slot.Prefix.Bits(), y.slot.Prefix.Bits())
	})
	lines := make([]string, len(out))
	for i, c := range out {
		lines[i] = c.line
	}
	return lines
}

// publishConnectedEvent is the route event of a sync of the connected
// networks, whoever started it: cause is "link" (an interface's eligibility),
// "dhcp", "vrrp" or "tailscale" (an address). Its source is "connected" for
// all of them. The lines of the connected networks the sync changed
// (e.connChanged) come first, then the routes that moved with them, so a
// link that took a subnet away and moved no route is still an event. ifs
// are the interfaces whose eligibility changed, for a link.
func (e *Engine) publishConnectedEvent(cause string, ifs []string, ops []rib.Op) {
	conn := e.connChanged
	e.connChanged = nil
	if len(ops) == 0 && len(conn) == 0 {
		return
	}
	if len(ops) > 0 {
		e.requestFloatCheck() // as publishRouteEvent: a floating route may have won or lost
	}
	ev := api.RouteEvent{Source: rib.SourceConnected, Cause: cause, Interfaces: ifs, Total: len(conn) + len(ops)}
	for _, l := range conn {
		if len(ev.Ops) == api.RouteEventMaxOps {
			break
		}
		ev.Ops = append(ev.Ops, l)
	}
	for _, o := range ops {
		if len(ev.Ops) == api.RouteEventMaxOps {
			break
		}
		ev.Ops = append(ev.Ops, o.String())
	}
	e.events.publish(api.EventRoute, ev)
}

// eligibilityChanges is the interfaces whose eligibility differs between two
// samples of the links, by name, in name order. An interface absent from was
// counts as eligible (the RIB's rule for nil links); one absent from now is
// not a change of eligibility but of presence, and is left out. A VLAN unit
// whose port is in the list too is left out: it changed with its port. An
// irb unit is its own (irb.0 is not a port of the others).
func eligibilityChanges(was, now rib.Links) []config.LogicalIf {
	var out []config.LogicalIf
	for lif, l := range now {
		w, ok := was[lif]
		if (ok && w.Eligible != l.Eligible) || (!ok && was != nil && !l.Eligible) {
			out = append(out, lif)
		}
	}
	ports := map[string]bool{}
	for _, lif := range out {
		if lif.VLAN == 0 && lif.Device != config.IRBDevice {
			ports[lif.Device] = true
		}
	}
	out = slices.DeleteFunc(out, func(lif config.LogicalIf) bool { return lif.VLAN != 0 && ports[lif.Device] })
	slices.SortFunc(out, compareLif)
	return out
}

func compareLif(a, b config.LogicalIf) int {
	if c := cmp.Compare(a.Device, b.Device); c != 0 {
		return c
	}
	return cmp.Compare(a.VLAN, b.VLAN)
}

// operLogEvery is the most often one interface's eligibility is logged. A
// change inside the window is logged at its end, as the interface is then.
const operLogEvery = time.Second

// operLogger coalesces the eligibility log lines: at most one per interface
// per operLogEvery, and the last word is always the state the interface was
// left in. Its own lock: the line is written outside e.mu, where the runner
// can be asked why.
type operLogger struct {
	mu    sync.Mutex
	every time.Duration
	last  map[string]*operLogged
	// out writes one line; reason reads why the interface is as it is.
	out    func(name string, eligible bool, reason string, damp uint8, suppressed int)
	reason func(lif config.LogicalIf) (string, uint8)
}

type operLogged struct {
	at         time.Time
	eligible   bool // the latest change, logged or not
	pending    bool // a line is due at the end of the window
	suppressed int  // changes since the last line that were not logged
	lif        config.LogicalIf
}

func newOperLogger(reason func(config.LogicalIf) (string, uint8)) *operLogger {
	return &operLogger{every: operLogEvery, last: map[string]*operLogged{}, reason: reason,
		out: func(name string, eligible bool, reason string, damp uint8, suppressed int) {
			attrs := []any{"interface", name, "eligible", eligible, "reason", reason}
			if damp > 0 {
				attrs = append(attrs, "damp-level", damp)
			}
			if suppressed > 0 {
				attrs = append(attrs, "changes-not-logged", suppressed)
			}
			slog.Info("link-follow: routing eligibility changed", attrs...)
		}}
}

// changed records a change of lif to eligible at now and logs it, or has it
// logged at the end of the window. Called outside e.mu.
func (l *operLogger) changed(lif config.LogicalIf, eligible bool, now time.Time) {
	name := lifString(lif)
	l.mu.Lock()
	s := l.last[name]
	if s == nil {
		s = &operLogged{}
		l.last[name] = s
	}
	s.eligible, s.lif = eligible, lif
	if !s.at.IsZero() && now.Sub(s.at) < l.every {
		s.suppressed++
		if !s.pending {
			s.pending = true
			time.AfterFunc(l.every-now.Sub(s.at), func() { l.flush(name) })
		}
		l.mu.Unlock()
		return
	}
	s.at, s.pending = now, false // a flush still due finds nothing to write
	n := s.suppressed
	s.suppressed = 0
	l.mu.Unlock()
	reason, damp := l.reason(lif)
	l.out(name, eligible, reason, damp, n)
}

// flush writes the line a window held back: the state the interface is in
// at its end.
func (l *operLogger) flush(name string) {
	l.mu.Lock()
	s := l.last[name]
	if s == nil || !s.pending {
		l.mu.Unlock()
		return
	}
	s.pending = false
	s.at = time.Now()
	eligible, lif, n := s.eligible, s.lif, s.suppressed-1 // this line is one of them
	s.suppressed = 0
	l.mu.Unlock()
	reason, damp := l.reason(lif)
	l.out(name, eligible, reason, damp, max(n, 0))
}

// operReasonOf is why lif is as eligible as it is, and its damping level,
// as the runner has it now: "link-follow disabled" for an interface that
// does not follow its link, "up" for one whose link reads up and is used.
// An irb unit's is its bridge domain's, as the last sync derived it.
func (e *Engine) operReasonOf(lif config.LogicalIf) (string, uint8) {
	if a := e.active.Load(); a != nil && a.Effective != nil {
		if ifc := a.Effective.Interfaces[lif.Device]; ifc != nil && ifc.LinkFollowDisable {
			return "link-follow disabled", 0
		}
	}
	if lif.Device == config.IRBDevice {
		// No link of its own: its bridge domain's members (operirb.go).
		o, ok := e.IRBOper()[lif]
		switch {
		case !ok:
			return "", 0
		case o.Eligible:
			return "up", 0
		}
		return o.Reason, 0
	}
	run := e.run.Load()
	if run == nil {
		return "", 0
	}
	s := run.PortStateOf(lif.Device)
	if !s.OperOK {
		return "", 0
	}
	if s.Oper.Reason == runner.OperReasonNone {
		if s.Oper.Eligible {
			return "up", s.Oper.DampLevel
		}
		return "down", s.Oper.DampLevel
	}
	return s.Oper.Reason.String(), s.Oper.DampLevel
}
