package engine

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// A commit that stood announces the addresses it gave an interface: a
// gratuitous ARP and an unsolicited neighbor advertisement, so that a host
// which has the address at another MAC stops sending there. The frame has to
// reach the hosts, and a link may not carry it when the commit ends: it is
// down, a NIC renegotiates for seconds after its port was reopened, or the
// switch port behind it is up and does not forward yet (spanning tree).
//
// So an announcement is owed to each link the interface sends on:
//
//   - a link that is up when a commit without a port restart ends has it
//     once, then, as before;
//   - a link that comes up later has it when it comes up, and again 1, 2, 4,
//     8, 16 and 32 seconds after that. The last is past the 30 seconds a
//     switch port takes through spanning tree's listening and learning;
//   - a commit that restarted the ports treats every link as one that came
//     up, whatever its state reads at that instant;
//   - a link that goes down before it had them all starts over when it is
//     back. A link that had them all is done, whatever it does later;
//   - a link that read down stays down while its reading is not known (its
//     reads fail): the debt waits for a reading that says up;
//   - there is no time limit. A link that is down for an hour is told when
//     it is back: the hosts behind it have the old entry as long as they
//     use it. The debt ends when every link has had it, or when the
//     interface no longer has the addresses.
//
// An interface is announced at most once a second by the poller, however
// its links flap.
//
// The debt is the engine's and not the runner's that was running when it was
// made: a second commit that restarts the ports before the link is back
// stops that runner, and the addresses of the first commit are in no diff
// the second one has.
//
// An interface that is itself a bond is not in here: the bond announces
// every address it has when it gains a member to send on
// (runner.bondAnnounce).

// owedAnnouncement is what one logical interface still has to announce, and
// where each of its links is with it. The links are read from the running
// configuration, not remembered from the commit: an IRB unit's are the
// members of its bridge domain, and a later commit can take the dark member
// out and put another in.
type owedAnnouncement struct {
	lif   config.LogicalIf
	addrs []netip.Prefix
	cfg   *config.Config // the configuration links was read from
	links []owedLink
	last  time.Time // when the interface was last announced
}

// owedLink is one link of the interface, and how far it is.
type owedLink struct {
	linkRef
	step   int       // how many of the announcements it has had since it came up
	since  time.Time // when it was seen up; zero while it is down
	waited bool      // the log said it is waited for
	// down: the last reading of it that was known said down. A reading that
	// is not known after that is down too, and the debt waits for one that
	// says up (owedLinkUp).
	down bool
}

// linkRef names a link: the configured interface the frames leave on, and
// how the announcing interface is attached through it. A port that keeps its
// name and changes that is another link: the hosts behind it may be others,
// and what left on it before has not reached them.
type linkRef struct {
	port    string
	bond    bool   // its state is the bundle's, not a kernel device's
	read    bool   // its state is the runner's raw reading of the port (config.LinkAt: dpdk, memif, vhost-user)
	blind   bool   // its state cannot be read (config.LinkAt): it counts as up
	attach  string // of a member of a bridge domain: untagged, and with which VLANs
	members string // of a bond: its members
}

func (l linkRef) String() string {
	s := l.port
	if l.attach != "" {
		s += " (" + l.attach + ")"
	}
	if l.bond {
		s += " of " + l.members
	}
	return s
}

// owedTiming is when the poller looks and sends.
type owedTiming struct {
	poll  time.Duration   // how often the links are looked at
	gap   time.Duration   // the least time between two announcements of one interface
	steps []time.Duration // when a link has the announcement, counted from when it came up
	// by is a test that looks at the links itself, at the times it says:
	// no poller runs.
	by func() time.Time
}

var owedDefault = owedTiming{
	poll: 100 * time.Millisecond,
	gap:  time.Second,
	steps: []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second,
		8 * time.Second, 16 * time.Second, 32 * time.Second},
}

// owedTime is the timing in force: the default, or a test's.
func (e *Engine) owedTime() owedTiming {
	if e.owedTune != nil {
		return *e.owedTune
	}
	return owedDefault
}

// netdevUp reports whether a kernel device carries a frame, as far as the
// kernel says: a device whose state it does not report counts as up, like a
// link that cannot be read at all. A debt to a link that never reads up
// would never end. A variable for the tests.
var netdevUp = func(name string) bool { return !runner.LinkDown(name) }

// portReading is the runner's raw reading of a port's link (LinkReading):
// up, and whether that is known. A variable for the tests.
var portReading = func(run *runner.Runner, name string) (up, known bool) {
	if run == nil {
		return false, false
	}
	up, known, _ = run.LinkReading(name)
	return up, known
}

// linkIsUp reports whether a frame sent on the link now leaves it, by the
// raw link (no hold: a frame leaves a link the moment it is up), and whether
// that is known. A port the runner reads is its reading, and a kernel netdev
// its reading where the runner has one, else the kernel's operstate. Only a
// port the runner reads can be not known (a read that failed, a port
// restart); up is then true (owedLinkUp says what it counts as).
func (e *Engine) linkIsUp(l linkRef) (up, known bool) {
	switch {
	case l.blind:
		return true, true
	case l.bond:
		run := e.run.Load()
		return run != nil && run.BondSends(l.port), true
	case l.read:
		if up, known := portReading(e.run.Load(), l.port); known {
			return up, true
		}
		return true, false
	}
	if up, known := portReading(e.run.Load(), l.port); known {
		return up, true
	}
	return netdevUp(l.port), true
}

// owedLinkUp is whether the link of a debt is up for it. A reading that is
// not known counts as up, like a link that cannot be read at all: a debt to a
// link that never reads up would never end, and the runner reads every port
// before it starts, so only a port whose reads fail is unknown for long. Not
// after a reading that said down, though: the link is then down until one
// says up. Counted as up, the steps were spent while the reads failed, on a
// link that may never have carried them, and nothing was sent when it came
// back.
func (e *Engine) owedLinkUp(l *owedLink) bool {
	up, known := e.linkIsUp(l.linkRef)
	if !known {
		return !l.down
	}
	l.down = !up
	return up
}

// linksOf lists the links a logical interface sends on: its port, or for an
// IRB unit every member of its bridge domain. In name order.
func linksOf(c *config.Config, lif config.LogicalIf) []linkRef {
	attach := map[string]string{lif.Device: ""}
	if lif.Device == config.IRBDevice {
		attach = map[string]string{}
		for bd, b := range c.Bridges {
			if unit, ok := config.IRBUnit(b.L3Interface); !ok || unit != lif.VLAN {
				continue
			}
			for name, ifc := range c.Interfaces {
				var how []string
				if ifc.Bridge == bd {
					how = append(how, "untagged")
				}
				var vids []uint16
				for id, sub := range ifc.VLANs {
					if sub.Bridge == bd {
						vids = append(vids, id)
					}
				}
				slices.Sort(vids)
				for _, id := range vids {
					how = append(how, fmt.Sprintf("vlan %d", id))
				}
				if len(how) > 0 {
					attach[name] = strings.Join(how, ", ")
				}
			}
		}
	}
	var out []linkRef
	for name, how := range attach {
		ifc := c.Interfaces[name]
		if ifc == nil {
			continue
		}
		l := linkRef{port: name, attach: how}
		switch link := config.LinkAt(c, name); {
		case link.Bond != "":
			l.bond = true
			m := slices.Clone(ifc.Bond.Members)
			slices.Sort(m)
			l.members = strings.Join(m, ", ")
		case link.Port != "":
			l.read = true
		case link.Netdev == "":
			l.blind = true
		}
		out = append(out, l)
	}
	slices.SortFunc(out, func(a, b linkRef) int { return strings.Compare(a.port, b.port) })
	return out
}

// owes adds to a list of addresses those of another it does not have. An
// address is one address whatever its prefix length: it is announced by
// address.
func owes(have, more []netip.Prefix) []netip.Prefix {
	for _, p := range more {
		if !slices.ContainsFunc(have, func(h netip.Prefix) bool { return h.Addr() == p.Addr() }) {
			have = append(have, p)
		}
	}
	return have
}

// relink brings a debt to a configuration: the links the interface has in
// it, each as far as it was if it was there before, and the addresses the
// interface still has.
func (o *owedAnnouncement) relink(cfg *config.Config) {
	if o.cfg == cfg {
		return
	}
	o.cfg = cfg
	var links []owedLink
	for _, r := range linksOf(cfg, o.lif) {
		l := owedLink{linkRef: r}
		if i := slices.IndexFunc(o.links, func(x owedLink) bool { return x.linkRef == r }); i >= 0 {
			l = o.links[i]
		}
		links = append(links, l)
	}
	o.links = links
	has := addrsOf(cfg, o.lif.Device, o.lif.VLAN)
	o.addrs = slices.DeleteFunc(o.addrs, func(p netip.Prefix) bool {
		return !slices.ContainsFunc(has, func(h netip.Prefix) bool { return h.Addr() == p.Addr() })
	})
}

// over reports whether nothing is owed any more: the interface has none of
// the addresses left, or every link it has had them all. An IRB unit with no
// member in its bridge domain waits for one.
func (o *owedAnnouncement) over(steps int) bool {
	if len(o.addrs) == 0 {
		return true
	}
	if len(o.links) == 0 {
		return o.lif.Device != config.IRBDevice
	}
	for _, l := range o.links {
		if l.step < steps {
			return false
		}
	}
	return true
}

func owedName(lif config.LogicalIf) string {
	if lif.VLAN != 0 || lif.Device == config.IRBDevice {
		return fmt.Sprintf("%s.%d", lif.Device, lif.VLAN)
	}
	return lif.Device
}

func owedAddrs(addrs []netip.Prefix) string {
	s := make([]string, len(addrs))
	for i, p := range addrs {
		s[i] = p.Addr().String()
	}
	return strings.Join(s, " ")
}

// announce tells the links what a commit that stood gave its interfaces:
// now on the links that are up, and owed to the others. restarted says the
// commit closed and opened the ports. Caller holds e.mu.
func (e *Engine) announce(anns []announcement, cfg *config.Config, restarted bool) {
	run := e.run.Load()
	if run == nil {
		return
	}
	tm := e.owedTime()
	now := time.Now()
	if tm.by != nil {
		now = tm.by()
	}
	if restarted {
		// No link has had anything through the ports as they are now, of
		// this commit or of an earlier one.
		for i := range e.owed {
			for j := range e.owed[i].links {
				l := &e.owed[i].links[j]
				l.step, l.since = 0, time.Time{}
			}
		}
	}
	// One interface is announced once, with all the commit has for it: the
	// plan can name it several times, an address step each.
	var lifs []config.LogicalIf
	addrs := map[config.LogicalIf][]netip.Prefix{}
	for _, a := range anns {
		if _, ok := addrs[a.lif]; !ok {
			lifs = append(lifs, a.lif)
		}
		addrs[a.lif] = owes(addrs[a.lif], a.addrs)
	}
	for _, lif := range lifs {
		if ifc := cfg.Interfaces[lif.Device]; ifc != nil && ifc.Bond != nil {
			// The dataplane sends nothing for a bond with no member to send
			// on, and a bond that comes up announces all it has: after a
			// restart that is every bond.
			if !restarted {
				run.Announce(lif.Device, lif.VLAN, addrs[lif]...)
			}
			continue
		}
		// What an earlier commit still owes on this interface and this one
		// are one debt: a link that comes up has each address once per step,
		// however many commits announced it.
		i := slices.IndexFunc(e.owed, func(x owedAnnouncement) bool { return x.lif == lif })
		fresh := i < 0
		if fresh {
			e.owed = append(e.owed, owedAnnouncement{lif: lif})
			i = len(e.owed) - 1
		}
		o := &e.owed[i]
		o.addrs = owes(o.addrs, addrs[lif])
		o.cfg = nil
		o.relink(cfg)
		// The links are looked at before anything is sent: a link that goes
		// down in between is then owed, where one looked at afterwards would
		// read as having had a frame that never left.
		send, all := false, restarted
		var waits []string
		for j := range o.links {
			l := &o.links[j]
			if !e.owedLinkUp(l) {
				l.step, l.since, l.waited = 0, time.Time{}, true
				waits = append(waits, l.String())
				continue
			}
			send = true
			switch {
			case restarted, !fresh && l.step == 0:
				// It came up, or is new to an interface that owes: it has
				// what is sent now, and the rest of the steps.
				all = true
				l.since, l.step = now, 1
			case fresh:
				l.step = len(tm.steps)
			}
		}
		if send {
			if all {
				run.Announce(lif.Device, lif.VLAN, o.addrs...)
				o.last = now
			} else {
				// Only what this commit added: the rest is on its way, and
				// is not held up by this.
				run.Announce(lif.Device, lif.VLAN, addrs[lif]...)
			}
		}
		switch {
		case len(o.addrs) == 0:
		case len(o.links) == 0 && lif.Device == config.IRBDevice:
			slog.Info("announcement waits for a member of the bridge domain",
				"interface", owedName(lif), "addresses", owedAddrs(o.addrs))
		case len(waits) > 0:
			slog.Info("announcement waits for a link to come up",
				"interface", owedName(lif), "addresses", owedAddrs(o.addrs), "links", strings.Join(waits, "; "))
		}
	}
	e.owed = slices.DeleteFunc(e.owed, func(o owedAnnouncement) bool { return o.over(len(tm.steps)) })
	if len(e.owed) > 0 && !e.owedPolling && tm.by == nil {
		e.owedPolling = true
		go e.payOwed(tm)
	}
}

// payOwed runs while announcements are owed. Each look is under e.mu: a
// commit that is restarting the ports holds it, and the announcement then
// goes to the runner that commit leaves, on the links the interface has in
// the configuration that commit leaves.
func (e *Engine) payOwed(tm owedTiming) {
	t := time.NewTicker(tm.poll)
	defer t.Stop()
	for range t.C {
		e.mu.Lock()
		e.payOwedNow(tm, time.Now())
		if len(e.owed) == 0 {
			e.owedPolling = false
			e.mu.Unlock()
			return
		}
		e.mu.Unlock()
	}
}

// payOwedNow looks at every link that is owed, and sends what is due.
// Caller holds e.mu.
func (e *Engine) payOwedNow(tm owedTiming, now time.Time) {
	cfg := e.active.Load().Effective
	run := e.run.Load()
	for i := range e.owed {
		o := &e.owed[i]
		o.relink(cfg)
		if len(o.addrs) == 0 {
			if slices.ContainsFunc(o.links, func(l owedLink) bool { return l.waited }) || len(o.links) == 0 {
				slog.Info("announcement dropped: the interface no longer has the addresses",
					"interface", owedName(o.lif))
			}
			continue
		}
		due := false
		for j := range o.links {
			l := &o.links[j]
			switch {
			case l.step >= len(tm.steps):
				continue
			case !e.owedLinkUp(l):
				l.step, l.since = 0, time.Time{}
				continue
			case l.since.IsZero():
				l.since = now
			}
			if !now.Before(l.since.Add(tm.steps[l.step])) {
				due = true
			}
		}
		if !due || now.Sub(o.last) < tm.gap || run == nil {
			continue
		}
		// The runner sends only what the interface still has, and an IRB
		// unit sends into its whole bridge domain: the members that had the
		// announcement have it again.
		run.Announce(o.lif.Device, o.lif.VLAN, o.addrs...)
		o.last = now
		for j := range o.links {
			l := &o.links[j]
			if l.since.IsZero() {
				continue
			}
			for l.step < len(tm.steps) && !now.Before(l.since.Add(tm.steps[l.step])) {
				l.step++
			}
			if l.waited {
				l.waited = false
				slog.Info("announced on a link that came up",
					"interface", owedName(o.lif), "addresses", owedAddrs(o.addrs), "link", l.String())
			}
		}
	}
	e.owed = slices.DeleteFunc(e.owed, func(o owedAnnouncement) bool { return o.over(len(tm.steps)) })
}
