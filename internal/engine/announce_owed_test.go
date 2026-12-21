package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// owedClock is the time an engine looks at its links by, which is the
// test's: no poller runs, and pass looks as often as the poller would.
type owedClock struct {
	e   *Engine
	now time.Time
	at  time.Duration // since the clock started
}

func owedByHand(e *Engine) *owedClock {
	c := &owedClock{e: e, now: time.Unix(1e9, 0)}
	tm := owedDefault
	tm.by = func() time.Time { return c.now }
	e.mu.Lock()
	e.owedTune = &tm
	e.mu.Unlock()
	return c
}

func (c *owedClock) pass(d time.Duration) {
	for ; d > 0; d -= owedDefault.poll {
		c.now = c.now.Add(owedDefault.poll)
		c.at += owedDefault.poll
		c.e.mu.Lock()
		c.e.payOwedNow(*c.e.owedTune, c.now)
		c.e.mu.Unlock()
	}
}

// to lets time pass until it is d since the clock started.
func (c *owedClock) to(d time.Duration) { c.pass(d - c.at) }

// debts is what the engine still owes, as addresses.
func debts(e *Engine) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, o := range e.owed {
		for _, p := range o.addrs {
			out = append(out, p.Addr().String())
		}
	}
	slices.Sort(out)
	return out
}

// owedRig is interface a with three addresses, a link the test holds and a
// clock the test holds.
type owedRig struct {
	t *testing.T
	*acRig
	cfg  *config.Config
	up   *atomic.Bool
	sent func() []string
	clk  *owedClock
}

const (
	owedText = "address 192.0.2.1/24; address 192.0.2.3/24; address 2001:db8::1/64;"
	owed1    = "192.0.2.1"
	owed3    = "192.0.2.3"
	owed6    = "2001:db8::1"
)

func newOwedRig(t *testing.T) *owedRig {
	t.Helper()
	r := &owedRig{t: t, up: new(atomic.Bool)}
	was := netdevUp
	netdevUp = func(string) bool { return r.up.Load() }
	t.Cleanup(func() { netdevUp = was })
	r.acRig = acBoot(t, acText(owedText, ""))
	cfg, err := config.Parse("t", acText(owedText, ""))
	if err != nil {
		t.Fatal(err)
	}
	r.cfg, r.sent, r.clk = cfg, acAnnounced(r.acRig), owedByHand(r.e)
	return r
}

func (r *owedRig) prefixes(addrs []string) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		i := slices.IndexFunc(r.cfg.Interfaces["a"].Addrs, func(p netip.Prefix) bool { return p.Addr().String() == a })
		out = append(out, r.cfg.Interfaces["a"].Addrs[i])
	}
	return out
}

// restart announces addresses of a as a commit that restarted the ports
// does, live as one that did not.
func (r *owedRig) restart(addrs ...string) { r.announce(true, addrs) }
func (r *owedRig) live(addrs ...string)    { r.announce(false, addrs) }
func (r *owedRig) announce(restarted bool, addrs []string) {
	r.e.mu.Lock()
	r.e.announce([]announcement{{config.LogicalIf{Device: "a"}, r.prefixes(addrs)}}, r.cfg, restarted)
	r.e.mu.Unlock()
}

// want reads what was announced since the last look: n times each address.
func (r *owedRig) want(when string, n int, addrs ...string) {
	r.t.Helper()
	wantSent(r.t, r.sent, when, n, addrs...)
}

func wantSent(t *testing.T, sent func() []string, when string, n int, addrs ...string) {
	t.Helper()
	var want []string
	for _, a := range addrs {
		for i := 0; i < n; i++ {
			want = append(want, a+"@"+acMACa)
		}
	}
	slices.Sort(want)
	got := sent()
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("%s: announced %v, want %d of each of %v", when, got, n, addrs)
	}
}

// A commit that restarted the ports announces at once and 1, 2, 4, 8, 16 and
// 32 seconds later, on a link that reads up all along: the port behind it
// may not forward yet.
func TestOwedAnnouncementAfterARestartIsRepeated(t *testing.T) {
	r := newOwedRig(t)
	r.up.Store(true)
	r.restart(owed1, owed3, owed6)
	r.want("at the commit", 1, owed1, owed3, owed6)
	for _, s := range []int{1, 2, 4, 8, 16, 32} {
		at := time.Duration(s) * time.Second
		r.clk.to(at - 100*time.Millisecond)
		r.want(fmt.Sprintf("before %d s", s), 0)
		r.clk.to(at + 100*time.Millisecond)
		r.want(fmt.Sprintf("at %d s", s), 1, owed1, owed3, owed6)
	}
	if d := debts(r.e); len(d) != 0 {
		t.Fatalf("after the last one: still owed %v", d)
	}
	r.up.Store(false)
	r.clk.pass(2 * time.Second)
	r.up.Store(true)
	r.clk.pass(time.Minute)
	r.want("after the link went down and came back, with nothing owed", 0)
}

// A later commit that restarts the ports and has nothing for the interface:
// its link has been through a restart all the same, and what it is owed
// starts over.
func TestOwedAnnouncementStartsOverAtAnotherRestart(t *testing.T) {
	r := newOwedRig(t)
	r.up.Store(true)
	r.restart(owed1)
	r.clk.pass(2500 * time.Millisecond)
	r.want("in the first 2.5 s", 3, owed1)
	r.e.mu.Lock()
	r.e.announce(nil, r.cfg, true)
	r.e.mu.Unlock()
	r.clk.pass(40 * time.Second)
	r.want("after the second restart", 7, owed1)
	if d := debts(r.e); len(d) != 0 {
		t.Fatalf("still owed: %v", d)
	}
}

// A commit that did not restart the ports announces once on a link that is
// up, and owes nothing.
func TestOwedAnnouncementOfALiveCommitIsOnce(t *testing.T) {
	r := newOwedRig(t)
	r.up.Store(true)
	r.live(owed3)
	r.want("at the commit", 1, owed3)
	if d := debts(r.e); len(d) != 0 {
		t.Fatalf("owed %v", d)
	}
	r.clk.pass(time.Minute)
	r.want("later", 0)
}

// A commit that did not restart the ports, with the link down: the address
// is owed as a restart's is. There is no time limit, and an address the
// interface lost meanwhile is not announced.
func TestOwedAnnouncementOfALiveCommitWithTheLinkDown(t *testing.T) {
	r := newOwedRig(t)
	if err := r.commit(acText(owedText+" address 192.0.2.9/24; address 192.0.2.10/24;", "")); err != nil {
		t.Fatal(err)
	}
	r.want("at the commit, the link down", 0)
	if err := r.commit(acText(owedText+" address 192.0.2.9/24;", "")); err != nil {
		t.Fatal(err)
	}
	r.clk.pass(time.Hour)
	r.want("an hour later, the link down", 0)
	if d := debts(r.e); !slices.Equal(d, []string{"192.0.2.9"}) {
		t.Fatalf("an hour later: owed %v, want 192.0.2.9", d)
	}
	r.up.Store(true)
	r.clk.pass(100 * time.Millisecond)
	r.want("when the link came up", 1, "192.0.2.9")
	r.clk.pass(40 * time.Second)
	r.want("in the 40 s after", 6, "192.0.2.9")
	if d := debts(r.e); len(d) != 0 {
		t.Fatalf("still owed %v", d)
	}
	// And a debt whose every address went is dropped.
	r.up.Store(false)
	if err := r.commit(acText(owedText+" address 192.0.2.9/24; address 192.0.2.10/24;", "")); err != nil {
		t.Fatal(err)
	}
	if err := r.commit(acText(owedText+" address 192.0.2.9/24;", "")); err != nil {
		t.Fatal(err)
	}
	r.clk.pass(time.Second)
	if d := debts(r.e); len(d) != 0 {
		t.Fatalf("with the address gone: owed %v", d)
	}
	r.up.Store(true)
	r.clk.pass(time.Minute)
	r.want("with the address gone and the link up", 0)
}

// A link that goes down before it had every announcement starts over when
// it is back.
func TestOwedAnnouncementStartsOverOnALinkThatWentDown(t *testing.T) {
	r := newOwedRig(t)
	r.up.Store(true)
	r.restart(owed3)
	r.clk.to(2100 * time.Millisecond)
	r.want("in the first 2 s", 3, owed3)
	r.up.Store(false)
	r.clk.pass(5 * time.Second)
	r.want("with the link down", 0)
	r.up.Store(true)
	r.clk.pass(100 * time.Millisecond)
	r.want("when it came back", 1, owed3)
	r.clk.pass(40 * time.Second)
	r.want("in the 40 s after", 6, owed3)
	if d := debts(r.e); len(d) != 0 {
		t.Fatalf("still owed %v", d)
	}
}

// A link that goes up and down ten times a second is announced on once a
// second, not at every turn.
func TestOwedAnnouncementOnAFlappingLink(t *testing.T) {
	r := newOwedRig(t)
	r.restart(owed3)
	for i := 0; i < 200; i++ {
		r.up.Store(i%2 == 0)
		r.clk.pass(100 * time.Millisecond)
	}
	n := len(r.sent())
	if n < 15 || n > 21 {
		t.Fatalf("%d announcements in 20 s of flapping, want one a second", n)
	}
}

// Two restarts that add different addresses to one interface while its link
// is down: the first one's are still owed after the second, and both are one
// debt.
func TestOwedAnnouncementsOfTwoCommitsWithOtherAddresses(t *testing.T) {
	r := newOwedRig(t)
	r.restart(owed3)
	r.restart(owed6)
	r.e.mu.Lock()
	n := len(r.e.owed)
	r.e.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d debts for one interface, want 1", n)
	}
	r.want("with the link down", 0)
	r.up.Store(true)
	r.clk.pass(100 * time.Millisecond)
	r.want("when the link came up", 1, owed3, owed6)
	r.clk.pass(time.Second)
	r.want("a second later", 1, owed3, owed6)
}

// What a restart owes and what a later commit without one adds are one
// debt too; and an address added while a link is having its announcements
// is announced then, and with the rest of them.
func TestOwedAnnouncementOfARestartAndALiveCommit(t *testing.T) {
	r := newOwedRig(t)
	r.restart(owed3)
	r.live(owed6)
	r.want("with the link down", 0)
	r.up.Store(true)
	r.clk.pass(100 * time.Millisecond)
	r.want("when the link came up", 1, owed3, owed6)
	r.clk.pass(400 * time.Millisecond)
	r.live(owed1)
	r.want("an address added half a second later", 1, owed1)
	r.clk.pass(600 * time.Millisecond)
	r.want("at the next announcement", 1, owed1, owed3, owed6)
}

// A commit that names one interface several times, an address each, sends
// each address once.
func TestOwedAnnouncementOfOneCommitIsSentOnce(t *testing.T) {
	r := newOwedRig(t)
	r.up.Store(true)
	a := config.LogicalIf{Device: "a"}
	p := r.prefixes([]string{owed1, owed3, owed6})
	r.e.mu.Lock()
	r.e.announce([]announcement{{a, p[0:1]}, {a, p[1:2]}, {a, p[2:3]}, {a, p[0:1]}}, r.cfg, true)
	r.e.mu.Unlock()
	r.want("at the commit", 1, owed1, owed3, owed6)
	r.clk.pass(1100 * time.Millisecond)
	r.want("a second later", 1, owed1, owed3, owed6)
}

// An address whose prefix length a second restart changed is one address.
func TestOwedAnnouncementIsByAddress(t *testing.T) {
	r := newOwedRig(t)
	p := r.prefixes([]string{owed3})[0]
	a := config.LogicalIf{Device: "a"}
	r.e.mu.Lock()
	r.e.announce([]announcement{{a, []netip.Prefix{p}}}, r.cfg, true)
	r.e.announce([]announcement{{a, []netip.Prefix{netip.PrefixFrom(p.Addr(), 25)}}}, r.cfg, true)
	r.e.mu.Unlock()
	r.up.Store(true)
	r.clk.pass(100 * time.Millisecond)
	r.want("when the link came up", 1, owed3)
}

// The poller itself: it runs while something is owed, sends by its own
// clock, and ends.
func TestOwedAnnouncementPoller(t *testing.T) {
	var up atomic.Bool
	was := netdevUp
	netdevUp = func(string) bool { return up.Load() }
	t.Cleanup(func() { netdevUp = was })
	g := acBoot(t, acText(owedText, ""))
	cfg, err := config.Parse("t", acText(owedText, ""))
	if err != nil {
		t.Fatal(err)
	}
	sent := acAnnounced(g)
	g.e.mu.Lock()
	g.e.owedTune = &owedTiming{poll: 2 * time.Millisecond, gap: 10 * time.Millisecond,
		steps: []time.Duration{0, 100 * time.Millisecond, 200 * time.Millisecond}}
	g.e.announce([]announcement{{config.LogicalIf{Device: "a"}, cfg.Interfaces["a"].Addrs[1:2]}}, cfg, true)
	polling := g.e.owedPolling
	g.e.mu.Unlock()
	if !polling {
		t.Fatal("no poller with an announcement owed")
	}
	if got := sent(); len(got) != 0 {
		t.Fatalf("with the link down: announced %v", got)
	}
	up.Store(true)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		g.e.mu.Lock()
		over := len(g.e.owed) == 0 && !g.e.owedPolling
		g.e.mu.Unlock()
		if over {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the poller did not end")
		}
	}
	// Three, unless the machine stalled past a whole step.
	if got := sent(); len(got) < 2 || len(got) > 3 {
		t.Fatalf("announced %v, want 3", got)
	}
}

// bdRig is irb.0 over a bridge domain the rig does not run: the running
// configuration is put in place by hand, and what irb.0 announces leaves on
// interface a, where it is counted.
type bdRig struct {
	t    *testing.T
	g    *acRig
	up   map[string]bool
	sent func() []string
	clk  *owedClock
}

const (
	bdTwo = "address 198.51.100.1/24; address 198.51.100.6/24;"
	bd1   = "198.51.100.1"
	bd6   = "198.51.100.6"
)

func newBDRig(t *testing.T) *bdRig {
	r := &bdRig{t: t, up: map[string]bool{}}
	was := netdevUp
	netdevUp = func(d string) bool { return r.up[d] }
	t.Cleanup(func() { netdevUp = was })
	r.g = acBoot(t, acText("", ""))
	for _, a := range []string{bd1, bd6} {
		r.g.r.AddAddress("a", 0, netip.MustParsePrefix(a+"/24"))
	}
	r.g.r.IfIDs[config.LogicalIf{Device: config.IRBDevice}] = 0
	r.sent, r.clk = acAnnounced(r.g), owedByHand(r.g.e)
	return r
}

func (r *bdRig) parse(members, addrs string) *config.Config {
	c, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 192.0.2.2/24; }
`+members+`
    irb { unit 0 { `+addrs+` } }
}
bridge-domains { bd { l3-interface irb.0; } }`)
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

// running puts a configuration in place as a commit that announces nothing
// does.
func (r *bdRig) running(c *config.Config) {
	r.g.e.mu.Lock()
	a := *r.g.e.active.Load()
	a.Effective = c
	r.g.e.active.Store(&a)
	r.g.e.mu.Unlock()
}

// restart puts it in place as a commit that restarts the ports does, and
// announces the addresses of irb.0 given.
func (r *bdRig) restart(c *config.Config, addrs ...string) {
	var p []netip.Prefix
	for _, a := range addrs {
		p = append(p, netip.MustParsePrefix(a+"/24"))
	}
	r.g.e.mu.Lock()
	a := *r.g.e.active.Load()
	a.Effective = c
	r.g.e.active.Store(&a)
	r.g.e.announce([]announcement{{config.LogicalIf{Device: config.IRBDevice}, p}}, c, true)
	r.g.e.mu.Unlock()
}

func (r *bdRig) want(when string, n int, addrs ...string) {
	r.t.Helper()
	wantSent(r.t, r.sent, when, n, addrs...)
}

func (r *bdRig) owes(when string, addrs ...string) {
	r.t.Helper()
	if got := debts(r.g.e); !slices.Equal(got, addrs) {
		r.t.Fatalf("%s: owed %v, want %v", when, got, addrs)
	}
}

// A bridge domain between two members owes: what waited for the member that
// left, and what a restart announces while there is none. However long that
// is.
func TestOwedAnnouncementWaitsForABridgeMember(t *testing.T) {
	r := newBDRig(t)
	one := r.parse("m { driver afpacket; bridge-domain bd; }", bdTwo)
	r.restart(one, bd1)
	r.clk.pass(time.Second)
	r.owes("with the member dark", bd1)
	// The second restart takes the member out and announces another address.
	r.restart(r.parse("", bdTwo), bd6)
	r.clk.pass(time.Hour)
	r.owes("with no member, after a second restart", bd1, bd6)
	r.running(r.parse("n { driver afpacket; bridge-domain bd; }", bdTwo))
	r.clk.pass(time.Minute)
	r.owes("with the new member dark", bd1, bd6)
	r.want("so far", 0)
	r.up["n"] = true
	r.clk.pass(100 * time.Millisecond)
	r.want("when the new member came up", 1, bd1, bd6)
	r.clk.pass(40 * time.Second)
	r.want("in the 40 s after", 6, bd1, bd6)
	r.owes("after that")

	// And the first restart itself can be the one with no member.
	r.restart(r.parse("", bdTwo), bd1)
	r.clk.pass(time.Minute)
	r.owes("a restart with no member", bd1)
	r.running(one)
	r.up["m"] = true
	r.clk.pass(100 * time.Millisecond)
	r.want("when a member is there and up", 1, bd1)
}

// A device that had every announcement is another link when it is in the
// bridge domain another way: it was there with a VLAN, and is there
// untagged. Its link was up all the time.
func TestOwedAnnouncementToADeviceAttachedAnotherWay(t *testing.T) {
	r := newBDRig(t)
	at := r.parse("dark { driver afpacket; bridge-domain bd; }\n    x { driver afpacket; vlan 100 { bridge-domain bd; } }", bdTwo)
	r.up["x"] = true
	r.restart(at, bd1)
	r.clk.pass(40 * time.Second)
	r.want("on the tagged link", 7, bd1)
	r.owes("with the other member dark", bd1)
	r.running(r.parse("x { driver afpacket; bridge-domain bd; }", bdTwo))
	r.clk.pass(100 * time.Millisecond)
	r.want("when the device is in the bridge domain untagged", 1, bd1)
	r.clk.pass(40 * time.Second)
	r.want("in the 40 s after", 6, bd1)
	r.owes("after that")
}

// The same with the device down while its attachment changes.
func TestOwedAnnouncementToADeviceAttachedAnotherWayWhileDown(t *testing.T) {
	r := newBDRig(t)
	at := r.parse("dark { driver afpacket; bridge-domain bd; }\n    x { driver afpacket; vlan 100 { bridge-domain bd; } }", bdTwo)
	r.up["x"] = true
	r.restart(at, bd1)
	r.clk.pass(40 * time.Second)
	r.sent()
	r.up["x"] = false
	r.running(r.parse("x { driver afpacket; bridge-domain bd; }", bdTwo))
	r.clk.pass(time.Minute)
	r.owes("with the device untagged in the bridge domain, and down", bd1)
	r.want("while it is down", 0)
	r.up["x"] = true
	r.clk.pass(100 * time.Millisecond)
	r.want("when it came up", 1, bd1)
}

// A member that had every announcement and goes down is done: when it comes
// back nothing starts over for it, while the other member's go on.
func TestOwedAnnouncementToAMemberThatHadThemAll(t *testing.T) {
	r := newBDRig(t)
	at := r.parse("dark { driver afpacket; bridge-domain bd; }\n    x { driver afpacket; bridge-domain bd; }", bdTwo)
	r.up["x"] = true
	r.restart(at, bd1)
	r.clk.pass(40 * time.Second)
	r.want("on the member that is up", 7, bd1)
	r.up["x"] = false
	r.clk.pass(time.Second)
	r.up["x"] = true
	r.clk.pass(time.Minute)
	r.want("after it went down and came back", 0)
	r.owes("with the other member dark", bd1)
	r.up["dark"] = true
	r.clk.pass(40 * time.Second)
	r.want("when the other member came up", 7, bd1)
	r.owes("after that")
}

// A member that is having its announcements while another comes up: one
// interface is announced once a second at most.
func TestOwedAnnouncementOfTwoMembersIsOnceASecond(t *testing.T) {
	r := newBDRig(t)
	at := r.parse("x { driver afpacket; bridge-domain bd; }\n    y { driver afpacket; bridge-domain bd; }", bdTwo)
	r.restart(at, bd1)
	for i := 0; i < 200; i++ {
		r.up["x"], r.up["y"] = i%2 == 1, i%2 == 0
		r.clk.pass(100 * time.Millisecond)
	}
	if n := len(r.sent()); n < 15 || n > 21 {
		t.Fatalf("%d announcements in 20 s with two members up in turn, want one a second", n)
	}
}

// A link whose state cannot be read counts as up: its interface is
// announced like one on a link that is, and owes nothing after.
func TestOwedAnnouncementOnALinkThatCannotBeRead(t *testing.T) {
	r := newBDRig(t)
	c, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 192.0.2.2/24; }
    mem { driver memif; address 198.51.100.1/24; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	mem := config.LogicalIf{Device: "mem"}
	r.g.r.IfIDs[mem] = 0
	r.running(c)
	r.g.e.mu.Lock()
	r.g.e.announce([]announcement{{mem, []netip.Prefix{netip.MustParsePrefix(bd1 + "/24")}}}, c, true)
	r.g.e.mu.Unlock()
	r.want("at the commit", 1, bd1)
	r.clk.pass(40 * time.Second)
	r.want("in the 40 s after", 6, bd1)
	r.owes("after that")
}

// A bond that keeps its name and has other members is another link.
func TestLinksOfABondAreItsMembers(t *testing.T) {
	conf := func(member string) *config.Config {
		c, err := config.Parse("t", `interfaces {
    p1 { driver afpacket; }
    p2 { driver afpacket; }
    bond0 { bond { member `+member+`; } bridge-domain bd; }
    irb { unit 0 { address 198.51.100.1/24; } }
}
bridge-domains { bd { l3-interface irb.0; } }`)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	parse := func(member string) []linkRef {
		return linksOf(conf(member), config.LogicalIf{Device: config.IRBDevice})
	}
	a, b := parse("p1"), parse("p2")
	if len(a) != 1 || len(b) != 1 || a[0] == b[0] {
		t.Fatalf("bond0 of p1 is %v, of p2 %v: want two different links", a, b)
	}
	if again := parse("p1"); again[0] != a[0] {
		t.Fatalf("the same bond is %v and %v", a[0], again[0])
	}
	// What a debt has of the bond with one member, it does not have of the
	// bond with another: the hosts behind that one heard nothing.
	o := owedAnnouncement{lif: config.LogicalIf{Device: config.IRBDevice},
		addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")},
		links: []owedLink{{linkRef: a[0], step: 3}}}
	o.relink(conf("p1"))
	if len(o.links) != 1 || o.links[0].step != 3 {
		t.Fatalf("the bond with the member it had: %+v, want it as far as it was", o.links)
	}
	o.relink(conf("p2"))
	if len(o.links) != 1 || o.links[0].step != 0 {
		t.Fatalf("the bond with another member: %+v, want a link that had nothing", o.links)
	}
}

// A memif port with no peer is not a link a frame leaves by: what is owed on
// it waits, however a kernel netdev of its name would read, and is sent once
// the runner reads the peer connected. A reading that is not known counts as
// up, as a link that cannot be read does.
func TestOwedAnnouncementWaitsForAMemifPeer(t *testing.T) {
	r := newOwedRig(t)
	r.up.Store(true) // a kernel netdev named a would read up: it is not asked
	var peer, known atomic.Bool
	was := portReading
	portReading = func(_ *runner.Runner, name string) (bool, bool) {
		if name != "a" {
			return false, false
		}
		return peer.Load(), known.Load()
	}
	t.Cleanup(func() { portReading = was })
	cfg, err := config.Parse("t", strings.Replace(acText(owedText, ""), "a { driver afpacket; ",
		"a { driver memif; mac 02:0d:57:00:00:01; memif { socket /run/a.sock; } ", 1))
	if err != nil {
		t.Fatal(err)
	}
	r.cfg = cfg
	r.live(owed3)
	r.want("a reading that is not known", 1, owed3)
	known.Store(true)
	r.restart(owed1)
	r.want("the memif has no peer", 0)
	r.clk.pass(5 * time.Second)
	r.want("five seconds with no peer", 0)
	if d := debts(r.e); !slices.Equal(d, []string{owed1}) {
		t.Fatalf("owed %v, want %s", d, owed1)
	}
	peer.Store(true)
	r.clk.pass(100 * time.Millisecond)
	r.want("the peer connected", 1, owed1)
}

// A link that read down and then cannot be read (its reads fail) is still
// down for the debt: nothing is spent on it while its reading is not known,
// and the whole series goes out once a reading says up. The steps used to be
// spent while the reads failed, and the link that came back had nothing.
func TestOwedAnnouncementWaitsThroughUnknownAfterDown(t *testing.T) {
	text := strings.Replace(acText(owedText, ""), "a { driver afpacket; ", "a { driver dpdk; dpdk { device 0000:03:00.0; } ", 1)
	g := acBoot(t, text)
	cfg, err := config.Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	r := &owedRig{t: t, acRig: g, cfg: cfg, sent: acAnnounced(g), clk: owedByHand(g.e)}
	var up, known atomic.Bool
	was := portReading
	portReading = func(_ *runner.Runner, name string) (bool, bool) {
		if name != "a" {
			return false, false
		}
		return up.Load(), known.Load()
	}
	t.Cleanup(func() { portReading = was })
	known.Store(true)
	r.live(owed3)
	r.want("the link reads down", 0)
	known.Store(false)
	r.clk.pass(35 * time.Second)
	r.want("35 s of reads that fail after down", 0)
	if d := debts(r.e); !slices.Equal(d, []string{owed3}) {
		t.Fatalf("owed %v, want %s", d, owed3)
	}
	up.Store(true)
	known.Store(true)
	r.clk.pass(100 * time.Millisecond)
	r.want("the link reads up", 1, owed3)
	// Not known after up is up: the series goes on.
	known.Store(false)
	r.clk.pass(2500 * time.Millisecond)
	r.want("reads that fail after up", 2, owed3)
	known.Store(true)
	r.clk.pass(40 * time.Second)
	r.want("the rest of the series", 4, owed3)
	if d := debts(r.e); len(d) != 0 {
		t.Fatalf("after the series: still owed %v", d)
	}
}
