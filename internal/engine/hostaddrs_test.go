package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/wire"
)

// testHostStackLocked starts e's host stack as EnableHostStack does, and puts
// addrs on it as well, without the engine knowing: those of the peers a test
// runs on the same stack, which are not the router's. Caller holds e.mu.
func testHostStackLocked(e *Engine, addrs ...string) error {
	if err := e.enableHostStackLocked(1500, slog.Default(), false); err != nil {
		return err
	}
	missing, _ := e.markHostAddressesLocked(e.active.Load().Effective)
	if p := e.addHostAddressesLocked(missing); len(p) > 0 {
		return errors.New(strings.Join(p, "; "))
	}
	for _, a := range addrs {
		if err := e.host.AddAddress(netip.MustParsePrefix(a)); err != nil {
			return err
		}
	}
	return nil
}

// haRig is a router with real speakers on its host stack, and neighbors that
// are real speakers on the same stack. Each neighbor accepts one address of
// the router and dials only that one, so a session from another address is no
// session.
type haRig struct {
	*acRig
	mu   sync.Mutex
	ops  []string // the neighbors the router's speakers were given and lost, and their listeners, in order
	kept []string // what the commits said of sources that a restart would not choose, since the last time it was looked at
}

func (r *haRig) note(f string, a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ops = append(r.ops, fmt.Sprintf(f, a...))
}

// took is what was noted since the last call.
func (r *haRig) took() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	got := r.ops
	r.ops = nil
	return got
}

// haStart starts the router of g on its host stack, its speakers with opts.
func haStart(t *testing.T, g *acRig, opts ...bgp.StartOption) *haRig {
	t.Helper()
	r := &haRig{acRig: g}
	// A commit that a test leaves unconfirmed would be rolled back minutes later
	// on a closed engine, which starts a host stack again: the speakers of the
	// test that runs then would dial over that one.
	t.Cleanup(func() {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		g.e.disarmConfirmLocked()
	})
	g.e.mu.Lock()
	err := testHostStackLocked(g.e, "10.0.0.2/24", "10.0.0.9/24", "10.0.1.2/24", "2001:db8:1::2/64", "100.100.1.9/32")
	g.e.bgpStartOpts = append([]bgp.StartOption{
		bgp.WithTestAddPeer(func(ip netip.Addr) error { r.note("add %s", ip); return nil }),
		bgp.WithTestDeletePeer(func(ip netip.Addr) { r.note("delete %s", ip) }),
	}, opts...)
	g.e.bgpTurn = time.Hour // a test says when a turn is over (turnOver), or how long one is
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.e.StartBGP(slog.Default()); err != nil {
		t.Fatal(err)
	}
	return r
}

// peer starts a neighbor at local, for a session with the router's address
// router, announcing 203.0.113.0/24 (or a prefix of its own family).
func (r *haRig) peer(t *testing.T, local, router string, asn uint32) *bgp.Manager {
	t.Helper()
	p, ip := netip.MustParsePrefix, netip.MustParseAddr
	bits, own := 24, bgp.Route{Prefix: p("203.0.113.0/24"), NextHop: netip.IPv4Unspecified()}
	if ip(local).Is6() {
		bits, own = 64, bgp.Route{Prefix: p("2001:db8:cafe::/48"), NextHop: netip.IPv6Unspecified()}
	}
	m, err := bgp.Start(&config.BGPConfig{LocalAS: asn, RouterID: netip.AddrFrom4([4]byte{9, 9, byte(asn >> 8), byte(asn)}),
		Filters: map[string]*config.BGPFilter{"all": {Rules: []config.BGPFilterRule{
			{Action: "permit", Prefix: p("0.0.0.0/0"), Match: "orlonger"}, {Action: "permit", Prefix: p("::/0"), Match: "orlonger"}}}},
		Neighbors: map[netip.Addr]*config.BGPNeighbor{ip(router): {PeerAS: 65001, Import: []string{"all"}, Export: []string{"all"}}}},
		[]netip.Prefix{netip.PrefixFrom(ip(local), bits)}, r.e.host, slog.Default(), func([]bgp.Route) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Stop)
	m.SetOriginated([]bgp.Route{own})
	return m
}

func (r *haRig) neighbor(addr string) bgp.NeighborState {
	for _, n := range r.e.BGPNeighbors() {
		if n.Address == addr {
			return n
		}
	}
	return bgp.NeighborState{}
}

func (r *haRig) wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("%s: not within 45 s (neighbors %+v)", what, r.e.BGPNeighbors())
}

func (r *haRig) up(t *testing.T, addr string) {
	t.Helper()
	r.wait(t, "the session with "+addr, func() bool { return r.neighbor(addr).SessionState == "ESTABLISHED" })
}

// accepts says whether the router takes a BGP connection to at from a
// neighbor.
func (r *haRig) accepts(at string) bool {
	from := "10.0.0.9:0"
	if strings.Contains(at, ":") {
		from = "[2001:db8:1::2]:0"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	c, err := r.e.host.DialContextTCPFrom(ctx, netip.MustParseAddrPort(from), netip.AddrPortFrom(netip.MustParseAddr(at), 179))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// listens checks the addresses the router takes BGP connections on, and those
// it does not.
func (r *haRig) listens(t *testing.T, yes, no []string) {
	t.Helper()
	for _, a := range yes {
		if !r.accepts(a) {
			t.Errorf("%s takes no BGP connection", a)
		}
	}
	for _, a := range no {
		if r.accepts(a) {
			t.Errorf("%s still takes BGP connections", a)
		}
	}
}

func (r *haRig) inRIB(pfx string) bool {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	_, ok := r.e.rib.ActiveSource("main", netip.MustParsePrefix(pfx))
	return ok
}

// apply commits text and returns the warnings about BGP and its addresses,
// without those about a source that is kept, which it adds to r.kept.
func (r *haRig) apply(t *testing.T, text string) (warn []string) {
	t.Helper()
	if err := r.e.SetCandidate(text); err != nil {
		t.Fatal(err)
	}
	res, err := r.e.Commit(CommitOpts{Comment: "t"})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, " keeps source address ") || strings.Contains(w, " uses source address ") {
			r.kept = append(r.kept, w)
		} else if strings.Contains(w, "bgp") || strings.HasPrefix(w, "address ") {
			warn = append(warn, w)
		}
	}
	return warn
}

func (r *haRig) applyClean(t *testing.T, text string) {
	t.Helper()
	if w := r.apply(t, text); len(w) > 0 {
		t.Fatalf("the commit reported %q", w)
	}
}

// haText is a router whose interface a has the addresses aAddrs and b bAddrs,
// with the given neighbors.
func haText(aAddrs, bAddrs string, neighbors ...string) string {
	list := func(s string) (out string) {
		for _, a := range strings.Fields(s) {
			out += "address " + a + "; "
		}
		return out
	}
	return fmt.Sprintf(`interfaces {
 a { driver afpacket; %s }
 b { driver afpacket; %s }
}
routing {
 table main { }
 bgp {
 local-as 65001; router-id 10.0.0.1;
 filter all { permit 0.0.0.0/0 orlonger; permit ::/0 orlonger; }
 %s
 }
}`, list(aAddrs), list(bAddrs), strings.Join(neighbors, "\n "))
}

const (
	haA  = "neighbor 10.0.0.2 { peer-as 65002; import all; export all; }"
	haB  = "neighbor 10.0.1.2 { peer-as 65003; import all; export all; }"
	haB6 = "neighbor 2001:db8:1::2 { peer-as 65003; import all; export all; }"
)

// A second upstream added while BGP runs: an interface gets its first
// address, and a neighbor on it. The session comes up in either family, the
// router accepts connections on the address too, and the first session is not
// touched. Taken out again, the address accepts nothing.
func TestLiveAddressSecondUpstream(t *testing.T) {
	for _, c := range []struct {
		name, addr, neighbor, peer string
		times                      int
	}{
		{"IPv4", "10.0.1.1/24", haB, "10.0.1.2", 2},
		{"IPv6", "2001:db8:1::1/64", haB6, "2001:db8:1::2", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			one := haText("10.0.0.1/24", "", haA)
			r := haStart(t, acBoot(t, one))
			at := strings.Split(c.addr, "/")[0]
			r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
			r.peer(t, c.peer, at, 65003)
			r.up(t, "10.0.0.2")
			r.took()
			for range c.times {
				r.applyClean(t, haText("10.0.0.1/24", c.addr, haA, c.neighbor))
				r.up(t, c.peer)
				r.listens(t, []string{"10.0.0.1", at}, nil)
				r.applyClean(t, one)
				r.listens(t, []string{"10.0.0.1"}, []string{at})
			}
			if got, want := r.took(), slices.Repeat([]string{"add " + c.peer, "delete " + c.peer}, c.times); !slices.Equal(got, want) {
				t.Errorf("the speaker's neighbors changed by %q, want %q", got, want)
			}
		})
	}
}

// A second address on an interface that has one, and a neighbor told to use
// it.
func TestLiveAddressAsLocalAddress(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.1/24", "", haA)))
	r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.applyClean(t, haText("10.0.0.1/24 10.0.0.5/24", "", strings.Replace(haA, "{", "{ local-address 10.0.0.5;", 1)))
	r.up(t, "10.0.0.2")
	r.listens(t, []string{"10.0.0.5"}, []string{"10.0.0.1"})
}

// An interface is renumbered and nothing in the bgp block changes: the
// session on the old address ends at once with its routes, and the neighbor
// is dialled from, and accepted on, the new address.
func TestRenumberedInterfaceMovesItsSession(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.1/24", "10.0.1.1/24", haA, haB)))
	old := r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
	r.peer(t, "10.0.1.2", "10.0.1.1", 65003)
	r.up(t, "10.0.0.2")
	r.up(t, "10.0.1.2")
	r.wait(t, "the neighbor's route", func() bool { return r.inRIB("203.0.113.0/24") })
	r.took()
	r.applyClean(t, haText("10.0.0.3/24", "10.0.1.1/24", haA, haB))
	if n := r.neighbor("10.0.0.2"); n.SessionState == "ESTABLISHED" {
		t.Errorf("the session from the address that is gone is still up: %+v", n)
	}
	if got, want := r.took(), []string{"delete 10.0.0.2", "add 10.0.0.2"}; !slices.Equal(got, want) {
		t.Errorf("the speaker's neighbors changed by %q, want %q", got, want)
	}
	r.listens(t, []string{"10.0.0.3", "10.0.1.1"}, []string{"10.0.0.1"})
	old.Stop()
	r.peer(t, "10.0.0.2", "10.0.0.3", 65002)
	r.up(t, "10.0.0.2")
	if n := r.neighbor("10.0.1.2"); n.SessionState != "ESTABLISHED" {
		t.Errorf("the other neighbor: %+v", n)
	}
}

// The address moves to another interface, so the router still has it, and the
// neighbor's interface gets a new one: the session follows the interface.
func TestAddressMovedToAnotherInterface(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.1/24", "", haA)))
	old := r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
	r.up(t, "10.0.0.2")
	r.applyClean(t, haText("10.0.0.3/24", "10.0.0.1/32", haA))
	r.listens(t, []string{"10.0.0.3"}, []string{"10.0.0.1"})
	old.Stop()
	r.peer(t, "10.0.0.2", "10.0.0.3", 65002)
	r.up(t, "10.0.0.2")
}

// An address that would be chosen before the one a session runs from is
// added: the session keeps the source it has, and the router goes on
// accepting its neighbor's connections there, though a new speaker would
// listen on the other one only.
func TestAddedAddressResetsNoSession(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.took()
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA, "neighbor 10.0.0.9 { peer-as 65009; local-address 10.0.0.3; import all; export all; }"))
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA))
	if got, want := r.took(), []string{"add 10.0.0.9", "delete 10.0.0.9"}; !slices.Equal(got, want) {
		t.Errorf("the speaker's neighbors changed by %q, want %q", got, want)
	}
	r.listens(t, []string{"10.0.0.5"}, nil)
	if n := r.neighbor("10.0.0.2"); n.SessionState != "ESTABLISHED" {
		t.Errorf("the session: %+v", n)
	}
	// The source goes: now the other one it is.
	r.applyClean(t, haText("10.0.0.3/24", "", haA))
	r.listens(t, []string{"10.0.0.3"}, []string{"10.0.0.5"})
}

// Renumbered while the neighbor is held for its link, or shut down for its
// prefix limit: neither is lifted by the new address, and when it is lifted
// the session is sourced from it.
func TestRenumberedWhileHeldOrShutDown(t *testing.T) {
	t.Run("held", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("10.0.0.1/24", "", haA)))
		links := func(st map[string]runner.OperLink) {
			r.e.mu.Lock()
			r.e.operLinksOf = bhView(st)
			r.e.operSyncLocked(r.e.active.Load().Effective)
			r.e.mu.Unlock()
			bhSettle(r.e)
		}
		links(map[string]runner.OperLink{"a": bhCarrier})
		r.took()
		r.applyClean(t, haText("10.0.0.3/24", "", haA))
		if n := r.neighbor("10.0.0.2"); n.Held != "link down on a" || len(r.took()) != 0 {
			t.Fatalf("held for its link and renumbered: %+v", n)
		}
		links(nil)
		r.peer(t, "10.0.0.2", "10.0.0.3", 65002)
		r.up(t, "10.0.0.2")
	})
	t.Run("shut down", func(t *testing.T) {
		limited := strings.Replace(haA, "{", "{ max-prefix 1;", 1)
		r := haStart(t, acBoot(t, haText("10.0.0.1/24", "", limited)))
		p := r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
		p.SetOriginated([]bgp.Route{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), NextHop: netip.IPv4Unspecified()},
			{Prefix: netip.MustParsePrefix("203.0.114.0/24"), NextHop: netip.IPv4Unspecified()}})
		tripped := func() bool {
			n := r.neighbor("10.0.0.2")
			return n.PrefixLimit != nil && n.PrefixLimit.Tripped && n.ShutdownReason != ""
		}
		r.wait(t, "the neighbor shut down", tripped)
		r.took()
		r.applyClean(t, haText("10.0.0.3/24", "", limited))
		if got := r.took(); !tripped() || !slices.Equal(got, []string{"delete 10.0.0.2"}) {
			t.Fatalf("a new address lifted the prefix limit's shutdown: %q, %+v", got, r.neighbor("10.0.0.2"))
		}
		p.Stop()
		r.peer(t, "10.0.0.2", "10.0.0.3", 65002)
		if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil {
			t.Fatal(err)
		}
		r.up(t, "10.0.0.2")
	})
}

// A commit that fails, after it programmed its addresses, leaves the session
// and the listeners as they were. One that is not confirmed takes the new
// neighbor's address off again when it is rolled back, and gives the first
// its own back.
func TestLiveAddressUndone(t *testing.T) {
	one, both := haText("10.0.0.1/24", "", haA), haText("10.0.0.1/24", "10.0.1.1/24", haA, haB)
	r := haStart(t, acBoot(t, one))
	r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
	r.peer(t, "10.0.1.2", "10.0.1.1", 65003)
	r.up(t, "10.0.0.2")
	r.took()
	var asked []netip.Addr
	r.e.hostAddrTest = func(a netip.Addr) error { asked = append(asked, a); return nil }
	if err := r.commit(acBadGeo + haText("10.0.0.3/24", "10.0.1.1/24", haA, haB)); err == nil {
		t.Fatal("the commit that cannot apply was taken")
	}
	r.e.hostAddrTest = nil
	if len(asked) != 0 {
		t.Errorf("the failed commit changed %v on the stack", asked)
	}
	r.listens(t, []string{"10.0.0.1"}, []string{"10.0.1.1", "10.0.0.3"})
	if n, got := r.neighbor("10.0.0.2"), r.took(); n.SessionState != "ESTABLISHED" || len(got) != 0 {
		t.Fatalf("after the failed commit: %q, %+v", got, n)
	}

	if err := r.e.SetCandidate(both); err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.Commit(CommitOpts{ConfirmSeconds: 300}); err != nil {
		t.Fatal(err)
	}
	r.up(t, "10.0.1.2")
	deadline, _ := r.e.PendingConfirm()
	r.e.autoRollback(deadline)
	r.listens(t, []string{"10.0.0.1"}, []string{"10.0.1.1"})
	if n, got := r.neighbor("10.0.0.2"), r.took(); n.SessionState != "ESTABLISHED" || !slices.Equal(got, []string{"add 10.0.1.2", "delete 10.0.1.2"}) {
		t.Fatalf("after the rollback: %q, %+v", got, n)
	}
}

// Two interfaces, in two tables, have one address: it is given to the stack
// once, and stays until the last of them loses it.
func TestLiveAddressOfTwoInterfaces(t *testing.T) {
	two := func(a, b string) string {
		text := haText(a, b, haA)
		text = strings.Replace(text, "b { driver afpacket;", "b { driver afpacket; table blue;", 1)
		return strings.Replace(text, "table main { }", "table main { } table blue { }", 1)
	}
	const shared = "10.0.0.1/24"
	r := haStart(t, acBoot(t, two(shared, shared)))
	r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
	r.up(t, "10.0.0.2")
	r.applyClean(t, two(shared, ""))
	r.listens(t, []string{"10.0.0.1"}, nil)
	r.applyClean(t, two(shared, shared))
	r.applyClean(t, strings.Replace(two("10.0.0.3/24", shared), haA, "", 1))
	r.e.mu.Lock()
	has := r.e.hostHasLocked(netip.MustParseAddr("10.0.0.1"))
	r.e.mu.Unlock()
	if !has {
		t.Error("the address left the stack with its first owner")
	}
	r.applyClean(t, strings.Replace(two("10.0.0.3/24", ""), haA, "", 1))
	r.listens(t, nil, []string{"10.0.0.1"})
}

// haRed is haText with interface b, and every neighbor that says so, in table
// red.
func haRed(aAddrs, bAddrs string, neighbors ...string) string {
	text := strings.Replace(haText(aAddrs, bAddrs, neighbors...), "table main { }", "table main { } table red { }", 1)
	return strings.Replace(text, "b { driver afpacket;", "b { driver afpacket; table red;", 1)
}

// source is the address the engine means neighbor ip of table main to be
// sourced from, and the one its speaker has it with ("invalid IP" when it is
// not in the speaker).
func (r *haRig) source(ip string) (decided, has string) {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	a := netip.MustParseAddr(ip)
	in, _ := r.e.bgpMgrs["main"].AddedSource(a)
	return r.e.bgpSrcs[peerKey{Table: "main", Peer: a}].String(), in.String()
}

// turnOver ends the turn of every source that a session which is down is tried
// from.
func (r *haRig) turnOver() {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	was := r.e.bgpTurn
	r.e.bgpTurn = 1
	r.e.bgpTurnsOverLocked()
	r.e.bgpTurn = was
}

// wantSource checks the source the engine means neighbor ip of table main to
// have, and that its speaker has it with that one.
func (r *haRig) wantSource(t *testing.T, when, ip, want string) {
	t.Helper()
	if d, h := r.source(ip); d != want || h != want {
		t.Errorf("%s: the source of %s is %s and the speaker has it with %s, want %s", when, ip, d, h, want)
	}
}

func (r *haRig) confirmed(t *testing.T, text string) {
	t.Helper()
	if err := r.e.SetCandidate(text); err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.Commit(CommitOpts{ConfirmSeconds: 300}); err != nil {
		t.Fatal(err)
	}
}

func (r *haRig) expire(t *testing.T) {
	t.Helper()
	deadline, ok := r.e.PendingConfirm()
	if !ok {
		t.Fatal("no commit waits to be confirmed")
	}
	r.e.autoRollback(deadline)
}

// A commit that is not confirmed takes the source of a session away, and the
// rollback brings the session back on it: though the source it had meanwhile
// is still good, though the source is not the one a start would choose, and
// over a second commit that is not confirmed either. The decisions of the
// holds that follow leave it so. Only a session that came up meanwhile stays
// where it is.
func TestRollbackBringsTheSourceBack(t *testing.T) {
	// The session runs from .5 and stays there when .3, which a start would
	// choose, is added.
	both, without := haText("10.0.0.3/24 10.0.0.5/24", "", haA), haText("10.0.0.3/24", "", haA)
	start := func(t *testing.T) *haRig {
		r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
		r.peer(t, "10.0.0.2", "10.0.0.5", 65002) // takes no other address
		r.up(t, "10.0.0.2")
		r.applyClean(t, both)
		return r
	}
	link := func(r *haRig, st map[string]runner.OperLink) {
		r.e.mu.Lock()
		r.e.operLinksOf = bhView(st)
		r.e.operSyncLocked(r.e.active.Load().Effective)
		r.e.mu.Unlock()
		bhSettle(r.e)
	}
	sources := func(t *testing.T, r *haRig, when, decided, has string) {
		t.Helper()
		if d, h := r.source("10.0.0.2"); d != decided || h != has {
			t.Errorf("%s: the source is %s and the speaker has the neighbor with %s, want %s and %s", when, d, h, decided, has)
		}
	}
	const out = "invalid IP"
	for _, c := range []struct {
		name string
		next []string // the commits that are not confirmed
	}{
		{"two commits", []string{without, haText("10.0.0.3/24 10.0.0.4/24", "", haA)}},
		{"two commits that add up to nothing", []string{without, both}},
		{"the neighbor removed", []string{haText("10.0.0.3/24", "", "neighbor 10.0.0.9 { peer-as 65009; import all; export all; }")}},
		{"the speaker restarted", []string{strings.Replace(without, "router-id 10.0.0.1", "router-id 10.0.0.77", 1)}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := start(t)
			for _, text := range c.next {
				r.confirmed(t, text)
			}
			r.expire(t)
			sources(t, r, "rolled back", "10.0.0.5", "10.0.0.5")
			link(r, nil)
			sources(t, r, "decided again", "10.0.0.5", "10.0.0.5")
			r.listens(t, []string{"10.0.0.5"}, nil)
			r.up(t, "10.0.0.2")
		})
	}
	t.Run("held", func(t *testing.T) {
		r := start(t)
		link(r, map[string]runner.OperLink{"a": bhCarrier})
		sources(t, r, "held", "10.0.0.5", out)
		r.confirmed(t, without)
		sources(t, r, "not confirmed", "10.0.0.3", out)
		r.expire(t)
		sources(t, r, "rolled back, the link still lost", "10.0.0.3", out)
		link(r, nil)
		sources(t, r, "released", "10.0.0.5", "10.0.0.5")
		r.up(t, "10.0.0.2")
	})
	t.Run("owed", func(t *testing.T) {
		// The speaker refuses the neighbor from the first commit to after the
		// rollback.
		var refuse atomic.Bool
		g := acBoot(t, haText("10.0.0.5/24", "", haA))
		r := haStart(t, g, bgp.WithTestAddPeer(func(netip.Addr) error {
			if refuse.Load() {
				return errors.New("not now")
			}
			return nil
		}))
		r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
		r.up(t, "10.0.0.2")
		r.applyClean(t, both)
		refuse.Store(true)
		r.confirmed(t, without)
		r.expire(t)
		sources(t, r, "rolled back", "10.0.0.5", out)
		link(r, nil)
		sources(t, r, "decided again", "10.0.0.5", out)
		refuse.Store(false)
		link(r, nil)
		r.up(t, "10.0.0.2")
		sources(t, r, "added", "10.0.0.5", "10.0.0.5")
	})
	t.Run("a session came up meanwhile", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
		p := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
		r.up(t, "10.0.0.2")
		r.applyClean(t, both)
		p.Stop()
		r.confirmed(t, without)
		r.peer(t, "10.0.0.2", "10.0.0.3", 65002)
		r.up(t, "10.0.0.2")
		r.expire(t)
		sources(t, r, "rolled back", "10.0.0.3", "10.0.0.3")
		if n := r.neighbor("10.0.0.2"); n.SessionState != "ESTABLISHED" {
			t.Errorf("the rollback reset a session whose source it does not take: %+v", n)
		}
	})
	t.Run("the source is not there any more", func(t *testing.T) {
		r := start(t)
		r.confirmed(t, without)
		r.e.hostAddrTest = func(a netip.Addr) error {
			if a == netip.MustParseAddr("10.0.0.5") {
				return errors.New("no room")
			}
			return nil
		}
		r.expire(t)
		sources(t, r, "rolled back", "10.0.0.3", "10.0.0.3")
	})
	t.Run("confirmed", func(t *testing.T) {
		r := start(t)
		r.confirmed(t, without)
		r.e.Confirm()
		sources(t, r, "without the address", "10.0.0.3", "10.0.0.3")
		r.applyClean(t, both) // no session came up from .3
		sources(t, r, "the address is back", "10.0.0.5", "10.0.0.5")
		r.up(t, "10.0.0.2")
	})
}

// A session in main keeps .5 as its source though a start would choose .3.
// Then a neighbor in red is sourced from .5, on an interface of red: red's
// speaker gets the address, as at a start of the same configuration, and
// main's session moves to the source a start would give it.
func TestPlannedListenerGoesBeforeAKeptSource(t *testing.T) {
	const inRed = "neighbor 10.0.1.2 { table red; local-address 10.0.0.5; peer-as 65003; import all; export all; }"
	r := haStart(t, acBoot(t, haRed("10.0.0.5/24", "10.0.1.1/24", haA)))
	old := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.applyClean(t, haRed("10.0.0.3/24 10.0.0.5/24", "10.0.1.1/24", haA))
	if d, h := r.source("10.0.0.2"); d != "10.0.0.5" || h != d {
		t.Fatalf("the source moved from 10.0.0.5 to %s (%s) for an address that was added", d, h)
	}
	r.peer(t, "10.0.1.2", "10.0.0.5", 65003)
	if w := r.apply(t, haRed("10.0.0.3/24 10.0.0.5/24", "10.0.1.1/24 10.0.0.5/32", haA, inRed)); len(w) != 1 ||
		w[0] != "bgp: the session with neighbor 10.0.0.2 moves from source address 10.0.0.5 to 10.0.0.3, because table red needs 10.0.0.5; the neighbor must accept 10.0.0.3" {
		t.Errorf("the commit reported %q", w)
	}
	old.Stop()
	r.peer(t, "10.0.0.2", "10.0.0.3", 65002)
	r.up(t, "10.0.0.2")
	r.up(t, "10.0.1.2")
	r.listens(t, []string{"10.0.0.3", "10.0.0.5"}, nil)
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	for table, want := range map[string]string{"main": "[10.0.0.3/24]", "red": "[10.0.0.5/32]"} {
		if got := fmt.Sprint(r.e.bgpMgrs[table].Listens()); got != want {
			t.Errorf("table %s listens on %s, want %s", table, got, want)
		}
	}
}

// The address a session moves to is also another interface's, with a /32: of
// another table, or of the same. The neighbor's subnet is its own interface's,
// when that is renumbered and when the rollback of it brings the address back.
func TestAddressAlsoOnAnotherInterface(t *testing.T) {
	for _, table := range []string{"red", "main"} {
		text := func(b string) string {
			return strings.Replace(strings.Replace(haText("10.0.0.1/32", b, haA), "table main { }", "table main { } table red { }", 1),
				"a { driver afpacket;", "a { driver afpacket; table "+table+";", 1)
		}
		on := func(t *testing.T, r *haRig, when, want string) {
			t.Helper()
			if d, h := r.source("10.0.0.2"); d != want || h != want {
				t.Errorf("%s: the source is %s and the speaker has the neighbor with %s, want %s", when, d, h, want)
			}
		}
		t.Run("renumbered/"+table, func(t *testing.T) {
			r := haStart(t, acBoot(t, text("10.0.0.5/24")))
			r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
			r.up(t, "10.0.0.2")
			r.wait(t, "the neighbor's route", func() bool { return r.inRIB("203.0.113.0/24") })
			r.applyClean(t, text("10.0.0.1/24"))
			on(t, r, "renumbered", "10.0.0.1")
			r.wait(t, "the route withdrawn", func() bool { return !r.inRIB("203.0.113.0/24") })
			r.listens(t, []string{"10.0.0.1"}, []string{"10.0.0.5"})
		})
		t.Run("rolled back/"+table, func(t *testing.T) {
			r := haStart(t, acBoot(t, text("10.0.0.1/24")))
			r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
			r.up(t, "10.0.0.2")
			r.confirmed(t, text("10.0.0.5/24"))
			on(t, r, "not confirmed", "10.0.0.5")
			r.expire(t)
			on(t, r, "rolled back", "10.0.0.1")
		})
	}
	t.Run("another neighbor's local-address", func(t *testing.T) {
		text := func(b string) string {
			return haText("10.0.0.5/32", b, haA, "neighbor 192.0.2.9 { local-address 10.0.0.5; peer-as 65009; import all; export all; }")
		}
		r := haStart(t, acBoot(t, text("10.0.0.5/24")))
		r.applyClean(t, text("10.0.0.1/24")) // main still listens on .5, for the other one
		r.wantSource(t, "renumbered", "10.0.0.2", "10.0.0.1")
	})
}

// A listener planned in the session's own table takes nothing from it: the
// session keeps its source when another neighbor of main is given it too.
func TestKeptSourceSharedInItsTable(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.took()
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA, "neighbor 10.0.0.9 { peer-as 65009; local-address 10.0.0.5; import all; export all; }"))
	if got := r.took(); !slices.Equal(got, []string{"add 10.0.0.9"}) || r.neighbor("10.0.0.2").SessionState != "ESTABLISHED" {
		t.Errorf("the speaker's neighbors changed by %q, and the session: %+v", got, r.neighbor("10.0.0.2"))
	}
}

// The addresses the stack is given are the ones the RIB has as the router's
// own: none of an interface in a bridge domain, and no IPv6 link-local one.
func TestHostAddressesAreTheRIBs(t *testing.T) {
	pfx := func(s ...string) (out []netip.Prefix) {
		for _, a := range s {
			out = append(out, netip.MustParsePrefix(a))
		}
		return out
	}
	eff := &config.Config{Interfaces: map[string]*config.Interface{
		"a": {Addrs: pfx("10.0.0.1/24", "fe80::1/64", "2001:db8::1/64"),
			VLANs: map[wire.VLAN]*config.Subinterface{7: {Addrs: pfx("10.0.7.1/24")}, 8: {Addrs: pfx("10.0.8.1/24"), Bridge: "lan"}}},
		"b": {Addrs: pfx("10.0.1.1/24"), Bridge: "lan"},
		"c": {Addrs: pfx("169.254.0.1/30", "10.0.0.1/32")},
	}}
	var got, want []string
	(&Engine{}).eachHostAddress(eff, func(a netip.Addr) { got = append(got, a.String()) })
	for _, m := range mirrorsOf(eff) {
		if m.Source == rib.SourceLocal {
			want = append(want, m.Prefix.Addr().String())
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if len(want) != 5 || !slices.Equal(got, want) {
		t.Errorf("the stack is given %q, and the RIB has %q", got, want)
	}
}

// A speaker that cannot start is tried again by every commit, leaves nothing
// running each time, and starts when it can. Until then its neighbors are
// shown with the reason, and a clear says it.
func TestSpeakerThatCannotStart(t *testing.T) {
	const inRed = "neighbor 10.0.1.2 { table red; peer-as 65003; import all; export all; }"
	serving := func() int {
		buf := make([]byte, 1<<22)
		return strings.Count(string(buf[:runtime.Stack(buf, true)]), "server.(*BgpServer).Serve(")
	}
	t.Run("a listener", func(t *testing.T) {
		r := haStart(t, acBoot(t, haRed("10.0.0.1/24", "10.0.1.1/24 10.0.1.3/24", haA)))
		ln, err := r.e.host.ListenTCP(netip.MustParseAddrPort("10.0.1.3:179"))
		if err != nil {
			t.Fatal(err)
		}
		// Two listeners: the first opens, and must not stay open.
		text := haRed("10.0.0.1/24", "10.0.1.1/24 10.0.1.3/24", haA, inRed,
			"neighbor 10.0.1.9 { table red; local-address 10.0.1.3; peer-as 65009; import all; export all; }")
		before := serving()
		for range 6 {
			if w := r.apply(t, text); len(w) != 1 || !strings.Contains(w[0], "bgp table red: the speaker did not start") {
				t.Fatalf("the commit reported %q", w)
			}
		}
		if now := serving(); now != before {
			t.Errorf("%d speakers are left of six that did not start", now-before)
		}
		if n := r.neighbor("10.0.1.2"); n.SessionState != "IDLE" || n.Table != "red" || n.Held != "" || !strings.Contains(n.NotStarted, "10.0.1.3:179") {
			t.Errorf("its neighbor: %+v", n)
		}
		if note, err := r.e.ClearBGPPeer("10.0.1.2", false); err == nil || !strings.Contains(err.Error(), "10.0.1.3:179") {
			t.Errorf("a clear of it: %q, %v", note, err)
		}
		ln.Close()
		r.peer(t, "10.0.1.2", "10.0.1.1", 65003)
		r.applyClean(t, text)
		r.up(t, "10.0.1.2")
		if now := serving(); now != before+2 { // red's, and the neighbor's own
			t.Errorf("%d speakers more, want 2", now-before)
		}
	})
	t.Run("no source", func(t *testing.T) {
		// The only speaker, and its only address: BGP is configured all the same.
		r := haStart(t, acBoot(t, haText("10.0.0.1/24", "", "")))
		r.e.hostAddrTest = func(netip.Addr) error { return errors.New("no room") }
		text := haText("10.0.1.1/24", "", "neighbor 10.0.1.2 { peer-as 65003; import all; export all; }")
		r.apply(t, text)
		if !r.e.BGPEnabled() {
			t.Error("BGP is configured and reads as if it were not")
		}
		const why = "the host stack refused source address 10.0.1.1: no room"
		n := r.neighbor("10.0.1.2")
		if !strings.HasPrefix(n.Held, why) || n.SessionState != "IDLE" || n.PeerAS != 65003 || n.HeldSince.IsZero() {
			t.Errorf("the neighbor: %+v", n)
		}
		if s := r.e.BGPSessions(); len(s) != 1 || s[0].State != "IDLE" || !s[0].Down.Equal(n.HeldSince) {
			t.Errorf("the sessions: %+v", s)
		}
		if note, err := r.e.ClearBGPPeer("10.0.1.2", false); err != nil || !strings.Contains(note, why) {
			t.Errorf("a clear of it: %q, %v", note, err)
		}
		if note, err := r.e.ClearBGPPeer("10.0.1.2", true); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("a soft clear of it: %q, %v", note, err)
		}
		if _, err := r.e.BGPPeerRoutes("10.0.1.2", false); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("its routes: %v", err)
		}
		r.e.hostAddrTest = nil
		r.peer(t, "10.0.1.2", "10.0.1.1", 65003)
		r.applyClean(t, text)
		r.up(t, "10.0.1.2")
	})
}

// The stack refuses an address, or the speaker cannot open its listener: the
// commit stands and names the address, and committing again, with nothing
// changed, tries again and says so only while it fails.
func TestLiveAddressFailureIsTriedAgain(t *testing.T) {
	both := haText("10.0.0.1/24", "10.0.1.1/24", haA, haB)
	t.Run("address", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("10.0.0.1/24", "", haA)))
		r.e.hostAddrTest = func(a netip.Addr) error {
			if a == netip.MustParseAddr("10.0.1.1") {
				return errors.New("no room")
			}
			return nil
		}
		for range 2 {
			if w := r.apply(t, both); len(w) != 1 || !strings.Contains(w[0], "address 10.0.1.1") || !strings.Contains(w[0], "no room") {
				t.Fatalf("the commit reported %q", w)
			}
			if n := r.neighbor("10.0.1.2"); n.Held != "the host stack refused source address 10.0.1.1: no room; the next commit tries again" {
				t.Fatalf("the neighbor without its source: %+v", n)
			}
			if got := r.e.BGPListens(); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.1")}) {
				t.Fatalf("the speaker listens on %v, one of which the router does not have", got)
			}
		}
		r.e.hostAddrTest = nil
		r.peer(t, "10.0.1.2", "10.0.1.1", 65003)
		r.applyClean(t, both)
		r.up(t, "10.0.1.2")
		r.listens(t, []string{"10.0.0.1", "10.0.1.1"}, nil)
		// And a removal that fails.
		r.e.hostAddrTest = func(netip.Addr) error { return errors.New("busy") }
		one := haText("10.0.0.1/24", "", haA)
		if w := r.apply(t, one); len(w) != 1 || !strings.Contains(w[0], "address 10.0.1.1") {
			t.Fatalf("the commit reported %q", w)
		}
		var asked []string
		r.e.hostAddrTest = func(a netip.Addr) error { asked = append(asked, a.String()); return nil }
		r.applyClean(t, one)
		r.applyClean(t, one)
		if !slices.Equal(asked, []string{"10.0.1.1"}) {
			t.Fatalf("the stack was asked about %q, want 10.0.1.1 once more", asked)
		}
	})
	t.Run("listener", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("10.0.0.1/24", "", haA)))
		// The port is taken on the address the commit adds.
		if err := r.e.host.AddAddress(netip.MustParsePrefix("10.0.1.1/24")); err != nil {
			t.Fatal(err)
		}
		ln, err := r.e.host.ListenTCP(netip.MustParseAddrPort("10.0.1.1:179"))
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if w := r.apply(t, both); len(w) != 1 || !strings.Contains(w[0], "listen 10.0.1.1") {
				t.Fatalf("the commit reported %q", w)
			}
		}
		ln.Close()
		r.applyClean(t, both)
		r.listens(t, []string{"10.0.0.1", "10.0.1.1"}, nil)
	})
}

// A leased address is on the stack while the lease lasts: bound, renewed as
// it was, replaced and ended, and also when it changes hidden behind a
// commit that fails.
func TestLeasedAddressOnTheStack(t *testing.T) {
	r := haStart(t, acBoot(t, strings.Replace(haText("10.0.0.1/24", "", haA), "b { driver afpacket;", "b { driver afpacket; dhcp;", 1)))
	b := config.LogicalIf{Device: "b"}
	var asked []string
	r.e.hostAddrTest = func(a netip.Addr) error { asked = append(asked, a.String()); return nil }
	lease := func(addr string) {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		r.e.dhcpLeases = dhLeases(map[config.LogicalIf]netip.Prefix{b: netip.MustParsePrefix(addr)})
	}
	check := func(when string, want ...string) {
		t.Helper()
		if !slices.Equal(asked, want) {
			t.Errorf("%s: the stack was asked about %q, want %q", when, asked, want)
		}
		asked = nil
	}
	reaches := func(at string, want bool) {
		t.Helper()
		ln, err := r.e.host.ListenTCP(netip.AddrPortFrom(netip.MustParseAddr(at), 7))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		c, err := r.e.host.DialContextTCPFrom(ctx, netip.MustParseAddrPort("10.0.0.9:0"), netip.AddrPortFrom(netip.MustParseAddr(at), 7))
		if err == nil {
			c.Close()
		}
		if (err == nil) != want {
			t.Errorf("a connection to %s: %v, want one: %v", at, err, want)
		}
	}
	follow := func() {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		if p := r.e.hostAddrsFollowLocked(r.e.active.Load().Effective); len(p) > 0 {
			t.Errorf("reported %q", p)
		}
	}
	r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
	r.up(t, "10.0.0.2")
	r.took()
	lease("10.7.0.10/24")
	follow()
	check("bound", "10.7.0.10")
	reaches("10.7.0.10", true)
	lease("10.7.0.10/24")
	follow()
	check("renewed")
	lease("10.7.0.11/24")
	follow()
	check("replaced", "10.7.0.11", "10.7.0.10")
	reaches("10.7.0.10", false)
	// The runner of this test has no lease: a reader of its leases finds that
	// this one ended. Its bell is one reader; a commit that fails is another,
	// and no bell is owed for what that one read.
	r.e.dhcpSync()
	check("ended", "10.7.0.11")
	lease("10.7.0.12/24")
	follow()
	check("bound again", "10.7.0.12")
	reaches("10.7.0.12", true)
	if err := r.commit(acBadGeo + strings.Replace(haText("10.0.0.1/24", "", haA), "b { driver afpacket;", "b { driver afpacket; dhcp;", 1)); err == nil {
		t.Fatal("the commit that cannot apply was taken")
	}
	check("ended, and a commit that failed", "10.7.0.12")
	reaches("10.7.0.12", false)
	if got := r.took(); len(got) != 0 {
		t.Errorf("the leases changed the speaker's neighbors: %q", got)
	}
}

// BGP over a tailnet, sourced from the address the tailnet assigns, which the
// configuration cannot name in advance as an interface's. It is learned
// before the speaker starts or after; replaced, the neighbor is out until
// the address it is configured with is back; and a speaker that could not
// start for want of it starts by itself.
func TestTailnetAddressSourcesASession(t *testing.T) {
	const peer = "100.100.1.9"
	text := func(neighbors ...string) string {
		conf := tsConf([]string{tsIface("ts0", "", "")}, tsDefault)
		return strings.TrimSuffix(conf, "}") + " bgp { local-as 65001; router-id 10.0.0.1; filter all { permit 0.0.0.0/0 orlonger; }\n" + strings.Join(neighbors, "\n") + " }\n}"
	}
	over := "neighbor " + peer + " { peer-as 65002; local-address 100.100.1.1; import all; export all; }"
	other := "neighbor 203.0.113.1 { peer-as 65003; }"
	for _, c := range []struct {
		name  string
		text  string
		first bool // the address is learned before BGP starts
	}{
		{"learned first", text(over), true},
		{"learned after, the speaker's only address", text(over), false},
		{"learned after, beside another neighbor", text(over, other), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := tsBoot(t, c.text)
			n := tsFake(t, g, "ts0")
			if c.first {
				taGive(g, n, false, taAddr4, taAddr6)
			}
			r := haStart(t, g)
			r.peer(t, peer, "100.100.1.1", 65002)
			if !c.first {
				if n := r.neighbor(peer); n.Held != "source address 100.100.1.1 is not available" && n.Address != "" {
					t.Fatalf("before the address is assigned: %+v", n)
				}
				if strings.Contains(c.text, other) && r.neighbor("203.0.113.1").Address == "" {
					t.Fatal("the other neighbor waits for the tailnet's address")
				}
				taGive(g, n, false, taAddr4, taAddr6)
			}
			r.up(t, peer)
			r.took()

			taGive(g, n, false, "100.100.1.7/32")
			if n := r.neighbor(peer); n.Held != "source address 100.100.1.1 is not available" || n.SessionState != "IDLE" {
				t.Fatalf("with the address taken back: %+v", n)
			}
			r.listens(t, nil, []string{"100.100.1.1"})
			taGive(g, n, false, taAddr4)
			r.up(t, peer)
			if got, want := r.took(), []string{"delete " + peer, "add " + peer}; !slices.Equal(got, want) {
				t.Errorf("the speaker's neighbors changed by %q, want %q", got, want)
			}
		})
	}
}

// A status without the node's addresses takes them back only when it is one
// that knows: the node is up, or waits for a login.
func TestTailnetAddressTakenBack(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
	n := tsFake(t, g, "ts0")
	n.ifID, _ = g.r.IfID(config.LogicalIf{Device: "ts0"})
	g.e.mu.Lock()
	err := testHostStackLocked(g.e)
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	has := func(want bool) func() bool {
		return func() bool {
			g.e.mu.Lock()
			on := g.e.hostHasLocked(netip.MustParseAddr("100.100.1.1"))
			g.e.mu.Unlock()
			return on == want && (len(taAt(g, taAddr4)) == 1) == want
		}
	}
	status := func(state string, self *ipnstate.PeerStatus) {
		g.e.tsApplyStatus(n, &ipnstate.Status{BackendState: state, Self: self}, nil)
	}
	r := &haRig{acRig: g}
	with, without := &ipnstate.PeerStatus{TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.100.1.1")}}, &ipnstate.PeerStatus{}
	for _, lost := range []string{"Running", "NeedsLogin"} {
		status("Running", with)
		r.wait(t, "the address assigned", has(true))
		gen := n.addrGen.Load()
		status("Running", nil)
		status("Starting", without)
		status("NoState", without)
		status("Running", with)
		if n.addrGen.Load() != gen {
			t.Fatal("a status that does not know the addresses changed them")
		}
		status(lost, without)
		r.wait(t, "the address taken back in "+lost, has(false))
	}
}

// A node started in the place of another has no address when the first status
// that knows says so: the address of the one before is not the router's.
func TestTailnetAddressOfAReplacedNode(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
	taGive(g, tsFake(t, g, "ts0"), false, taAddr4)
	r := haStart(t, g)
	has := func() bool {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		return r.e.hostHasLocked(netip.MustParseAddr("100.100.1.1"))
	}
	if !has() {
		t.Fatal("the address assigned is not on the stack")
	}
	tsDrop(g, "ts0")
	n := tsFake(t, g, "ts0")
	n.ifID, _ = g.r.IfID(config.LogicalIf{Device: "ts0"})
	g.e.tsApplyStatus(n, &ipnstate.Status{BackendState: "Starting", Self: &ipnstate.PeerStatus{}}, nil)
	if n.addrGen.Load() != 0 {
		t.Error("a status that does not know the addresses changed them")
	}
	g.e.tsApplyStatus(n, &ipnstate.Status{BackendState: "NeedsLogin", Self: &ipnstate.PeerStatus{}}, nil)
	r.wait(t, "the address of the node before taken back", func() bool { return !has() })
}

// The session runs from .5, with .1 on the interface too, and its peer accepts
// .5 only. The commit that removes .5 leaves the session down, tried from .1.
// With .5 there again, however the interface lists it, the session is back.
func TestSourceComesBackWithItsAddress(t *testing.T) {
	for _, back := range []string{"10.0.0.5/24 10.0.0.1/24", "10.0.0.1/24 10.0.0.5/24"} {
		t.Run(back, func(t *testing.T) {
			r := haStart(t, acBoot(t, haText("10.0.0.5/24 10.0.0.1/24", "", haA)))
			r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
			r.up(t, "10.0.0.2")
			r.applyClean(t, haText("10.0.0.1/24", "", haA))
			if d, h := r.source("10.0.0.2"); d != "10.0.0.1" || h != d {
				t.Fatalf("without the address: the source is %s, and %s in the speaker", d, h)
			}
			r.applyClean(t, haText(back, "", haA))
			if d, h := r.source("10.0.0.2"); d != "10.0.0.5" || h != d {
				t.Fatalf("with it: the source is %s, and %s in the speaker", d, h)
			}
			r.up(t, "10.0.0.2")
		})
	}
}

// A session runs from .5, and .3, which a restart would choose, is added. It
// keeps .5: the commit says so once, and `show bgp neighbor` as long as it is
// so. It keeps it through a commit while its peer is away, and through two
// clears in a row of the session. When the peer moves to .3, the session finds
// it there: the two sources take turns while it is down.
func TestKeptSource(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	shown := func(when, source, planned string) {
		t.Helper()
		str := func(a netip.Addr) string {
			if !a.IsValid() {
				return ""
			}
			return a.String()
		}
		n := r.neighbor("10.0.0.2")
		if d, h := r.source("10.0.0.2"); str(n.Source) != source || str(n.PlannedSource) != planned || d != source || h != source {
			t.Fatalf("%s: shown with %v (a restart: %v), decided %s, in the speaker with %s; want %s (%q)", when, n.Source, n.PlannedSource, d, h, source, planned)
		}
	}
	clear := func() string {
		t.Helper()
		note, err := r.e.ClearBGPPeer("10.0.0.2", false)
		if err != nil {
			t.Fatal(err)
		}
		return note
	}
	down := func() bool { return r.neighbor("10.0.0.2").SessionState != "ESTABLISHED" }
	old := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	shown("at the start", "10.0.0.5", "")
	two := haText("10.0.0.3/24 10.0.0.5/24", "", haA)
	r.applyClean(t, two)
	r.applyClean(t, two+"\n# again")
	r.applyClean(t, strings.Replace(two, "table main { }", "table main { route 198.51.100.0/24 { discard; } }", 1))
	if want := "bgp: neighbor 10.0.0.2 keeps source address 10.0.0.5 (a restart would use 10.0.0.3); local-address on a neighbor pins one, and setting it resets the session"; !slices.Equal(r.kept, []string{want}) {
		t.Errorf("the commits said %q", r.kept)
	}
	shown("beside a new address", "10.0.0.5", "10.0.0.3")

	clear()
	r.wait(t, "the session reset", down)
	clear()
	shown("cleared twice", "10.0.0.5", "10.0.0.3")
	r.up(t, "10.0.0.2")

	old.Stop()
	r.wait(t, "the peer gone", down)
	r.applyClean(t, two)
	shown("the peer away", "10.0.0.5", "10.0.0.3")

	if n := r.neighbor("10.0.0.2"); n.NextSource.String() != "10.0.0.3" {
		t.Errorf("down, and shown with %v as the source to try next", n.NextSource)
	}

	// The peer accepts .3 now.
	r.peer(t, "10.0.0.2", "10.0.0.3", 65002)
	r.listens(t, []string{"10.0.0.3", "10.0.0.5"}, nil)
	clear() // about the session, not its source
	shown("cleared while down", "10.0.0.5", "10.0.0.3")
	r.turnOver()
	shown("the turn of the other one", "10.0.0.3", "")
	r.up(t, "10.0.0.2")
	r.turnOver()
	shown("up, and no turns any more", "10.0.0.3", "")
	if n := r.neighbor("10.0.0.2"); n.SessionState != "ESTABLISHED" || n.NextSource.IsValid() {
		t.Errorf("up from the address a restart would choose: %+v", n)
	}
	r.applyClean(t, strings.Replace(two, "table main { }", "table main { route 198.51.101.0/24 { discard; } }", 1)) // the next commit takes the other listener
	r.listens(t, []string{"10.0.0.3"}, []string{"10.0.0.5"})
}

// The turns come by themselves, and a session that is down for a while is back
// from its own source, whichever turn it is when its peer returns.
func TestSourcesTakeTurns(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	r.e.mu.Lock()
	r.e.bgpTurn = 4 * time.Second
	r.e.mu.Unlock()
	old := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA))
	r.took()
	old.Stop()
	from := func(want string) func() bool {
		return func() bool { d, h := r.source("10.0.0.2"); return d == want && h == want }
	}
	r.wait(t, "the turn of .3", from("10.0.0.3"))
	r.wait(t, "the turn of .5", from("10.0.0.5"))
	r.wait(t, "the turn of .3 again", from("10.0.0.3"))
	back := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.wantSource(t, "back", "10.0.0.2", "10.0.0.5")
	looks := func() bool {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		return r.e.bgpTurnTimer != nil
	}
	r.wait(t, "nobody looking for turns, with the session up", func() bool { return !looks() })
	back.Stop()
	r.wait(t, "the turn of .3 after another loss", from("10.0.0.3"))
	if !looks() {
		t.Error("nobody looks after the session, which is down and has another source to try")
	}
	r.e.Close()
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	if r.e.bgpTurnTimer != nil {
		t.Error("the engine is closed, and still looks for turns that are over")
	}
}

// The address a restart would choose is one the host stack refused: the
// session, which is down, is not moved to it, where it would be held.
func TestNoTurnForAnAddressThatCannotBeUsed(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	p := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.e.hostAddrTest = func(netip.Addr) error { return errors.New("no room") }
	if w := r.apply(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA)); len(w) != 1 {
		t.Errorf("the commit reported %q", w)
	}
	p.Stop()
	r.wait(t, "the session lost", func() bool { return r.neighbor("10.0.0.2").SessionState != "ESTABLISHED" })
	r.turnOver()
	r.wantSource(t, "after a turn", "10.0.0.2", "10.0.0.5")
	if n := r.neighbor("10.0.0.2"); n.NextSource.IsValid() || n.Held != "" {
		t.Errorf("with one source that can be used: %+v", n)
	}
}

// A turn begins when the session ends, and not when the neighbor was added: one
// that was up for long and is lost is tried again from its own source first.
func TestTurnCountsFromTheLoss(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	p := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.e.mu.Lock()
	m := r.e.bgpMgrs["main"]
	r.e.mu.Unlock()
	was, tried := time.Now(), func() time.Duration { return m.Trying()[netip.MustParseAddr("10.0.0.2")] }
	if d := tried(); d != 0 {
		t.Errorf("up, and tried for %v", d)
	}
	p.Stop()
	r.wait(t, "the turn that begins with the loss", func() bool { d := tried(); return d > 0 && d < time.Since(was) })

	// It has another source to try, and gets it when it has been down for a
	// turn: not when somebody looks before that.
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA))
	look := func(turn time.Duration) {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		r.e.bgpTurn = turn
		if !r.e.bgpTurnsOverLocked() {
			t.Error("nothing more to look for, with the neighbor down and another source to try")
		}
	}
	look(time.Hour)
	r.wantSource(t, "before its turn", "10.0.0.2", "10.0.0.5")
	look(tried())
	r.wantSource(t, "after it", "10.0.0.2", "10.0.0.3")
	if d := tried(); d >= time.Since(was) {
		t.Errorf("just moved to another source, and tried from it for %v", d)
	}
}

// A clear, in whatever state it finds the neighbor, does not begin its turn
// again: cleared more often than a turn is long, it is still tried from the
// other source.
func TestClearDoesNotBeginTheTurnAgain(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	p := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA))
	p.Stop()
	r.wait(t, "the loss", func() bool { return r.neighbor("10.0.0.2").SessionState != "ESTABLISHED" })
	r.e.mu.Lock()
	r.e.bgpTurn = 3 * time.Second
	r.e.bgpTurnTimer.Stop() // it waits for a turn of an hour
	r.e.bgpTurnTimer = nil
	r.e.bgpTurnArmLocked()
	r.e.mu.Unlock()
	var last time.Time
	clears, begin := 0, time.Now()
	r.wait(t, "the other source, cleared all the time", func() bool {
		if d, _ := r.source("10.0.0.2"); d == "10.0.0.3" {
			return true
		}
		if time.Since(last) > 200*time.Millisecond {
			if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil {
				t.Fatal(err)
			}
			clears, last = clears+1, time.Now()
		}
		return false
	})
	if clears < 3 {
		t.Errorf("moved after %v and %d clears: too soon to say anything", time.Since(begin), clears)
	}
}

// The neighbors that share a turn's timer are looked at after a sixth to a half
// of a turn, not always the same: two routers that try each other's sources in
// step would never meet.
func TestTurnsAreNotAllAsLong(t *testing.T) {
	const turn = time.Minute
	least, most := turn, time.Duration(0)
	for range 1000 {
		d := bgpTurnLook(turn)
		least, most = min(least, d), max(most, d)
	}
	if least < turn/6 || most > turn/2 || most-least < turn/4 {
		t.Errorf("looked at after %v to %v, want from %v to %v", least, most, turn/6, turn/2)
	}
}

// A timer that was replaced while it waited for the engine does nothing: the one
// in its place is left as it is.
func TestTurnTimerThatWasReplaced(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA))
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	old := r.e.bgpTurnTimer
	if old == nil {
		t.Fatal("a neighbor that is down has another source to try, and nobody looks")
	}
	old.Stop()
	r.e.bgpTurnTimer = nil
	r.e.bgpTurnArmLocked()
	now := r.e.bgpTurnTimer
	r.e.bgpTurn = 1 // its turn is over, for one that looks
	r.e.bgpTurnFiredLocked(old)
	if r.e.bgpTurnTimer != now {
		t.Error("the timer that was replaced took the place of the new one")
	}
	if src := r.e.bgpSrcs[peerKey{Table: "main", Peer: netip.MustParseAddr("10.0.0.2")}]; src.String() != "10.0.0.5" {
		t.Errorf("the timer that was replaced moved the neighbor to %v", src)
	}
	r.e.bgpTurn = time.Hour
}

// A session ran from .5, which a commit took away, and is tried from .1 in
// vain. A commit that is not confirmed and rolled back meanwhile, and a clear,
// say nothing about which source worked: when .5 is back, so is the session.
func TestOnlyASessionSaysWhichSourceWorked(t *testing.T) {
	both, without := haText("10.0.0.5/24 10.0.0.1/24", "", haA), haText("10.0.0.1/24", "", haA)
	r := haStart(t, acBoot(t, both))
	r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	r.applyClean(t, without)
	r.confirmed(t, haText("10.0.0.1/24", "10.0.1.1/24", haA))
	r.expire(t)
	if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil {
		t.Fatal(err)
	}
	r.turnOver() // one source only: nobody's turn
	r.wantSource(t, "without the address", "10.0.0.2", "10.0.0.1")
	r.applyClean(t, both)
	r.wantSource(t, "with it", "10.0.0.2", "10.0.0.5")
	r.up(t, "10.0.0.2")
}

// A source from which no session ever came up is not one to come back to,
// after a rollback and a clear as well: when its turn is over the neighbor has
// the one a start would choose, and keeps it.
func TestSourceThatNeverWorkedIsNotRemembered(t *testing.T) {
	two := haText("10.0.0.3/24 10.0.0.5/24", "", haA)
	for _, how := range []string{"confirm", "clear"} {
		t.Run(how, func(t *testing.T) {
			r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
			r.applyClean(t, two)
			if how == "confirm" {
				r.confirmed(t, haText("10.0.0.3/24 10.0.0.5/24", "10.0.1.1/24", haA))
				r.expire(t)
			} else if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil {
				t.Fatal(err)
			}
			r.applyClean(t, haText("10.0.0.1/24 10.0.0.3/24 10.0.0.5/24", "", haA))
			r.wantSource(t, "being tried", "10.0.0.2", "10.0.0.5")
			for range 3 {
				r.turnOver()
				r.wantSource(t, "tried in vain", "10.0.0.2", "10.0.0.1")
			}
		})
	}
}

// Two neighbors keep a source each that a start would not choose. A clear of
// the first, up, connecting or after a long time, is not the second's.
func TestClearIsAboutOneNeighbor(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "10.0.1.5/24", haA, haB)))
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "10.0.1.3/24 10.0.1.5/24", haA, haB))
	clear := func(when string, want ...string) {
		t.Helper()
		r.took()
		if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil {
			t.Fatal(err)
		}
		if got := r.took(); !slices.Equal(got, want) {
			t.Errorf("%s: the clear changed %q, want %q", when, got, want)
		}
		r.wantSource(t, when, "10.0.0.2", "10.0.0.5")
		r.wantSource(t, when, "10.0.1.2", "10.0.1.5")
	}
	clear("connecting", "delete 10.0.0.2", "add 10.0.0.2")
	r.e.mu.Lock()
	r.e.bgpTurn = 1 // both have been tried for a turn, and nobody has looked
	r.e.mu.Unlock()
	clear("after a turn", "delete 10.0.0.2", "add 10.0.0.2")
	r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	clear("up")
}

// A neighbor that has had no session keeps its source for a turn, through
// commits and changes of the links, and then gets the one a restart would.
func TestSourceOfASessionThatNeverCameUp(t *testing.T) {
	r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
	r.peer(t, "10.0.0.2", "10.0.0.3", 65002)
	r.took()
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA))
	r.e.mu.Lock()
	r.e.operLinksOf = bhView(nil)
	r.e.operSyncLocked(r.e.active.Load().Effective)
	r.e.mu.Unlock()
	bhSettle(r.e)
	r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24 10.0.0.7/24", "", haA))
	r.wantSource(t, "about to come up, maybe", "10.0.0.2", "10.0.0.5")
	if got := r.took(); len(got) != 0 {
		t.Errorf("the speaker's neighbors changed by %q", got)
	}
	r.turnOver()
	r.wantSource(t, "tried in vain", "10.0.0.2", "10.0.0.3")
	r.up(t, "10.0.0.2")
}

// Sessions of two tables have run from one address, and none is planned with
// it any more: it stays with the session that has it, and the other table's is
// not tried from it, which would take a listener both cannot have. When the
// first gives it up, the other has it back.
func TestAddressBothTablesHaveRunFrom(t *testing.T) {
	const inRed = "neighbor 10.0.0.9 { table red; peer-as 65009; import all; export all; }"
	r := haStart(t, acBoot(t, haRed("10.0.0.1/24", "10.0.0.5/24", haA, inRed)))
	other := r.peer(t, "10.0.0.9", "10.0.0.5", 65009)
	r.up(t, "10.0.0.9")
	r.apply(t, haRed("10.0.0.5/24", "10.0.0.7/24 10.0.0.5/24", haA, inRed)) // main is planned with it: red's session moves
	other.Stop()
	main := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
	r.up(t, "10.0.0.2")
	red := func(when, source, next string) {
		t.Helper()
		if n := r.neighbor("10.0.0.9"); n.Source.String() != source || n.NextSource.String() != next || n.NotStarted != "" {
			t.Errorf("%s: %+v, want the source %s and %s next", when, n, source, next)
		}
	}
	r.applyClean(t, haRed("10.0.0.3/24 10.0.0.5/24", "10.0.0.7/24 10.0.0.5/24", haA, inRed)) // main keeps it
	r.wantSource(t, "main's session", "10.0.0.2", "10.0.0.5")
	red("main has it", "10.0.0.7", "invalid IP")
	r.turnOver()
	red("after a turn", "10.0.0.7", "invalid IP")
	main.Stop()
	r.applyClean(t, haRed("10.0.0.3/24", "10.0.0.7/24 10.0.0.5/24", haA, inRed))
	red("main gave it up", "10.0.0.5", "10.0.0.7")
	r.listens(t, []string{"10.0.0.3", "10.0.0.5", "10.0.0.7"}, nil)
}

// Two tables whose neighbors are sourced from one address, which one of them
// can listen on. Started together, main has it, the same after every start. A
// commit that adds the second leaves it with the speaker that runs, whichever
// that is: the other table's neighbors say who has it, and get it when that
// table gives it up.
func TestOneAddressInTwoTables(t *testing.T) {
	const inBlue = "neighbor 10.0.1.2 { table blue; local-address 10.0.0.1; peer-as 65003; import all; export all; }"
	text := strings.NewReplacer("table red", "table blue").Replace(haRed("10.0.0.1/24", "10.0.0.1/32 10.0.1.1/24", haA, inBlue))
	alone := map[string]string{ // each table without the other's neighbor
		"main": strings.Replace(text, inBlue, "", 1),
		"blue": strings.Replace(text, haA, "", 1),
	}
	peer := map[string]string{"main": "10.0.0.2", "blue": "10.0.1.2"}
	check := func(t *testing.T, r *haRig, has, not string) {
		t.Helper()
		if n := r.neighbor(peer[has]); n.Held != "" || n.NotStarted != "" || n.Address == "" {
			t.Errorf("the neighbor of table %s, which has the address: %+v", has, n)
		}
		who := "the BGP speaker of table " + has + " has 10.0.0.1"
		if n := r.neighbor(peer[not]); !strings.Contains(n.Held, who) {
			t.Errorf("the neighbor of table %s: %+v", not, n)
		}
	}
	for range 5 {
		check(t, haStart(t, acBoot(t, text)), "main", "blue")
	}
	for has, not := range map[string]string{"main": "blue", "blue": "main"} {
		t.Run(has+" first", func(t *testing.T) {
			r := haStart(t, acBoot(t, alone[has]))
			r.took()
			if w := r.apply(t, text); len(w) != 1 || !strings.Contains(w[0], "the BGP speaker of table "+has+" has 10.0.0.1") {
				t.Errorf("the commit reported %q", w)
			}
			check(t, r, has, not)
			if took := r.took(); len(took) != 0 {
				t.Errorf("taken out of a speaker: %v", took)
			}
			r.applyClean(t, alone[not])
			if n := r.neighbor(peer[not]); n.Held != "" || n.NotStarted != "" || n.Address == "" {
				t.Errorf("after table %s gave it up: %+v", has, n)
			}
		})
	}
}

// Two tables want one address and one of them has it, with a session. A commit
// that is not confirmed takes the address from that table's interface, so the
// other's neighbor gets it. The rollback gives it back to the table that had it:
// also over a second commit that is not confirmed, and whichever of the tables
// comes first when they start together.
func TestRollbackGivesTheAddressBackToItsTable(t *testing.T) {
	const inRed = "neighbor 10.0.0.9 { table red; peer-as 65009; import all; export all; }"
	both := haRed("10.0.0.1/24", "10.0.0.1/24", haA, inRed)
	without := map[string]string{
		"main": haRed("10.0.0.3/24", "10.0.0.1/24", haA, inRed),
		"red":  haRed("10.0.0.1/24", "10.0.0.7/24", haA, inRed),
	}
	peer := map[string]string{"main": "10.0.0.2", "red": "10.0.0.9"}
	asn := map[string]uint32{"main": 65002, "red": 65009}
	for has, not := range map[string]string{"main": "red", "red": "main"} {
		for _, commits := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s had it, %d commits", has, commits), func(t *testing.T) {
				r := haStart(t, acBoot(t, without[not]))
				r.peer(t, peer[has], "10.0.0.1", asn[has])
				r.up(t, peer[has])
				r.apply(t, both) // it stays with the table whose speaker runs
				check := func(when, up, held string) {
					t.Helper()
					r.up(t, peer[up])
					if n := r.neighbor(peer[held]); !strings.Contains(n.Held, "the BGP speaker of table "+up+" has 10.0.0.1") {
						t.Errorf("%s: the neighbor of table %s: %+v", when, held, n)
					}
				}
				check("before", has, not)
				r.confirmed(t, without[has])
				if commits == 2 {
					r.confirmed(t, strings.Replace(without[has], "table main { }", "table main { route 198.51.100.0/24 { discard; } }", 1))
				}
				if n := r.neighbor(peer[not]); n.Held != "" || n.Source.String() != "10.0.0.1" {
					t.Errorf("table %s gave the address up, and the neighbor of %s: %+v", has, not, n)
				}
				r.expire(t)
				check("rolled back", has, not)
				// It is the rollback that gives it back, and not every commit
				// from then on: the address follows the rules again.
				r.apply(t, without[has])
				r.apply(t, both)
				if n := r.neighbor(peer[has]); !strings.Contains(n.Held, "the BGP speaker of table "+not+" has 10.0.0.1") {
					t.Errorf("committed by hand, the neighbor of table %s: %+v", has, n)
				}
			})
		}
	}
}

// One commit takes an address from red's speaker, which stays, since it has
// another neighbor, and gives it to main's, which stays too: red must let go of
// it before main binds it.
func TestAddressReleasedBeforeItIsBound(t *testing.T) {
	const (
		inRed  = "neighbor 10.0.1.2 { table red; peer-as 65003; import all; export all; }"
		shared = "neighbor 10.0.1.77 { table red; local-address 10.0.0.5; peer-as 65077; import all; export all; }"
	)
	r := haStart(t, acBoot(t, haRed("10.0.0.1/24", "10.0.1.1/24 10.0.0.5/32", haA, inRed, shared)))
	r.applyClean(t, haRed("10.0.0.5/24", "10.0.1.1/24", haA, inRed))
	r.e.mu.Lock()
	m := r.e.bgpMgrs["main"]
	ok := m.ListensInSync(m.Listens()) && slices.ContainsFunc(m.Listens(), func(l netip.Prefix) bool { return l.Addr().String() == "10.0.0.5" })
	r.e.mu.Unlock()
	if !ok {
		t.Error("main's speaker did not get 10.0.0.5 in the commit that took it from red's")
	}
	r.listens(t, []string{"10.0.0.5"}, nil)
}

// What a commit says of sources is true: a source that a neighbor did not have
// is not kept, one that has just been unpinned is not to be pinned, and a
// session that moves because its interface was renumbered does not move for
// another table that has the old address too.
func TestWhatACommitSaysOfSources(t *testing.T) {
	pinned := func(a string) string { return strings.Replace(haA, "{", "{ local-address "+a+";", 1) }
	const pin = "; local-address on a neighbor pins one, and setting it resets the session"
	t.Run("the pin taken away", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("10.0.0.3/24 10.0.0.5/24", "", pinned("10.0.0.5"))))
		r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
		r.up(t, "10.0.0.2")
		r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA))
		if want := "bgp: neighbor 10.0.0.2 keeps source address 10.0.0.5 (a restart would use 10.0.0.3)"; !slices.Equal(r.kept, []string{want}) {
			t.Errorf("the commit said %q, want %q", r.kept, want)
		}
	})
	t.Run("a pin that did not work taken away", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("10.0.0.5/24", "", haA)))
		r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
		r.up(t, "10.0.0.2")
		r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", pinned("10.0.0.3")))
		r.applyClean(t, haText("10.0.0.3/24 10.0.0.5/24", "", haA))
		if want := "bgp: neighbor 10.0.0.2 uses source address 10.0.0.5, the one its last session was from (a restart would use 10.0.0.3)" + pin; !slices.Equal(r.kept, []string{want}) {
			t.Errorf("the commits said %q, want %q", r.kept, want)
		}
	})
	t.Run("renumbered, with the old address in another table", func(t *testing.T) {
		const inRed = "neighbor 10.0.0.9 { table red; peer-as 65009; import all; export all; }"
		r := haStart(t, acBoot(t, haRed("10.0.0.1/24", "10.0.0.7/24 10.0.0.1/24", haA, inRed)))
		r.peer(t, "10.0.0.2", "10.0.0.1", 65002)
		r.up(t, "10.0.0.2")
		for _, w := range r.apply(t, haRed("10.0.0.3/24", "10.0.0.1/24", haA, inRed)) {
			if strings.Contains(w, "because table") {
				t.Errorf("the commit said %q", w)
			}
		}
		r.wantSource(t, "renumbered", "10.0.0.2", "10.0.0.3")
	})
}

// A neighbor with two sources to choose from, each on a link of its own: no turn
// is for one whose link is down, and one that is held for its link is tried from
// the other in turn.
func TestSourceOnALinkThatIsUp(t *testing.T) {
	down := func(r *haRig, st map[string]runner.OperLink) { bhHook(r.acRig).set(st) }
	want := func(t *testing.T, r *haRig, when, src string, held bool) {
		t.Helper()
		has := src
		if held {
			has = "invalid IP"
		}
		if d, h := r.source("10.0.0.2"); d != src || h != has {
			t.Errorf("%s: the source is %s and the speaker has the neighbor with %s, want %s and %s", when, d, h, src, has)
		}
	}
	const onB, both = "10.0.0.5/24", "10.0.0.1/30"
	t.Run("a turn is not for one whose link is down", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("", onB, haA)))
		p := r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
		r.up(t, "10.0.0.2")
		r.applyClean(t, haText(both, onB, haA))
		p.Stop()
		r.wait(t, "down", func() bool { return r.neighbor("10.0.0.2").SessionState != "ESTABLISHED" })
		for _, link := range []runner.OperLink{bhCarrier, bhHoldUp, bhUnknown} {
			down(r, map[string]runner.OperLink{"a": link})
			r.turnOver()
			want(t, r, "a turn is over", "10.0.0.5", false)
			if n := r.neighbor("10.0.0.2"); n.NextSource.IsValid() {
				t.Errorf("%v is shown to be next, on a link that reads %+v", n.NextSource, link)
			}
		}
		down(r, nil)
		r.turnOver()
		want(t, r, "a turn is over with both links up", "10.0.0.1", false)
	})
	t.Run("while it is lost, the other has its turn", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("", onB, haA)))
		r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
		r.up(t, "10.0.0.2")
		r.applyClean(t, haText(both, onB, haA))
		want(t, r, "both up", "10.0.0.5", false)
		down(r, map[string]runner.OperLink{"b": bhUnknown})
		want(t, r, "its link says nothing", "10.0.0.5", false)
		down(r, map[string]runner.OperLink{"b": bhCarrier})
		want(t, r, "its link lost", "10.0.0.5", true)
		if n := r.neighbor("10.0.0.2"); n.NextSource.String() != "10.0.0.1" {
			t.Errorf("held, and %v is shown to be next", n.NextSource)
		}
		if n := r.neighbor("10.0.0.2"); n.Held != "link down on b" {
			t.Errorf("held for %q", n.Held)
		}
		if note, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil || !strings.Contains(note, "after about a minute it is tried from 10.0.0.1") {
			t.Errorf("clear while held: %q, %v", note, err)
		}
		want(t, r, "cleared", "10.0.0.5", true)
		before := len(bhSaid(r.e))
		r.turnOver()
		want(t, r, "the other's turn", "10.0.0.1", false)
		// b is still down: what is said is that the source moved.
		if said, moved := bhSaid(r.e)[before:], "10.0.0.2 hold released: its session is sourced from 10.0.0.1 now, and no longer from 10.0.0.5 a"; !slices.Equal(said, []string{moved}) {
			t.Errorf("the turn said %q, want %q", said, moved)
		}
		if n := r.neighbor("10.0.0.2"); n.LastSource.String() != "10.0.0.5" {
			t.Errorf("the last session is shown to have been from %v", n.LastSource)
		}
		r.turnOver()
		want(t, r, "a turn is over, its link still lost", "10.0.0.1", false)
		down(r, map[string]runner.OperLink{"b": bhHoldUp})
		want(t, r, "its link in the up hold", "10.0.0.1", false)
		// A commit meanwhile keeps its listener: none opens one when the link
		// is back.
		r.applyClean(t, haText(both+" 10.0.3.1/24", onB, haA))
		down(r, nil)
		want(t, r, "its link is back", "10.0.0.5", false)
		r.listens(t, []string{"10.0.0.1", "10.0.0.5"}, nil)
		down(r, map[string]runner.OperLink{"b": bhUnknown})
		r.turnOver()
		want(t, r, "the other's turn, its link says nothing", "10.0.0.1", false)
		down(r, nil)
		want(t, r, "its link says again that it is up", "10.0.0.1", false)
		r.turnOver()
		want(t, r, "its own turn", "10.0.0.5", false)
		r.up(t, "10.0.0.2")
	})
	t.Run("with both down it is held where it is", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("", onB, haA)))
		r.applyClean(t, haText(both, onB, haA))
		both := map[string]runner.OperLink{"a": bhCarrier, "b": bhCarrier}
		down(r, both)
		r.turnOver()
		want(t, r, "both down", "10.0.0.5", true)
		if n := r.neighbor("10.0.0.2"); n.NextSource.IsValid() {
			t.Errorf("held, and %v is shown to be next", n.NextSource)
		}
		down(r, map[string]runner.OperLink{"b": bhCarrier})
		r.turnOver()
		want(t, r, "the other's link is up", "10.0.0.1", false)
	})
	t.Run("a new address for one that is held", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("", onB, haA)))
		down(r, map[string]runner.OperLink{"b": bhCarrier})
		want(t, r, "its only link lost", "10.0.0.5", true)
		r.applyClean(t, haText(both, onB, haA))
		want(t, r, "with an address on a", "10.0.0.5", true)
		r.turnOver()
		want(t, r, "its turn", "10.0.0.1", false)
	})
	t.Run("a link that comes back by way of saying nothing", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText("", onB, haA)))
		r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
		r.up(t, "10.0.0.2")
		r.applyClean(t, haText(both, onB, haA))
		down(r, map[string]runner.OperLink{"b": bhCarrier})
		r.turnOver()
		want(t, r, "its link lost, the other's turn", "10.0.0.1", false)
		for range 2 { // two decisions: the second must know it from the first
			down(r, map[string]runner.OperLink{"b": bhUnknown})
		}
		want(t, r, "its link says nothing", "10.0.0.1", false)
		down(r, nil)
		want(t, r, "its link is back", "10.0.0.5", false)
	})
	t.Run("a local-address is the only one", func(t *testing.T) {
		r := haStart(t, acBoot(t, haText(both, onB, strings.Replace(haA, "{", "{ local-address 10.0.0.5;", 1))))
		down(r, map[string]runner.OperLink{"b": bhCarrier})
		r.turnOver()
		want(t, r, "its link lost", "10.0.0.5", true)
	})
}

// The address a session last came up from is taken from main while red keeps
// one like it, so the router has it all the time. Back in main, by a commit or
// by the rollback of one that is not confirmed, main's session uses it at once.
func TestSourceBackInItsTable(t *testing.T) {
	start := func(t *testing.T) *haRig {
		r := haStart(t, acBoot(t, haRed("10.0.0.5/24", "10.0.0.5/32", haA)))
		r.peer(t, "10.0.0.2", "10.0.0.5", 65002)
		r.up(t, "10.0.0.2")
		r.applyClean(t, haRed("10.0.0.1/24 10.0.0.5/24", "10.0.0.5/32", haA))
		return r
	}
	t.Run("by a commit", func(t *testing.T) {
		r := start(t)
		r.applyClean(t, haRed("10.0.0.1/24", "10.0.0.5/32", haA))
		r.wantSource(t, "without it", "10.0.0.2", "10.0.0.1")
		r.applyClean(t, haRed("10.0.0.1/24 10.0.0.5/24", "10.0.0.5/32", haA))
		r.wantSource(t, "with it", "10.0.0.2", "10.0.0.5")
		r.up(t, "10.0.0.2")
	})
	t.Run("by a rollback", func(t *testing.T) {
		r := start(t)
		r.confirmed(t, haRed("10.0.0.1/24", "10.0.0.5/32", haA))
		r.wantSource(t, "without it", "10.0.0.2", "10.0.0.1")
		r.expire(t)
		r.wantSource(t, "rolled back", "10.0.0.2", "10.0.0.5")
		r.up(t, "10.0.0.2")
	})
}

// A session that has just come up, and that the speaker has not told the engine
// of yet, is not reset for the address that worked before it. Lost again, it is
// tried from its own address only when the other one neither worked last nor is
// the planned one.
func TestSourceOfASessionJustUp(t *testing.T) {
	var up atomic.Bool
	peer := netip.MustParseAddr("10.0.0.2")
	r := haStart(t, acBoot(t, haText("", "10.0.0.5/24", haA)), bgp.WithTestUp(func(ip netip.Addr) bool { return ip == peer && up.Load() }))
	worked := func(src string) { r.e.bgpNoteWorked("main")(peer, netip.MustParseAddr(src)) }
	worked("10.0.0.5") // it was up, and is not now
	r.applyClean(t, haText("10.0.0.1/30", "10.0.0.5/24", haA))
	b := bhHook(r.acRig)
	b.set(map[string]runner.OperLink{"b": bhCarrier})
	r.turnOver()
	r.wantSource(t, "the other's turn", "10.0.0.2", "10.0.0.1")
	r.took()
	up.Store(true)
	b.set(nil)
	r.wantSource(t, "up as the link of the one before is back", "10.0.0.2", "10.0.0.1")
	if took := r.took(); len(took) != 0 {
		t.Errorf("taken out of the speaker: %v", took)
	}
	worked("10.0.0.1") // the speaker tells
	up.Store(false)
	if n := r.neighbor("10.0.0.2"); n.NextSource.IsValid() {
		t.Errorf("%v is shown to be next, which neither worked last nor is planned", n.NextSource)
	}
	r.turnOver()
	r.wantSource(t, "lost, and a turn is over", "10.0.0.2", "10.0.0.1")
}
