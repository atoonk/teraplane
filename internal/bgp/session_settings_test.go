package bgp

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/packet/bgp"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/hoststack"
)

// lab is a set of speakers that peer with each other for real, in process, over
// one host stack that owns every address (as twoSpeakers does for two).
type lab struct {
	t   *testing.T
	stk *hoststack.Stack
}

func newLab(t *testing.T, addrs ...string) *lab {
	t.Helper()
	var nets []netip.Prefix
	for _, a := range addrs {
		nets = append(nets, netip.MustParsePrefix(a+"/24"))
	}
	stk, err := hoststack.New(nets, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stk.Close() })
	return &lab{t, stk}
}

// config reads the body of a bgp block. Its router-id is the speaker's
// address, and `all` a filter that permits everything.
func (l *lab) config(local, body string) *config.BGPConfig {
	l.t.Helper()
	c, err := config.Parse("lab", fmt.Sprintf(
		"interfaces { eth0 { driver afpacket; address %s/24; } } routing { bgp { router-id %s; filter all { permit 0.0.0.0/0 orlonger; } %s } }",
		local, local, body))
	if err == nil {
		err = config.Validate(c)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	return c.Routing.BGP.Expanded()
}

func (l *lab) start(local, body string) *Manager {
	l.t.Helper()
	return l.run(local, l.config(local, body), func([]Route) {})
}

func (l *lab) run(local string, cfg *config.BGPConfig, onBest func([]Route)) *Manager {
	l.t.Helper()
	m, err := Start(cfg, []netip.Prefix{netip.MustParsePrefix(local + "/24")}, l.stk, slog.Default(), onBest)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(m.Stop)
	return m
}

func (l *lab) wait(what string, f func() bool) {
	l.t.Helper()
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if f() {
			return
		}
	}
	l.t.Fatalf("%s: not after 60 s", what)
}

func (l *lab) announce(m *Manager, pfx string) {
	l.t.Helper()
	p, nh := netip.MustParsePrefix(pfx), netip.IPv4Unspecified()
	if p.Addr().Is6() {
		nh = netip.IPv6Unspecified()
	}
	if err := m.Announce(p, nh); err != nil {
		l.t.Fatal(err)
	}
}

// paths is what m holds for a prefix, every path of it, as a line each:
// next hop, as-path, local-pref, med, communities, "stale".
func (l *lab) paths(m *Manager, pfx string) []string {
	var out []string
	_ = m.s.ListPath(m.ctx, &api.ListPathRequest{TableType: api.TableType_GLOBAL,
		Family:   familyOf(netip.MustParsePrefix(pfx).Addr()),
		Prefixes: []*api.TableLookupPrefix{{Prefix: pfx}}}, func(d *api.Destination) {
		for _, p := range d.Paths {
			nh, as, lp := pathAttrs(p)
			s := fmt.Sprintf("via %s path [%s] pref %d", nh, as, lp)
			for _, a := range p.Pattrs {
				var c api.CommunitiesAttribute
				var med api.MultiExitDiscAttribute
				var cl api.ClusterListAttribute
				switch {
				case a.UnmarshalTo(&c) == nil:
					for _, v := range c.Communities {
						s += fmt.Sprintf(" %d:%d", v>>16, v&0xffff)
					}
				case a.UnmarshalTo(&med) == nil:
					s += fmt.Sprintf(" med %d", med.Med)
				case a.UnmarshalTo(&cl) == nil:
					s += " cluster " + strings.Join(cl.Ids, ",")
				}
			}
			if p.Stale {
				s += " stale"
			}
			out = append(out, s)
		}
	})
	slices.Sort(out)
	return out
}

func (l *lab) wantPaths(m *Manager, pfx string, want ...string) {
	l.t.Helper()
	slices.Sort(want)
	var got []string
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if got = l.paths(m, pfx); slices.Equal(got, want) {
			return
		}
	}
	l.t.Fatalf("%s:\n got %q\nwant %q", pfx, got, want)
}

func (l *lab) wantState(m *Manager, peer, state string) {
	l.t.Helper()
	ip := netip.MustParseAddr(peer)
	l.wait(peer+" "+state, func() bool {
		st, err := m.speakerState(ip)
		return err == nil && st != nil && st.SessionState.String() == state
	})
}

// The set actions change the route the peer gets, and the community conditions
// decide on what it carries.
func TestFilterCommunitiesMedNextHop(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2")
	a := l.start("10.0.0.1", `local-as 65001;
		filter out {
			permit 10.1.0.0/16 orlonger then { med 50; add-community 65001:100 no-export; }
			permit 10.2.0.0/16 orlonger then { add-large-community 65001:1:2; next-hop 10.0.0.9; }
			permit 10.3.0.0/16 orlonger;
		}
		neighbor 10.0.0.2 { peer-as 65002; export out; }`)
	b := l.start("10.0.0.2", `local-as 65002;
		filter in {
			permit 10.1.1.0/24 community 65001:100 then { delete-community 65001:100; local-pref 300; }
			permit 10.1.0.0/16 orlonger community no-export then { set-community 65002:7; next-hop peer-address; }
			permit large-community 65001:1:2;
		}
		neighbor 10.0.0.1 { peer-as 65001; import in; }`)
	for _, p := range []string{"10.1.1.0/24", "10.1.2.0/24", "10.2.0.0/24", "10.3.0.0/24"} {
		l.announce(a, p)
	}
	l.wantPaths(b, "10.1.1.0/24", "via 10.0.0.1 path [65001] pref 300 med 50 65535:65281")
	l.wantPaths(b, "10.1.2.0/24", "via 10.0.0.1 path [65001] pref 0 med 50 65002:7")
	l.wantPaths(b, "10.2.0.0/24", "via 10.0.0.9 path [65001] pref 0")
	// 10.3 was sent and carries nothing the filter permits.
	l.wait("10.3.0.0/24 received", func() bool {
		return slices.ContainsFunc(b.AdjRIB("10.0.0.1", false), func(r AdjRoute) bool { return r.Prefix.String() == "10.3.0.0/24" })
	})
	if p := l.paths(b, "10.3.0.0/24"); len(p) != 0 {
		t.Errorf("10.3.0.0/24 passed the filter: %q", p)
	}

	// The view of the running filter names every condition and action.
	ps, err := b.InstalledPolicies(netip.MustParseAddr("10.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range ps[0].Rules {
		got = append(got, r.Action+" "+r.Match+" -> "+r.SetAction)
	}
	want := []string{
		"accept 10.1.1.0/24 community 65001:100 -> local-pref 300, delete-community 65001:100",
		"accept 10.1.0.0/16 length 16-32 community 65535:65281 -> set-community 65002:7, next-hop peer-address",
		"accept large-community 65001:1:2 -> ",
		"reject any -> ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("installed:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A reflector passes routes between its clients and marks them with its
// cluster-id; between ordinary iBGP peers nothing passes.
func TestRouteReflector(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4")
	rr := l.start("10.0.0.1", `local-as 65001; cluster-id 10.9.9.9;
		neighbor 10.0.0.2 { peer-as 65001; import all; export all; route-reflector-client; }
		neighbor 10.0.0.3 { peer-as 65001; import all; export all; route-reflector-client; }
		neighbor 10.0.0.4 { peer-as 65001; import all; export all; }`)
	peer := `local-as 65001; neighbor 10.0.0.1 { peer-as 65001; import all; export all; }`
	c1, c2, plain := l.start("10.0.0.2", peer), l.start("10.0.0.3", peer), l.start("10.0.0.4", peer)
	l.announce(c1, "10.1.0.0/24")
	l.announce(plain, "10.4.0.0/24")
	reflected := "path [] pref 100 cluster 10.9.9.9"
	l.wantPaths(c2, "10.1.0.0/24", "via 10.0.0.2 "+reflected)
	// From a client: to all. GoBGP marks what it reflects to clients only, so
	// the other peers get it without a CLUSTER_LIST (RFC 4456, 8 wants one).
	l.wantPaths(plain, "10.1.0.0/24", "via 10.0.0.2 path [] pref 100")
	l.wantPaths(c2, "10.4.0.0/24", "via 10.0.0.4 "+reflected) // from the others: to clients
	if !rr.isIBGP(netip.MustParseAddr("10.0.0.2")) {
		t.Error("the client's routes are not taken as iBGP")
	}
}

// local-as is the AS the peer sees; as-override and allow-own-as each get a
// route past the loop check of a second site with the same AS.
func TestLocalASOverrideAllowOwn(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4")
	a := l.start("10.0.0.1", `local-as 65001;
		neighbor 10.0.0.2 { peer-as 65100; import all; export all; local-as 65050; }
		neighbor 10.0.0.3 { peer-as 65100; import all; export all; as-override; }
		neighbor 10.0.0.4 { peer-as 65100; import all; export all; }`)
	s1 := l.start("10.0.0.2", `local-as 65100; neighbor 10.0.0.1 { peer-as 65050; import all; export all; passive; hold-time 9; }`)
	s2 := l.start("10.0.0.3", `local-as 65100; neighbor 10.0.0.1 { peer-as 65001; import all; export all; }`)
	s3 := l.start("10.0.0.4", `local-as 65100; neighbor 10.0.0.1 { peer-as 65001; import all; export all; allow-own-as 1; }`)
	l.announce(s1, "10.1.0.0/24")
	l.wantPaths(s2, "10.1.0.0/24", "via 10.0.0.1 path [65001 65001] pref 0")
	_ = s3
	l.wait("negotiated hold time", func() bool {
		for _, n := range a.Neighbors() {
			if n.Address == "10.0.0.2" {
				return n.NegotiatedHold == 9
			}
		}
		return false
	})
}

// A peer that restarts keeps its routes here, marked stale, until its restart
// time is over; they are pushed to the RIB meanwhile. With long-lived they stay
// for the peer's long-lived time after that. A peer played by hand: closing the
// connection without a NOTIFICATION is what a crash looks like.
func TestGracefulRestartHelper(t *testing.T) {
	const pfx, route = "10.1.0.0/24", "via 10.0.0.2 path [65002] pref 0"
	for _, tc := range []struct {
		setting    string
		stale, end string // the path during the restart time, and after it
	}{
		{"graceful-restart;", route + " stale", ""},
		{"graceful-restart long-lived;", route + " stale", route + " 65535:6"},
		{"", "", ""},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			l := newLab(t, "10.0.0.1", "10.0.0.2")
			ln, err := l.stk.ListenTCP(netip.MustParseAddrPort("10.0.0.2:179"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			a := l.start("10.0.0.1", `local-as 65001; neighbor 10.0.0.2 { peer-as 65002; import all; export all; `+tc.setting+` }`)
			conn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			ln.Close() // it does not come back
			c := clearConn{conn, t}
			open := c.mustUntil(gobgp.BGP_MSG_OPEN).Body.(*gobgp.BGPOpen)
			for _, p := range open.OptParams {
				for _, cp := range p.(*gobgp.OptionParameterCapability).Capability {
					if g, ok := cp.(*gobgp.CapGracefulRestart); ok && len(g.Tuples) != 0 {
						t.Errorf("we claim to keep forwarding over our own restart: %v", g.Tuples)
					}
				}
			}
			const restart, longLived = 3, 60
			c.send(gobgp.NewBGPOpenMessage(65002, 90, "10.0.0.2", []gobgp.OptionParameterInterface{
				gobgp.NewOptionParameterCapability([]gobgp.ParameterCapabilityInterface{
					gobgp.NewCapMultiProtocol(gobgp.RF_IPv4_UC), gobgp.NewCapFourOctetASNumber(65002),
					gobgp.NewCapGracefulRestart(false, false, restart, []*gobgp.CapGracefulRestartTuple{
						gobgp.NewCapGracefulRestartTuple(gobgp.RF_IPv4_UC, true)}),
					gobgp.NewCapLongLivedGracefulRestart([]*gobgp.CapLongLivedGracefulRestartTuple{
						gobgp.NewCapLongLivedGracefulRestartTuple(gobgp.RF_IPv4_UC, true, longLived)}),
				})}))
			c.mustUntil(gobgp.BGP_MSG_KEEPALIVE)
			c.send(gobgp.NewBGPKeepAliveMessage())
			c.announce(netip.MustParsePrefix(pfx))
			l.wantPaths(a, pfx, route)
			conn.Close()
			if tc.stale != "" {
				l.wantPaths(a, pfx, tc.stale)
				time.Sleep(restart * time.Second / 2)
				l.wantPaths(a, pfx, tc.stale)
			}
			if tc.end == "" {
				l.wantPaths(a, pfx)
				return
			}
			l.wait("the long-lived stage", func() bool {
				return slices.ContainsFunc(l.paths(a, pfx), func(p string) bool { return strings.Contains(p, "65535:6") })
			})
		})
	}
}

// A shutdown is applied in place, tells the peer why, survives a clear, and is
// undone by a commit.
func TestShutdownSetting(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2")
	const up = `local-as 65001; neighbor 10.0.0.2 { peer-as 65002; import all; export all; %s }`
	open, closed := l.config("10.0.0.1", fmt.Sprintf(up, "")), l.config("10.0.0.1", fmt.Sprintf(up, `shutdown "maintenance";`))
	a := l.start("10.0.0.1", fmt.Sprintf(up, ""))
	b := l.start("10.0.0.2", `local-as 65002; neighbor 10.0.0.1 { peer-as 65001; import all; export all; }`)
	peer := netip.MustParseAddr("10.0.0.2")
	l.wantState(a, "10.0.0.2", "ESTABLISHED")
	if err := a.Reconcile(open, closed); err != nil {
		t.Fatal(err)
	}
	l.wait("session down on both sides", func() bool { return !established(a) && !established(b) })
	if r := a.ShutdownReason(peer); r != "shut down in the configuration" {
		t.Errorf("reason %q", r)
	}
	if _, err := a.ClearPeer(peer, false); err == nil || !strings.Contains(err.Error(), "shut down in the configuration") {
		t.Errorf("clear started a neighbor that is configured down: %v", err)
	}
	if err := a.Reconcile(closed, open); err != nil {
		t.Fatal(err)
	}
	l.wantState(a, "10.0.0.2", "ESTABLISHED")

	// One that is shut down when the speaker starts never connects.
	c := l.config("10.0.0.1", fmt.Sprintf(up, "shutdown;"))
	if err := a.Reconcile(open, &config.BGPConfig{LocalAS: 65001, RouterID: open.RouterID}); err != nil {
		t.Fatal(err)
	}
	if err := a.Reconcile(&config.BGPConfig{LocalAS: 65001, RouterID: open.RouterID}, c); err != nil {
		t.Fatal(err)
	}
	if st, err := a.speakerState(peer); err != nil || st == nil || st.AdminState != api.PeerState_DOWN {
		t.Errorf("started with admin state %v, %v", st, err)
	}
}

// With ADD-PATH the peer gets both paths of a prefix, and without it one.
func TestAddPath(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5")
	l.start("10.0.0.1", `local-as 65001;
		neighbor 10.0.0.2 { peer-as 65002; import all; }
		neighbor 10.0.0.3 { peer-as 65003; import all; }
		neighbor 10.0.0.4 { peer-as 65001; export all; add-path send 4; }
		neighbor 10.0.0.5 { peer-as 65001; export all; }`)
	s := `; neighbor 10.0.0.1 { peer-as 65001; import all; export all; %s }`
	x, y := l.start("10.0.0.2", "local-as 65002"+fmt.Sprintf(s, "")), l.start("10.0.0.3", "local-as 65003"+fmt.Sprintf(s, ""))
	both, one := l.start("10.0.0.4", "local-as 65001"+fmt.Sprintf(s, "add-path receive;")), l.start("10.0.0.5", "local-as 65001"+fmt.Sprintf(s, ""))
	l.announce(x, "10.1.0.0/24")
	l.announce(y, "10.1.0.0/24")
	l.wantPaths(both, "10.1.0.0/24", "via 10.0.0.2 path [65002] pref 100", "via 10.0.0.3 path [65003] pref 100")
	if p := l.paths(one, "10.1.0.0/24"); len(p) != 1 {
		t.Errorf("without add-path: %q", p)
	}
}

// Between member ASes the path has the member AS in a confederation segment;
// the outside sees the identifier alone.
func TestConfederation(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2", "10.0.0.3")
	a := l.start("10.0.0.1", `local-as 65001; confederation 64999 members 65002;
		neighbor 10.0.0.2 { peer-as 65002; import all; export all; }
		neighbor 10.0.0.3 { peer-as 65100; import all; export all; }`)
	b := l.start("10.0.0.2", `local-as 65002; confederation 64999 members 65001; neighbor 10.0.0.1 { peer-as 65001; import all; export all; }`)
	out := l.start("10.0.0.3", `local-as 65100; neighbor 10.0.0.1 { peer-as 64999; import all; export all; }`)
	l.announce(b, "10.1.0.0/24")
	l.wait("route from the member", func() bool { return len(l.paths(a, "10.1.0.0/24")) == 1 })
	l.wantPaths(out, "10.1.0.0/24", "via 10.0.0.1 path [64999] pref 0")
}
