package bgp

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"github.com/osrg/gobgp/v3/pkg/packet/bmp"
	"github.com/osrg/gobgp/v3/pkg/packet/rtr"
)

const sixFilter = `filter six { permit 0.0.0.0/0 orlonger; permit ::/0 orlonger; }`

// One IPv4 session carries both families, and each family's routes have a next
// hop of their own: the router's IPv6 address, which gobgp does not know.
// Without one, IPv6 routes that would need it are not sent.
func TestBothFamiliesOnOneSession(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4")
	both := func(local, nh, body string) *Manager {
		cfg := l.config(local, sixFilter+body)
		for _, n := range cfg.Neighbors {
			if nh != "" {
				n.OtherNextHop = netip.MustParseAddr(nh) // what the engine's plan does
			}
		}
		return l.run(local, cfg, func([]Route) {})
	}
	a := both("10.0.0.1", "fd00::1", `local-as 65001;
		neighbor 10.0.0.2 { peer-as 65002; import six; export six; family both; }
		neighbor 10.0.0.3 { peer-as 65001; import six; export six; family both; }
		neighbor 10.0.0.4 { peer-as 65004; import six; export six; family both; }`)
	peer := ` neighbor 10.0.0.1 { peer-as 65001; import six; export six; family both; }`
	ebgp := both("10.0.0.2", "fd00::2", "local-as 65002;"+peer)
	ibgp := both("10.0.0.3", "fd00::3", "local-as 65001;"+peer)
	none := both("10.0.0.4", "", "local-as 65004;"+peer) // no IPv6 address
	l.announce(a, "2001:db8:1::/48")
	l.announce(a, "10.1.0.0/24")
	l.announce(ebgp, "2001:db8:2::/48")
	l.announce(none, "2001:db8:4::/48")
	l.announce(none, "10.4.0.0/24")
	l.wantPaths(ebgp, "2001:db8:1::/48", "via fd00::1 path [65001] pref 0")
	l.wantPaths(ebgp, "10.1.0.0/24", "via 10.0.0.1 path [65001] pref 0")
	l.wantPaths(ibgp, "2001:db8:1::/48", "via fd00::1 path [] pref 100")
	// Learned: a new next hop to an eBGP peer, the peer's own to an iBGP one.
	l.wantPaths(a, "2001:db8:2::/48", "via fd00::2 path [65002] pref 0")
	l.wantPaths(none, "2001:db8:2::/48", "via fd00::1 path [65001 65002] pref 0")
	l.wantPaths(ibgp, "2001:db8:2::/48", "via fd00::2 path [65002] pref 100")
	l.wantPaths(a, "10.4.0.0/24", "via 10.0.0.4 path [65004] pref 0")
	if p := a.AdjRIB("10.0.0.4", false); len(p) != 1 {
		t.Errorf("a route without a usable next hop was sent: %v", p)
	}
}

// `multipath <n>` limits the next hops of a route.
func TestMultipathLimit(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4")
	conf := func(n string) string {
		return `local-as 65001; multipath` + n + `;
		neighbor 10.0.0.2 { peer-as 65002; import all; }
		neighbor 10.0.0.3 { peer-as 65003; import all; }
		neighbor 10.0.0.4 { peer-as 65004; import all; }`
	}
	var hops atomic.Int32
	old := l.config("10.0.0.1", conf(" 2"))
	a := l.run("10.0.0.1", old, func(rs []Route) {
		for _, r := range rs {
			hops.Store(int32(len(r.NextHops)))
		}
	})
	for i := 2; i <= 4; i++ {
		l.announce(l.start(fmt.Sprintf("10.0.0.%d", i), fmt.Sprintf(
			"local-as 6500%d; neighbor 10.0.0.1 { peer-as 65001; export all; }", i)), "10.1.0.0/24")
	}
	l.wait("three paths", func() bool { return len(l.paths(a, "10.1.0.0/24")) == 3 })
	l.wait("two next hops", func() bool { return hops.Load() == 2 })
	if err := a.Reconcile(old, l.config("10.0.0.1", conf(""))); err != nil {
		t.Fatal(err)
	}
	l.wait("all three without a limit", func() bool { return hops.Load() == 3 })
}

// rtrCache is an RPKI cache with one client.
type rtrCache struct {
	t    *testing.T
	ln   net.Listener
	mu   sync.Mutex
	conn net.Conn
	next []rtr.RTRMessage // the answer to the next query
	sn   uint32
}

func roa(pfx string, max uint8, as uint32, add bool) rtr.RTRMessage {
	p := netip.MustParsePrefix(pfx)
	flags := uint8(0)
	if add {
		flags = 1
	}
	return rtr.NewRTRIPPrefix(p.Addr().AsSlice(), uint8(p.Bits()), max, as, flags)
}

func startRTR(t *testing.T, first ...rtr.RTRMessage) *rtrCache {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &rtrCache{t: t, ln: ln, next: first, sn: 1}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		c.mu.Lock()
		c.conn = conn
		c.mu.Unlock()
		for {
			h := make([]byte, 8)
			if _, err := io.ReadFull(conn, h); err != nil {
				return
			}
			if n := binary.BigEndian.Uint32(h[4:]); n > 8 {
				io.CopyN(io.Discard, conn, int64(n-8))
			}
			c.mu.Lock()
			c.write(rtr.NewRTRCacheResponse(7))
			for _, m := range c.next {
				c.write(m)
			}
			c.write(rtr.NewRTREndOfData(7, c.sn))
			c.mu.Unlock()
		}
	}()
	return c
}

func (c *rtrCache) write(m rtr.RTRMessage) {
	b, err := m.Serialize()
	if err == nil {
		_, err = c.conn.Write(b)
	}
	if err != nil {
		c.t.Error(err)
	}
}

func (c *rtrCache) update(ms ...rtr.RTRMessage) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.next, c.sn = ms, c.sn+1
	c.write(rtr.NewRTRSerialNotify(7, c.sn))
}

// Routes are filtered by their origin's validity, and those already accepted
// are looked at again when the cache changes.
func TestRPKI(t *testing.T) {
	was := roaPollInterval
	roaPollInterval = 200 * time.Millisecond
	t.Cleanup(func() { roaPollInterval = was })
	l := newLab(t, "10.0.0.1", "10.0.0.2")
	cache := startRTR(t, roa("10.1.0.0/16", 24, 65002, true), roa("10.3.0.0/16", 24, 64999, true))
	conf := `local-as 65001; %s
		filter in {
			deny rpki invalid;
			permit 0.0.0.0/0 orlonger rpki valid then { local-pref 200; }
			permit rpki not-found;
		}
		neighbor 10.0.0.2 { peer-as 65002; import in; }`
	old := l.config("10.0.0.1", fmt.Sprintf(conf, "rpki-cache "+serverStr(cache.ln)+";"))
	a := l.run("10.0.0.1", old, func([]Route) {})
	b := l.start("10.0.0.2", `local-as 65002; neighbor 10.0.0.1 { peer-as 65001; export all; }`)
	for _, p := range []string{"10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"} {
		l.announce(b, p)
	}
	l.wantPaths(a, "10.1.0.0/24", "via 10.0.0.2 path [65002] pref 200")
	l.wantPaths(a, "10.2.0.0/24", "via 10.0.0.2 path [65002] pref 0")
	l.wait("all received", func() bool { return len(a.AdjRIB("10.0.0.2", false)) == 3 })
	l.wantPaths(a, "10.3.0.0/24")
	if cs := a.Caches(); len(cs) != 1 || !cs[0].Up || cs[0].RecordsV4 != 2 || cs[0].Address != cache.ln.Addr().String() {
		t.Errorf("caches: %+v", cs)
	}
	// The ROA moves to another AS: the route is not valid any more.
	cache.update(roa("10.1.0.0/16", 24, 65002, false), roa("10.1.0.0/16", 24, 64999, true),
		roa("10.3.0.0/16", 24, 64999, false))
	l.wantPaths(a, "10.1.0.0/24")
	l.wantPaths(a, "10.3.0.0/24", "via 10.0.0.2 path [65002] pref 0")
	// Without the cache nothing is known about any route.
	if err := a.Reconcile(old, l.config("10.0.0.1", fmt.Sprintf(conf, ""))); err != nil {
		t.Fatal(err)
	}
	l.wantPaths(a, "10.1.0.0/24", "via 10.0.0.2 path [65002] pref 0")
	if cs := a.Caches(); len(cs) != 0 {
		t.Errorf("the cache is still there: %+v", cs)
	}
}

// A station gets the session, the routes, and the end when it is removed.
func TestBMPStation(t *testing.T) {
	l := newLab(t, "10.0.0.1", "10.0.0.2")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var got []string
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		for {
			h := make([]byte, bmp.BMP_HEADER_SIZE)
			if _, err := io.ReadFull(conn, h); err != nil {
				return
			}
			msg := append(h, make([]byte, int(binary.BigEndian.Uint32(h[1:5]))-len(h))...)
			if _, err := io.ReadFull(conn, msg[len(h):]); err != nil {
				return
			}
			m, err := bmp.ParseBMPMessage(msg)
			if err != nil {
				t.Error(err)
				return
			}
			s := fmt.Sprint(m.Header.Type)
			if r, ok := m.Body.(*bmp.BMPRouteMonitoring); ok && r.BGPUpdate != nil {
				for _, p := range r.BGPUpdate.Body.(*bgp.BGPUpdate).NLRI {
					s += " " + p.String()
				}
			}
			mu.Lock()
			got = append(got, s)
			mu.Unlock()
		}
	}()
	has := func(s string) func() bool {
		return func() bool { mu.Lock(); defer mu.Unlock(); return slices.Contains(got, s) }
	}
	conf := `local-as 65001; %s neighbor 10.0.0.2 { peer-as 65002; import all; }`
	old := l.config("10.0.0.1", fmt.Sprintf(conf, "bmp-station "+serverStr(ln)+" statistics 1;"))
	a := l.run("10.0.0.1", old, func([]Route) {})
	l.announce(l.start("10.0.0.2", `local-as 65002; neighbor 10.0.0.1 { peer-as 65001; export all; }`), "10.1.0.0/24")
	l.wait("initiation", has(fmt.Sprint(bmp.BMP_MSG_INITIATION)))
	l.wait("peer up", has(fmt.Sprint(bmp.BMP_MSG_PEER_UP_NOTIFICATION)))
	l.wait("the route", has(fmt.Sprint(bmp.BMP_MSG_ROUTE_MONITORING)+" 10.1.0.0/24"))
	l.wait("statistics", has(fmt.Sprint(bmp.BMP_MSG_STATISTICS_REPORT)))
	if st := a.Stations(); len(st) != 1 || !st[0].Up || st[0].Address != ln.Addr().String() {
		t.Errorf("stations: %+v", st)
	}
	if err := a.Reconcile(old, l.config("10.0.0.1", fmt.Sprintf(conf, ""))); err != nil {
		t.Fatal(err)
	}
	l.wait("termination", has(fmt.Sprint(bmp.BMP_MSG_TERMINATION)))
	if st := a.Stations(); len(st) != 0 {
		t.Errorf("the station is still there: %+v", st)
	}
	l.wantState(a, "10.0.0.2", "ESTABLISHED") // no session was touched
}

// serverStr is where ln listens, as the config has it.
func serverStr(ln net.Listener) string {
	a := ln.Addr().(*net.TCPAddr)
	return fmt.Sprintf("%s port %d", a.IP, a.Port)
}
