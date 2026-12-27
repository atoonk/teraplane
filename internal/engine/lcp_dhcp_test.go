package engine

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dhcp"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A lease on an interface that has a twin: the twin holds the leased address,
// follows the lease and keeps nothing it has not been given (lcp_dhcp.go).

var w0 = config.LogicalIf{Device: "w0"}

var leaseTwinIndex = 7000

// leaseTwin makes a twin of w0 in the current namespace: a dummy link, up,
// and the manager and engine around it. Run inside inOwnNetns.
type leaseTwin struct {
	t   *testing.T
	e   *Engine
	m   *lcpManager
	eff *config.Config
	log *bytes.Buffer
	// timers are the retries set (lcpAfterFunc), none of which fires by
	// itself: a test calls fire, on its own thread.
	timers []*leaseTimer
}

// leaseTimer is a retry timer that was set: its wait, what it runs, and
// whether it was stopped.
type leaseTimer struct {
	d       time.Duration
	f       func()
	stopped bool
}

func (x *leaseTimer) Stop() bool { x.stopped = true; return true }

// holdTimers keeps the retry timers from running: on a thread of their own
// they would be in another namespace than the test's.
func (lt *leaseTwin) holdTimers() {
	real := lcpAfterFunc
	lcpAfterFunc = func(d time.Duration, f func()) lcpTimer {
		x := &leaseTimer{d: d, f: f}
		lt.timers = append(lt.timers, x)
		return x
	}
	lt.t.Cleanup(func() { lcpAfterFunc = real })
}

// pending is the retry timers that are set and not stopped.
func (lt *leaseTwin) pending() []*leaseTimer {
	var out []*leaseTimer
	for _, x := range lt.timers {
		if !x.stopped {
			out = append(out, x)
		}
	}
	return out
}

// fire runs the one retry that is set, as its timer would.
func (lt *leaseTwin) fire() {
	lt.t.Helper()
	p := lt.pending()
	if len(p) != 1 {
		lt.t.Fatalf("%d retries are set, want one to fire", len(p))
	}
	p[0].stopped = true // a timer fires once
	p[0].f()
}

// live has the engine know the twin's manager and configuration as the
// running ones: what a retry and a re-check look at.
func (lt *leaseTwin) live() {
	lt.e.active.Store(&Active{Effective: lt.eff})
	lt.e.lcp = lt.m
}

func newLeaseTwin(t *testing.T, names ...string) *leaseTwin {
	t.Helper()
	lt := &leaseTwin{t: t, e: &Engine{dhcpLeases: map[config.LogicalIf]dhcp.Lease{}}, log: &bytes.Buffer{}}
	lt.m = &lcpManager{pairs: map[uint16]*lcpPair{}, byVif: map[int]*lcpPair{},
		log: slog.New(slog.NewTextHandler(lt.log, &slog.HandlerOptions{Level: slog.LevelInfo}))}
	lt.eff = &config.Config{Interfaces: map[string]*config.Interface{}}
	t.Cleanup(lt.m.leaseClose)
	lt.holdTimers()
	if len(names) == 0 {
		names = []string{"w0"}
	}
	for i, n := range names {
		lt.eff.Interfaces[n] = &config.Interface{DHCP: &config.DHCPConfig{}}
		lt.addTwin(uint16(i+1), n)
	}
	return lt
}

// addTwin creates (or recreates) the dummy lcp-<dev> and the pair that mirrors it.
func (lt *leaseTwin) addTwin(id uint16, dev string) {
	lt.t.Helper()
	host := "lcp-" + dev
	if old, err := netlink.LinkByName(host); err == nil {
		_ = netlink.LinkDel(old)
	}
	// An ifindex of its own and high: whatever of this runs on a thread of
	// another namespace (a goroutine) finds no such device and changes nothing.
	leaseTwinIndex++
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: host, MTU: 1500, Index: leaseTwinIndex}}); err != nil {
		lt.t.Fatal(err)
	}
	l, err := netlink.LinkByName(host)
	if err != nil {
		lt.t.Fatal(err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		lt.t.Fatal(err)
	}
	p := lt.m.pairs[id]
	if p == nil {
		p = &lcpPair{name: dev, host: host, table: "main", lif: config.LogicalIf{Device: dev}}
		lt.m.pairs[id] = p
	}
	p.vif = l.Attrs().Index
	lt.m.byVif[p.vif] = p
}

func (lt *leaseTwin) lease(dev string, addr, router string) {
	l := dhcp.Lease{Addr: netip.MustParsePrefix(addr), Since: time.Now()}
	if router != "" {
		l.Router = netip.MustParseAddr(router)
	}
	lt.e.dhcpLeases[config.LogicalIf{Device: dev}] = l
}

func (lt *leaseTwin) sync() { lt.e.lcpLeasesLocked(lt.m, lt.eff) }

// addrs is the IPv4 addresses the twin holds.
func (lt *leaseTwin) addrs(dev string) map[netip.Prefix]bool {
	lt.t.Helper()
	l, err := netlink.LinkByName("lcp-" + dev)
	if err != nil {
		lt.t.Fatal(err)
	}
	out := map[netip.Prefix]bool{}
	cur, _ := netlink.AddrList(l, netlink.FAMILY_V4)
	for _, a := range cur {
		if p, ok := netlinkPrefix(a.IPNet); ok {
			out[p] = true
		}
	}
	return out
}

func TestLCPLeaseOnTwin(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "")
		lt.sync()
		if h := lt.addrs("w0"); !h[netip.MustParsePrefix("192.0.2.50/24")] || len(h) != 1 {
			t.Errorf("the twin holds %v, want the leased 192.0.2.50/24", h)
		}
		l, _ := netlink.LinkByName("lcp-w0")
		rs, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{LinkIndex: l.Attrs().Index}, netlink.RT_FILTER_OIF)
		found := false
		for _, r := range rs {
			if r.Dst != nil && r.Dst.String() == "192.0.2.0/24" {
				found = true
			}
		}
		if !found {
			t.Errorf("the kernel has no connected route for the lease: %v", rs)
		}
	})
}

func TestLCPLeaseAddressChange(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "")
		lt.sync()
		lt.lease("w0", "192.0.2.51/24", "")
		lt.sync()
		if h := lt.addrs("w0"); !h[netip.MustParsePrefix("192.0.2.51/24")] || len(h) != 1 {
			t.Errorf("after a renewal with another address the twin holds %v, want 192.0.2.51/24 only", h)
		}
	})
}

func TestLCPLeaseGone(t *testing.T) {
	inOwnNetns(t, func() {
		by := netip.MustParsePrefix("198.51.100.7/32") // somebody else's, put there by hand
		for name, gone := range map[string]func(lt *leaseTwin){
			"lease ended":   func(lt *leaseTwin) { delete(lt.e.dhcpLeases, w0) },
			"dhcp deleted":  func(lt *leaseTwin) { lt.eff.Interfaces["w0"].DHCP = nil },
			"interface off": func(lt *leaseTwin) { lt.eff.Interfaces["w0"].Inactive = true },
		} {
			lt := newLeaseTwin(t)
			l, _ := netlink.LinkByName("lcp-w0")
			if err := addLinkAddr(l, by); err != nil {
				t.Fatal(err)
			}
			lt.lease("w0", "192.0.2.50/24", "")
			lt.sync()
			gone(lt)
			lt.sync()
			h := lt.addrs("w0")
			if h[netip.MustParsePrefix("192.0.2.50/24")] || !h[by] {
				t.Errorf("%s: the twin holds %v: the lease must go and the address added by hand stay", name, h)
			}
			if len(lt.e.lcpLeased) != 0 {
				t.Errorf("%s: the engine still records %v", name, lt.e.lcpLeased)
			}
		}
	})
}

func TestLCPLeaseRenewalIsSilent(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		ach, rch, done := make(chan netlink.AddrUpdate, 16), make(chan netlink.RouteUpdate, 16), make(chan struct{})
		defer close(done)
		if err := netlink.AddrSubscribe(ach, done); err != nil {
			t.Fatal(err)
		}
		if err := netlink.RouteSubscribe(rch, done); err != nil {
			t.Fatal(err)
		}
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1") // the same lease, renewed: a later Since
		lt.sync()
		select {
		case u := <-ach:
			t.Errorf("a renewal that changed nothing wrote an address: %+v", u)
		case u := <-rch:
			t.Errorf("a renewal that changed nothing wrote a route: %+v", u)
		case <-time.After(200 * time.Millisecond):
		}
	})
}

func TestLCPLeaseRestoredAtCommit(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		a := netip.MustParsePrefix("192.0.2.50/24")
		lt.lease("w0", "192.0.2.50/24", "")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		if err := netlink.AddrDel(l, &netlink.Addr{IPNet: prefixIPNet(a)}); err != nil {
			t.Fatal(err)
		}
		lt.e.syncLinuxCPAttrsLocked(lt.m, lt.eff, lt.eff)
		if !lt.addrs("w0")[a] {
			t.Errorf("an address deleted by hand did not come back at the commit: %v", lt.addrs("w0"))
		}
	})
}

func TestLCPLeaseNewTwin(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "")
		lt.sync()
		lt.addTwin(1, "w0") // a port restart rebuilt the twin: another ifindex, no address
		if len(lt.addrs("w0")) != 0 {
			t.Fatalf("the new twin is not empty: %v", lt.addrs("w0"))
		}
		lt.sync()
		if !lt.addrs("w0")[netip.MustParsePrefix("192.0.2.50/24")] {
			t.Errorf("the rebuilt twin did not get the lease: %v", lt.addrs("w0"))
		}
		if got := lt.e.lcpLeased[w0].vif; got != lt.m.pairs[1].vif {
			t.Errorf("the record is for ifindex %d, the twin is %d", got, lt.m.pairs[1].vif)
		}
	})
}

func TestLCPLeaseNetlinkRefuses(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.m.pairs[1].vif = 4242 // a twin the kernel does not have
		lt.lease("w0", "192.0.2.50/24", "")
		lt.sync()
		if len(lt.e.lcpLeased) != 0 {
			t.Errorf("a write the kernel refused was recorded: %v", lt.e.lcpLeased)
		}
		lt.sync()
		lt.sync()
		if n := strings.Count(lt.log.String(), lcpLeaseSaysNot); n != 1 {
			t.Errorf("the refusal was logged %d times in three syncs, want 1:\n%s", n, lt.log.String())
		}
		// And once the twin is right, the next sync writes it.
		l, _ := netlink.LinkByName("lcp-w0")
		lt.m.pairs[1].vif = l.Attrs().Index
		lt.sync()
		if !lt.addrs("w0")[netip.MustParsePrefix("192.0.2.50/24")] {
			t.Errorf("the lease was not written once the twin was there")
		}
	})
}

// kdefaults is the default routes of IPv4 main, as "via <gw> dev <ifname> proto <n> metric <m>".
func kdefaults(t *testing.T) []string {
	t.Helper()
	rs, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: 254}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rs {
		if r.Dst != nil && r.Dst.String() != "0.0.0.0/0" || r.Gw == nil {
			continue
		}
		l, _ := netlink.LinkByIndex(r.LinkIndex)
		out = append(out, "via "+r.Gw.String()+" dev "+l.Attrs().Name+" proto "+
			strconv.Itoa(int(r.Protocol))+" metric "+strconv.Itoa(r.Priority))
	}
	return out
}

func wantDefaults(t *testing.T, what string, want ...string) {
	t.Helper()
	got := kdefaults(t)
	if len(got) != len(want) {
		t.Errorf("%s: the kernel has %q, want %q", what, got, want)
		return
	}
	for i := range got {
		if got[i] != want[i] {
			t.Errorf("%s: the kernel has %q, want %q", what, got, want)
			return
		}
	}
}

func TestLCPLeaseDefaultFollows(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		wantDefaults(t, "leased", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		lt.lease("w0", "192.0.2.51/24", "192.0.2.2")
		lt.sync()
		wantDefaults(t, "renewed with another address and router", "via 192.0.2.2 dev lcp-w0 proto 16 metric 254")
		lt.lease("w0", "192.0.2.51/24", "192.0.2.3") // only the router moves
		lt.sync()
		wantDefaults(t, "router changed", "via 192.0.2.3 dev lcp-w0 proto 16 metric 254")
		lt.eff.Interfaces["w0"].DHCP.NoDefaultRoute = true
		lt.sync()
		wantDefaults(t, "no-default-route")
		if !lt.addrs("w0")[netip.MustParsePrefix("192.0.2.51/24")] {
			t.Errorf("no-default-route took the address away")
		}
		lt.eff.Interfaces["w0"].DHCP.NoDefaultRoute = false
		lt.sync()
		wantDefaults(t, "no-default-route deleted", "via 192.0.2.3 dev lcp-w0 proto 16 metric 254")
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		wantDefaults(t, "lease gone")
	})
}

func TestLCPLeaseDefaultRespectsOthers(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		l, _ := netlink.LinkByName("lcp-w0")
		a := netip.MustParsePrefix("203.0.113.9/24")
		if err := addLinkAddr(l, a); err != nil {
			t.Fatal(err)
		}
		// The operator's (or a daemon's) own default, at metric 20, is not ours to touch.
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: []byte{203, 0, 113, 1}, Priority: 20, Protocol: 11}); err != nil {
			t.Fatal(err)
		}
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		wantDefaults(t, "with the lease on the twin", "via 203.0.113.1 dev lcp-w0 proto 11 metric 20", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		wantDefaults(t, "after a lease came and went", "via 203.0.113.1 dev lcp-w0 proto 11 metric 20")
	})
}

func TestLCPLeaseOneDefaultPerTable(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t, "w0", "w1")
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.lease("w1", "198.51.100.50/24", "198.51.100.1")
		lt.sync()
		wantDefaults(t, "two leases", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		wantDefaults(t, "the first lease gone", "via 198.51.100.1 dev lcp-w1 proto 16 metric 254")
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		wantDefaults(t, "the first lease back", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
	})
}

// Two tables of teraplane can be one table of the kernel: a twin is in a
// kernel table by its VRF, and teraplane's `red` is nobody's VRF.
func TestLCPLeaseOneDefaultPerKernelTable(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t, "w0", "w1")
		lt.eff.Interfaces["w1"].Table = "red"
		lt.m.pairs[2].table = "red"
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.lease("w1", "198.51.100.50/24", "198.51.100.1")
		lt.sync()
		wantDefaults(t, "two leases in two tables of teraplane, one of the kernel", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if !lt.addrs("w1")[netip.MustParsePrefix("198.51.100.50/24")] {
			t.Errorf("the second twin has no address")
		}
		if strings.Contains(lt.log.String(), "add the default route") || len(lt.timers) != 0 {
			t.Errorf("the second default route was tried and refused (%d retries set):\n%s", len(lt.timers), lt.log.String())
		}
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		wantDefaults(t, "the first lease gone", "via 198.51.100.1 dev lcp-w1 proto 16 metric 254")
	})
}

func TestLCPLeaseNoKernelTable(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.m.pairs[1].noKTable = true // enslaved to something that is not a VRF
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		if !lt.addrs("w0")[netip.MustParsePrefix("192.0.2.50/24")] {
			t.Errorf("the address is missing")
		}
		wantDefaults(t, "no table to name")
		if !strings.Contains(lt.log.String(), "no kernel table") {
			t.Errorf("no word on the missing route:\n%s", lt.log.String())
		}
	})
}

func TestLCPParseSkipsDHCPDefault(t *testing.T) {
	m := &lcpManager{byVif: map[int]*lcpPair{
		7: {name: "w0", host: "lcp-w0", vif: 7, table: "main", lif: w0},
		8: {name: "w1", host: "lcp-w1", vif: 8, table: "main", lif: config.LogicalIf{Device: "w1"}},
	}}
	// A lease put its default route on this twin, in main through 192.0.2.1.
	m.byVif[7].leaseRouteClaim(lcpLeaseRouteID{unix.RT_TABLE_MAIN, netip.MustParseAddr("192.0.2.1")})
	v4 := func(vif, metric int) netlink.Route {
		return netlink.Route{LinkIndex: vif, Gw: []byte{192, 0, 2, 1}, Protocol: unix.RTPROT_DHCP, Priority: metric, Table: 254, Family: netlink.FAMILY_V4}
	}
	for name, u := range map[string]netlink.RouteUpdate{
		"new":     {Type: unix.RTM_NEWROUTE, Route: v4(7, lcpDHCPMetric)},
		"deleted": {Type: unix.RTM_DELROUTE, Route: v4(7, lcpDHCPMetric)},
		// A replace by a route the importer skips reads as the withdrawal of
		// the prefix: the daemon's own default would go with it.
		"replace": {Type: unix.RTM_NEWROUTE, NlFlags: unix.NLM_F_REPLACE, Route: v4(7, lcpDHCPMetric)},
	} {
		if _, ok := lcpParse(m, u); ok {
			t.Errorf("%s: the default route teraplane installed for a lease was imported", name)
		}
	}
	imported := map[string]netlink.RouteUpdate{
		// Another DHCP client's default (metric 1024) is a daemon's route like any other.
		"another metric": {Type: unix.RTM_NEWROUTE, Route: v4(7, 1024)},
		// A twin no lease put a route on is not ours to speak for.
		"another twin": {Type: unix.RTM_NEWROUTE, Route: v4(8, lcpDHCPMetric)},
		// Nor is a route of the same shape through another gateway, or in
		// another table, on the twin that has ours.
		"another gateway": {Type: unix.RTM_NEWROUTE, Route: netlink.Route{LinkIndex: 7, Gw: []byte{192, 0, 2, 2}, Protocol: unix.RTPROT_DHCP,
			Priority: lcpDHCPMetric, Table: 254, Family: netlink.FAMILY_V4}},
		"another table": {Type: unix.RTM_NEWROUTE, Route: netlink.Route{LinkIndex: 7, Gw: []byte{192, 0, 2, 1}, Protocol: unix.RTPROT_DHCP,
			Priority: lcpDHCPMetric, Table: 100, Family: netlink.FAMILY_V4}},
		// IPv6 is not what a lease gives.
		"ipv6": {Type: unix.RTM_NEWROUTE, Route: netlink.Route{LinkIndex: 7, Gw: net.ParseIP("fe80::1"), Protocol: unix.RTPROT_DHCP,
			Priority: lcpDHCPMetric, Table: 254, Family: netlink.FAMILY_V6}},
	}
	for name, u := range imported {
		if x, ok := lcpParse(m, u); !ok || x.c.source != lcpSourceDynamic {
			t.Errorf("%s: ok=%v source=%q, want imported as %q", name, ok, x.c.source, lcpSourceDynamic)
		}
	}
}

// The twin's link went down and up and no link event reached the engine: the
// next sync, whatever rings it, finds the default gone and writes it.
func TestLCPLeaseDefaultBackAtTheSyncAfterALinkFlap(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkSetDown(l)
		_ = netlink.LinkSetUp(l)
		wantDefaults(t, "the kernel after a link flap") // premise: Linux flushed it, silently
		lt.sync()
		wantDefaults(t, "the next sync", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
	})
}

func TestLCPLeaseRestoresWhatWasDeletedByHand(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		a := netip.MustParsePrefix("192.0.2.50/24")
		_ = netlink.AddrDel(l, &netlink.Addr{IPNet: prefixIPNet(a)})
		lt.sync()
		if !lt.addrs("w0")[a] {
			t.Errorf("the address deleted by hand was not put back")
		}
		wantDefaults(t, "after the address came back", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
	})
}

// leaseWrites counts the writes of a lease to a twin that are asked of the
// kernel: an address or a route, added or removed.
func leaseWrites(t *testing.T) *int {
	t.Helper()
	n := new(int)
	aa, ad, ra, rd := lcpLeaseAddrAdd, lcpLeaseAddrDel, lcpLeaseRouteAdd, lcpLeaseRouteDel
	lcpLeaseAddrAdd = func(l netlink.Link, a netip.Prefix) error { *n++; return aa(l, a) }
	lcpLeaseAddrDel = func(l netlink.Link, a *netlink.Addr) error { *n++; return ad(l, a) }
	lcpLeaseRouteAdd = func(r *netlink.Route) error { *n++; return ra(r) }
	lcpLeaseRouteDel = func(r *netlink.Route) error { *n++; return rd(r) }
	t.Cleanup(func() { lcpLeaseAddrAdd, lcpLeaseAddrDel, lcpLeaseRouteAdd, lcpLeaseRouteDel = aa, ad, ra, rd })
	return n
}

// A sync that finds everything in place reads the kernel twice and asks it
// for no write: no event for a daemon watching the twin.
func TestLCPLeaseVerifyReadsOnly(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		writes := leaseWrites(t)
		lt.sync()
		if *writes != 2 {
			t.Fatalf("premise: the first sync made %d writes, want the address and the route", *writes)
		}
		*writes = 0
		addrDumps, routeDumps := 0, 0
		realA, realR := lcpAddrList, lcpLeaseRouteRead
		lcpAddrList = func(l netlink.Link, f int) ([]netlink.Addr, error) { addrDumps++; return realA(l, f) }
		lcpLeaseRouteRead = func(m *lcpManager) ([]netlink.Route, lcpRead, error) { routeDumps++; return realR(m) }
		defer func() { lcpAddrList, lcpLeaseRouteRead = realA, realR }()
		lt.sync()
		if addrDumps != 1 || routeDumps != 1 {
			t.Errorf("a sync with nothing to write read %d address dumps and %d route dumps, want 1 and 1", addrDumps, routeDumps)
		}
		if *writes != 0 {
			t.Errorf("a sync with everything in place asked the kernel for %d writes", *writes)
		}
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		addrDumps, routeDumps, *writes = 0, 0, 0
		lt.sync()
		if addrDumps != 0 || routeDumps != 0 || *writes != 0 {
			t.Errorf("with no lease and nothing recorded a sync read the kernel (%d and %d dumps) or wrote to it (%d)", addrDumps, routeDumps, *writes)
		}
	})
}

// The kernel drops a twin's IPv4 routes when it loses its last address, and
// says nothing; the importer is asked to read again.
func TestLCPLeaseAddressGoneAsksForARead(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.m.sweepTrig = make(chan string, 1)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		select {
		case why := <-lt.m.sweepTrig:
			t.Errorf("a re-read before any address left: %s", why)
		default:
		}
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		select {
		case <-lt.m.sweepTrig:
		default:
			t.Errorf("the lease's address left the twin and no re-read was asked for")
		}
	})
}

// The same with the kernel's link updates handed to lcpLink: the update that
// says the link is up again rings the re-check, with no sync from elsewhere.
func TestLCPLeaseDefaultBackAtTheLinkUpEvent(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.e.active.Store(&Active{Effective: lt.eff})
		lt.e.lcp = lt.m
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkSetDown(l)
		_ = netlink.LinkSetUp(l)
		wantDefaults(t, "after the flap")
		up := func(flags uint32) netlink.LinkUpdate {
			return netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
				Link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: lt.m.pairs[1].vif, Name: "lcp-w0", RawFlags: flags}}}
		}
		real := lcpAsync
		lcpAsync = func(f func()) { f() }
		defer func() { lcpAsync = real }()
		lt.e.lcpLink(lt.m, up(0)) // the first update only records the state
		lt.e.lcpLink(lt.m, up(unix.IFF_UP|unix.IFF_RUNNING|unix.IFF_LOWER_UP))
		wantDefaults(t, "the link came back up", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
	})
}

// A twin deleted outside teraplane (`ip link del`): the kernel's word of it,
// handed to lcpLink, marks the twin gone, and the next sync holds nothing for
// it and blames it for nothing. The deletion itself rings no sync.
func TestLCPLeaseTwinDeletedOutside(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkDel(l)
		lt.e.lcpLink(lt.m, netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_DELLINK},
			Link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: lt.m.pairs[1].vif, Name: "lcp-w0"}}})
		if !lt.m.pairs[1].gone {
			t.Fatalf("the twin's deletion did not mark it gone")
		}
		lt.sync()
		if len(lt.e.lcpLeased) != 0 {
			t.Errorf("the engine still records %v for a twin that is gone", lt.e.lcpLeased)
		}
		if got := lt.logLines(lcpLeaseSaysNot); len(got) != 0 {
			t.Errorf("a twin that is gone was blamed for its kernel table or for a write: %q", got)
		}
	})
}

func TestLCPLeaseRouterOutsideTheNetwork(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/32", "203.0.113.1")
		lt.sync()
		if !lt.addrs("w0")[netip.MustParsePrefix("192.0.2.50/32")] {
			t.Errorf("the address is missing")
		}
		wantDefaults(t, "a router the kernel would refuse")
		if n := strings.Count(lt.log.String(), "outside the leased network"); n != 1 {
			t.Errorf("said %d times, want once:\n%s", n, lt.log.String())
		}
	})
}

// Of two leases in one table the RIB takes the first interface's default; the
// kernel's goes to the first interface that has a twin.
func TestLCPLeaseDefaultGoesToATwin(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t, "w1")
		lt.eff.Interfaces["w0"] = &config.Interface{DHCP: &config.DHCPConfig{}} // no twin
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.lease("w1", "198.51.100.50/24", "198.51.100.1")
		lt.sync()
		wantDefaults(t, "the first lease has no twin", "via 198.51.100.1 dev lcp-w1 proto 16 metric 254")
	})
}

func TestLCPLeaseWarnsAtMostOnceAMinute(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.m.pairs[1].vif = 4242 // a twin the kernel does not have
		clock := time.Unix(1_000_000, 0)
		real := lcpNow
		lcpNow = func() time.Time { return clock }
		defer func() { lcpNow = real }()
		warns := func() int { return strings.Count(lt.log.String(), "level=WARN") }
		for i, a := range []string{"192.0.2.50/24", "192.0.2.51/24", "192.0.2.50/24", "192.0.2.51/24"} {
			lt.lease("w0", a, "")
			clock = clock.Add(10 * time.Second)
			lt.sync()
			if warns() != 1 {
				t.Fatalf("sync %d: %d warnings in %s, want 1 (a lease that alternates between two answers)", i, warns(), clock.Sub(time.Unix(1_000_000, 0)))
			}
		}
		clock = clock.Add(time.Minute)
		lt.sync() // another answer, past the minute
		if warns() != 2 {
			t.Errorf("a different refusal a minute later: %d warnings, want 2", warns())
		}
		clock = clock.Add(time.Minute)
		lt.sync() // the same one, not yet an hour
		if warns() != 2 {
			t.Errorf("the same refusal again within the hour: %d warnings, want 2", warns())
		}
		clock = clock.Add(time.Hour)
		lt.sync()
		if warns() != 3 {
			t.Errorf("the same refusal an hour later: %d warnings, want 3", warns())
		}
	})
}

// The default route goes in the kernel table of the twin's VRF.
func TestLCPLeaseDefaultInTheVRFTable(t *testing.T) {
	inOwnNetns(t, func() {
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "red"}, Table: 100}); err != nil {
			t.Skipf("no VRF in this kernel: %v", err)
		}
		vrf, _ := netlink.LinkByName("red")
		_ = netlink.LinkSetUp(vrf)
		lt := newLeaseTwin(t)
		l, _ := netlink.LinkByName("lcp-w0")
		if err := netlink.LinkSetMasterByIndex(l, vrf.Attrs().Index); err != nil {
			t.Fatal(err)
		}
		lt.m.pairs[1].vrfTable = 100
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		wantDefaults(t, "main")
		rs, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: 100}, netlink.RT_FILTER_TABLE)
		found := false
		for _, r := range rs {
			found = found || r.Gw != nil && r.Gw.String() == "192.0.2.1" && r.Priority == lcpDHCPMetric
		}
		if !found {
			t.Errorf("no default route in the VRF's table 100: %v", rs)
		}
	})
}

// Places that write the twins, each reached the way the engine reaches it: a
// commit's end (syncLinuxCPAttrsLocked), the runner's bell (dhcpBell, dhcpSync),
// a failed commit's undo (revert), and what the end of linux-cp leaves.

// A commit's end writes a lease that no other path has written yet: the
// twin is built, or the lease arrived, while the commit ran.
func TestLCPLeaseWrittenByTheAttrSync(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.eff.Interfaces["w0"].Addrs = []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.e.mu.Lock()
		lt.e.syncLinuxCPAttrsLocked(lt.m, nil, lt.eff)
		lt.e.mu.Unlock()
		h := lt.addrs("w0")
		if !h[netip.MustParsePrefix("192.0.2.50/24")] || !h[netip.MustParsePrefix("198.51.100.1/24")] || len(h) != 2 {
			t.Errorf("the twin holds %v, want the configured address and the leased one", h)
		}
		wantDefaults(t, "after the attribute sync", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
	})
}

// leaseBells holds what the engine starts on a goroutine of its own (lcpAsync:
// the reader the runner's bell starts), for the test to run on its own thread:
// a goroutine would be in another namespace than the one the test made.
type leaseBells struct {
	mu sync.Mutex
	q  []func()
}

// holdBells is called before the rig is booted, so that it is undone after the
// rig's engine is closed and its runner stopped: the runner rings the bell
// from its own goroutine for as long as it runs.
func holdBells(t *testing.T) *leaseBells {
	t.Helper()
	b := &leaseBells{}
	was := lcpAsync
	lcpAsync = func(f func()) { b.mu.Lock(); b.q = append(b.q, f); b.mu.Unlock() }
	t.Cleanup(func() { lcpAsync = was })
	return b
}

func (b *leaseBells) rung() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.q) > 0
}

// run runs what the bells started, here, and says how many readers that was.
func (b *leaseBells) run() int {
	b.mu.Lock()
	q := b.q
	b.q = nil
	b.mu.Unlock()
	for _, f := range q {
		f()
	}
	return len(q)
}

// dhTwin puts a twin of interface a in the engine of the rig, in the current
// namespace.
func dhTwin(t *testing.T, g *acRig) *leaseTwin {
	t.Helper()
	lt := &leaseTwin{t: t, e: g.e, eff: g.e.active.Load().Effective, log: &bytes.Buffer{}}
	lt.holdTimers()
	lt.m = newLCPManager(g.e, slog.New(slog.NewTextHandler(lt.log, nil)))
	t.Cleanup(lt.m.leaseClose)
	lt.addTwin(0, "a")
	g.e.mu.Lock()
	g.e.lcp = lt.m
	g.e.mu.Unlock()
	t.Cleanup(func() { g.e.mu.Lock(); g.e.lcp = nil; g.e.mu.Unlock() })
	return lt
}

// dhLeased commits dhcp on a and has the lease in the engine and on the twin:
// the runner rings the engine's bell when it has the lease, and the reader the
// bell started is run here, where the namespace is this one.
func dhLeased(t *testing.T, g *acRig, lt *leaseTwin, bells *leaseBells) {
	t.Helper()
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatalf("commit adding dhcp: %v", err)
	}
	vrWait(t, "the runner's lease", func() bool { return len(g.r.DHCPLeases()) > 0 })
	vrWait(t, "the runner's bell", bells.rung)
	bells.run()
	if h := lt.addrs("a"); !h[dhLeaseA] {
		t.Fatalf("the twin has no lease: it holds %v, want %s", h, dhLeaseA)
	}
}

// The runner's bell, from the runner to the twin: the lease is bound while
// there is no twin, so nothing but the reader the bell started (dhcpBell,
// dhcpSync) can have written it once there is one.
func TestLCPLeaseWrittenByTheBell(t *testing.T) {
	inOwnNetns(t, func() {
		bells := holdBells(t)
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
			t.Fatalf("commit adding dhcp: %v", err)
		}
		vrWait(t, "the runner's lease", func() bool { return len(g.r.DHCPLeases()) > 0 })
		vrWait(t, "the runner's bell to start a reader", bells.rung)
		lt := dhTwin(t, g)
		if h := lt.addrs("a"); len(h) != 0 {
			t.Fatalf("premise: the twin, just made, holds %v", h)
		}
		if n := bells.run(); n != 1 {
			t.Errorf("the bell started %d readers, want 1 however often it was rung", n)
		}
		if h := lt.addrs("a"); !h[dhLeaseA] {
			t.Errorf("the bell's reader did not give the twin its lease: it holds %v, want %s", h, dhLeaseA)
		}
		wantDefaults(t, "after the bell", "via "+dhRouter(dhLeaseA).String()+" dev lcp-a proto 16 metric 254")
	})
}

// The end of linux-cp (stopLinuxCPLocked: a commit that rebuilds the twins, and
// shutdown) takes everything of the leases with it: the record of what the
// twins held, what was still to remove and to mend, the standing warnings, the
// retry and the socket the routes were read through.
func TestLCPLeaseStateEndsWithLinuxCP(t *testing.T) {
	inOwnNetns(t, func() {
		bells := holdBells(t)
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		lt := dhTwin(t, g)
		dhLeased(t, g, lt, bells)
		// A sync that leaves something of every kind: dhcp is deleted and the
		// kernel will not let the address and the route go.
		noAddr, noRoute := true, true
		refuseAddrDel(t, &noAddr)
		refuseRouteDel(t, &noRoute)
		cand, err := config.Parse("t", dhText("", "address 10.2.0.1/24;", ""))
		if err != nil {
			t.Fatal(err)
		}
		g.e.mu.Lock()
		g.e.lcpLeasesLocked(lt.m, g.e.active.Load().Effective) // everything in place: the routes are read
		g.e.lcpLeasesLocked(lt.m, cand)
		g.e.lcpLeased = map[config.LogicalIf]lcpLease{{Device: "a"}: {vif: lt.m.pairs[0].vif, addr: dhLeaseA}}
		g.e.lcpLeaseMend = map[config.LogicalIf]bool{{Device: "a"}: true}
		stale, warned, socket := len(g.e.lcpLeaseStale), len(g.e.lcpLeaseErr), lt.m.leaseNL != nil
		g.e.mu.Unlock()
		if stale == 0 || warned == 0 || !socket || len(lt.pending()) != 1 {
			t.Fatalf("premise: %d twins with something to remove, %d warned of, socket open %v, %d retries: want something of each",
				stale, warned, socket, len(lt.pending()))
		}
		retry := lt.pending()[0]
		g.e.mu.Lock()
		g.e.stopLinuxCPLocked()
		left := []int{len(g.e.lcpLeased), len(g.e.lcpLeaseStale), len(g.e.lcpLeaseMend), len(g.e.lcpLeaseErr)}
		timer, in, stopped := g.e.lcpLeaseRetry, g.e.lcpLeaseRetryIn, g.e.lcp == nil
		g.e.mu.Unlock()
		if !stopped {
			t.Fatalf("linux-cp was not stopped")
		}
		if !slices.Equal(left, []int{0, 0, 0, 0}) {
			t.Errorf("after the stop the engine still has (held, to remove, to mend, warned of) = %v", left)
		}
		if !retry.stopped || timer != nil || in != 0 {
			t.Errorf("the retry outlived linux-cp: stopped %v, set %v, wait %s", retry.stopped, timer != nil, in)
		}
		if lt.m.leaseNL != nil {
			t.Errorf("the socket of the lease's route reads is still open")
		}
	})
}

// leaseStartEnv marks the copy of the test binary that
// TestLCPLeaseWrittenWhenTheTwinsAreBuilt starts in a network namespace of its
// own.
const leaseStartEnv = "TERAPLANE_TEST_LEASE_START_NETNS"

// The twins are built while a lease is already bound (at boot the client can
// be bound before linux-cp starts, and no bell rings again for it): the sync at
// the end of startLinuxCPLocked gives the new twin the address and the default
// route.
//
// startLinuxCPLocked makes a real TAP and starts the netlink listener on
// goroutines of its own, so the whole of it runs in another process: a copy of
// this test binary that is in a new network namespace from before its runtime
// starts, where every thread it has is in that namespace. No device is made in
// the namespace the tests run in.
func TestLCPLeaseWrittenWhenTheTwinsAreBuilt(t *testing.T) {
	here, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Skipf("no name for this network namespace: %v", err)
	}
	parent := os.Getenv(leaseStartEnv)
	if parent == "" {
		if os.Geteuid() != 0 {
			t.Skip("needs root: creates a network namespace")
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestLCPLeaseWrittenWhenTheTwinsAreBuilt$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), leaseStartEnv+"="+here)
		cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNET}
		out, err := cmd.CombinedOutput()
		switch {
		case err != nil:
			t.Fatalf("in a network namespace of its own: %v\n%s", err, out)
		case bytes.Contains(out, []byte("--- SKIP")):
			t.Skipf("skipped in its namespace:\n%s", out)
		case !bytes.Contains(out, []byte("--- PASS: TestLCPLeaseWrittenWhenTheTwinsAreBuilt")):
			t.Fatalf("the test did not run in its namespace:\n%s", out)
		}
		return
	}
	// Not in the namespace the tests run in, or nothing is made at all.
	if here == parent {
		t.Fatalf("this process is in the network namespace it was started from (%s)", here)
	}
	g := acBoot(t, dhText("dhcp; linux-cp on;", "address 10.2.0.1/24;", ""))
	e := g.e
	e.mu.Lock()
	defer e.mu.Unlock()
	e.dhcpLeases = map[config.LogicalIf]dhcp.Lease{{Device: "a"}: {Addr: dhLeaseA, Router: dhRouter(dhLeaseA)}}
	again := make(chan string, 16) // this process runs this test only
	lcpAnnounceAfter = []time.Duration{0}
	lcpAnnounceAddr = func(a netlink.Addr) error { again <- a.IPNet.String(); return nil }
	e.startLinuxCPLocked(e.active.Load().Effective, g.r, nil)
	if e.lcp == nil {
		if p := strings.Join(e.lcpProblems, "; "); strings.Contains(p, "open tap") {
			t.Skipf("no TAP can be made here: %s", p)
		}
		t.Fatalf("linux-cp did not start: %v", e.lcpProblems)
	}
	defer e.stopLinuxCPLocked()
	lt := &leaseTwin{t: t}
	if h := lt.addrs("a"); !h[dhLeaseA] {
		t.Errorf("the twin, just built, holds %v, want the lease that was bound before it: %s", h, dhLeaseA)
	}
	wantDefaults(t, "when the twins are built", "via "+dhRouter(dhLeaseA).String()+" dev lcp-a proto 16 metric 254")
	e.mu.Unlock()
	select { // lcp_announce.go
	case a := <-again:
		if a != dhLeaseA.String() {
			t.Errorf("announced %s again, want %s", a, dhLeaseA)
		}
	case <-time.After(10 * time.Second):
		t.Error("the twins' addresses are not announced again")
	}
	e.mu.Lock()
}

// A commit that deletes dhcp takes the address from the twin when it stands,
// and one that fails leaves it, without a moment where it is gone: the
// runner's undo gives the lease back, and a delete then an add is a route
// flap to every daemon that watches the twin.
func TestLCPLeaseFollowsTheCommit(t *testing.T) {
	inOwnNetns(t, func() {
		bells := holdBells(t)
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		lt := dhTwin(t, g)
		dhLeased(t, g, lt, bells)

		events, stop := make(chan netlink.AddrUpdate, 64), make(chan struct{})
		defer close(stop)
		if err := netlink.AddrSubscribe(events, stop); err != nil {
			t.Fatal(err)
		}
		if err := g.commit(acBadGeo + dhText("", "address 10.2.0.1/24;", "")); err == nil {
			t.Fatal("a commit with a country database that does not exist succeeded")
		}
		time.Sleep(100 * time.Millisecond)
		for len(events) > 0 {
			if u := <-events; !u.NewAddr && u.LinkAddress.IP.String() == dhLeaseA.Addr().String() {
				t.Errorf("the failed commit took %s from the twin, if for a moment", dhLeaseA)
			}
		}
		if h := lt.addrs("a"); !h[dhLeaseA] {
			t.Errorf("after the failed commit the twin holds %v, want %s kept", h, dhLeaseA)
		}
		wantDefaults(t, "after the failed commit", "via "+dhRouter(dhLeaseA).String()+" dev lcp-a proto 16 metric 254")

		if err := g.commit(dhText("", "address 10.2.0.1/24;", "")); err != nil {
			t.Fatalf("commit deleting dhcp: %v", err)
		}
		if h := lt.addrs("a"); h[dhLeaseA] {
			t.Errorf("the commit that deleted dhcp left %s on the twin: %v", dhLeaseA, h)
		}
		wantDefaults(t, "after the commit that deleted dhcp")
	})
}

// A commit that failed after its end took the lease off the twin (a step that
// runs after it, a listener that does not bind) is undone with the lease back
// on the twin: the runner has it again, and revert says so to the twin.
func TestLCPLeaseBackAfterTheUndo(t *testing.T) {
	inOwnNetns(t, func() {
		bells := holdBells(t)
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		lt := dhTwin(t, g)
		dhLeased(t, g, lt, bells)
		cand, err := config.Parse("t", dhText("", "address 10.2.0.1/24;", ""))
		if err != nil {
			t.Fatal(err)
		}
		g.e.mu.Lock()
		old := g.e.active.Load().Effective
		g.e.lcpLeasesLocked(lt.m, cand) // the commit's end, with dhcp deleted
		gone := !lt.addrs("a")[dhLeaseA]
		g.e.revert(nil, cand, old)
		g.e.mu.Unlock()
		if !gone {
			t.Fatal("the commit's end did not take the lease off the twin: nothing to undo")
		}
		if h := lt.addrs("a"); !h[dhLeaseA] {
			t.Errorf("the undo left the twin with %v, want %s back", h, dhLeaseA)
		}
		wantDefaults(t, "after the undo", "via "+dhRouter(dhLeaseA).String()+" dev lcp-a proto 16 metric 254")
	})
}

// The check of a lease's default route reads the routes of protocol dhcp, not
// the routing table: with hundreds of routes in two tables the kernel answers
// with the one route, and the answer is found whatever else is a default.

// leaseRouteReads has every read of the dhcp routes counted: reads is how many
// were made and routes how many routes the kernel answered with in all.
func leaseRouteReads(t *testing.T) (reads, routes *int) {
	t.Helper()
	reads, routes = new(int), new(int)
	real := lcpLeaseRouteRead
	lcpLeaseRouteRead = func(m *lcpManager) ([]netlink.Route, lcpRead, error) {
		rs, how, err := real(m)
		*reads++
		*routes += len(rs)
		return rs, how, err
	}
	t.Cleanup(func() { lcpLeaseRouteRead = real })
	return reads, routes
}

// manyRoutes puts n static routes through the twin of w0 in each of the
// kernel's main table and table 100.
func manyRoutes(t *testing.T, n int) {
	t.Helper()
	l, err := netlink.LinkByName("lcp-w0")
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []int{unix.RT_TABLE_MAIN, 100} {
		for i := 0; i < n; i++ {
			dst := &net.IPNet{IP: net.IPv4(10, byte(table), byte(i), 0), Mask: net.CIDRMask(24, 32)}
			if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Dst: dst, Table: table,
				Protocol: unix.RTPROT_STATIC, Scope: netlink.SCOPE_LINK}); err != nil {
				t.Fatalf("route %s in table %d: %v", dst, table, err)
			}
		}
	}
}

func TestLCPLeaseVerifyReadsTheDHCPRoutesOnly(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		manyRoutes(t, 200)
		all, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
		if err != nil || len(all) < 400 {
			t.Fatalf("premise: the namespace holds %d IPv4 routes (%v), want 400 and more", len(all), err)
		}
		reads, routes := leaseRouteReads(t)
		lt.sync()
		if *reads != 1 || *routes != 1 {
			t.Errorf("a sync of one leased default made %d reads and the kernel answered with %d routes, want 1 and 1 (the namespace holds %d)",
				*reads, *routes, len(all))
		}
		wantDefaults(t, "after the check", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if lt.m.leaseNL == nil {
			t.Errorf("the read was not made on the manager's own socket")
		}
	})
}

// One read answers for every twin, in whatever kernel table each is.
func TestLCPLeaseVerifyOneReadForAllTwins(t *testing.T) {
	inOwnNetns(t, func() {
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "red"}, Table: 100}); err != nil {
			t.Skipf("no VRF in this kernel: %v", err)
		}
		vrf, _ := netlink.LinkByName("red")
		_ = netlink.LinkSetUp(vrf)
		lt := newLeaseTwin(t, "w0", "w1")
		l1, _ := netlink.LinkByName("lcp-w1")
		if err := netlink.LinkSetMasterByIndex(l1, vrf.Attrs().Index); err != nil {
			t.Fatal(err)
		}
		lt.eff.Interfaces["w1"].Table = "red"
		lt.m.pairs[2].table, lt.m.pairs[2].vrfTable = "red", 100
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.lease("w1", "198.51.100.50/24", "198.51.100.1")
		lt.sync()
		manyRoutes(t, 50)
		reads, routes := leaseRouteReads(t)
		writes := lt.routeWrites(t)
		lt.sync()
		if *reads != 1 || *routes != 2 {
			t.Errorf("a sync of two leased defaults in two kernel tables made %d reads answered with %d routes, want 1 and 2", *reads, *routes)
		}
		if n := writes(); n != 0 {
			t.Errorf("both defaults were in place and the sync wrote %d routes", n)
		}
	})
}

// routeEvents subscribes to the kernel's route changes. The function it
// returns is the changes since the last call, all of them: it writes a route
// of its own and reads until that one comes by, so nothing is still on its way
// and nothing depends on how long the kernel takes.
func routeEvents(t *testing.T) func() []netlink.RouteUpdate {
	t.Helper()
	ch, stop := make(chan netlink.RouteUpdate, 1024), make(chan struct{})
	if err := netlink.RouteSubscribe(ch, stop); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(stop) })
	marker := &netlink.Route{Dst: &net.IPNet{IP: net.IPv4(198, 18, 77, 77), Mask: net.CIDRMask(32, 32)}, Type: unix.RTN_BLACKHOLE}
	mine := func(u netlink.RouteUpdate) bool { return u.Dst != nil && u.Dst.String() == marker.Dst.String() }
	return func() []netlink.RouteUpdate {
		t.Helper()
		if err := netlink.RouteAdd(marker); err != nil {
			t.Fatalf("the marker route: %v", err)
		}
		defer func() { _ = netlink.RouteDel(marker) }()
		var out []netlink.RouteUpdate
		timeout := time.After(10 * time.Second)
		for {
			select {
			case u := <-ch:
				switch {
				case mine(u) && u.Type == unix.RTM_NEWROUTE:
					return out
				case !mine(u): // the deletion of the marker of the call before
					out = append(out, u)
				}
			case <-timeout:
				t.Fatalf("the marker route did not come by in 10 s; %d changes read", len(out))
			}
		}
	}
}

// routeWrites is routeEvents counted: how many changes there were to the
// twins' IPv4 default routes since.
func (lt *leaseTwin) routeWrites(t *testing.T) func() int {
	t.Helper()
	events := routeEvents(t)
	return func() int {
		t.Helper()
		n := 0
		for _, u := range events() {
			if u.Family == netlink.FAMILY_V4 && u.Gw != nil && (u.Dst == nil || u.Dst.String() == "0.0.0.0/0") {
				n++
			}
		}
		return n
	}
}

// A default with a lower metric, the one a route lookup answers with, does not
// hide the lease's own at metric 254: it is found, and not written again.
func TestLCPLeaseVerifySeesPastALowerMetric(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: []byte{192, 0, 2, 7}, Priority: 20, Protocol: 11}); err != nil {
			t.Fatal(err)
		}
		writes := lt.routeWrites(t)
		lt.sync()
		if n := writes(); n != 0 {
			t.Errorf("with a competing default at metric 20 the sync wrote %d default routes, want none: its own was there", n)
		}
		if got := lt.e.lcpLeased[w0].router; got != netip.MustParseAddr("192.0.2.1") {
			t.Errorf("the record of the default is %v, want 192.0.2.1 kept", got)
		}
		wantDefaults(t, "after the check", "via 192.0.2.7 dev lcp-w0 proto 11 metric 20", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		// And when the lease's own is deleted, the other one is not taken for it.
		if err := netlink.RouteDel(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: []byte{192, 0, 2, 1}, Priority: lcpDHCPMetric, Protocol: unix.RTPROT_DHCP}); err != nil {
			t.Fatal(err)
		}
		lt.sync()
		wantDefaults(t, "after its own was deleted by hand", "via 192.0.2.7 dev lcp-w0 proto 11 metric 20", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
	})
}

// A dhcp default at metric 254 through another gateway, on the same twin and
// table, is not the lease's: it is not taken for it, and not deleted.
func TestLCPLeaseVerifyAnotherGatewayIsNotOurs(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		// Somebody replaces the route: same twin, table, protocol and metric.
		if err := netlink.RouteReplace(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: []byte{192, 0, 2, 2}, Priority: lcpDHCPMetric, Protocol: unix.RTPROT_DHCP}); err != nil {
			t.Fatal(err)
		}
		wantDefaults(t, "premise", "via 192.0.2.2 dev lcp-w0 proto 16 metric 254")
		lt.sync()
		if got := lt.e.lcpLeased[w0].router; got.IsValid() {
			t.Errorf("the route through 192.0.2.2 was taken for the lease's own: the record says %v", got)
		}
		if !strings.Contains(lt.log.String(), "add the default route via 192.0.2.1") {
			t.Errorf("the lease's route cannot go in beside it, and nothing was said:\n%s", lt.log.String())
		}
		wantDefaults(t, "after the sync", "via 192.0.2.2 dev lcp-w0 proto 16 metric 254")
		// The lease ends: what is not ours stays.
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		if h := lt.addrs("w0"); len(h) != 0 {
			t.Errorf("the lease ended and the twin holds %v", h)
		}
	})
}

// A kernel with no strict checking: the dump is not made at all (it would be
// of every route), the record stands, and it is said once.
func TestLCPLeaseVerifyWithoutStrictChecking(t *testing.T) {
	inOwnNetns(t, func() {
		real := lcpLeaseStrict
		lcpLeaseStrict = func(*netlink.Handle) error { return unix.ENOPROTOOPT }
		defer func() { lcpLeaseStrict = real }()
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		manyRoutes(t, 20)
		_, routes := leaseRouteReads(t)
		writes := lt.routeWrites(t)
		for i := 0; i < 3; i++ {
			lt.sync()
		}
		if *routes != 0 {
			t.Errorf("without strict checking the kernel was asked and answered with %d routes", *routes)
		}
		if n := writes(); n != 0 {
			t.Errorf("the record was not believed: %d default routes written", n)
		}
		if n := strings.Count(lt.log.String(), "no strict checking"); n != 1 {
			t.Errorf("said %d times, want once:\n%s", n, lt.log.String())
		}
		wantDefaults(t, "as recorded", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
	})
}

// A write the kernel refused is tried again by a timer: a renewal that changes
// nothing rings no bell, so nothing else would until the next commit.

// A twin whose link is down takes the address and refuses the gateway. The
// link comes up and nothing tells the engine (no commit, no lease change, and
// here no link event either): the retry puts the route in.
func TestLCPLeaseRefusedWriteIsRetried(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		l, _ := netlink.LinkByName("lcp-w0")
		if err := netlink.LinkSetDown(l); err != nil {
			t.Fatal(err)
		}
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if !lt.addrs("w0")[netip.MustParsePrefix("192.0.2.50/24")] {
			t.Fatalf("premise: the twin, down, did not take the address")
		}
		wantDefaults(t, "premise: the kernel refuses a gateway on a link that is down")
		if !strings.Contains(lt.log.String(), "add the default route via 192.0.2.1") {
			t.Fatalf("premise: no refusal was logged:\n%s", lt.log.String())
		}
		if p := lt.pending(); len(p) != 1 || p[0].d != lcpLeaseRetryMin {
			t.Fatalf("after a refused write %d retries are set (%v), want one in %s", len(p), lt.timers, lcpLeaseRetryMin)
		}
		lt.fire() // still down: refused again, and the wait doubles
		wantDefaults(t, "the link still down")
		if p := lt.pending(); len(p) != 1 || p[0].d != 2*lcpLeaseRetryMin {
			t.Fatalf("after a second refusal %d retries are set, want one in %s", len(p), 2*lcpLeaseRetryMin)
		}
		if err := netlink.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
		lt.fire()
		wantDefaults(t, "after the retry, the link up", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if p := lt.pending(); len(p) != 0 || lt.e.lcpLeaseRetry != nil || lt.e.lcpLeaseRetryIn != 0 {
			t.Errorf("everything is written and a retry is still set: %d pending, wait %s", len(p), lt.e.lcpLeaseRetryIn)
		}
		if n := strings.Count(lt.log.String(), "level=WARN"); n != 1 {
			t.Errorf("the refusal was logged %d times over two attempts, want 1:\n%s", n, lt.log.String())
		}
	})
}

// The wait doubles to its bound, one timer at a time, and a sync that another
// change rings meanwhile sets no second one.
func TestLCPLeaseRetryBacksOff(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		lt.m.pairs[1].vif = 4242 // a twin the kernel does not have
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.e.mu.Lock()
		lt.sync()
		lt.sync() // a commit, say, while the retry waits
		lt.e.mu.Unlock()
		var got []time.Duration
		for i := 0; i < 6; i++ {
			p := lt.pending()
			if len(p) != 1 {
				t.Fatalf("attempt %d: %d retries are set, want 1", i, len(p))
			}
			got = append(got, p[0].d)
			lt.fire()
		}
		want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
		if !slices.Equal(got, want) {
			t.Errorf("the waits were %v, want %v", got, want)
		}
		// The twin is right again: the retry writes the lease and ends.
		l, _ := netlink.LinkByName("lcp-w0")
		lt.m.pairs[1].vif = l.Attrs().Index
		lt.fire()
		wantDefaults(t, "after the retry", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if len(lt.pending()) != 0 {
			t.Errorf("a retry is set with nothing refused")
		}
		// And the next refusal starts from the shortest wait again.
		lt.m.pairs[1].vif = 4242
		lt.lease("w0", "192.0.2.51/24", "192.0.2.1")
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if p := lt.pending(); len(p) != 1 || p[0].d != lcpLeaseRetryMin {
			t.Errorf("a refusal after a success waits %v, want one retry in %s", p, lcpLeaseRetryMin)
		}
	})
}

// No retry is set while no write was refused and no read failed: not for a
// twin that holds its lease, and not for one whose default route is not tried.
func TestLCPLeaseNoRetryWhenNothingWasRefused(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t, "w0", "w1")
		lt.live()
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.lease("w1", "198.51.100.50/32", "203.0.113.1") // a router the kernel would refuse: not tried, so not retried
		for i := 0; i < 3; i++ {
			lt.sync()
		}
		if len(lt.timers) != 0 {
			t.Errorf("%d retries were set with no write refused", len(lt.timers))
		}
	})
}

// The retry ends with its manager, and one that fired while the manager was
// being replaced writes nothing.
func TestLCPLeaseRetryEndsWithTheManager(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		lt.m.pairs[1].vif = 4242
		lt.lease("w0", "192.0.2.50/24", "")
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if len(lt.pending()) != 1 {
			t.Fatalf("premise: %d retries set, want 1", len(lt.pending()))
		}
		fired := lt.timers[0]
		// The manager goes (stopLinuxCPLocked ends the retry this way).
		lt.e.mu.Lock()
		lt.e.lcpLeaseRetryLocked(lt.m, false)
		lt.e.lcp = &lcpManager{}
		lt.e.mu.Unlock()
		if !fired.stopped || lt.e.lcpLeaseRetry != nil {
			t.Errorf("the retry outlived its manager")
		}
		// It had fired already and was waiting for the lock.
		l, _ := netlink.LinkByName("lcp-w0")
		lt.m.pairs[1].vif = l.Attrs().Index
		fired.f()
		if h := lt.addrs("w0"); len(h) != 0 {
			t.Errorf("a retry of a manager that is gone wrote %v", h)
		}
		// And one set for a manager that is replaced without it being
		// stopped finds the other manager.
		lt.e.lcp = lt.m
		lt.m.pairs[1].vif = 4242
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		lt.m.pairs[1].vif = l.Attrs().Index
		lt.e.lcp = &lcpManager{}
		lt.fire()
		if h := lt.addrs("w0"); len(h) != 0 {
			t.Errorf("a retry wrote %v to the twins of a manager that is not the running one", h)
		}
	})
}

// A twin moved into a VRF by its master alone, with no change of its link
// state: the kernel drops its routes as it does at a link down, and the
// default route of its lease goes into the VRF's table.
func TestLCPLeaseDefaultFollowsAMasterChange(t *testing.T) {
	inOwnNetns(t, func() {
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "red"}, Table: 100}); err != nil {
			t.Skipf("no VRF in this kernel: %v", err)
		}
		vrf, _ := netlink.LinkByName("red")
		_ = netlink.LinkSetUp(vrf)
		lt := newLeaseTwin(t)
		lt.live()
		lt.m.ktabs = map[uint32]*lcpPair{}
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		wantDefaults(t, "before the move", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		real := lcpAsync
		lcpAsync = func(f func()) { f() }
		defer func() { lcpAsync = real }()
		up := uint32(unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP)
		update := func(master int) netlink.LinkUpdate {
			return netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
				Link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: lt.m.pairs[1].vif, Name: "lcp-w0", RawFlags: up, MasterIndex: master}}}
		}
		lt.e.lcpLink(lt.m, update(0)) // the first update records the link state
		in100 := func() []string {
			rs, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: 100}, netlink.RT_FILTER_TABLE)
			var out []string
			for _, r := range rs {
				if r.Gw != nil && r.Priority == lcpDHCPMetric && r.Protocol == unix.RTPROT_DHCP {
					out = append(out, r.Gw.String())
				}
			}
			return out
		}
		l, _ := netlink.LinkByName("lcp-w0")
		if err := netlink.LinkSetMasterByIndex(l, vrf.Attrs().Index); err != nil {
			t.Fatal(err)
		}
		wantDefaults(t, "premise: the kernel dropped the route in main at the move")
		lt.e.lcpLink(lt.m, update(vrf.Attrs().Index)) // the same flags: only the master changed
		if got := in100(); len(got) != 1 || got[0] != "192.0.2.1" {
			t.Errorf("after the move into the VRF its table 100 has the dhcp defaults %v, want 192.0.2.1", got)
		}
		wantDefaults(t, "main after the move")
		// And back out of the VRF.
		if err := netlink.LinkSetNoMaster(l); err != nil {
			t.Fatal(err)
		}
		lt.e.lcpLink(lt.m, update(0))
		wantDefaults(t, "after the move back to main", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if got := in100(); len(got) != 0 {
			t.Errorf("the VRF's table still has %v", got)
		}
	})
}

// refuseAddrAdd, refuseAddrDel and refuseRouteDel have that write of a lease
// to a twin fail with EBUSY while *on is true.
func refuseAddrAdd(t *testing.T, on *bool) {
	real := lcpLeaseAddrAdd
	lcpLeaseAddrAdd = func(l netlink.Link, a netip.Prefix) error {
		if *on {
			return unix.EBUSY
		}
		return real(l, a)
	}
	t.Cleanup(func() { lcpLeaseAddrAdd = real })
}

func refuseAddrDel(t *testing.T, on *bool) (asked *int) {
	asked = new(int) // how many removals the kernel was let to make
	real := lcpLeaseAddrDel
	lcpLeaseAddrDel = func(l netlink.Link, a *netlink.Addr) error {
		if !*on {
			*asked++
		}
		if *on {
			return unix.EBUSY
		}
		return real(l, a)
	}
	t.Cleanup(func() { lcpLeaseAddrDel = real })
	return asked
}

func refuseRouteDel(t *testing.T, on *bool) {
	real := lcpLeaseRouteDel
	lcpLeaseRouteDel = func(r *netlink.Route) error {
		if *on {
			return unix.EBUSY
		}
		return real(r)
	}
	t.Cleanup(func() { lcpLeaseRouteDel = real })
}

// The default route waits for its address. The twin has another address in
// the leased network, so the kernel would take the gateway: the route would
// stand without the address the lease gave.
func TestLCPLeaseNoDefaultWithoutItsAddress(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		l, _ := netlink.LinkByName("lcp-w0")
		if err := addLinkAddr(l, netip.MustParsePrefix("192.0.2.9/24")); err != nil {
			t.Fatal(err)
		}
		refused := true
		refuseAddrAdd(t, &refused)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if lt.addrs("w0")[netip.MustParsePrefix("192.0.2.50/24")] {
			t.Fatalf("premise: the address add was not refused")
		}
		wantDefaults(t, "the address was refused")
		if len(lt.e.lcpLeased) != 0 {
			t.Errorf("recorded with nothing written: %v", lt.e.lcpLeased)
		}
		if !strings.Contains(lt.log.String(), "add 192.0.2.50/24") {
			t.Errorf("the refusal that is logged is not the address's:\n%s", lt.log.String())
		}
		refused = false
		lt.fire()
		if !lt.addrs("w0")[netip.MustParsePrefix("192.0.2.50/24")] {
			t.Errorf("the retry did not add the address")
		}
		wantDefaults(t, "after the retry", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
	})
}

// An address the kernel refused to remove at a renewal is still the lease's
// to remove once the twin holds the new one.
func TestLCPLeaseRemembersAnAddressItCouldNotRemove(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		old, renewed := netip.MustParsePrefix("192.0.2.50/24"), netip.MustParsePrefix("192.0.2.51/24")
		lt.lease("w0", old.String(), "192.0.2.1")
		lt.sync()
		refused := true
		refuseAddrDel(t, &refused)
		lt.lease("w0", renewed.String(), "192.0.2.1")
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if h := lt.addrs("w0"); !h[old] || !h[renewed] {
			t.Fatalf("premise: the twin holds %v, want both while the removal is refused", h)
		}
		wantDefaults(t, "the new address is on the twin", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		refused = false
		lt.fire()
		if h := lt.addrs("w0"); h[old] || !h[renewed] || len(h) != 1 {
			t.Errorf("after the retry the twin holds %v, want %s only", h, renewed)
		}
		wantDefaults(t, "after the retry", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if len(lt.e.lcpLeaseStale) != 0 || len(lt.pending()) != 0 {
			t.Errorf("nothing is left to remove: stale %v, %d retries", lt.e.lcpLeaseStale, len(lt.pending()))
		}
	})
}

// The same for a lease that ended: the address and the route the kernel would
// not give up are removed by the retry, and one the lease asks for again
// meanwhile is kept, not removed and added.
func TestLCPLeaseRemembersWhatALeaseThatEndedLeft(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		a := netip.MustParsePrefix("192.0.2.50/24")
		lt.lease("w0", a.String(), "192.0.2.1")
		lt.sync()
		noAddr, noRoute := true, true
		refuseAddrDel(t, &noAddr)
		refuseRouteDel(t, &noRoute)
		was := lt.e.dhcpLeases[w0]
		delete(lt.e.dhcpLeases, w0)
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if !lt.addrs("w0")[a] {
			t.Fatalf("premise: the removal was not refused")
		}
		wantDefaults(t, "premise", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if len(lt.e.lcpLeased) != 0 || len(lt.e.lcpLeaseStale[w0]) != 2 {
			t.Fatalf("held %v, to remove %v: want nothing held and the address and the route to remove", lt.e.lcpLeased, lt.e.lcpLeaseStale)
		}
		// The lease is back before the retry: both are the twin's again, with
		// no write.
		lt.e.dhcpLeases[w0] = was
		writes := lt.routeWrites(t)
		lt.fire()
		if n := writes(); n != 0 {
			t.Errorf("the route was there and the lease asked for it again: %d writes", n)
		}
		if got := lt.e.lcpLeased[w0]; got.addr != a || got.router != was.Router || len(lt.e.lcpLeaseStale) != 0 {
			t.Errorf("the record is %+v with %v to remove, want the lease held and nothing to remove", got, lt.e.lcpLeaseStale)
		}
		// It ends again, and now the kernel lets go at the retry.
		delete(lt.e.dhcpLeases, w0)
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		noAddr, noRoute = false, false
		lt.fire()
		if h := lt.addrs("w0"); len(h) != 0 {
			t.Errorf("after the retry the twin holds %v", h)
		}
		wantDefaults(t, "after the retry")
		if len(lt.e.lcpLeaseStale) != 0 || len(lt.pending()) != 0 {
			t.Errorf("nothing is left to remove: stale %v, %d retries", lt.e.lcpLeaseStale, len(lt.pending()))
		}
	})
}

// Which default routes on a twin are a lease's, to the importer: the ones that
// were installed, by table and gateway, and not one the kernel refused.

// kroute is the kernel's dhcp default at metric 254 on the twin of w0 through
// gw, as the importer is handed it (a notification or a dump).
func (lt *leaseTwin) kroute(gw string) *netlink.Route {
	return &netlink.Route{LinkIndex: lt.m.pairs[1].vif, Gw: net.ParseIP(gw).To4(), Protocol: unix.RTPROT_DHCP,
		Priority: lcpDHCPMetric, Table: unix.RT_TABLE_MAIN, Family: netlink.FAMILY_V4}
}

// The first installation is refused (somebody's dhcp default at metric 254 is
// there already): the twin does not claim routes of that description, and the
// one that is there is imported.
func TestLCPLeaseRefusedRouteIsNotClaimed(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		l, _ := netlink.LinkByName("lcp-w0")
		if err := addLinkAddr(l, netip.MustParsePrefix("192.0.2.9/24")); err != nil {
			t.Fatal(err)
		}
		for _, foreign := range []string{"192.0.2.2", "192.0.2.1"} { // another gateway, and the lease's own
			if err := netlink.RouteReplace(&netlink.Route{LinkIndex: l.Attrs().Index, Gw: net.ParseIP(foreign).To4(), Priority: lcpDHCPMetric, Protocol: unix.RTPROT_DHCP}); err != nil {
				t.Fatal(err)
			}
			lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
			lt.sync()
			if got := lt.e.lcpLeased[w0].router; got.IsValid() {
				t.Fatalf("premise (%s): the add was not refused, the record says %v", foreign, got)
			}
			if lcpLeaseDefault(lt.m, lt.kroute(foreign)) {
				t.Errorf("the route through %s, there before the lease and not the lease's, is skipped by the importer", foreign)
			}
			if x, ok := lcpParse(lt.m, netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: *lt.kroute(foreign)}); !ok || x.p != lt.m.pairs[1] {
				t.Errorf("the route through %s is not imported: ok=%v", foreign, ok)
			}
			wantDefaults(t, "the foreign route stays", "via "+foreign+" dev lcp-w0 proto 16 metric 254")
			delete(lt.e.dhcpLeases, w0)
			lt.sync()
		}
	})
}

// An installed route is skipped while it is there and after it is removed (its
// notifications can still be on their way), whatever came between; a route of
// the same shape through a gateway the twin never had is not.
func TestLCPLeaseInstalledRouteStaysClaimed(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		if !lcpLeaseDefault(lt.m, lt.kroute("192.0.2.1")) {
			t.Fatalf("the installed route is not skipped")
		}
		if lcpLeaseDefault(lt.m, lt.kroute("192.0.2.2")) {
			t.Errorf("a route through a gateway no lease gave is skipped")
		}
		inVRF := lt.kroute("192.0.2.1")
		inVRF.Table = 100
		if lcpLeaseDefault(lt.m, inVRF) {
			t.Errorf("a route in a table the lease's was never in is skipped")
		}
		lt.lease("w0", "192.0.2.50/24", "192.0.2.2") // the router moves
		lt.sync()
		for _, gw := range []string{"192.0.2.1", "192.0.2.2"} {
			if !lcpLeaseDefault(lt.m, lt.kroute(gw)) {
				t.Errorf("after the router moved, the route through %s is not skipped (the removed one's deletion is still to come)", gw)
			}
		}
		// A refused add of a route that was installed before does not take
		// the earlier claim away.
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkSetDown(l)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		if got := lt.e.lcpLeased[w0].router; got.IsValid() {
			t.Fatalf("premise: the add on a link that is down was not refused")
		}
		if !lcpLeaseDefault(lt.m, lt.kroute("192.0.2.1")) {
			t.Errorf("a refused add took away the claim of a route that was installed earlier")
		}
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		if !lcpLeaseDefault(lt.m, lt.kroute("192.0.2.2")) {
			t.Errorf("the lease ended and its removed route is no longer skipped")
		}
	})
}

// The list of routes a twin held is bounded, and keeps the latest.
func TestLCPLeaseRoutesKeptAreBounded(t *testing.T) {
	p := &lcpPair{}
	id := func(i int) lcpLeaseRouteID {
		return lcpLeaseRouteID{unix.RT_TABLE_MAIN, netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})}
	}
	for i := 1; i <= 40; i++ {
		if !p.leaseRouteClaim(id(i)) {
			t.Fatalf("claim %d was not new", i)
		}
	}
	ids := *p.leaseRoutes.Load()
	if len(ids) != lcpLeaseRoutesKept || ids[len(ids)-1] != id(40) || ids[0] != id(40-lcpLeaseRoutesKept+1) {
		t.Errorf("kept %d (%v .. %v), want the last %d", len(ids), ids[0], ids[len(ids)-1], lcpLeaseRoutesKept)
	}
	if p.leaseRouteClaim(id(30)) {
		t.Errorf("a claim of a route that is kept was new")
	}
	if ids := *p.leaseRoutes.Load(); len(ids) != lcpLeaseRoutesKept || ids[len(ids)-1] != id(30) {
		t.Errorf("a claim again did not move the route to the end: %v", ids)
	}
	p.leaseRouteDisown(id(30))
	if ids := *p.leaseRoutes.Load(); slices.Contains(ids, id(30)) || len(ids) != lcpLeaseRoutesKept-1 {
		t.Errorf("disowned and still kept: %v", ids)
	}
}

// The kernel's own notifications of the lease's route, as they arrive: the
// new route and its deletion both name the table and the gateway the twin was
// given, and are skipped.
func TestLCPLeaseKernelNotificationsAreSkipped(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		events := routeEvents(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		seen := map[uint16]int{}
		for _, u := range events() {
			if u.Gw == nil || u.Family != netlink.FAMILY_V4 {
				continue // the connected and local routes of the address
			}
			seen[u.Type]++
			if !lcpLeaseDefault(lt.m, &u.Route) {
				t.Errorf("the kernel's notification (type %d) of the lease's default is not skipped: %+v", u.Type, u.Route)
			}
		}
		if seen[unix.RTM_NEWROUTE] != 1 || seen[unix.RTM_DELROUTE] != 1 {
			t.Errorf("premise: the kernel sent %v, want one new route and one deletion", seen)
		}
	})
}

// A commit reads the addresses in the namespace once for the leases and the
// twins' configured addresses together; after a lease took an address off a
// twin it reads again, because the kernel can take others with it.
func TestLCPLeaseAttrSyncSharesTheAddressRead(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.eff.Interfaces["w0"].Addrs = []netip.Prefix{netip.MustParsePrefix("2001:db8::1/64")}
		dumps := 0
		real := lcpAddrList
		lcpAddrList = func(l netlink.Link, f int) ([]netlink.Addr, error) { dumps++; return real(l, f) }
		defer func() { lcpAddrList = real }()
		attrSync := func() int {
			dumps = 0
			lt.e.mu.Lock()
			lt.e.syncLinuxCPAttrsLocked(lt.m, nil, lt.eff)
			lt.e.mu.Unlock()
			return dumps
		}
		if n := attrSync(); n != 1 {
			t.Errorf("a commit with no lease read the addresses %d times, want 1", n)
		}
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		if n := attrSync(); n != 1 {
			t.Errorf("the commit that wrote the lease read the addresses %d times, want 1", n)
		}
		h := lt.addrs("w0")
		if !h[netip.MustParsePrefix("192.0.2.50/24")] {
			t.Errorf("the twin holds %v, want the leased address", h)
		}
		l, _ := netlink.LinkByName("lcp-w0")
		if all, _ := netlink.AddrList(l, netlink.FAMILY_V6); !slices.ContainsFunc(all, func(a netlink.Addr) bool { return a.IP.String() == "2001:db8::1" }) {
			t.Errorf("the configured address is not on the twin: %v", all)
		}
		if n := attrSync(); n != 1 {
			t.Errorf("a commit with the lease in place read the addresses %d times, want 1", n)
		}
		lt.lease("w0", "192.0.2.51/24", "192.0.2.1") // the old address leaves
		if n := attrSync(); n != 2 {
			t.Errorf("a commit in which an address left a twin read the addresses %d times, want 2", n)
		}
	})
}

// A lease that ends where the configuration takes over the twin's addresses,
// with a removal the kernel refuses once: what is left to remove is weighed
// against everything the twin should hold now, not against the lease alone.

// toStatic is the configuration with dhcp on w0 replaced by a static address.
func (lt *leaseTwin) toStatic(a netip.Prefix) (old *config.Config) {
	old = lt.eff
	lt.eff = &config.Config{Interfaces: map[string]*config.Interface{"w0": {Addrs: []netip.Prefix{a}}}}
	lt.live()
	delete(lt.e.dhcpLeases, w0)
	return old
}

func (lt *leaseTwin) attrSync(old *config.Config) {
	lt.e.mu.Lock()
	lt.e.syncLinuxCPAttrsLocked(lt.m, old, lt.eff)
	lt.e.mu.Unlock()
}

// dhcp becomes a static address, the very one the lease gave: the address
// changes owner. It is not removed, in the commit or by a retry after it.
func TestLCPLeaseAddressBecomesStatic(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		a := netip.MustParsePrefix("192.0.2.50/24")
		lt.lease("w0", a.String(), "192.0.2.1")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		addrs, stop := make(chan netlink.AddrUpdate, 64), make(chan struct{})
		if err := netlink.AddrSubscribe(addrs, stop); err != nil {
			t.Fatal(err)
		}
		defer close(stop)
		events := routeEvents(t)
		lt.attrSync(lt.toStatic(a))
		events() // the kernel is done with everything the commit wrote
		for len(addrs) > 0 {
			if u := <-addrs; u.LinkIndex == l.Attrs().Index && !u.NewAddr {
				t.Errorf("the address that became static was taken off the twin, if for a moment: %v", u.LinkAddress)
			}
		}
		if h := lt.addrs("w0"); !h[a] || len(h) != 1 {
			t.Errorf("after the commit the twin holds %v, want %s", h, a)
		}
		wantDefaults(t, "after the commit: the lease's default went with the lease")
		if len(lt.e.lcpLeased) != 0 || len(lt.e.lcpLeaseStale) != 0 || len(lt.pending()) != 0 {
			t.Errorf("the lease left %v held, %v to remove and %d retries", lt.e.lcpLeased, lt.e.lcpLeaseStale, len(lt.pending()))
		}
	})
}

// The same with the removal of the lease's address refused in an earlier
// sync, so that it waits to be removed when the commit makes it static: the
// retry leaves it.
func TestLCPLeaseStaleAddressBecomesStatic(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		a := netip.MustParsePrefix("192.0.2.50/24")
		lt.lease("w0", a.String(), "192.0.2.1")
		lt.sync()
		refused := true
		removals := refuseAddrDel(t, &refused)
		delete(lt.e.dhcpLeases, w0) // the lease ends, and its address will not go
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if len(lt.e.lcpLeaseStale[w0]) == 0 || !lt.addrs("w0")[a] {
			t.Fatalf("premise: the address is not waiting to be removed: %v", lt.e.lcpLeaseStale)
		}
		lt.attrSync(lt.toStatic(a))
		refused = false
		for len(lt.pending()) > 0 {
			lt.fire()
		}
		if h := lt.addrs("w0"); !h[a] || len(h) != 1 {
			t.Errorf("after the retry the twin holds %v, want the static %s", h, a)
		}
		if *removals != 0 {
			t.Errorf("the static address was removed %d times and put back, want it left alone", *removals)
		}
		if len(lt.e.lcpLeaseStale) != 0 {
			t.Errorf("still to remove: %v", lt.e.lcpLeaseStale)
		}
	})
}

// dhcp becomes another static address in the lease's network, and the removal
// of the leased one is refused once. The static address goes on the twin as a
// secondary of it; the retry removes the leased address, the kernel takes the
// static one with it, and the retry puts that back.
func TestLCPLeaseRetryPutsBackAConfiguredSecondary(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		leased, static := netip.MustParsePrefix("192.0.2.50/24"), netip.MustParsePrefix("192.0.2.51/24")
		lt.lease("w0", leased.String(), "192.0.2.1")
		lt.sync()
		refused := true
		refuseAddrDel(t, &refused)
		lt.attrSync(lt.toStatic(static))
		if h := lt.addrs("w0"); !h[leased] || !h[static] {
			t.Fatalf("premise: after the commit the twin holds %v, want both", h)
		}
		refused = false
		lt.fire()
		if h := lt.addrs("w0"); !h[static] || h[leased] || len(h) != 1 {
			t.Errorf("after the retry the twin holds %v, want the static %s only", h, static)
		}
		if len(lt.e.lcpLeaseStale) != 0 || len(lt.e.lcpLeaseMend) != 0 || len(lt.pending()) != 0 {
			t.Errorf("left over: %v to remove, %v to check, %d retries", lt.e.lcpLeaseStale, lt.e.lcpLeaseMend, len(lt.pending()))
		}
	})
}

// And when putting it back is refused too, that is retried.
func TestLCPLeaseRetryPutsBackAConfiguredSecondaryLater(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		leased, static := netip.MustParsePrefix("192.0.2.50/24"), netip.MustParsePrefix("192.0.2.51/24")
		lt.lease("w0", leased.String(), "192.0.2.1")
		lt.sync()
		noDel, noAdd := true, false
		refuseAddrDel(t, &noDel)
		refuseAddrAdd(t, &noAdd)
		lt.attrSync(lt.toStatic(static))
		noDel, noAdd = false, true
		lt.fire()
		if h := lt.addrs("w0"); len(h) != 0 {
			t.Fatalf("premise: the twin holds %v, want nothing while the add is refused", h)
		}
		noAdd = false
		lt.fire()
		if h := lt.addrs("w0"); !h[static] || len(h) != 1 {
			t.Errorf("after the second retry the twin holds %v, want the static %s", h, static)
		}
		if len(lt.pending()) != 0 {
			t.Errorf("a retry is set with everything in place")
		}
	})
}

// The other way round: a static address becomes dhcp, and the lease is in the
// old address's network. The leased address goes on as a secondary of the
// configured one; removing that takes both, and the default route. The commit
// ends with the lease on the twin and the record saying what is there.
func TestLCPLeaseSurvivesTheRemovalOfAConfiguredPrimary(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		l, _ := netlink.LinkByName("lcp-w0")
		static, leased := netip.MustParsePrefix("192.0.2.51/24"), netip.MustParsePrefix("192.0.2.50/24")
		if err := addLinkAddr(l, static); err != nil {
			t.Fatal(err)
		}
		old := &config.Config{Interfaces: map[string]*config.Interface{"w0": {Addrs: []netip.Prefix{static}}}}
		lt.lease("w0", leased.String(), "192.0.2.1")
		lt.attrSync(old)
		if h := lt.addrs("w0"); !h[leased] || len(h) != 1 {
			t.Errorf("after the commit the twin holds %v, want the leased %s only", h, leased)
		}
		wantDefaults(t, "after the commit", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if got := lt.e.lcpLeased[w0]; got.addr != leased || got.router != netip.MustParseAddr("192.0.2.1") {
			t.Errorf("the record is %+v", got)
		}
	})
}

// A re-check belongs to the manager that asked for it. One queued for a
// manager a commit then replaced does not swallow the one the new manager
// asks for when its twin's link comes back.
//
// The old manager has a twin of its own, with a lease: its re-check, run after
// the manager was replaced, writes nothing there and leaves the record of the
// running manager's twins alone.
func TestLCPLeaseRecheckIsTheManagersOwn(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t, "w0", "w1")
		lt.live()
		// w1's twin is the replaced manager's.
		old := &lcpManager{pairs: map[uint16]*lcpPair{2: lt.m.pairs[2]}, byVif: map[int]*lcpPair{lt.m.pairs[2].vif: lt.m.pairs[2]}, log: lt.m.log}
		t.Cleanup(old.leaseClose)
		delete(lt.m.byVif, lt.m.pairs[2].vif)
		delete(lt.m.pairs, 2)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.lease("w1", "198.51.100.50/24", "")
		lt.sync()
		real := lcpAsync
		defer func() { lcpAsync = real }()
		var queued []func()
		lcpAsync = func(f func()) { queued = append(queued, f) }
		lt.e.lcpLeaseRing(old) // queued while a commit holds the lock; the commit replaces the manager
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkSetDown(l)
		_ = netlink.LinkSetUp(l)
		wantDefaults(t, "premise: the kernel flushed the default")
		lt.e.lcpLeaseRing(lt.m)
		if len(queued) != 2 {
			t.Fatalf("%d re-checks are queued, want the old manager's and the new one's", len(queued))
		}
		for _, f := range queued {
			f()
		}
		wantDefaults(t, "after both ran", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if lt.m.leaseRecheckPending.Load() || old.leaseRecheckPending.Load() {
			t.Errorf("a re-check is still marked as queued")
		}
		if h := lt.addrs("w1"); len(h) != 0 {
			t.Errorf("the re-check of a manager that was replaced wrote %v to its twin", h)
		}
		if _, ok := lt.e.lcpLeased[config.LogicalIf{Device: "w1"}]; ok || lt.e.lcpLeased[w0].addr != netip.MustParsePrefix("192.0.2.50/24") {
			t.Errorf("the record after both ran is %v, want the running manager's twin alone", lt.e.lcpLeased)
		}
		// One manager's rings are still one re-check.
		queued = nil
		lt.e.lcpLeaseRing(lt.m)
		lt.e.lcpLeaseRing(lt.m)
		if len(queued) != 1 {
			t.Errorf("two rings of one manager queued %d re-checks, want 1", len(queued))
		}
	})
}

// failRouteReads has the next n reads of the dhcp routes fail, as an
// interrupted dump does.
func failRouteReads(t *testing.T, n int) (reads *int) {
	t.Helper()
	reads = new(int)
	real := lcpLeaseRouteRead
	lcpLeaseRouteRead = func(m *lcpManager) ([]netlink.Route, lcpRead, error) {
		*reads++
		if *reads <= n {
			return nil, lcpReadFailed, unix.EINTR
		}
		return real(m)
	}
	t.Cleanup(func() { lcpLeaseRouteRead = real })
	return reads
}

// The twin's link went down and up, the kernel flushed the default, and the
// one read of the routes in the re-check fails. The record stands, and the
// timer reads again: the route comes back with no commit and no lease change.
func TestLCPLeaseFailedRouteReadIsReadAgain(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkSetDown(l)
		_ = netlink.LinkSetUp(l)
		wantDefaults(t, "premise: the kernel flushed the default")
		reads := failRouteReads(t, 1)
		lt.e.lcpLeaseRecheck(lt.m)
		wantDefaults(t, "the read failed: nothing is known, nothing is written")
		if got := lt.e.lcpLeased[w0].router; !got.IsValid() {
			t.Errorf("a failed read dropped the route from the record")
		}
		if p := lt.pending(); len(p) != 1 || p[0].d != lcpLeaseRetryMin {
			t.Fatalf("after a failed read %d retries are set, want one in %s", len(p), lcpLeaseRetryMin)
		}
		lt.fire()
		wantDefaults(t, "after the read was made again", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if *reads != 2 || len(lt.pending()) != 0 {
			t.Errorf("%d reads and %d retries set, want 2 and none", *reads, len(lt.pending()))
		}
	})
}

// A route whose read failed is still the lease's to remove when the lease
// ends, also when its address is gone from the twin: another address of the
// twin has the gateway in its network, so the kernel kept the route.
func TestLCPLeaseRouteIsRemovedWhateverTheReadSays(t *testing.T) {
	for name, strict := range map[string]bool{"a read that fails": true, "a kernel with no strict checking": false} {
		t.Run(name, func(t *testing.T) {
			inOwnNetns(t, func() {
				lt := newLeaseTwin(t)
				lt.live()
				l, _ := netlink.LinkByName("lcp-w0")
				if err := addLinkAddr(l, netip.MustParsePrefix("192.0.2.9/24")); err != nil {
					t.Fatal(err)
				}
				if !strict {
					real := lcpLeaseStrict
					lcpLeaseStrict = func(*netlink.Handle) error { return unix.ENOPROTOOPT }
					defer func() { lcpLeaseStrict = real }()
				}
				leased := netip.MustParsePrefix("192.0.2.50/24")
				lt.lease("w0", leased.String(), "192.0.2.1")
				lt.sync()
				if err := netlink.AddrDel(l, &netlink.Addr{IPNet: prefixIPNet(leased)}); err != nil {
					t.Fatal(err)
				}
				wantDefaults(t, "premise: the route outlives the leased address", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
				if strict {
					failRouteReads(t, 1)
				}
				delete(lt.e.dhcpLeases, w0)
				lt.e.mu.Lock()
				lt.sync()
				lt.e.mu.Unlock()
				wantDefaults(t, "the lease ended")
				if len(lt.e.lcpLeased) != 0 {
					t.Errorf("still recorded: %v", lt.e.lcpLeased)
				}
			})
		})
	}
}

// A kernel with no strict checking: the routes cannot be read, and the record
// is not second-guessed. After the twin's link went down and up nothing is
// written and nothing more is logged; the default comes back when the lease
// changes what the twin should hold.
func TestLCPLeaseLinkCycleWithoutStrictChecking(t *testing.T) {
	inOwnNetns(t, func() {
		real := lcpLeaseStrict
		lcpLeaseStrict = func(*netlink.Handle) error { return unix.ENOPROTOOPT }
		defer func() { lcpLeaseStrict = real }()
		lt := newLeaseTwin(t)
		lt.live()
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		lt.sync() // the first check of the record: the kernel says it has no strict checking
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkSetDown(l)
		_ = netlink.LinkSetUp(l)
		wantDefaults(t, "premise: the kernel flushed the default")
		_, routes := leaseRouteReads(t)
		writes := lt.routeWrites(t)
		lt.e.lcpLeaseRecheck(lt.m)
		lt.e.lcpLeaseRecheck(lt.m)
		if n := writes(); n != 0 {
			t.Errorf("the re-check wrote %d default routes from a record it cannot check", n)
		}
		if *routes != 0 {
			t.Errorf("the kernel was asked for routes and answered with %d", *routes)
		}
		wantDefaults(t, "after the re-check: the limit of this kernel")
		if got := lt.e.lcpLeased[w0].router; got != netip.MustParseAddr("192.0.2.1") {
			t.Errorf("the record of the default is %v, want it to stand", got)
		}
		if n := strings.Count(lt.log.String(), "no strict checking"); n != 1 {
			t.Errorf("said %d times, want once:\n%s", n, lt.log.String())
		}
		if strings.Count(lt.log.String(), "level=WARN") != 1 || len(lt.pending()) != 0 {
			t.Errorf("more than the one line, or a retry (%d set):\n%s", len(lt.pending()), lt.log.String())
		}
		lt.lease("w0", "192.0.2.50/24", "192.0.2.2") // the lease names another router
		lt.sync()
		wantDefaults(t, "after the lease changed", "via 192.0.2.2 dev lcp-w0 proto 16 metric 254")
	})
}

// The same through a commit of the engine: dhcp on a becomes the static
// address the lease gave, with the kernel refusing removals while it runs.
func TestLCPLeaseCommitToTheSameStaticAddress(t *testing.T) {
	inOwnNetns(t, func() {
		bells := holdBells(t)
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		lt := dhTwin(t, g)
		dhLeased(t, g, lt, bells)
		refused := true
		removals := refuseAddrDel(t, &refused)
		if err := g.commit(dhText("address "+dhLeaseA.String()+";", "address 10.2.0.1/24;", "")); err != nil {
			t.Fatalf("commit: %v", err)
		}
		if !lt.addrs("a")[dhLeaseA] {
			t.Fatalf("after the commit the twin holds %v, want %s", lt.addrs("a"), dhLeaseA)
		}
		refused = false
		for len(lt.pending()) > 0 {
			lt.fire()
		}
		if h := lt.addrs("a"); !h[dhLeaseA] {
			t.Errorf("a retry after the commit took the static %s off the twin: %v", dhLeaseA, h)
		}
		if *removals != 0 {
			t.Errorf("the address that became static was removed %d times after the commit", *removals)
		}
	})
}

func refuseRouteAdd(t *testing.T, on *bool) {
	real := lcpLeaseRouteAdd
	lcpLeaseRouteAdd = func(r *netlink.Route) error {
		if *on {
			return unix.ENOBUFS
		}
		return real(r)
	}
	t.Cleanup(func() { lcpLeaseRouteAdd = real })
}

// A refused write of the default never takes a route that is installed out of
// the record. The route is written only when the record has none, so after a
// refusal the record and the kernel agree (no route), and the retry writes it.
func TestLCPLeaseRefusedRouteAddKeepsRecordAndKernelAgreed(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		refused := false
		refuseRouteAdd(t, &refused)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		// In place and checked: refusals change nothing, and nothing is tried.
		refused = true
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		lt.e.lcpLeaseRecheck(lt.m)
		wantDefaults(t, "the route is there, writes are refused", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if got := lt.e.lcpLeased[w0].router; !got.IsValid() || len(lt.pending()) != 0 {
			t.Errorf("record %v, %d retries: want the route recorded and nothing to retry", got, len(lt.pending()))
		}
		// The kernel flushed it, and the write that would put it back is refused.
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkSetDown(l)
		_ = netlink.LinkSetUp(l)
		lt.e.lcpLeaseRecheck(lt.m)
		wantDefaults(t, "flushed, and the write refused")
		if got := lt.e.lcpLeased[w0].router; got.IsValid() {
			t.Errorf("the record says %v with no route in the kernel", got)
		}
		refused = false
		lt.fire()
		wantDefaults(t, "after the retry", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		if got := lt.e.lcpLeased[w0].router; !got.IsValid() {
			t.Errorf("installed and not recorded")
		}
	})
}

// A repair that is refused again and again, from the timer: it is one warning
// in the log, and it leaves nothing in the list of problems a commit shows.
func TestLCPLeaseRefusedRepairsDoNotPileUp(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		leased, static := netip.MustParsePrefix("192.0.2.50/24"), netip.MustParsePrefix("192.0.2.51/24")
		lt.lease("w0", leased.String(), "192.0.2.1")
		lt.sync()
		noDel, noAdd := true, false
		refuseAddrDel(t, &noDel)
		refuseAddrAdd(t, &noAdd)
		clock := time.Unix(1_000_000, 0)
		realNow := lcpNow
		lcpNow = func() time.Time { return clock }
		defer func() { lcpNow = realNow }()
		lt.attrSync(lt.toStatic(static))
		lt.e.lcpProblems = nil // what the commit itself had to say
		lt.log.Reset()
		clock = clock.Add(2 * time.Minute) // past the commit's own warning
		noDel, noAdd = false, true
		for i := 0; i < 100; i++ {
			clock = clock.Add(100 * time.Millisecond)
			lt.fire()
		}
		if n := len(lt.e.lcpProblems); n != 0 {
			t.Errorf("100 refused repairs left %d problems for the next commit to show, want none: %.200q", n, lt.e.lcpProblems)
		}
		if n := strings.Count(lt.log.String(), "level=WARN"); n != 1 {
			t.Errorf("100 refused repairs logged %d warnings, want 1:\n%.600s", n, lt.log.String())
		}
		if !strings.Contains(lt.log.String(), "put back the configured 192.0.2.51/24") {
			t.Errorf("the warning does not say what was refused:\n%.600s", lt.log.String())
		}
		noAdd = false
		lt.fire()
		if h := lt.addrs("w0"); !h[static] || len(h) != 1 {
			t.Errorf("after the repair the twin holds %v, want %s", h, static)
		}
		if len(lt.e.lcpProblems) != 0 || len(lt.pending()) != 0 {
			t.Errorf("after the repair: %d problems, %d retries", len(lt.e.lcpProblems), len(lt.pending()))
		}
	})
}

// A read of the dhcp routes that cannot be made is said, with the reason, and
// said within the limits of the lease's warnings. The twin's link went down
// and up and the kernel flushed the default: for as long as the read fails the
// route stays out, a retry is pending, and the log says why.
func TestLCPLeaseFailedRouteReadIsSaid(t *testing.T) {
	for name, broken := range map[string]func(t *testing.T, on *bool){
		"strict checking is refused": func(t *testing.T, on *bool) {
			real := lcpLeaseStrict
			lcpLeaseStrict = func(h *netlink.Handle) error {
				if *on {
					return unix.EPERM
				}
				return real(h)
			}
			t.Cleanup(func() { lcpLeaseStrict = real })
		},
		"no socket": func(t *testing.T, on *bool) {
			real := lcpLeaseHandle
			lcpLeaseHandle = func() (*netlink.Handle, error) {
				if *on {
					return nil, unix.EMFILE
				}
				return real()
			}
			t.Cleanup(func() { lcpLeaseHandle = real })
		},
		"the dump is interrupted": func(t *testing.T, on *bool) {
			real := lcpLeaseRouteRead
			lcpLeaseRouteRead = func(m *lcpManager) ([]netlink.Route, lcpRead, error) {
				if *on {
					return nil, lcpReadFailed, unix.EINTR
				}
				return real(m)
			}
			t.Cleanup(func() { lcpLeaseRouteRead = real })
		},
	} {
		t.Run(name, func(t *testing.T) {
			inOwnNetns(t, func() {
				lt := newLeaseTwin(t)
				lt.live()
				clock := time.Unix(1_000_000, 0)
				realNow := lcpNow
				lcpNow = func() time.Time { return clock }
				defer func() { lcpNow = realNow }()
				on := true
				broken(t, &on)
				lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
				lt.sync() // nothing recorded yet, so nothing to read: the route goes in
				wantDefaults(t, "premise", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
				l, _ := netlink.LinkByName("lcp-w0")
				_ = netlink.LinkSetDown(l)
				_ = netlink.LinkSetUp(l)
				wantDefaults(t, "premise: the kernel flushed the default")
				lt.e.lcpLeaseRecheck(lt.m)
				for i := 0; i < 20; i++ {
					p := lt.pending()
					if len(p) != 1 {
						t.Fatalf("after %d failed reads %d retries are set, want 1", i+1, len(p))
					}
					clock = clock.Add(p[0].d)
					lt.fire()
				}
				wantDefaults(t, "the read still fails: nothing is known, nothing is written")
				if p := lt.pending(); len(p) != 1 || p[0].d != lcpLeaseRetryMax {
					t.Errorf("after 21 failed reads %d retries are set, want one in %s", len(p), lcpLeaseRetryMax)
				}
				log := lt.log.String()
				if n := strings.Count(log, "level=WARN"); n != 1 {
					t.Errorf("21 failed reads in %s logged %d warnings, want 1:\n%s", clock.Sub(time.Unix(1_000_000, 0)), n, log)
				}
				if !strings.Contains(log, "read the routes of protocol dhcp") || !strings.Contains(log, "192.0.2.1") {
					t.Errorf("the warning does not say what could not be read:\n%s", log)
				}
				var errno unix.Errno
				switch name {
				case "strict checking is refused":
					errno = unix.EPERM
				case "no socket":
					errno = unix.EMFILE
				default:
					errno = unix.EINTR
				}
				if !strings.Contains(log, errno.Error()) {
					t.Errorf("the warning does not carry the kernel's reason (%s):\n%s", errno, log)
				}
				on = false
				lt.fire()
				wantDefaults(t, "the read is made again", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
				if len(lt.pending()) != 0 || len(lt.e.lcpLeaseErr) != 0 {
					t.Errorf("everything is in place: %d retries set, standing errors %v", len(lt.pending()), lt.e.lcpLeaseErr)
				}
			})
		})
	}
}

// A lease that ends while the read fails needs no check of what it removes:
// nothing is said, and nothing is read again.
func TestLCPLeaseFailedReadOfWhatLeavesIsNotSaid(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		failRouteReads(t, 1)
		delete(lt.e.dhcpLeases, w0)
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		wantDefaults(t, "the lease ended")
		if strings.Contains(lt.log.String(), "level=WARN") || len(lt.pending()) != 0 {
			t.Errorf("a failed read of a route that was removed anyway: %d retries set, log:\n%s", len(lt.pending()), lt.log.String())
		}
	})
}

// failAddrReads has the next n reads of the addresses fail, as an interrupted
// dump does.
func failAddrReads(t *testing.T, n int) (reads *int) {
	t.Helper()
	reads = new(int)
	real := lcpAddrList
	lcpAddrList = func(l netlink.Link, f int) ([]netlink.Addr, error) {
		*reads++
		if *reads <= n {
			return nil, unix.EINTR
		}
		return real(l, f)
	}
	t.Cleanup(func() { lcpAddrList = real })
	return reads
}

// The leased address is deleted from the twin by hand, and the one read of the
// addresses that would notice fails. The record is not believed for good: it
// is said, and the timer reads again and puts the address back, with no commit
// and no lease change.
func TestLCPLeaseFailedAddressReadIsSaidAndReadAgain(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		a := netip.MustParsePrefix("192.0.2.50/24")
		lt.lease("w0", a.String(), "")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		if err := netlink.AddrDel(l, &netlink.Addr{IPNet: prefixIPNet(a)}); err != nil {
			t.Fatal(err)
		}
		reads := failAddrReads(t, 1)
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if lt.addrs("w0")[a] {
			t.Fatalf("premise: the read failed, and the address was written all the same")
		}
		if got := lt.e.lcpLeased[w0].addr; got != a {
			t.Errorf("a failed read dropped the address from the record: %v", got)
		}
		if p := lt.pending(); len(p) != 1 || p[0].d != lcpLeaseRetryMin {
			t.Fatalf("after a failed read of the addresses %d retries are set, want one in %s", len(p), lcpLeaseRetryMin)
		}
		log := lt.log.String()
		if strings.Count(log, "level=WARN") != 1 || !strings.Contains(log, "read the addresses of the twins") ||
			!strings.Contains(log, a.String()) || !strings.Contains(log, unix.EINTR.Error()) {
			t.Errorf("want one warning that names the read, the address and the kernel's reason:\n%s", log)
		}
		lt.fire()
		if !lt.addrs("w0")[a] {
			t.Errorf("the address was not put back once the read was made again")
		}
		if *reads != 2 || len(lt.pending()) != 0 || len(lt.e.lcpLeaseErr) != 0 {
			t.Errorf("%d reads, %d retries set, standing errors %v: want 2, none and none", *reads, len(lt.pending()), lt.e.lcpLeaseErr)
		}
	})
}

// The lines of the lease log, each read for what it says.

// logLines is the lines of the twin's log that carry msg.
func (lt *leaseTwin) logLines(msg string) []string {
	var out []string
	for _, l := range strings.Split(lt.log.String(), "\n") {
		if strings.Contains(l, `msg="`+msg+`"`) {
			out = append(out, l)
		}
	}
	return out
}

// A refusal is a warning with a message of its own: a count of the line that
// says the twin follows its lease counts no refusal.
func TestLCPLeaseLogRefusalHasItsOwnMessage(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.m.pairs[1].vif = 4242 // a twin the kernel does not have
		lt.lease("w0", "192.0.2.50/24", "")
		lt.sync()
		if n := len(lt.logLines(lcpLeaseSaysNot)); n != 1 || !strings.Contains(lt.log.String(), "level=WARN") {
			t.Errorf("%d warnings of a refused write, want 1:\n%s", n, lt.log.String())
		}
		if n := len(lt.logLines(lcpLeaseSaysChanged)); n != 0 {
			t.Errorf("a refused write is counted with the changes (%d lines):\n%s", n, lt.log.String())
		}
		if lcpLeaseSaysChanged != "lcp: twin follows the dhcp lease" {
			t.Errorf("lab 574 counts the line %q, and it is now %q", "lcp: twin follows the dhcp lease", lcpLeaseSaysChanged)
		}
	})
}

// A twin whose lease names a router outside its network has a warning
// standing for as long as it has the lease. What it holds still changes, and
// each change is logged.
func TestLCPLeaseLogChangeWhileAWarningStands(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/32", "203.0.113.1")
		lt.sync()
		lt.lease("w0", "192.0.2.51/32", "203.0.113.1")
		lt.sync()
		if n := len(lt.logLines(lcpLeaseSaysNot)); n != 1 {
			t.Fatalf("premise: %d warnings stand, want the one of the router outside the network:\n%s", n, lt.log.String())
		}
		got := lt.logLines(lcpLeaseSaysChanged)
		if len(got) != 2 || !strings.Contains(got[0], "to=192.0.2.50/32") ||
			!strings.Contains(got[1], "from=192.0.2.50/32 to=192.0.2.51/32") {
			t.Errorf("the address came and changed under a standing warning, and the log has %q", got)
		}
	})
}

// A default route the kernel flushed and the re-check wrote again, and an
// address deleted by hand and written again: the record is what it was, and
// the log says what was put back.
func TestLCPLeaseLogSaysWhatWasPutBack(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		lt.sync() // everything in place
		if got := lt.logLines(lcpLeaseSaysBack); len(got) != 0 {
			t.Fatalf("nothing was put back yet: %q", got)
		}
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkSetDown(l)
		_ = netlink.LinkSetUp(l)
		wantDefaults(t, "premise: the kernel flushed the default")
		lt.e.lcpLeaseRecheck(lt.m)
		wantDefaults(t, "after the re-check", "via 192.0.2.1 dev lcp-w0 proto 16 metric 254")
		got := lt.logLines(lcpLeaseSaysBack)
		if len(got) != 1 || !strings.Contains(got[0], "level=INFO") || !strings.Contains(got[0], "router=192.0.2.1") || !strings.Contains(got[0], `addr=""`) {
			t.Errorf("the route was put back, and the log has %q", got)
		}
		a := netip.MustParsePrefix("192.0.2.50/24")
		if err := netlink.AddrDel(l, &netlink.Addr{IPNet: prefixIPNet(a)}); err != nil {
			t.Fatal(err)
		}
		lt.sync()
		got = lt.logLines(lcpLeaseSaysBack)
		if len(got) != 2 || !strings.Contains(got[1], "addr=192.0.2.50/24") || !strings.Contains(got[1], "router=192.0.2.1") {
			t.Errorf("the address and the route that went with it were put back, and the log has %q", got)
		}
		if n := len(lt.logLines(lcpLeaseSaysChanged)); n != 1 {
			t.Errorf("the record changed once, when the lease came, and %d changes are logged:\n%s", n, lt.log.String())
		}
	})
}

// A renewal that moves only the router says which router it was and is, and a
// twin with no lease says nothing at all.
func TestLCPLeaseLogNamesTheRouter(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t, "w0", "w1") // w1 has dhcp and no lease
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		lt.lease("w0", "192.0.2.50/24", "192.0.2.2")
		lt.sync()
		lt.sync()
		got := lt.logLines(lcpLeaseSaysChanged)
		if len(got) != 2 {
			t.Fatalf("the lease came and its router moved: want 2 lines, the log has %q", got)
		}
		if !strings.Contains(got[0], `router-from="" router-to=192.0.2.1`) {
			t.Errorf("the first line does not name the router: %s", got[0])
		}
		if !strings.Contains(got[1], "from=192.0.2.50/24 to=192.0.2.50/24") || !strings.Contains(got[1], "router-from=192.0.2.1 router-to=192.0.2.2") {
			t.Errorf("the line of the router's move does not say from where to where: %s", got[1])
		}
		// A default that leaves is a change like any other, and named.
		lt.eff.Interfaces["w0"].DHCP.NoDefaultRoute = true
		lt.sync()
		wantDefaults(t, "no-default-route")
		if got = lt.logLines(lcpLeaseSaysChanged); len(got) != 3 || !strings.Contains(got[2], `router-from=192.0.2.2 router-to=""`) {
			t.Errorf("the default was taken off the twin, and the log has %q", got)
		}
		if strings.Contains(lt.log.String(), "iface=w1") {
			t.Errorf("a twin with no lease is in the log:\n%s", lt.log.String())
		}
	})
}

// Two tables of teraplane in one table of the kernel: which lease has the
// kernel's default route.

// twoTables is twins of main's interface and red's, both with dhcp. red has no
// kernel VRF, so its twin sits in the kernel's main table.
func twoTables(t *testing.T, inMain, inRed string) *leaseTwin {
	t.Helper()
	lt := newLeaseTwin(t, inMain, inRed)
	lt.live()
	lt.eff.Interfaces[inRed].Table = "red"
	lt.m.pairs[2].table = "red"
	lt.lease(inMain, "192.0.2.50/24", "192.0.2.1")
	lt.lease(inRed, "198.51.100.50/24", "198.51.100.1")
	return lt
}

// The kernel's main table is teraplane's main: its lease has the default
// there, whatever the interface of another table is called. The other table's
// twin keeps its address, is told once what to do, and nothing is retried.
func TestLCPLeaseKernelMainDefaultIsTableMains(t *testing.T) {
	for _, red := range []string{"m0", "bond0", "z"} { // before w by name (an interface, a bond), and after it
		t.Run("red is "+red, func(t *testing.T) {
			inOwnNetns(t, func() {
				lt := twoTables(t, "w", red)
				for i := 0; i < 3; i++ {
					lt.sync()
				}
				wantDefaults(t, "main's lease and red's in the kernel's main table", "via 192.0.2.1 dev lcp-w proto 16 metric 254")
				if !lt.addrs(red)[netip.MustParsePrefix("198.51.100.50/24")] {
					t.Errorf("red's twin has no address")
				}
				warns := lt.logLines(lcpLeaseSaysNot)
				if len(warns) != 1 || !strings.Contains(warns[0], "iface="+red) || !strings.Contains(warns[0], "table red is in the RIB and not in the kernel") ||
					!strings.Contains(warns[0], "the one selected for it is table main's, on lcp-w") || !strings.Contains(warns[0], "ip link set lcp-"+red+" master <vrf>") {
					t.Errorf("want one warning for red's twin that says where the default is and what to do, the log has %q", warns)
				}
				if len(lt.timers) != 0 {
					t.Errorf("%d retries were set for something no retry mends", len(lt.timers))
				}
			})
		})
	}
}

// Main's lease ends: red's is the only one in the kernel's main table and
// gives the default, and that is said. Main's lease comes back: the default
// returns to it.
func TestLCPLeaseKernelMainDefaultPassesOnAndReturns(t *testing.T) {
	inOwnNetns(t, func() {
		lt := twoTables(t, "w", "m0")
		lt.sync()
		wantDefaults(t, "both leases", "via 192.0.2.1 dev lcp-w proto 16 metric 254")
		clock := time.Now()
		real := lcpNow
		lcpNow = func() time.Time { return clock }
		defer func() { lcpNow = real }()
		was := lt.e.dhcpLeases[config.LogicalIf{Device: "w"}]
		delete(lt.e.dhcpLeases, config.LogicalIf{Device: "w"})
		clock = clock.Add(2 * lcpLeaseWarnEvery)
		lt.log.Reset()
		lt.sync()
		lt.sync()
		wantDefaults(t, "main's lease ended", "via 198.51.100.1 dev lcp-m0 proto 16 metric 254")
		warns := lt.logLines(lcpLeaseSaysNot)
		if len(warns) != 1 || !strings.Contains(warns[0], "iface=m0") || !strings.Contains(warns[0], "table red is selected as the default route of kernel table 254") ||
			!strings.Contains(warns[0], "ip link set lcp-m0 master <vrf>") {
			t.Errorf("red's lease gives the kernel's main table its default: want that said once, the log has %q", warns)
		}
		lt.e.dhcpLeases[config.LogicalIf{Device: "w"}] = was
		lt.sync()
		wantDefaults(t, "main's lease is back", "via 192.0.2.1 dev lcp-w proto 16 metric 254")
		if !lt.addrs("m0")[netip.MustParsePrefix("198.51.100.50/24")] {
			t.Errorf("red's twin lost its address with the default")
		}
		if len(lt.timers) != 0 {
			t.Errorf("%d retries were set", len(lt.timers))
		}
	})
}

// With red's twin in a kernel VRF nothing meets: each lease has the default of
// its own kernel table, and nothing is said.
func TestLCPLeaseKernelVRFKeepsTablesApart(t *testing.T) {
	inOwnNetns(t, func() {
		if err := netlink.LinkAdd(&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "red"}, Table: 100}); err != nil {
			t.Skipf("no VRF in this kernel: %v", err)
		}
		vrf, _ := netlink.LinkByName("red")
		_ = netlink.LinkSetUp(vrf)
		lt := twoTables(t, "w", "m0")
		l, _ := netlink.LinkByName("lcp-m0")
		if err := netlink.LinkSetMasterByIndex(l, vrf.Attrs().Index); err != nil {
			t.Fatal(err)
		}
		lt.m.pairs[2].vrfTable = 100
		lt.sync()
		wantDefaults(t, "the kernel's main table", "via 192.0.2.1 dev lcp-w proto 16 metric 254")
		rs, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: 100}, netlink.RT_FILTER_TABLE)
		if !slices.ContainsFunc(rs, func(r netlink.Route) bool {
			return r.Gw != nil && r.Gw.String() == "198.51.100.1" && r.Priority == lcpDHCPMetric && r.LinkIndex == l.Attrs().Index
		}) {
			t.Errorf("red's default is not in its VRF's table 100: %v", rs)
		}
		if strings.Contains(lt.log.String(), "level=WARN") {
			t.Errorf("two leases in two kernel tables, and a warning:\n%s", lt.log.String())
		}
	})
}

// A retry that fired and waits for the engine lock is not the retry any more
// once a sync ended it and a later refusal set another: when it gets the lock
// it leaves the new one alone, and sets no third.
func TestLCPLeaseRetryThatWasReplacedLeavesTheNewOne(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		refused := true
		refuseAddrAdd(t, &refused)
		lt.lease("w0", "192.0.2.50/24", "")
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if len(lt.pending()) != 1 {
			t.Fatalf("premise: %d retries set after a refused write, want 1", len(lt.pending()))
		}
		first := lt.timers[0] // it fires now, and waits for the lock
		refused = false
		lt.e.mu.Lock()
		lt.sync() // a commit, say: everything is written, and the retry ended
		lt.e.mu.Unlock()
		if !first.stopped || lt.e.lcpLeaseRetry != nil {
			t.Fatalf("premise: the sync that wrote everything did not end the retry")
		}
		refused = true
		lt.lease("w0", "192.0.2.51/24", "") // a renewal, refused in its turn
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if len(lt.timers) != 2 || lt.timers[1].stopped {
			t.Fatalf("premise: the second refusal did not set a retry of its own (%d set in all)", len(lt.timers))
		}
		second := lt.timers[1]
		first.f() // the first gets the lock at last
		if len(lt.timers) != 2 {
			t.Errorf("the replaced retry set a third (%d in all)", len(lt.timers))
		}
		if lt.e.lcpLeaseRetry != lcpTimer(second) || second.stopped {
			t.Errorf("the replaced retry did not leave the new one as the one that is set")
		}
		if lt.e.lcpLeaseRetryIn != lcpLeaseRetryMin {
			t.Errorf("the wait is %s, want the new retry's %s untouched", lt.e.lcpLeaseRetryIn, lcpLeaseRetryMin)
		}
	})
}

// What is to be removed and is not there any more is removed: the kernel's "no
// such address" and "no such route" end the matter, and nothing is retried.
func TestLCPLeaseRemovingWhatIsGoneIsNoFailure(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.live()
		a := netip.MustParsePrefix("192.0.2.50/24")
		lt.lease("w0", a.String(), "192.0.2.1")
		lt.sync()
		noAddr, noRoute := true, true
		refuseAddrDel(t, &noAddr)
		refuseRouteDel(t, &noRoute)
		delete(lt.e.dhcpLeases, w0)
		lt.e.mu.Lock()
		lt.sync()
		lt.e.mu.Unlock()
		if len(lt.e.lcpLeaseStale[w0]) != 2 {
			t.Fatalf("premise: to remove %v, want the address and the route", lt.e.lcpLeaseStale)
		}
		// Somebody removes both by hand before the retry.
		l, _ := netlink.LinkByName("lcp-w0")
		if err := netlink.AddrDel(l, &netlink.Addr{IPNet: prefixIPNet(a)}); err != nil {
			t.Fatal(err)
		}
		wantDefaults(t, "premise: the route went with the address")
		// The kernel's own answers, through the seams that were refusing.
		var answers []error
		realA, realR := lcpLeaseAddrDel, lcpLeaseRouteDel
		lcpLeaseAddrDel = func(l netlink.Link, x *netlink.Addr) error {
			err := realA(l, x)
			answers = append(answers, err)
			return err
		}
		lcpLeaseRouteDel = func(r *netlink.Route) error {
			err := realR(r)
			answers = append(answers, err)
			return err
		}
		defer func() { lcpLeaseAddrDel, lcpLeaseRouteDel = realA, realR }()
		noAddr, noRoute = false, false
		lt.log.Reset()
		lt.fire()
		if len(answers) != 2 || !slices.ContainsFunc(answers, func(err error) bool { return errors.Is(err, unix.ESRCH) }) ||
			!slices.ContainsFunc(answers, func(err error) bool { return errors.Is(err, unix.EADDRNOTAVAIL) }) {
			t.Fatalf("premise: the kernel answered the two removals with %v, want no such route and no such address", answers)
		}
		for _, s := range lt.e.lcpLeaseStale[w0] {
			if s.addr.IsValid() {
				t.Errorf("an address that is not there is still to be removed: %v", s.addr)
			}
			if s.router.IsValid() {
				t.Errorf("a route that is not there is still to be removed: via %v", s.router)
			}
		}
		if len(lt.pending()) != 0 || strings.Contains(lt.log.String(), "level=WARN") {
			t.Errorf("%d retries set, and the log has:\n%s", len(lt.pending()), lt.log.String())
		}
	})
}
