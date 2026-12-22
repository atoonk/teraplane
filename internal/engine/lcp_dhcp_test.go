package engine

import (
	"bytes"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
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
}

func newLeaseTwin(t *testing.T, names ...string) *leaseTwin {
	t.Helper()
	lt := &leaseTwin{t: t, e: &Engine{dhcpLeases: map[config.LogicalIf]dhcp.Lease{}}, log: &bytes.Buffer{}}
	lt.m = &lcpManager{pairs: map[uint16]*lcpPair{}, byVif: map[int]*lcpPair{},
		log: slog.New(slog.NewTextHandler(lt.log, &slog.HandlerOptions{Level: slog.LevelInfo}))}
	lt.eff = &config.Config{Interfaces: map[string]*config.Interface{}}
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
		if n := strings.Count(lt.log.String(), "twin follows the dhcp lease"); n != 1 {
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
		if strings.Contains(lt.log.String(), "level=WARN") {
			t.Errorf("the second default route was tried and refused:\n%s", lt.log.String())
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
	m.byVif[7].leaseRoute.Store(true) // a lease put its default route on this twin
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
		// Another DHCP client's default (metric 1024) is a daemon's route as before.
		"another metric": {Type: unix.RTM_NEWROUTE, Route: v4(7, 1024)},
		// A twin no lease put a route on is not ours to speak for.
		"another twin": {Type: unix.RTM_NEWROUTE, Route: v4(8, lcpDHCPMetric)},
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

func TestLCPLeaseDefaultBackAfterLinkFlap(t *testing.T) {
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

// A sync that finds everything in place reads the kernel twice and writes
// nothing: no event for a daemon watching the twin.
func TestLCPLeaseVerifyReadsOnly(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		addrDumps, routeDumps := 0, 0
		realA, realR := lcpAddrList, lcpRouteList
		lcpAddrList = func(l netlink.Link, f int) ([]netlink.Addr, error) { addrDumps++; return realA(l, f) }
		lcpRouteList = func(f int, r *netlink.Route, m uint64) ([]netlink.Route, error) { routeDumps++; return realR(f, r, m) }
		defer func() { lcpAddrList, lcpRouteList = realA, realR }()
		lt.sync()
		if addrDumps != 1 || routeDumps != 1 {
			t.Errorf("a sync with nothing to write read %d address dumps and %d route dumps, want 1 and 1", addrDumps, routeDumps)
		}
		delete(lt.e.dhcpLeases, w0)
		lt.sync()
		addrDumps, routeDumps = 0, 0
		lt.sync()
		if addrDumps != 0 || routeDumps != 0 {
			t.Errorf("with no lease and nothing recorded a sync read the kernel: %d and %d", addrDumps, routeDumps)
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

func TestLCPLeaseLinkUpPutsTheDefaultBack(t *testing.T) {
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

func TestLCPLeaseTwinDeletedOutside(t *testing.T) {
	inOwnNetns(t, func() {
		lt := newLeaseTwin(t)
		lt.lease("w0", "192.0.2.50/24", "192.0.2.1")
		lt.sync()
		l, _ := netlink.LinkByName("lcp-w0")
		_ = netlink.LinkDel(l)
		lt.m.pairs[1].gone, lt.m.pairs[1].noKTable = true, true // lcpTwinGone
		lt.sync()
		if len(lt.e.lcpLeased) != 0 {
			t.Errorf("the engine still records %v for a twin that is gone", lt.e.lcpLeased)
		}
		if strings.Contains(lt.log.String(), "level=WARN") {
			t.Errorf("a twin that is gone was blamed for its kernel table:\n%s", lt.log.String())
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

// The three places that write the twins, each reached the way the engine
// reaches it: the bell (dhcpSync), a commit's end (syncLinuxCPAttrsLocked) and
// a failed commit's undo (revert).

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

// dhTwin puts a twin of interface a in the engine of the rig, in the current
// namespace.
func dhTwin(t *testing.T, g *acRig) *leaseTwin {
	t.Helper()
	// The bell's goroutine would run in another namespace than this test's
	// thread: the test rings it itself (dhLeased).
	was := lcpAsync
	lcpAsync = func(func()) {}
	t.Cleanup(func() { lcpAsync = was })
	lt := &leaseTwin{t: t, e: g.e, eff: g.e.active.Load().Effective, log: &bytes.Buffer{}}
	lt.m = newLCPManager(g.e, slog.New(slog.NewTextHandler(lt.log, nil)))
	lt.addTwin(0, "a")
	g.e.mu.Lock()
	g.e.lcp = lt.m
	g.e.mu.Unlock()
	t.Cleanup(func() { g.e.mu.Lock(); g.e.lcp = nil; g.e.mu.Unlock() })
	return lt
}

// dhLeased commits dhcp on a and has the lease in the engine, written to the
// twin by the bell's path, called here where the namespace is this one.
func dhLeased(t *testing.T, g *acRig, lt *leaseTwin) {
	t.Helper()
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatalf("commit adding dhcp: %v", err)
	}
	vrWait(t, "the runner's lease", func() bool { return len(g.r.DHCPLeases()) > 0 })
	g.e.dhcpSync()
	if h := lt.addrs("a"); !h[dhLeaseA] {
		t.Fatalf("the bell did not give the twin its lease: the twin holds %v, want %s", h, dhLeaseA)
	}
}

func TestLCPLeaseWrittenByTheBell(t *testing.T) {
	inOwnNetns(t, func() {
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		lt := dhTwin(t, g)
		dhLeased(t, g, lt)
		wantDefaults(t, "after the bell", "via "+dhRouter(dhLeaseA).String()+" dev lcp-a proto 16 metric 254")
	})
}

// A commit that deletes dhcp takes the address from the twin when it stands,
// and one that fails leaves it, without a moment where it is gone: the
// runner's undo gives the lease back, and a delete then an add is a route
// flap to every daemon that watches the twin.
func TestLCPLeaseFollowsTheCommit(t *testing.T) {
	inOwnNetns(t, func() {
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		lt := dhTwin(t, g)
		dhLeased(t, g, lt)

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
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		lt := dhTwin(t, g)
		dhLeased(t, g, lt)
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
