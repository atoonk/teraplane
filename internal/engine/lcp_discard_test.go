package engine

import (
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/rib"
)

// kdiscard is a kernel route of a discard type as the kernel reports it: with
// no device for IPv4, and on lo (ifindex 1) for IPv6.
func kdiscard(pfx string, typ int, proto netlink.RouteProtocol) netlink.Route {
	_, dst, _ := net.ParseCIDR(pfx)
	r := netlink.Route{Dst: dst, Type: typ, Protocol: proto, Family: netlink.FAMILY_V4, Table: unix.RT_TABLE_MAIN}
	if dst.IP.To4() == nil {
		r.Family, r.LinkIndex, r.Priority = netlink.FAMILY_V6, 1, 1024
	}
	return r
}

func blackhole() netlink.Route { return kdiscard(mpfx, unix.RTN_BLACKHOLE, unix.RTPROT_BGP) }

// candsIn is lcpCands for one table.
func candsIn(e *Engine, table, pfx string) []string {
	want := netip.MustParsePrefix(pfx)
	var out []string
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, en := range e.rib.Candidates(table) {
		if en.Prefix != want {
			continue
		}
		if en.Kind == rib.KindDiscard {
			out = append(out, en.Source+" discard")
		} else {
			out = append(out, en.Source+" via "+en.NextHop.String())
		}
	}
	return out
}

func rang(m *lcpManager) (string, bool) {
	select {
	case why := <-m.sweepTrig:
		return why, true
	default:
		return "", false
	}
}

// TestLCPDiscardImport: a blackhole, unreachable or prohibit route in the
// kernel table the twins use becomes a discard route, of either family, under
// the source its protocol gives it; and goes when the kernel deletes it.
func TestLCPDiscardImport(t *testing.T) {
	for name, typ := range map[string]int{
		"blackhole": unix.RTN_BLACKHOLE, "unreachable": unix.RTN_UNREACHABLE, "prohibit": unix.RTN_PROHIBIT,
	} {
		for _, pfx := range []string{"198.51.100.0/24", "2001:db8:51::/48"} {
			for proto, want := range map[netlink.RouteProtocol]string{
				unix.RTPROT_BGP: "lcp discard", unix.RTPROT_ZEBRA: "lcp discard",
				unix.RTPROT_STATIC: "lcp-static discard", unix.RTPROT_BOOT: "lcp-static discard",
			} {
				t.Run(name+" "+pfx+" "+proto.String(), func(t *testing.T) {
					e, m, _ := lcpImportRig(t)
					r := kdiscard(pfx, typ, proto)
					e.lcpRoutes(m, []netlink.RouteUpdate{kadd(r)})
					if got := lcpCands(e, pfx); !sameStrings(got, []string{want}) {
						t.Fatalf("the RIB holds %v, want [%s]", got, want)
					}
					if n := claims(m, pfx); n != 1 {
						t.Fatalf("%d pairs claim the route, want 1", n)
					}
					e.lcpRoutes(m, []netlink.RouteUpdate{kdel(r)})
					if got := lcpCands(e, pfx); len(got) != 0 {
						t.Fatalf("after the kernel deleted it the RIB holds %v", got)
					}
					if n := claims(m, pfx); n != 0 {
						t.Fatalf("%d pairs still claim the route", n)
					}
				})
			}
		}
	}
}

// TestLCPDiscardIsInstalledAsADrop: the route is not only on record: the RIB
// resolves it to a drop, which is what reaches the dataplane.
func TestLCPDiscardIsInstalledAsADrop(t *testing.T) {
	e, m, _ := lcpImportRig(t)
	e.lcpRoutes(m, []netlink.RouteUpdate{kadd(blackhole())})
	e.mu.Lock()
	defer e.mu.Unlock()
	en, ok := e.rib.Candidate("main", netip.MustParsePrefix(mpfx), lcpSourceDynamic)
	if !ok || en.Kind != rib.KindDiscard || !en.Drop || en.Status != rib.StatusActive {
		t.Fatalf("candidate %+v (found %v): want an active discard that drops", en, ok)
	}
}

// TestLCPDiscardSkipped: what is deliberately not imported.
func TestLCPDiscardSkipped(t *testing.T) {
	t.Run("a throw route", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(kdiscard(mpfx, unix.RTN_THROW, unix.RTPROT_BGP))})
		wantCands(t, e, "after a throw route")
	})
	t.Run("the kernel's own", func(t *testing.T) {
		// `unreachable default dev lo proto kernel metric 4294967295` is in
		// every IPv6 table.
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(kdiscard("2001:db8:51::/48", unix.RTN_UNREACHABLE, unix.RTPROT_KERNEL))})
		if got := lcpCands(e, "2001:db8:51::/48"); len(got) != 0 {
			t.Fatalf("imported a route of the kernel's own: %v", got)
		}
	})
	t.Run("a table no twin uses", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		r := blackhole()
		r.Table = 100
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(r)})
		wantCands(t, e, "after a blackhole in kernel table 100")
	})
	for _, pfx := range []string{"0.0.0.0/0", "::/0"} {
		t.Run("a discard default route "+pfx, func(t *testing.T) {
			// The kernel's VRF notes have the operator add one to every VRF
			// table. Imported, it would beat a default learned natively.
			e, m, _ := lcpImportRig(t)
			r := kdiscard(pfx, unix.RTN_UNREACHABLE, unix.RTPROT_BOOT)
			r.Priority = 4278198272
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(r)})
			if got := lcpCands(e, pfx); len(got) != 0 {
				t.Fatalf("imported: %v", got)
			}
		})
	}
	t.Run("a discard default route replacing a gateway default ends it", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(kroute("0.0.0.0/0"))})
		e.lcpRoutes(m, []netlink.RouteUpdate{replaced(kdiscard("0.0.0.0/0", unix.RTN_UNREACHABLE, unix.RTPROT_BGP))})
		if got := lcpCands(e, "0.0.0.0/0"); len(got) != 0 {
			t.Fatalf("the replaced default route is still imported: %v", got)
		}
	})
}

// TestLCPDiscardReplacesAndIsReplaced: what BIRD does when a next hop stops
// resolving and resolves again, and what an operator does to blackhole a
// prefix under attack. The kernel announces each as a replace with no
// deletion, and the two routes are on different pairs' books when the
// gateway route leaves by a twin that is not the table's first.
func TestLCPDiscardReplacesAndIsReplaced(t *testing.T) {
	for name, vif := range map[string]int{"the first twin": 77, "another twin": 78} {
		t.Run("gateway route on "+name, func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			secondPair(m, "main")
			gw := daemonRoute()
			gw.LinkIndex = vif
			bh := blackhole()
			bh.Priority = gw.Priority
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(gw)})
			for round := 0; round < 3; round++ {
				e.lcpRoutes(m, []netlink.RouteUpdate{replaced(bh)})
				wantCands(t, e, "replaced by a blackhole", "lcp discard")
				if n := claims(m, mpfx); n != 1 {
					t.Fatalf("round %d: %d pairs claim the prefix after the blackhole, want 1", round, n)
				}
				e.lcpRoutes(m, []netlink.RouteUpdate{replaced(gw)})
				wantCands(t, e, "replaced by the gateway route", viaBGP)
				if n := claims(m, mpfx); n != 1 {
					t.Fatalf("round %d: %d pairs claim the prefix after the gateway route, want 1", round, n)
				}
			}
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(gw)})
			wantCands(t, e, "after the daemon withdrew")
		})
	}
	t.Run("by hand over a daemon's route", func(t *testing.T) {
		// `ip route replace blackhole P` is proto boot: the daemon's
		// candidate must go, not sit beside the discard.
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
		bh := kdiscard(mpfx, unix.RTN_BLACKHOLE, unix.RTPROT_BOOT)
		bh.Priority = daemonRoute().Priority
		e.lcpRoutes(m, []netlink.RouteUpdate{replaced(bh)})
		wantCands(t, e, "after the replace", "lcp-static discard")
	})
}

// TestLCPDiscardAmongMetrics: a discard route is one of the kernel's routes
// for its prefix like any other, used when its metric is the lowest and held
// in reserve when it is not. A floating blackhole behind a daemon's route is
// how an aggregate is kept from following the default route when the daemon
// goes.
func TestLCPDiscardAmongMetrics(t *testing.T) {
	floatingBH := func() netlink.Route {
		r := kdiscard(mpfx, unix.RTN_BLACKHOLE, unix.RTPROT_STATIC)
		r.Priority = 200
		return r
	}
	for name, order := range map[string][]netlink.Route{
		"daemon first":    {daemonRoute(), floatingBH()},
		"blackhole first": {floatingBH(), daemonRoute()},
	} {
		t.Run(name, func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			for _, r := range order {
				e.lcpRoutes(m, []netlink.RouteUpdate{kadd(r)})
			}
			wantCands(t, e, "with both", viaBGP)
			if got := shadowMetrics(m, mpfx); !reflect.DeepEqual(got, []int{200}) {
				t.Fatalf("held in reserve: metrics %v, want [200]", got)
			}
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
			wantCands(t, e, "after the daemon withdrew", "lcp-static discard")
			// And back: the discard, now the route in use, is demoted, which
			// reads it back from the RIB (lcpRouteOf).
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
			wantCands(t, e, "after the daemon came back", viaBGP)
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
			wantCands(t, e, "after the daemon withdrew again", "lcp-static discard")
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(floatingBH())})
			wantCands(t, e, "after both went")
			if n, sh := claims(m, mpfx), shadowMetrics(m, mpfx); n != 0 || len(sh) != 0 {
				t.Fatalf("left behind: %d claims, reserve %v", n, sh)
			}
		})
	}
	t.Run("a blackhole at the lower metric wins", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		rtbh := blackhole()
		rtbh.Priority = 5
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(rtbh)})
		wantCands(t, e, "with both", "lcp discard")
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(rtbh)})
		wantCands(t, e, "after the blackhole went", viaBGP)
	})
}

// TestLCPDiscardSurvivesAReRead: the re-read withdraws what the kernel no
// longer holds, and a discard route has no device for it to be found by.
func TestLCPDiscardSurvivesAReRead(t *testing.T) {
	e, m, p := lcpImportRig(t)
	other := kdiscard("2001:db8:51::/48", unix.RTN_UNREACHABLE, unix.RTPROT_BGP)
	e.lcpRoutes(m, []netlink.RouteUpdate{kadd(blackhole()), kadd(other), kupdate(unix.RTM_NEWROUTE, "192.0.2.0/24")})
	dump := []netlink.Route{blackhole(), other, kroute("192.0.2.0/24")}
	if _, removed := e.lcpReconcileRoutes(m, dump, dump); removed != 0 {
		t.Fatalf("a re-read of an unchanged kernel withdrew %d routes", removed)
	}
	want := []string{"192.0.2.0/24", "198.51.100.0/28", "2001:db8:51::/48"}
	if r, ps := imported(e, m, p); !sameStrings(r, want) || !sameStrings(ps, want) {
		t.Fatalf("after the re-read: RIB %v, pair %v; want %v", r, ps, want)
	}
	// The kernel dropped the blackhole and said nothing.
	dump = []netlink.Route{other, kroute("192.0.2.0/24")}
	if _, removed := e.lcpReconcileRoutes(m, dump, dump); removed != 1 {
		t.Fatalf("the re-read withdrew %d routes, want the 1 the kernel no longer has", removed)
	}
	wantCands(t, e, "after the kernel lost the blackhole")
	// And one it gained silently is picked up.
	dump = []netlink.Route{blackhole(), other, kroute("192.0.2.0/24")}
	e.lcpReconcileRoutes(m, dump, dump)
	wantCands(t, e, "after the kernel had it again", "lcp discard")
}

// TestLCPDiscardTable: the table a discard route lands in is the one the
// twins of its kernel table are in.
func TestLCPDiscardTable(t *testing.T) {
	t.Run("twins of one kernel table in two tables: not imported", func(t *testing.T) {
		e, m, _ := lcpImportRigBlue(t)
		secondPair(m, "blue")
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(blackhole())})
		wantCands(t, e, "with the twins of kernel table main in main and blue")
		// A replace by one still ends the route it replaced.
		gw := daemonRoute()
		bh := blackhole()
		bh.Priority = gw.Priority
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(blackhole()), kadd(gw), replaced(bh)})
		wantCands(t, e, "after a replace by a blackhole that cannot be placed")
	})
	t.Run("a twin in a kernel VRF takes that VRF's table", func(t *testing.T) {
		defer func(f func(int) (uint32, bool)) { lcpMasterTable = f }(lcpMasterTable)
		lcpMasterTable = func(ifindex int) (uint32, bool) {
			if ifindex == 9 {
				return 1001, true
			}
			return 0, true // a bridge
		}
		e, m, _ := lcpImportRigBlue(t)
		q := secondPair(m, "blue")
		inVRF := blackhole()
		inVRF.Table = 1001
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(blackhole()), kadd(inVRF)})
		wantCands(t, e, "before the twin is enslaved")
		if _, ok := rang(m); ok {
			t.Fatal("a re-read was asked for with nothing changed")
		}
		// `ip link set lcp-wan master vrf-blue`
		e.lcpLink(m, twinLink(78, 9))
		if _, ok := rang(m); !ok {
			t.Fatal("a twin entering a kernel VRF asked for no re-read, with discard routes in the kernel")
		}
		dump := []netlink.Route{blackhole(), inVRF}
		e.lcpReconcileRoutes(m, dump, dump)
		if got := candsIn(e, "main", mpfx); !sameStrings(got, []string{"lcp discard"}) {
			t.Fatalf("table main holds %v, want the blackhole of kernel table main", got)
		}
		if got := candsIn(e, "blue", mpfx); !sameStrings(got, []string{"lcp discard"}) {
			t.Fatalf("table blue holds %v, want the blackhole of the VRF's table", got)
		}
		// The VRF's route goes: only blue's does.
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(inVRF)})
		if main, blue := candsIn(e, "main", mpfx), candsIn(e, "blue", mpfx); len(main) != 1 || len(blue) != 0 {
			t.Fatalf("after the VRF's blackhole went: main %v, blue %v", main, blue)
		}
		// Released from the VRF, the twins share kernel table main again and
		// nothing says which table its blackhole is for.
		e.lcpLink(m, twinLink(78, 0))
		if _, ok := rang(m); !ok {
			t.Fatal("a twin leaving its kernel VRF asked for no re-read")
		}
		dump = []netlink.Route{blackhole()}
		e.lcpReconcileRoutes(m, dump, dump)
		wantCands(t, e, "after the twin left the VRF")
		// Enslaved to something that is not a VRF, it has no table at all.
		e.lcpLink(m, twinLink(78, 12))
		rang(m)
		e.lcpReconcileRoutes(m, dump, dump)
		if got := candsIn(e, "main", mpfx); !sameStrings(got, []string{"lcp discard"}) {
			t.Fatalf("with the other twin in a bridge, table main holds %v", got)
		}
		_ = q
	})
	t.Run("a master that cannot be read is asked for again", func(t *testing.T) {
		defer func(f func(int) (uint32, bool)) { lcpMasterTable = f }(lcpMasterTable)
		calls, known := 0, false
		lcpMasterTable = func(int) (uint32, bool) { calls++; return 1001, known }
		e, m, p := lcpImportRig(t)
		e.lcpLink(m, twinLink(77, 9))
		if p.kernelTable() != 0 {
			t.Fatalf("kernel table %d for a twin whose master could not be read, want none", p.kernelTable())
		}
		known = true
		e.lcpLink(m, twinLink(77, 9))
		if calls != 2 || p.kernelTable() != 1001 {
			t.Fatalf("after the second update: %d lookups, kernel table %d; want 2 and 1001", calls, p.kernelTable())
		}
		e.lcpLink(m, twinLink(77, 9))
		if calls != 2 {
			t.Fatalf("an unchanged master was looked up again (%d lookups)", calls)
		}
	})
	t.Run("no discard routes, no re-read", func(t *testing.T) {
		// The re-read is a pass over every route the kernel holds.
		defer func(f func(int) (uint32, bool)) { lcpMasterTable = f }(lcpMasterTable)
		lcpMasterTable = func(int) (uint32, bool) { return 1001, true }
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
		e.lcpLink(m, twinLink(77, 9))
		if why, ok := rang(m); ok {
			t.Fatalf("asked for a re-read: %s", why)
		}
	})
}

// twinLink is the link update the kernel sends for a twin, up, with a master.
func twinLink(ifindex, master int) netlink.LinkUpdate {
	l := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Index: ifindex, MasterIndex: master,
		RawFlags: unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP}}
	u := netlink.LinkUpdate{Link: l}
	u.Header.Type = unix.RTM_NEWLINK
	return u
}

// TestLCPDiscardFollowsItsTwins: the discard routes are on the books of the
// table's first twin. When that twin is deleted or moved, they belong to the
// next, or to nobody.
func TestLCPDiscardFollowsItsTwins(t *testing.T) {
	dump := []netlink.Route{blackhole()}
	t.Run("the first twin is deleted", func(t *testing.T) {
		e, m, p := lcpImportRig(t)
		q := secondPair(m, "main")
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(blackhole())})
		if _, ok := p.routes[netip.MustParsePrefix(mpfx)]; !ok {
			t.Fatal("setup: the twin with the lowest ifindex does not hold the route")
		}
		e.lcpTwinGone(m, p)
		if _, ok := rang(m); !ok {
			t.Fatal("the twin that held the discard routes went, and no re-read was asked for")
		}
		e.lcpReconcileRoutes(m, dump, dump)
		wantCands(t, e, "after the re-read", "lcp discard")
		if _, ok := q.routes[netip.MustParsePrefix(mpfx)]; !ok || claims(m, mpfx) != 1 {
			t.Fatalf("the remaining twin does not hold the route alone (%d claims)", claims(m, mpfx))
		}
		// The kernel deletes it: found on the twin that holds it now.
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(blackhole())})
		wantCands(t, e, "after the kernel deleted it")
	})
	t.Run("the only twin moves to another table", func(t *testing.T) {
		e, m, p := lcpImportRigBlue(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(blackhole())})
		e.mu.Lock()
		e.rehomeLCPRoutesLocked(m, p, "blue")
		e.mu.Unlock()
		if got := candsIn(e, "blue", mpfx); !sameStrings(got, []string{"lcp discard"}) {
			t.Fatalf("table blue holds %v after the move, want the discard", got)
		}
		if got := candsIn(e, "main", mpfx); len(got) != 0 {
			t.Fatalf("table main still holds %v", got)
		}
		if _, ok := rang(m); !ok {
			t.Fatal("no re-read was asked for")
		}
		if _, removed := e.lcpReconcileRoutes(m, dump, dump); removed != 0 {
			t.Fatalf("the re-read withdrew %d routes", removed)
		}
		if got := candsIn(e, "blue", mpfx); !sameStrings(got, []string{"lcp discard"}) {
			t.Fatalf("table blue holds %v after the re-read", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(blackhole())})
		wantCands(t, e, "after the kernel deleted it")
	})
	t.Run("one of two twins moves to another table", func(t *testing.T) {
		e, m, p := lcpImportRigBlue(t)
		q := secondPair(m, "main")
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(blackhole())})
		e.mu.Lock()
		e.rehomeLCPRoutesLocked(m, p, "blue")
		e.mu.Unlock()
		rang(m)
		e.lcpReconcileRoutes(m, dump, dump)
		wantCands(t, e, "with the twins of kernel table main in two tables")
		// And back: imported again.
		e.mu.Lock()
		e.rehomeLCPRoutesLocked(m, p, "main")
		e.mu.Unlock()
		rang(m)
		e.lcpReconcileRoutes(m, dump, dump)
		if got := candsIn(e, "main", mpfx); !sameStrings(got, []string{"lcp discard"}) {
			t.Fatalf("table main holds %v once the twins share a table again", got)
		}
		_ = q
	})
}

// TestEphemeralDiscardValidation: a discard route with a next hop is a caller
// that built its route wrong.
func TestEphemeralDiscardValidation(t *testing.T) {
	pfx := netip.MustParsePrefix(mpfx)
	if en, err := ephEntry(EphemeralRoute{Prefix: pfx, Discard: true}, "main", "x", 20); err != nil || en.Kind != rib.KindDiscard {
		t.Fatalf("a plain discard: entry %+v, err %v", en, err)
	}
	for name, r := range map[string]EphemeralRoute{
		"next hop":  {Prefix: pfx, Discard: true, NextHop: netip.MustParseAddr("10.0.0.2")},
		"next hops": {Prefix: pfx, Discard: true, NextHops: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		"labels":    {Prefix: pfx, Discard: true, Labels: []uint32{100}},
		"no prefix": {Discard: true},
	} {
		if _, err := ephEntry(r, "main", "x", 20); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name != "no prefix" && !strings.Contains(err.Error(), "discard") {
			t.Errorf("%s: error %q does not say why", name, err)
		}
	}
}
