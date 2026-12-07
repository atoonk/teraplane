package engine

import (
	"net"
	"net/netip"
	"reflect"
	"sort"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Several kernel routes for one prefix, at different metrics: the kernel uses
// the lowest, and so must the import (lcp_shadow.go).

const (
	mpfx    = "198.51.100.0/28"
	viaBGP  = "lcp via 10.0.0.2"        // the daemon's route, metric 20
	viaHand = "lcp-static via 10.0.0.3" // the floating static, metric 100
)

// kmetric is kroute at a metric, through a gateway, from a protocol.
func kmetric(pfx string, metric int, gw string, proto netlink.RouteProtocol) netlink.Route {
	r := kroute(pfx)
	r.Priority, r.Gw, r.Protocol = metric, net.ParseIP(gw), proto
	return r
}

func daemonRoute() netlink.Route { return kmetric(mpfx, 20, "10.0.0.2", unix.RTPROT_BGP) }
func floating() netlink.Route    { return kmetric(mpfx, 100, "10.0.0.3", unix.RTPROT_STATIC) }

func kadd(r netlink.Route) netlink.RouteUpdate {
	return netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r}
}

func kdel(r netlink.Route) netlink.RouteUpdate {
	return netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: r}
}

// shadowMetrics lists the metrics of the kernel routes held in reserve.
func shadowMetrics(m *lcpManager, pfx string) []int {
	m.cntMu.Lock()
	defer m.cntMu.Unlock()
	var out []int
	for _, sh := range m.shadow[netip.MustParsePrefix(pfx)] {
		out = append(out, int(sh.k.metric))
	}
	sort.Ints(out)
	return out
}

// claims counts the pairs that mirror a prefix.
func claims(m *lcpManager, pfx string) (n int) {
	m.cntMu.Lock()
	defer m.cntMu.Unlock()
	for _, p := range m.byVif {
		if _, ok := p.routes[netip.MustParsePrefix(pfx)]; ok {
			n++
		}
	}
	return n
}

func wantCands(t *testing.T, e *Engine, when string, want ...string) {
	t.Helper()
	if got := lcpCands(e, mpfx); !sameStrings(got, want) {
		t.Fatalf("%s: the RIB holds %v, want %v", when, got, want)
	}
}

func secondPair(m *lcpManager, table string) *lcpPair {
	q := &lcpPair{name: "wan", lif: config.LogicalIf{Device: "wan"}, table: table, vif: 78,
		routes: map[netip.Prefix]lcpKRoute{}}
	m.byVif[78] = q
	return q
}

// lcpImportRigBlue is lcpImportRig on a router with a second table, blue.
func lcpImportRigBlue(t *testing.T) (*Engine, *lcpManager, *lcpPair) {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } table blue { } }`)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	m := newLCPManager(e, nil)
	p := &lcpPair{name: "lan", lif: config.LogicalIf{Device: "lan"}, table: "main", vif: 77,
		routes: map[netip.Prefix]lcpKRoute{}}
	m.byVif[77] = p
	e.mu.Lock()
	_ = e.registerEphemeralLocked(lcpSourceStatic, lcpDistStatic, 0)
	_ = e.registerEphemeralLocked(lcpSourceDynamic, lcpDistDynamic, 0)
	e.lcp = m
	e.mu.Unlock()
	return e, m, p
}

// TestLCPFloatingStatic is the operator's case: a static route at a high
// metric kept behind a daemon's route. Whatever the order they arrive and
// leave in, the RIB holds the one the kernel is using, and only that one.
func TestLCPFloatingStatic(t *testing.T) {
	t.Run("the worse route added later does not win", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(floating())})
		wantCands(t, e, "after the floating static was added", viaBGP)
		if got := shadowMetrics(m, mpfx); !reflect.DeepEqual(got, []int{100}) {
			t.Fatalf("held in reserve: metrics %v, want [100]", got)
		}
	})
	t.Run("the better route added later wins", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(floating())})
		wantCands(t, e, "with the static alone", viaHand)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
		// lcp-static has the lower distance: left in the RIB it would win.
		wantCands(t, e, "after the daemon's route was added", viaBGP)
	})
	t.Run("deleting the route in reserve changes nothing", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(floating())})
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(floating())})
		wantCands(t, e, "after the static was deleted", viaBGP)
		if got := shadowMetrics(m, mpfx); len(got) != 0 {
			t.Fatalf("still held in reserve: %v", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
		wantCands(t, e, "after both were deleted")
		if n := claims(m, mpfx); n != 0 {
			t.Fatalf("%d pairs still claim the prefix", n)
		}
	})
	for name, first := range map[string][]netlink.RouteUpdate{
		"daemon first": {kadd(daemonRoute()), kadd(floating())},
		"static first": {kadd(floating()), kadd(daemonRoute())},
	} {
		t.Run("deleting the route in use brings in the other/"+name, func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			for _, u := range first { // one notification at a time, as a slow day
				e.lcpRoutes(m, []netlink.RouteUpdate{u})
			}
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
			wantCands(t, e, "after the daemon withdrew", viaHand)
			if n := claims(m, mpfx); n != 1 {
				t.Fatalf("%d pairs claim the prefix, want 1", n)
			}
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
			wantCands(t, e, "after the daemon announced again", viaBGP)
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute()), kdel(floating())})
			wantCands(t, e, "after both were deleted")
			if n, sh := claims(m, mpfx), shadowMetrics(m, mpfx); n != 0 || len(sh) != 0 {
				t.Fatalf("left behind: %d claims, reserve %v", n, sh)
			}
		})
		t.Run("one burst/"+name, func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			e.lcpRoutes(m, append(append([]netlink.RouteUpdate{}, first...), kdel(daemonRoute())))
			wantCands(t, e, "after add, add, delete in one burst", viaHand)
		})
	}
	t.Run("the same source at two metrics", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		backup := kmetric(mpfx, 50, "10.0.0.3", unix.RTPROT_BGP)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(backup)})
		wantCands(t, e, "with both", viaBGP)
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
		wantCands(t, e, "after the better was deleted", "lcp via 10.0.0.3")
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
		wantCands(t, e, "after it came back", viaBGP)
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(backup)})
		wantCands(t, e, "after the worse was deleted", viaBGP)
	})
	t.Run("a deletion of a route never seen is not a withdrawal", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(floating())})
		wantCands(t, e, "after the kernel deleted another route of the prefix", viaBGP)
		if n := claims(m, mpfx); n != 1 {
			t.Fatalf("%d pairs claim the prefix, want 1", n)
		}
		// The same from another source and at the metric in use: a route the
		// kernel never told us about, deleted.
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(kmetric(mpfx, 50, "10.0.0.3", unix.RTPROT_BGP))})
		wantCands(t, e, "after a second such deletion", viaBGP)
	})
	t.Run("a route in reserve that is updated is still one route", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(floating())})
		moved := floating()
		moved.Gw = net.ParseIP("10.0.0.4")
		e.lcpRoutes(m, []netlink.RouteUpdate{replaced(moved)})
		if got := shadowMetrics(m, mpfx); !reflect.DeepEqual(got, []int{100}) {
			t.Fatalf("held in reserve: metrics %v, want [100]", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
		wantCands(t, e, "after the daemon withdrew", "lcp-static via 10.0.0.4")
	})
	t.Run("three routes come in by metric", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		mid := kmetric(mpfx, 50, "10.0.0.4", unix.RTPROT_BGP)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(floating()), kadd(mid), kadd(daemonRoute())})
		wantCands(t, e, "with all three", viaBGP)
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
		wantCands(t, e, "after the best was deleted", "lcp via 10.0.0.4")
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(mid)})
		wantCands(t, e, "after the second was deleted", viaHand)
	})
}

// TestLCPRouteInReserveComesBackWhole: a route that is pushed out of the RIB
// by a better one is not on record anywhere else, and has to come back as it
// was: every hop, weight, label and interface.
func TestLCPRouteInReserveComesBackWhole(t *testing.T) {
	const v6 = "2001:db8:5::/48"
	weighted := kmulti(mpfx,
		netlink.NexthopInfo{LinkIndex: 77, Gw: net.ParseIP("10.0.0.2"), Hops: 2},
		netlink.NexthopInfo{LinkIndex: 77, Gw: net.ParseIP("10.0.0.3")})
	weighted.Priority = 100
	labelled := kmetric(mpfx, 100, "10.0.0.3", unix.RTPROT_ISIS)
	labelled.Encap = &netlink.MPLSEncap{Labels: []int{16001, 16002}}
	linkLocal := kroute6(v6, "fe80::3")
	linkLocal.Priority = 100
	better6 := kroute6(v6, "2001:db8:0:a::2")
	better6.Priority = 20
	for name, c := range map[string]struct {
		pfx           string
		worse, better netlink.Route
	}{
		"one hop":       {mpfx, floating(), daemonRoute()},
		"weighted":      {mpfx, weighted, daemonRoute()},
		"labelled":      {mpfx, labelled, daemonRoute()},
		"v6 link-local": {v6, linkLocal, better6},
	} {
		entry := func(t *testing.T, e *Engine) rib.Entry {
			t.Helper()
			e.mu.Lock()
			defer e.mu.Unlock()
			var got []rib.Entry
			for _, en := range e.ribCandidatesAllTablesLocked() {
				if en.Prefix == netip.MustParsePrefix(c.pfx) && (en.Source == lcpSourceDynamic || en.Source == lcpSourceStatic) {
					got = append(got, en)
				}
			}
			if len(got) != 1 {
				t.Fatalf("the RIB holds %d lcp candidates for %s, want 1: %+v", len(got), c.pfx, got)
			}
			return got[0]
		}
		t.Run(name, func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(c.worse)})
			before := entry(t, e)
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(c.better)})
			if during := entry(t, e); reflect.DeepEqual(during, before) {
				t.Fatalf("the better route did not replace the first: %+v", during)
			}
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(c.better)})
			if after := entry(t, e); !reflect.DeepEqual(after, before) {
				t.Fatalf("the route came back changed:\n was %+v\n now %+v", before, after)
			}
		})
		// The same, with the route pushed out in the burst that brought it:
		// the RIB has not seen it yet when it is put in reserve.
		t.Run(name+"/one burst", func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(c.worse)})
			before := entry(t, e)

			e, m, _ = lcpImportRig(t)
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(c.worse), kadd(c.better)})
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(c.better)})
			if after := entry(t, e); !reflect.DeepEqual(after, before) {
				t.Fatalf("the route came back changed:\n was %+v\n now %+v", before, after)
			}
		})
	}
}

// TestLCPResyncPicksTheLowestMetric: a dump lists a prefix's routes in the
// kernel's order, not ours. The re-read must end at the lowest metric
// whatever that order, and whatever was mirrored before it.
func TestLCPResyncPicksTheLowestMetric(t *testing.T) {
	orders := map[string][]netlink.Route{
		"best first": {daemonRoute(), floating()},
		"best last":  {floating(), daemonRoute()},
	}
	for name, dump := range orders {
		t.Run("from nothing/"+name, func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			added, removed := e.lcpReconcileRoutes(m, dump, dump)
			wantCands(t, e, "after the re-read", viaBGP)
			if added != 1 || removed != 0 {
				t.Errorf("added %d, removed %d; want 1 and 0", added, removed)
			}
			if got := shadowMetrics(m, mpfx); !reflect.DeepEqual(got, []int{100}) {
				t.Fatalf("held in reserve: metrics %v, want [100]", got)
			}
			e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
			wantCands(t, e, "after the daemon withdrew", viaHand)
		})
		t.Run("the worse one was mirrored/"+name, func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(floating())})
			// The daemon's route arrived while the subscription was down.
			e.lcpReconcileRoutes(m, dump, dump)
			wantCands(t, e, "after the re-read", viaBGP)
			if n := claims(m, mpfx); n != 1 {
				t.Fatalf("%d pairs claim the prefix, want 1", n)
			}
		})
		t.Run("nothing changed/"+name, func(t *testing.T) {
			e, m, _ := lcpImportRig(t)
			e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(floating())})
			if _, removed := e.lcpReconcileRoutes(m, dump, dump); removed != 0 {
				t.Errorf("a re-read of an unchanged kernel withdrew %d routes", removed)
			}
			wantCands(t, e, "after the re-read", viaBGP)
			if got := shadowMetrics(m, mpfx); !reflect.DeepEqual(got, []int{100}) {
				t.Fatalf("held in reserve: metrics %v, want [100]", got)
			}
		})
	}
	t.Run("the route in use went silently", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(floating())})
		left := []netlink.Route{floating()}
		if _, removed := e.lcpReconcileRoutes(m, left, left); removed != 1 {
			t.Errorf("removed %d, want 1: the daemon's route is gone", removed)
		}
		wantCands(t, e, "after the re-read", viaHand)
		if got := shadowMetrics(m, mpfx); len(got) != 0 {
			t.Fatalf("still held in reserve: %v", got)
		}
	})
	t.Run("the route in reserve went silently", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(floating())})
		left := []netlink.Route{daemonRoute()}
		if _, removed := e.lcpReconcileRoutes(m, left, left); removed != 0 {
			t.Errorf("removed %d, want 0: the route in use is still there", removed)
		}
		if got := shadowMetrics(m, mpfx); len(got) != 0 {
			t.Fatalf("still held in reserve: %v", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
		wantCands(t, e, "after the daemon withdrew")
	})
	t.Run("the route in use went and the other source has a leftover", func(t *testing.T) {
		// A stale import is withdrawn from both lcp sources, and before the
		// kernel's routes are applied: afterwards the prefix has a new holder,
		// and a withdrawal under the old key would pass it by. A leftover
		// under lcp-static would then outrank the daemon's route for good.
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
		e.mu.Lock()
		_, err := e.rib.Set(rib.Entry{Table: "main", Prefix: netip.MustParsePrefix(mpfx),
			NextHop: netip.MustParseAddr("10.0.0.9"), Source: lcpSourceStatic, Distance: 5})
		e.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		left := []netlink.Route{kmetric(mpfx, 50, "10.0.0.3", unix.RTPROT_BGP)}
		if _, removed := e.lcpReconcileRoutes(m, left, left); removed != 1 {
			t.Errorf("removed %d, want 1: the daemon's metric 20 route is gone", removed)
		}
		wantCands(t, e, "after the re-read", "lcp via 10.0.0.3")
	})
	t.Run("both went silently", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(floating())})
		e.lcpReconcileRoutes(m, nil, nil)
		wantCands(t, e, "after the re-read")
		if n, sh := claims(m, mpfx), shadowMetrics(m, mpfx); n != 0 || len(sh) != 0 {
			t.Fatalf("left behind: %d claims, reserve %v", n, sh)
		}
	})
}

// TestLCPReserveAcrossTwins: the two routes are on different twins of one
// table, as a backup path through another interface is.
func TestLCPReserveAcrossTwins(t *testing.T) {
	onWAN := func() netlink.Route {
		r := floating()
		r.LinkIndex = 78
		return r
	}
	t.Run("the twin of the route in use is deleted", func(t *testing.T) {
		e, m, p := lcpImportRig(t)
		secondPair(m, "main")
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(onWAN())})
		wantCands(t, e, "with both", viaBGP)
		e.lcpTwinGone(m, p)
		wantCands(t, e, "after the twin went", viaHand)
		if n := claims(m, mpfx); n != 1 {
			t.Fatalf("%d pairs claim the prefix, want 1", n)
		}
	})
	t.Run("the twin of the route in reserve is deleted", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		q := secondPair(m, "main")
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(onWAN())})
		e.lcpTwinGone(m, q)
		wantCands(t, e, "after the twin went", viaBGP)
		if got := shadowMetrics(m, mpfx); len(got) != 0 {
			t.Fatalf("still held in reserve: %v", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
		wantCands(t, e, "after the daemon withdrew")
	})
	t.Run("another table is another prefix", func(t *testing.T) {
		e, m, _ := lcpImportRigBlue(t)
		secondPair(m, "blue")
		e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(onWAN())})
		wantCands(t, e, "one route in each table", viaBGP, viaHand)
		if got := shadowMetrics(m, mpfx); len(got) != 0 {
			t.Fatalf("held in reserve across tables: %v", got)
		}
	})
}

// TestLCPReplacedAwayBringsInTheReserve: the route in use is replaced by one
// that is not imported (`ip route replace throw`, with the same metric).
func TestLCPReplacedAwayBringsInTheReserve(t *testing.T) {
	e, m, _ := lcpImportRig(t)
	e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(floating())})
	un := daemonRoute()
	un.LinkIndex, un.Gw, un.Type = 0, nil, unix.RTN_THROW
	e.lcpRoutes(m, []netlink.RouteUpdate{replaced(un)})
	// The kernel now ends the lookup at the prefix, which is not imported; of
	// what can be mirrored, the static is all that is left.
	wantCands(t, e, "after the replace", viaHand)
}

// TestLCPTwoTwinsClaimingOnePrefix: a twin moved into a table whose own twin
// mirrors the same prefix leaves two claims on one RIB candidate. The next
// edit must not build on either: it clears the record and asks for a re-read.
func TestLCPTwoTwinsClaimingOnePrefix(t *testing.T) {
	for name, c := range map[string]struct {
		proto netlink.RouteProtocol
		want  string
	}{
		"two sources": {unix.RTPROT_STATIC, viaHand},
		"one source":  {unix.RTPROT_BGP, "lcp via 10.0.0.3"},
	} {
		t.Run(name, func(t *testing.T) {
			// Which claim an edit meets first is the map's choice: repeat.
			for round := 0; round < 25; round++ {
				e, m, p := lcpImportRigBlue(t)
				q := secondPair(m, "blue")
				onWAN := floating()
				onWAN.LinkIndex, onWAN.Protocol = 78, c.proto
				e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute()), kadd(onWAN)})
				e.mu.Lock()
				e.rehomeLCPRoutesLocked(m, q, "main")
				e.mu.Unlock()
				select {
				case <-m.sweepTrig:
				default:
					t.Fatal("moving a twin into a table that mirrors the same prefix asked for no re-read")
				}
				if n := claims(m, mpfx); n != 2 {
					t.Fatalf("setup: %d claims, want the 2 this test is about", n)
				}
				dump := []netlink.Route{onWAN, daemonRoute()}
				if round%2 == 1 {
					dump = []netlink.Route{daemonRoute(), onWAN}
				}
				e.lcpReconcileRoutes(m, dump, dump)
				wantCands(t, e, "after the re-read", viaBGP)
				if n := claims(m, mpfx); n != 1 {
					t.Fatalf("%d pairs claim the prefix, want 1", n)
				}
				if _, ok := p.routes[netip.MustParsePrefix(mpfx)]; !ok {
					t.Fatal("the twin with the lower metric does not hold the prefix")
				}
				if got := shadowMetrics(m, mpfx); !reflect.DeepEqual(got, []int{100}) {
					t.Fatalf("held in reserve: metrics %v, want [100]", got)
				}
				e.lcpRoutes(m, []netlink.RouteUpdate{kdel(daemonRoute())})
				wantCands(t, e, "after the daemon withdrew", c.want)
			}
		})
	}
}

// TestLCPRehomeWithoutOverlapAsksForNothing: the re-read costs a pass over
// every route, so a table change that cannot have confused anything must not
// ask for one.
func TestLCPRehomeWithoutOverlapAsksForNothing(t *testing.T) {
	e, m, p := lcpImportRigBlue(t)
	e.lcpRoutes(m, []netlink.RouteUpdate{kadd(daemonRoute())})
	e.mu.Lock()
	e.rehomeLCPRoutesLocked(m, p, "blue")
	e.mu.Unlock()
	select {
	case why := <-m.sweepTrig:
		t.Fatalf("asked for a re-read: %s", why)
	default:
	}
}
