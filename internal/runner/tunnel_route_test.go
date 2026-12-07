package runner

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
)

// A route into a tunnel interface is a RIB route (rib.KindTunnel) and reaches
// the FIB through ApplyRoutes like every other kind. These tests pin the
// runner's half: the op lands in the table it names on every worker, is
// replaced and deleted by the RIB's ordinary ops, waits when its interface
// does not exist yet, and follows a tunnel that SetGRE rebuilt.

// routeWarnings runs fn and returns what it logged at warning level and above.
// A tunnel route a worker refuses is reported there and nowhere else: the RIB
// goes on believing it is installed, so the warning is the only trace.
func routeWarnings(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(old)
	fn()
	return buf.String()
}

// trSlots reports, per worker, the interface the route for p in table sends
// to, and whether there is one. The prefix may be IPv4 or IPv6.
func trSlots(r *Runner, table string, p netip.Prefix) (ifs []uint16, have []bool) {
	fib, _ := r.FibID(table)
	ifs, have = make([]uint16, len(r.Workers)), make([]bool, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if p.Addr().Is4() {
			dp.WalkRoutesV4(dp.V4FibIndex(fib), func(ri dataplane.RouteInfo) {
				if int(ri.Plen) == p.Bits() && ri.Prefix4 == be32(p.Addr()) {
					ifs[i], have[i] = ri.IfID, true
				}
			})
			return
		}
		dp.WalkRoutesV6(dp.V6FibIndex(fib), func(ri dataplane.RouteInfo) {
			if int(ri.Plen) == p.Bits() && ri.Prefix6 == dataplane.IP6(p.Addr().As16()) {
				ifs[i], have[i] = ri.IfID, true
			}
		})
	})
	return ifs, have
}

// trWant fails unless p is in table on every worker and sends to ifID.
func trWant(t *testing.T, r *Runner, table string, p netip.Prefix, ifID uint16, when string) {
	t.Helper()
	ifs, have := trSlots(r, table, p)
	for i := range r.Workers {
		if !have[i] {
			t.Errorf("%s: worker %d has no route for %v in table %s", when, i, p, table)
		} else if ifs[i] != ifID {
			t.Errorf("%s: worker %d sends %v (table %s) to interface %d, want %d", when, i, p, table, ifs[i], ifID)
		}
	}
}

// trAbsent fails if p is in table on any worker.
func trAbsent(t *testing.T, r *Runner, table string, p netip.Prefix, when string) {
	t.Helper()
	_, have := trSlots(r, table, p)
	for i := range r.Workers {
		if have[i] {
			t.Errorf("%s: worker %d has a route for %v in table %s", when, i, p, table)
		}
	}
}

func tunnelOp(table string, p netip.Prefix, tunnel string) rib.Op {
	return rib.Op{Add: true, Table: table, Prefix: p, Kind: rib.KindTunnel, Tunnel: tunnel, Source: rib.SourceStatic}
}

// trUserspace gives r a userspace tunnel interface (what a WireGuard interface
// is to the dataplane) named wg0, with the same id on every worker.
func trUserspace(t *testing.T, r *Runner) uint16 {
	t.Helper()
	ids := make([]uint16, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		ids[i] = dp.AddTunnelInterface([6]byte{2, 0, 0, 0, 0, 9})
	})
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("tunnel interface ids differ across workers: %v", ids)
		}
	}
	r.mapMu.Lock()
	r.IfIDs[config.LogicalIf{Device: "wg0"}] = ids[0]
	r.mapMu.Unlock()
	return ids[0]
}

// The op installs in the table it names, and nowhere else, for both families;
// a next-hop op for the same prefix replaces it, a tunnel op replaces that
// back, and the delete op removes it.
func TestTunnelRouteOpInstallReplaceDelete(t *testing.T) {
	r := greTestRunner(t)
	wg := trUserspace(t, r)
	r.CreateTable("red")
	p4 := netip.MustParsePrefix("10.2.0.0/24")
	p6 := netip.MustParsePrefix("2001:db8:2::/64")

	for _, p := range []netip.Prefix{p4, p6} {
		trAbsent(t, r, "red", p, "control, before the op")
	}
	r.ApplyRoutes([]rib.Op{tunnelOp("red", p4, "wg0"), tunnelOp("red", p6, "wg0")})
	for _, p := range []netip.Prefix{p4, p6} {
		trWant(t, r, "red", p, wg, "after the tunnel op")
		trAbsent(t, r, "main", p, "after the tunnel op in red")
	}

	// The same prefix in main is another route.
	r.ApplyRoutes([]rib.Op{tunnelOp("main", p4, "wg0")})
	trWant(t, r, "main", p4, wg, "after the tunnel op in main")
	r.ApplyRoutes([]rib.Op{{Table: "main", Prefix: p4}})
	trAbsent(t, r, "main", p4, "after the delete in main")
	trWant(t, r, "red", p4, wg, "after the delete in main")

	// A discard takes the slot, and the tunnel route takes it back.
	r.ApplyRoutes([]rib.Op{{Add: true, Table: "red", Prefix: p4, Kind: rib.KindDiscard, Source: rib.SourceStatic}})
	discarded := make([]bool, len(r.Workers))
	fib, _ := r.FibID("red")
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		dp.WalkRoutesV4(dp.V4FibIndex(fib), func(ri dataplane.RouteInfo) {
			if ri.Plen == 24 && ri.Prefix4 == be32(p4.Addr()) {
				discarded[i] = ri.Discard
			}
		})
	})
	for i, d := range discarded {
		if !d {
			t.Errorf("worker %d: a discard op did not replace the tunnel route", i)
		}
	}
	r.ApplyRoutes([]rib.Op{tunnelOp("red", p4, "wg0")})
	trWant(t, r, "red", p4, wg, "after the tunnel op replaced the discard")

	r.ApplyRoutes([]rib.Op{{Table: "red", Prefix: p4}, {Table: "red", Prefix: p6}})
	for _, p := range []netip.Prefix{p4, p6} {
		trAbsent(t, r, "red", p, "after the delete")
	}
}

// A route op runs before the tunnel of the same commit exists (routes rank
// before tunnels). It is skipped, not installed anywhere and not a panic, and
// lands once SetGRE has made the tunnel and the caller asks again. A tunnel
// SetGRE rebuilds has a new interface: the route stays on the old one until
// it is applied again, and then moves.
func TestTunnelRouteOpWaitsForAndFollowsItsTunnel(t *testing.T) {
	r := greTestRunner(t)
	p4 := netip.MustParsePrefix("192.168.2.0/24")
	p6 := netip.MustParsePrefix("2001:db8:2::/64")
	ops := []rib.Op{tunnelOp("main", p4, "gre0"), tunnelOp("main", p6, "gre0")}
	keyed := func(k string) *config.Config {
		c, err := config.Parse("t", "interfaces {\n    eth1 { driver afpacket; address 10.0.0.1/24; }\n"+
			"    gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; "+k+" } }\n}\n"+
			"routing { table main { } }\n")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	// Waiting is not a refusal: nothing is handed to a worker, so nothing is
	// reported. Handing it over anyway would name interface 0.
	if w := routeWarnings(t, func() { r.ApplyRoutes(ops) }); w != "" {
		t.Errorf("a route waiting for its tunnel was reported as a failure: %s", w)
	}
	for _, p := range []netip.Prefix{p4, p6} {
		trAbsent(t, r, "main", p, "with no tunnel yet")
	}

	if got := r.SetGRE(keyed("key 1;")); !sameStrSlice(got, []string{"gre0"}) {
		t.Fatalf("SetGRE reported %v, want [gre0]", got)
	}
	for _, p := range []netip.Prefix{p4, p6} {
		trAbsent(t, r, "main", p, "after SetGRE alone")
	}
	first, _ := r.IfID(config.LogicalIf{Device: "gre0"})
	r.ApplyRoutes(ops)
	for _, p := range []netip.Prefix{p4, p6} {
		trWant(t, r, "main", p, first, "applied again after the tunnel exists")
	}

	if got := r.SetGRE(keyed("key 2;")); !sameStrSlice(got, []string{"gre0"}) {
		t.Fatalf("a rekey reported %v, want [gre0]", got)
	}
	second, _ := r.IfID(config.LogicalIf{Device: "gre0"})
	if second == first {
		t.Fatalf("the rebuilt tunnel kept interface id %d: this test assumes a rebuild makes a new interface", first)
	}
	r.ApplyRoutes(ops)
	for _, p := range []netip.Prefix{p4, p6} {
		trWant(t, r, "main", p, second, "applied again after the rekey")
	}
}

// The op names an interface by name, and a name can map to an interface that
// is not a tunnel. Config validation refuses such a route; if one reaches the
// runner anyway the dataplane refuses it and the slot is left as it was.
func TestTunnelRouteOpRefusesAPlainInterface(t *testing.T) {
	r := greTestRunner(t)
	r.mapMu.Lock()
	r.IfIDs[config.LogicalIf{Device: "eth1"}] = 1
	r.mapMu.Unlock()
	for _, p := range []netip.Prefix{
		netip.MustParsePrefix("10.2.0.0/24"), netip.MustParsePrefix("2001:db8:22::/64"),
	} {
		w := routeWarnings(t, func() { r.ApplyRoutes([]rib.Op{tunnelOp("main", p, "eth1")}) })
		trAbsent(t, r, "main", p, "a tunnel op naming a plain interface")
		// every worker refuses it, and the refusals are counted and said
		if want := "refusals=" + strconv.Itoa(len(r.Workers)); !strings.Contains(w, "was not installed") ||
			!strings.Contains(w, want) {
			t.Errorf("%v: the refusal was not reported with %s: %q", p, want, w)
		}
	}
}
