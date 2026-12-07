package runner

import (
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
)

// A commit that removes an interface address and then fails.
//
// The engine tells the RIB about the new address set before it applies the
// changes, so a route the RIB holds for the address's prefix (a static discard
// for the connected subnet, say) becomes the best one and is installed over
// the connected route. The commit then fails before the address is removed.
// The resync to the old config gives the RIB the address back, and the RIB
// withdraws its route. The address's routes are installed once, when the
// address is added, so nothing put the connected route back: the router kept
// the address and lost the subnet, until restart.
//
// These tests replay the engine's calls against a real RIB and the real
// ApplyRoutes on two workers.

var (
	ayEth0 = config.LogicalIf{Device: "eth0"}
	ayEth1 = config.LogicalIf{Device: "eth1"}
)

type ayAddr struct {
	lif config.LogicalIf
	a   netip.Prefix
}

// ayMirrors is engine.mirrorsOf for a list of addresses in the default table.
func ayMirrors(addrs []ayAddr) []rib.Entry {
	var out []rib.Entry
	for _, x := range addrs {
		out = append(out,
			rib.Entry{Table: "main", Prefix: x.a.Masked(), Source: rib.SourceConnected, If: x.lif},
			rib.Entry{Table: "main", Prefix: netip.PrefixFrom(x.a.Addr(), x.a.Addr().BitLen()),
				Source: rib.SourceLocal, If: x.lif})
	}
	return out
}

type ayRig struct {
	t   *testing.T
	r   *Runner
	rib *rib.RIB
}

// newAyRig is a two-worker runner with eth0 and eth1 mapped, tables red (fib
// 1) and blue (fib 2) beside main, and a RIB with the static source
// registered, as the engine has at boot.
func newAyRig(t *testing.T) *ayRig {
	t.Helper()
	r := greTestRunner(t)
	r.CreateTable("red")
	r.CreateTable("blue")
	r.mapMu.Lock()
	r.IfIDs[ayEth0], r.IfIDs[ayEth1] = 0, 1
	r.mapMu.Unlock()
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
		dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0, 0, 2})
	})
	rb := rib.New()
	rb.RegisterSource(rib.SourceStatic, 1)
	return &ayRig{t: t, r: r, rib: rb}
}

// boot is engine boot: addresses on the interfaces, then the whole selection.
func (g *ayRig) boot(addrs []ayAddr, statics []rib.Entry) {
	g.t.Helper()
	for _, x := range addrs {
		g.r.AddAddress(x.lif.Device, x.lif.VLAN, x.a)
	}
	g.sync(addrs, statics)
}

// sync is engine.syncRoutesFromConfig followed by ApplyRoutes.
func (g *ayRig) sync(addrs []ayAddr, statics []rib.Entry) {
	g.t.Helper()
	ops := g.rib.SyncConnected(ayMirrors(addrs))
	sOps, err := g.rib.SyncSource(rib.SourceStatic, statics)
	if err != nil {
		g.t.Fatal(err)
	}
	g.r.ApplyRoutes(append(ops, sOps...))
}

// mirrors is the live commit's pre-apply step: only the mirrors move.
func (g *ayRig) mirrors(addrs []ayAddr) {
	g.t.Helper()
	g.r.ApplyRoutes(g.rib.SyncConnected(ayMirrors(addrs)))
}

// ayRoute is what one worker's default table holds at exactly p: "" for no
// route, "discard", "next-table fib<N>", or the origin the dataplane reports.
func ayRoute(dp *dataplane.Dataplane, p netip.Prefix) string {
	got := ""
	see := func(ri dataplane.RouteInfo) {
		switch {
		case ri.Discard:
			got = "discard"
		case ri.NextTable:
			got = fmt.Sprintf("next-table fib%d", ri.NextTableID)
		default:
			got = ri.Origin
		}
	}
	if p.Addr().Is4() {
		want := be32(p.Addr())
		dp.WalkRoutesV4(0, func(ri dataplane.RouteInfo) {
			if ri.Prefix4 == want && int(ri.Plen) == p.Bits() {
				see(ri)
			}
		})
		return got
	}
	want := dataplane.IP6(p.Addr().As16())
	dp.WalkRoutesV6(0, func(ri dataplane.RouteInfo) {
		if ri.Prefix6 == want && int(ri.Plen) == p.Bits() {
			see(ri)
		}
	})
	return got
}

// want asserts the same route at p on every worker.
func (g *ayRig) want(when string, p netip.Prefix, want string) {
	g.t.Helper()
	var seen atomic.Int32 // ExecEach runs the workers side by side
	g.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if got := ayRoute(dp, p); got != want {
			g.t.Errorf("%s: worker %d holds %q at %s, want %q", when, i, got, p, want)
		}
		seen.Add(1)
	})
	if n := int(seen.Load()); n != len(g.r.Workers) || n < 2 {
		g.t.Fatalf("%s: checked %d workers of %d", when, n, len(g.r.Workers))
	}
}

func ayP(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// noWorkerPanics fails the test at its end if a worker recovered a panic. A
// worker contains a command that panics (recoverPanic), so a closure handed to
// Exec or ExecEach that panics half way simply stops: the checks after the
// panic never run and the test passes. An invalid prefix in a check did
// exactly that here. Register it after the rig's stop, so it runs first.
func noWorkerPanics(t *testing.T, r *Runner) {
	t.Helper()
	t.Cleanup(func() {
		var n atomic.Uint64
		r.ExecEach(func(_ int, dp *dataplane.Dataplane) { n.Add(dp.Panics) })
		if n.Load() != 0 {
			t.Errorf("%d command(s) panicked on a worker and were contained: whatever followed them did not run", n.Load())
		}
	})
}

type ayCase struct {
	name   string
	addr   string // the eth0 address the commit removes
	prefix string // the slot under test
	static rib.Entry
	// what the slot holds: with the address (owner), and while the RIB's
	// route has it (taken)
	owner, taken string
}

func ayCases() []ayCase {
	discard := func(p string) rib.Entry {
		return rib.Entry{Table: "main", Prefix: ayP(p), Kind: rib.KindDiscard, Source: rib.SourceStatic}
	}
	via := func(p, nh string) rib.Entry {
		return rib.Entry{Table: "main", Prefix: ayP(p), NextHop: netip.MustParseAddr(nh), Source: rib.SourceStatic}
	}
	leak := func(p string) rib.Entry {
		return rib.Entry{Table: "main", Prefix: ayP(p), Kind: rib.KindNextTable, NextTable: "red", Source: rib.SourceStatic}
	}
	return []ayCase{
		{"v4 connected slot, leak", "10.2.0.1/24", "10.2.0.0/24", leak("10.2.0.0/24"), "connected", "next-table fib1"},
		{"v4 local slot, leak", "10.2.0.1/24", "10.2.0.1/32", leak("10.2.0.1/32"), "local", "next-table fib1"},
		{"v4 host address, leak", "10.9.9.9/32", "10.9.9.9/32", leak("10.9.9.9/32"), "local", "next-table fib1"},
		{"v4 connected slot, discard", "10.2.0.1/24", "10.2.0.0/24", discard("10.2.0.0/24"), "connected", "discard"},
		{"v4 connected slot, next hop", "10.2.0.1/24", "10.2.0.0/24", via("10.2.0.0/24", "10.3.0.9"), "connected", "static"},
		{"v4 local slot, discard", "10.2.0.1/24", "10.2.0.1/32", discard("10.2.0.1/32"), "local", "discard"},
		{"v4 local slot, next hop", "10.2.0.1/24", "10.2.0.1/32", via("10.2.0.1/32", "10.3.0.9"), "local", "static"},
		{"v4 host address, discard", "10.9.9.9/32", "10.9.9.9/32", discard("10.9.9.9/32"), "local", "discard"},
		{"v6 connected slot, discard", "2001:db8:2::1/64", "2001:db8:2::/64", discard("2001:db8:2::/64"), "connected", "discard"},
		{"v6 connected slot, next hop", "2001:db8:2::1/64", "2001:db8:2::/64", via("2001:db8:2::/64", "2001:db8:3::9"), "connected", "static"},
		{"v6 local slot, discard", "2001:db8:2::1/64", "2001:db8:2::1/128", discard("2001:db8:2::1/128"), "local", "discard"},
		{"v6 local slot, next hop", "2001:db8:2::1/64", "2001:db8:2::1/128", via("2001:db8:2::1/128", "2001:db8:3::9"), "local", "static"},
		{"v6 host address, discard", "2001:db8:9::9/128", "2001:db8:9::9/128", discard("2001:db8:9::9/128"), "local", "discard"},
	}
}

// ayStay is eth1's addresses: they stay through every commit, and the next-hop
// statics resolve through them.
func ayStay() []ayAddr {
	return []ayAddr{{ayEth1, ayP("10.3.0.1/24")}, {ayEth1, ayP("2001:db8:3::1/64")}}
}

// The defect: the commit fails before the address is removed.
func TestFailedAddressDeleteKeepsTheAddressRoutes(t *testing.T) {
	for _, tc := range ayCases() {
		t.Run(tc.name, func(t *testing.T) {
			g := newAyRig(t)
			pfx := ayP(tc.prefix)
			old := append(ayStay(), ayAddr{ayEth0, ayP(tc.addr)})
			statics := []rib.Entry{tc.static}

			g.boot(old, statics)
			g.want("boot", pfx, tc.owner)

			// the commit: the RIB hears the address is going
			g.mirrors(ayStay())
			// The control. If the RIB's route did not take the slot here, the
			// rest would pass on a runner that did nothing.
			g.want("address withdrawn from the RIB", pfx, tc.taken)
			if t.Failed() {
				t.FailNow()
			}

			// the commit fails; nothing removed the address; resync to old
			g.sync(old, statics)
			g.want("after the failed commit", pfx, tc.owner)

			// and the route is the address's again: removing the address for
			// real hands the slot back to the RIB's route, and removes nothing
			// of the RIB's.
			g.mirrors(ayStay())
			g.want("second withdrawal", pfx, tc.taken)
			g.r.RemoveAddress("eth0", 0, ayP(tc.addr), nil)
			g.want("address removed", pfx, tc.taken)
		})
	}
}

// The commit that succeeds: the RIB's route keeps the slot, and when that
// route is deleted in turn the slot is empty. A delete that yields to nothing
// installs nothing.
func TestAddressDeleteThenRouteDelete(t *testing.T) {
	for _, tc := range ayCases() {
		t.Run(tc.name, func(t *testing.T) {
			g := newAyRig(t)
			pfx := ayP(tc.prefix)
			old := append(ayStay(), ayAddr{ayEth0, ayP(tc.addr)})
			statics := []rib.Entry{tc.static}

			g.boot(old, statics)
			g.mirrors(ayStay())
			g.r.RemoveAddress("eth0", 0, ayP(tc.addr), nil)
			g.want("address removed", pfx, tc.taken)

			g.sync(ayStay(), nil)
			g.want("static removed", pfx, "")
		})
	}
}

// The commit fails after the address was removed: the revert adds the address
// back first (its routes overwrite the RIB's), then resyncs. The RIB's delete
// must leave the address's route, and the restore must find the slot taken.
func TestFailedCommitAfterTheAddressWasRemoved(t *testing.T) {
	for _, tc := range ayCases() {
		t.Run(tc.name, func(t *testing.T) {
			g := newAyRig(t)
			pfx := ayP(tc.prefix)
			old := append(ayStay(), ayAddr{ayEth0, ayP(tc.addr)})
			statics := []rib.Entry{tc.static}

			g.boot(old, statics)
			g.mirrors(ayStay())
			g.r.RemoveAddress("eth0", 0, ayP(tc.addr), nil)
			g.want("address removed", pfx, tc.taken)

			g.r.AddAddress("eth0", 0, ayP(tc.addr)) // the inverse of the applied change
			g.sync(old, statics)
			g.want("after the revert", pfx, tc.owner)
		})
	}
}

// The RIB says the prefix is the interface's, and the interface does not hold
// the address: the resync of a commit that had removed it, seen before the
// address comes back. Nothing is installed for an address that is not there.
func TestYieldWithoutTheAddressInstallsNothing(t *testing.T) {
	for _, tc := range ayCases() {
		t.Run(tc.name, func(t *testing.T) {
			g := newAyRig(t)
			pfx := ayP(tc.prefix)
			old := append(ayStay(), ayAddr{ayEth0, ayP(tc.addr)})
			statics := []rib.Entry{tc.static}

			g.boot(old, statics)
			g.mirrors(ayStay())
			g.r.RemoveAddress("eth0", 0, ayP(tc.addr), nil)
			g.sync(old, statics) // mirrors back, the address not
			g.want("yield with no address", pfx, "")

			// The address arriving installs its routes as it always did.
			g.r.AddAddress("eth0", 0, ayP(tc.addr))
			g.want("address added", pfx, tc.owner)
		})
	}
}

// A delete that does not yield is a delete: withdrawing a static that never
// shared a prefix with an address leaves nothing, and touches no other route.
func TestPlainRibDeleteRestoresNothing(t *testing.T) {
	g := newAyRig(t)
	addrs := append(ayStay(), ayAddr{ayEth0, ayP("10.2.0.1/24")})
	far := rib.Entry{Table: "main", Prefix: ayP("203.0.113.0/24"),
		NextHop: netip.MustParseAddr("10.3.0.9"), Source: rib.SourceStatic}
	g.boot(addrs, []rib.Entry{far})
	g.want("boot", far.Prefix, "static")
	g.sync(addrs, nil)
	g.want("static removed", far.Prefix, "")
	g.want("static removed", ayP("10.2.0.0/24"), "connected")
	g.want("static removed", ayP("10.3.0.0/24"), "connected")
}

// A userspace tunnel (wireguard) has no L2: its connected route goes through
// the tunnel, and a glean route in its place would turn every on-link
// destination into an ARP request the tunnel drops. The restore has to put
// back the tunnel's kind of connected route.
func TestFailedAddressDeleteOnATunnel(t *testing.T) {
	for _, tc := range []struct{ name, addr, prefix string }{
		{"v4", "10.2.0.1/24", "10.2.0.0/24"},
		{"v6", "2001:db8:2::1/64", "2001:db8:2::/64"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newAyRig(t)
			g.r.tunnelPorts = map[uint16]bool{0: true}
			pfx := ayP(tc.prefix)
			old := append(ayStay(), ayAddr{ayEth0, ayP(tc.addr)})
			statics := []rib.Entry{{Table: "main", Prefix: pfx, Kind: rib.KindDiscard, Source: rib.SourceStatic}}

			// complete reports whether the route at pfx has a finished
			// rewrite on every worker: the tunnel's does, a glean's does not.
			complete := func(when string) {
				t.Helper()
				g.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
					found, resolved := false, false
					see := func(ri dataplane.RouteInfo) { found, resolved = true, ri.Resolved }
					if pfx.Addr().Is4() {
						dp.WalkRoutesV4(0, func(ri dataplane.RouteInfo) {
							if ri.Prefix4 == be32(pfx.Addr()) && int(ri.Plen) == pfx.Bits() {
								see(ri)
							}
						})
					} else {
						dp.WalkRoutesV6(0, func(ri dataplane.RouteInfo) {
							if ri.Prefix6 == dataplane.IP6(pfx.Addr().As16()) && int(ri.Plen) == pfx.Bits() {
								see(ri)
							}
						})
					}
					if !found || !resolved {
						t.Errorf("%s: worker %d: route at %s found=%v complete=%v, want the tunnel's connected route",
							when, i, pfx, found, resolved)
					}
				})
			}

			g.boot(old, statics)
			g.want("boot", pfx, "connected")
			complete("boot")
			g.mirrors(ayStay())
			g.want("address withdrawn from the RIB", pfx, "discard")
			if t.Failed() {
				t.FailNow()
			}
			g.sync(old, statics)
			g.want("after the failed commit", pfx, "connected")
			complete("after the failed commit")
		})
	}
}
