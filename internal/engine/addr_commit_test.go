package engine

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// These tests drive the real engine (Commit, its diff, applyAll and revert)
// against a runner with one live worker and a real dataplane. No NIC: the
// worker runs over an idle port, and the interfaces are mapped by hand the way
// the runner maps them at boot.

type acRig struct {
	t  *testing.T
	e  *Engine
	r  *runner.Runner
	dp *dataplane.Dataplane

	// The links operSet last gave, and the loss stamps it took: a device
	// that goes down takes a new one, as the runner's do.
	down    []config.LogicalIf
	lost    map[string]uint64
	lostRev uint64

	// releases counts the DHCPRELEASEs the router sent (dhBoot).
	releases atomic.Int32
}

// acBoot starts an engine on text. Interfaces a and b are ifIDs 0 and 1, with
// their configured addresses programmed as the runner programs them at boot,
// and the tables are numbered as the runner numbers them: main is 0, the
// others follow in name order.
func acBoot(t *testing.T, text string) *acRig {
	t.Helper()
	cfg, err := config.Parse("t", text)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0, 0, 2})
	r, stop := runner.NewTestRunner(dp)
	t.Cleanup(stop)
	r.IfIDs = map[config.LogicalIf]uint16{{Device: "a"}: 0, {Device: "b"}: 1}
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	var tables []string
	for n := range cfg.Routing.Tables {
		if n != "main" {
			tables = append(tables, n)
		}
	}
	sort.Strings(tables)
	for _, n := range tables {
		r.CreateTable(n)
	}
	// The GRE tunnels, which a boot creates before the RIB's first push.
	r.SetGRE(cfg)
	for _, dev := range []string{"a", "b"} {
		if ifc := cfg.Interfaces[dev]; ifc != nil {
			for _, a := range ifc.Addrs {
				r.AddAddress(dev, 0, a)
			}
		}
	}
	// The derived link-local, as programLogical gives every IPv6 interface.
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.SetInterfaceLinkLocal6(0)
		dp.SetInterfaceLinkLocal6(1)
	})
	// The virtual routers, which a boot starts before the engine exists.
	r.Ports = map[string]uint16{"a": 0, "b": 1}
	if cfg.HasVRRP() {
		r.SetVRRP(cfg)
	}
	e := New(cfg, r, "", t.TempDir())
	t.Cleanup(e.Close)
	// A worker contains a command that panics, so a panic in the code a
	// commit runs on the worker (or in a check made there) would end that
	// command quietly. Registered last, so it runs before the worker stops.
	t.Cleanup(func() {
		var n uint64
		r.Exec(func(dp *dataplane.Dataplane) { n += dp.Panics })
		if n != 0 {
			t.Errorf("%d command(s) panicked on the worker and were contained", n)
		}
	})
	return &acRig{t: t, e: e, r: r, dp: dp}
}

func (g *acRig) commit(text string) error {
	g.t.Helper()
	if err := g.e.SetCandidate(text); err != nil {
		g.t.Fatalf("candidate: %v", err)
	}
	_, err := g.e.Commit(CommitOpts{Comment: "t"})
	return err
}

// state is everything the tables hold plus the addresses each interface
// answers for, read on the worker. A route outside the default table says
// which table it is in. An interface other than a and b is named, not
// numbered: a tunnel that was recreated has a new number, and a route left on
// the old one has to show as that.
func (g *acRig) state() []string {
	g.t.Helper()
	names := g.r.IfNames()
	ifn := func(id uint16) string {
		if id < 2 {
			return fmt.Sprintf("if%d", id)
		}
		if n, ok := names[id]; ok {
			return "if:" + n
		}
		return fmt.Sprintf("if#%d(no such interface)", id)
	}
	fibs := []dataplane.FibID{}
	for _, id := range g.r.FibIDs {
		fibs = append(fibs, id)
	}
	sort.Slice(fibs, func(i, j int) bool { return fibs[i] < fibs[j] })
	var out []string
	g.r.Exec(func(dp *dataplane.Dataplane) {
		in := ""
		see := func(ri dataplane.RouteInfo) {
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(ri.Prefix4 >> 24), byte(ri.Prefix4 >> 16), byte(ri.Prefix4 >> 8), byte(ri.Prefix4)}), int(ri.Plen))
			if ri.V6 {
				p = netip.PrefixFrom(netip.AddrFrom16(ri.Prefix6), int(ri.Plen))
			}
			kind := ri.Origin
			switch {
			case ri.Discard:
				kind = "discard"
			case ri.NextTable:
				kind = fmt.Sprintf("next-table fib%d", ri.NextTableID)
			case ri.Origin == "static" && ri.V6:
				kind = fmt.Sprintf("static via %s %s", netip.AddrFrom16(ri.NextHop6), ifn(ri.IfID))
			case ri.Origin == "static":
				kind = fmt.Sprintf("static via %s %s", netip.AddrFrom4([4]byte{byte(ri.NextHop4 >> 24), byte(ri.NextHop4 >> 16), byte(ri.NextHop4 >> 8), byte(ri.NextHop4)}), ifn(ri.IfID))
			default:
				kind = fmt.Sprintf("%s %s", ri.Origin, ifn(ri.IfID))
			}
			out = append(out, fmt.Sprintf("route%s %s %s", in, p, kind))
		}
		for _, id := range fibs {
			if id != 0 {
				in = fmt.Sprintf("[fib%d]", id)
			}
			dp.WalkRoutesV4(dp.V4FibIndex(id), see)
			dp.WalkRoutesV6(dp.V6FibIndex(id), see)
		}
		used, _ := dp.AdjInUse()
		out = append(out, fmt.Sprintf("adjacencies in use %d", used))
		for ifID, name := range []string{"a", "b"} {
			v4, v6 := dp.InterfaceAddrs(uint16(ifID))
			for _, x := range v4 {
				out = append(out, fmt.Sprintf("addr %s %s", name, netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)})))
			}
			for _, x := range v6 {
				out = append(out, fmt.Sprintf("addr %s %s", name, netip.AddrFrom16(x)))
			}
		}
	})
	sort.Strings(out)
	return out
}

// selection is what the RIB would hand a fresh runner.
func (g *acRig) selection() []string { return opStrings(g.e.rib.ReinstallOps()) }

const acBadGeo = "system { geoip { country-database /nonexistent/teraplane-test.mmdb; } }\n"

func acText(aAddrs, routes string) string {
	return fmt.Sprintf(`interfaces {
    a { driver afpacket; %s }
    b { driver afpacket; address 10.2.0.1/24; address 2001:db8:2::1/64; }
}
routing {
    table main {
        %s
    }
}`, aAddrs, routes)
}

type acForm struct{ name, text string }

// The address sets interface a moves between, per family. Every ordered pair
// is committed: a changed prefix length in both directions, to and from a host
// address, an address added beside one, removed from beside one, replaced.
var acAddrs = map[string][]acForm{
	"v4": {
		{"none", ""},
		{"24", "address 10.1.0.1/24;"},
		{"16", "address 10.1.0.1/16;"},
		{"25", "address 10.1.0.1/25;"},
		{"32", "address 10.1.0.1/32;"},
		{"two24", "address 10.1.0.1/24; address 10.1.0.2/24;"},
		{"16and24", "address 10.1.0.1/16; address 10.1.0.2/24;"},
		{"other24", "address 10.1.0.2/24;"},
	},
	"v6": {
		{"none", ""},
		{"64", "address 2001:db8:1::1/64;"},
		{"48", "address 2001:db8:1::1/48;"},
		{"128", "address 2001:db8:1::1/128;"},
		{"two64", "address 2001:db8:1::1/64; address 2001:db8:1::2/64;"},
		{"48and64", "address 2001:db8:1::1/48; address 2001:db8:1::2/64;"},
		{"ll64", "address fe80::5/64; address 2001:db8:1::1/64;"},
		{"ll10", "address fe80::5/10; address 2001:db8:1::1/64;"},
	},
}

// The static routes present across the commit. The ones on interface a's own
// prefixes are the point: the RIB holds them behind the connected and local
// routes and installs them the moment the address set says so.
var acStatics = map[string][]acForm{
	"v4": {
		{"none", ""},
		{"discard24", "route 10.1.0.0/24 { discard; }"},
		{"discard16", "route 10.1.0.0/16 { discard; }"},
		{"discard32", "route 10.1.0.1/32 { discard; }"},
		{"nexthop24", "route 10.1.0.0/24 { next-hop 10.2.0.9; }"},
		{"via-a", "route 10.9.0.0/16 { next-hop 10.1.0.7; }"},
	},
	"v6": {
		{"none", ""},
		{"discard64", "route 2001:db8:1::/64 { discard; }"},
		{"discard48", "route 2001:db8:1::/48 { discard; }"},
		{"discard128", "route 2001:db8:1::1/128 { discard; }"},
		{"nexthop64", "route 2001:db8:1::/64 { next-hop 2001:db8:2::9; }"},
		{"via-a", "route 2001:db8:9::/48 { next-hop 2001:db8:1::7; }"},
	},
}

// acValid reports whether text is a configuration the engine accepts at all
// (a static whose next hop is on no connected subnet is not).
func acValid(text string) bool {
	c, err := config.Parse("t", text)
	return err == nil && config.Validate(c) == nil
}

// acBootState is the dataplane state and RIB selection of a boot from text,
// computed once per configuration: the matrix boots the same targets often.
var acBootMemo = map[string][2][]string{}

func acBootState(t *testing.T, text string) (state, selection []string) {
	t.Helper()
	if m, ok := acBootMemo[text]; ok {
		return m[0], m[1]
	}
	g := acBoot(t, text)
	m := [2][]string{g.state(), g.selection()}
	acBootMemo[text] = m
	return m[0], m[1]
}

func acDiff(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\n  got\n    %s\n  want\n    %s", what, strings.Join(got, "\n    "), strings.Join(want, "\n    "))
	}
}

// acPairs runs fn for every valid (from, to, static) combination and fails if
// there were suspiciously few, so a typo in a form cannot empty the matrix.
func acPairs(t *testing.T, min int, fn func(t *testing.T, from, to string)) {
	n := 0
	for _, fam := range []string{"v4", "v6"} {
		for _, st := range acStatics[fam] {
			for _, from := range acAddrs[fam] {
				for _, to := range acAddrs[fam] {
					fromText, toText := acText(from.text, st.text), acText(to.text, st.text)
					if from.name == to.name || !acValid(fromText) || !acValid(toText) {
						continue
					}
					n++
					t.Run(fmt.Sprintf("%s/%s/%s_to_%s", fam, st.name, from.name, to.name), func(t *testing.T) {
						fn(t, fromText, toText)
					})
				}
			}
		}
	}
	if n < min {
		t.Fatalf("only %d combinations were valid, want at least %d: a form no longer parses", n, min)
	}
}

// TestLiveAddressCommitMatchesBoot: after a live commit that changes an
// interface's addresses, the tables and the interface hold what a boot from
// the same configuration gives them.
//
// Boot is declarative and a live commit is a diff, applied adds first. The
// case that showed the difference: 10.1.0.1/24 -> 10.1.0.1/16 is "add /16"
// then "remove /24", the removal identified the address by its IP, and the
// interface lost the address and its local route while the configuration and
// `show interfaces` still had it.
func TestLiveAddressCommitMatchesBoot(t *testing.T) {
	acPairs(t, 300, func(t *testing.T, from, to string) {
		g := acBoot(t, from)
		if err := g.commit(to); err != nil {
			t.Fatalf("commit: %v", err)
		}
		state, sel := acBootState(t, to)
		acDiff(t, "dataplane after the live commit, against a boot from the same config", g.state(), state)
		acDiff(t, "RIB selection after the live commit, against boot", g.selection(), sel)
	})
}

// TestFailedAddressCommitChangesNothing: a commit that changes an interface's
// addresses and then fails leaves the dataplane and the RIB as they were, and
// the same change committed again without the failing part still lands.
//
// The failing part is a geoip database that does not open. It is applied after
// the address additions and before any removal, so the revert has additions to
// undo, and the RIB has by then been told about the new address set and told
// to forget it again.
func TestFailedAddressCommitChangesNothing(t *testing.T) {
	acPairs(t, 300, func(t *testing.T, from, to string) {
		g := acBoot(t, from)
		before, sel := g.state(), g.selection()
		err := g.commit(acBadGeo + to)
		if err == nil || !strings.Contains(err.Error(), "geoip") {
			t.Fatalf("the commit should have failed on the geoip database, got: %v", err)
		}
		acDiff(t, "dataplane after the failed commit, against before it", g.state(), before)
		acDiff(t, "RIB selection after the failed commit, against before it", g.selection(), sel)
		if err := g.commit(to); err != nil {
			t.Fatalf("second commit: %v", err)
		}
		state, sel := acBootState(t, to)
		acDiff(t, "dataplane after the retried commit, against boot", g.state(), state)
		acDiff(t, "RIB selection after the retried commit, against boot", g.selection(), sel)
	})
}
