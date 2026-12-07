package runner

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// An address is an IP the interface answers for and a connected prefix, and a
// commit can change one without the other. delAddr is told what the interface
// keeps (rest) so it removes exactly the difference. The oracle throughout:
// after the removal the dataplane holds what a dataplane built from rest alone
// holds.

func amPfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// amBuild is a one-port dataplane with addrs added in order, the derived
// link-local included, as programLogical leaves an interface.
func amBuild(r *Runner, addrs []netip.Prefix) *dataplane.Dataplane {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	for _, a := range addrs {
		r.addAddr(dp, 0, a)
	}
	dp.SetInterfaceLinkLocal6(0)
	return dp
}

// amDump is the routes of the default tables, the interface's addresses and
// the adjacency count, sorted.
func amDump(dp *dataplane.Dataplane) string {
	var out []string
	see := func(ri dataplane.RouteInfo) {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(ri.Prefix4 >> 24), byte(ri.Prefix4 >> 16), byte(ri.Prefix4 >> 8), byte(ri.Prefix4)}), int(ri.Plen))
		if ri.V6 {
			p = netip.PrefixFrom(netip.AddrFrom16(ri.Prefix6), int(ri.Plen))
		}
		out = append(out, fmt.Sprintf("route %s %s", p, ri.Origin))
	}
	dp.WalkRoutesV4(0, see)
	dp.WalkRoutesV6(0, see)
	v4, v6 := dp.InterfaceAddrs(0)
	for _, x := range v4 {
		out = append(out, fmt.Sprintf("addr %s", netip.AddrFrom4([4]byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)})))
	}
	for _, x := range v6 {
		out = append(out, fmt.Sprintf("addr %s", netip.AddrFrom16(x)))
	}
	used, _ := dp.AdjInUse()
	out = append(out, fmt.Sprintf("adjacencies %d", used))
	sort.Strings(out)
	return strings.Join(out, "\n    ")
}

// Every case: build `have`, remove `del` in order (each told that `rest`
// stays), and compare with a dataplane built from `rest`.
func TestDelAddrLeavesWhatTheRemainderBuilds(t *testing.T) {
	for _, tc := range []struct {
		name            string
		have, del, rest []string
		// nothing: the correct removal changes nothing (the form removed adds
		// no route of its own beside the one that stays), so the case guards
		// against removing too much.
		nothing bool
	}{
		// A changed prefix length, as a commit delivers it: the new form is
		// already on the interface when the old one is removed.
		{"v4 /24 to /16", []string{"10.2.0.1/24", "10.2.0.1/16"}, []string{"10.2.0.1/24"}, []string{"10.2.0.1/16"}, false},
		{"v4 /16 to /24", []string{"10.2.0.1/16", "10.2.0.1/24"}, []string{"10.2.0.1/16"}, []string{"10.2.0.1/24"}, false},
		{"v4 /24 to /32", []string{"10.2.0.1/24", "10.2.0.1/32"}, []string{"10.2.0.1/24"}, []string{"10.2.0.1/32"}, false},
		{"v4 /32 to /24", []string{"10.2.0.1/32", "10.2.0.1/24"}, []string{"10.2.0.1/32"}, []string{"10.2.0.1/24"}, true},
		{"v6 /64 to /48", []string{"2001:db8:2::1/64", "2001:db8:2::1/48"}, []string{"2001:db8:2::1/64"}, []string{"2001:db8:2::1/48"}, false},
		{"v6 /48 to /64", []string{"2001:db8:2::1/48", "2001:db8:2::1/64"}, []string{"2001:db8:2::1/48"}, []string{"2001:db8:2::1/64"}, false},
		{"v6 /64 to /128", []string{"2001:db8:2::1/64", "2001:db8:2::1/128"}, []string{"2001:db8:2::1/64"}, []string{"2001:db8:2::1/128"}, false},
		{"v6 /128 to /64", []string{"2001:db8:2::1/128", "2001:db8:2::1/64"}, []string{"2001:db8:2::1/128"}, []string{"2001:db8:2::1/64"}, true},
		{"link-local /64 to /10", []string{"fe80::5/64", "2001:db8:2::1/64", "fe80::5/10"}, []string{"fe80::5/64"}, []string{"fe80::5/10", "2001:db8:2::1/64"}, true},

		// Two addresses in one subnet: the connected route is shared and
		// stays with the one that stays.
		{"v4 one of two in a /24", []string{"10.2.0.1/24", "10.2.0.2/24"}, []string{"10.2.0.1/24"}, []string{"10.2.0.2/24"}, false},
		{"v6 one of two in a /64", []string{"2001:db8:2::1/64", "2001:db8:2::2/64"}, []string{"2001:db8:2::1/64"}, []string{"2001:db8:2::2/64"}, false},
		{"v4 both of two in a /24", []string{"10.2.0.1/24", "10.2.0.2/24"}, []string{"10.2.0.1/24", "10.2.0.2/24"}, nil, false},

		// Overlapping subnets on one interface. The dataplane's own test for
		// "another address shares this subnet" is by IP and answers yes here
		// when the configuration says no.
		{"v4 the /24 of a /24 and a /16", []string{"10.2.0.1/24", "10.2.0.2/16"}, []string{"10.2.0.1/24"}, []string{"10.2.0.2/16"}, false},
		{"v4 the /16 of a /24 and a /16", []string{"10.2.0.1/24", "10.2.0.2/16"}, []string{"10.2.0.2/16"}, []string{"10.2.0.1/24"}, false},
		{"v4 both, the /16 first", []string{"10.2.0.1/16", "10.2.0.2/24"}, []string{"10.2.0.1/16", "10.2.0.2/24"}, nil, false},
		{"v4 both, the /24 first", []string{"10.2.0.1/16", "10.2.0.2/24"}, []string{"10.2.0.2/24", "10.2.0.1/16"}, nil, false},
		{"v6 the /64 of a /64 and a /48", []string{"2001:db8:2::1/64", "2001:db8:2::2/48"}, []string{"2001:db8:2::1/64"}, []string{"2001:db8:2::2/48"}, false},
		{"v6 both, the /48 first", []string{"2001:db8:2::1/48", "2001:db8:2::2/64"}, []string{"2001:db8:2::1/48", "2001:db8:2::2/64"}, nil, false},

		// Plain removals, and removing the last address.
		{"v4 the only address", []string{"10.2.0.1/24"}, []string{"10.2.0.1/24"}, nil, false},
		{"v6 the only address", []string{"2001:db8:2::1/64"}, []string{"2001:db8:2::1/64"}, nil, false},
		{"v4 one of two subnets", []string{"10.2.0.1/24", "10.3.0.1/24"}, []string{"10.2.0.1/24"}, []string{"10.3.0.1/24"}, false},
		{"a configured link-local", []string{"fe80::5/64", "2001:db8:2::1/64"}, []string{"fe80::5/64"}, []string{"2001:db8:2::1/64"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &Runner{}
			have, del, rest := amPfx(tc.have...), amPfx(tc.del...), amPfx(tc.rest...)
			dp := amBuild(r, have)
			if before := amDump(dp); (before == amDump(amBuild(r, rest))) != tc.nothing {
				t.Fatalf("control: starting state equals the remainder = %v, the case says %v:\n    %s", !tc.nothing, tc.nothing, before)
			}
			for _, a := range del {
				r.delAddr(dp, 0, a, rest)
			}
			if got, want := amDump(dp), amDump(amBuild(r, rest)); got != want {
				t.Errorf("after removing %v with %v staying:\n  got\n    %s\n  want (a dataplane built from what stays)\n    %s", tc.del, tc.rest, got, want)
			}
		})
	}
}

// A neighbor's host route lives under a connected prefix. When that prefix
// goes and another one on the same interface still reaches the neighbor, the
// host route stays; when none does, it goes with the prefix.
func TestDelAddrKeepsNeighborsAnotherPrefixReaches(t *testing.T) {
	r := &Runner{}
	near, far := netip.MustParseAddr("10.2.0.99"), netip.MustParseAddr("10.2.5.5")
	glean := func(dp *dataplane.Dataplane, h netip.Addr) {
		t.Helper()
		dp.ResolveEgressL2(0, be32(h)) // traffic to h: installs its host route and starts resolution
		if got := originAt(dp, netip.PrefixFrom(h, 32)); got == "" {
			t.Fatalf("control: no host route for %s after traffic to it", h)
		}
	}
	host := func(dp *dataplane.Dataplane, h netip.Addr) bool {
		return originAt(dp, netip.PrefixFrom(h, 32)) != ""
	}

	// 10.2.0.1/16 and 10.2.0.2/24; the /16 is removed and the /24 stays.
	dp := amBuild(r, amPfx("10.2.0.1/16", "10.2.0.2/24"))
	glean(dp, near)
	glean(dp, far)
	r.delAddr(dp, 0, netip.MustParsePrefix("10.2.0.1/16"), amPfx("10.2.0.2/24"))
	if !host(dp, near) {
		t.Errorf("the host route for %s is gone; 10.2.0.0/24 is still connected and reaches it", near)
	}
	if host(dp, far) {
		t.Errorf("the host route for %s is still there; no connected prefix reaches it any more", far)
	}

	// The prefix length changes and the address stays: /16 -> /24.
	dp = amBuild(r, amPfx("10.2.0.1/16", "10.2.0.1/24"))
	glean(dp, near)
	glean(dp, far)
	r.delAddr(dp, 0, netip.MustParsePrefix("10.2.0.1/16"), amPfx("10.2.0.1/24"))
	if !host(dp, near) || host(dp, far) {
		t.Errorf("after /16 -> /24: host route for %s present=%v (want true), for %s present=%v (want false)", near, host(dp, near), far, host(dp, far))
	}

	// The entry for the removed address itself in rest is not "another
	// prefix": removing 10.2.0.1/24 with rest still naming it (a caller that
	// passes the old list) must not keep neighbors alive through it.
	dp = amBuild(r, amPfx("10.2.0.1/24", "10.2.0.1/16"))
	glean(dp, near)
	r.delAddr(dp, 0, netip.MustParsePrefix("10.2.0.1/16"), amPfx("10.2.0.1/16", "10.2.0.1/24"))
	if !host(dp, near) {
		t.Errorf("the host route for %s is gone; 10.2.0.0/24 stays and reaches it", near)
	}
	dp = amBuild(r, amPfx("10.2.0.1/24", "10.2.0.1/16"))
	glean(dp, far)
	r.delAddr(dp, 0, netip.MustParsePrefix("10.2.0.1/16"), amPfx("10.2.0.1/16", "10.2.0.1/24"))
	if host(dp, far) {
		t.Errorf("the host route for %s survived the removal of the only prefix that reached it", far)
	}

	// IPv6.
	near6, far6 := netip.MustParseAddr("2001:db8:2::99"), netip.MustParseAddr("2001:db8:2:5::5")
	glean6 := func(dp *dataplane.Dataplane, h netip.Addr) {
		t.Helper()
		ip := dataplane.IP6(h.As16())
		dp.ResolveEgressL2v6(0, &ip)
		if got := originAt(dp, netip.PrefixFrom(h, 128)); got == "" {
			t.Fatalf("control: no host route for %s after traffic to it", h)
		}
	}
	dp = amBuild(r, amPfx("2001:db8:2::1/48", "2001:db8:2::2/64"))
	glean6(dp, near6)
	glean6(dp, far6)
	r.delAddr(dp, 0, netip.MustParsePrefix("2001:db8:2::1/48"), amPfx("2001:db8:2::2/64"))
	if got := originAt(dp, netip.PrefixFrom(near6, 128)); got == "" {
		t.Errorf("the host route for %s is gone; 2001:db8:2::/64 is still connected and reaches it", near6)
	}
	if got := originAt(dp, netip.PrefixFrom(far6, 128)); got != "" {
		t.Errorf("the host route for %s is still there; no connected prefix reaches it any more", far6)
	}
}
