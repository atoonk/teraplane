package runner

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// originAt is the origin the dataplane reports for the exact route p in the
// default table, and "" when there is none.
func originAt(dp *dataplane.Dataplane, p netip.Prefix) string {
	got := ""
	if p.Addr().Is4() {
		want := be32(p.Addr())
		dp.WalkRoutesV4(0, func(ri dataplane.RouteInfo) {
			if ri.Prefix4 == want && int(ri.Plen) == p.Bits() {
				got = ri.Origin
			}
		})
		return got
	}
	want := dataplane.IP6(p.Addr().As16())
	dp.WalkRoutesV6(0, func(ri dataplane.RouteInfo) {
		if ri.Prefix6 == want && int(ri.Plen) == p.Bits() {
			got = ri.Origin
		}
	})
	return got
}

// A host address (/32, /128) on an ordinary port is the address and nothing
// else. Its "connected prefix" is the address itself, so a connected route for
// it lands on the local route's own slot and replaces it: the router then
// resolved its own address on the wire (an ARP request for itself, never
// answered) and did not answer a ping to it. The tunnel branch of addAddr
// always skipped the prefix route for a host address; the ordinary branch did
// not.
func TestHostAddressKeepsItsLocalRoute(t *testing.T) {
	for _, s := range []string{"10.255.0.1/32", "2001:db8:ff::1/128"} {
		t.Run(s, func(t *testing.T) {
			r := &Runner{}
			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
			dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
			a := netip.MustParsePrefix(s)
			r.addAddr(dp, 0, a)
			if got := originAt(dp, a); got != "local" {
				t.Errorf("%s is a %q route after the address was added, want local", s, got)
			}
			r.delAddr(dp, 0, a, nil)
			if got := originAt(dp, a); got != "" {
				t.Errorf("%s still has a %q route after the address was removed", s, got)
			}
		})
	}
}

// The control: an address with a real subnet gets both routes, and loses both.
func TestSubnetAddressGetsBothRoutes(t *testing.T) {
	for _, s := range []string{"10.2.0.1/24", "2001:db8:2::1/64"} {
		t.Run(s, func(t *testing.T) {
			r := &Runner{}
			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
			dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
			a := netip.MustParsePrefix(s)
			host := netip.PrefixFrom(a.Addr(), a.Addr().BitLen())
			r.addAddr(dp, 0, a)
			if got := originAt(dp, host); got != "local" {
				t.Errorf("%s is a %q route, want local", host, got)
			}
			if got := originAt(dp, a.Masked()); got != "connected" {
				t.Errorf("%s is a %q route, want connected", a.Masked(), got)
			}
			r.delAddr(dp, 0, a, nil)
			if got := originAt(dp, host) + originAt(dp, a.Masked()); got != "" {
				t.Errorf("routes left after the address was removed: %q", got)
			}
		})
	}
}
