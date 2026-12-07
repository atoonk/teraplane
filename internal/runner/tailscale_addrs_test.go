package runner

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// A tailnet can reassign a node's addresses (a re-registration, a new state
// dir). The old address must stop being local, or this router keeps swallowing
// traffic for whichever node holds it now. Found walking the tailscale-gateway
// how-to: a state-dir change left the previous 100.x address in the FIB.
func TestTailscaleAddrChangeWithdrawsTheOldAddress(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	v4 := func(s string) uint32 { return be32(netip.MustParseAddr(s)) }
	v6 := func(s string) dataplane.IP6 { return dataplane.IP6(netip.MustParseAddr(s).As16()) }
	pfx := func(ss ...string) (out []netip.Prefix) {
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}

	first := pfx("100.64.0.93/32", "fd7a:115c:a1e0::5d/128")
	applyTailscaleAddrs(dp, 0, nil, first)
	if _, ok := dp.OwnerOfAddr4(v4("100.64.0.93")); !ok {
		t.Fatal("first IPv4 address not programmed")
	}
	if _, ok := dp.OwnerOfAddr6(v6("fd7a:115c:a1e0::5d")); !ok {
		t.Fatal("first IPv6 address not programmed")
	}

	second := pfx("100.64.0.94/32", "fd7a:115c:a1e0::5e/128")
	applyTailscaleAddrs(dp, 0, first, second)
	if _, ok := dp.OwnerOfAddr4(v4("100.64.0.93")); ok {
		t.Error("old IPv4 tailnet address still local after reassignment")
	}
	if _, ok := dp.OwnerOfAddr6(v6("fd7a:115c:a1e0::5d")); ok {
		t.Error("old IPv6 tailnet address still local after reassignment")
	}
	if _, ok := dp.OwnerOfAddr4(v4("100.64.0.94")); !ok {
		t.Error("new IPv4 address not programmed")
	}
	if _, ok := dp.OwnerOfAddr6(v6("fd7a:115c:a1e0::5e")); !ok {
		t.Error("new IPv6 address not programmed")
	}

	// An unchanged re-push (every status poll that reports the same set) must
	// leave the addresses in place, not remove and re-add them.
	applyTailscaleAddrs(dp, 0, second, second)
	if _, ok := dp.OwnerOfAddr4(v4("100.64.0.94")); !ok {
		t.Error("unchanged re-push dropped the IPv4 address")
	}
}
