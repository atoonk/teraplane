package main

import (
	"testing"

	"github.com/atoonk/teraplane/api"
)

func TestIfaceState(t *testing.T) {
	for _, c := range []struct {
		i    api.Interface
		want string
	}{
		{api.Interface{Driver: "afpacket"}, "up"},
		{api.Interface{Driver: "afpacket", Link: "up"}, "up"},
		{api.Interface{Driver: "afxdp", Link: "down"}, "down"},
		{api.Interface{Driver: "afpacket", Parent: "eth0", Link: "down"}, "down"},
		{api.Interface{Driver: "afpacket", Link: "down", Inactive: true}, "inactive"},
		{api.Interface{Driver: "afxdp", Link: "unknown"}, "unknown"},
		{api.Interface{Driver: "memif"}, "down(no-peer)"},
		{api.Interface{Driver: "vhostuser"}, "down(no-guest)"},
		// A dpdk port's link is live: the monitor's (Link) where it follows
		// the port, the PMD's now where it does not.
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_ixgbe", Link: "down"}, "down"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_ixgbe", Link: "up", DpdkLinkUp: true}, "up"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_ixgbe", Link: "unknown", DpdkLinkUnknown: true}, "unknown"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_null"}, "down"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_null", DpdkLinkUnknown: true}, "unknown"},
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_null", DpdkLinkUp: true}, "up"},
	} {
		if got := ifaceState(c.i); got != c.want {
			t.Errorf("%+v: %q, want %q", c.i, got, c.want)
		}
	}
}

// The live link and its eligibility win over the words for a daemon that
// gives no link: a dpdk port whose link was up at open and is down now, or
// read unknown; a memif or vhost-user VLAN unit, whose row has the parent's
// driver and link but not its connection booleans; and a memif or vhost-user
// port connected, read down since.
func TestIfaceStateLiveLinkWins(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		i    api.Interface
		want string
	}{
		{api.Interface{Driver: "dpdk", Name: "d0", DpdkDriver: "net_ixgbe", Link: api.LinkDown, Eligible: &no, OperReason: "carrier"}, "down(carrier)"},
		{api.Interface{Driver: "dpdk", Name: "d0", DpdkDriver: "net_ixgbe", Link: api.LinkUnknown, Eligible: &no, OperReason: "stale"}, "unknown(stale)"},
		{api.Interface{Driver: "dpdk", Name: "d0", DpdkDriver: "net_ixgbe", Link: api.LinkUp, Eligible: &yes}, "up"},
		{api.Interface{Driver: "memif", Name: "m0.5", Parent: "m0", Link: api.LinkUp, Eligible: &yes}, "up"},
		{api.Interface{Driver: "vhostuser", Name: "v0.5", Parent: "v0", Link: api.LinkUp, Eligible: &yes}, "up"},
		{api.Interface{Driver: "memif", Name: "m0", MemifConnected: true, Link: api.LinkDown, Eligible: &no, OperReason: "disconnected"}, "down(disconnected)"},
		{api.Interface{Driver: "vhostuser", Name: "v0", Link: api.LinkUp, Eligible: &no, OperReason: "hold-up", HoldRemainingMs: 400}, "up(hold-up:0.4s)"},
	} {
		if got := ifaceState(c.i); got != c.want {
			t.Errorf("%+v: %q, want %q", c.i, got, c.want)
		}
	}
}

func TestLinkLine(t *testing.T) {
	for _, c := range []struct {
		i    api.Interface
		want string
	}{
		{api.Interface{Name: "eth0", Link: api.LinkDown, LinkSince: "2026-12-20T03:24:50Z"}, "eth0 link down since 2026-12-20T03:24:50Z"},
		{api.Interface{Name: "eth0", Link: api.LinkDown, LinkSince: "2026-12-20T03:24:50Z", LinkReason: api.LinkReasonNetdevGone},
			"eth0 link down since 2026-12-20T03:24:50Z: the netdev this port opened was deleted; a commit that restarts the ports opens it again"},
		{api.Interface{Name: "eth0", Link: api.LinkUnknown, LinkReason: api.LinkReasonPortsNotOpen},
			"eth0 link unknown: the ports are not open (a port restart in progress, or one whose restore failed: then the dataplane is down)"},
	} {
		if got := linkLine(c.i); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

// TestPeerMemoryLost: only interfaces that gave up a connection are listed,
// under a heading of their own, and one connection is not "connections".
func TestPeerMemoryLost(t *testing.T) {
	if s := peerMemoryLost([]api.Interface{{Name: "eth0"}, {Name: "m0"}}); s != "" {
		t.Errorf("nothing was lost: %q", s)
	}
	got := peerMemoryLost([]api.Interface{{Name: "eth0"}, {Name: "m0", PeerMemoryFaults: 1}, {Name: "vm0", PeerMemoryFaults: 12}})
	const why = " the shared memory became inaccessible.\n" +
		"             The cause is not known here; look at the peer and at the\n" +
		"             host's memory.\n"
	want := "Peer connections given up:\n" +
		"  m0         peer-memory 1 connection:" + why +
		"  vm0        peer-memory 12 connections:" + why
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}
