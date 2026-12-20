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
		{api.Interface{Driver: "dpdk", DpdkDriver: "net_mlx5"}, "up(no-link-at-open)"},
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
