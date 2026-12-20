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
