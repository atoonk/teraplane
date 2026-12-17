package server

import (
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dhcp"
	"github.com/atoonk/teraplane/internal/runner"
)

// dhcpInfo renders the runner's DHCP clients for GET /v1/state/dhcp.
func TestDHCPInfo(t *testing.T) {
	if got := dhcpInfo(nil, time.Now()); got.Leases == nil || len(got.Leases) != 0 {
		t.Fatalf("no clients: %+v (leases must be [], not null)", got)
	}
	now := time.Now()
	addr := netip.MustParseAddr
	l := dhcp.Lease{Addr: netip.MustParsePrefix("192.0.2.7/24"), Router: addr("192.0.2.1"), Server: addr("192.0.2.254"),
		Duration: time.Hour, Since: now.Add(-10 * time.Minute)}
	forever := dhcp.Lease{Addr: netip.MustParsePrefix("198.51.100.2/24"), Server: addr("198.51.100.1"),
		Duration: 0xffffffff * time.Second, Since: now}
	stale := l
	stale.Since = now.Add(-2 * time.Hour)
	got := dhcpInfo([]runner.DHCPStatus{
		{If: config.LogicalIf{Device: "eth0", VLAN: 100}, State: dhcp.Bound, Lease: l, Bound: true},
		{If: config.LogicalIf{Device: "eth1"}, State: dhcp.Bound, Lease: forever, Bound: true},
		{If: config.LogicalIf{Device: "eth2"}, State: dhcp.Rebinding, Lease: stale, Bound: true},
		{If: config.LogicalIf{Device: "eth3"}, State: dhcp.Selecting},
	}, now).Leases
	want := []api.DHCPInfo{
		{Interface: "eth0.100", State: "bound", Address: "192.0.2.7/24", Router: "192.0.2.1", Server: "192.0.2.254", LeaseSeconds: 3600, ExpiresIn: 3000},
		{Interface: "eth1", State: "bound", Address: "198.51.100.2/24", Server: "198.51.100.1", LeaseSeconds: 4294967295, ExpiresIn: -1},
		{Interface: "eth2", State: "rebinding", Address: "192.0.2.7/24", Router: "192.0.2.1", Server: "192.0.2.254", LeaseSeconds: 3600},
		{Interface: "eth3", State: "selecting"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}
