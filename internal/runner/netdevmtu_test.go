package runner

import (
	"os"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestSetMTURaisesTheNetdev: a live `set mtu` on a kernel-netdev port lifts
// the netdev's MTU the way the open does (the kernel decides what comes off
// the wire), leaves a netdev already above it alone, never touches a device
// that is not one of the runner's ports, and the close restores the
// original once even after two raises.
func TestSetMTURaisesTheNetdev(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (creates a veth)")
	}
	const a, b = "tmtu0", "tmtu1"
	_ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}})
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}); err != nil {
		t.Skipf("veth: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}}) })
	mtu := func(n string) int {
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		return l.Attrs().MTU
	}

	r := &Runner{IfIDs: map[config.LogicalIf]uint16{{Device: a}: 0, {Device: b}: 1}}
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2, BufSize: 9344})
	r.Workers = append(r.Workers, newWorker(0, dp, &spinIO{}, -1))
	go r.Workers[0].run(64)
	t.Cleanup(r.Stop)

	// The open's raise: a is a netdev port from here on; b is not a port.
	if err := r.ensureNetdevMTU(a, 1500); err != nil {
		t.Fatal(err)
	}
	if err := r.SetMTU(a, 0, 4000); err != nil {
		t.Fatal(err)
	}
	if got := mtu(a); got != 4000 {
		t.Fatalf("live set mtu 4000 left the netdev at %d", got)
	}
	if got := dp.InterfaceMTU(0); got != 4000 {
		t.Fatalf("dataplane mtu %d", got)
	}
	if err := r.SetMTU(a, 0, 9000); err != nil {
		t.Fatal(err)
	}
	if got := mtu(a); got != 9000 {
		t.Fatalf("second raise left the netdev at %d", got)
	}
	if err := r.SetMTU(a, 0, 1500); err != nil {
		t.Fatal(err)
	}
	if got := mtu(a); got != 9000 {
		t.Fatalf("shrinking narrowed the netdev to %d; the graph enforces the mtu, the kernel is raise-only", got)
	}
	if err := r.SetMTU(b, 0, 9000); err != nil {
		t.Fatal(err)
	}
	if got := mtu(b); got != 1500 {
		t.Fatalf("a device that is not a port was raised to %d", got)
	}
	if n := len(r.closeAll); n != 1 {
		t.Fatalf("%d restores registered for one device, want 1", n)
	}

	// A bond's MTU governs its members' netdevs: b becomes a netdev port and
	// a member of bond0, and a raise on bond0 lands on b (a is not a member
	// and stays where it is).
	if err := r.ensureNetdevMTU(b, 1500); err != nil {
		t.Fatal(err)
	}
	r.bonds = map[string]bondApplied{"bond0": {ifID: 2, members: []string{b}}}
	if err := r.SetMTU("bond0", 0, 9000); err != nil {
		t.Fatal(err)
	}
	if got := mtu(b); got != 9000 {
		t.Fatalf("a live raise on the bond left member %s at %d", b, got)
	}
	if got := mtu(a); got != 9000 {
		t.Fatalf("the non-member moved to %d", got)
	}
	for _, c := range r.closeAll {
		_ = c()
	}
	if got := mtu(a); got != 1500 {
		t.Fatalf("close restored the netdev to %d, want 1500", got)
	}
	if got := mtu(b); got != 1500 {
		t.Fatalf("close restored the member netdev to %d, want 1500", got)
	}
}

// TestRestoreNetdevMTUAtClose: a driver that moves the netdev's MTU while
// the port is open (DPDK's mlx5 PMD sets it to the pool ceiling) has it put
// back at close, after the closers registered later (the device's own) ran.
func TestRestoreNetdevMTUAtClose(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (creates a veth)")
	}
	const a, b = "tmtr0", "tmtr1"
	_ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}})
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a, MTU: 1500}, PeerName: b}); err != nil {
		t.Skipf("veth: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}}) })
	setMTU := func(m int) {
		l, err := netlink.LinkByName(a)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetMTU(l, m); err != nil {
			t.Fatal(err)
		}
	}
	mtu := func() int {
		l, err := netlink.LinkByName(a)
		if err != nil {
			t.Fatal(err)
		}
		return l.Attrs().MTU
	}

	r := &Runner{}
	r.restoreNetdevMTUAtClose(a)
	r.restoreNetdevMTUAtClose("tmtr-absent") // not a netdev: nothing registered
	if len(r.closeAll) != 1 {
		t.Fatalf("%d closers registered, want 1", len(r.closeAll))
	}
	setMTU(1966) // the PMD's Open
	// The device's own close, registered after: it must run first and see
	// the PMD's MTU still in place.
	var atDevClose int
	r.closeAll = append(r.closeAll, func() error { atDevClose = mtu(); return nil })
	r.close()
	if atDevClose != 1966 {
		t.Fatalf("the restore ran before the device closed (mtu %d at device close)", atDevClose)
	}
	if got := mtu(); got != 1500 {
		t.Fatalf("netdev left at %d after close, want 1500", got)
	}
}
