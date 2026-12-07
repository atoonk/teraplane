package engine

import (
	"net"
	"os"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A host rewriting a mirrored device's MAC (udev's persistent MACAddressPolicy on
// the TAP add event, landing after our SetMAC) must be undone by the link
// listener, and a device that already carries the port MAC must be left alone.
func TestLCPLinkRestoresPortMAC(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (creates a dummy link)")
	}
	const name = "tp-lcpmac0"
	want := [6]byte{0x0e, 0x73, 0x69, 0xd5, 0x0a, 0x05}
	_ = netlink.LinkDel(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}})
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Skipf("cannot add a dummy link: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(link) })
	byName := func() netlink.Link {
		t.Helper()
		l, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	got := byName()
	if err := netlink.LinkSetHardwareAddr(got, net.HardwareAddr(want[:])); err != nil {
		t.Fatal(err)
	}

	e := &Engine{}
	m := newLCPManager(e, nil)
	p := &lcpPair{name: "ens7", host: name, vif: got.Attrs().Index, mac: want, hasMAC: true}
	m.byVif[p.vif] = p

	// The host rewrites it (what udev does), and the listener sees the update.
	rogue := net.HardwareAddr{0x1a, 0xec, 0x96, 0xdb, 0x7a, 0x91}
	if err := netlink.LinkSetHardwareAddr(got, rogue); err != nil {
		t.Fatal(err)
	}
	got = byName()
	if got.Attrs().HardwareAddr.String() != rogue.String() {
		t.Fatalf("setup: link mac %s, want the rogue %s", got.Attrs().HardwareAddr, rogue)
	}
	e.lcpLink(m, netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}, Link: got})
	got = byName()
	if got.Attrs().HardwareAddr.String() != net.HardwareAddr(want[:]).String() {
		t.Fatalf("after lcpLink: mac %s, want the port's %s", got.Attrs().HardwareAddr, net.HardwareAddr(want[:]))
	}

	// A device the listener does not mirror is left alone.
	delete(m.byVif, p.vif)
	if err := netlink.LinkSetHardwareAddr(got, rogue); err != nil {
		t.Fatal(err)
	}
	got = byName()
	e.lcpLink(m, netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK}, Link: got})
	got = byName()
	if got.Attrs().HardwareAddr.String() != rogue.String() {
		t.Fatalf("an unmirrored device was touched: mac %s", got.Attrs().HardwareAddr)
	}
}
