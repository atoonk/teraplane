package runner

import (
	"os"
	"os/exec"
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestAFPacketGSOTypesFollowNetdevOffloads: the passthrough mask an AF_PACKET
// port gets is what the netdev segments, per type. A veth starts with TSO,
// TSO6 and USO on; `ethtool -K tso off` takes TCPv4 AND TCPv6 away (tso is
// the kernel's umbrella for both) and leaves USO; a port opened without
// VNET_HDR passes nothing whatever the netdev offers.
func TestAFPacketGSOTypesFollowNetdevOffloads(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (creates a veth)")
	}
	if _, err := exec.LookPath("ethtool"); err != nil {
		t.Skip("ethtool not installed")
	}
	const a, b = "tgso0", "tgso1"
	_ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}})
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}); err != nil {
		t.Skipf("veth: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}}) })
	ethtool := func(args ...string) {
		out, err := exec.Command("ethtool", append([]string{"-K", a}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("ethtool -K %s %v: %v\n%s", a, args, err, out)
		}
	}

	if got := afpacketGSOTypes(a, true); got != dataplane.GSOCapAll {
		t.Fatalf("fresh veth: mask %#x, want every type (%#x)", got, dataplane.GSOCapAll)
	}
	if got := afpacketGSOTypes(a, false); got != 0 {
		t.Fatalf("port without VNET_HDR: mask %#x, want 0", got)
	}
	ethtool("tso", "off")
	if got := afpacketGSOTypes(a, true); got != dataplane.GSOCapUDPL4 {
		t.Fatalf("tso off: mask %#x, want USO only (%#x): a TCP super-frame passed here "+
			"is dropped by the kernel on the qdisc-bypass path", got, dataplane.GSOCapUDPL4)
	}
	ethtool("tso", "on") // one call each: the umbrella and the single feature in one -K are not ordered
	ethtool("tx-tcp6-segmentation", "off")
	if got := afpacketGSOTypes(a, true); got != dataplane.GSOCapTCPv4|dataplane.GSOCapUDPL4 {
		t.Fatalf("tso6 off: mask %#x, want TCPv4+USO", got)
	}
	ethtool("tx-tcp6-segmentation", "on")
	ethtool("tx-udp-segmentation", "off")
	if got := afpacketGSOTypes(a, true); got != dataplane.GSOCapTCPv4|dataplane.GSOCapTCPv6 {
		t.Fatalf("uso off: mask %#x, want TCPv4+TCPv6", got)
	}
	if got := afpacketGSOTypes("no-such-netdev-tgso", true); got != 0 {
		t.Fatalf("unreadable netdev: mask %#x, want 0 (segment in software rather than guess)", got)
	}
}
