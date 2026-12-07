package afxdp

// Promiscuous receive: an AF_XDP socket sees the frames the NIC chose to
// deliver, and a NIC delivers unicast to its own MAC, broadcast, and the
// multicast groups something on the host has joined. The dataplane joins
// nothing -- it has no kernel presence on the port -- so a solicited-node
// multicast neighbour solicitation (33:33:ff:xx:xx:xx), an OSPF hello, a
// VRRP advert, or a frame to a bridge domain's virtual MAC is dropped by the
// hardware filter before XDP runs. No counter moves anywhere.
//
// The IPv6 cross-wire test found it: the peer's ND for the port's address
// stayed `incomplete` on afxdp and afpacket while it resolved on mlx5 and
// dpdk, whose steering is promiscuous by construction. Broadcast ARP made
// IPv4 look fine. docs-site had told operators `ip link set $IF promisc on`
// by hand for the bridging and linux-cp multicast cases, and asserted a pure
// L3 router did not need it -- which is true of IPv4 and false of IPv6.
//
// So take the port promiscuous for as long as it is bound, the way the mlx5
// and dpdk drivers already do. The hold is an AF_PACKET socket that receives
// nothing (protocol 0 registers no packet handler, so it costs no per-packet
// work) with a PACKET_MR_PROMISC membership: the kernel refcounts that with
// tcpdump and everyone else, and releases it when the socket closes, which
// includes the daemon being killed -- unlike the ethtool changes in
// vlanoffload_linux.go, there is nothing to restore by hand.

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// promiscHold keeps a port promiscuous while open. Nil-safe on release.
type promiscHold struct{ fd int }

func holdPromiscuous(ifName string) (*promiscHold, error) {
	ifi, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("afxdp %s: %w", ifName, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("afxdp %s: promiscuous hold socket: %w", ifName, err)
	}
	err = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
		&unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_PROMISC})
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("afxdp %s: could not make the port promiscuous, so the NIC "+
			"would drop IPv6 neighbour solicitations, routing-protocol multicast and "+
			"bridged frames before the dataplane saw them: %w. Run `ip link set %s promisc on` "+
			"and check the driver", ifName, err, ifName)
	}
	return &promiscHold{fd: fd}, nil
}

func (h *promiscHold) release() {
	if h == nil || h.fd < 0 {
		return
	}
	unix.Close(h.fd)
	h.fd = -1
}
