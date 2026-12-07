package runner

import (
	"log/slog"
	"strings"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// afpacketGSOTypes is the dataplane.GSOCap* mask for an AF_PACKET port on
// kernel netdev dev: the super-frame types the port may pass through intact.
// A port opened without VNET_HDR passes nothing. With it, the kernel hands a
// super-frame to the device only when the device segments that type itself;
// on the qdisc-bypass path the socket uses, anything else is DROPPED by the
// kernel, not segmented (afxdp.NetdevTxSegmentation has the measurement). So
// the mask is read from the device's transmit offloads, per type, and the
// graph software-segments the rest at this egress -- slower than passthrough,
// but the packets arrive.
//
// One type also depends on the kernel: see afxdp.PacketSocketUDPGSO.
//
// Read once at open. A later `ethtool -K dev tso off` reopens the hole until
// the port is reopened; the interfaces doc says so.
func afpacketGSOTypes(dev string, gsoEnabled bool) uint8 {
	if !gsoEnabled {
		return 0
	}
	seg, err := afxdp.NetdevTxSegmentation(dev)
	if err != nil {
		slog.Warn("GSO passthrough off: cannot read the netdev's transmit offloads, so "+
			"super-frames are segmented in software at this egress", "interface", dev, "err", err)
		return 0
	}
	var mask uint8
	if seg.TCPv4 {
		mask |= dataplane.GSOCapTCPv4
	}
	if seg.TCPv6 {
		mask |= dataplane.GSOCapTCPv6
	}
	if seg.UDPL4 {
		mask |= dataplane.GSOCapUDPL4
	}
	if !afxdp.PacketSocketUDPGSO() {
		// Before Linux 6.2 the virtio-net header has no name for a UDP
		// segmentation super-frame. A packet socket refuses one on transmit,
		// so the dataplane segments it; on receive the kernel drops it before
		// the dataplane sees it, which only the sender can prevent.
		mask &^= dataplane.GSOCapUDPL4
	}
	if missing := seg.Missing(); len(missing) > 0 {
		msg := "GSO passthrough narrowed: the netdev does not segment these super-frame " +
			"types, and on the qdisc-bypass transmit path the kernel drops what it " +
			"cannot segment; the dataplane segments them in software instead"
		args := []any{"interface", dev, "missing", missing,
			"fix", "ethtool -K " + dev + " " + strings.Join(missing, " on ") + " on"}
		if !seg.TCPv4 || !seg.TCPv6 {
			slog.Warn(msg, args...) // bulk TCP through this port pays for it
		} else {
			slog.Info(msg, args...) // USO alone: most NICs lack it, few flows use it
		}
	}
	return mask
}

// warnUDPGSOReceive says what the operator of a configured veth port has to do
// on a kernel that drops UDP segmentation super-frames on their way to a
// packet socket (afxdp.PacketSocketUDPGSO). Only a veth's peer hands the
// kernel such a frame; a NIC does not build one on receive. A hot-plugged
// port does not come here: its maker is told through the API and turns the
// offload off itself.
func warnUDPGSOReceive(dev string, gsoEnabled bool) {
	if !gsoEnabled || afxdp.PacketSocketUDPGSO() || afxdp.NetdevDriver(dev) != "veth" {
		return
	}
	slog.Warn("this kernel drops a UDP segmentation super-frame on its way to a packet socket "+
		"(Linux before 6.2): a sender behind this veth that uses UDP_SEGMENT (QUIC, WireGuard) "+
		"loses those datagrams until the offload is off on the veth's other end",
		"interface", dev, "fix", "ethtool -K <peer of "+dev+"> tx-udp-segmentation off")
}
