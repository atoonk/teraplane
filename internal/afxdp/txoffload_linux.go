package afxdp

// Transmit segmentation offloads, read the same way vlanoffload_linux.go reads
// the VLAN ones: by ethtool feature NAME, because the bit positions are a
// kernel-internal enum.
//
// Why a packet-I/O layer cares: an AF_PACKET socket with VNET_HDR hands the
// kernel GSO super-frames and relies on the device to segment them (TSO/USO).
// The socket also sets PACKET_QDISC_BYPASS, and on that path the kernel does
// NOT fall back to software segmentation -- __dev_direct_xmit drops a
// super-frame the device cannot segment (it refuses a segmented list). So a
// netdev with `tso off`, or a driver without the offload, blackholes every
// bulk TCP flow the router passes through intact; measured on veth (kernel
// 6.8): every super-frame counted as a device tx_dropped, TCP collapsed to
// one MSS per RTO. The router therefore asks the device which super-frame
// types it takes before it passes any.

import "fmt"

// TxSegmentation is what a netdev segments in hardware (or in its own
// software, which for veth is the peer's GRO undoing itself): one flag per
// virtio gso_type the dataplane can pass through.
type TxSegmentation struct {
	TCPv4 bool // tx-tcp-segmentation (NETIF_F_TSO)
	TCPv6 bool // tx-tcp6-segmentation (NETIF_F_TSO6)
	UDPL4 bool // tx-udp-segmentation (NETIF_F_GSO_UDP_L4)
}

// Missing names the offloads that are off, in ethtool -K spelling, for a log
// line an operator can act on.
func (t TxSegmentation) Missing() []string {
	var m []string
	if !t.TCPv4 {
		m = append(m, "tx-tcp-segmentation")
	}
	if !t.TCPv6 {
		m = append(m, "tx-tcp6-segmentation")
	}
	if !t.UDPL4 {
		m = append(m, "tx-udp-segmentation")
	}
	return m
}

// NetdevTxSegmentation reads a kernel netdev's active transmit segmentation
// offloads. An error means the driver has no feature string set (a device
// without ethtool support); the caller decides what to assume.
func NetdevTxSegmentation(ifname string) (TxSegmentation, error) {
	have, _, err := getFeatures(ifname)
	if err != nil {
		return TxSegmentation{}, fmt.Errorf("ethtool features of %s: %w", ifname, err)
	}
	return TxSegmentation{
		TCPv4: have["tx-tcp-segmentation"].active,
		TCPv6: have["tx-tcp6-segmentation"].active,
		UDPL4: have["tx-udp-segmentation"].active,
	}, nil
}
