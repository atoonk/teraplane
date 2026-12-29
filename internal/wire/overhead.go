// Package wire holds the wire-level values shared by every layer: the L1
// framing arithmetic (teractl monitor, the status page and the rate sampler
// all turn a byte counter into the same bit/s figure) and the VLAN tagging of
// a logical interface.
package wire

// Overhead is the per-frame bytes that are on the physical wire but NOT in
// the dataplane's byte counter, so an L1 (line-utilisation) rate must add
// them back: 20 bytes of Ethernet framing (7 preamble + 1 SFD + 12
// interframe gap) that every frame occupies, plus the 4-byte FCS the NIC
// strips before the frame reaches the datapath. Adding 24 B/frame makes the
// bit/s match what an L1 generator (wireblast, T-Rex) reports. Only real
// Ethernet ports have this overhead; shared-memory backends do not. (A dpdk
// vdev over a veth has no wire either, but it is not a driver a
// line-utilisation figure is read on.)
func Overhead(driver string) float64 {
	switch driver {
	case "afxdp", "afpacket", "mlx5", "dpdk":
		return 24
	default:
		return 0 // memif/vhostuser/tun: no wire, L1 == the byte count
	}
}

// L1Bits is the on-wire bit count for bytes carried in frames on driver.
func L1Bits(driver string, bytes, frames uint64) float64 {
	return (float64(bytes) + float64(frames)*Overhead(driver)) * 8
}
