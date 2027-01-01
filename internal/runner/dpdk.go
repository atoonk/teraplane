package runner

// The build-independent half of the dpdk driver: what a config resolves to
// and how the runner orders its opens, kept out of the tagged file so the
// untagged build and its tests see the same decisions the tagged one acts
// on.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// DpdkPortInfo is what `show interfaces` reports for an open dpdk port:
// the PMD, whether the kernel still has a netdev for the device, the link
// as the backend saw it at open, and the drops the NIC itself counts.
type DpdkPortInfo struct {
	Device    string
	Driver    string
	Coexists  bool
	LinkUp    bool
	SpeedMbps uint32
	Missed    uint64 // frames the NIC had no descriptor for (imissed)
	NoBuffer  uint64 // frames the PMD had no mbuf for (rx_nombuf)
	InErrors  uint64
	OutErrors uint64
}

// Lost is how many packets found no buffer in the card's receive rings, as far as its
// driver says. Packets with receive errors are not in it. mlx5 counts in NoBuffer the
// buffers of every refill that failed, hundreds at a time, also when it gets them a moment
// later and nothing is lost. What is lost is in Missed there.
func (i DpdkPortInfo) Lost() uint64 {
	if i.Driver == "mlx5_pci" {
		return i.Missed
	}
	return i.Missed + i.NoBuffer
}

// dpdkDeviceString resolves what to hand dpdk.Open: the `dpdk { device }`
// string when written, else the interface name (a kernel netdev the backend
// maps to its PCI address). A net_af_packet vdev opens ONE queue pair
// whatever it is asked for unless `qpairs` is in its devargs, so the wider
// of the receive and transmit counts is appended when the operator did not
// write one -- transmit, because beside a wider interface this port gets a
// transmit queue per worker, and a pair is one of each.
func dpdkDeviceString(name string, ifc *config.Interface, rx, tx int) (device, devargs string) {
	device = name
	if ifc.DPDK != nil {
		if ifc.DPDK.Device != "" {
			device = ifc.DPDK.Device
		}
		devargs = ifc.DPDK.DevArgs
	}
	if strings.HasPrefix(device, "net_af_packet") && !strings.Contains(device, "qpairs=") && !strings.Contains(devargs, "qpairs=") {
		device = fmt.Sprintf("%s,qpairs=%d", device, max(rx, tx, 1))
	}
	return device, devargs
}

// dpdkHasNetdev reports whether the interface name is also a kernel netdev
// -- a bifurcated Mellanox port, or a vdev the operator named after the
// veth it rides. Such a port keeps its ifindex and sends host-stack traffic
// through the kernel exactly as mlx5 does; one without is injection-only.
func dpdkHasNetdev(name string) bool {
	_, err := os.Stat(filepath.Join("/sys/class/net", name))
	return err == nil
}

// dpdkOpenOrder returns the indices of names in the order their devices
// must be opened: dpdk PCI devices first, then everything else in place.
// Port numbering is untouched -- only the order of the Open calls moves.
func dpdkOpenOrder(cfg *config.Config, names []string) []int {
	order := make([]int, 0, len(names))
	for i, n := range names {
		if ifc := cfg.Interfaces[n]; ifc != nil && ifc.Driver == "dpdk" && !ifc.DPDK.IsVdev() {
			order = append(order, i)
		}
	}
	for i, n := range names {
		if ifc := cfg.Interfaces[n]; ifc == nil || ifc.Driver != "dpdk" || ifc.DPDK.IsVdev() {
			order = append(order, i)
		}
	}
	return order
}

// dpdkOneOpenPMDs are the poll-mode drivers that cannot probe a device a
// second time in one process. A port restart closes every port and opens it
// again; on one of these the re-probe fails, the restore of the previous
// config fails the same way, and the daemon is left with no dataplane. So a
// commit that would restart the ports is refused while such a device is
// open, with the fix: the change goes in the config file, the daemon is
// restarted. The value is the reason the refusal quotes.
var dpdkOneOpenPMDs = map[string]string{
	// net_ena keeps its ena_com memzone across rte_eth_dev_close, so the next
	// probe fails allocating it (-12 ENOMEM, "Failed to attach device on
	// primary process") -- DPDK 23.11's driver, not this datapath; see
	// packetio dpdk/EC2.md.
	"net_ena": "the ENA poll-mode driver keeps its device memory on close, so a second probe fails",
}

// dpdkReopenBlocker is the reason an open dpdk port stops the ports being
// restarted, or "" when its PMD reopens like any other.
func dpdkReopenBlocker(name string, info DpdkPortInfo) string {
	why, ok := dpdkOneOpenPMDs[info.Driver]
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s (dpdk %s on %s) cannot be reopened in this process: %s",
		name, info.Driver, info.Device, why)
}

// dpdkFrameOverhead is what comes before the packet in a packetio dpdk
// frame: the mempool's object header (64), the mbuf (128) and the headroom
// (128). The device reports what is left as Capabilities().MaxFrameSize,
// and the open path checks the two against each other.
const dpdkFrameOverhead = 320

// dpdkHeaderRoom is the L2 overhead a frame must carry beyond the MTU:
// Ethernet header, one VLAN tag, FCS -- packetio's own "mtu + 22" rule.
const dpdkHeaderRoom = 22

// dpdkFrameSizeFor is the frame a dpdk device is opened with for a pool
// tier: the smallest power of two (packetio wants one) that holds the
// tier's largest MTU, its L2 overhead and the frame's own overhead.
//
//	tier     largest MTU   needs   frame   carries
//	default  1966          2308    4096    3776
//	middle   4014          4356    8192    7872
//	jumbo    9262          9604    16384   16064
//
// It is computed and not a table because the table was wrong once: the
// middle tier was given 4096, which carries 3776 where 4036 are needed, and
// every dpdk port with an mtu of 1967 to 4014 refused to open.
//
// It has to be the tier's ceiling and not the interface's configured MTU
// because `mtu` is a live attribute (SetMTU) while a PMD's frame size is
// fixed at Open: opening at the configured value would leave a later
// `set ... mtu` accepted by the dataplane and dropped by the NIC.
func dpdkFrameSizeFor(poolBufSize int) int {
	need := config.PoolMTUCeiling(poolBufSize) + dpdkHeaderRoom + dpdkFrameOverhead
	n := 4096
	for n < need {
		n <<= 1
	}
	return n
}

// PortMTUCeiling reports the MTU a port is capped at below the pool's own
// ceiling, when its backend was opened with a frame that carries less: a
// dpdk PMD that would not take the tier's MTU, an AF_XDP UMEM chunk, an
// afpacket or mlx5 frame. `mtu` is live everywhere else; an edit above the
// ceiling is refused at commit, because the frame was fixed when the port
// opened.
func (r *Runner) PortMTUCeiling(dev string) (int, bool) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	m, ok := r.portMTUCap[dev]
	return m, ok
}

// setPortMTUCap records a port's ceiling; the smallest one wins when a port
// is opened in several pieces (one per queue).
func (r *Runner) setPortMTUCap(dev string, mtu int) {
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	if r.portMTUCap == nil {
		r.portMTUCap = map[string]int{}
	}
	if cur, ok := r.portMTUCap[dev]; !ok || mtu < cur {
		r.portMTUCap[dev] = mtu
	}
}

// PoolBufSize is how much a packet buffer holds in the workers' pools.
func (r *Runner) PoolBufSize() int { return r.poolBufSize }

// PoolMTUCeiling is the largest MTU the workers' pools carry. It is fixed
// for the runner's life: crossing it takes a restart with the larger mtu in
// the config file, which is what sizes the pools (config.PoolBufSize).
func (r *Runner) PoolMTUCeiling() int { return config.PoolMTUCeiling(r.poolBufSize) }

// workerPoolSize is how many buffers of bufSize bytes a worker's pool needs for this config, 0 for the default.
func workerPoolSize(cfg *config.Config, bufSize int) int {
	if afpacket.GSOConfigured() {
		for _, ifc := range cfg.Interfaces {
			if isAFPacketDriver(ifc.Driver) {
				return poolSizeFor(bufSize)
			}
		}
	}
	return 0
}

// poolSizeFor is how many buffers a worker's pool holds when offload
// passthrough can chain super-frames through it: a full vector of
// worst-case chains, four times over, never fewer than the default.
func poolSizeFor(bufSize int) int {
	const maxSuper = 65535 + 14 + 4 // the largest super-frame afpacket delivers
	chainMax := (maxSuper + bufSize - dataplane.Headroom - 1) / (bufSize - dataplane.Headroom)
	n := 8192
	for n < 4*dataplane.MaxFrame*chainMax {
		n <<= 1
	}
	return n
}

// sysfsPCIRoot is where a PCI device's attributes are read from. A variable
// so the bifurcation check below can be pointed at a fake tree in tests.
var sysfsPCIRoot = "/sys/bus/pci/devices"

// dpdkUserspaceDrivers are the kernel drivers `dpdk-devbind.py --bind` puts
// a device on to hand it to a userspace PMD.
var dpdkUserspaceDrivers = map[string]bool{"vfio-pci": true, "uio_pci_generic": true, "igb_uio": true}

// dpdkBifurcatedRefusal refuses a Mellanox/NVIDIA device that has been taken
// away from the kernel.
//
// The traditional DPDK recipe -- devbind the card to vfio-pci and let the PMD
// own it -- is wrong for ConnectX. The mlx5 PMD is BIFURCATED: it drives the
// card through the kernel's own mlx5_core and libibverbs while the netdev
// stays, and a card bound to vfio-pci is simply invisible to it (DPDK 23.11
// mlx5.rst: "User space I/O kernel modules (uio and igb_uio) are not used").
//
// Nothing downstream says so. On sao-1 (ConnectX-6 Dx, 0000:c1:00.1 bound to
// vfio-pci) dpdk-testpmd reports "Requested device ... cannot be used / No
// probed ethernet devices", and the EAL hands packetio "-12 (Cannot allocate
// memory)" -- an operator reading that goes looking for hugepages, which is
// not the problem and cannot become the problem. So the check runs before
// Open and says what to type instead.
func dpdkBifurcatedRefusal(device string) error {
	bdf, _, _ := strings.Cut(device, ",")
	dir := filepath.Join(sysfsPCIRoot, bdf)
	vendor, err := os.ReadFile(filepath.Join(dir, "vendor"))
	if err != nil || strings.TrimSpace(string(vendor)) != "0x15b3" {
		// Not a PCI device this box knows, or not Mellanox: nothing to say.
		return nil
	}
	drv, err := os.Readlink(filepath.Join(dir, "driver"))
	if err != nil {
		return nil // bound to nothing at all; let the EAL report that
	}
	name := filepath.Base(drv)
	if !dpdkUserspaceDrivers[name] {
		return nil
	}
	return fmt.Errorf("%s is a Mellanox/NVIDIA card bound to %s: DPDK's mlx5 driver is bifurcated "+
		"and cannot see a device taken from the kernel, so no port is probed. Give it back with "+
		"`dpdk-devbind.py --bind=mlx5_core %s` and name the interface by its kernel name -- DPDK "+
		"drives a ConnectX with its netdev in place (or use `driver mlx5`)", bdf, name, bdf)
}
