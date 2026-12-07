//go:build linux && cgo && dpdk && amd64

package runner

// The dpdk driver: any NIC with a DPDK poll-mode driver, through packetio's
// dpdk backend. Intel ixgbe/i40e/ice, AWS ENA, virtio and Broadcom behind
// vfio-pci; Mellanox through bifurcation with the kernel netdev left in
// place; and virtual devices (net_af_packet over a veth, net_tap, net_null)
// that need no NIC at all, which is what the labs run.
//
// To the datapath this is mlx5 again: packetio answers the same three
// capabilities the same way -- BlockingPoll=false (workers spin),
// Offload=false (super-frames are segmented in software), GatherTx=false
// (a packet is copied into the DMA region) -- and every one of those paths
// already exists in internal/pktio. Nothing here touches forwarding.
//
// What is new is everything around device identity and process state:
//
//   - A vfio-bound port has NO kernel netdev: no MAC, no ifindex, no sysfs
//     queue count. The MAC comes from the PMD (Info().MAC) unless the config
//     names one; the ifindex stays 0 and the port joins r.injectPorts so the
//     host stack's own traffic (native BGP, ping) leaves through the graph
//     instead of a raw socket that has nothing to write to.
//   - DPDK's environment (the EAL) is initialised once per process by the
//     FIRST Open, which fixes hugepages-or-not, PCI-or-not, log level and
//     the extra arguments for good. Every Open here passes the same
//     process-wide settings from `system { dpdk { ... } }`, so the outcome
//     does not depend on interface iteration order, and the multi-interface
//     opener puts PCI devices first because a vdev-first process can never
//     open PCI afterwards (packetio bakes --no-pci into the EAL).
//
// The build tag is why this file exists: the backend is cgo against
// libdpdk (`apt install dpdk libdpdk-dev`, DPDK 23.11), and the default
// build of this tree is pure Go. `make build DPDK=1` produces a binary that
// can open these devices; every other build refuses the driver with an error
// that says so (dpdk_absent.go).

import (
	"fmt"
	"log/slog"
	"sync/atomic"

	"github.com/atoonk/packetio"
	pktdpdk "github.com/atoonk/packetio/dpdk"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/pktio"
)

func init() { compiledDrivers["dpdk"] = true }

// dpdkFrameSizeFor is the frame a dpdk device is opened with for a pool
// tier. A packet starts 320 bytes into a packetio frame (mempool + mbuf +
// headroom), so the backend's 2048 default carries 1728 bytes -- less than
// the default tier's MTU plus an Ethernet header. 4096 carries 3776, which
// holds the 4096 tier's largest MTU with a VLAN tag with room; the jumbo
// tier takes 16384 (16064 usable; packetio wants a power of two). It has to
// be the tier's ceiling and not the interface's configured MTU because
// `mtu` is a live attribute (SetMTU) while a PMD's frame size is fixed at
// Open: opening at the configured value would leave a later `set ... mtu`
// accepted by the dataplane and dropped by the NIC.
func dpdkFrameSizeFor(poolBufSize int) int {
	if poolBufSize > config.PoolBufSizeMid {
		return 16384
	}
	return 4096
}

// dpdkHeaderRoom is the L2 overhead a frame must carry beyond the MTU:
// Ethernet header, one VLAN tag, FCS -- packetio's own "mtu + 22" rule.
const dpdkHeaderRoom = 22

// dpdkEALStarted is set before the first Open of this process, whether or
// not it succeeds: a failed EAL initialisation leaves DPDK in a state a
// second attempt cannot repair either, so from the engine's point of view
// the environment is fixed from the first attempt on.
var dpdkEALStarted atomic.Bool

// DPDKEALStarted reports whether this process has (tried to) initialise
// DPDK's environment. The engine refuses a commit that edits `system dpdk`
// once this is true, because the change would silently not apply.
func DPDKEALStarted() bool { return dpdkEALStarted.Load() }

// openDpdkQueues opens ONE device with rx receive queues and tx transmit
// queues and hands back tx ports: port q is queue pair q for q < rx and a
// transmit-only queue above that. Workers own one each, RSS spreads the
// traffic between the receive queues, and a worker with no receive queue on
// this interface still has its own transmit queue -- the same placement as
// mlx5, which lets a dpdk port sit beside a wider one without any worker
// sharing a queue.
//
// The device is opened once and closed once, by the runner, after every
// worker that drives one of its queues has stopped -- which is why the ports
// are built with NewPortOnQueue and close nothing themselves.
func (r *Runner) openDpdkQueues(cfg *config.Config, name string, rx, tx int, port uint16) ([]ioPort, error) {
	dev, err := r.openDpdkDevice(cfg, name, rx, tx)
	if err != nil {
		return nil, err
	}
	if n := dev.NumRxQueues(); n < rx {
		dev.Close()
		return nil, fmt.Errorf("dpdk %s: asked for %d receive queues and the device made %d",
			name, rx, n)
	}
	if n := dev.NumTxQueues(); n < tx {
		dev.Close()
		return nil, fmt.Errorf("dpdk %s: asked for %d transmit queues and the device made %d",
			name, tx, n)
	}
	// Forget the device before closing it: DPDK reuses port ids, so a stats
	// read through a stale handle could otherwise answer for whatever port
	// was opened next.
	r.closeAll = append(r.closeAll, func() error { r.dpdkDevs.Delete(name); return dev.Close() })
	out := make([]ioPort, tx)
	ports := make([]*pktio.Port, tx)
	for q := 0; q < tx; q++ {
		p := pktio.NewPortOnQueue(name, dev, q)
		p.Port = port
		ports[q] = p
		out[q] = p
		// Without this the port reports no transmit drops and no oversize
		// at all: those readers work off r.pktioPorts.
		r.trackPktioPort(port, p)
	}
	r.logPktioStatsAtClose(ports)
	r.logDpdkOpen(name, dev, ports[0], rx, tx)
	return out, nil
}

// openDpdkDevice opens the device an interface names, with the process-wide
// EAL settings that every dpdk Open in this process must agree on.
func (r *Runner) openDpdkDevice(cfg *config.Config, name string, rx, tx int) (*pktdpdk.Device, error) {
	ifc := cfg.Interfaces[name]
	device, devargs := dpdkDeviceString(name, ifc, rx, tx)
	// Promiscuous: every frame the port sees, with the graph deciding what
	// is for it -- the same choice as mlx5, for the same reason (a MAC match
	// cannot express the solicited-node multicast range IPv6 ND needs).
	// On a bifurcated card this is a STEAL: the kernel netdev stays but
	// receives nothing while the daemon runs. On a vfio port there is no
	// kernel netdev to steal from. Either way the interface is logged.
	opts := []pktdpdk.Option{
		pktdpdk.WithRxQueues(rx),
		pktdpdk.WithTxQueues(tx),
		pktdpdk.WithSteering(packetio.SteeringFilter{Promiscuous: true}),
		pktdpdk.WithFrameSize(dpdkFrameSizeFor(r.poolBufSize)),
		pktdpdk.WithMTU(r.PoolMTUCeiling()),
	}
	if devargs != "" {
		opts = append(opts, pktdpdk.WithDevArgs(devargs))
	}
	if len(ifc.Cores) > 0 {
		// A `cores` list is a worker list and the runner pins workers itself;
		// handing it to the backend keeps its own placement heuristic from
		// deciding differently.
		opts = append(opts, pktdpdk.WithAffinity(ifc.Cores...))
	} else {
		opts = append(opts, pktdpdk.WithoutAffinity())
	}
	opts = append(opts, dpdkEALOptions(cfg)...)

	// Before the EAL is touched: a ConnectX that has been devbound away from
	// the kernel cannot be opened by any PMD, and the error DPDK gives for it
	// ("-12 Cannot allocate memory") sends the reader after hugepages.
	if err := dpdkBifurcatedRefusal(device); err != nil {
		return nil, fmt.Errorf("dpdk %s: %w", name, err)
	}

	// mlx5 sets the kernel netdev's MTU and leaves it changed at close;
	// put it back then. A vfio port or a vdev has no netdev and skips this.
	if !r.dpdkNoNetdev[name] {
		r.restoreNetdevMTUAtClose(name)
	}

	dpdkEALStarted.Store(true)
	dev, err := pktdpdk.Open(device, opts...)
	if mtu := portMaxMTU(cfg, name); err != nil && mtu < r.PoolMTUCeiling() {
		// The PMD's own ceiling may be below the largest MTU this tier can
		// be told to use (net_af_packet stops at 1518-byte frames; so do
		// some paravirtual PMDs). A failed Open leaves nothing behind, so
		// ask again at the MTU the interface is actually configured with,
		// and remember the ceiling: `mtu` is live everywhere else, and an
		// edit above it is refused at commit (PortMTUCeiling) instead of
		// being accepted by the dataplane and dropped by the NIC.
		//
		// The retry is not conditioned on what the error SAYS. The EAL's
		// log is one buffer for the whole process, so the PMD's own
		// "Frame size (1984) > device max frame size (1518)" is crowded out
		// by another device's probe messages when several ports open at
		// once, leaving a bare "configuring port 1: -22 (Invalid
		// argument)". Keying on the text made a vdev that opens alone fail
		// beside a NIC. If the retry does not help, the first error is what
		// is reported.
		first := err
		dev, err = pktdpdk.Open(device, append(opts, pktdpdk.WithMTU(mtu))...)
		if err != nil {
			err = first
		}
		if err == nil {
			r.setPortMTUCap(name, mtu)
			slog.Warn("dpdk: the device would not open at the pool tier's largest MTU; "+
				"opened at the interface's own mtu, which a commit cannot now raise",
				"interface", name, "device", device, "mtu", mtu, "max_mtu", r.PoolMTUCeiling(), "at_max", first.Error())
		}
	}
	if err != nil {
		return nil, fmt.Errorf("dpdk %s (%s): %w", name, device, err)
	}
	info := dev.Info()
	caps := dev.Capabilities()
	// Startup preconditions the backend does not check for us. Each one is
	// a forwarding failure later that looks like something else (frames
	// silently dropped, DMA into the wrong address), so refuse now.
	// Both real IOVA modes are fine. This used to refuse "physical", because
	// the backend addressed frames by their virtual address and PA mode then
	// pointed the NIC at memory that was not the region -- counters advanced
	// while every frame arrived empty, which is how EC2 (Nitro exposes no
	// IOMMU, so vfio runs noiommu and the EAL picks PA) failed. packetio now
	// populates per-page IOVAs and cross-checks each one against
	// /proc/self/pagemap at Open, refusing to run when they disagree, so a
	// port that opens in PA mode is one the card can really see.
	if info.IOVAMode != "" && info.IOVAMode != "virtual" && info.IOVAMode != "physical" {
		dev.Close()
		return nil, fmt.Errorf("dpdk %s (%s): the EAL runs in IOVA mode %q, which this backend "+
			"does not address memory for; bind the device to vfio-pci and check the IOMMU "+
			"(intel_iommu=on or amd_iommu=on, iommu=pt)", name, device, info.IOVAMode)
	}
	if tier := r.PoolMTUCeiling(); caps.MaxFrameSize > 0 && caps.MaxFrameSize < tier+dpdkHeaderRoom {
		// Cannot happen at dpdkFrameSizeFor's sizes (4096 - 320 leaves 3776,
		// 16384 - 320 leaves 16064); it is the guard that says so if the
		// function is ever lowered.
		dev.Close()
		return nil, fmt.Errorf("dpdk %s (%s): frames carry %d bytes, and the pool tier's largest MTU (%d) "+
			"needs %d; the frame size is dpdkFrameSizeFor in the runner", name, device,
			caps.MaxFrameSize, tier, tier+dpdkHeaderRoom)
	}
	if rx > caps.MaxQueues || tx > caps.MaxQueues {
		dev.Close()
		return nil, fmt.Errorf("dpdk %s (%s): the device supports at most %d queues (asked for %d receive, %d transmit); "+
			"set `queues %d` or less", name, device, caps.MaxQueues, rx, tx, caps.MaxQueues)
	}
	if !info.LinkUp {
		slog.Warn("dpdk: link is down at open", "interface", name, "device", device,
			"driver", info.Driver, "note", "a vdev or an unplugged port; forwarding waits for carrier")
	}
	// Identity for a port with no kernel netdev: the identity loop in Start
	// left the MAC zero and the ifindex 0 when neither the config nor sysfs
	// had one. The PMD knows the address; fill it in before program() reads
	// PortMAC, and mark the port so host-stack egress goes by injection.
	r.mapMu.Lock()
	if r.PortMAC[name] == ([6]byte{}) {
		r.PortMAC[name] = info.MAC
	}
	zeroMAC := r.PortMAC[name] == ([6]byte{})
	r.mapMu.Unlock()
	if zeroMAC {
		// Neither the config nor the PMD has an address. Nothing downstream
		// notices: ARP answers would carry 00:00:00:00:00:00, every neighbour
		// would ignore them, and linux-cp's own SetMAC failure is logged and
		// swallowed. memif and vhost-user demand a `mac` in validation for
		// exactly this reason; a dpdk device usually knows its own, and when
		// it does not the operator has to say.
		dev.Close()
		return nil, fmt.Errorf("dpdk %s (%s): the PMD reports no MAC address and the interface has none "+
			"configured; write `mac <address>` on the interface", name, device)
	}
	if r.dpdkNoNetdev[name] {
		if r.injectPorts == nil {
			r.injectPorts = map[uint16]bool{}
		}
		r.injectPorts[r.Ports[name]] = true
	}
	r.dpdkDevs.Store(name, dev)
	return dev, nil
}

// dpdkEALOptions is the process-wide part of every Open: what
// `system { dpdk { ... } }` says, and the hugepages default when it says
// nothing -- off when every dpdk interface is a virtual device (a lab
// box with no hugepages configured), on as soon as one is PCI, because
// DMA needs pinned memory and packetio refuses the combination. The config
// layer already refused `hugepages off` beside a PCI device, so the
// derived answer never contradicts the written one.
func dpdkEALOptions(cfg *config.Config) []pktdpdk.Option {
	var out []pktdpdk.Option
	sys := cfg.System.DPDK
	hugepages := ""
	memMB := 512
	if sys != nil {
		hugepages = sys.Hugepages
		if sys.MemoryMB > 0 {
			memMB = sys.MemoryMB
		}
		if sys.LogLevel != "" {
			out = append(out, pktdpdk.WithLogLevel(sys.LogLevel))
		}
		if len(sys.EALArgs) > 0 {
			out = append(out, pktdpdk.WithEALArgs(sys.EALArgs...))
		}
	}
	if hugepages == "" {
		hugepages = "on"
		if dpdkAllVdev(cfg) {
			hugepages = "off"
		}
	}
	if hugepages == "off" {
		out = append(out, pktdpdk.WithoutHugePages(memMB))
	}
	return out
}

// dpdkAllVdev reports whether every dpdk interface in the config is a
// virtual device, which is the one case DPDK can run without hugepages.
func dpdkAllVdev(cfg *config.Config) bool {
	any := false
	for _, ifc := range cfg.Interfaces {
		if ifc.Driver != "dpdk" {
			continue
		}
		any = true
		if !ifc.DPDK.IsVdev() {
			return false
		}
	}
	return any
}

func (r *Runner) logDpdkOpen(name string, dev *pktdpdk.Device, p *pktio.Port, rx, tx int) {
	info := dev.Info()
	caps := dev.Capabilities()
	slog.Info("dpdk via packetio", "interface", name, "device", info.Device, "port", info.Port,
		"driver", info.Driver, "rx_queues", rx, "tx_queues", tx, "max_queues", caps.MaxQueues,
		"backend", caps.Backend, "zerocopy", caps.ZeroCopy,
		// False means this process owns the device outright (vfio); true
		// means the kernel still has a netdev for it (bifurcation, a vdev).
		"coexists", info.Coexists,
		"mac", fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", info.MAC[0], info.MAC[1], info.MAC[2], info.MAC[3], info.MAC[4], info.MAC[5]),
		"link_up", info.LinkUp, "speed_mbps", info.SpeedMbps, "iova", info.IOVAMode,
		"frames", info.Frames, "frame_size", info.FrameSize, "max_frame", p.MaxFrame(),
		"offload", p.GSOEnabled(),
		// False means every worker spins instead of sleeping: expected here,
		// and the reason this many cores read as busy with no traffic.
		"parks_on_fd", caps.BlockingPoll,
		"steering", "promiscuous (the kernel gets nothing on this port)")
}

// openMultiDpdk opens one device per interface and bundles them into the
// adapter's MultiPort. PCI devices are opened first: the first Open fixes
// the EAL, and a process whose first device is a vdev has --no-pci baked in.
func (r *Runner) openMultiDpdk(cfg *config.Config, ifNames []string) (ioPort, error) {
	// One queue pair per interface, and only queue 0 is driven: pktio.NewPort
	// binds queue 0. Start reaches this only when every interface says
	// `queues 1`; any wider shape is the planner's and goes through
	// openDpdkQueues, where every queue has a worker.
	ports := make([]*pktio.Port, len(ifNames))
	const queues = 1
	for _, i := range dpdkOpenOrder(cfg, ifNames) {
		n := ifNames[i]
		dev, err := r.openDpdkDevice(cfg, n, queues, queues)
		if err != nil {
			for _, q := range ports {
				if q != nil {
					q.Close()
				}
			}
			return nil, err
		}
		p := pktio.NewPort(n, dev)
		ports[i] = p
		r.trackPktioPort(uint16(i), p) // TxDrops/RxOversize/KernelRxDrops
		r.closeAll = append(r.closeAll, func() error { r.dpdkDevs.Delete(n); return p.Close() })
		r.logDpdkOpen(n, dev, p, queues, queues)
	}
	r.logPktioStatsAtClose(ports)
	mp := pktio.NewMultiPort(ports...)
	// No GSO passthrough on this backend: a super-frame is segmented in
	// software before it reaches the wire. Stated rather than left to a nil
	// slice, so the guarantee survives a refactor.
	r.portGSO = make([]uint8, len(ports))
	slog.Info("dpdk via packetio (multi-port)", "interfaces", ifNames,
		"backend", ports[0].Backend(), "queues", queues,
		"max_frame", ports[0].MaxFrame(), "offload", ports[0].GSOEnabled(),
		"parks_on_fd", mp.Blocking())
	return mp, nil
}

// PortRestartBlocker reports why the ports cannot be closed and reopened
// in this process -- an open dpdk device whose PMD does not survive a
// re-probe (dpdkOneOpenPMDs) -- or "" when they can. The engine asks before
// applying a commit that restarts the ports.
func (r *Runner) PortRestartBlocker() string {
	reason := ""
	r.dpdkDevs.Range(func(k, v any) bool {
		info := v.(*pktdpdk.Device).Info()
		reason = dpdkReopenBlocker(k.(string), DpdkPortInfo{Device: info.Device, Driver: info.Driver})
		return reason == ""
	})
	return reason
}

// DpdkPort reports an open dpdk device's identity and its port counters
// for `show interfaces`: what the PMD is, whether the kernel still has a
// netdev for it, the link as seen at open, and the drops the NIC itself
// counts (frames it had no descriptor for, and errors).
func (r *Runner) DpdkPort(name string) (DpdkPortInfo, bool) {
	v, ok := r.dpdkDevs.Load(name)
	if !ok {
		return DpdkPortInfo{}, false
	}
	dev := v.(*pktdpdk.Device)
	info := dev.Info()
	out := DpdkPortInfo{
		Device:    info.Device,
		Driver:    info.Driver,
		Coexists:  info.Coexists,
		LinkUp:    info.LinkUp,
		SpeedMbps: info.SpeedMbps,
	}
	if st, err := dev.PortStats(); err == nil {
		out.Missed = st.Missed
		out.NoBuffer = st.NoBuffer
		out.InErrors = st.InErrors
		out.OutErrors = st.OutErrors
	}
	return out, true
}
