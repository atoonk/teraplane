package runner

// Ephemeral (hot-plugged) ports: attach/detach an afpacket port on a RUNNING
// runner without restarting anything (docs/DESIGN-K8S-CNI.md M0/M1a). Only the
// single-worker afpacket branch supports this — the Kubernetes/pod deployment
// shape — because there is exactly one dataplane replica and one MultiPort, so
// a single worker-mailbox command performs every mutation between packet
// batches, race-free by construction.
//
// Two attach shapes:
//   - Endpoint mode (EndpointIP set): the per-workload pattern (K8s pods
//     today) — the interface answers ARP for a
//     shared link-local Gateway (169.254.1.1), and a /32 route to the pod is
//     installed with the pod as its own next-hop (glean ARPs the pod). No
//     connected subnet, so many pods share one gateway with no FIB conflict.
//   - Address mode (Addr set): a plain interface address + connected route
//     (labs, the /30 style).
//
// The interface (veth/tap end) must already exist in the daemon's netns.
// Ephemeral ports never appear in the operator's config, diff plan, or
// rollback ring; the engine keeps its own registry and replays it after any
// config-driven runner restart.

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/pktio"
)

// PortSpec describes how to wire a hot-plugged port.
type PortSpec struct {
	Gateway    netip.Addr   // pod-mode: shared link-local gateway answered by ARP
	EndpointIP netip.Addr   // endpoint mode: /32 routed to this port (glean)
	Addr       netip.Prefix // address-mode: interface address + connected route
	NATInside  bool         // mark NAT-inside (masquerade applies to its traffic)
	// Hold attaches an endpoint port with a deny-all policy in both
	// directions, installed before the port can receive. For a port that
	// comes back while its workload is already running (a daemon restart, a
	// config-driven runner restart): the workload's NetworkPolicy is not
	// known to this runner yet, and forwarding for it in the meantime would
	// be a window with the policy off. Whoever asks for the hold owns
	// replacing it (SetEndpointPolicy) or lifting it (ClearEndpointPolicy).
	Hold bool
}

// ephPort is one live hot-plugged port. Exactly one of h (native afpacket)
// and pp (the packetio adapter) is set, matching which datapath the runner
// started with.
type ephPort struct {
	h     *afpacket.Handle
	pp    *pktio.Port
	port  uint16
	ifID  uint16
	podIP netip.Addr // pod-mode: the /32 to withdraw on detach
	// offloads: the port reads and writes a virtio-net header with every
	// frame (PortOffloads).
	offloads bool
}

// AttachPort hot-plugs a network interface as an ephemeral dataplane port.
func (r *Runner) AttachPort(name string, spec PortSpec) (port, ifID uint16, err error) {
	if r.afMulti == nil && r.pktioMulti == nil {
		return 0, 0, fmt.Errorf("hot-plug ports require the single-worker afpacket datapath " +
			"(not multi-queue, mlx5 or dpdk)")
	}
	r.mapMu.Lock()
	_, dupCfg := r.Ports[name]
	_, dupEph := r.ephPorts[name]
	if dupCfg || dupEph {
		r.mapMu.Unlock()
		return 0, 0, fmt.Errorf("interface %q already attached", name)
	}
	if r.ephPorts == nil {
		r.ephPorts = map[string]*ephPort{}
	}
	r.mapMu.Unlock()

	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, 0, fmt.Errorf("ephemeral port %q: %w", name, err)
	}
	var mac [6]byte
	copy(mac[:], iface.HardwareAddr)

	// The two datapaths differ only in what a port IS; everything the
	// dataplane learns about one is identical. Open the handle for whichever
	// MultiPort this runner started with and fold the difference into three
	// closures, so the wiring below cannot drift between the branches.
	ep := &ephPort{podIP: spec.EndpointIP}
	var (
		gso      uint8 // dataplane.GSOCap* mask
		freeSlot func() uint16
		addToSet func(port uint16)
	)
	if r.pktioMulti != nil {
		pp, perr := openPktioAFPDevice(name, r.poolBufSize, hotplugGSOFrames())
		if perr != nil {
			return 0, 0, fmt.Errorf("ephemeral port %q: %w", name, perr)
		}
		ep.pp = pp
		ep.offloads = pp.GSOEnabled()
		gso = afpacketGSOTypes(name, pp.GSOEnabled())
		freeSlot = r.pktioMulti.FreeSlot
		addToSet = func(port uint16) { r.pktioMulti.AddPort(pp, port) }
	} else {
		h, herr := afpacket.Open(name)
		if herr != nil {
			return 0, 0, fmt.Errorf("ephemeral port %q: %w", name, herr)
		}
		ep.h = h
		gso = afpacketGSOTypes(name, h.GSOEnabled())
		freeSlot = r.afMulti.FreeSlot
		addToSet = func(port uint16) { r.afMulti.AddPort(h, port) }
	}

	var holdCT *dataplane.PolConntrack
	if spec.Hold && spec.EndpointIP.Is4() {
		holdCT = r.policyConntrack()
	}

	// One mailbox command performs all dataplane mutation between batches.
	// Ordering: counters BEFORE any adjacency can name the slot; AddPort LAST
	// so no packet arrives before the interface exists.
	r.Exec(func(dp *dataplane.Dataplane) {
		port = freeSlot()
		dp.EnsurePortCounters(port)
		dp.SetPortMAC(port, mac)
		ifID = dp.AddEphemeralInterface(port)
		switch {
		case spec.EndpointIP.Is4():
			if spec.Gateway.Is4() {
				dp.SetInterfaceAddr(ifID, be32(spec.Gateway)) // answer the pod's gateway ARP
			}
			pip := be32(spec.EndpointIP)
			dp.AddRouteV4(pip, 32, pip, ifID) // pod is its own next-hop (glean)
			if holdCT != nil {
				dp.InitPolicy(holdCT)
				dp.SetEndpointPolicy(ifID, pip, true, nil, true, nil)
			}
		case spec.Addr.IsValid():
			r.addAddr(dp, ifID, spec.Addr)
		}
		dp.SetInterfaceLinkLocal6(ifID)
		if spec.NATInside {
			dp.SetInterfaceNATRole(ifID, dataplane.NATRoleInside)
		}
		// Same wiring a configured port gets at startup: a VNET_HDR handle can
		// carry GSO super-frame chains intact, so bulk TCP toward a hot-plugged
		// port (a pod veth) rides passthrough instead of software segmentation.
		dp.SetPortGSOTypes(port, gso)
		addToSet(port)
	})

	r.mapMu.Lock()
	r.Ports[name] = port
	r.IfIDs[config.LogicalIf{Device: name}] = ifID
	r.PortMAC[name] = mac
	r.setPortIfIndexLocked(port, iface.Index)
	ep.port, ep.ifID = port, ifID
	r.ephPorts[name] = ep
	r.mapMu.Unlock()
	// Kernel RX-ring drops, same as a configured port.
	if ep.pp != nil {
		r.trackPktioPort(port, ep.pp)
	} else {
		r.trackAFHandle(port, ep.h)
	}
	return port, ifID, nil
}

// DetachPort removes a hot-plugged port. The pod /32 (pod mode) is withdrawn,
// interface addresses/neighbors cleaned, then the socket closed only after the
// worker has dropped the port from its poll set.
func (r *Runner) DetachPort(name string) error {
	r.mapMu.Lock()
	ep := r.ephPorts[name]
	if ep == nil {
		r.mapMu.Unlock()
		return fmt.Errorf("no ephemeral port %q", name)
	}
	delete(r.ephPorts, name)
	delete(r.Ports, name)
	delete(r.IfIDs, config.LogicalIf{Device: name})
	delete(r.PortMAC, name)
	r.setPortIfIndexLocked(ep.port, 0)
	r.mapMu.Unlock()

	r.Exec(func(dp *dataplane.Dataplane) {
		if ep.podIP.Is4() {
			// Withdraw the pod /32 first, if it is still this port's: the
			// address may have moved to another port before this one went.
			dp.DeleteHostRouteV4(be32(ep.podIP), ep.ifID)
			// clear any NetworkPolicy programs so a recycled ifID never
			// inherits stale policy (no-op when the pod had none)
			dp.ClearEndpointPolicy(ep.ifID, be32(ep.podIP))
		}
		if ep.pp != nil {
			r.pktioMulti.RemovePort(ep.port) // poll set drops the fd; in-flight TX counts as Drops
		} else {
			r.afMulti.RemovePort(ep.port)
		}
		dp.SetPortGSOCapable(ep.port, false) // a recycled slot must not inherit capability
		dp.RemoveEphemeralInterface(ep.ifID)
	})
	// Stop tracking a socket we are about to close, then close it -- safe now:
	// the worker no longer polls or writes this fd.
	if ep.pp != nil {
		r.untrackPktioPort(ep.port)
		logPktioPortStats(ep.pp)
		return ep.pp.Close()
	}
	r.untrackAFHandle(ep.port)
	return ep.h.Close()
}

// PortOffloads reports whether a hot-plugged port carries checksum and
// segmentation offload with each frame, in both directions: a frame the
// sender left for its device to checksum is finished on the way out, and a
// TCP super-frame crosses whole or is cut up here. Only then may the
// interface and its peer keep their offloads on. It is false for a port
// opened without the virtio-net header (TERAPLANE_AFPACKET_GSO=0, or a kernel
// that refused the offload socket) and on the native AF_PACKET path
// (TERAPLANE_AFPACKET_PKTIO=0): there a frame is forwarded as it was read, so
// one with an unfinished checksum leaves with it.
func (r *Runner) PortOffloads(name string) bool {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	ep := r.ephPorts[name]
	return ep != nil && ep.offloads
}

// PortOffloadsStranded reports a hot-plugged port that does not carry
// offloads while its interface still has them on: every TCP and UDP packet
// the interface's peer sends leaves the dataplane with the checksum the peer
// left unfinished, and is dropped by whoever receives it. It cannot happen at
// a first attach, where the port's maker reads PortOffloads and turns the
// offloads off. It happens when a port is opened again, after a daemon or
// port restart, in another mode than the one it was first opened in.
func (r *Runner) PortOffloadsStranded(name string) bool {
	r.mapMu.RLock()
	ep := r.ephPorts[name]
	r.mapMu.RUnlock()
	if ep == nil || ep.offloads {
		return false
	}
	seg, err := afxdp.NetdevTxSegmentation(name)
	return err == nil && seg.TCPv4
}

// EphemeralPorts lists live hot-plugged ports (observability + engine replay).
func (r *Runner) EphemeralPorts() map[string]struct{ Port, IfID uint16 } {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	out := make(map[string]struct{ Port, IfID uint16 }, len(r.ephPorts))
	for n, ep := range r.ephPorts {
		out[n] = struct{ Port, IfID uint16 }{ep.port, ep.ifID}
	}
	return out
}
