package runner

// Where a control-plane UDP datagram (an attribution record, a flow export
// message) can leave from, decided by the dataplane's own FIB.
//
// The senders in natlog_udp.go used ordinary kernel sockets and nothing
// else, which is right when the collector is on the management network and
// wrong, silently, when it is behind a port this process owns outright: a
// dpdk port on vfio has no kernel netdev, so the kernel routes the datagram
// out whatever it does have (the management default route, as a rule), the
// sendto succeeds, `sent` counts it, and the collector never hears a thing.
// That is exactly the failure a logging feature must not have, and it was
// found on an X550 pair with the collector one VLAN hop away.
//
// The resolution here is what the sender asks before it decides between the
// kernel socket and injecting the datagram into the forwarding graph. It is
// deliberately the same resolution the host stack uses for BGP
// (ResolveEgressInTable), with two more facts the sender needs: the source
// address the egress interface would stamp, and whether anything better than
// the default route matched.

import (
	"net/netip"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// localUDPEgress is the dataplane's answer to "could you carry a datagram
// to dst, and how".
type localUDPEgress struct {
	// Status is why no path was resolved, or EgressOK. EgressPending is a
	// path whose next hop is still being resolved: the interface and source
	// below are known, the datagram cannot leave yet.
	Status dataplane.EgressStatus
	// Src is the source address the datagram would carry: the caller's
	// source when it gave one, else the egress interface's address for dst.
	// Filled for EgressOK and EgressPending; invalid when the interface has
	// no address in the family.
	Src netip.Addr
	// IfID is the egress interface. A datagram injected toward dst must
	// name it as its input interface so the graph routes it in the table
	// this resolution used, not in the table of whichever interface happens
	// to own Src first (two VRFs may share a gateway address).
	IfID uint16
	// Netdev reports that the egress port has a kernel netdev, so a kernel
	// socket can reach the same wire. False for dpdk on vfio, memif,
	// vhost-user and userspace tunnels: the only way out is injection.
	Netdev bool
	// Default reports that only the default route covered dst. A default
	// route claims every address, including the management network's, so
	// on its own it is not evidence that the collector is on this side.
	Default bool
	// Owned reports that the caller's source is an address of a dataplane
	// interface. Meaningful only when a source was given.
	Owned bool
	// Interface is the egress interface's name, for `show` output.
	Interface string
}

// resolveLocalUDPEgress resolves how a router-originated datagram to dst
// would leave through the dataplane. source, when valid, must be an address
// of a dataplane interface (Owned says whether it is) and selects that
// interface's table; otherwise the main table is used. ARP/ND is kicked
// off for an unresolved next hop, so a caller seeing EgressPending retries.
// One worker-0 round-trip: callers cache.
//
// Two answers are about the dataplane rather than the route. EgressNotReady:
// the engine has not installed the RIB yet (the first seconds after Start),
// and an answer read from the empty FIB would be a confident "no route".
// EgressStopped: the workers have exited, or never existed; whatever the FIB
// says, nothing can be transmitted. Neither is cached by a sender as a
// decision.
func (r *Runner) resolveLocalUDPEgress(dst, source netip.Addr) localUDPEgress {
	var out localUDPEgress
	if !dst.IsValid() || (source.IsValid() && source.Is4() != dst.Is4()) {
		out.Status = dataplane.EgressNoRoute
		return out
	}
	mainFib, ok := r.FibID("main")
	if !ok {
		out.Status = dataplane.EgressNoTable
		return out
	}
	if !r.fibReady.Load() {
		out.Status = dataplane.EgressNotReady
		return out
	}
	// The closure may not run at all (ExecEach skips stopped workers); its
	// first act is to say that it did. The zero EgressStatus is EgressOK,
	// which is the one answer an unrun closure must never be read as.
	out.Status = dataplane.EgressStopped
	var eg dataplane.LocalEgress
	r.execWorker0(func(dp *dataplane.Dataplane) {
		if dst.Is4() {
			fib := dp.V4FibIndex(mainFib)
			if source.IsValid() {
				ifID, owned := dp.OwnerOfAddr4(be32(source))
				out.Owned = owned
				if !owned {
					out.Status = dataplane.EgressNoRoute
					return
				}
				fib = dp.V4FibOfIf(ifID)
			}
			eg, out.Status = dp.ResolveLocalEgress4(fib, be32(dst))
			if eg.Src4 != 0 {
				out.Src = netip.AddrFrom4([4]byte{byte(eg.Src4 >> 24), byte(eg.Src4 >> 16), byte(eg.Src4 >> 8), byte(eg.Src4)})
			}
			return
		}
		fib := dp.V6FibIndex(mainFib)
		d16 := dataplane.IP6(dst.As16())
		if source.IsValid() {
			ifID, owned := dp.OwnerOfAddr6(dataplane.IP6(source.As16()))
			out.Owned = owned
			if !owned {
				out.Status = dataplane.EgressNoRoute
				return
			}
			fib = dp.V6FibOfIf(ifID)
		}
		eg, out.Status = dp.ResolveLocalEgress6(fib, &d16)
		if eg.Src6 != (dataplane.IP6{}) {
			src := netip.AddrFrom16(eg.Src6)
			// The interface's v6 source selection falls back to its
			// link-local when it has nothing better, which is right for a
			// solicitation and wrong for a datagram to an off-link
			// collector: the first router would drop it. No address is the
			// truthful answer, and the sender counts it as such.
			if !src.IsLinkLocalUnicast() || dst.IsLinkLocalUnicast() {
				out.Src = src
			}
		}
	})
	if out.Status != dataplane.EgressOK && out.Status != dataplane.EgressPending {
		return out
	}
	out.Default = eg.Plen == 0
	out.IfID = eg.IfID
	if source.IsValid() {
		out.Src = source
	}
	pif := r.portIfIndexes()
	out.Netdev = int(eg.Port) < len(pif) && pif[eg.Port] != 0 &&
		!r.tunnelPorts[eg.Port] && !r.injectPorts[eg.Port]
	out.Interface = r.IfNames()[eg.IfID]
	return out
}
