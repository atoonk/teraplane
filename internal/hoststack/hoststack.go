// Package hoststack embeds a userspace TCP/IP stack (gVisor netstack) that
// terminates traffic addressed to the router's own IP addresses. It lets an
// in-process application (a BGP speaker, an SSH server, a management listener)
// bind and serve on a *dataplane* address without a kernel TAP: the dataplane's
// ip4-local/ip6-local node hands packets addressed to the router into the stack
// (InjectInbound), and packets the stack sends are handed back to the dataplane
// for routing + ARP + transmit (via the onOut callback).
//
// The stack is a single control-plane instance, engine-owned, off unless enabled.
// It is modeled on wireguard-go's tun/netstack wrapper but exposes a
// teraplane-oriented seam (raw IP in/out) instead of a tun.Device.
package hoststack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// nicID is the single NIC every router address is bound to. One stack instance
// represents the router itself; per-VRF stacks are a later refinement.
const nicID tcpip.NICID = 1

// GSOInfo describes the segmentation/checksum offload netstack requests for an
// outbound packet (HostGSO). Kind 0 = a plain frame; 4/6 = a TCP super-segment
// (IPv4/IPv6) to be segmented downstream. When NeedsCsum, the L4 checksum is
// partial (pseudo-header only) and must be finalized by the offloader.
type GSOInfo struct {
	Kind       uint8  // 0 none, 4 TCPv4, 6 TCPv6
	MSS        uint16 // segment payload size
	L3HdrLen   uint16 // IP header length (offset from IP start to L4)
	CsumOffset uint16 // offset within L4 to the checksum field (16 for TCP)
	NeedsCsum  bool   // L4 checksum is partial
}

// Stack is an embedded userspace TCP/IP stack bound to the router's addresses.
type Stack struct {
	ep     *channel.Endpoint
	stack  *stack.Stack
	onOut  func([]byte, GSOInfo) // called per outbound IP packet, in order
	drainM sync.Mutex            // serializes WriteNotify so packets egress in FIFO order
	mtu    int
	sec    atomic.Pointer[secTable] // peersec.go; nil = no peer has any

	// One default route per family, ever: gVisor's AddRoute appends without
	// deduplication, so AddAddress must know whether the family has one. It
	// stays when the family's last address goes.
	routeMu     sync.Mutex
	haveV4Route bool
	haveV6Route bool
}

// New builds a host stack bound to addrs (the router's own prefixes). onOut is
// invoked for every outbound IP packet (in order); the caller copies the bytes
// (the backing view is recycled) and sends them. onOut may be nil (drops).
// hostGSO selects the segmentation-offload mode:
//   - true  (HostGSO): netstack emits large TCP super-segments that a
//     PACKET_VNET_HDR egress hands to the NIC's hardware TSO — 10 GbE line rate
//     on a real ixgbe, but reorders over veth (software GSO), so it is opt-in.
//   - false (GvisorGSO): netstack segments internally to MSS packets — a few
//     Gbit/s, correct everywhere including veth (the default; e2e-safe).
func New(addrs []netip.Prefix, mtu int, hostGSO bool, onOut func([]byte, GSOInfo)) (*Stack, error) {
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true, // loop router<->router traffic inside the stack
	}
	ep := channel.New(1024, uint32(mtu), "")
	// GSO mode (see newStack doc): HostGSO hands super-frames to the wire for
	// hardware TSO; GvisorGSO segments internally to MSS packets.
	if hostGSO {
		ep.SupportedGSOKind = stack.HostGSOSupported
	} else {
		ep.SupportedGSOKind = stack.GVisorGSOSupported
	}
	s := &Stack{
		ep:    ep,
		stack: stack.New(opts),
		onOut: onOut,
		mtu:   mtu,
	}
	sack := tcpip.TCPSACKEnabled(true)
	if e := s.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		return nil, fmt.Errorf("host-stack: enable TCP SACK: %v", e)
	}
	s.ep.AddNotify(s)
	if e := s.stack.CreateNIC(nicID, s.ep); e != nil {
		return nil, fmt.Errorf("host-stack: CreateNIC: %v", e)
	}
	for _, p := range addrs {
		if err := s.AddAddress(p); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// WriteNotify implements channel.Notification: the endpoint has outbound
// packet(s) ready. netstack delivers bursts (a WritePackets carries many
// segments) but fires one notification, so DRAIN THE WHOLE QUEUE here — reading a
// single packet per notification leaves the rest stuck in the endpoint until the
// next write, throttling TX to a dribble (app-limited, ~200ms idle gaps).
func (s *Stack) WriteNotify() {
	// netstack notifies from multiple goroutines (the RX/data path and the
	// retransmit timers). Serialize the drain so ep.Read()+onOut stay in the
	// endpoint's FIFO order — concurrent drains reorder segments, which the peer
	// sees as loss and NACKs, collapsing throughput to a retransmit crawl.
	s.drainM.Lock()
	defer s.drainM.Unlock()
	for {
		pkt := s.ep.Read()
		if pkt == nil {
			return
		}
		g := pkt.GSOOptions
		var info GSOInfo
		switch g.Type {
		case stack.GSOTCPv4:
			info.Kind = 4
		case stack.GSOTCPv6:
			info.Kind = 6
		}
		if g.Type != stack.GSONone || g.NeedsCsum {
			info.MSS = g.MSS
			info.L3HdrLen = g.L3HdrLen
			info.CsumOffset = g.CsumOffset
			info.NeedsCsum = g.NeedsCsum
		}
		view := pkt.ToView()
		pkt.DecRef()
		if s.onOut != nil {
			s.secureOut(view.AsSlice(), info, s.onOut)
		}
	}
}

// InjectInbound feeds a raw IP packet (addressed to the router) into the stack.
// Safe to call from the dataplane worker; ip is copied by the stack.
func (s *Stack) InjectInbound(ip []byte) {
	if len(ip) == 0 {
		return
	}
	var proto tcpip.NetworkProtocolNumber
	switch ip[0] >> 4 {
	case 4:
		proto = header.IPv4ProtocolNumber
	case 6:
		proto = header.IPv6ProtocolNumber
	default:
		return
	}
	ip, ok := s.secureIn(ip)
	if !ok {
		return
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(ip)})
	s.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

// AddAddress binds one more router address to the stack, when it is built and
// at any time after. Without it the stack silently refuses everything sent to
// the address: a BGP session on it never establishes, with no error anywhere.
//
// The stack is given the address alone, not its subnet: the subnet belongs to
// the dataplane, which does every lookup. With the subnet, the stack drops
// packets from what it takes for the subnet's broadcast address, and it cannot
// change it: a /30 made a /24 would refuse the neighbor at the old broadcast
// address for as long as the stack lives.
//
// Idempotent: re-adding an address the stack already has is not an error.
func (s *Stack) AddAddress(p netip.Prefix) error {
	ip := p.Addr()
	var proto tcpip.NetworkProtocolNumber
	switch {
	case ip.Is4():
		proto = ipv4.ProtocolNumber
	case ip.Is6():
		proto = ipv6.ProtocolNumber
	default:
		return fmt.Errorf("host-stack: AddAddress(%v): not an IP address", p)
	}
	pa := tcpip.ProtocolAddress{
		Protocol: proto,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(ip.AsSlice()),
			PrefixLen: ip.BitLen(),
		},
	}
	if e := s.stack.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); e != nil {
		if _, dup := e.(*tcpip.ErrDuplicateAddress); dup {
			return nil
		}
		return fmt.Errorf("host-stack: AddProtocolAddress(%v): %v", ip, e)
	}
	// The family may be new to this stack (a v4-only config learning a v6
	// tailnet address): make sure it can route out the NIC. Once per family —
	// gVisor's AddRoute appends without deduplication, so an unconditional add
	// grew the route table on every learned address.
	s.routeMu.Lock()
	if ip.Is4() && !s.haveV4Route {
		s.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
		s.haveV4Route = true
	} else if ip.Is6() && !s.haveV6Route {
		s.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
		s.haveV6Route = true
	}
	s.routeMu.Unlock()
	return nil
}

// RemoveAddress takes a router address off the stack: nothing listens on it or
// dials from it any more. It does not end the connections made on it, which
// keep the address until they are closed; that is for whoever owns them.
//
// Idempotent: removing an address the stack does not have is not an error.
func (s *Stack) RemoveAddress(ip netip.Addr) error {
	if e := s.stack.RemoveAddress(nicID, tcpip.AddrFromSlice(ip.AsSlice())); e != nil {
		if _, absent := e.(*tcpip.ErrBadLocalAddress); absent {
			return nil
		}
		return fmt.Errorf("host-stack: RemoveAddress(%v): %v", ip, e)
	}
	return nil
}

// ListenTCP opens a TCP listener on a router address (or the unspecified address
// to listen on all router addresses) inside the stack.
//
// The listener binds with address reuse, as Go's kernel listeners do
// (SO_REUSEADDR). A connection the previous listener on this address accepted
// holds the same local port for as long as it lives, and for its closing
// handshake after that; without reuse a service that restarts while a peer is
// connected (the BGP speaker on a router-id change) cannot listen again. Two
// live listeners on one address are still refused.
func (s *Stack) ListenTCP(ap netip.AddrPort) (net.Listener, error) {
	fa, proto := fullAddr(ap)
	var wq waiter.Queue
	ep, terr := s.stack.NewEndpoint(tcp.ProtocolNumber, proto, &wq)
	if terr != nil {
		return nil, fmt.Errorf("host-stack: listen %v: %v", ap, terr)
	}
	ep.SocketOptions().SetReuseAddress(true)
	if terr := ep.Bind(fa); terr != nil {
		ep.Close()
		return nil, &net.OpError{Op: "bind", Net: "tcp", Addr: net.TCPAddrFromAddrPort(ap), Err: errors.New(terr.String())}
	}
	if terr := ep.Listen(listenBacklog); terr != nil {
		ep.Close()
		return nil, &net.OpError{Op: "listen", Net: "tcp", Addr: net.TCPAddrFromAddrPort(ap), Err: errors.New(terr.String())}
	}
	return gonet.NewTCPListener(s.stack, &wq, ep), nil
}

// listenBacklog is gonet.ListenTCP's (unexported) backlog.
const listenBacklog = 4096

// DialContextTCP dials a TCP connection out of the stack (sourced from a router
// address); the SYN and data leave through onOut into the dataplane.
func (s *Stack) DialContextTCP(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	fa, proto := fullAddr(ap)
	return gonet.DialContextTCP(ctx, s.stack, fa, proto)
}

// DialContextTCPFrom dials like DialContextTCP but SOURCED from a specific
// router address. Without it the stack picks the source itself (the first
// address on the NIC), which is wrong whenever the service must be seen as a
// particular address: a BGP session with an explicit local-address, and in
// particular one peering over a tunnel, where a packet from an unexpected
// source is dropped by the far end before anything logs a reason.
func (s *Stack) DialContextTCPFrom(ctx context.Context, local, remote netip.AddrPort) (net.Conn, error) {
	rfa, proto := fullAddr(remote)
	lfa, lproto := fullAddr(local)
	if lproto != proto {
		return nil, fmt.Errorf("host-stack: dial %v from %v: address families differ", remote, local)
	}
	return gonet.DialTCPWithBind(ctx, s.stack, lfa, rfa, proto)
}

// Close tears the stack down.
func (s *Stack) Close() {
	s.stack.RemoveNIC(nicID)
	s.ep.Close()
	s.stack.Close()
}

func fullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	fa := tcpip.FullAddress{NIC: nicID, Port: ap.Port()}
	ip := ap.Addr()
	if ip.IsValid() && !ip.IsUnspecified() {
		fa.Addr = tcpip.AddrFromSlice(ip.AsSlice())
	}
	if ip.Is6() {
		return fa, ipv6.ProtocolNumber
	}
	return fa, ipv4.ProtocolNumber
}
