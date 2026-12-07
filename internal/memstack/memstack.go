// Package memstack is the netstack-over-memif SDK prototype: it gives an
// in-process application ordinary TCP semantics (net.Listener / net.Conn) on a
// Teraplane memif fast-tier interface, with no kernel networking in the path.
//
// The app attaches as a memif SLAVE to a socket exposed by the daemon (a memif
// master interface) and gets a gVisor netstack bound to the shared-memory
// rings: Ethernet + ARP handled by the stack (the daemon resolves the app's
// address with real ARP, no static neighbors needed), IPv4 + TCP/UDP/ICMP on
// top, gonet adapters above that. This is "level 2" of the fast-tier client
// story (docs/RESULTS-K8S-DATAPATH): a socket app relinks against this package
// and rides the ~165 cyc/pkt memif attachment instead of a kernel veth.
//
// Prototype scope: IPv4, single queue, TCP + UDP dial/listen. The RX loop
// adaptively polls: it spins while traffic flows and backs off to a short sleep
// when idle, trading a little latency for not burning a full core in idle apps
// (a CNF that wants the last microsecond can set Config.BusyPoll).
package memstack

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/atoonk/teraplane/internal/memif"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const nicID tcpip.NICID = 1

// Config describes the attachment.
type Config struct {
	Socket  string           // memif master socket path (the daemon side)
	ID      uint32           // memif interface id on that socket
	Addr    netip.Prefix     // this app's address, e.g. 10.244.0.2/24
	Gateway netip.Addr       // default route via (the daemon's interface address)
	MAC     net.HardwareAddr // optional; default: random locally-administered
	MTU     int              // optional; default 1500
	// BusyPoll pins the RX loop in a pure spin (lowest latency, one core burned).
	// Default false: adaptive spin-then-sleep (~50us idle wakeup).
	BusyPoll bool
	// RawTap, when set, sees every received frame BEFORE the netstack. Return
	// true to consume it (netstack never sees it), false to pass it up. This is
	// the level-1 escape hatch: a packet-engine app takes its dataplane traffic
	// raw (zero extra copies beyond the ring) while the embedded netstack keeps
	// answering ARP/ICMP for the address, so the daemon can resolve the app
	// without static neighbors. The callback runs on the RX poll goroutine; the
	// buffer is only valid during the call.
	RawTap func(frame []byte) bool
	// RawFlush, when set with RawTap, is called once after each non-empty RX
	// burst. A middle-box style app accumulates mutated frames in RawTap and
	// emits them here with one batched SendFrames per burst.
	RawFlush func()
}

// Net is an attached stack. It intentionally mirrors the shape of the net
// package: Listen/Dial return standard net.Listener/net.Conn.
type Net struct {
	peer     *memif.Peer
	stack    *stack.Stack
	ep       *channel.Endpoint
	rawTap   func(frame []byte) bool
	rawFlush func()

	drainM sync.Mutex // serializes WriteNotify (FIFO egress, see hoststack)
	done   chan struct{}
	closed sync.Once
}

// Attach connects to the daemon's memif socket and brings the stack up.
func Attach(cfg Config) (*Net, error) {
	if !cfg.Addr.IsValid() || !cfg.Addr.Addr().Is4() {
		return nil, fmt.Errorf("memstack: Addr must be an IPv4 prefix, got %v", cfg.Addr)
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1500
	}
	if len(cfg.MAC) != 6 {
		mac := make([]byte, 6)
		if _, err := rand.Read(mac); err != nil {
			return nil, fmt.Errorf("memstack: mac: %w", err)
		}
		mac[0] = 0x02 // locally administered, unicast
		cfg.MAC = mac
	}

	peer, err := memif.Connect(memif.PeerConfig{Socket: cfg.Socket, ID: cfg.ID, Mode: memif.ModeEthernet})
	if err != nil {
		return nil, fmt.Errorf("memstack: memif connect %s: %w", cfg.Socket, err)
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	sack := tcpip.TCPSACKEnabled(true)
	if e := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		peer.Close()
		return nil, fmt.Errorf("memstack: enable SACK: %v", e)
	}

	// channel endpoint carries full L2 frames; the ethernet wrapper adds/strips
	// the header and gives the NIC resolution-required (ARP) semantics.
	ep := channel.New(1024, uint32(cfg.MTU), tcpip.LinkAddress(cfg.MAC))
	n := &Net{peer: peer, stack: s, ep: ep, done: make(chan struct{})}
	ep.AddNotify(n)
	if e := s.CreateNIC(nicID, ethernet.New(ep)); e != nil {
		peer.Close()
		return nil, fmt.Errorf("memstack: CreateNIC: %v", e)
	}
	pa := tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address:   tcpip.AddrFromSlice(cfg.Addr.Addr().AsSlice()),
			PrefixLen: cfg.Addr.Bits(),
		},
	}
	if e := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); e != nil {
		peer.Close()
		return nil, fmt.Errorf("memstack: AddProtocolAddress: %v", e)
	}

	// On-link subnet (ARP for neighbors, incl. the gateway) + default via gateway.
	sub := cfg.Addr.Masked()
	subnet, e := tcpip.NewSubnet(
		tcpip.AddrFromSlice(sub.Addr().AsSlice()),
		tcpip.MaskFromBytes(net.CIDRMask(sub.Bits(), 32)),
	)
	if e != nil {
		peer.Close()
		return nil, fmt.Errorf("memstack: subnet: %v", e)
	}
	routes := []tcpip.Route{{Destination: subnet, NIC: nicID}}
	if cfg.Gateway.IsValid() {
		routes = append(routes, tcpip.Route{
			Destination: header.IPv4EmptySubnet,
			Gateway:     tcpip.AddrFromSlice(cfg.Gateway.AsSlice()),
			NIC:         nicID,
		})
	}
	s.SetRouteTable(routes)

	n.rawTap = cfg.RawTap
	n.rawFlush = cfg.RawFlush
	go n.rxLoop(cfg.BusyPoll)
	return n, nil
}

// MAC returns the stack's link address (the frames a RawTap app must build
// TX frames FROM, and what the daemon's neighbor table learns).
func (n *Net) MAC() net.HardwareAddr {
	return net.HardwareAddr(n.ep.LinkAddress())
}

// SendFrames pushes raw Ethernet frames straight into the memif TX ring,
// bypassing the netstack: fill(i, buf) writes frame i in place and returns its
// length; one ring publish covers the whole batch. Level-1 fast path for
// packet-engine apps (pair with Config.RawTap for RX).
func (n *Net) SendFrames(count int, fill func(i int, buf []byte) int) int {
	n.drainM.Lock()
	defer n.drainM.Unlock()
	return n.peer.TxBurst(count, fill)
}

// rxLoop pumps memif RX into the stack. RxBurst hands buffers in place (they
// are re-donated to the ring right after fn returns), so each frame is copied
// before injection.
func (n *Net) rxLoop(busy bool) {
	idle := 0
	for {
		select {
		case <-n.done:
			return
		default:
		}
		got := n.peer.RxBurst(func(payload []byte) {
			if n.rawTap != nil && n.rawTap(payload) {
				return // consumed at level 1; netstack never sees it
			}
			f := make([]byte, len(payload))
			copy(f, payload)
			pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(f)})
			// protocol argument is ignored: the ethernet wrapper parses the frame.
			n.ep.InjectInbound(0, pkb)
			pkb.DecRef()
		})
		if got > 0 {
			if n.rawFlush != nil {
				n.rawFlush()
			}
			idle = 0
			continue
		}
		if busy {
			continue
		}
		idle++
		if idle < 1024 {
			runtime.Gosched() // hot spin first: keeps burst latency low
		} else {
			time.Sleep(50 * time.Microsecond)
		}
	}
}

// WriteNotify implements channel.Notification: drain every outbound frame the
// stack queued (one notification can cover a whole TCP burst) into the memif
// TX ring, in FIFO order.
func (n *Net) WriteNotify() {
	n.drainM.Lock()
	defer n.drainM.Unlock()
	// Batch the drain: collect everything the stack queued, then publish the
	// ring head once for the whole burst (one release store + at most one
	// doorbell instead of one per frame).
	var frames [][]byte
	for {
		pkt := n.ep.Read()
		if pkt == nil {
			break
		}
		view := pkt.ToView()
		pkt.DecRef()
		frames = append(frames, view.AsSlice())
	}
	for len(frames) > 0 {
		sent := n.peer.TxBurst(len(frames), func(i int, buf []byte) int {
			return copy(buf, frames[i])
		})
		if sent <= 0 {
			return // ring full and peer stalled: drop the remainder
		}
		frames = frames[sent:]
	}
}

// ResolveLinkAddr returns the MAC for an on-link IP (typically the gateway),
// letting the embedded netstack do real ARP. Raw (SendFrames) apps need this
// for the Ethernet destination of the frames they build.
func (n *Net) ResolveLinkAddr(ip netip.Addr, timeout time.Duration) (net.HardwareAddr, error) {
	// Poke a throwaway datagram toward the address so the stack ARPs for it
	// (or for the gateway if it is off-link).
	if c, err := n.DialUDP(netip.AddrPortFrom(ip, 9)); err == nil {
		c.Write([]byte{0})
		c.Close()
	}
	want := tcpip.AddrFromSlice(ip.AsSlice())
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if entries, err := n.stack.Neighbors(nicID, ipv4.ProtocolNumber); err == nil {
			for _, e := range entries {
				if e.Addr == want && len(e.LinkAddr) == 6 {
					return net.HardwareAddr([]byte(e.LinkAddr)), nil
				}
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	return nil, fmt.Errorf("memstack: no ARP entry for %v within %v", ip, timeout)
}

// ListenTCP listens on port (on the attached address) inside the stack.
func (n *Net) ListenTCP(port uint16) (net.Listener, error) {
	return gonet.ListenTCP(n.stack, tcpip.FullAddress{NIC: nicID, Port: port}, ipv4.ProtocolNumber)
}

// DialContextTCP dials host:port through the fast tier.
func (n *Net) DialContextTCP(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	fa := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()),
		Port: ap.Port(),
	}
	return gonet.DialContextTCP(ctx, n.stack, fa, ipv4.ProtocolNumber)
}

// ListenUDP binds a UDP socket on port inside the stack; the returned conn's
// ReadFrom/Read deliver each datagram.
func (n *Net) ListenUDP(port uint16) (net.PacketConn, error) {
	return gonet.DialUDP(n.stack, &tcpip.FullAddress{NIC: nicID, Port: port}, nil, ipv4.ProtocolNumber)
}

// DialUDP opens a UDP "connection" to host:port (nil local = ephemeral).
func (n *Net) DialUDP(ap netip.AddrPort) (net.Conn, error) {
	fa := &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()),
		Port: ap.Port(),
	}
	return gonet.DialUDP(n.stack, nil, fa, ipv4.ProtocolNumber)
}

// Close detaches from the daemon and tears the stack down.
func (n *Net) Close() {
	n.closed.Do(func() {
		close(n.done)
		n.stack.RemoveNIC(nicID)
		n.ep.Close()
		n.stack.Close()
		n.peer.Close()
	})
}
