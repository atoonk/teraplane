package bgp

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v3/pkg/server"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/atoonk/teraplane/internal/hoststack"
)

// serveHold stops a speaker's server loop after one management request, and
// tells when the loop has dealt with an accepted connection. The speaker calls
// Observe on the loop itself, after each thing the loop does, which can be
// after the caller of a management request has its answer: the request that
// stops the loop may be one made before the hold was armed.
type serveHold struct {
	armed    atomic.Bool
	held     chan struct{} // the loop is stopped
	release  chan struct{} // closed to let it go on
	accepted chan struct{} // the loop took a connection off the listener
}

func newServeHold() *serveHold {
	return &serveHold{
		held:     make(chan struct{}, 1),
		release:  make(chan struct{}),
		accepted: make(chan struct{}, 8),
	}
}

func (h *serveHold) Observe(op gobgpsrv.FSMOperation, _, _ time.Duration) {
	switch op {
	case gobgpsrv.FSMMgmtOp:
		if h.armed.CompareAndSwap(true, false) {
			h.held <- struct{}{}
			<-h.release
		}
	case gobgpsrv.FSMAccept:
		select {
		case h.accepted <- struct{}{}:
		default:
		}
	}
}

// tellingListener passes every connection it accepts to the test as well,
// unchanged.
type tellingListener struct {
	net.Listener
	conns chan net.Conn
}

func (l tellingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.conns <- c
	}
	return c, err
}

// TestAcceptedConnClosedBeforeServe: a connection the listener accepted can be
// closed by its peer before the speaker's loop takes it. It has no remote
// address then, and the speaker drops it: the loop goes on, answers management
// requests, and the next session on the same listener comes up.
//
// The order is forced, not raced: the loop is held, the connection is
// accepted, the peer resets it, the test waits until the accepted connection
// itself reports no remote address, and only then lets the loop go on.
//
// A regression does not show as one of the messages below. A speaker that
// reads the address without checking it stops in its loop, with a panic on
// the speaker's goroutine, and the test run ends there.
//
// The test replaces the package-level listen hook of the speaker for its
// duration, so it must not run beside another test: nothing in this package
// calls t.Parallel, and it has to stay that way.
func TestAcceptedConnClosedBeforeServe(t *testing.T) {
	const wait = 5 * time.Second
	within := func(what string, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(wait):
			t.Fatalf("%s: not within %s", what, wait)
		}
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(wait); !ok(); {
			if time.Now().After(deadline) {
				t.Fatalf("%s: not within %s", what, wait)
			}
			time.Sleep(time.Millisecond)
		}
	}

	// The router's stack and a peer's stack, each one's output the other's
	// input.
	link := channel.New(1024, 1500, "")
	peer := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	stk, err := hoststack.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/16")}, 1500, false,
		func(p []byte, _ hoststack.GSOInfo) {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), p...))})
			link.InjectInbound(header.IPv4ProtocolNumber, pkt)
			pkt.DecRef()
		})
	if err != nil {
		peer.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	pumped := make(chan struct{})
	go func() {
		defer close(pumped)
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			stk.InjectInbound(v.AsSlice()) // copied by the stack
			v.Release()
		}
	}()
	// The pump is stopped and gone before the stacks are closed.
	defer func() {
		cancel()
		<-pumped
		stk.Close()
		peer.Close()
	}()
	if e := peer.CreateNIC(1, link); e != nil {
		t.Fatal(e)
	}
	if e := peer.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddrFrom4([4]byte{10, 0, 9, 9}).WithPrefix(),
	}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	peer.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	router := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Port: 179}

	// The speaker, on a listener that also shows the test what it accepts.
	UseHostStack(stk)
	conns := make(chan net.Conn, 8)
	origListen := gobgpsrv.HostListen
	gobgpsrv.HostListen = func(address string, port uint32) (net.Listener, error) {
		l, err := origListen(address, port)
		if err != nil {
			return nil, err
		}
		return tellingListener{l, conns}, nil
	}
	defer func() { gobgpsrv.HostListen = origListen }()

	// gobgp's Serve has no exit: one goroutine per speaker remains after Stop.
	hold := newServeHold()
	s := gobgpsrv.NewBgpServer(gobgpsrv.TimingHookOption(hold))
	go s.Serve()
	defer s.Stop()
	if err := s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn: 65001, RouterId: "10.0.0.1", ListenPort: 179, ListenAddresses: []string{"10.0.0.1"},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: "10.0.9.9", PeerAsn: 65002},
		Transport: &api.Transport{PassiveMode: true},
	}}); err != nil {
		t.Fatal(err)
	}

	// Hold the loop: it stops after a management request, which is either
	//   - the request made here, or
	//   - the one before it, if the loop had not yet come back from it; the
	//     request made here then waits until the loop is let go.
	// In both cases the loop is stopped once "held" is seen. The request is
	// made from another goroutine so that the test can go on meanwhile.
	//
	// The release also runs when the test ends early, and before the speaker
	// is stopped: a stop needs the loop.
	release := sync.OnceFunc(func() { close(hold.release) })
	defer release()
	hold.armed.Store(true)
	asked := make(chan error, 1)
	go func() {
		_, err := s.GetBgp(ctx, &api.GetBgpRequest{})
		asked <- err
	}()
	within("the server loop is held", hold.held)

	// The peer connects, the listener accepts, the peer resets.
	var wq waiter.Queue
	ep, terr := peer.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if terr != nil {
		t.Fatal(terr)
	}
	if terr := ep.Connect(router); terr != nil {
		if _, ok := terr.(*tcpip.ErrConnectStarted); !ok {
			t.Fatal(terr)
		}
	}
	var accepted net.Conn
	select {
	case accepted = <-conns:
	case <-time.After(wait):
		t.Fatalf("the listener accepted nothing within %s", wait)
	}
	if accepted.RemoteAddr() == nil {
		t.Fatal("the accepted connection has no remote address while its peer is connected")
	}
	// Linger with a zero timeout makes Close send a reset. It is the reset,
	// not an ordinary close, after which the accepted connection has no
	// remote address.
	ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true})
	ep.Close()
	until("the accepted connection sees the reset", func() bool { return accepted.RemoteAddr() == nil })

	// The loop goes on and takes the connection.
	release()
	within("the server loop takes the connection", hold.accepted)
	select {
	case err := <-asked:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(wait):
		t.Fatalf("the management request made while the loop was held: no answer within %s", wait)
	}

	// It still answers a management request.
	answered := make(chan error, 1)
	go func() {
		_, err := s.GetBgp(ctx, &api.GetBgpRequest{})
		answered <- err
	}()
	select {
	case err := <-answered:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(wait):
		t.Fatalf("a management request after the closed connection: no answer within %s", wait)
	}

	// And a session on the same listener comes up.
	dctx, dcancel := context.WithTimeout(ctx, wait)
	defer dcancel()
	c, err := gonet.DialContextTCP(dctx, peer, router, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("dial the speaker: %v", err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	send := func(m *bgp.BGPMessage) {
		t.Helper()
		b, err := m.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(b); err != nil {
			t.Fatalf("send to the speaker: %v", err)
		}
	}
	recv := func(want uint8) {
		t.Helper()
		h := make([]byte, bgp.BGP_HEADER_LENGTH)
		if _, err := io.ReadFull(c, h); err != nil {
			t.Fatalf("read from the speaker: %v", err)
		}
		length, typ := binary.BigEndian.Uint16(h[16:]), h[18] // header: length, type
		if _, err := io.ReadFull(c, make([]byte, length-bgp.BGP_HEADER_LENGTH)); err != nil {
			t.Fatalf("read from the speaker: %v", err)
		}
		if typ != want {
			t.Fatalf("the speaker sent message type %d, want %d", typ, want)
		}
	}
	send(bgp.NewBGPOpenMessage(65002, 90, "10.0.9.9", []bgp.OptionParameterInterface{
		bgp.NewOptionParameterCapability([]bgp.ParameterCapabilityInterface{
			bgp.NewCapMultiProtocol(bgp.RF_IPv4_UC), bgp.NewCapFourOctetASNumber(65002),
		}),
	}))
	recv(bgp.BGP_MSG_OPEN)
	send(bgp.NewBGPKeepAliveMessage())
	recv(bgp.BGP_MSG_KEEPALIVE)
	until("the session is established", func() bool {
		state := api.PeerState_UNKNOWN
		_ = s.ListPeer(ctx, &api.ListPeerRequest{Address: "10.0.9.9"}, func(p *api.Peer) { state = p.State.SessionState })
		return state == api.PeerState_ESTABLISHED
	})
}
