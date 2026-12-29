package bgp

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	api "github.com/osrg/gobgp/v3/api"
)

// unknownPeer is asked about every connection a speaker accepts. Nil from it
// passes the connection on at once; else the function it returns is waited for,
// and says whether to pass it on. For every speaker of the process, as the
// listen hook is.
var unknownPeer atomic.Pointer[func(local, remote netip.Addr) func() bool]

// SetUnknownPeer has fn asked from here on.
func SetUnknownPeer(fn func(local, remote netip.Addr) func() bool) { unknownPeer.Store(&fn) }

// gateWaiting is how many connections of one listener may wait at a time.
const gateWaiting = 64

// gate is a listener whose connections can wait for their neighbor to be added
// without the ones after them waiting too.
type gate struct {
	net.Listener
	start  sync.Once
	ready  chan net.Conn
	slots  chan struct{}
	failed chan struct{} // closed with err set
	err    error
	stop   sync.Once
	closed chan struct{}
}

func gated(l net.Listener) net.Listener {
	return &gate{Listener: l, ready: make(chan net.Conn), slots: make(chan struct{}, gateWaiting),
		failed: make(chan struct{}), closed: make(chan struct{})}
}

func (g *gate) Accept() (net.Conn, error) {
	g.start.Do(func() { go g.run() })
	select {
	case c := <-g.ready:
		return c, nil
	case <-g.failed:
		return nil, g.err
	}
}

func (g *gate) Close() error {
	g.stop.Do(func() { close(g.closed) })
	return g.Listener.Close()
}

func (g *gate) run() {
	for {
		c, err := g.Listener.Accept()
		if err != nil {
			g.err = err
			close(g.failed)
			return
		}
		wait := gateAsk(c)
		if wait == nil {
			g.pass(c)
			continue
		}
		select {
		case g.slots <- struct{}{}:
			go func() {
				defer func() { <-g.slots }()
				if wait() {
					g.pass(c)
				} else {
					c.Close()
				}
			}()
		default:
			c.Close()
		}
	}
}

func (g *gate) pass(c net.Conn) {
	select {
	case g.ready <- c:
	case <-g.closed:
		c.Close()
	}
}

func gateAsk(c net.Conn) func() bool {
	fn := unknownPeer.Load()
	if fn == nil {
		return nil
	}
	local, ok1 := connAddr(c.LocalAddr())
	remote, ok2 := connAddr(c.RemoteAddr())
	if !ok1 || !ok2 {
		return nil // closed already
	}
	return (*fn)(local, remote)
}

func connAddr(a net.Addr) (netip.Addr, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok || t == nil {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(t.IP)
	return ip.Unmap(), ok
}

// WaitListening waits until the speaker takes a connection from peer, and says
// whether it does.
func (m *Manager) WaitListening(peer netip.Addr, most time.Duration) bool {
	for end := time.Now().Add(most); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		st, err := m.speakerState(peer)
		if err != nil || st == nil {
			return false
		}
		if st.SessionState == api.PeerState_ACTIVE {
			return true
		}
	}
	return false
}
