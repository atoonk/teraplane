// Package bgp embeds a GoBGP speaker whose BGP TCP sessions ride the teraplane host
// stack (userspace netstack) instead of the kernel — so BGP peers over a real
// dataplane IP, all userspace, no TAP. It watches GoBGP's best paths and injects
// them into the RIB (the "protocol seat" of docs/DESIGN-RIB.md).
//
// GoBGP comes from the Teraplane fork (github.com/atoonk/teraplane-gobgp, via a
// replace directive), which adds two transport hooks (server.HostListen /
// server.HostDial) and the fixes listed in third_party/SYNC-FORKS.md.
package bgp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	gobgpsrv "github.com/osrg/gobgp/v3/pkg/server"

	"github.com/atoonk/teraplane/internal/hoststack"
)

// hostStack is the stack the transport hooks dial and listen on. Swapped
// atomically because the hooks below are read by every speaker's FSM goroutines
// while another speaker is starting.
var hostStack atomic.Pointer[hoststack.Stack]

// hooksOnce installs the package-level gobgp hooks exactly once.
//
// They are process-global in gobgp, and Start is called once per routing table
// and again on every speaker restart -- so writing them on each call is a data
// race against the FSM goroutines of the speakers already running, whatever the
// value being written. The hooks are installed once and read the current stack
// through hostStack instead.
var hooksOnce sync.Once

// UseHostStack routes GoBGP's BGP listen + dial through the host stack s.
// Safe to call from every speaker's Start: the stack is published atomically and
// the process-global hooks are installed once.
func UseHostStack(s *hoststack.Stack) {
	hostStack.Store(s)
	hooksOnce.Do(installHostStackHooks)
}

func installHostStackHooks() {
	// Make a tightened export filter take effect on routes the peer already
	// holds. Without this, gobgp's soft reset out re-runs the export policy and
	// simply stops sending what no longer passes -- it never withdraws it, and
	// it keeps no adj-rib-out that would notice -- so a peer goes on announcing
	// a prefix the operator has just forbidden until the session bounces. For
	// filters that are a safety boundary, "it will clear up eventually" is not
	// an answer. Set here because this is where the fork's hooks are wired.
	gobgpsrv.SoftResetOutWithdrawsFiltered = true
	// The other half of the same contract: a peer the export filter never sent
	// a route to is not sent its withdrawal either. Without it, a transit
	// session dropping a full table sent every other peer one WITHDRAW per
	// prefix (measured: 200,001 UPDATEs to each IX peer for one 200k flap).
	gobgpsrv.SuppressNeverSentWithdrawals = true
	gobgpsrv.HostListen = func(address string, port uint32) (net.Listener, error) {
		opened.Lock()
		l := opened.at[listenKey{address, port}]
		delete(opened.at, listenKey{address, port})
		opened.Unlock()
		if l != nil {
			return gated(l), nil // Start opened it for this server
		}
		l, err := openListener(address, port)
		if err != nil {
			return nil, err
		}
		return gated(l), nil
	}
	gobgpsrv.HostDial = func(ctx context.Context, laddr, raddr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(raddr)
		if err != nil {
			return nil, err
		}
		ap, err := netip.ParseAddrPort(net.JoinHostPort(host, portStr))
		if err != nil {
			return nil, err
		}
		// GoBGP passes the session's configured source; honor it. Letting the
		// stack choose sends from whatever address it picks first, which the
		// peer may not accept at all (over a tunnel, a packet from an
		// unexpected source is dropped before it reaches BGP). A bad source
		// is an error, not a fallback: dialing from the wrong address would
		// produce a session the peer silently ignores.
		if h, _, err := net.SplitHostPort(laddr); err == nil {
			laddr = h // GoBGP hands the source as host:port (":0" when unset)
		}
		if laddr != "" {
			src, err := netip.ParseAddr(laddr)
			if err != nil {
				return nil, fmt.Errorf("bgp dial: bad local address %q: %w", laddr, err)
			}
			if !src.IsUnspecified() {
				return hostStack.Load().DialContextTCPFrom(ctx, netip.AddrPortFrom(src, 0), ap)
			}
		}
		return hostStack.Load().DialContextTCP(ctx, ap)
	}
}

// GoBGP asks for its listeners itself, through HostListen, while it starts, and
// a server that cannot open one of them returns an error with a goroutine and
// the listeners it did open left behind. So Start opens them all first, and
// starts no server unless it has them all; HostListen then hands them over.
//
// opened is where they wait for the server to ask. The hook is the process's
// and does not say which server asks, so only one start at a time may have
// some there: starts is held from the first one opened until that server has
// started or failed.
var (
	starts sync.Mutex
	opened struct {
		sync.Mutex
		at map[listenKey]net.Listener
	}
)

type listenKey struct {
	address string
	port    uint32
}

// openListeners opens a listener on each address for the server that is started
// next, or none and says why. done, called when that server has started or has
// failed to, closes what it did not take.
func openListeners(addresses []string, port uint32) (done func(), err error) {
	starts.Lock()
	at := map[listenKey]net.Listener{}
	done = func() {
		opened.Lock()
		opened.at = nil
		opened.Unlock()
		for _, l := range at { // those left: the server's own are not in it any more
			l.Close()
		}
		starts.Unlock()
	}
	for _, a := range addresses {
		l, err := openListener(a, port)
		if err != nil {
			done()
			return nil, err
		}
		at[listenKey{a, port}] = l
	}
	opened.Lock()
	opened.at = at
	opened.Unlock()
	return done, nil
}

// openListener opens a listener of a speaker on the host stack.
func openListener(address string, port uint32) (net.Listener, error) {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return nil, fmt.Errorf("bgp listen: bad address %q: %w", address, err)
	}
	ap := netip.AddrPortFrom(addr, uint16(port))
	l, err := hostStack.Load().ListenTCP(ap)
	if fn := listenTest.Load(); fn != nil && err == nil {
		(*fn)(true, ap)
		return recordedListener{l, ap, *fn}, nil
	}
	return l, err
}

// listenTest, when set, is told of every listener a speaker opens and
// closes (tests). For every speaker of the process, and not an option of one
// (as WithTestAddPeer is): the speaker's listen hook above is the process's,
// and is not told which speaker asks.
var listenTest atomic.Pointer[func(opened bool, at netip.AddrPort)]

// SetTestListen has fn told of every listener any speaker opens (opened) or
// closes from here on. Nil removes it. Tests only.
func SetTestListen(fn func(opened bool, at netip.AddrPort)) {
	if fn == nil {
		listenTest.Store(nil)
		return
	}
	listenTest.Store(&fn)
}

// recordedListener tells fn when it is closed.
type recordedListener struct {
	net.Listener
	at netip.AddrPort
	fn func(opened bool, at netip.AddrPort)
}

func (l recordedListener) Close() error {
	l.fn(false, l.at)
	return l.Listener.Close()
}
