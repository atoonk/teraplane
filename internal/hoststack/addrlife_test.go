package hoststack

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// wire is two stacks with a cable between them: what one sends the other
// receives.
func wire(t *testing.T, a, b []netip.Prefix) (*Stack, *Stack) {
	t.Helper()
	end := make(chan struct{})
	t.Cleanup(func() { close(end) })
	var s [2]*Stack
	var q [2]chan []byte
	for i, addrs := range [][]netip.Prefix{a, b} {
		q[i] = make(chan []byte, 8192) // more than a test has in flight
		st, err := New(addrs, 1500, false, func(p []byte, _ GSOInfo) {
			select {
			case q[i] <- append([]byte(nil), p...):
			default: // a full cable loses it, and TCP sends it again
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		s[i] = st
	}
	for i := range s {
		go func() {
			for {
				select {
				case p := <-q[i]:
					s[1-i].InjectInbound(p)
				case <-end:
					return
				}
			}
		}()
	}
	return s[0], s[1]
}

// serve accepts on at until the listener is closed, and answers one byte with
// the same byte.
func serve(t *testing.T, s *Stack, at netip.AddrPort) net.Listener {
	t.Helper()
	ln, err := s.ListenTCP(at)
	if err != nil {
		t.Fatalf("listen on %v: %v", at, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 1)
				for {
					if _, err := c.Read(b); err != nil {
						return
					}
					c.Write(b)
				}
			}()
		}
	}()
	return ln
}

func dial(s *Stack, from netip.Addr, to netip.AddrPort, d time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return s.DialContextTCPFrom(ctx, netip.AddrPortFrom(from, 0), to)
}

func echoes(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b := []byte{'x'}
	if _, err := c.Write(b); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := c.Read(b); err != nil {
		t.Fatalf("read: %v", err)
	}
}

// An address comes, goes and comes back while the stack runs, of a family the
// stack had none of before: while it is there a neighbor connects to it and it
// connects to the neighbor, and once it is gone neither works.
func TestAddressLifecycle(t *testing.T) {
	v4, v6 := netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64")
	n4, n6 := netip.MustParsePrefix("192.0.2.2/24"), netip.MustParsePrefix("2001:db8::2/64")
	for _, c := range []struct {
		name             string
		boot, live, peer netip.Prefix
	}{{"first IPv6 address", v4, v6, n6}, {"first IPv4 address", v6, v4, n4}} {
		t.Run(c.name, func(t *testing.T) {
			r, p := wire(t, []netip.Prefix{c.boot}, []netip.Prefix{n4, n6})
			live, peer := netip.AddrPortFrom(c.live.Addr(), 179), netip.AddrPortFrom(c.peer.Addr(), 179)
			serve(t, p, peer)
			var old net.Conn
			for round := range 3 {
				if err := r.AddAddress(c.live); err != nil {
					t.Fatal(err)
				}
				ln := serve(t, r, live)
				in, err := dial(p, c.peer.Addr(), live, 5*time.Second)
				if err != nil {
					t.Fatalf("round %d: the neighbor cannot connect to the address: %v", round, err)
				}
				echoes(t, in)
				out, err := dial(r, c.live.Addr(), peer, 5*time.Second)
				if err != nil {
					t.Fatalf("round %d: the address cannot connect to the neighbor: %v", round, err)
				}
				echoes(t, out)
				if old != nil {
					old.Close()
				}
				old = out // still open while the address goes and comes back
				in.Close()

				for range 2 { // the second finds nothing to remove
					if err := r.RemoveAddress(c.live.Addr()); err != nil {
						t.Fatal(err)
					}
				}
				// The listener is still open: it is the address that is gone.
				if x, err := dial(p, c.peer.Addr(), live, 300*time.Millisecond); err == nil {
					x.Close()
					t.Fatalf("round %d: a connection to an address that was removed was accepted", round)
				}
				if x, err := dial(r, c.live.Addr(), peer, 300*time.Millisecond); err == nil {
					x.Close()
					t.Fatalf("round %d: a connection was made from an address that was removed", round)
				}
				ln.Close()
			}
			old.Close()
		})
	}
}

// The subnet of an address changes and its connections stay; and the stack
// does not refuse the neighbor whose address was the old subnet's broadcast
// address (192.0.2.3 in 192.0.2.0/30).
func TestAddressWithoutItsSubnet(t *testing.T) {
	r, p := wire(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.1/30"), netip.MustParsePrefix("192.0.2.1/30")}, // twice: two owners at boot
		[]netip.Prefix{netip.MustParsePrefix("192.0.2.2/24"), netip.MustParsePrefix("192.0.2.3/24")})
	at := netip.MustParseAddrPort("192.0.2.1:179")
	serve(t, r, at)
	before, err := dial(p, netip.MustParseAddr("192.0.2.2"), at, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer before.Close()
	if err := r.AddAddress(netip.MustParsePrefix("192.0.2.1/24")); err != nil {
		t.Fatal(err)
	}
	echoes(t, before)
	after, err := dial(p, netip.MustParseAddr("192.0.2.3"), at, 5*time.Second)
	if err != nil {
		t.Fatalf("the neighbor at the old subnet's broadcast address: %v", err)
	}
	defer after.Close()
	echoes(t, after)
}
