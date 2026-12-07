package hoststack

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestListenAgainWhileAnAcceptedConnectionLives: a service that restarts (a BGP
// speaker on a router-id change) closes its listener and opens a new one on the
// same address while a connection the old listener accepted is still in the
// stack: open, or closed a moment ago and waiting out its last ACKs. An accepted
// connection holds the listener's port, so without address reuse the second
// listen was refused ("port is in use") and the speaker never came back.
func TestListenAgainWhileAnAcceptedConnectionLives(t *testing.T) {
	s, err := New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	at := netip.MustParseAddrPort("10.0.0.1:179")

	accept := func(ln net.Listener) (server, client net.Conn) {
		t.Helper()
		got := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				close(got)
				return
			}
			got <- c
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		client, err := s.DialContextTCP(ctx, at)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		select {
		case server = <-got:
		case <-time.After(5 * time.Second):
		}
		if server == nil {
			t.Fatal("accept: no connection")
		}
		return server, client
	}

	ln, err := s.ListenTCP(at)
	if err != nil {
		t.Fatalf("first listen: %v", err)
	}
	server, client := accept(ln)
	defer client.Close()

	// the accepted connection is open
	ln.Close()
	ln, err = s.ListenTCP(at)
	if err != nil {
		t.Fatalf("listen with an accepted connection still open: %v", err)
	}

	// the accepted connection was closed by this side a moment ago
	server.Close()
	ln.Close()
	ln, err = s.ListenTCP(at)
	if err != nil {
		t.Fatalf("listen right after closing the accepted connection: %v", err)
	}
	defer ln.Close()

	// and the new listener works
	server2, client2 := accept(ln)
	server2.Close()
	client2.Close()

	// two live listeners on one address are still refused
	if dup, err := s.ListenTCP(at); err == nil {
		dup.Close()
		t.Fatal("a second listener on a listening address was accepted")
	}
}
