package hoststack

import (
	"context"
	"io"
	"net/netip"
	"testing"
	"time"
)

// TestLoopbackTCP proves the wrapper independent of the dataplane: with
// HandleLocal, a TCP connection from the stack to one of its own addresses loops
// entirely inside netstack (no link endpoint traffic, onOut nil). A listener
// echoes; a dialer round-trips a payload.
func TestLoopbackTCP(t *testing.T) {
	s, err := New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	ln, err := s.ListenTCP(netip.MustParseAddrPort("10.0.0.1:9999"))
	if err != nil {
		t.Fatalf("ListenTCP: %v", err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.Copy(c, c) // echo
		c.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := s.DialContextTCP(ctx, netip.MustParseAddrPort("10.0.0.1:9999"))
	if err != nil {
		t.Fatalf("DialContextTCP: %v", err)
	}
	defer conn.Close()

	want := []byte("host-stack ping")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("echo mismatch: got %q want %q", got, want)
	}
}

// TestInjectInboundDoesNotPanic feeds a couple of malformed / short packets to
// make sure the inbound path is robust (the dataplane will hand it whatever
// arrives addressed to the router).
func TestInjectInboundRobust(t *testing.T) {
	s, err := New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, func([]byte, GSOInfo) {})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()
	s.InjectInbound(nil)
	s.InjectInbound([]byte{0x00})       // bad version nibble
	s.InjectInbound([]byte{0x45, 0x00}) // truncated IPv4
}
