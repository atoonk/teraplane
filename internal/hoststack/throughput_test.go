package hoststack

import (
	"context"
	"io"
	"net/netip"
	"testing"
	"time"
)

// TestLoopbackThroughput measures gVisor netstack's raw in-process TCP
// throughput on this machine, with NONE of teraplane's dataplane plumbing: the stack
// talks to itself via HandleLocal (no LinkEndpoint, no worker, no mailbox, no
// afpacket, no veth). This is the netstack ceiling — the number to compare the
// end-to-end host-stack path against, to tell whether a slow end-to-end result
// is gVisor's limit or our integration's.
//
//	go test ./internal/hoststack/ -run TestLoopbackThroughput -v
func TestLoopbackThroughput(t *testing.T) {
	if testing.Short() {
		t.Skip("throughput measurement")
	}
	// Big socket buffers so a zero-RTT loopback isn't window-bound.
	s, err := New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 65535, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	ln, err := s.ListenTCP(netip.MustParseAddrPort("10.0.0.1:9001"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const total = 1 << 30 // 1 GiB
	done := make(chan int64, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- 0
			return
		}
		n, _ := io.Copy(io.Discard, c) // sink
		c.Close()
		done <- n
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := s.DialContextTCP(ctx, netip.MustParseAddrPort("10.0.0.1:9001"))
	if err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 256<<10)
	start := time.Now()
	var sent int64
	for sent < total {
		n, err := conn.Write(buf)
		if err != nil {
			t.Fatalf("write after %d bytes: %v", sent, err)
		}
		sent += int64(n)
	}
	conn.Close()
	got := <-done
	elapsed := time.Since(start)

	gbps := float64(got) * 8 / elapsed.Seconds() / 1e9
	t.Logf("gVisor loopback TCP: %d MiB in %v = %.2f Gbit/s (%.0f MB/s)",
		got>>20, elapsed.Round(time.Millisecond), gbps, float64(got)/elapsed.Seconds()/1e6)
}
