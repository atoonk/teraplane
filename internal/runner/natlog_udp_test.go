package runner

import (
	"net"
	"testing"
	"time"
)

// TestUDPSenderRefusalIsThePreviousDatagramsReceipt: a connected UDP socket
// reports a collector's absence on the write after the datagram that drew
// the ICMP, and that write is not transmitted. The sender must attribute
// the failure to the datagram that was lost, retry the one in hand on a
// fresh socket, and so deliver everything emitted after a collector's
// restart. Loopback does surface the ICMP; if it does not, skip.
func TestUDPSenderRefusalIsThePreviousDatagramsReceipt(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := c.LocalAddr().(*net.UDPAddr)
	u := newUDPSender("127.0.0.1", addr.Port, "")
	defer u.close()

	recv := func(c *net.UDPConn) string {
		buf := make([]byte, 64)
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			return ""
		}
		return string(buf[:n])
	}
	u.send([]byte("one"), time.Now())
	if got := recv(c); got != "one" {
		t.Fatalf("first datagram: %q", got)
	}
	// The collector goes away: this datagram is lost, and the write after
	// it reports so.
	c.Close()
	u.send([]byte("lost"), time.Now())
	time.Sleep(20 * time.Millisecond)
	// It comes back on the same port before the next datagram.
	c2, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	u.send([]byte("after"), time.Now())
	sent, failed, lastErr := u.stats()
	if failed == 0 {
		t.Skip("no ICMP refusal surfaced on loopback; cannot exercise the rule here")
	}
	if got := recv(c2); got != "after" {
		t.Fatalf("the datagram after the restart: %q (sent=%d failed=%d lastErr=%q)", got, sent, failed, lastErr)
	}
	// "one", "lost" and "after" were each written once (the retry of
	// "after" on the fresh socket is its only write), and "lost" is the one
	// failure. sent is never decremented: it is a Prometheus counter, and a
	// decrease reads as a reset there.
	if sent != 3 || failed != 1 {
		t.Fatalf("sent=%d failed=%d, want 3 and 1 (lastErr %q)", sent, failed, lastErr)
	}
	if !u.redialAt.IsZero() {
		t.Fatal("a refusal followed by a good retry must not hold the collector down")
	}

	// A collector that stays away: each datagram is written once on a fresh
	// socket, and every one but the last is reported lost by the write that
	// follows it. The sender is never held down for it.
	c2.Close()
	for i := 0; i < 10; i++ {
		u.send([]byte("dead"), time.Now())
		time.Sleep(5 * time.Millisecond)
	}
	sent, failed, _ = u.stats()
	if sent != 13 {
		t.Fatalf("13 datagrams written once each: sent=%d", sent)
	}
	if failed < 10 {
		t.Fatalf("failed=%d after 10 datagrams to a dead collector; want each but the last reported", failed)
	}
	if !u.redialAt.IsZero() {
		t.Fatal("a dead collector whose retries write cleanly must not be held down")
	}
}

// TestUDPSenderFirstWriteErrorHolds: an error on a fresh socket's first
// write is about that datagram, not a stale receipt; the collector is held
// down for the redial interval and datagrams meanwhile are counted failed
// without a syscall.
func TestUDPSenderFirstWriteErrorHolds(t *testing.T) {
	// 192.0.2.1 is TEST-NET-1 (no route, typically), but a box may route
	// it; a source address of an unusable kind is a surer synchronous error.
	u := newUDPSender("127.0.0.1", 9, "203.0.113.7")
	defer u.close()
	now := time.Now()
	u.send([]byte("x"), now)
	_, failed, lastErr := u.stats()
	if failed != 1 || lastErr == "" {
		t.Fatalf("failed=%d lastErr=%q, want one synchronous failure", failed, lastErr)
	}
	if !u.redialAt.After(now) {
		t.Fatal("a synchronous failure must hold the sender down")
	}
	u.send([]byte("y"), now.Add(time.Second))
	if _, failed, _ = u.stats(); failed != 2 {
		t.Fatalf("failed=%d during the hold, want 2", failed)
	}
	u.send([]byte("z"), now.Add(udpRedialInterval+time.Second))
	if _, failed, _ = u.stats(); failed != 3 {
		t.Fatalf("failed=%d after the hold, want 3 (a fresh attempt)", failed)
	}
}
