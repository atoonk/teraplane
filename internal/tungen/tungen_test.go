package tungen

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

// A started device hands wireguard-go well-formed inner IPv4/UDP packets on Read
// with the configured addressing, and counts them as sent.
func TestInjectReadsWellFormed(t *testing.T) {
	d := New(Config{Name: "gen0", MTU: 1280})
	defer d.Close()
	src := netip.MustParseAddrPort("100.64.0.9:40000")
	dst := netip.MustParseAddrPort("10.77.0.10:9001")
	d.Start(src, dst, 100, 0, 0) // unpaced

	bufs := [][]byte{make([]byte, 1500), make([]byte, 1500)}
	sizes := make([]int, 2)
	n, err := d.Read(bufs, sizes, 0)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if n == 0 {
		t.Fatal("Read returned 0 packets")
	}
	p := bufs[0][:sizes[0]]
	if p[0] != 0x45 || p[9] != 17 {
		t.Fatalf("not IPv4/UDP: ver=%#x proto=%d", p[0], p[9])
	}
	if got := netip.AddrFrom4([4]byte(p[12:16])); got.String() != "100.64.0.9" {
		t.Fatalf("src ip %s, want 100.64.0.9", got)
	}
	if got := netip.AddrFrom4([4]byte(p[16:20])); got.String() != "10.77.0.10" {
		t.Fatalf("dst ip %s, want 10.77.0.10", got)
	}
	if dport := binary.BigEndian.Uint16(p[22:24]); dport != 9001 {
		t.Fatalf("dst port %d, want 9001", dport)
	}
	if total := int(binary.BigEndian.Uint16(p[2:4])); total != 20+8+100 {
		t.Fatalf("ip total len %d, want %d", total, 20+8+100)
	}
	if ipChecksum(p[:20]) != 0 {
		t.Fatal("IPv4 header checksum does not validate")
	}
	if d.Sent() < uint64(n) {
		t.Fatalf("Sent()=%d < n=%d", d.Sent(), n)
	}
}

// Read blocks until Start (wireguard must not spin on an un-started device).
func TestReadBlocksUntilStart(t *testing.T) {
	d := New(Config{})
	defer d.Close()
	done := make(chan int, 1)
	go func() {
		bufs := [][]byte{make([]byte, 1500)}
		n, _ := d.Read(bufs, make([]int, 1), 0)
		done <- n
	}()
	select {
	case <-done:
		t.Fatal("Read returned before Start")
	case <-time.After(100 * time.Millisecond):
	}
	d.Start(netip.MustParseAddrPort("100.64.0.1:40000"), netip.MustParseAddrPort("10.0.0.1:9001"), 64, 0, 0)
	select {
	case n := <-done:
		if n == 0 {
			t.Fatal("Read returned 0 after Start")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not unblock after Start")
	}
}

// The count cap stops emission at the requested number of packets.
func TestInjectCountCap(t *testing.T) {
	d := New(Config{})
	defer d.Close()
	d.Start(netip.MustParseAddrPort("100.64.0.1:40000"), netip.MustParseAddrPort("10.0.0.1:9001"), 64, 0, 5)
	got := 0
	for got < 5 {
		bufs := make([][]byte, 4)
		for i := range bufs {
			bufs[i] = make([]byte, 1500)
		}
		n, _ := d.Read(bufs, make([]int, 4), 0)
		if n == 0 {
			break
		}
		got += n
	}
	if got != 5 {
		t.Fatalf("emitted %d packets, want 5", got)
	}
	if d.Sent() != 5 {
		t.Fatalf("Sent()=%d, want 5", d.Sent())
	}
}

// Write (the return path) counts and drops without error.
func TestWriteCounts(t *testing.T) {
	d := New(Config{})
	defer d.Close()
	bufs := [][]byte{make([]byte, 100), make([]byte, 100)}
	n, err := d.Write(bufs, 0)
	if err != nil || n != 2 {
		t.Fatalf("Write n=%d err=%v", n, err)
	}
	if d.Recv() != 2 {
		t.Fatalf("Recv()=%d, want 2", d.Recv())
	}
}
