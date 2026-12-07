package main

// Rootless end-to-end for vhost-user MULTIQUEUE (phase 2): a single virtio-net
// interface with N queue pairs is driven by N teraplane workers (one per queue),
// mirroring the afxdp worker-per-queue model. Each queue pair is independent —
// a request injected on queue pair k is processed by worker k and its reply
// returns on queue pair k, proving per-queue RX/TX with no cross-queue bleed.
// See docs/DESIGN-VHOST-USER.md.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/vhostuser"
)

// arpRequest builds a broadcast ARP request "who has targetIP, tell senderIP".
func arpRequest(srcMAC [6]byte, senderIP, targetIP uint32) []byte {
	f := make([]byte, 42)
	copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(f[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(f[12:14], 0x0806)
	a := f[14:]
	binary.BigEndian.PutUint16(a[0:2], 1)      // ethernet
	binary.BigEndian.PutUint16(a[2:4], 0x0800) // IPv4
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:8], 1) // request
	copy(a[8:14], srcMAC[:])
	binary.BigEndian.PutUint32(a[14:18], senderIP)
	// target MAC left zero
	binary.BigEndian.PutUint32(a[24:28], targetIP)
	return f
}

// TestVhostMultiqueueDaemon drives a single vhost-user interface with 4 queue
// pairs. It injects an ARP request for the interface's own address on each queue
// pair and expects the ARP reply back on the SAME queue pair — the reply teraplane
// generates in place is transmitted out the ingress port, and with one worker
// per queue that means back onto the queue pair the request arrived on.
func TestVhostMultiqueueDaemon(t *testing.T) {
	const pairs = 4
	dir := t.TempDir()
	sock := filepath.Join(dir, "vm0.sock")
	conf := fmt.Sprintf(`interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket %s; } address 10.0.1.1/24; queues %d; }
}
routing { table main { } }
`, sock, pairs)
	bootMemifd(t, dir, conf)

	f, err := vhostuser.Connect(sock, vhostuser.FrontendConfig{QueuePairs: pairs})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(f.Close)

	guestMAC := [6]byte{0x02, 0, 0, 0, 0, 0x99}
	const senderIP = 0x0a000105 // 10.0.1.5
	const ourIP = 0x0a000101    // 10.0.1.1
	wantSenderMAC := []byte{0x02, 0xfe, 0, 0, 0, 0x10}

	for qp := 0; qp < pairs; qp++ {
		if err := f.InjectQ(qp, arpRequest(guestMAC, senderIP, ourIP)); err != nil {
			t.Fatalf("qp%d inject: %v", qp, err)
		}
	}
	for qp := 0; qp < pairs; qp++ {
		got := f.RecvQ(qp, time.Now().Add(2*time.Second))
		if len(got) != 1 {
			t.Fatalf("qp%d: got %d ARP replies, want 1", qp, len(got))
		}
		r := got[0]
		if len(r) < 42 {
			t.Fatalf("qp%d: short reply %d bytes", qp, len(r))
		}
		if !bytes.Equal(r[0:6], guestMAC[:]) {
			t.Fatalf("qp%d: reply dst MAC = %x, want guest %x", qp, r[0:6], guestMAC)
		}
		a := r[14:]
		if op := binary.BigEndian.Uint16(a[6:8]); op != 2 {
			t.Fatalf("qp%d: ARP op = %d, want reply(2)", qp, op)
		}
		if !bytes.Equal(a[8:14], wantSenderMAC) {
			t.Fatalf("qp%d: reply sender MAC = %x, want %x", qp, a[8:14], wantSenderMAC)
		}
		if ip := binary.BigEndian.Uint32(a[14:18]); ip != ourIP {
			t.Fatalf("qp%d: reply sender IP = %08x, want %08x", qp, ip, ourIP)
		}
	}
}
