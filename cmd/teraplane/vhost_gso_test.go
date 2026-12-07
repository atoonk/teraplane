package main

// In-process (no QEMU) end-to-end for GSO passthrough phase 3a:
// vhost-user VM -> L2 bridge -> vhost-user VM. With passthrough enabled and both
// peers GSO-capable, a guest TCP super-frame must traverse the bridge and be
// delivered to the peer INTACT (one large frame), not segmented into MTU packets.
// See docs/DESIGN-GSO-PASSTHROUGH.md.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/vhostuser"
)

// tcp4Super builds an Ethernet/IPv4/TCP super-frame with payloadLen payload bytes
// and returns it plus the GSO metadata a guest attaches (hdrLen, csumStart).
func tcp4Super(dstMAC, srcMAC [6]byte, payloadLen int) (frame []byte, hdrLen, csumStart int) {
	const eth, ip, tcp = 14, 20, 20
	f := make([]byte, eth+ip+tcp+payloadLen)
	copy(f[0:6], dstMAC[:])
	copy(f[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ipb := f[eth:]
	ipb[0] = 0x45
	binary.BigEndian.PutUint16(ipb[2:4], uint16(ip+tcp+payloadLen))
	ipb[8], ipb[9] = 64, 6 // TTL, proto TCP
	copy(ipb[12:16], []byte{10, 0, 1, 5})
	copy(ipb[16:20], []byte{10, 0, 1, 6})
	tcpb := f[eth+ip:]
	binary.BigEndian.PutUint16(tcpb[0:2], 1234)
	binary.BigEndian.PutUint16(tcpb[2:4], 80)
	binary.BigEndian.PutUint32(tcpb[4:8], 0x1000)
	tcpb[12] = 5 << 4 // data offset 20
	tcpb[13] = 0x10   // ACK
	for i := 0; i < payloadLen; i++ {
		f[eth+ip+tcp+i] = byte(i*13 + 1)
	}
	return f, eth + ip + tcp, eth + ip
}

// dialVhostBuf connects a frontend with a chosen RX/TX buffer size. A buffer
// large enough to hold a whole super-frame makes the backend's multi-buffer TX
// use one buffer (num_buffers=1), which the harness receives without merging.
func dialVhostBuf(t *testing.T, sock string, bufSize int) *vhostuser.Frontend {
	t.Helper()
	f, err := vhostuser.Connect(sock, vhostuser.FrontendConfig{BufSize: bufSize})
	if err != nil {
		t.Fatalf("connect vhost %s: %v", sock, err)
	}
	t.Cleanup(f.Close)
	return f
}

func TestVhostGSOPassthroughBridged(t *testing.T) {
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(true)) // enable, restore after

	dir := t.TempDir()
	s0 := filepath.Join(dir, "vm0.sock")
	s1 := filepath.Join(dir, "vm1.sock")
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket %s; } bridge-domain lan; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket %s; } bridge-domain lan; }
}
routing { table main { } }
`, s0, s1)
	eng := bootMemifd(t, dir, conf)
	f0 := dialVhostBuf(t, s0, 1<<16) // 64 KiB RX buffers hold a whole super-frame
	f1 := dialVhostBuf(t, s1, 1<<16)
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")

	vm0MAC := [6]byte{2, 0, 0, 0, 0, 0xa0}
	vm1MAC := [6]byte{2, 0, 0, 0, 0, 0xa1}
	const payload = 8000 // >> MTU: only survives intact via passthrough
	super, hdrLen, csumStart := tcp4Super(vm1MAC, vm0MAC, payload)

	if err := f0.InjectQGSO(0, super, 1 /*GSO_TCPV4*/, 1448, hdrLen, csumStart); err != nil {
		t.Fatalf("inject GSO super-frame: %v", err)
	}
	got := f1.Recv(time.Now().Add(2 * time.Second))
	if len(got) != 1 {
		t.Fatalf("vm1 received %d frames, want 1 (passthrough should not segment)", len(got))
	}
	if !bytes.Equal(got[0], super) {
		t.Fatalf("delivered super-frame differs: got %d bytes, want %d", len(got[0]), len(super))
	}
}

// TestVhostGSOFallbackSegmentsWhenDisabled: with passthrough OFF (default), the
// same super-frame is segmented at ingress, so the peer receives many MTU-sized
// frames whose payloads reassemble to the original — the existing behavior.
func TestVhostGSOFallbackSegmentsWhenDisabled(t *testing.T) {
	// gate defaults off; assert it and don't change it.
	if vhostuser.GSOPassthroughEnabled() {
		vhostuser.SetGSOPassthrough(false)
		defer vhostuser.SetGSOPassthrough(true)
	}
	dir := t.TempDir()
	s0 := filepath.Join(dir, "vm0.sock")
	s1 := filepath.Join(dir, "vm1.sock")
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket %s; } bridge-domain lan; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket %s; } bridge-domain lan; }
}
routing { table main { } }
`, s0, s1)
	eng := bootMemifd(t, dir, conf)
	f0 := dialVhostBuf(t, s0, 8192) // inject buffer must hold the whole super-frame
	f1 := dialVhost(t, s1)          // RX side gets MTU-sized segments
	waitVhost(t, eng, "vm0")
	waitVhost(t, eng, "vm1")

	vm0MAC := [6]byte{2, 0, 0, 0, 0, 0xa0}
	vm1MAC := [6]byte{2, 0, 0, 0, 0, 0xa1}
	const payload, mss = 4000, 1000
	super, hdrLen, csumStart := tcp4Super(vm1MAC, vm0MAC, payload)
	if err := f0.InjectQGSO(0, super, 1, mss, hdrLen, csumStart); err != nil {
		t.Fatalf("inject: %v", err)
	}
	// collect segments (ceil(4000/1000) = 4).
	var segs [][]byte
	deadline := time.Now().Add(2 * time.Second)
	for len(segs) < 4 && time.Now().Before(deadline) {
		segs = append(segs, f1.Recv(time.Now().Add(200*time.Millisecond))...)
	}
	if len(segs) != 4 {
		t.Fatalf("segmentation delivered %d frames, want 4", len(segs))
	}
	var reassembled []byte
	for _, s := range segs {
		reassembled = append(reassembled, s[hdrLen:]...) // strip eth+ip+tcp
	}
	if !bytes.Equal(reassembled, super[hdrLen:]) {
		t.Fatal("segmented payload does not reassemble to the original")
	}
}
