package vhostuser

import (
	"bytes"
	"encoding/binary"
	"github.com/atoonk/teraplane/internal/dataplane"
	"testing"
)

// TCP flag bits, used only to build the super-frames these tests inject.
const (
	tcpFlagFIN = 0x01
	tcpFlagPSH = 0x08
	tcpFlagACK = 0x10
)

// connectGSO connects a frontend with a buffer large enough to hold a TCP
// super-frame in one descriptor (a real guest would chain descriptors).
func connectGSO(t *testing.T, s *Server) *Frontend {
	t.Helper()
	fe, err := Connect(s.Socket(), FrontendConfig{BufSize: 8192})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(fe.Close)
	return fe
}

// buildTCP4 builds an Ethernet/IPv4/TCP super-frame with a payload of payloadLen
// bytes, TCP sequence seq0 and TCP flags. The IP/TCP checksums are left bogus —
// the device recomputes them per segment. Returns the frame and the GSO metadata
// a guest would attach (mss, hdrLen, csumStart).
func buildTCP4(payloadLen int, seq0 uint32, flags byte) (frame []byte, hdrLen, csumStart int) {
	const eth, ip, tcp = 14, 20, 20
	f := make([]byte, eth+ip+tcp+payloadLen)
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 0x11})
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ipb := f[eth:]
	ipb[0] = 0x45
	binary.BigEndian.PutUint16(ipb[2:4], uint16(ip+tcp+payloadLen)) // super-frame total (ignored by device)
	binary.BigEndian.PutUint16(ipb[4:6], 0x1234)                    // base id
	ipb[8] = 64
	ipb[9] = 6 // TCP
	copy(ipb[12:16], []byte{10, 0, 1, 5})
	copy(ipb[16:20], []byte{10, 0, 2, 7})
	tcpb := f[eth+ip:]
	binary.BigEndian.PutUint16(tcpb[0:2], 1234)
	binary.BigEndian.PutUint16(tcpb[2:4], 80)
	binary.BigEndian.PutUint32(tcpb[4:8], seq0)
	tcpb[12] = 5 << 4 // data offset 20 bytes
	tcpb[13] = flags
	binary.BigEndian.PutUint16(tcpb[14:16], 0xffff) // window
	for i := 0; i < payloadLen; i++ {
		f[eth+ip+tcp+i] = byte(i * 7)
	}
	return f, eth + ip + tcp, eth + ip
}

// ipValid reports whether an IPv4 header's checksum verifies.
func ipValid(ipHdr []byte) bool { return csumValid(ipHdr) }

// tcp4Valid reports whether a segment's TCP checksum verifies (pseudo-header +
// TCP header + payload).
func tcp4Valid(seg []byte) bool {
	tcpLen := len(seg) - 34
	pseudo := dataplane.ChecksumSum(seg[26:34]) + 6 + uint32(tcpLen) // src+dst, proto, length
	return norm(foldSum4(pseudo+dataplane.ChecksumSum(seg[34:]))) == 0xffff
}

func TestGSOSegmentationV4(t *testing.T) {
	s := serve(t)
	f := connectGSO(t, s)
	d := waitReady(t, s)

	const payloadLen, mss = 3500, 1000
	seq0 := uint32(0x10000000)
	frame, hdrLen, csumStart := buildTCP4(payloadLen, seq0, tcpFlagPSH|tcpFlagFIN)
	origPayload := append([]byte(nil), frame[hdrLen:]...)

	if err := f.InjectQGSO(0, frame, virtioNetHdrGSOTCPV4, mss, hdrLen, csumStart); err != nil {
		t.Fatalf("inject: %v", err)
	}
	wantSegs := (payloadLen + mss - 1) / mss // 4
	got := waitFrames(t, func() [][]byte { return drainRx(d, 16) }, wantSegs)
	if len(got) != wantSegs {
		t.Fatalf("got %d segments, want %d", len(got), wantSegs)
	}

	var reassembled []byte
	for i, seg := range got {
		if len(seg) < 34 {
			t.Fatalf("seg %d too short: %d", i, len(seg))
		}
		// L2/L3 headers preserved; IP length/id/checksum rewritten.
		if !bytes.Equal(seg[0:12], frame[0:12]) {
			t.Fatalf("seg %d: MACs changed", i)
		}
		payLen := len(seg) - hdrLen
		if tl := binary.BigEndian.Uint16(seg[16:18]); int(tl) != 20+20+payLen {
			t.Fatalf("seg %d: IP total_len=%d, want %d", i, tl, 20+20+payLen)
		}
		if id := binary.BigEndian.Uint16(seg[18:20]); id != 0x1234+uint16(i) {
			t.Fatalf("seg %d: IP id=%#x, want %#x", i, id, 0x1234+uint16(i))
		}
		if !ipValid(seg[14:34]) {
			t.Fatalf("seg %d: IP checksum invalid", i)
		}
		if !tcp4Valid(seg) {
			t.Fatalf("seg %d: TCP checksum invalid", i)
		}
		if seq := binary.BigEndian.Uint32(seg[38:42]); seq != seq0+uint32(len(reassembled)) {
			t.Fatalf("seg %d: seq=%#x, want %#x", i, seq, seq0+uint32(len(reassembled)))
		}
		last := i == len(got)-1
		hasFinPsh := seg[47]&(tcpFlagFIN|tcpFlagPSH) != 0
		if last && !hasFinPsh {
			t.Fatalf("last seg missing FIN/PSH")
		}
		if !last && hasFinPsh {
			t.Fatalf("seg %d (non-last) has FIN/PSH", i)
		}
		reassembled = append(reassembled, seg[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, origPayload) {
		t.Fatalf("reassembled payload (%d) != original (%d)", len(reassembled), len(origPayload))
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}

// buildTCP6 builds an Ethernet/IPv6/TCP super-frame.
func buildTCP6(payloadLen int, seq0 uint32, flags byte) (frame []byte, hdrLen, csumStart int) {
	const eth, ip6, tcp = 14, 40, 20
	f := make([]byte, eth+ip6+tcp+payloadLen)
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 0x11})
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x86dd)
	ipb := f[eth:]
	ipb[0] = 0x60 // version 6
	binary.BigEndian.PutUint16(ipb[4:6], uint16(tcp+payloadLen))
	ipb[6] = 6 // next header TCP
	ipb[7] = 64
	ipb[8], ipb[23] = 0xfd, 0x01  // src ::/loose fd..
	ipb[24], ipb[39] = 0xfd, 0x02 // dst
	tcpb := f[eth+ip6:]
	binary.BigEndian.PutUint16(tcpb[0:2], 1234)
	binary.BigEndian.PutUint16(tcpb[2:4], 80)
	binary.BigEndian.PutUint32(tcpb[4:8], seq0)
	tcpb[12] = 5 << 4
	tcpb[13] = flags
	binary.BigEndian.PutUint16(tcpb[14:16], 0xffff)
	for i := 0; i < payloadLen; i++ {
		f[eth+ip6+tcp+i] = byte(i*7 + 1)
	}
	return f, eth + ip6 + tcp, eth + ip6
}

func tcp6Valid(seg []byte) bool {
	tcpLen := len(seg) - 54
	pseudo := dataplane.ChecksumSum(seg[22:54]) + 6 + uint32(tcpLen) // src(16)+dst(16), proto, length
	return norm(foldSum4(pseudo+dataplane.ChecksumSum(seg[54:]))) == 0xffff
}

func TestGSOSegmentationV6(t *testing.T) {
	s := serve(t)
	f := connectGSO(t, s)
	d := waitReady(t, s)

	const payloadLen, mss = 3000, 1200
	seq0 := uint32(0x20000000)
	frame, hdrLen, csumStart := buildTCP6(payloadLen, seq0, tcpFlagPSH)
	origPayload := append([]byte(nil), frame[hdrLen:]...)

	if err := f.InjectQGSO(0, frame, virtioNetHdrGSOTCPV6, mss, hdrLen, csumStart); err != nil {
		t.Fatalf("inject: %v", err)
	}
	wantSegs := (payloadLen + mss - 1) / mss // 3
	got := waitFrames(t, func() [][]byte { return drainRx(d, 16) }, wantSegs)
	if len(got) != wantSegs {
		t.Fatalf("got %d segments, want %d", len(got), wantSegs)
	}
	var reassembled []byte
	for i, seg := range got {
		payLen := len(seg) - hdrLen
		if pl := binary.BigEndian.Uint16(seg[18:20]); int(pl) != 20+payLen {
			t.Fatalf("seg %d: IPv6 payload_len=%d, want %d", i, pl, 20+payLen)
		}
		if !tcp6Valid(seg) {
			t.Fatalf("seg %d: TCP checksum invalid", i)
		}
		if seq := binary.BigEndian.Uint32(seg[58:62]); seq != seq0+uint32(len(reassembled)) {
			t.Fatalf("seg %d: seq=%#x, want %#x", i, seq, seq0+uint32(len(reassembled)))
		}
		reassembled = append(reassembled, seg[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, origPayload) {
		t.Fatal("v6 reassembled payload mismatch")
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}

// TestGSOHostileDroppedWithoutStall covers abusive/malformed GSO frames: each is
// dropped, none crashes, and a following valid frame still flows.
func TestGSOHostileDroppedWithoutStall(t *testing.T) {
	frame, hdrLen, csumStart := buildTCP4(4000, 1, tcpFlagACK)
	// Each subtest uses its own server/connection so a dropped frame's ring state
	// is isolated.
	inject := []struct {
		name  string
		mss   int
		hdrLn int
		cs    int
	}{
		{"tiny-mss", 1, hdrLen, csumStart}, // 4000 segments -> exceeds gsoMaxSegs
		{"hdrlen-past-frame", 1000, 60000, csumStart},
		{"csumstart-past-hdrlen", 1000, hdrLen, hdrLen + 4},
		{"hdrlen-too-small", 1000, 40, csumStart},
	}
	for _, c := range inject {
		t.Run(c.name, func(t *testing.T) {
			s := serve(t)
			fe := connectGSO(t, s)
			d := waitReady(t, s)
			if err := fe.InjectQGSO(0, frame, virtioNetHdrGSOTCPV4, c.mss, c.hdrLn, c.cs); err != nil {
				t.Fatalf("inject: %v", err)
			}
			if got := waitFramesUpTo(func() [][]byte { return drainRx(d, 64) }, 200e6); len(got) != 0 {
				t.Fatalf("hostile GSO frame produced %d frames, want 0", len(got))
			}
			// a subsequent valid plain frame must still forward.
			if err := fe.Inject(ethFrame(0x42, 200)); err != nil {
				t.Fatalf("inject plain: %v", err)
			}
			if got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1); len(got) < 1 {
				t.Fatal("ring stalled after a hostile GSO frame")
			}
			if s.Panics() != 0 {
				t.Fatalf("panics=%d", s.Panics())
			}
		})
	}
}

// TestPlanTSORejectsNonTCP: vhost negotiates HOST_TSO4/TSO6 and nothing else,
// so its ingress planner must refuse any other gso_type — including the UDP
// segmentation the shared dataplane planner understands for the afpacket
// driver. A guest that never negotiated USO must not reach that path.
func TestPlanTSORejectsNonTCP(t *testing.T) {
	frame, hdrLen, csumStart := buildTCP4(2000, 1, tcpFlagACK)
	for _, gsoType := range []uint8{
		0x3, // legacy UFO
		0x5, // VIRTIO_NET_HDR_GSO_UDP_L4 (USO): understood by the shared planner
		0x7, // unassigned
	} {
		h := rxHdr{eth: frame, gsoType: gsoType, mss: 1000, hdrLen: hdrLen, csumStart: csumStart}
		if _, ok := planTSO(h); ok {
			t.Fatalf("gso_type %#x accepted; vhost negotiates TCP only", gsoType)
		}
	}
	// the negotiated types still work
	for _, gsoType := range []uint8{virtioNetHdrGSOTCPV4} {
		h := rxHdr{eth: frame, gsoType: gsoType, mss: 1000, hdrLen: hdrLen, csumStart: csumStart}
		if _, ok := planTSO(h); !ok {
			t.Fatalf("gso_type %#x rejected; TCPv4 is negotiated", gsoType)
		}
	}
}
