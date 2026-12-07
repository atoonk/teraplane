package trafficgen

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// packet build → parse round-trips, and the stamped IPv4 checksum is valid.
func TestPacketRoundTrip(t *testing.T) {
	tmpl := buildTemplate(64, [6]byte{1, 2, 3, 4, 5, 6}, [6]byte{6, 5, 4, 3, 2, 1}, 0x0a000002, 63, 1111, 2222, 0)
	buf := make([]byte, 64)
	stampPacket(buf, tmpl, 7, 12345, 0x0a000001, 0x0a000002, 999)

	mag, flow, seq, ttl, ts, ok := parsePacket(buf)
	if !ok || mag != benchMag || flow != 7 || seq != 12345 || ttl != 63 || ts != 999 {
		t.Fatalf("round-trip: ok=%v mag=%#x flow=%d seq=%d ttl=%d ts=%d", ok, mag, flow, seq, ttl, ts)
	}
	// one's-complement sum over the header (checksum field included) must be 0
	if s := ipChecksum(buf[ethLen : ethLen+ipLen]); s != 0 {
		t.Fatalf("stamped IPv4 checksum invalid: %#x", s)
	}
	if _, _, _, _, _, ok := parsePacket([]byte("short")); ok {
		t.Fatal("parsePacket accepted a short frame")
	}
}

// The deadline pacer schedules cumulative work exactly at the target rate,
// verified against an injected clock (no real sleeping).
func TestPacerRate(t *testing.T) {
	p := newPacer(1000) // 1000 units/sec
	var now time.Time
	var slept time.Duration
	p.now = func() time.Time { return now }
	p.sleep = func(d time.Duration) {
		if d > 0 {
			now = now.Add(d)
			slept += d
		}
	}
	for i := 0; i < 10; i++ { // reserve 1000 units total, in chunks of 100
		p.reserve(100)
	}
	if slept != time.Second {
		t.Fatalf("1000 units at 1000/s should take exactly 1s, got %v", slept)
	}

	// rate <= 0 disables pacing entirely.
	np := newPacer(0)
	np.sleep = func(time.Duration) { t.Fatal("unlimited pacer must not sleep") }
	np.reserve(1e9)
}

// captureTx records every frame the generator emits, and cancels the run once
// it has enough — keeping everything on the single generator goroutine.
type captureTx struct {
	frames [][]byte
	limit  int
	cancel context.CancelFunc
}

func (c *captureTx) SendBatch(fr [][]byte) (int, error) {
	for _, f := range fr {
		cp := make([]byte, len(f))
		copy(cp, f)
		c.frames = append(c.frames, cp)
		if c.limit > 0 && len(c.frames) >= c.limit {
			c.cancel()
		}
	}
	return len(fr), nil
}
func (c *captureTx) Close() error { return nil }

// End-to-end: generator output fed through the sink shows no loss/dup/reorder,
// because each flow carries a contiguous sequence stream.
func TestGenToSinkNoLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cap := &captureTx{limit: 1000, cancel: cancel}
	g := NewGenerator(GenConfig{PacketSize: 64, Flows: 8, Batch: 16, DstIP: 2, SrcIP: 1}, cap)
	if err := g.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(cap.frames) < 1000 {
		t.Fatalf("generator produced only %d frames", len(cap.frames))
	}

	s := NewSink(nil)
	for _, f := range cap.frames {
		s.handle(f, 0)
	}
	if s.Received() != uint64(len(cap.frames)) {
		t.Fatalf("received %d, sent %d", s.Received(), len(cap.frames))
	}
	if bad := s.Loss() + s.Dup() + s.Reorder() + s.Corrupt(); bad != 0 {
		t.Fatalf("clean stream flagged: loss=%d dup=%d reorder=%d corrupt=%d",
			s.Loss(), s.Dup(), s.Reorder(), s.Corrupt())
	}
}

// The sink counts loss, duplication, reordering, and corruption correctly.
func TestSinkCounts(t *testing.T) {
	tmpl := buildTemplate(64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1, 2, 0)
	mk := func(flow uint16, seq uint32) []byte {
		b := make([]byte, 64)
		stampPacket(b, tmpl, flow, seq, 0x0a000001, 0x0a000002, 0)
		return b
	}
	s := NewSink(nil)
	s.handle(mk(0, 0), 0) // in order
	s.handle(mk(0, 1), 0) // in order
	s.handle(mk(0, 3), 0) // gap: seq 2 lost -> loss +1
	s.handle(mk(0, 3), 0) // repeat of the latest -> dup +1
	s.handle(mk(0, 2), 0) // older than latest -> reorder +1
	s.handle([]byte("tooshort"), 0)
	s.handle(mk(9, 0), 0) // a different flow, in order (independent stream)

	if s.Loss() != 1 || s.Dup() != 1 || s.Reorder() != 1 || s.Corrupt() != 1 {
		t.Fatalf("loss=%d dup=%d reorder=%d corrupt=%d (want 1,1,1,1)",
			s.Loss(), s.Dup(), s.Reorder(), s.Corrupt())
	}
	if s.Received() != 7 {
		t.Fatalf("received=%d, want 7", s.Received())
	}
}

// A hand-built .pcap round-trips through ReadPcap, and a one-pass replay emits
// exactly those frames, verbatim and in order.
func TestReadPcapAndReplay(t *testing.T) {
	f1 := buildTemplate(60, [6]byte{1, 1, 1, 1, 1, 1}, [6]byte{2, 2, 2, 2, 2, 2}, 0x0a000002, 64, 1, 2, 0)
	f2 := buildTemplate(74, [6]byte{3, 3, 3, 3, 3, 3}, [6]byte{4, 4, 4, 4, 4, 4}, 0x0a000003, 64, 3, 4, 0)

	var buf bytes.Buffer
	gh := make([]byte, 24)
	binary.LittleEndian.PutUint32(gh[0:4], 0xa1b2c3d4) // classic LE µs magic
	binary.LittleEndian.PutUint16(gh[4:6], 2)          // version major
	binary.LittleEndian.PutUint16(gh[6:8], 4)          // version minor
	binary.LittleEndian.PutUint32(gh[16:20], 65535)    // snaplen
	binary.LittleEndian.PutUint32(gh[20:24], 1)        // LINKTYPE_ETHERNET
	buf.Write(gh)
	writeRec := func(f []byte) {
		rh := make([]byte, 16)
		binary.LittleEndian.PutUint32(rh[8:12], uint32(len(f)))  // incl_len
		binary.LittleEndian.PutUint32(rh[12:16], uint32(len(f))) // orig_len
		buf.Write(rh)
		buf.Write(f)
	}
	writeRec(f1)
	writeRec(f2)

	path := filepath.Join(t.TempDir(), "test.pcap")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	frames, err := ReadPcap(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 || !bytes.Equal(frames[0], f1) || !bytes.Equal(frames[1], f2) {
		t.Fatalf("ReadPcap returned %d frames, bytes mismatch", len(frames))
	}

	capt := &captureTx{}
	g := NewGenerator(GenConfig{Frames: frames, Loop: false, Batch: 16}, capt)
	if err := g.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(capt.frames) != 2 || !bytes.Equal(capt.frames[0], f1) || !bytes.Equal(capt.frames[1], f2) {
		t.Fatalf("one-pass replay emitted %d frames, bytes mismatch", len(capt.frames))
	}

	if _, err := ReadPcap(path + ".nope"); err == nil {
		t.Fatal("ReadPcap accepted a missing file")
	}
}

// MultiGen runs one generator per backend in parallel and sums their output.
func TestMultiGen(t *testing.T) {
	f := buildTemplate(60, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1, 2, 0)
	frames := [][]byte{append([]byte(nil), f...)}
	txs := []TxBackend{&captureTx{}, &captureTx{}, &captureTx{}}
	mg := NewMultiGen(GenConfig{Frames: frames, Loop: false, Batch: 8}, txs)
	if err := mg.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	// one-pass replay of a single frame, once per worker → 3 total
	if mg.Sent() != 3 {
		t.Fatalf("MultiGen.Sent()=%d, want 3", mg.Sent())
	}
}

// MultiSink sums per-queue counters (each worker keeps its own per-flow state).
func TestMultiSinkAggregate(t *testing.T) {
	tmpl := buildTemplate(64, [6]byte{}, [6]byte{}, 0x0a000002, 64, 1, 2, 0)
	mk := func(flow uint16, seq uint32) []byte {
		b := make([]byte, 64)
		stampPacket(b, tmpl, flow, seq, 0x0a000001, 0x0a000002, 0)
		return b
	}
	ms := &MultiSink{sinks: []*Sink{NewSink(nil), NewSink(nil)}}
	ms.sinks[0].handle(mk(0, 0), 0)
	ms.sinks[0].handle(mk(0, 2), 0) // seq 1 lost -> loss +1 on queue 0
	ms.sinks[1].handle(mk(5, 0), 0)
	ms.sinks[1].handle(mk(5, 0), 0) // repeat -> dup +1 on queue 1

	if ms.Received() != 4 {
		t.Fatalf("Received=%d, want 4", ms.Received())
	}
	if ms.Loss() != 1 || ms.Dup() != 1 {
		t.Fatalf("aggregate loss=%d dup=%d, want 1,1", ms.Loss(), ms.Dup())
	}
}

// A VLAN-tagged template stamps and parses back correctly (the tag shifts all
// L3/L4 offsets by 4; parse must tolerate the tag in case the NIC didn't strip).
func TestVLANRoundTrip(t *testing.T) {
	dst := [6]byte{1, 2, 3, 4, 5, 6}
	src := [6]byte{6, 5, 4, 3, 2, 1}
	tmpl := buildTemplate(64, dst, src, 0x0a000002, 64, 1111, 2222, 2043)
	if binary.BigEndian.Uint16(tmpl[12:14]) != tpid8021Q {
		t.Fatalf("no 802.1Q TPID at offset 12")
	}
	if binary.BigEndian.Uint16(tmpl[14:16]) != 2043 {
		t.Fatalf("wrong VLAN id: %d", binary.BigEndian.Uint16(tmpl[14:16]))
	}
	if binary.BigEndian.Uint16(tmpl[16:18]) != etherv4 {
		t.Fatalf("inner ethertype not IPv4")
	}
	buf := make([]byte, len(tmpl))
	stampPacket(buf, tmpl, 7, 99, 0x0a000001, 0x0a000002, 0xdeadbeef)
	magic, flow, seq, ttl, ts, ok := parsePacket(buf)
	if !ok || magic != benchMag || flow != 7 || seq != 99 || ttl != 64 || ts != 0xdeadbeef {
		t.Fatalf("tagged parse mismatch: ok=%v magic=%x flow=%d seq=%d ttl=%d ts=%#x", ok, magic, flow, seq, ttl, ts)
	}
	// simulate a NIC that stripped the tag: the same fields must still parse.
	stripped := append(buf[:12:12], buf[16:]...)
	if _, _, _, _, _, ok := parsePacket(stripped); !ok {
		t.Fatalf("stripped (untagged) frame failed to parse")
	}
}

// IPv6 template stamps and parses back (hop limit, flow, seq), tagged and not.
func TestV6RoundTrip(t *testing.T) {
	var dst, src [16]byte
	copy(dst[:], []byte{0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4})
	copy(src[:], []byte{0x20, 0x01, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
	for _, vlan := range []uint16{0, 2043} {
		tmpl := buildTemplate6(64, [6]byte{1, 2, 3, 4, 5, 6}, [6]byte{6, 5, 4, 3, 2, 1}, dst, 63, 1111, 2222, vlan)
		l2 := 14
		if vlan != 0 {
			l2 = 18
		}
		if binary.BigEndian.Uint16(tmpl[l2-2:l2]) != etherv6 {
			t.Fatalf("vlan=%d: not IPv6 ethertype", vlan)
		}
		buf := make([]byte, len(tmpl))
		stampPacket6(buf, tmpl, 9, 42, src, 0xcafe)
		magic, flow, seq, ttl, ts, ok := parsePacket(buf)
		if !ok || magic != benchMag || flow != 9 || seq != 42 || ttl != 63 || ts != 0xcafe {
			t.Fatalf("vlan=%d: parse mismatch ok=%v magic=%x flow=%d seq=%d ttl=%d ts=%#x", vlan, ok, magic, flow, seq, ttl, ts)
		}
	}
}
