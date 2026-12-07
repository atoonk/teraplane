package trafficgen

import (
	"context"
	"encoding/binary"
	"testing"
)

func genTLSFrames(t *testing.T, n int, cfg GenConfig) [][]byte {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cap := &captureTx{limit: n, cancel: cancel}
	g := NewGenerator(cfg, cap)
	if err := g.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if len(cap.frames) < n {
		t.Fatalf("generator produced only %d frames", len(cap.frames))
	}
	return cap.frames
}

// TLS payload mode must keep the wire format self-validating: every packet of
// a clean run — SYN, ClientHello, appdata, FIN — still parses at the sink with
// zero loss/dup/reorder/corrupt, and the departure timestamps still ride along.
func TestTLSPayloadGenToSinkNoLoss(t *testing.T) {
	frames := genTLSFrames(t, 2000, GenConfig{
		PacketSize: 64, // deliberately too small: TLS mode must bump it
		Flows:      16, Batch: 32, DstIP: 2, SrcIP: 1, DstPort: 443,
		Proto: protoTCP, PayloadTLS: "bench.test", Stamp: true,
	})
	s := NewSink(nil)
	for _, f := range frames {
		s.handle(f, 0)
	}
	if s.Received() != uint64(len(frames)) {
		t.Fatalf("received %d of %d", s.Received(), len(frames))
	}
	if bad := s.Loss() + s.Dup() + s.Reorder() + s.Corrupt(); bad != 0 {
		t.Fatalf("clean TLS-mode stream flagged: loss=%d dup=%d reorder=%d corrupt=%d",
			s.Loss(), s.Dup(), s.Reorder(), s.Corrupt())
	}
	if s.Latency().Count == 0 {
		t.Fatal("no latency samples — ts stamping lost in TLS mode")
	}
}

// The payload really is TLS: the cadence's first data packet is a well-formed
// ClientHello record whose SNI names the flow, and later data packets are
// application-data records that span the payload exactly.
func TestTLSPayloadShape(t *testing.T) {
	frames := genTLSFrames(t, 512, GenConfig{
		Flows: 4, Batch: 16, DstIP: 2, SrcIP: 1, DstPort: 443,
		Proto: protoTCP, PayloadTLS: "bench.test",
	})
	sawCH, sawApp, sawCtrl := 0, 0, 0
	po := ethLen + ipLen + tcpLen
	for _, f := range frames {
		if len(f) == po { // payload-less control frame
			sawCtrl++
			if !isTCPCtrl(f) {
				t.Fatal("truncated frame not recognized as TCP control")
			}
			if fl := f[ethLen+ipLen+13]; fl&0x02 == 0 && fl&0x01 == 0 {
				t.Fatalf("control frame without SYN or FIN: flags %02x", fl)
			}
			continue
		}
		pay := f[po:]
		mag, flow, _, _, _, ok := parsePacket(f)
		if !ok || mag != benchMag {
			t.Fatalf("unparseable payload frame in TLS mode: % x", pay[:6])
		}
		if got := int(binary.BigEndian.Uint16(pay[3:5])); got != len(pay)-5 {
			t.Fatalf("record length %d does not span payload %d", got, len(pay)-5)
		}
		switch pay[0] {
		case tlsRecHandshake:
			sawCH++
			if pay[1] != 3 {
				t.Fatalf("bad handshake record: % x", pay[:6])
			}
			want := []byte("flow-")
			idx := indexOf(pay, want)
			if idx < 0 {
				t.Fatal("no SNI hostname in ClientHello")
			}
			host := pay[idx : idx+len(want)+sniDigits]
			var v int
			for _, d := range host[len(want):] {
				v = v*10 + int(d-'0')
			}
			if uint16(v) != flow {
				t.Fatalf("SNI names flow %d, bench header says %d (%s)", v, flow, host)
			}
		case tlsRecAppData:
			sawApp++
		default:
			t.Fatalf("payload frame that is neither CH nor appdata: % x", pay[:6])
		}
	}
	if sawCH == 0 || sawApp == 0 || sawCtrl == 0 {
		t.Fatalf("cadence incomplete: ch=%d app=%d ctrl=%d", sawCH, sawApp, sawCtrl)
	}
	// 8-packet lifecycle: 2 control, 1 CH, 5 appdata per cycle
	if ratio := float64(sawApp) / float64(sawCH); ratio < 4 || ratio > 6 {
		t.Fatalf("appdata:CH ratio %f, want ~5", ratio)
	}
}

func TestTLSPayloadRequiresTCP4(t *testing.T) {
	for _, cfg := range []GenConfig{
		{PayloadTLS: "x.test", Proto: protoUDP, Flows: 1, Batch: 1, DstIP: 2, SrcIP: 1},
		{PayloadTLS: "x.test", Proto: protoTCP, Family: 6, Flows: 1, Batch: 1},
	} {
		g := NewGenerator(cfg, &captureTx{limit: 1, cancel: func() {}})
		if err := g.Run(context.Background()); err == nil {
			t.Fatalf("config %+v accepted", cfg)
		}
	}
}

func indexOf(hay, needle []byte) int {
	for i := 0; i+len(needle) <= len(hay); i++ {
		match := true
		for j := range needle {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
