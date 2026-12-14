package lacp

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"
	"time"
)

// readPcap returns the frames of a classic little-endian Ethernet pcap.
func readPcap(t testing.TB, path string) [][]byte {
	t.Helper()
	d, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(d) < 24 || binary.LittleEndian.Uint32(d) != 0xa1b2c3d4 || binary.LittleEndian.Uint32(d[20:]) != 1 {
		t.Fatalf("%s: not a little-endian Ethernet pcap", path)
	}
	var frames [][]byte
	for o := 24; o+16 <= len(d); {
		n := int(binary.LittleEndian.Uint32(d[o+8:]))
		o += 16
		if o+n > len(d) {
			t.Fatalf("%s: truncated record", path)
		}
		frames = append(frames, d[o:o+n])
		o += n
	}
	return frames
}

// testdata/kernel-bond.pcap is the start of a negotiation between two Linux
// 802.3ad bonds (kernel 6.8, lacp_rate fast), captured on one member link. It
// is the reference for the wire format: what Linux sends must parse, and what
// we build from the parsed values must be the same bytes.
func TestKernelFramesRoundTrip(t *testing.T) {
	frames := readPcap(t, "testdata/kernel-bond.pcap")
	if len(frames) != 6 {
		t.Fatalf("%d frames in the capture, want 6", len(frames))
	}
	for i, f := range frames {
		if len(f) != FrameLen {
			t.Fatalf("frame %d: %d bytes, want %d", i, len(f), FrameLen)
		}
		pdu, err := Parse(f)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		var src [6]byte
		copy(src[:], f[6:12])
		if got := pdu.AppendFrame(nil, src); !bytes.Equal(got, f) {
			t.Errorf("frame %d re-encoded differs:\n got %x\nwant %x", i, got, f)
		}
	}
	// The values tcpdump printed for the first frame.
	p, _ := Parse(frames[0])
	want := Info{SystemPriority: 65535, System: [6]byte{0xc2, 0x6a, 0x36, 0x42, 0x2c, 0x6f},
		Key: 15, PortPriority: 255, Port: 1, State: Activity | Timeout | Aggregation | Defaulted}
	if p.Actor != want {
		t.Errorf("first frame actor = %+v, want %+v", p.Actor, want)
	}
	if p.Actor.State.String() != "AFG---d-" {
		t.Errorf("state string %q", p.Actor.State.String())
	}
}

// The kernel's second frame answers the first: its partner TLV repeats the
// first frame's actor. Given the same first frame, our answer must carry the
// same partner TLV, byte for byte.
func TestAnswerEchoesPartnerLikeTheKernel(t *testing.T) {
	frames := readPcap(t, "testdata/kernel-bond.pcap")
	a := New(Config{System: [6]byte{2, 0, 0, 0, 0, 1}, SystemPriority: 32768, Key: 7, Fast: true})
	a.AddPort(Port{ID: 4, Number: 5, Priority: 32768, MAC: [6]byte{2, 0, 0, 0, 0, 9}})
	now := time.Unix(1000, 0)
	a.SetLink(4, true, now)
	a.Drain()
	a.Receive(4, frames[0], now.Add(10*time.Millisecond))
	out := a.Drain()
	if len(out) != 1 {
		t.Fatalf("%d frames sent in answer, want 1", len(out))
	}
	const partnerTLV = 14 + 2 + infoLen
	got := out[0].Data[partnerTLV : partnerTLV+infoLen]
	want := frames[1][partnerTLV : partnerTLV+infoLen]
	if !bytes.Equal(got, want) {
		t.Errorf("partner TLV in our answer:\n got %x\nwant %x (the kernel's)", got, want)
	}
}

func TestParseRejects(t *testing.T) {
	good := PDU{Actor: Info{Port: 1}}.AppendFrame(nil, [6]byte{2})
	mut := func(f func(b []byte)) []byte {
		b := append([]byte(nil), good...)
		f(b)
		return b
	}
	cases := []struct {
		name  string
		frame []byte
	}{
		{"empty", nil},
		{"header only", good[:14]},
		{"other ethertype", mut(func(b []byte) { b[12], b[13] = 0x08, 0x00 })},
		{"marker subtype", mut(func(b []byte) { b[14] = SubtypeMarker })},
		{"version 0", mut(func(b []byte) { b[15] = 0 })},
		{"actor TLV type", mut(func(b []byte) { b[16] = 9 })},
		{"actor TLV length", mut(func(b []byte) { b[17] = 19 })},
		{"partner TLV type", mut(func(b []byte) { b[16+infoLen] = 1 })},
		{"cut inside the partner TLV", good[:14+2+infoLen+10]},
	}
	for _, c := range cases {
		if _, err := Parse(c.frame); err == nil {
			t.Errorf("%s: parsed", c.name)
		}
	}
	// A later version, and a frame that ends after the partner TLV, are read.
	if _, err := Parse(mut(func(b []byte) { b[15] = 2 })); err != nil {
		t.Errorf("version 2: %v", err)
	}
	if _, err := Parse(good[:14+2+2*infoLen]); err != nil {
		t.Errorf("no collector TLV: %v", err)
	}
}

func TestMarkerResponse(t *testing.T) {
	req := make([]byte, FrameLen)
	copy(req, SlowProtocolsMAC[:])
	copy(req[6:], []byte{0xaa, 0xbb, 0xcc, 0, 0, 1})
	binary.BigEndian.PutUint16(req[12:], EtherType)
	b := req[14:]
	b[0], b[1], b[2], b[3] = SubtypeMarker, 1, markerInfo, markerInfoLen
	binary.BigEndian.PutUint16(b[4:], 7)             // requester port
	copy(b[6:12], []byte{0xaa, 0xbb, 0xcc, 0, 0, 1}) // requester system
	binary.BigEndian.PutUint32(b[12:], 0xdeadbeef)   // transaction ID
	src := [6]byte{2, 0, 0, 0, 0, 5}
	resp, ok := MarkerResponse(req, src)
	if !ok {
		t.Fatal("a marker request was not answered")
	}
	want := append([]byte(nil), req...)
	copy(want[6:12], src[:])
	want[16] = markerResp
	if !bytes.Equal(resp, want) {
		t.Errorf("response:\n got %x\nwant %x", resp, want)
	}
	// A response is not answered, or two ends would answer each other forever.
	if _, ok := MarkerResponse(resp, src); ok {
		t.Error("a marker response was answered")
	}
	if _, ok := MarkerResponse(req[:20], src); ok {
		t.Error("a truncated marker request was answered")
	}
	lacpdu := PDU{}.AppendFrame(nil, src)
	if _, ok := MarkerResponse(lacpdu, src); ok {
		t.Error("an LACPDU was answered as a marker")
	}
}

func FuzzParse(f *testing.F) {
	for _, fr := range readPcap(f, "testdata/kernel-bond.pcap") {
		f.Add(fr)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, frame []byte) {
		pdu, err := Parse(frame)
		if err == nil {
			// What parsed must survive a round trip through our encoder.
			again, err2 := Parse(pdu.AppendFrame(nil, [6]byte{2}))
			if err2 != nil || again != pdu {
				t.Fatalf("round trip: %v, %+v != %+v", err2, again, pdu)
			}
		}
		MarkerResponse(frame, [6]byte{2})
	})
}

// Anything at all arriving on a member must leave the aggregator standing.
func FuzzReceive(f *testing.F) {
	for _, fr := range readPcap(f, "testdata/kernel-bond.pcap") {
		f.Add(fr, fr)
	}
	f.Fuzz(func(t *testing.T, one, two []byte) {
		a := New(Config{System: [6]byte{2, 0, 0, 0, 0, 1}, Key: 1, Fast: true})
		a.AddPort(Port{ID: 0, Number: 1})
		a.AddPort(Port{ID: 1, Number: 2})
		now := time.Unix(0, 0)
		a.SetLink(0, true, now)
		a.SetLink(1, true, now)
		for i := 0; i < 40; i++ {
			now = now.Add(100 * time.Millisecond)
			a.Receive(uint16(i&1), one, now)
			a.Receive(uint16(^i&1), two, now)
			a.Advance(now)
			for _, fr := range a.Drain() {
				if len(fr.Data) != FrameLen {
					t.Fatalf("sent a %d-byte frame", len(fr.Data))
				}
			}
		}
		a.Status()
	})
}
