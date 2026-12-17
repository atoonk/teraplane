package bfd

import (
	"testing"
	"time"
)

func TestPacketRoundTrip(t *testing.T) {
	in := Packet{Diag: DiagTimeExpired, State: StateUp, Poll: true, Final: true, DetectMult: 3,
		MyDisc: 7, YourDisc: 9, DesiredMinTx: 300 * time.Millisecond, RequiredMinRx: 300 * time.Millisecond}
	b := in.Marshal()
	if len(b) != 24 || b[0] != 1<<5|1 || b[1] != 3<<6|0x20|0x10 || b[3] != 24 {
		t.Fatalf("bad bytes % x", b)
	}
	if b[12] != 0 || b[13] != 0x04 || b[14] != 0x93 || b[15] != 0xe0 { // 300000 = 0x0493E0
		t.Fatalf("bad desired tx % x", b[12:16])
	}
	out, err := ParsePacket(b)
	if err != nil || out != in {
		t.Fatalf("got %+v, %v", out, err)
	}
}

func TestParsePacketRejects(t *testing.T) {
	good := Packet{State: StateDown, DetectMult: 3, MyDisc: 1, DesiredMinTx: time.Second, RequiredMinRx: time.Second}.Marshal()
	mut := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), good...)) }
	cases := map[string][]byte{
		"version 2":  mut(func(b []byte) []byte { b[0] = 2 << 5; return b }),
		"len 23":     mut(func(b []byte) []byte { b[3] = 23; return b }),
		"len 30/24":  mut(func(b []byte) []byte { b[3] = 30; return b }),
		"short buf":  good[:23],
		"auth bit":   mut(func(b []byte) []byte { b[1] |= 0x04; return b }),
		"multipoint": mut(func(b []byte) []byte { b[1] |= 0x01; return b }),
		"mult 0":     mut(func(b []byte) []byte { b[2] = 0; return b }),
		"mydisc 0":   mut(func(b []byte) []byte { b[4], b[5], b[6], b[7] = 0, 0, 0, 0; return b }),
	}
	for name, b := range cases {
		if _, err := ParsePacket(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FRR bfdd's first packet: v1, Down, mult 3, my disc 0xdeadbeef, your 0,
// desired tx 1 s (it sends 1 s while Down), required rx 300 ms, echo rx 50 ms.
func TestParseFRRPacket(t *testing.T) {
	b := []byte{
		0x20, 0x40, 3, 24,
		0xde, 0xad, 0xbe, 0xef,
		0, 0, 0, 0,
		0x00, 0x0f, 0x42, 0x40, // 1000000
		0x00, 0x04, 0x93, 0xe0, // 300000
		0x00, 0x00, 0xc3, 0x50, // 50000
	}
	p, err := ParsePacket(b)
	if err != nil {
		t.Fatal(err)
	}
	want := Packet{State: StateDown, DetectMult: 3, MyDisc: 0xdeadbeef, DesiredMinTx: time.Second, RequiredMinRx: 300 * time.Millisecond}
	if p != want {
		t.Fatalf("got %+v", p)
	}
}

func TestStrings(t *testing.T) {
	if StateAdminDown.String() != "admin-down" || StateUp.String() != "up" || StateInit.String() != "init" || StateDown.String() != "down" {
		t.Fatal("state strings")
	}
	if DiagNone.String() == "" || DiagAdminDown.String() == "" {
		t.Fatal("diag strings")
	}
}
