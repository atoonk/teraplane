package vrrp

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/wire"
)

// stackedCases are the two protocols of a service tag: the pair, and the bytes
// its outer tag is written as.
var stackedCases = []struct {
	name  string
	pair  wire.VLAN
	outer []byte
}{
	{"802.1ad", wire.Stacked(100, 20), []byte{0x88, 0xa8}},
	{"802.1q", wire.Stacked(100, 20).WithOuter8021Q(), []byte{0x81, 0x00}},
}

// Behind two tags the frame carries both, 802.1ad then 802.1Q, the EtherType
// moves to byte 20 and the payload to 22, and it is still padded to 60.
func TestFrameStacked(t *testing.T) {
	for _, c := range stackedCases {
		t.Run(c.name, func(t *testing.T) {
			frameStacked(t, c.pair, append(append([]byte(nil), c.outer...), 0x00, 0x64, 0x81, 0x00, 0x00, 0x14))
		})
	}
}

func frameStacked(t *testing.T, pair wire.VLAN, tags []byte) {

	short := Frame([6]byte{1}, [6]byte{2}, pair, 0x0800, []byte{0xaa})
	if len(short) != 60 || !bytes.Equal(short[12:20], tags) || binary.BigEndian.Uint16(short[20:]) != 0x0800 || short[22] != 0xaa {
		t.Fatalf("padded frame % x", short)
	}
	for _, b := range short[23:] {
		if b != 0 {
			t.Fatalf("padding is not zero: % x", short[23:])
		}
	}
	long := Frame([6]byte{1}, [6]byte{2}, pair, 0x86dd, make([]byte, 100))
	if len(long) != 22+100 || binary.BigEndian.Uint16(long[20:]) != 0x86dd {
		t.Fatalf("long frame is %d bytes", len(long))
	}
	// One tag and none are what they were.
	if f := Frame([6]byte{}, [6]byte{}, 100, 0x0800, nil); len(f) != 60 || !bytes.Equal(f[12:18], []byte{0x81, 0, 0, 100, 8, 0}) {
		t.Fatalf("single tag: % x", f[:18])
	}
	if f := Frame([6]byte{}, [6]byte{}, 0, 0x0800, nil); !bytes.Equal(f[12:14], []byte{8, 0}) {
		t.Fatalf("no tag: % x", f[:14])
	}
}

// A virtual router on a pair advertises, and announces its addresses, behind
// both tags; its payload parses where the tags end.
func TestVRRPStackedTag(t *testing.T) {
	for _, c := range stackedCases {
		t.Run(c.name, func(t *testing.T) {
			vrrpStackedTag(t, c.pair, append(append([]byte(nil), c.outer...), 0x00, 0x64, 0x81, 0x00, 0x00, 0x14))
		})
	}
}

func vrrpStackedTag(t *testing.T, pair wire.VLAN, tags []byte) {
	a := Advert{Version: 3, VRID: 5, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}
	f := a.Frame(addr("192.0.2.2"), pair)
	if !bytes.Equal(f[12:20], tags) || binary.BigEndian.Uint16(f[20:]) != 0x0800 {
		t.Fatalf("advertisement header % x", f[:22])
	}
	if got, _, err := ParsePacket(f[22:]); err != nil || got.VRID != 5 {
		t.Fatalf("payload: %v %+v", err, got)
	}
	g := AnnounceFrame(5, addr("192.0.2.1"), pair)
	if !bytes.Equal(g[12:20], tags) || binary.BigEndian.Uint16(g[20:]) != 0x0806 {
		t.Fatalf("gratuitous ARP header % x", g[:22])
	}
	n := AnnounceFrame(5, addr("2001:db8::1"), pair)
	if !bytes.Equal(n[12:20], tags) || binary.BigEndian.Uint16(n[20:]) != 0x86dd || n[22+6] != 58 {
		t.Fatalf("neighbor advertisement header % x", n[:30])
	}
}
