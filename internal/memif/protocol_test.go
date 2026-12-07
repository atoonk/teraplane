package memif

import (
	"bytes"
	"testing"
	"unsafe"
)

// Every control datagram must be exactly 128 bytes with the type in the first
// 16-bit word.
func TestMessageSizesAndType(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
		typ  MsgType
	}{
		{"hello", (&Hello{}).encode(), MsgHello},
		{"init", (&Init{}).encode(), MsgInit},
		{"add-region", (&AddRegion{}).encode(), MsgAddRegion},
		{"add-ring", (&AddRing{}).encode(), MsgAddRing},
		{"connect", encodeConnect(MsgConnect, [IfNameSize]byte{}), MsgConnect},
		{"connected", encodeConnect(MsgConnected, [IfNameSize]byte{}), MsgConnected},
		{"disconnect", (&Disconnect{}).encode(), MsgDisconnect},
		{"ack", encodeAck(), MsgAck},
	}
	for _, c := range cases {
		if len(c.b) != MsgSize {
			t.Fatalf("%s: len %d, want %d", c.name, len(c.b), MsgSize)
		}
		if got := msgTypeOf(c.b); got != c.typ {
			t.Fatalf("%s: type %v, want %v", c.name, got, c.typ)
		}
	}
}

// Field byte offsets must match the packed C ABI (memif.h). We encode a message
// with distinctive values and assert the raw bytes land where VPP expects them.
func TestWireOffsets(t *testing.T) {
	h := &Hello{MinVersion: 0x0200, MaxVersion: 0x0201, MaxRegion: 0x1122,
		MaxM2SRing: 0x3344, MaxS2MRing: 0x5566, MaxLog2RingSize: 14}
	copy(h.Name[:], "teraplane")
	b := h.encode()
	if !bytes.HasPrefix(b[2:34], []byte("teraplane\x00")) {
		t.Fatal("hello name offset")
	}
	if le.Uint16(b[34:36]) != 0x0200 || le.Uint16(b[36:38]) != 0x0201 {
		t.Fatal("hello version offsets")
	}
	if le.Uint16(b[38:40]) != 0x1122 || le.Uint16(b[40:42]) != 0x3344 || le.Uint16(b[42:44]) != 0x5566 {
		t.Fatal("hello ring-limit offsets")
	}
	if b[44] != 14 {
		t.Fatal("hello max_log2_ring_size offset")
	}

	in := &Init{Version: 0x0200, ID: 0xDEADBEEF, Mode: ModeEthernet}
	copy(in.Secret[:], "sekret")
	copy(in.Name[:], "peer0")
	ib := in.encode()
	if le.Uint16(ib[2:4]) != 0x0200 || le.Uint32(ib[4:8]) != 0xDEADBEEF || ib[8] != 0 {
		t.Fatal("init version/id/mode offsets")
	}
	if !bytes.HasPrefix(ib[9:33], []byte("sekret\x00")) || !bytes.HasPrefix(ib[33:65], []byte("peer0\x00")) {
		t.Fatal("init secret/name offsets")
	}

	ar := &AddRing{S2M: true, Index: 0x0102, Region: 0x0304, Offset: 0x05060708,
		Log2RingSize: 10, PrivateHdrSize: 0}
	rb := ar.encode()
	if le.Uint16(rb[2:4])&addRingFlagS2M == 0 {
		t.Fatal("add-ring S2M flag")
	}
	if le.Uint16(rb[4:6]) != 0x0102 || le.Uint16(rb[6:8]) != 0x0304 || le.Uint32(rb[8:12]) != 0x05060708 || rb[12] != 10 {
		t.Fatal("add-ring index/region/offset/log2 offsets")
	}

	reg := &AddRegion{Index: 7, Size: 0x1122334455667788}
	gb := reg.encode()
	if le.Uint16(gb[2:4]) != 7 || le.Uint64(gb[4:12]) != 0x1122334455667788 {
		t.Fatal("add-region offsets")
	}
}

func TestRoundTrip(t *testing.T) {
	h := Hello{MinVersion: 0x0200, MaxVersion: 0x0200, MaxRegion: 255, MaxM2SRing: 255, MaxS2MRing: 255, MaxLog2RingSize: 14}
	copy(h.Name[:], "VPP 26.02")
	if got := decodeHello(h.encode()); got != h {
		t.Fatalf("hello round-trip: %+v != %+v", got, h)
	}
	in := Init{Version: Version, ID: 42, Mode: ModeEthernet}
	copy(in.Secret[:], "s3cr3t")
	copy(in.Name[:], "memif-peer")
	if got := decodeInit(in.encode()); got != in {
		t.Fatalf("init round-trip: %+v != %+v", got, in)
	}
	ar := AddRing{S2M: false, Index: 3, Region: 1, Offset: 4096, Log2RingSize: 11}
	if got := decodeAddRing(ar.encode()); got != ar {
		t.Fatalf("add-ring round-trip: %+v != %+v", got, ar)
	}
	reg := AddRegion{Index: 0, Size: 1 << 20}
	if got := decodeAddRegion(reg.encode()); got != reg {
		t.Fatalf("add-region round-trip: %+v != %+v", got, reg)
	}
	d := Disconnect{Code: 5, Reason: "secret required"}
	if got := decodeDisconnect(d.encode()); got != d {
		t.Fatalf("disconnect round-trip: %+v != %+v", got, d)
	}
	var name [IfNameSize]byte
	copy(name[:], "memif0/0")
	if got := decodeIfName(encodeConnect(MsgConnect, name)); got != name {
		t.Fatalf("connect if_name round-trip")
	}
}

// alignedRegion returns an 8-byte-aligned byte slice so the ring's atomic
// uint32 accesses at offsets 4/64 are valid on all architectures (mmap gives
// this for free in production; make([]byte) does not guarantee it).
func alignedRegion(t *testing.T, n int) []byte {
	t.Helper()
	backing := make([]uint64, (n+7)/8)
	b := unsafe.Slice((*byte)(unsafe.Pointer(&backing[0])), len(backing)*8)
	if uintptr(unsafe.Pointer(&b[0]))%8 != 0 {
		t.Fatal("region not 8-byte aligned")
	}
	return b[:n]
}

// Ring header offsets, cookie, and head/tail/flags atomic access must match the
// ABI (cookie@0, flags@4, head@6, tail@64, desc@128).
func TestRingHeaderLayout(t *testing.T) {
	const ringSize = 8
	mem := alignedRegion(t, 4096)
	// two rings back-to-back to prove base offset math + isolation
	stride := ringDataSize(ringSize)
	r0 := newRing(mem, 0, ringSize)
	r1 := newRing(mem, stride, ringSize)
	r0.initHeader()
	r1.initHeader()

	if r0.cookie() != Cookie || r1.cookie() != Cookie {
		t.Fatal("cookie not stamped at offset 0")
	}
	// head lives in the high 16 bits of the word at offset 4; the slave writes
	// it, the master reads it.
	r0.storeHeadFlags(5, ringFlagMaskInt)
	if r0.loadHead() != 5 {
		t.Fatalf("loadHead = %d, want 5", r0.loadHead())
	}
	if r0.loadFlags() != ringFlagMaskInt {
		t.Fatalf("loadFlags = %d, want %d", r0.loadFlags(), ringFlagMaskInt)
	}
	// raw byte check: head at offset 6, flags at offset 4
	if le.Uint16(mem[6:8]) != 5 || le.Uint16(mem[4:6]) != ringFlagMaskInt {
		t.Fatal("head/flags not at byte offsets 6/4")
	}
	// tail written by the master at offset 64, isolated from head's cacheline
	r0.storeTail(9)
	if r0.loadTail() != 9 {
		t.Fatalf("loadTail = %d, want 9", r0.loadTail())
	}
	if le.Uint16(mem[64:66]) != 9 {
		t.Fatal("tail not at byte offset 64")
	}
	if r0.loadHead() != 5 {
		t.Fatal("writing tail disturbed head (false-sharing / offset bug)")
	}
	// ring 1 must be untouched by ring 0 writes
	if r1.loadHead() != 0 || r1.loadTail() != 0 {
		t.Fatal("ring bleed across stride")
	}
}

func TestRingDescriptors(t *testing.T) {
	const ringSize = 4
	mem := alignedRegion(t, 1024)
	r := newRing(mem, 0, ringSize)
	r.initHeader()
	// slot indexing wraps by mask: slot 4 == slot 0
	r.setDesc(0, 1, 0x1000, 1500, descFlagNext)
	r.setDesc(1, 0, 0x2000, 64, 0)
	if r.descRegion(0) != 1 || r.descOffset(0) != 0x1000 || r.descLength(0) != 1500 || r.descFlags(0) != descFlagNext {
		t.Fatal("desc 0 fields")
	}
	if r.descRegion(1) != 0 || r.descOffset(1) != 0x2000 || r.descLength(1) != 64 {
		t.Fatal("desc 1 fields")
	}
	// descriptor is 16 bytes; desc[1] starts at 128+16
	base := ringDescOff + DescSize
	if le.Uint16(mem[base+2:base+4]) != 0 || le.Uint32(mem[base+8:base+12]) != 0x2000 {
		t.Fatal("desc stride/offset layout")
	}
	// wrap: slot 4 aliases slot 0
	r.setDescLength(4, 777)
	if r.descLength(0) != 777 {
		t.Fatalf("slot wrap: desc[0].length = %d, want 777", r.descLength(0))
	}
}
