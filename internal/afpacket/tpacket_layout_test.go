package afpacket

import (
	"testing"
	"unsafe"
)

// TestTpacketLayout pins the struct offsets against the kernel's
// linux/if_packet.h. A wrong offset reads garbage from the mmap ring, so this
// catches a layout mistake here rather than as silent corruption on the wire.
func TestTpacketLayout(t *testing.T) {
	if got := unsafe.Sizeof(tpacketReq3{}); got != 28 {
		t.Errorf("tpacket_req3 size = %d, want 28", got)
	}

	// tpacket_block_desc: version(0) offset_to_priv(4) then tpacket_hdr_v1.
	var bd tpacketBlockDesc
	for _, c := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"blockStatus", unsafe.Offsetof(bd.blockStatus), 8},
		{"numPkts", unsafe.Offsetof(bd.numPkts), 12},
		{"offsetToFirst", unsafe.Offsetof(bd.offsetToFirst), 16},
		{"seqNum", unsafe.Offsetof(bd.seqNum), 24},
	} {
		if c.got != c.want {
			t.Errorf("tpacket_block_desc.%s at %d, want %d", c.name, c.got, c.want)
		}
	}

	// tpacket3_hdr and its hv1 union.
	var th tpacket3Hdr
	for _, c := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"tpSnaplen", unsafe.Offsetof(th.tpSnaplen), 12},
		{"tpLen", unsafe.Offsetof(th.tpLen), 16},
		{"tpStatus", unsafe.Offsetof(th.tpStatus), 20},
		{"tpMac", unsafe.Offsetof(th.tpMac), 24},
		{"tpNet", unsafe.Offsetof(th.tpNet), 26},
		{"tpVlanTci", unsafe.Offsetof(th.tpVlanTci), 32},
		{"tpVlanTpid", unsafe.Offsetof(th.tpVlanTpid), 36},
	} {
		if c.got != c.want {
			t.Errorf("tpacket3_hdr.%s at %d, want %d", c.name, c.got, c.want)
		}
	}
	if got := unsafe.Sizeof(th); got != 48 {
		t.Errorf("tpacket3_hdr size = %d, want 48", got)
	}

	// The ring frame must hold a full 1518-byte tagged frame plus its header.
	if rxFrameSize < 1518 {
		t.Errorf("rxFrameSize %d too small for a tagged Ethernet frame", rxFrameSize)
	}
}
