package afxdp

import "testing"

func TestPadRunt(t *testing.T) {
	buf := make([]byte, 128)
	for i := range buf {
		buf[i] = 0xAA // stale recycled bytes
	}
	// 46-byte VLAN-tagged ARP shape
	if got := padRunt(buf, 46); got != 60 {
		t.Fatalf("padded len = %d, want 60", got)
	}
	for i := 46; i < 60; i++ {
		if buf[i] != 0 {
			t.Fatalf("pad byte %d = %#x, want 0 (stale leak)", i, buf[i])
		}
	}
	if buf[45] != 0xAA || buf[60] != 0xAA {
		t.Fatal("padRunt touched bytes outside the pad region")
	}
}
