package main

// MPLS end-to-end through the full daemon (config → runner → engine) over
// memif: imposition from a labelled route, transit swap, PHP-free pop, and
// live commits (label rewrite, whole-block delete) — no root, netns, or NICs.

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
)

// mplsFrame builds an Ethernet 0x8847 frame with one label over an IPv4/UDP
// payload.
func mplsFrame(dstMAC, srcMAC [6]byte, label uint32, ttl byte, src, dst uint32) []byte {
	ip := memifEthUDP(dstMAC, srcMAC, src, dst, 1000, 2000, 64)[14:] // bare IP+UDP
	f := make([]byte, 14+4+len(ip))
	copy(f[0:6], dstMAC[:])
	copy(f[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(f[12:14], 0x8847)
	binary.BigEndian.PutUint32(f[14:18], label<<12|0x100|uint32(ttl)) // S=1
	copy(f[18:], ip)
	return f
}

func TestMemifMPLS(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock") // access (edge)
	m1 := filepath.Join(dir, "m1.sock") // MPLS core
	conf := fmt.Sprintf(`interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 192.0.2.1/24; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 198.51.100.1/24; }
}
routing {
    table main {
        route 198.18.0.0/16 { next-hop 198.51.100.2 labels [ 16001 ]; }
        route 192.0.2.5/32 { next-hop 192.0.2.5; }
    }
    neighbor 198.51.100.2 02:dd:00:00:00:02;
    neighbor 192.0.2.5 02:aa:00:00:00:05;
}
mpls {
    interface memif1;
    label 17001 { swap 17002; next-hop 198.51.100.2; }
    label 17010 { pop; }
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	mac0 := [6]byte{0x02, 0xfe, 0, 0, 0, 0x10}
	mac1 := [6]byte{0x02, 0xfe, 0, 0, 0, 0x11}
	coreMAC := [6]byte{0x02, 0xdd, 0, 0, 0, 0x02}
	hostMAC := [6]byte{0x02, 0xaa, 0, 0, 0, 0x05}

	// --- imposition: access IP toward the labelled prefix -----------------
	inner := memifEthUDP(mac0, hostMAC, 0xc0000205, 0xc6120005 /* 198.18.0.5 */, 1000, 2000, 64)
	if err := pr0.Inject(inner); err != nil {
		t.Fatal(err)
	}
	got := pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("core received %d frames, want 1 labelled", len(got))
	}
	f := got[0]
	if [6]byte(f[0:6]) != coreMAC || binary.BigEndian.Uint16(f[12:14]) != 0x8847 {
		t.Fatalf("imposed frame dst/type wrong: %x %x", f[0:6], f[12:14])
	}
	w := binary.BigEndian.Uint32(f[14:18])
	if w>>12 != 16001 || w&0x100 == 0 || uint8(w) != 63 {
		t.Fatalf("imposed label word %#x, want label 16001 S=1 TTL 63", w)
	}
	if innerTTL := f[18+8]; innerTTL != 63 {
		t.Fatalf("inner TTL %d, want 63", innerTTL)
	}

	// --- transit swap ------------------------------------------------------
	if err := pr1.Inject(mplsFrame(mac1, coreMAC, 17001, 60, 0x08080808, 0xc6120005)); err != nil {
		t.Fatal(err)
	}
	got = pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("swap: core received %d frames, want 1", len(got))
	}
	w = binary.BigEndian.Uint32(got[0][14:18])
	if got[0][12] != 0x88 || w>>12 != 17002 || uint8(w) != 59 {
		t.Fatalf("swapped word %#x, want label 17002 TTL 59", w)
	}

	// --- pop (egress LER): labelled arrival routes as IP to the host ------
	if err := pr1.Inject(mplsFrame(mac1, coreMAC, 17010, 60, 0x08080808, 0xc0000205)); err != nil {
		t.Fatal(err)
	}
	got = pr0.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("pop: access received %d frames, want 1", len(got))
	}
	f = got[0]
	if [6]byte(f[0:6]) != hostMAC || binary.BigEndian.Uint16(f[12:14]) != 0x0800 {
		t.Fatalf("popped frame dst/type wrong: %x %x", f[0:6], f[12:14])
	}
	if ttl := f[14+8]; ttl != 59 { // min(64, 60) then the IP hop decrement
		t.Fatalf("popped IP TTL %d, want 59", ttl)
	}

	// --- live commit: rewrite the swap label -------------------------------
	if err := eng.EditCandidate(func(c *config.Config) error { return config.ApplySet(c, "set mpls label 17001 swap 17099") }); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Commit(engine.CommitOpts{Comment: "swap out-label"}); err != nil {
		t.Fatal(err)
	}
	if err := pr1.Inject(mplsFrame(mac1, coreMAC, 17001, 60, 0x08080808, 0xc6120005)); err != nil {
		t.Fatal(err)
	}
	got = pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 || binary.BigEndian.Uint32(got[0][14:18])>>12 != 17099 {
		t.Fatalf("live label rewrite not applied: %d frames", len(got))
	}

	// --- live commit: delete the whole block -> labelled ingress refused ---
	if err := eng.EditCandidate(func(c *config.Config) error { return config.ApplySet(c, "delete mpls") }); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Commit(engine.CommitOpts{Comment: "mpls off"}); err != nil {
		t.Fatal(err)
	}
	if err := pr1.Inject(mplsFrame(mac1, coreMAC, 17099, 60, 0x08080808, 0xc6120005)); err != nil {
		t.Fatal(err)
	}
	if got = pr1.RecvAll(1, 500*time.Millisecond); len(got) != 0 {
		t.Fatalf("MPLS forwarded after delete: %d frames", len(got))
	}
	// the labelled IP route (routing block) survives the mpls-block delete
	if err := pr0.Inject(memifEthUDP(mac0, hostMAC, 0xc0000205, 0xc6120005, 1000, 2000, 64)); err != nil {
		t.Fatal(err)
	}
	if got = pr1.RecvAll(1, 2*time.Second); len(got) != 1 || binary.BigEndian.Uint16(got[0][12:14]) != 0x8847 {
		t.Fatalf("imposition should survive mpls-block delete: %d frames", len(got))
	}
}
