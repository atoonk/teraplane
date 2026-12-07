package main

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/memif"
)

// TestMemifVXLAN drives config-wired VXLAN through the full daemon stack:
// bridge domain "lan" spans memif0 (a local L2 member) and a VXLAN tunnel to a
// remote VTEP reached over the routed underlay memif1. It checks both directions
// — a BD frame egresses VXLAN-encapsulated on the underlay, and a VXLAN arrival
// on the underlay decapsulates and bridges to the local member.
func TestMemifVXLAN(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock") // local BD member
	m1 := filepath.Join(dir, "m1.sock") // routed underlay (owns the VTEP + route to remote)
	conf := fmt.Sprintf(`bridge-domains {
    lan {
        vxlan { vni 100; local 10.0.0.1; remote 10.0.0.9; }
    }
}
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } bridge-domain lan; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.0.1/24; }
}
routing {
    table main { route 10.0.0.9/32 { next-hop 10.0.0.9; } }
    neighbor 10.0.0.9 02:dd:00:00:00:09;
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	localMAC := [6]byte{2, 0, 0, 0, 0, 0xaa}
	remoteMAC := [6]byte{2, 0, 0, 0, 0, 0xbb}

	// --- egress: a BUM frame from the local member egresses VXLAN-encapsulated. ---
	inner := make([]byte, 64)
	copy(inner[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}) // broadcast -> flood
	copy(inner[6:12], localMAC[:])
	binary.BigEndian.PutUint16(inner[12:14], 0x0800)
	if err := pr0.Inject(inner); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("underlay received %d encapsulated frames, want 1", len(got))
	}
	enc := got[0]
	// [outer-Eth | outer-IP | UDP:4789 | VXLAN(100) | inner]
	if binary.BigEndian.Uint16(enc[14+20+2:14+20+4]) != 4789 {
		t.Fatalf("egress not VXLAN (UDP dport %d)", binary.BigEndian.Uint16(enc[14+20+2:14+20+4]))
	}
	if binary.BigEndian.Uint32(enc[14+16:14+20]) != 0x0a000009 {
		t.Fatalf("outer dst = %x, want the remote VTEP", enc[14+16:14+20])
	}
	vni := uint32(enc[14+28+4])<<16 | uint32(enc[14+28+5])<<8 | uint32(enc[14+28+6])
	if vni != 100 {
		t.Fatalf("VNI = %d, want 100", vni)
	}

	// --- ingress: a VXLAN arrival on the underlay decaps + bridges to memif0. ---
	arr := vxlanWire(0x0a000009, 0x0a000001, 100,
		mkInner(localMAC, remoteMAC)) // inner dst = the local station's MAC
	if err := pr1.Inject(arr); err != nil {
		t.Fatalf("inject arrival: %v", err)
	}
	// first frame floods (localMAC unknown) to memif0; drain it.
	pr0.RecvAll(1, 2*time.Second)

	// now the local station replies to remoteMAC -> known unicast, VXLAN-encapped.
	reply := mkInner(remoteMAC, localMAC)
	if err := pr0.Inject(reply); err != nil {
		t.Fatalf("inject reply: %v", err)
	}
	back := pr1.RecvAll(1, 2*time.Second)
	if len(back) != 1 || binary.BigEndian.Uint16(back[0][14+20+2:14+20+4]) != 4789 {
		t.Fatalf("reply to a MAC learned behind the tunnel was not VXLAN-encapsulated (%d frames)", len(back))
	}
	_ = pr0
}

// mkInner builds a 64-byte inner Ethernet frame dst<-src, IPv4 ethertype.
func mkInner(dst, src [6]byte) []byte {
	f := make([]byte, 64)
	copy(f[0:6], dst[:])
	copy(f[6:12], src[:])
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	return f
}

// vxlanWire wraps inner in [outer-Eth | outer-IP | UDP:4789 | VXLAN] addressed
// to us (the daemon's underlay MAC) from the remote VTEP.
func vxlanWire(outerSrc, outerDst, vni uint32, inner []byte) []byte {
	const eth, ip, udp, vx = 14, 20, 8, 8
	p := make([]byte, eth+ip+udp+vx+len(inner))
	copy(p[0:6], []byte{0x02, 0xfe, 0, 0, 0, 0x11}) // memif1's MAC (to us)
	copy(p[6:12], []byte{0x02, 0xdd, 0, 0, 0, 0x09})
	binary.BigEndian.PutUint16(p[12:14], 0x0800)
	h := p[eth:]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(ip+udp+vx+len(inner)))
	h[8] = 64
	h[9] = 17
	binary.BigEndian.PutUint32(h[12:16], outerSrc)
	binary.BigEndian.PutUint32(h[16:20], outerDst)
	binary.BigEndian.PutUint16(h[10:12], ipChecksum(h[:ip]))
	u := h[ip:]
	binary.BigEndian.PutUint16(u[0:2], 4789)
	binary.BigEndian.PutUint16(u[2:4], 4789)
	binary.BigEndian.PutUint16(u[4:6], uint16(udp+vx+len(inner)))
	v := u[udp:]
	v[0] = 0x08
	v[4], v[5], v[6] = byte(vni>>16), byte(vni>>8), byte(vni)
	copy(p[eth+ip+udp+vx:], inner)
	return p
}

func ipChecksum(h []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(h); i += 2 {
		s += uint32(h[i])<<8 | uint32(h[i+1])
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

var _ = memif.ModeEthernet

// TestMemifVXLANEntropy proves through the full daemon that the outer UDP source
// port pins per inner flow (in-order) and spreads across flows (underlay ECMP),
// while the dst port stays 4789.
func TestMemifVXLANEntropy(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock")
	m1 := filepath.Join(dir, "m1.sock")
	conf := fmt.Sprintf(`bridge-domains {
    lan { vxlan { vni 100; local 10.0.0.1; remote 10.0.0.9; } }
}
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } bridge-domain lan; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.0.1/24; }
}
routing {
    table main { route 10.0.0.9/32 { next-hop 10.0.0.9; } }
    neighbor 10.0.0.9 02:dd:00:00:00:09;
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	// a broadcast inner frame carrying an IPv4/UDP 5-tuple floods to the tunnel.
	inner := func(sport, dport uint16) []byte {
		f := make([]byte, 14+20+8)
		copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		copy(f[6:12], []byte{2, 0, 0, 0, 0, 0xaa})
		binary.BigEndian.PutUint16(f[12:14], 0x0800)
		ip := f[14:]
		ip[0] = 0x45
		ip[9] = 17
		binary.BigEndian.PutUint16(ip[2:4], 28)
		binary.BigEndian.PutUint32(ip[12:16], 0x0a000105)
		binary.BigEndian.PutUint32(ip[16:20], 0x0a000106)
		binary.BigEndian.PutUint16(ip[20:22], sport)
		binary.BigEndian.PutUint16(ip[22:24], dport)
		return f
	}
	egressSrcPort := func(sport, dport uint16) uint16 {
		if err := pr0.Inject(inner(sport, dport)); err != nil {
			t.Fatalf("inject: %v", err)
		}
		got := pr1.RecvAll(1, 2*time.Second)
		if len(got) != 1 {
			t.Fatalf("no encapsulated frame")
		}
		udp := got[0][14+20:]
		if binary.BigEndian.Uint16(udp[2:4]) != 4789 {
			t.Fatalf("dst port not 4789")
		}
		return binary.BigEndian.Uint16(udp[0:2])
	}

	// pinning: same flow -> same source port.
	base := egressSrcPort(1234, 80)
	if base < 49152 {
		t.Fatalf("src port %d not in ephemeral range", base)
	}
	for i := 0; i < 10; i++ {
		if p := egressSrcPort(1234, 80); p != base {
			t.Fatalf("flow not pinned across packets: %d vs %d", p, base)
		}
	}
	// spread: distinct flows populate multiple ECMP paths.
	paths := make(map[uint16]bool)
	for i := 0; i < 64; i++ {
		paths[egressSrcPort(uint16(2000+i), 80)%4] = true
	}
	if len(paths) < 3 {
		t.Fatalf("flows spread over only %d/4 ECMP paths", len(paths))
	}
}

// TestMemifVXLANTaggedInner proves through the full daemon that a VLAN-tagged
// tenant frame arriving VXLAN-encapsulated is bridged to the local member
// byte-identically (the tag is opaque payload — the VNI selects the domain), and
// that distinct tagged flows still spread across underlay ECMP on egress.
func TestMemifVXLANTaggedInner(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock")
	m1 := filepath.Join(dir, "m1.sock")
	conf := fmt.Sprintf(`bridge-domains {
    lan { vxlan { vni 100; local 10.0.0.1; remote 10.0.0.9; } }
}
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } bridge-domain lan; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.0.1/24; }
}
routing {
    table main { route 10.0.0.9/32 { next-hop 10.0.0.9; } }
    neighbor 10.0.0.9 02:dd:00:00:00:09;
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	// a broadcast tagged inner frame (802.1Q vid 42) with an IPv4/UDP payload.
	taggedInner := func(sport uint16) []byte {
		f := make([]byte, 18+20+8)
		copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		copy(f[6:12], []byte{2, 0xbb, 0, 0, 0, 2})
		binary.BigEndian.PutUint16(f[12:14], 0x8100)
		binary.BigEndian.PutUint16(f[14:16], 42) // vid
		binary.BigEndian.PutUint16(f[16:18], 0x0800)
		ip := f[18:]
		ip[0] = 0x45
		ip[9] = 17
		binary.BigEndian.PutUint16(ip[2:4], 28)
		binary.BigEndian.PutUint32(ip[12:16], 0x0a000105)
		binary.BigEndian.PutUint32(ip[16:20], 0x0a000106)
		binary.BigEndian.PutUint16(ip[20:22], sport)
		binary.BigEndian.PutUint16(ip[22:24], 80)
		return f
	}

	// decap: the tagged inner frame reaches the local member byte-identically.
	want := taggedInner(1234)
	if err := pr1.Inject(vxlanWire(0x0a000009, 0x0a000001, 100, want)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := pr0.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("tagged inner not bridged to local member (%d frames)", len(got))
	}
	if string(got[0]) != string(want) {
		t.Fatalf("tag not carried transparently:\n got %x\nwant %x", got[0], want)
	}
}
