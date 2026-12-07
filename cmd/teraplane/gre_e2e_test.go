package main

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// TestMemifGRE drives config-wired GRE through the full daemon: memif0 is a routed
// access port, memif1 the underlay with a route to the remote endpoint, and gre0 a
// tunnel. Inner IPv4 and IPv6 packets routed via gre0 egress GRE-encapsulated on
// the underlay; a GRE arrival decapsulates and forwards.
func TestMemifGRE(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock") // access
	m1 := filepath.Join(dir, "m1.sock") // underlay
	conf := fmt.Sprintf(`interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 192.168.1.1/24; address 2001:db8:1::1/64; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.0.1/24; }
    gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; } }
}
routing {
    table main {
        route 10.0.0.9/32 { next-hop 10.0.0.2; }
        route 192.168.2.0/24 { tunnel gre0; }
        route 2001:db8:2::/64 { tunnel gre0; }
        route 192.168.1.5/32 { next-hop 192.168.1.5; }
    }
    neighbor 10.0.0.2 02:dd:00:00:00:02;
    neighbor 192.168.1.5 02:aa:00:00:00:05;
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	mac0 := [6]byte{0x02, 0xfe, 0, 0, 0, 0x10}
	nbrMAC := [6]byte{0x02, 0xdd, 0, 0, 0, 0x02}

	// --- egress v4: inner 192.168.1.5 -> 192.168.2.5, routed via gre0. ---
	inner := memifEthUDP(mac0, [6]byte{2, 0xaa, 0, 0, 0, 5}, 0xc0a80105, 0xc0a80205, 1000, 2000, 64)
	if err := pr0.Inject(inner); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("underlay received %d GRE frames, want 1", len(got))
	}
	enc := got[0]
	if [6]byte(enc[0:6]) != nbrMAC {
		t.Fatalf("GRE outer dst MAC = %x, want the underlay next hop", enc[0:6])
	}
	ip := enc[14:]
	if ip[9] != 47 || binary.BigEndian.Uint32(ip[12:16]) != 0x0a000001 || binary.BigEndian.Uint32(ip[16:20]) != 0x0a000009 {
		t.Fatalf("outer IP not GRE local->remote: proto=%d %x->%x", ip[9], ip[12:16], ip[16:20])
	}
	if binary.BigEndian.Uint16(ip[20+2:20+4]) != 0x0800 {
		t.Fatalf("GRE proto type = %#x, want 0x0800 (IPv4)", binary.BigEndian.Uint16(ip[20+2:20+4]))
	}

	// --- egress v6: inner 2001:db8:1::5 -> 2001:db8:2::5. ---
	v6 := make([]byte, 14+40+8)
	copy(v6[0:6], mac0[:])
	copy(v6[6:12], []byte{2, 0xaa, 0, 0, 0, 6})
	binary.BigEndian.PutUint16(v6[12:14], 0x86dd)
	v6ip := v6[14:]
	v6ip[0] = 0x60
	binary.BigEndian.PutUint16(v6ip[4:6], 8)
	v6ip[6] = 17
	v6ip[7] = 64
	binary.BigEndian.PutUint16(v6ip[8:10], 0x2001)
	binary.BigEndian.PutUint16(v6ip[10:12], 0x0db8)
	binary.BigEndian.PutUint16(v6ip[12:14], 1)
	v6ip[23] = 5
	binary.BigEndian.PutUint16(v6ip[24:26], 0x2001)
	binary.BigEndian.PutUint16(v6ip[26:28], 0x0db8)
	binary.BigEndian.PutUint16(v6ip[28:30], 2)
	v6ip[39] = 5
	if err := pr0.Inject(v6); err != nil {
		t.Fatalf("inject v6: %v", err)
	}
	got = pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 || binary.BigEndian.Uint16(got[0][14+20+2:14+20+4]) != 0x86dd {
		t.Fatalf("v6 inner not GRE(0x86dd)-encapsulated (%d frames)", len(got))
	}

	// --- decap: a GRE arrival on the underlay -> inner forwarded out memif0. ---
	arr := greWire(0x0a000009, 0x0a000001, 0x0800, bareInnerV4(0x08080808, 0xc0a80105))
	if err := pr1.Inject(arr); err != nil {
		t.Fatalf("inject GRE arrival: %v", err)
	}
	dec := pr0.RecvAll(1, 2*time.Second)
	if len(dec) != 1 {
		t.Fatalf("GRE arrival not decapsulated/forwarded (%d frames)", len(dec))
	}
	dip := dec[0][14:]
	if dip[0]>>4 != 4 || binary.BigEndian.Uint32(dip[16:20]) != 0xc0a80105 {
		t.Fatalf("decapped inner not forwarded to 192.168.1.5: %x", dip[16:20])
	}
}

// bareInnerV4 / greWire build a GRE decap arrival.
func bareInnerV4(src, dst uint32) []byte {
	ip := make([]byte, 20+8)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = 64
	ip[9] = 17
	binary.BigEndian.PutUint32(ip[12:16], src)
	binary.BigEndian.PutUint32(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ipCsum(ip[:20]))
	return ip
}

func greWire(outerSrc, outerDst uint32, greType uint16, inner []byte) []byte {
	p := make([]byte, 14+20+4+len(inner))
	copy(p[0:6], []byte{0x02, 0xfe, 0, 0, 0, 0x11}) // to memif1
	copy(p[6:12], []byte{0x02, 0xdd, 0, 0, 0, 0x02})
	binary.BigEndian.PutUint16(p[12:14], 0x0800)
	ip := p[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+4+len(inner)))
	ip[8] = 64
	ip[9] = 47
	binary.BigEndian.PutUint32(ip[12:16], outerSrc)
	binary.BigEndian.PutUint32(ip[16:20], outerDst)
	binary.BigEndian.PutUint16(ip[10:12], ipCsum(ip[:20]))
	binary.BigEndian.PutUint16(ip[20+2:20+4], greType)
	copy(p[14+20+4:], inner)
	return p
}

func ipCsum(h []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(h); i += 2 {
		s += uint32(h[i])<<8 | uint32(h[i+1])
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

// TestMemifGREKeyed: a config-wired keyed + sequenced tunnel emits the K|S flags,
// the key, and per-packet sequence numbers through the full daemon.
func TestMemifGREKeyed(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock")
	m1 := filepath.Join(dir, "m1.sock")
	conf := fmt.Sprintf(`interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 192.168.1.1/24; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.0.1/24; }
    gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; key 305419896; sequence; } }
}
routing {
    table main {
        route 10.0.0.9/32 { next-hop 10.0.0.2; }
        route 192.168.2.0/24 { tunnel gre0; }
    }
    neighbor 10.0.0.2 02:dd:00:00:00:02;
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")
	mac0 := [6]byte{0x02, 0xfe, 0, 0, 0, 0x10}

	seqs := make([]uint32, 0, 2)
	for i := 0; i < 2; i++ {
		inner := memifEthUDP(mac0, [6]byte{2, 0xaa, 0, 0, 0, byte(i)}, 0xc0a80105, 0xc0a80205, 1000, 2000, 64)
		if err := pr0.Inject(inner); err != nil {
			t.Fatalf("inject: %v", err)
		}
		got := pr1.RecvAll(1, 2*time.Second)
		if len(got) != 1 {
			t.Fatalf("no GRE frame (pkt %d)", i)
		}
		gre := got[0][14+20:]
		if binary.BigEndian.Uint16(gre[0:2]) != 0x3000 { // K|S
			t.Fatalf("GRE flags = %#x, want K|S 0x3000", binary.BigEndian.Uint16(gre[0:2]))
		}
		if binary.BigEndian.Uint32(gre[4:8]) != 305419896 { // 0x12345678
			t.Fatalf("GRE key wrong: %#x", binary.BigEndian.Uint32(gre[4:8]))
		}
		seqs = append(seqs, binary.BigEndian.Uint32(gre[8:12]))
	}
	if seqs[0] != 0 || seqs[1] != 1 {
		t.Fatalf("sequence numbers = %v, want [0 1]", seqs)
	}
}
