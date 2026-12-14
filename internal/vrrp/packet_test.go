package vrrp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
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

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, addr(a))
	}
	return out
}

// masked returns a copy of b with the given byte ranges zeroed.
func masked(b []byte, ranges ...[2]int) []byte {
	c := append([]byte(nil), b...)
	for _, r := range ranges {
		for i := r[0]; i < r[1] && i < len(c); i++ {
			c[i] = 0
		}
	}
	return c
}

// testdata/keepalived.pcap is keepalived 2.2.8 becoming master of three
// virtual routers on one veth and then stopping: version 3 over IPv4 (VRID
// 10), version 3 over IPv6 (VRID 10) and version 2 (VRID 20). It is the
// reference for the wire format: what keepalived sends must parse, and what
// we build from the parsed values must be the same bytes.
//
//	0 v3 IPv4 advert   1 gratuitous ARP    2 v3 IPv6 advert
//	3 NA fe80::10      4 NA 2001:db8::1    5 v2 advert
//	6 v3 IPv4 prio 0   7 v3 IPv6 prio 0    8 v2 prio 0
func TestKeepalivedFrames(t *testing.T) {
	frames := readPcap(t, "testdata/keepalived.pcap")
	if len(frames) != 9 {
		t.Fatalf("%d frames, want 9", len(frames))
	}
	type want struct {
		frame    int
		version  uint8
		vrid     uint8
		prio     uint8
		interval time.Duration
		src      string
		addrs    []string
		pseudo   bool
		// what keepalived fills in that we do not: the IPv4 identification
		// and with it the header checksum, or the IPv6 flow label.
		mask [][2]int
	}
	ip4 := [][2]int{{14 + 4, 14 + 6}, {14 + 10, 14 + 12}}
	ip6 := [][2]int{{14 + 1, 14 + 4}}
	for _, w := range []want{
		{0, 3, 10, 150, time.Second, "192.0.2.2", []string{"192.0.2.1"}, true, ip4},
		{2, 3, 10, 150, time.Second, "fe80::30b7:f2ff:fee0:dcf3", []string{"fe80::10", "2001:db8::1"}, false, ip6},
		{5, 2, 20, 150, time.Second, "192.0.2.2", []string{"192.0.2.20"}, false, ip4},
		{6, 3, 10, 0, time.Second, "192.0.2.2", []string{"192.0.2.1"}, true, ip4},
		{7, 3, 10, 0, time.Second, "fe80::30b7:f2ff:fee0:dcf3", []string{"fe80::10", "2001:db8::1"}, false, ip6},
		{8, 2, 20, 0, time.Second, "192.0.2.2", []string{"192.0.2.20"}, false, ip4},
	} {
		f := frames[w.frame]
		a, src, err := ParsePacket(f[14:])
		if err != nil {
			t.Errorf("frame %d: %v", w.frame, err)
			continue
		}
		if a.Version != w.version || a.VRID != w.vrid || a.Priority != w.prio || a.Interval != w.interval || src != addr(w.src) || a.Pseudo != w.pseudo {
			t.Errorf("frame %d: parsed %+v from %v, want %+v", w.frame, a, src, w)
		}
		if len(a.Addrs) != len(w.addrs) {
			t.Errorf("frame %d: addresses %v, want %v", w.frame, a.Addrs, w.addrs)
			continue
		}
		for i, s := range w.addrs {
			if a.Addrs[i] != addr(s) {
				t.Errorf("frame %d: address %d is %v, want %s", w.frame, i, a.Addrs[i], s)
			}
		}
		got := unpad(t, a.Frame(src, 0), len(f))
		if !bytes.Equal(masked(got, w.mask...), masked(f, w.mask...)) {
			t.Errorf("frame %d: rebuilt frame differs\n got %x\nwant %x", w.frame, got, f)
		}
	}

	// The gratuitous ARP. keepalived leaves the target hardware address as
	// the broadcast address; RFC 9568 asks for the virtual MAC there.
	garp := unpad(t, AnnounceFrame(10, addr("192.0.2.1"), 0), len(frames[1]))
	tha := [2]int{14 + 18, 14 + 24}
	if !bytes.Equal(masked(garp, tha), masked(frames[1], tha)) {
		t.Errorf("gratuitous ARP differs\n got %x\nwant %x", garp, frames[1])
	}
	if vm := VMAC(false, 10); !bytes.Equal(garp[tha[0]:tha[1]], vm[:]) {
		t.Errorf("gratuitous ARP target hardware address %x, want the virtual MAC", garp[tha[0]:tha[1]])
	}

	// The unsolicited neighbor advertisements. keepalived's namespace was not
	// forwarding, so it left the Router flag clear; ours is set, and the
	// ICMPv6 checksum differs with it.
	for i, ip := range map[int]string{3: "fe80::10", 4: "2001:db8::1"} {
		na := AnnounceFrame(10, addr(ip), 0)
		flags, ck := [2]int{14 + 40 + 4, 14 + 40 + 5}, [2]int{14 + 40 + 2, 14 + 40 + 4}
		if !bytes.Equal(masked(na, flags, ck), masked(frames[i], flags, ck)) {
			t.Errorf("neighbor advertisement for %s differs\n got %x\nwant %x", ip, na, frames[i])
		}
		if na[flags[0]] != 0xa0 {
			t.Errorf("neighbor advertisement flags %#x, want Router|Override (0xa0)", na[flags[0]])
		}
		if c := icmp6Check(na[14:]); c != 0 {
			t.Errorf("neighbor advertisement for %s: checksum does not verify (%#x)", ip, c)
		}
		if c := icmp6Check(frames[i][14:]); c != 0 {
			t.Fatalf("the test's checksum function rejects keepalived's own frame (%#x)", c)
		}
	}
}

// unpad cuts a frame we built to the length of the captured one. The capture
// was taken where the frame was sent, before it was padded to the 60-byte
// minimum; ours is padded already. What is cut must be padding.
func unpad(t *testing.T, got []byte, n int) []byte {
	t.Helper()
	if len(got) <= n {
		return got
	}
	if len(got) != 60 {
		t.Errorf("a %d-byte frame was built for a %d-byte one", len(got), n)
	}
	for _, b := range got[n:] {
		if b != 0 {
			t.Errorf("padding is not zero: %x", got[n:])
			break
		}
	}
	return got[:n]
}

// icmp6Check verifies the ICMPv6 checksum of an IPv6 packet with no
// extension headers; 0 is good. Written apart from the code under test.
func icmp6Check(p []byte) uint16 {
	n := int(binary.BigEndian.Uint16(p[4:]))
	var s uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			s += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			s += uint32(b[len(b)-1]) << 8
		}
	}
	add(p[8:40])
	s += uint32(n) + uint32(p[6])
	add(p[40 : 40+n])
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func TestChecksumForms(t *testing.T) {
	src := addr("192.0.2.2")
	base := Advert{Version: 3, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}

	// RFC 9568: the IPv4 checksum covers the message and nothing else.
	rfc := base.Marshal(src, Group4)
	if c := fold(sum(0, rfc)); c != 0 {
		t.Errorf("RFC form: the message alone does not sum to zero (%#x)", c)
	}
	a, err := Parse(rfc, src, Group4)
	if err != nil || a.Pseudo {
		t.Errorf("RFC form: err %v, pseudo %v", err, a.Pseudo)
	}

	// keepalived and FRR: with an IPv4 pseudo-header.
	base.Pseudo = true
	ps := base.Marshal(src, Group4)
	if bytes.Equal(ps, rfc) {
		t.Fatal("the two forms are the same bytes")
	}
	if fold(sum(0, ps)) == 0 {
		t.Error("pseudo form: the message alone sums to zero")
	}
	a, err = Parse(ps, src, Group4)
	if err != nil || !a.Pseudo {
		t.Errorf("pseudo form: err %v, pseudo %v", err, a.Pseudo)
	}
	// The pseudo-header binds the addresses: from another source it is bad.
	if _, err := Parse(ps, addr("192.0.2.9"), Group4); !errors.Is(err, ErrChecksum) {
		t.Errorf("pseudo form from another source: %v, want a checksum error", err)
	}

	// Version 2 never has one, whatever the flag says.
	v2 := Advert{Version: 2, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1"), Pseudo: true}
	m := v2.Marshal(src, Group4)
	if len(m) != 8+4+8 || fold(sum(0, m)) != 0 {
		t.Errorf("version 2: %d bytes, sum %#x", len(m), fold(sum(0, m)))
	}

	// IPv6 always has one.
	src6 := addr("fe80::1")
	v6 := Advert{Version: 3, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("fe80::7", "2001:db8::1")}
	m6 := v6.Marshal(src6, Group6)
	if fold(sum(0, m6)) == 0 {
		t.Error("IPv6: the message alone sums to zero")
	}
	if _, err := Parse(m6, src6, Group6); err != nil {
		t.Errorf("IPv6: %v", err)
	}
	if _, err := Parse(m6, addr("fe80::2"), Group6); !errors.Is(err, ErrChecksum) {
		t.Errorf("IPv6 from another source: %v, want a checksum error", err)
	}
	// And only that one: the IPv4 form of the RFC is a bad IPv6 checksum.
	m6[6], m6[7] = 0, 0
	binary.BigEndian.PutUint16(m6[6:], fold(sum(0, m6)))
	if _, err := Parse(m6, src6, Group6); !errors.Is(err, ErrChecksum) {
		t.Errorf("IPv6 without the pseudo-header: %v, want a checksum error", err)
	}
}

// Every single-bit error in an advertisement is caught: by the checksum, or
// by a check before it.
func TestBitErrorsAreCaught(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    Advert
		src  string
	}{
		{"v3-ipv4", Advert{Version: 3, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1", "192.0.2.5")}, "192.0.2.2"},
		{"v3-ipv4-pseudo", Advert{Version: 3, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1"), Pseudo: true}, "192.0.2.2"},
		{"v2", Advert{Version: 2, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}, "192.0.2.2"},
		{"v3-ipv6", Advert{Version: 3, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("fe80::7", "2001:db8::1")}, "fe80::1"},
	} {
		p := tc.a.Packet(addr(tc.src))
		if _, _, err := ParsePacket(p); err != nil {
			t.Fatalf("%s: the unmodified packet: %v", tc.name, err)
		}
		for bit := 0; bit < len(p)*8; bit++ {
			q := append([]byte(nil), p...)
			q[bit/8] ^= 1 << (bit % 8)
			if p[0]>>4 == 6 && (bit < 4 || bit/8 >= 1 && bit/8 < 4) {
				continue // the IPv6 traffic class and flow label are covered by nothing
			}
			if a, _, err := ParsePacket(q); err == nil {
				t.Errorf("%s: bit %d flipped and the packet still parses: %+v", tc.name, bit, a)
			}
		}
	}
}

func TestParsePacketRejects(t *testing.T) {
	src := addr("192.0.2.2")
	good := func() []byte {
		return Advert{Version: 3, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}.Packet(src)
	}
	fixIP := func(p []byte) []byte {
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:], fold(sum(0, p[:int(p[0]&0xf)*4])))
		return p
	}
	fixMsg := func(p []byte) []byte { // the RFC form: the message alone
		m := p[int(p[0]&0xf)*4:]
		m[6], m[7] = 0, 0
		binary.BigEndian.PutUint16(m[6:], fold(sum(0, m)))
		return p
	}
	good6 := func() []byte {
		return Advert{Version: 3, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("fe80::7")}.Packet(addr("fe80::1"))
	}
	for _, tc := range []struct {
		name string
		p    []byte
		want error
	}{
		{"empty", nil, ErrShort},
		{"ipv4 header cut", good()[:19], ErrShort},
		{"message cut", good()[:27], ErrShort},
		{"total length beyond the packet", func() []byte { p := good(); p[3] += 4; return fixIP(p) }(), ErrShort},
		{"ttl 254", func() []byte { p := good(); p[8] = 254; return fixIP(p) }(), ErrTTL},
		{"ttl 1", func() []byte { p := good(); p[8] = 1; return fixIP(p) }(), ErrTTL},
		{"unicast destination", func() []byte { p := good(); copy(p[16:], []byte{192, 0, 2, 3}); return fixIP(p) }(), ErrDest},
		{"another group", func() []byte { p := good(); p[19] = 5; return fixIP(p) }(), ErrDest},
		{"not VRRP", func() []byte { p := good(); p[9] = 89; return fixIP(p) }(), ErrIP},
		{"a fragment", func() []byte { p := good(); p[6] = 0x20; return fixIP(p) }(), ErrIP},
		{"a later fragment", func() []byte { p := good(); p[7] = 1; return fixIP(p) }(), ErrIP},
		{"IP header checksum", func() []byte { p := good(); p[10] ^= 1; return p }(), ErrIP},
		{"not IP", func() []byte { p := good(); p[0] = 0x55; return p }(), ErrIP},
		{"version 4", func() []byte { p := good(); p[20] = 0x41; return fixMsg(p) }(), ErrVersion},
		{"type 2", func() []byte { p := good(); p[20] = 0x32; return fixMsg(p) }(), ErrType},
		{"count beyond the message", func() []byte { p := good(); p[23] = 2; return fixMsg(p) }(), ErrShort},
		{"checksum", func() []byte { p := good(); p[26] ^= 0x10; return p }(), ErrChecksum},
		{"version 2 with authentication", func() []byte {
			p := Advert{Version: 2, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}.Packet(src)
			p[24] = 1
			return fixMsg(p)
		}(), ErrAuth},
		{"version 2 without its trailer", func() []byte {
			p := Advert{Version: 2, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}.Packet(src)
			p = p[:len(p)-8]
			p[3] -= 8
			return fixMsg(fixIP(p))
		}(), ErrShort},
		{"ipv6 header cut", good6()[:39], ErrShort},
		{"ipv6 payload beyond the packet", func() []byte { p := good6(); p[5] += 8; return p }(), ErrShort},
		{"ipv6 hop limit 64", func() []byte { p := good6(); p[7] = 64; return p }(), ErrTTL},
		{"ipv6 to all nodes", func() []byte { p := good6(); p[39] = 1; return p }(), ErrDest},
		{"ipv6 behind an extension header", func() []byte { p := good6(); p[6] = 0; return p }(), ErrIP},
		{"version 2 over ipv6", func() []byte {
			p := good6()
			p[40] = 0x21
			return p
		}(), ErrVersion},
	} {
		if _, _, err := ParsePacket(tc.p); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// What a receiver must tolerate: Ethernet padding after the packet, and IPv4
// options in front of the message.
func TestParsePacketTolerates(t *testing.T) {
	src := addr("192.0.2.2")
	a := Advert{Version: 3, VRID: 7, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}
	p := a.Packet(src)

	// The padding is not part of the message, whatever is in it, in either
	// checksum form.
	for _, pseudo := range []bool{false, true} {
		a.Pseudo = pseudo
		padded := append(a.Packet(src), 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
		if got, _, err := ParsePacket(padded); err != nil || len(got.Addrs) != 1 || got.Pseudo != pseudo {
			t.Errorf("padded, pseudo %v: %v %+v", pseudo, err, got)
		}
	}
	a.Pseudo = false

	// Router alert as an option: IHL 6.
	opt := append(append(append([]byte(nil), p[:20]...), 0x94, 0x04, 0x00, 0x00), p[20:]...)
	opt[0] = 0x46
	binary.BigEndian.PutUint16(opt[2:], uint16(len(opt)))
	opt[10], opt[11] = 0, 0
	binary.BigEndian.PutUint16(opt[10:], fold(sum(0, opt[:24])))
	got, gsrc, err := ParsePacket(opt)
	if err != nil || gsrc != src || got.VRID != 7 || got.Addrs[0] != addr("192.0.2.1") {
		t.Errorf("with an IP option: %v %+v from %v", err, got, gsrc)
	}
}

func TestIntervalEncoding(t *testing.T) {
	src := addr("192.0.2.2")
	for _, tc := range []struct {
		version  uint8
		in, want time.Duration
	}{
		{3, time.Second, time.Second},
		{3, 100 * time.Millisecond, 100 * time.Millisecond},
		{3, 10 * time.Millisecond, 10 * time.Millisecond},
		{3, time.Millisecond, 10 * time.Millisecond}, // at least one centisecond
		{3, time.Minute, 40950 * time.Millisecond},   // twelve bits
		{3, 3330 * time.Millisecond, 3330 * time.Millisecond},
		{3, 14 * time.Millisecond, 10 * time.Millisecond}, // to the nearest unit
		{3, 15 * time.Millisecond, 20 * time.Millisecond},
		{2, 1500 * time.Millisecond, 2 * time.Second},
		{2, time.Second, time.Second},
		{2, 5 * time.Second, 5 * time.Second},
		{2, 100 * time.Millisecond, time.Second}, // version 2 counts whole seconds
		{2, time.Hour, 255 * time.Second},
	} {
		m := Advert{Version: tc.version, VRID: 1, Priority: 1, Interval: tc.in, Addrs: addrs("192.0.2.1")}.Marshal(src, Group4)
		a, err := Parse(m, src, Group4)
		if err != nil || a.Interval != tc.want {
			t.Errorf("version %d interval %v: read back %v (%v), want %v", tc.version, tc.in, a.Interval, err, tc.want)
		}
	}
	// Version 3: the four bits before the interval are reserved: zero when
	// sent, ignored when received.
	m := Advert{Version: 3, VRID: 1, Priority: 1, Interval: 40 * time.Second, Addrs: addrs("192.0.2.1")}.Marshal(src, Group4)
	if m[4]&0xf0 != 0 {
		t.Errorf("reserved bits set: %#x", m[4])
	}
	m[4] |= 0xf0
	m[6], m[7] = 0, 0
	binary.BigEndian.PutUint16(m[6:], fold(sum(0, m)))
	if a, err := Parse(m, src, Group4); err != nil || a.Interval != 40*time.Second {
		t.Errorf("with the reserved bits set: %v (%v), want 40s", a.Interval, err)
	}
}

func TestVMAC(t *testing.T) {
	if got := VMAC(false, 0x2a); got != [6]byte{0, 0, 0x5e, 0, 1, 0x2a} {
		t.Errorf("IPv4 VMAC %x", got)
	}
	if got := VMAC(true, 0x2a); got != [6]byte{0, 0, 0x5e, 0, 2, 0x2a} {
		t.Errorf("IPv6 VMAC %x", got)
	}
	for _, tc := range []struct {
		mac  [6]byte
		v6   bool
		vrid uint8
		ok   bool
	}{
		{[6]byte{0, 0, 0x5e, 0, 1, 9}, false, 9, true},
		{[6]byte{0, 0, 0x5e, 0, 2, 255}, true, 255, true},
		{[6]byte{0, 0, 0x5e, 0, 3, 9}, false, 0, false},
		{[6]byte{0, 0, 0x5e, 1, 1, 9}, false, 0, false},
		{[6]byte{2, 0, 0x5e, 0, 1, 9}, false, 0, false},
		{[6]byte{1, 0, 0x5e, 0, 0, 0x12}, false, 0, false}, // the group MAC is not a virtual MAC
	} {
		v6, vrid, ok := IsVMAC(tc.mac[:])
		if v6 != tc.v6 || vrid != tc.vrid || ok != tc.ok {
			t.Errorf("IsVMAC(%x) = %v %d %v", tc.mac, v6, vrid, ok)
		}
	}
	if _, _, ok := IsVMAC([]byte{0, 0, 0x5e, 0, 1}); ok {
		t.Error("IsVMAC accepts five bytes")
	}
	if got := LinkLocal(0x2a); got != addr("fe80::200:5eff:fe00:22a") {
		t.Errorf("LinkLocal(0x2a) = %v", got)
	}
}

func TestFrames(t *testing.T) {
	a := Advert{Version: 3, VRID: 5, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1")}
	f := a.Frame(addr("192.0.2.2"), 0)
	if len(f) != 60 {
		t.Errorf("untagged advertisement is %d bytes, want the 60-byte minimum", len(f))
	}
	if !bytes.Equal(f[:6], GroupMAC4[:]) || !bytes.Equal(f[6:12], []byte{0, 0, 0x5e, 0, 1, 5}) || binary.BigEndian.Uint16(f[12:]) != 0x0800 {
		t.Errorf("Ethernet header %x", f[:14])
	}
	if f[14+1] != 0xc0 || f[14+8] != 255 {
		t.Errorf("TOS %#x TTL %d, want 0xc0 and 255", f[14+1], f[14+8])
	}

	// With a tag the payload moves four bytes and still parses.
	tagged := a.Frame(addr("192.0.2.2"), 100)
	if binary.BigEndian.Uint16(tagged[12:]) != 0x8100 || binary.BigEndian.Uint16(tagged[14:]) != 100 || binary.BigEndian.Uint16(tagged[16:]) != 0x0800 {
		t.Errorf("tagged header %x", tagged[:18])
	}
	if got, _, err := ParsePacket(tagged[18:]); err != nil || got.VRID != 5 {
		t.Errorf("tagged frame: %v %+v", err, got)
	}

	a6 := Advert{Version: 3, VRID: 5, Priority: 100, Interval: time.Second, Addrs: addrs("fe80::5", "2001:db8::1")}
	f6 := a6.Frame(addr("fe80::1"), 0)
	if !bytes.Equal(f6[:6], GroupMAC6[:]) || !bytes.Equal(f6[6:12], []byte{0, 0, 0x5e, 0, 2, 5}) || binary.BigEndian.Uint16(f6[12:]) != 0x86dd {
		t.Errorf("IPv6 Ethernet header %x", f6[:14])
	}
	if f6[14] != 0x6c || f6[15] != 0 || f6[14+7] != 255 {
		t.Errorf("IPv6 header starts %x, hop limit %d", f6[14:18], f6[14+7])
	}
	// Addresses of the other family never go into an advertisement.
	mixed := Advert{Version: 3, VRID: 5, Priority: 100, Interval: time.Second, Addrs: addrs("192.0.2.1", "2001:db8::1")}
	if got, _, _ := ParsePacket(mixed.Packet(addr("192.0.2.2"))); len(got.Addrs) != 1 || got.Addrs[0] != addr("192.0.2.1") {
		t.Errorf("IPv4 advertisement carries %v", got.Addrs)
	}

	// The gratuitous ARP, field by field.
	g := AnnounceFrame(5, addr("192.0.2.1"), 0)
	vm := []byte{0, 0, 0x5e, 0, 1, 5}
	arp := g[14:]
	switch {
	case !bytes.Equal(g[:6], broadcast[:]), !bytes.Equal(g[6:12], vm), binary.BigEndian.Uint16(g[12:]) != 0x0806:
		t.Errorf("gratuitous ARP Ethernet header %x", g[:14])
	case binary.BigEndian.Uint16(arp[6:]) != 1:
		t.Errorf("gratuitous ARP opcode %d, want request", binary.BigEndian.Uint16(arp[6:]))
	case !bytes.Equal(arp[8:14], vm), !bytes.Equal(arp[18:24], vm):
		t.Errorf("gratuitous ARP hardware addresses %x / %x, want the virtual MAC in both", arp[8:14], arp[18:24])
	case !bytes.Equal(arp[14:18], []byte{192, 0, 2, 1}), !bytes.Equal(arp[24:28], []byte{192, 0, 2, 1}):
		t.Errorf("gratuitous ARP protocol addresses %x / %x", arp[14:18], arp[24:28])
	}

	// The unsolicited neighbor advertisement.
	n := AnnounceFrame(5, addr("2001:db8::1"), 200)
	p := n[18:]
	vm6 := []byte{0, 0, 0x5e, 0, 2, 5}
	ip := addr("2001:db8::1").As16()
	all := allNodes6.As16()
	switch {
	case !bytes.Equal(n[:6], allNodesMAC[:]), !bytes.Equal(n[6:12], vm6):
		t.Errorf("neighbor advertisement Ethernet header %x", n[:18])
	case p[6] != 58, p[7] != 255:
		t.Errorf("next header %d hop limit %d", p[6], p[7])
	case !bytes.Equal(p[8:24], ip[:]), !bytes.Equal(p[24:40], all[:]):
		t.Errorf("from %x to %x", p[8:24], p[24:40])
	case p[40] != 136, p[44] != 0xa0, !bytes.Equal(p[48:64], ip[:]):
		t.Errorf("type %d flags %#x target %x", p[40], p[44], p[48:64])
	case p[64] != 2, p[65] != 1, !bytes.Equal(p[66:72], vm6):
		t.Errorf("target link-layer option %x", p[64:72])
	case icmp6Check(p) != 0:
		t.Errorf("checksum does not verify")
	}
}

func FuzzParsePacket(f *testing.F) {
	for _, fr := range readPcap(f, "testdata/keepalived.pcap") {
		f.Add(fr[14:])
	}
	f.Fuzz(func(t *testing.T, p []byte) {
		a, src, err := ParsePacket(p)
		if err != nil {
			return
		}
		// Whatever parses can be built again and reads back the same.
		b, src2, err := ParsePacket(a.Packet(src))
		if err != nil || src2 != src || b.Version != a.Version || b.VRID != a.VRID || b.Priority != a.Priority || b.Pseudo != a.Pseudo || len(b.Addrs) != len(a.Addrs) {
			t.Fatalf("%+v from %v reads back as %+v from %v (%v)", a, src, b, src2, err)
		}
	})
}
