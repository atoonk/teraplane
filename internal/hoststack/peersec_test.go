package hoststack

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"testing"
	"time"
)

func secured(t *testing.T, v6 bool, a, b PeerSecurity) (sa, sb *Stack, to netip.AddrPort, from netip.Addr) {
	t.Helper()
	pa, pb := netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("10.0.0.2/24")
	if v6 {
		pa, pb = netip.MustParsePrefix("fd00::1/64"), netip.MustParsePrefix("fd00::2/64")
	}
	sa, sb = wire(t, []netip.Prefix{pa}, []netip.Prefix{pb})
	sa.SetPeerSecurity(map[netip.Addr]PeerSecurity{pb.Addr(): a}, nil)
	sb.SetPeerSecurity(map[netip.Addr]PeerSecurity{pa.Addr(): b}, nil)
	return sa, sb, netip.AddrPortFrom(pb.Addr(), portBGP), pa.Addr()
}

// Two ends with the same settings connect and carry more than a window of data
// both ways; two that differ do not connect, and say why.
func TestPeerSecurityConnects(t *testing.T) {
	key, ttl := PeerSecurity{MD5Key: "one"}, PeerSecurity{MinTTL: 255}
	for _, c := range []struct {
		name string
		a, b PeerSecurity
		ok   bool
	}{
		{"md5", key, key, true},
		{"ttl", ttl, ttl, true},
		{"both", PeerSecurity{255, "one"}, PeerSecurity{255, "one"}, true},
		{"other key", key, PeerSecurity{MD5Key: "two"}, false},
		{"one end signs", key, PeerSecurity{}, false},
		{"other end signs", PeerSecurity{}, key, false},
		{"ttl one end", PeerSecurity{}, ttl, false},
	} {
		for _, v6 := range []bool{false, true} {
			t.Run(c.name+map[bool]string{false: " v4", true: " v6"}[v6], func(t *testing.T) {
				t.Parallel()
				sa, sb, to, from := secured(t, v6, c.a, c.b)
				ln, err := sb.ListenTCP(to)
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				go func() {
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						go func() { io.Copy(conn, conn); conn.Close() }()
					}
				}()
				d := 5 * time.Second
				if !c.ok {
					d = 1500 * time.Millisecond
				}
				conn, err := dial(sa, from, to, d)
				if !c.ok {
					if err == nil {
						t.Fatal("connected")
					}
					x, y := sa.PeerDrops(to.Addr()), sb.PeerDrops(from)
					if x == (PeerDrops{}) && y == (PeerDrops{}) {
						t.Fatal("nothing counted")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				sent := make([]byte, 3<<20)
				for i := range sent {
					sent[i] = byte(i * 7)
				}
				go conn.Write(sent)
				got := make([]byte, len(sent))
				if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, sent) {
					t.Fatalf("%v, equal %v", err, bytes.Equal(got, sent))
				}
				if x := sa.PeerDrops(to.Addr()); x != (PeerDrops{}) {
					t.Fatalf("dropped %+v", x)
				}
			})
		}
	}
}

// Every packet a signing peer sends fits the MTU, with valid checksums, also
// when the stack leaves the cutting to the network card.
func TestPeerSecurityPackets(t *testing.T) {
	for _, gso := range []bool{false, true} {
		a, b := netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("10.0.0.2/24")
		pkts := make(chan []byte, 4096)
		var st [2]*Stack
		for i, p := range []netip.Prefix{a, b} {
			s, err := New([]netip.Prefix{p}, 1500, gso, func(ip []byte, info GSOInfo) {
				if info != (GSOInfo{}) {
					t.Errorf("a signed packet left for the card to finish: %+v", info)
				}
				if i == 0 {
					select {
					case pkts <- bytes.Clone(ip):
					default:
					}
				}
				go st[1-i].InjectInbound(bytes.Clone(ip))
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			st[i] = s
		}
		st[0].SetPeerSecurity(map[netip.Addr]PeerSecurity{b.Addr(): {MD5Key: "k"}}, nil)
		st[1].SetPeerSecurity(nil, map[netip.Prefix]PeerSecurity{
			netip.MustParsePrefix("10.0.0.0/8"): {MD5Key: "wrong"}, netip.MustParsePrefix("10.0.0.0/24"): {MD5Key: "k"}})
		ln, err := st[1].ListenTCP(netip.AddrPortFrom(b.Addr(), portBGP))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		conn, err := dial(st[0], a.Addr(), netip.AddrPortFrom(b.Addr(), portBGP), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		srv.SetDeadline(time.Now().Add(20 * time.Second))
		go conn.Write(make([]byte, 200_000))
		if _, err := io.ReadFull(srv, make([]byte, 200_000)); err != nil {
			t.Fatal(err)
		}
		conn.Close()
		srv.Close()
		full := 0
		for n := len(pkts); n > 0; n-- {
			ip := <-pkts
			g, isTCP, ok := parseTCP(ip)
			if !isTCP || !ok || len(ip) > 1500 {
				t.Fatalf("bad packet of %d bytes", len(ip))
			}
			if onesSum(0, ip[:20]) != 0xffff || onesSum(onesSum(0, g.pseudo()), ip[g.tcp:]) != 0xffff {
				t.Fatal("bad checksum")
			}
			if len(ip) == 1500 {
				full++
			}
		}
		if full == 0 {
			t.Fatal("no packet uses the whole MTU")
		}
	}
}

// The signature against one computed by hand from RFC 2385's definition.
func TestMD5Signature(t *testing.T) {
	ip, _ := hex.DecodeString("450000280000400040060000" + "0a000001" + "0a000002" +
		"c00000b3" + "00000001" + "00000000" + "50020400" + "00000000")
	g, isTCP, ok := parseTCP(ip)
	if !isTCP || !ok {
		t.Fatal("not parsed")
	}
	signed, ok := g.sign("secret")
	if !ok {
		t.Fatal("not signed")
	}
	// printf of: 10.0.0.1, 10.0.0.2, 0, 6, the segment's 40 bytes, the header
	// with a data offset of 10 words and no checksum, then the key.
	in, _ := hex.DecodeString("0a0000010a00000200060028" + "c00000b30000000100000000a002040000000000")
	want := md5Of(append(in, "secret"...))
	g, _, _ = parseTCP(signed)
	if got := findOpt(g.opts(), optMD5, 18); got == nil || !bytes.Equal(got[2:], want) {
		t.Fatalf("signature %x, want %x", got, want)
	}
}

// What cannot be checked is dropped, what is not BGP is left alone, and an
// address that is a peer has nothing of the range it is in.
func TestPeerSecurityScope(t *testing.T) {
	self := netip.MustParsePrefix("10.0.0.1/24")
	s, err := New([]netip.Prefix{self}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	peer, other := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3")
	s.SetPeerSecurity(map[netip.Addr]PeerSecurity{other: {}},
		map[netip.Prefix]PeerSecurity{netip.MustParsePrefix("10.0.0.0/24"): {MinTTL: 254}})
	pkt := func(src netip.Addr, port uint16, ttl byte, frag uint16) []byte {
		b := make([]byte, 40, 60)
		b[0], b[3], b[8], b[9], b[32] = 0x45, 40, ttl, protoTCP, 0x50
		binary.BigEndian.PutUint16(b[6:], frag)
		copy(b[12:], src.AsSlice())
		copy(b[16:], self.Addr().AsSlice())
		binary.BigEndian.PutUint16(b[20:], 4000)
		binary.BigEndian.PutUint16(b[22:], port)
		return b[:46] // padded, as a short Ethernet frame is
	}
	for _, c := range []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"direct", pkt(peer, 179, 255, 0), true},
		{"one hop", pkt(peer, 179, 254, 0), true},
		{"too far", pkt(peer, 179, 253, 0), false},
		{"other port", pkt(peer, 80, 10, 0), true},
		{"first fragment", pkt(peer, 80, 255, 0x2000), false},
		{"later fragment", pkt(peer, 80, 255, 4), false},
		{"cut short", pkt(peer, 179, 255, 0)[:30], false},
		{"a peer by address", pkt(other, 179, 10, 0), true},
		{"nobody", pkt(netip.MustParseAddr("10.9.0.1"), 179, 10, 0), true},
	} {
		if _, ok := s.secureIn(c.pkt); ok != c.want {
			t.Errorf("%s: let in %v, want %v", c.name, ok, c.want)
		}
	}
	// IPv6: TCP behind extension headers is still found, and a fragment dropped.
	p6 := netip.MustParseAddr("fd00::2")
	s.SetPeerSecurity(map[netip.Addr]PeerSecurity{p6: {MinTTL: 255}}, nil)
	six := func(next byte, ext []byte, hops byte) []byte {
		b := make([]byte, 40)
		b[0], b[6], b[7] = 0x60, next, hops
		copy(b[8:], p6.AsSlice())
		b = append(b, ext...)
		tcp := make([]byte, 20)
		tcp[3], tcp[12] = 179, 0x50
		b = append(b, tcp...)
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
		return b
	}
	for _, c := range []struct {
		name string
		pkt  []byte
		want bool
	}{
		{"direct", six(6, nil, 255), true},
		{"far", six(6, nil, 64), false},
		{"far behind options", six(60, []byte{6, 0, 1, 4, 0, 0, 0, 0}, 64), false},
		{"fragment", six(44, []byte{6, 0, 0, 1, 0, 0, 0, 1}, 255), false},
		{"fragment of options", six(44, []byte{60, 0, 0, 1, 0, 0, 0, 1}, 255), false},
		{"fragment of a ping", six(44, []byte{58, 0, 0, 1, 0, 0, 0, 1}, 64), true},
	} {
		if _, ok := s.secureIn(c.pkt); ok != c.want {
			t.Errorf("v6 %s: let in %v, want %v", c.name, ok, c.want)
		}
	}
}

func md5Of(b []byte) []byte {
	s := md5.Sum(b)
	return s[:]
}
