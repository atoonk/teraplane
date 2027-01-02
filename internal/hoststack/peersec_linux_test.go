package hoststack

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The other end is Linux's TCP, over a TUN device: its signatures are taken and
// it takes ours, whichever end connects, with bulk data both ways, and a wrong
// key gets nowhere. Skipped without the right to make a device.
func TestPeerSecurityWithLinux(t *testing.T) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no TUN: %v", err)
	}
	const dev = "tp-md5-test"
	ifr, _ := unix.NewIfreq(dev)
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		t.Skipf("no TUN: %v", err)
	}
	unix.SetNonblock(fd, true)
	tun := os.NewFile(uintptr(fd), "tun")
	defer tun.Close()
	for _, args := range [][]string{{"addr", "add", "10.99.0.2/24", "dev", dev},
		{"addr", "add", "fd99::2/64", "dev", dev, "nodad"}, {"link", "set", dev, "up"}} {
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Skipf("ip %v: %v: %s", args, err, out)
		}
	}
	s, err := New([]netip.Prefix{netip.MustParsePrefix("10.99.0.1/24"), netip.MustParsePrefix("fd99::1/64")}, 1500, false,
		func(ip []byte, _ GSOInfo) { tun.Write(ip) })
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go func() {
		b := make([]byte, 65536)
		for {
			n, err := tun.Read(b)
			if err != nil {
				return
			}
			s.InjectInbound(b[:n])
		}
	}()

	// linux sets key for the other end, and the TTL, on a socket.
	linux := func(peer netip.Addr, key string) func(string, string, syscall.RawConn) error {
		return func(_, _ string, c syscall.RawConn) (err error) {
			c.Control(func(fd uintptr) {
				sig := &unix.TCPMD5Sig{Keylen: uint16(len(key))}
				copy(sig.Key[:], key)
				if peer.Is4() {
					sig.Addr.Family = unix.AF_INET
					a := peer.As4()
					copy(sig.Addr.Data[2:], a[:])
					unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, 255)
				} else {
					sig.Addr.Family = unix.AF_INET6
					a := peer.As16()
					copy(sig.Addr.Data[6:], a[:])
					unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, 255)
				}
				err = unix.SetsockoptTCPMD5Sig(int(fd), unix.IPPROTO_TCP, unix.TCP_MD5SIG, sig)
			})
			return err
		}
	}
	both := func(t *testing.T, a, b net.Conn) {
		t.Helper()
		defer a.Close()
		defer b.Close()
		data := bytes.Repeat([]byte("0123456789abcdef"), 1<<16)
		for _, d := range [][2]net.Conn{{a, b}, {b, a}} {
			d[0].SetDeadline(time.Now().Add(15 * time.Second))
			d[1].SetDeadline(time.Now().Add(15 * time.Second))
			go d[0].Write(data)
			got := make([]byte, len(data))
			if _, err := io.ReadFull(d[1], got); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("read: %v", err)
			}
		}
	}
	for _, c := range []struct{ us, them string }{{"10.99.0.1", "10.99.0.2"}, {"fd99::1", "fd99::2"}} {
		us, them := netip.MustParseAddr(c.us), netip.MustParseAddr(c.them)
		s.SetPeerSecurity(map[netip.Addr]PeerSecurity{them: {MinTTL: 255, MD5Key: "s3cr3t"}}, nil)
		t.Run("to linux "+c.them, func(t *testing.T) {
			ln, err := (&net.ListenConfig{Control: linux(us, "s3cr3t")}).Listen(context.Background(), "tcp", netip.AddrPortFrom(them, 179).String())
			if err != nil {
				t.Skipf("listen with TCP-MD5: %v", err)
			}
			defer ln.Close()
			a, err := dial(s, us, netip.AddrPortFrom(them, 179), 5*time.Second)
			if err != nil {
				t.Fatalf("%v; dropped %+v", err, s.PeerDrops(them))
			}
			b, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			both(t, a, b)
		})
		t.Run("from linux "+c.them, func(t *testing.T) {
			ln, err := s.ListenTCP(netip.AddrPortFrom(us, 179))
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			d := net.Dialer{Timeout: 5 * time.Second, Control: linux(us, "s3cr3t")}
			a, err := d.Dial("tcp", netip.AddrPortFrom(us, 179).String())
			if err != nil {
				t.Fatalf("%v; dropped %+v", err, s.PeerDrops(them))
			}
			b, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			if n := s.PeerDrops(them); n != (PeerDrops{}) {
				t.Errorf("dropped %+v", n)
			}
			both(t, a, b)
			d = net.Dialer{Timeout: time.Second, Control: linux(us, "wrong")}
			if c, err := d.Dial("tcp", netip.AddrPortFrom(us, 179).String()); err == nil {
				c.Close()
				t.Error("connected with another key")
			}
			if s.PeerDrops(them).MD5 == 0 {
				t.Error("no segment counted")
			}
		})
	}
}
