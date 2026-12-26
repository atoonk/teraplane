// Command peer is the other end of a memif or a vhost-user interface, as a
// host: it answers ARP and ICMP echo for its address, and sends UDP to
// another. On SIGUSR1 it makes the file behind its shared memory empty while
// its frames are in the rings, and from then on holds the connection open and
// touches nothing: whatever becomes of the connection is the router's doing.
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// link is what the two test peers have in common.
type link struct {
	send     func(frame []byte) // drops when the ring is full
	recv     func(fn func(frame []byte))
	truncate func(int64) error
}

func connect(driver, socket string) (link, error) {
	if driver == "memif" {
		p, err := memif.Connect(memif.PeerConfig{Socket: socket, Mode: memif.ModeEthernet, Unsealed: true})
		if err != nil {
			return link{}, err
		}
		return link{
			send:     func(b []byte) { p.TxBurst(1, func(_ int, buf []byte) int { return copy(buf, b) }) },
			recv:     func(fn func([]byte)) { p.RxBurst(fn) },
			truncate: p.Truncate,
		}, nil
	}
	f, err := vhostuser.Connect(socket, vhostuser.FrontendConfig{Unsealed: true})
	if err != nil {
		return link{}, err
	}
	return link{
		send: func(b []byte) { _ = f.Inject(b) },
		recv: func(fn func([]byte)) {
			for _, b := range f.Recv(time.Time{}) {
				fn(b)
			}
		},
		truncate: f.Truncate,
	}, nil
}

func main() {
	driver := flag.String("driver", "memif", "memif or vhostuser")
	socket := flag.String("socket", "", "the router's socket")
	addr := flag.String("addr", "", "our address")
	dst := flag.String("dst", "", "where to send UDP (empty = nowhere)")
	gwMAC := flag.String("gw-mac", "", "the router's MAC address")
	flag.Parse()
	if err := run(*driver, *socket, *addr, *dst, *gwMAC); err != nil {
		fmt.Fprintln(os.Stderr, "peer:", err)
		os.Exit(1)
	}
}

func run(driver, socket, addr, dst, gwMAC string) error {
	me, err := netip.ParseAddr(addr)
	if err != nil {
		return err
	}
	gw, err := net.ParseMAC(gwMAC)
	if err != nil {
		return err
	}
	mac := net.HardwareAddr{2, 0x57, 0x90, 0, 0, 2}
	var out []byte
	if dst != "" {
		to, err := netip.ParseAddr(dst)
		if err != nil {
			return err
		}
		out = udpFrame(mac, gw, me.As4(), to.As4())
	}
	l, err := connect(driver, socket)
	if err != nil {
		return err
	}
	fmt.Println("connected")

	gone := make(chan os.Signal, 1)
	signal.Notify(gone, syscall.SIGUSR1)
	for {
		select {
		case <-gone:
			for i := 0; i < 64 && out != nil; i++ {
				l.send(out)
			}
			if err := l.truncate(0); err != nil {
				return err
			}
			fmt.Println("truncated")
			select {} // the connection stays open
		default:
		}
		l.recv(func(b []byte) {
			if r := answer(b, mac, me.As4()); r != nil {
				l.send(r)
			}
		})
		for i := 0; i < 8 && out != nil; i++ {
			l.send(out)
		}
		time.Sleep(100 * time.Microsecond)
	}
}

// answer is the reply to an ARP request or an ICMP echo for our address, or
// nil.
func answer(b []byte, mac net.HardwareAddr, me [4]byte) []byte {
	if len(b) < 42 {
		return nil
	}
	r := bytes.Clone(b)
	copy(r[0:6], b[6:12])
	copy(r[6:12], mac)
	switch {
	case b[12] == 8 && b[13] == 6 && b[21] == 1 && bytes.Equal(b[38:42], me[:]):
		r[21] = 2
		copy(r[22:28], mac)
		copy(r[28:32], me[:])
		copy(r[32:42], b[22:32])
		return r
	case b[12] == 8 && b[13] == 0 && b[14] == 0x45 && b[23] == 1 && b[34] == 8 && bytes.Equal(b[30:34], me[:]):
		copy(r[26:30], b[30:34])
		copy(r[30:34], b[26:30])
		r[34] = 0
		n := 14 + int(binary.BigEndian.Uint16(b[16:]))
		if n < 42 || n > len(r) {
			return nil
		}
		r[36], r[37] = 0, 0
		binary.BigEndian.PutUint16(r[36:], checksum(r[34:n]))
		return r
	}
	return nil
}

func udpFrame(src, dst net.HardwareAddr, from, to [4]byte) []byte {
	b := make([]byte, 14+20+8+470)
	copy(b, dst)
	copy(b[6:], src)
	b[12] = 8
	ip := b[14:34]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(len(b)-14))
	copy(ip[12:], from[:])
	copy(ip[16:], to[:])
	binary.BigEndian.PutUint16(ip[10:], checksum(ip))
	udp := b[34:]
	binary.BigEndian.PutUint16(udp[0:], 5790)
	binary.BigEndian.PutUint16(udp[2:], 5791)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	return b
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
