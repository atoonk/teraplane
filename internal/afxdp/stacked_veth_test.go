package afxdp_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/wire"
)

// A frame behind two tags crosses an AF_XDP port in and out: it is received
// with both tags in place, classified to the pair it names, routed to another
// pair, and sent with that pair's two tags, the packet inside intact. The port
// is opened as the runner opens one that carries pairs (the S-tag offloads off,
// restored at close). Generic mode on a veth: correctness only, and not a proof
// about a card. Requires root.
func TestVethForwardXDPStacked(t *testing.T)         { testVethForwardXDPStacked(t, false, false) }
func TestVethForwardXDPStackedUmemPool(t *testing.T) { testVethForwardXDPStacked(t, true, false) }
func TestVethForwardXDPStacked8021Q(t *testing.T)    { testVethForwardXDPStacked(t, false, true) }

func testVethForwardXDPStacked(t *testing.T, umemPool, dot1q bool) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (CAP_NET_RAW/CAP_BPF + ip link)")
	}
	defer robustness.LockE2E()()
	const a, b = "teraxdps0", "teraxdps1"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "type", "veth", "peer", "name", b)
	defer exec.Command("ip", "link", "del", a).Run()
	// the room of both tags, as the runner gives a port that carries a pair
	run("link", "set", a, "mtu", "1508")
	run("link", "set", b, "mtu", "1508")
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	time.Sleep(100 * time.Millisecond)

	peer, err := afpacket.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetTimeout(2 * time.Second)

	port, err := afxdp.Open(a, afxdp.Config{Generic: true, TxReuseRxFrames: umemPool, HasVLANs: true, HasStackedVLANs: true})
	if err != nil {
		t.Fatal(err)
	}
	mp := afxdp.NewMultiPort(port)
	defer mp.Close()

	fwdCfg := dataplane.Config{Routes: 4, Outputs: 1}
	if umemPool {
		fwdCfg.Pool = port.UmemPool()
	}
	dp := dataplane.NewForwarder(fwdCfg)
	dp.Sink = mp
	portMAC := [6]byte{0x02, 0, 0, 0, 0x58, 0x01}
	hostMAC := [6]byte{0x02, 0, 0, 0, 0x58, 0x09}
	farMAC := [6]byte{0x02, 0, 0, 0, 0x58, 0x0a}
	in, out := wire.Stacked(100, 20), wire.Stacked(100, 30)
	outerTPID := uint16(0x88a8)
	if dot1q {
		in, out = wire.Stacked(300, 20).WithOuter8021Q(), wire.Stacked(300, 30).WithOuter8021Q()
		outerTPID = 0x8100
	}
	dp.SetPortMAC(0, portMAC)
	pi, po := dp.AddInterface(0, in), dp.AddInterface(0, out)
	dp.SetInterfaceAddr(pi, 0xc0000201)
	dp.AddConnectedV4(0xc0000200, 24, pi)
	dp.AddNeighborStatic(pi, 0xc0000232, hostMAC)
	dp.SetInterfaceAddr(po, 0xc0000301)
	dp.AddConnectedV4(0xc0000300, 24, po)
	dp.AddNeighborStatic(po, 0xc0000332, farMAC)

	// 192.0.2.50 -> 192.0.3.50, behind the tags of `in`
	frame := func() []byte {
		f := append(append([]byte(nil), portMAC[:]...), hostMAC[:]...)
		f = binary.BigEndian.AppendUint16(f, outerTPID)
		f = binary.BigEndian.AppendUint16(f, in.Outer())
		f = binary.BigEndian.AppendUint16(f, 0x8100)
		f = binary.BigEndian.AppendUint16(f, in.Inner())
		f = binary.BigEndian.AppendUint16(f, 0x0800)
		ip := make([]byte, 20+8+64)
		ip[0], ip[8], ip[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
		copy(ip[12:], []byte{192, 0, 2, 50})
		copy(ip[16:], []byte{192, 0, 3, 50})
		binary.BigEndian.PutUint16(ip[10:], dataplane.ChecksumIPv4(ip[:20]))
		binary.BigEndian.PutUint16(ip[20:], 4000)
		binary.BigEndian.PutUint16(ip[22:], 5000)
		binary.BigEndian.PutUint16(ip[24:], 8+64)
		for i := 28; i < len(ip); i++ {
			ip[i] = byte(i)
		}
		return append(f, ip...)
	}()
	const count = 200
	go func() {
		for sent := 0; sent < count; {
			batch := make([][]byte, 20)
			for i := range batch {
				batch[i] = frame
			}
			sent += peer.Send(batch)
			time.Sleep(time.Millisecond)
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for dp.RxPackets < count && time.Now().Before(deadline) {
		dp.RunVector(mp, 64, 100)
	}
	if dp.TxPackets == 0 {
		t.Fatalf("nothing forwarded: rx=%d drops=%v txdrop=%d", dp.RxPackets, dp.Drops, port.TxDropped)
	}

	bufs := make([][]byte, 256)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	lens := make([]int, 256)
	got := 0
	for got == 0 && time.Now().Before(deadline) {
		n := peer.Receive(bufs, lens)
		for i := 0; i < n; i++ {
			p := bufs[i][:lens[i]]
			if len(p) < 22+20+8+64 || binary.BigEndian.Uint16(p[12:]) != outerTPID {
				continue
			}
			if binary.BigEndian.Uint16(p[14:])&0xfff != out.Outer() || binary.BigEndian.Uint16(p[16:]) != 0x8100 ||
				binary.BigEndian.Uint16(p[18:])&0xfff != out.Inner() || binary.BigEndian.Uint16(p[20:]) != 0x0800 {
				t.Fatalf("tags of the forwarded frame: % x", p[12:22])
			}
			ip := p[22:]
			if !bytes.Equal(p[:6], farMAC[:]) || !bytes.Equal(p[6:12], portMAC[:]) || ip[8] != 63 || !dataplane.ChecksumValid(ip[:20]) {
				t.Fatalf("forwarded frame: macs % x, ttl %d, checksum ok %v", p[:12], ip[8], dataplane.ChecksumValid(ip[:20]))
			}
			for k := 28; k < len(ip); k++ {
				if ip[k] != byte(k) {
					t.Fatalf("payload damaged at %d", k)
				}
			}
			got++
		}
	}
	if got == 0 {
		t.Fatalf("no frame came back behind the pair's tags (fwd tx=%d drops=%v)", dp.TxPackets, dp.Drops)
	}
	t.Logf("forwarded %d, %d verified back behind %#04x/%d + 0x8100/%d", dp.TxPackets, got, outerTPID, out.Outer(), out.Inner())
}
