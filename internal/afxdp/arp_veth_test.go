package afxdp_test

import (
	"encoding/binary"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestVethArpResolution exercises the full dynamic-ARP lifecycle against
// the Linux kernel's ARP stack: our router (XSK on one veth end, no static
// MACs anywhere) receives a routed packet, ARPs for the next hop, the
// kernel on the peer end answers, the adjacency resolves, and the packet
// stream forwards with the kernel's real MAC. Requires root.
func TestVethArpResolution(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	const a, b = "teraarp0", "teraarp1"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "link", "del", a).Run()
	run("link", "add", a, "type", "veth", "peer", "name", b)
	defer exec.Command("ip", "link", "del", a).Run()
	run("link", "set", a, "up")
	run("link", "set", b, "up")
	run("addr", "add", "10.9.0.2/16", "dev", b) // kernel owns the next hop
	time.Sleep(150 * time.Millisecond)

	peer, err := afpacket.Open(b) // observer + traffic injector on the kernel side
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	peer.SetTimeout(2 * time.Second)

	port, err := afxdp.Open(a, afxdp.Config{Generic: true})
	if err != nil {
		t.Fatal(err)
	}
	mp := afxdp.NewMultiPort(port)
	defer mp.Close()

	// router config: our address + a route via the kernel's IP — no MACs
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	ifMAC, _ := os.ReadFile("/sys/class/net/" + a + "/address")
	var mac [6]byte
	for i := 0; i < 6; i++ {
		var v byte
		_, err := fmtSscanfHex(string(ifMAC[i*3:i*3+2]), &v)
		if err != nil {
			t.Fatal(err)
		}
		mac[i] = v
	}
	dp.SetPortMAC(0, mac)
	dp.SetInterfaceAddr(0, 0x0a090001) // 10.9.0.1
	dp.AddRouteVia(0x0100, 0x0a090002, 0)
	dp.Sink = mp

	// a routed packet toward 1.0.0.7 (dst MAC irrelevant; we accept and route)
	pkt := make([]byte, 64)
	copy(pkt[0:6], mac[:])
	copy(pkt[6:12], []byte{0x02, 0x99, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)
	h := pkt[14:34]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], 50)
	h[8] = 64
	h[9] = 17
	binary.BigEndian.PutUint32(h[12:16], 0x0a090003)
	binary.BigEndian.PutUint32(h[16:20], 0x01000007)
	binary.BigEndian.PutUint16(h[10:12], dataplane.ChecksumIPv4(h))

	// pump: inject the packet repeatedly; run the router; wait for a
	// forwarded copy to arrive back on the kernel side with TTL 63
	kernelMAC := kernelIfMAC(t, b)
	bufs := make([][]byte, 64)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	lens := make([]int, 64)
	deadline := time.Now().Add(8 * time.Second)
	var got []byte
	for got == nil && time.Now().Before(deadline) {
		peer.Send([][]byte{pkt})
		dp.RunVector(mp, 64, 200)
		n := peer.Receive(bufs, lens)
		for i := 0; i < n; i++ {
			p := bufs[i]
			if lens[i] >= 34 && p[12] == 0x08 && p[13] == 0x00 && p[14+8] == 63 {
				got = append([]byte(nil), p[:lens[i]]...)
			}
		}
	}
	if got == nil {
		t.Fatalf("no forwarded packet: drops=%v arp=%+v neighbors=%v",
			dp.Drops, dp.Arp, dp.Neighbors())
	}
	if [6]byte(got[0:6]) != kernelMAC {
		t.Fatalf("forwarded dst MAC %x, want kernel's %x", got[0:6], kernelMAC)
	}
	if dp.Arp.RequestsSent == 0 || dp.Arp.RepliesLearned == 0 {
		t.Fatalf("resolution did not go through ARP: %+v", dp.Arp)
	}
	nb, ok := dp.LookupNeighbor(0, 0x0a090002)
	if !ok || nb.MAC != kernelMAC {
		t.Fatalf("kernel neighbor not learned: %v", dp.Neighbors())
	}
	t.Logf("resolved via kernel ARP: %d pending drops, req=%d, learned=%d",
		dp.Drops[dataplane.ErrArpPending], dp.Arp.RequestsSent, dp.Arp.RepliesLearned)
}

func kernelIfMAC(t *testing.T, iface string) [6]byte {
	t.Helper()
	s, err := os.ReadFile("/sys/class/net/" + iface + "/address")
	if err != nil {
		t.Fatal(err)
	}
	var mac [6]byte
	for i := 0; i < 6; i++ {
		if _, err := fmtSscanfHex(string(s[i*3:i*3+2]), &mac[i]); err != nil {
			t.Fatal(err)
		}
	}
	return mac
}

func fmtSscanfHex(s string, v *byte) (int, error) {
	var x int
	for _, c := range s {
		x <<= 4
		switch {
		case c >= '0' && c <= '9':
			x |= int(c - '0')
		case c >= 'a' && c <= 'f':
			x |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			x |= int(c-'A') + 10
		default:
			return 0, os.ErrInvalid
		}
	}
	*v = byte(x)
	return 1, nil
}
