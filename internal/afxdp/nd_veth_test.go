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

// TestVethNDResolution validates our Neighbor Discovery against the Linux
// kernel's IPv6 ND: the router ARPs^H^H^Hsolicits a next hop, the kernel on
// the peer answers with a real NA, the adjacency resolves, and the packet
// forwards with the kernel's MAC. Requires root.
func TestVethNDResolution(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	const a, b = "terand0", "terand1"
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
	run("addr", "add", "2001:db8::2/64", "dev", b, "nodad")
	time.Sleep(300 * time.Millisecond) // let the kernel finish its own DAD/setup

	peer, err := afpacket.Open(b)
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

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	mac := ifaceMAC(t, a)
	dp.SetPortMAC(0, mac)
	our := dataplane.IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}
	peerIP := dataplane.IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02}
	dp.SetInterfaceAddr6(0, our)
	dst := dataplane.IP6{0x30, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07}
	dstNet := dst
	for i := 2; i < 16; i++ {
		dstNet[i] = 0
	}
	dp.AddRoute6(dstNet, 16, peerIP, 0)
	dp.Sink = mp

	// a routed v6 packet toward 3001::7
	body := make([]byte, 8)
	pkt := mkV6Wire(mac, [6]byte{0x02, 0x99, 0, 0, 0, 1}, peerIP, dst, body)

	kmac := ifaceMAC(t, b)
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
			if lens[i] >= 54 && p[12] == 0x86 && p[13] == 0xdd && p[14+6] == 17 && p[14+7] == 63 {
				got = append([]byte(nil), p[:lens[i]]...)
			}
		}
	}
	if got == nil {
		t.Fatalf("no forwarded v6 packet: drops=%v nd=%+v neighbors=%v",
			dp.Drops, dp.Nd, dp.Neighbors6Debug())
	}
	if [6]byte(got[0:6]) != kmac {
		t.Fatalf("egress MAC %x, want kernel's %x", got[0:6], kmac)
	}
	if dp.Nd.SolSent == 0 || dp.Nd.AdvLearned == 0 {
		t.Fatalf("resolution did not go through ND: %+v", dp.Nd)
	}
	t.Logf("resolved via kernel ND: sol=%d, learned=%d", dp.Nd.SolSent, dp.Nd.AdvLearned)
}

func ifaceMAC(t *testing.T, iface string) [6]byte {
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

func mkV6Wire(dstMAC, srcMAC [6]byte, src, dst dataplane.IP6, body []byte) []byte {
	p := make([]byte, 14+40+len(body))
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(p[12:14], 0x86dd)
	h := p[14:54]
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(body)))
	h[6] = 17 // UDP
	h[7] = 64
	copy(h[8:24], src[:])
	copy(h[24:40], dst[:])
	return p
}
