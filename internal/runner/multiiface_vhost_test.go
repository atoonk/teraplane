package runner

// End-to-end tests for the mixed AF_XDP + vhost-user shape (multiiface.go,
// with one worker):
// a real AF_XDP socket on a veth on one side, the in-process vhost-user
// Frontend (the QEMU stand-in) on the other, a real runner in between. No VM
// needed — the Frontend speaks the same protocol QEMU does, which is exactly
// why it exists.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/vhostuser"
	"golang.org/x/sys/unix"
)

// rawSock is a promiscuous AF_PACKET socket on a netdev — the observer on the
// wire side of the mixed port.
type rawSock struct{ fd int }

func openRaw(t *testing.T, ifname string) *rawSock {
	t.Helper()
	const ethPAll = 0x0003
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(ethPAll)))
	if err != nil {
		t.Fatalf("raw socket: %v", err)
	}
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		unix.Close(fd)
		t.Fatalf("ifindex %s: %v", ifname, err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(ethPAll), Ifindex: ifi.Index}); err != nil {
		unix.Close(fd)
		t.Fatalf("bind %s: %v", ifname, err)
	}
	mreq := unix.PacketMreq{Ifindex: int32(ifi.Index), Type: unix.PACKET_MR_PROMISC}
	if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
		unix.Close(fd)
		t.Fatalf("promisc %s: %v", ifname, err)
	}
	tv := unix.Timeval{Usec: 100_000} // poll granularity for recv deadlines
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	t.Cleanup(func() { unix.Close(fd) })
	return &rawSock{fd: fd}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func (r *rawSock) send(t *testing.T, frame []byte) {
	t.Helper()
	if _, err := unix.Write(r.fd, frame); err != nil {
		t.Fatalf("raw send: %v", err)
	}
}

// recvMatch reads until deadline for a frame match returns true, skipping the
// kernel noise a live veth carries (IPv6 RS/MLD and our own sends echo back).
func (r *rawSock) recvMatch(deadline time.Time, match func([]byte) bool) []byte {
	buf := make([]byte, 4096)
	for time.Now().Before(deadline) {
		n, err := unix.Read(r.fd, buf)
		if err != nil {
			continue // timeout tick
		}
		if n > 0 && match(buf[:n]) {
			return append([]byte(nil), buf[:n]...)
		}
	}
	return nil
}

// mixedRig is one running mixed-port router: an AF_XDP veth ("the wire") plus
// a vhost-user socket with a Frontend connected ("the VM").
type mixedRig struct {
	r     *Runner
	fe    *vhostuser.Frontend
	sock  string
	wire  *rawSock // the veth peer, in the root ns
	wireN string
}

// startMixed builds the rig. afxdpExtra is spliced into the afxdp interface's
// block (VLAN subinterfaces, addresses); tail is appended after routing.
func startMixed(t *testing.T, tag, afxdpExtra, tail string) *mixedRig {
	t.Helper()
	defer robustness.LockE2E()()
	a, b := tag+"a", tag+"b"
	exec.Command("ip", "link", "del", a).Run()
	if out, err := exec.Command("ip", "link", "add", a, "type", "veth", "peer", "name", b).CombinedOutput(); err != nil {
		t.Fatalf("veth: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", a).Run() })
	for _, n := range []string{a, b} {
		exec.Command("ip", "link", "set", n, "up").Run()
		exec.Command("ethtool", "-K", n, "tx", "off", "rx", "off").Run()
	}

	sock := filepath.Join(t.TempDir(), "vm.sock")
	conf := fmt.Sprintf(`system { hostname %s; }
bridge-domains { tenant { } }
interfaces {
    %s { driver afxdp; generic; bridge-domain tenant; %s }
    vm0 { driver vhostuser; mac 02:fe:00:00:60:01; vhost-user { socket %s; } bridge-domain tenant; }
}
routing { table main { } }
%s`, tag, a, afxdpExtra, sock, tail)
	c, err := config.Parse("t", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(c.Effective()); err != nil {
		t.Fatalf("validate refused the mixed shape: %v", err)
	}
	r, err := Start(c.Effective(), 64)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(r.Stop)
	if _, ok := r.Workers[0].io.(*workerPort); !ok {
		t.Fatalf("worker io is %T, want *workerPort", r.Workers[0].io)
	}

	fe, err := vhostuser.Connect(sock, vhostuser.FrontendConfig{BufSize: 4096})
	if err != nil {
		t.Fatalf("frontend connect: %v", err)
	}
	t.Cleanup(fe.Close)
	waitConnected(t, r, "vm0")
	return &mixedRig{r: r, fe: fe, sock: sock, wire: openRaw(t, b), wireN: b}
}

func waitConnected(t *testing.T, r *Runner, dev string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if up, ok := r.VhostConnected(dev); ok && up {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the vhost guest never connected")
}

// etherFrame builds dst|src|type|payload, padded to 60.
func etherFrame(dst, src [6]byte, etype uint16, payload []byte) []byte {
	f := make([]byte, 0, 60+len(payload))
	f = append(f, dst[:]...)
	f = append(f, src[:]...)
	f = binary.BigEndian.AppendUint16(f, etype)
	f = append(f, payload...)
	for len(f) < 60 {
		f = append(f, 0)
	}
	return f
}

var (
	vmMAC   = [6]byte{0x02, 0xaa, 0, 0, 0, 0x01}
	wireMAC = [6]byte{0x02, 0xbb, 0, 0, 0, 0x02}
	bcast   = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
)

// TestMixedPortForwardsBothWays: the core claim. A frame from the VM reaches
// the wire, and a frame from the wire reaches the VM, through one worker
// bridging an AF_XDP port and a vhost-user port.
func TestMixedPortForwardsBothWays(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: veth + AF_XDP")
	}
	rig := startMixed(t, "mxa", "", "")

	// VM -> wire: an unknown-unicast frame floods to the only other member.
	pay := []byte("vm-to-wire-0")
	if err := rig.fe.Inject(etherFrame(wireMAC, vmMAC, 0x88b5, pay)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := rig.wire.recvMatch(time.Now().Add(3*time.Second), func(f []byte) bool {
		return bytes.Contains(f, pay)
	})
	if got == nil {
		t.Fatal("the VM's frame never reached the wire")
	}

	// Wire -> VM: the bridge learned nothing about vmMAC yet from this side's
	// point of view? It did -- the flood above taught it. Send TO the VM.
	pay2 := []byte("wire-to-vm-0")
	rig.wire.send(t, etherFrame(vmMAC, wireMAC, 0x88b5, pay2))
	deadline := time.Now().Add(3 * time.Second)
	for {
		frames := rig.fe.Recv(time.Now().Add(200 * time.Millisecond))
		found := false
		for _, f := range frames {
			if bytes.Contains(f, pay2) {
				found = true
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the wire's frame never reached the VM")
		}
	}
}

// TestMixedPortLatencyIsNotTheBlockingRead pins the defect the first draft of
// this shape had: it round-robined the members' BLOCKING Reads, and
// afxdp.Port.Read parks 100ms when its ring is idle -- so with a quiet wire,
// each VM frame waited out the park before anyone looked at the vhost ring.
// The combined wait delivers in microseconds; the park delivered in ~100ms
// steps. The bound sits between the two.
func TestMixedPortLatencyIsNotTheBlockingRead(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: veth + AF_XDP")
	}
	rig := startMixed(t, "mxb", "", "")

	best := time.Hour
	for i := 0; i < 5; i++ {
		pay := []byte(fmt.Sprintf("lat-%d", i))
		start := time.Now()
		if err := rig.fe.Inject(etherFrame(bcast, vmMAC, 0x88b5, pay)); err != nil {
			t.Fatalf("inject: %v", err)
		}
		if rig.wire.recvMatch(start.Add(2*time.Second), func(f []byte) bool {
			return bytes.Contains(f, pay)
		}) == nil {
			t.Fatalf("frame %d never arrived", i)
		}
		if d := time.Since(start); d < best {
			best = d
		}
	}
	// The raw socket's own recv granularity is 100ms (SO_RCVTIMEO ticks), so
	// measure against 50ms: far above the combined wait's real latency, far
	// below a single 100ms park.
	if best > 50*time.Millisecond {
		t.Errorf("best VM->wire delivery took %v: the worker is parking in one member's "+
			"blocking read while the other member has work", best)
	}
}

// TestMixedPortOutputDemux: frames for different members in ONE graph batch
// land on their own ports -- the TX run-splitting by OutputIf.
func TestMixedPortOutputDemux(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: veth + AF_XDP")
	}
	rig := startMixed(t, "mxc", "", "")

	// Teach the bridge both stations.
	rig.fe.Inject(etherFrame(bcast, vmMAC, 0x88b5, []byte("hello-from-vm")))
	rig.wire.send(t, etherFrame(bcast, wireMAC, 0x88b5, []byte("hello-from-wire")))
	time.Sleep(200 * time.Millisecond)

	// Now unicast in both directions, interleaved.
	for i := 0; i < 20; i++ {
		rig.fe.Inject(etherFrame(wireMAC, vmMAC, 0x88b5, []byte(fmt.Sprintf("to-wire-%d", i))))
		rig.wire.send(t, etherFrame(vmMAC, wireMAC, 0x88b5, []byte(fmt.Sprintf("to-vm-%d", i))))
	}
	wireGot, vmGot := 0, 0
	deadline := time.Now().Add(5 * time.Second)
	for (wireGot < 20 || vmGot < 20) && time.Now().Before(deadline) {
		if wireGot < 20 {
			if rig.wire.recvMatch(time.Now().Add(200*time.Millisecond), func(f []byte) bool {
				return bytes.Contains(f, []byte("to-wire-"))
			}) != nil {
				wireGot++
			}
		}
		for _, f := range rig.fe.Recv(time.Now().Add(100 * time.Millisecond)) {
			if bytes.Contains(f, []byte("to-vm-")) {
				vmGot++
			}
		}
	}
	if wireGot < 20 {
		t.Errorf("wire received %d/20 unicasts", wireGot)
	}
	if vmGot < 20 {
		t.Errorf("VM received %d/20 unicasts", vmGot)
	}
}

// TestMixedPortVhostDisconnect: the guest going away must not wedge or crash
// the worker; frames for it are dropped and counted; a NEW guest on the same
// socket resumes service -- the reconnect path is why Wait rebuilds its fd set
// every time (the new device has new kick eventfds).
func TestMixedPortVhostDisconnect(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: veth + AF_XDP")
	}
	rig := startMixed(t, "mxd", "", "")
	rig.fe.Inject(etherFrame(bcast, vmMAC, 0x88b5, []byte("learn-me")))
	time.Sleep(100 * time.Millisecond)

	rig.fe.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if up, _ := rig.r.VhostConnected("vm0"); !up {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the backend never noticed the disconnect")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Traffic toward the dead guest: dropped, not wedged.
	for i := 0; i < 10; i++ {
		rig.wire.send(t, etherFrame(vmMAC, wireMAC, 0x88b5, []byte("to-nobody")))
	}
	time.Sleep(200 * time.Millisecond)

	// A new frontend on the same socket picks up where the old one left.
	fe2, err := vhostuser.Connect(rig.sock, vhostuser.FrontendConfig{})
	if err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	defer fe2.Close()
	waitConnected(t, rig.r, "vm0")
	pay := []byte("after-reconnect")
	if err := fe2.Inject(etherFrame(bcast, vmMAC, 0x88b5, pay)); err != nil {
		t.Fatalf("inject after reconnect: %v", err)
	}
	if rig.wire.recvMatch(time.Now().Add(3*time.Second), func(f []byte) bool {
		return bytes.Contains(f, pay)
	}) == nil {
		t.Fatal("no traffic after the guest reconnected")
	}
}

// TestMixedPortTaggedVLANRouted is the local stand-in for the physical
// failure under investigation: an AF_XDP TRUNK carrying a routed 802.1Q
// subinterface next to a vhost tenant port -- the PE shape (eno2 + vlan 2131
// underlay + vm-tenant). A tagged ARP request to the subinterface's address
// must come back TAGGED: VLAN classification on RX and tag insertion on TX,
// both crossing the mixed port. If this passes locally, tagged control-plane
// loss on the rigs is environmental, not a mixed-port regression.
func TestMixedPortTaggedVLANRouted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: veth + AF_XDP")
	}
	rig := startMixed(t, "mxe", "vlan 2131 { address 10.61.0.1/24; }", "")

	// A tagged ARP who-has 10.61.0.1 from 10.61.0.9.
	senderMAC := [6]byte{0x02, 0xcc, 0, 0, 0, 0x09}
	arp := make([]byte, 0, 64)
	arp = append(arp, bcast[:]...)
	arp = append(arp, senderMAC[:]...)
	arp = binary.BigEndian.AppendUint16(arp, 0x8100) // 802.1Q
	arp = binary.BigEndian.AppendUint16(arp, 2131)   // VID
	arp = binary.BigEndian.AppendUint16(arp, 0x0806) // ARP
	arp = append(arp,
		0, 1, 8, 0, 6, 4, 0, 1) // htype/ptype/hlen/plen/op=request
	arp = append(arp, senderMAC[:]...)
	arp = append(arp, 10, 61, 0, 9)
	arp = append(arp, 0, 0, 0, 0, 0, 0)
	arp = append(arp, 10, 61, 0, 1)
	for len(arp) < 60 {
		arp = append(arp, 0)
	}

	// The kernel untags 802.1Q into skb metadata at receive (vlan
	// acceleration), so the packet socket usually sees the reply UNTAGGED even
	// though it left the router tagged; the tag itself lives in AUXDATA. Match
	// either form -- what this test pins is classification and the reply, and
	// the daemon's own per-subinterface counter below is the tag-path proof.
	isReply := func(f []byte) bool {
		if len(f) < 42 || !bytes.Equal(f[0:6], senderMAC[:]) {
			return false
		}
		et := binary.BigEndian.Uint16(f[12:14])
		arpOff := 14
		if et == 0x8100 {
			if binary.BigEndian.Uint16(f[14:16])&0x0fff != 2131 {
				return false
			}
			et = binary.BigEndian.Uint16(f[16:18])
			arpOff = 18
		}
		return et == 0x0806 && f[arpOff+7] == 2 // ARP op=reply
	}
	var reply []byte
	deadline := time.Now().Add(3 * time.Second)
	for reply == nil && time.Now().Before(deadline) {
		rig.wire.send(t, arp)
		reply = rig.wire.recvMatch(time.Now().Add(400*time.Millisecond), isReply)
	}
	if reply == nil {
		t.Fatal("no ARP reply on the trunk: VLAN classification or TX is broken " +
			"across the mixed port")
	}

	// And the VLAN subinterface's RX counter moved -- the assertion that was
	// ZERO on the physical rigs. If this holds here, the code path is fine.
	var vlanRx uint64
	for _, ws := range rig.r.Stats() {
		for ifID, n := range ws.RxPerIf {
			lif := config.LogicalIf{Device: rig.wireN[:len(rig.wireN)-1] + "a", VLAN: 2131}
			if id, ok := rig.r.IfID(lif); ok && ifID == int(id) {
				vlanRx += n
			}
		}
	}
	if vlanRx == 0 {
		t.Error("the VLAN subinterface's RX counter is zero despite the tagged exchange")
	}
}

// TestMixedPortGSOFromGuest: a TSO super-frame from the guest must leave the
// AF_XDP side as wire-sized segments -- an XSK descriptor carries ONE frame,
// so the graph has to software-segment before that egress. Losing this drops
// the super-frame whole (the afxdp backstop) and TCP from the VM collapses.
func TestMixedPortGSOFromGuest(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: veth + AF_XDP")
	}
	rig := startMixed(t, "mxf", "", "")

	// A 3000-byte TCP payload as one TSO frame, MSS 1000: expect >= 3 segments
	// on the wire, none larger than MSS + headers.
	const mss = 1000
	frame := buildTCPFrame(wireMAC, vmMAC, 3*mss)
	if err := rig.fe.InjectQGSO(0, frame, 1 /* VIRTIO_NET_HDR_GSO_TCPV4 */, mss,
		14+20+20, 14+20); err != nil {
		t.Fatalf("inject gso: %v", err)
	}
	segs := 0
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && segs < 3 {
		f := rig.wire.recvMatch(time.Now().Add(300*time.Millisecond), func(f []byte) bool {
			return len(f) >= 34 && f[12] == 0x08 && f[13] == 0x00 && f[23] == 6 // IPv4+TCP
		})
		if f == nil {
			continue
		}
		if len(f) > 14+20+20+mss+4 {
			t.Fatalf("a %d-byte frame reached the wire: the super-frame was not segmented", len(f))
		}
		segs++
	}
	if segs < 3 {
		t.Errorf("saw %d TCP segments on the wire, want >= 3 (super-frame lost or dropped whole)", segs)
	}
}

// buildTCPFrame builds a minimal valid Ether/IPv4/TCP frame with payLen bytes
// of payload, checksums left for the segmentation path to fix up.
func buildTCPFrame(dst, src [6]byte, payLen int) []byte {
	ipLen := 20 + 20 + payLen
	f := make([]byte, 14+ipLen)
	copy(f[0:6], dst[:])
	copy(f[6:12], src[:])
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ip := f[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], []byte{10, 60, 0, 2})
	copy(ip[16:20], []byte{10, 60, 0, 3})
	tcp := ip[20:]
	binary.BigEndian.PutUint16(tcp[0:2], 12345)
	binary.BigEndian.PutUint16(tcp[2:4], 80)
	tcp[12] = 5 << 4 // data offset
	tcp[13] = 0x10   // ACK
	for i := 0; i < payLen; i++ {
		tcp[20+i] = byte(i)
	}
	return f
}
