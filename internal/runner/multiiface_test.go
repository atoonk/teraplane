package runner

// The mixed-driver shapes of the multi-interface topology (multiiface.go):
// interfaces that do not agree on a driver or a queue count, in one bridge
// domain, with traffic. The single-driver structural proofs are in
// multiiface_afxdp_test.go and multiiface_vhost_test.go.

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/pktio"
	"github.com/atoonk/teraplane/internal/robustness"
)

// udpFrame builds an Ethernet/IPv4/UDP frame whose source port is sport:
// the flow dissector hashes the 5-tuple, so distinct ports spread over the
// sender's transmit queues, which on a veth are the receiver's queues.
func udpFrame(dst, src [6]byte, sport uint16, payload []byte) []byte {
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+8+len(payload)))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:], []byte{10, 9, 0, 1})
	copy(ip[16:], []byte{10, 9, 0, 2})
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:], sport)
	binary.BigEndian.PutUint16(udp[2:], 5555)
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(payload)))
	return etherFrame(dst, src, 0x0800, append(append(ip, udp...), payload...))
}

// TestMultiIfaceMixedDrivers: a 4-queue AF_XDP interface bridged with a
// single-queue AF_PACKET one. The planner gives the AF_PACKET side one
// receive queue (worker 0's) and four transmit queues, so workers 1-3 hold a
// transmit-only port on it -- the shape a router with a 100G NIC beside a
// 1G one takes, and the one no per-driver port set could build. Asserts the
// ownership shape, then that frames cross in both directions, including
// frames the kernel steers to the AF_XDP queues workers 1-3 own, which can
// only leave through their transmit-only AF_PACKET ports.
func TestMultiIfaceMixedDrivers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths and AF_XDP/AF_PACKET sockets")
	}
	if !pktioAFPacketEnabled() {
		t.Skip("AFPACKET_PKTIO=0: the native afpacket backend has no multi-queue transmit")
	}
	defer robustness.LockE2E()()
	xdp := mqVeths(t, "mixx", 1, 4)[0]
	xdpPeer := xdp + "p"
	afp, afpPeer := "mixa", "mixap"
	exec.Command("ip", "link", "del", afp).Run()
	if out, err := exec.Command("ip", "link", "add", afp, "type", "veth", "peer", "name", afpPeer).CombinedOutput(); err != nil {
		t.Fatalf("veth: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", afp).Run() })
	for _, n := range []string{afp, afpPeer} {
		exec.Command("ip", "link", "set", n, "up").Run()
		exec.Command("ethtool", "-K", n, "tx", "off", "rx", "off").Run()
	}

	conf := fmt.Sprintf(`system { hostname t; }
bridge-domains { tenant { } }
interfaces {
    %s { driver afpacket; bridge-domain tenant; }
    %s { driver afxdp; generic; queues 4; bridge-domain tenant; }
}
routing { table main { } }
`, afp, xdp)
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
	defer r.Stop()

	// Sorted interface order: the AF_PACKET port is 0, AF_XDP is 1.
	afpIdx, xdpIdx := 0, 1
	if len(r.Workers) != 4 {
		t.Fatalf("workers = %d, want 4 (the widest interface's queue count)", len(r.Workers))
	}
	txSeen := map[*pktio.Port]int{}
	for k, w := range r.Workers {
		mp, ok := w.io.(*workerPort)
		if !ok {
			t.Fatalf("worker %d io is %T, want *workerPort", k, w.io)
		}
		if len(mp.ports) != 2 {
			t.Fatalf("worker %d transmits on %d ports, want 2", k, len(mp.ports))
		}
		pm, ok := mp.ports[afpIdx].(pktioMember)
		if !ok {
			t.Fatalf("worker %d: port %d is %T, want the AF_PACKET member", k, afpIdx, mp.ports[afpIdx])
		}
		if pm.Port.Port != uint16(afpIdx) || pm.Queue() != k {
			t.Errorf("worker %d: AF_PACKET port carries id %d queue %d, want %d/%d",
				k, pm.Port.Port, pm.Queue(), afpIdx, k)
		}
		if prev, dup := txSeen[pm.Port]; dup {
			t.Fatalf("workers %d and %d transmit on the same AF_PACKET port: two writers on one socket", prev, k)
		}
		txSeen[pm.Port] = k
		if _, ok := mp.ports[xdpIdx].(afxdpMember); !ok {
			t.Fatalf("worker %d: port %d is %T, want the AF_XDP member", k, xdpIdx, mp.ports[xdpIdx])
		}
		wantRx := 1 // its AF_XDP queue
		if k == 0 {
			wantRx = 2 // plus the one AF_PACKET receive queue
		}
		if len(mp.rx) != wantRx {
			t.Fatalf("worker %d sweeps %d queues, want %d", k, len(mp.rx), wantRx)
		}
		if k == 0 && !pm.Receives() {
			t.Errorf("worker 0's AF_PACKET port has no receive queue")
		}
		if k > 0 && pm.Receives() {
			t.Errorf("worker %d's AF_PACKET port receives: the one receive queue belongs to worker 0", k)
		}
		if k > 0 && mp.spinning {
			t.Errorf("worker %d spins although every member it sweeps has a descriptor", k)
		}
	}
	// The AF_PACKET port is GSO-enabled and its mask follows the netdev's
	// transmit offloads (`ethtool -K tx off` above took TSO with it, so the
	// TCP bits are off here and only USO remains); the transmit-only ports
	// on workers 1-3 must carry whatever the netdev segments whole.
	if want := afpacketGSOTypes(afp, true); r.portGSO[afpIdx] != want || want == 0 {
		t.Errorf("AF_PACKET port GSO mask = %#x, want %#x (the netdev's own segmentation offloads, non-zero)",
			r.portGSO[afpIdx], want)
	}
	if r.portGSO[xdpIdx] != 0 {
		t.Errorf("AF_XDP port GSO flag is true: an XSK socket sends one frame per packet")
	}

	xdpSock := openRaw(t, xdpPeer)
	afpSock := openRaw(t, afpPeer)
	hostA := [6]byte{0x02, 0xa0, 0, 0, 0, 0x01} // behind AF_PACKET
	hostX := [6]byte{0x02, 0xb0, 0, 0, 0, 0x02} // behind AF_XDP
	seenAt := func(dst [6]byte, sport uint16) func([]byte) bool {
		return func(b []byte) bool {
			if len(b) < 14+20+8 || binary.BigEndian.Uint16(b[12:]) != 0x0800 {
				return false
			}
			var d [6]byte
			copy(d[:], b[:6])
			return d == dst && binary.BigEndian.Uint16(b[34:]) == sport
		}
	}

	// AF_PACKET -> AF_XDP: unknown unicast floods across the domain.
	afpSock.send(t, udpFrame(hostX, hostA, 40000, []byte("a-to-x")))
	if got := xdpSock.recvMatch(time.Now().Add(3*time.Second), seenAt(hostX, 40000)); got == nil {
		t.Fatal("a frame from the AF_PACKET side never reached the AF_XDP peer")
	}

	// AF_XDP -> AF_PACKET, 64 flows: the kernel spreads them over the four
	// queues, so most leave through a transmit-only port on workers 1-3.
	const flows = 64
	for i := 0; i < flows; i++ {
		xdpSock.send(t, udpFrame(hostA, hostX, 50000+uint16(i), []byte("x-to-a")))
	}
	got := 0
	deadline := time.Now().Add(5 * time.Second)
	for got < flows && time.Now().Before(deadline) {
		if afpSock.recvMatch(deadline, func(b []byte) bool {
			if len(b) < 14+20+8 || binary.BigEndian.Uint16(b[12:]) != 0x0800 {
				return false
			}
			var d [6]byte
			copy(d[:], b[:6])
			sp := binary.BigEndian.Uint16(b[34:])
			return d == hostA && sp >= 50000 && sp < 50000+flows
		}) != nil {
			got++
		}
	}
	if got != flows {
		t.Fatalf("%d of %d flows reached the AF_PACKET peer", got, flows)
	}
	active := 0
	for _, ws := range r.Stats() {
		if ws.RxPerIf[xdpIdx] > 0 {
			active++
		}
	}
	if active < 2 {
		t.Fatalf("%d workers received on the AF_XDP side; 64 flows over 4 queues should have reached "+
			"several, and only then has a transmit-only AF_PACKET port carried traffic", active)
	}
	t.Logf("%d workers forwarded AF_XDP -> AF_PACKET traffic", active)
}
