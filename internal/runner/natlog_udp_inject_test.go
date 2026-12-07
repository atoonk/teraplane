package runner

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// fakeEgress stands in for the runner: it answers resolveLocalUDPEgress from
// a table and keeps what was injected.
type fakeEgress struct {
	answers  []localUDPEgress // consumed in order; the last one repeats
	resolves int
	injected [][]byte
	inputIfs []uint16
	// accept bounds how many packets a batch takes (the rest are the pool
	// running dry); -1 takes everything. stopped answers as a runner whose
	// workers have exited.
	accept  int
	stopped bool
	batches int
}

func (f *fakeEgress) resolveLocalUDPEgress(dst, source netip.Addr) localUDPEgress {
	f.resolves++
	if len(f.answers) > 1 {
		a := f.answers[0]
		f.answers = f.answers[1:]
		return a
	}
	return f.answers[0]
}

func (f *fakeEgress) InjectLocalFromBatch(pkts []LocalInject) (int, error) {
	f.batches++
	if f.stopped {
		return 0, errDataplaneStopped
	}
	n := 0
	for _, p := range pkts {
		if f.accept >= 0 && n >= f.accept {
			break
		}
		f.injected = append(f.injected, append([]byte(nil), p.IP...))
		f.inputIfs = append(f.inputIfs, p.InputIf)
		n++
	}
	return n, nil
}

func newFakeEgress(answers ...localUDPEgress) *fakeEgress {
	return &fakeEgress{answers: answers, accept: -1}
}

// udpv4Parts pulls the addresses, ports and payload out of a datagram
// buildUDPv4 produced, verifying the checksums on the way.
func udpv4Parts(t *testing.T, b []byte) (src, dst netip.AddrPort, payload []byte) {
	t.Helper()
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != 17 {
		t.Fatalf("not an IPv4/UDP datagram: % x", b[:min(len(b), 28)])
	}
	if got := ipv4Checksum(b[:20]); got != 0 {
		t.Fatalf("IPv4 header checksum does not verify (residual %#x)", got)
	}
	s := netip.AddrFrom4([4]byte(b[12:16]))
	d := netip.AddrFrom4([4]byte(b[16:20]))
	sp := binary.BigEndian.Uint16(b[20:])
	dp := binary.BigEndian.Uint16(b[22:])
	if binary.BigEndian.Uint16(b[24:]) != uint16(len(b)-20) {
		t.Fatalf("UDP length %d for a %d-byte datagram", binary.BigEndian.Uint16(b[24:]), len(b))
	}
	if binary.BigEndian.Uint16(b[26:]) == 0 {
		t.Fatal("UDP checksum absent: a collector on a real NIC may drop it")
	}
	return netip.AddrPortFrom(s, sp), netip.AddrPortFrom(d, dp), b[28:]
}

func ipv4Checksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// TestUDPSenderInjectsWhenTheKernelHasNoNetdev: the collector sits behind a
// port the dataplane owns outright (dpdk on vfio), reached by a specific
// route. The kernel would accept the datagram and send it out the
// management interface; the sender must build it and inject it into the
// forwarding graph instead, from the egress interface's address, and count
// it as sent only then.
func TestUDPSenderInjectsWhenTheKernelHasNoNetdev(t *testing.T) {
	eg := newFakeEgress(localUDPEgress{
		Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"),
		Netdev: false, Default: false, Interface: "eno2.2131", IfID: 7,
	})
	u := newUDPSender("192.0.2.2", 15514, "")
	u.egress = eg
	defer u.close()

	u.send([]byte("<134>1 record one"), time.Now())
	u.send([]byte("<134>1 record two"), time.Now())
	if u.conn != nil {
		t.Fatal("a kernel socket was opened for a collector the kernel cannot reach")
	}
	if len(eg.injected) != 2 {
		t.Fatalf("injected %d datagrams, want 2", len(eg.injected))
	}
	sent, failed, lastErr := u.stats()
	if sent != 2 || failed != 0 || lastErr != "" {
		t.Fatalf("sent=%d failed=%d lastErr=%q, want 2/0/none", sent, failed, lastErr)
	}
	if got := u.transport(); got != "dataplane via eno2.2131" {
		t.Fatalf("transport %q", got)
	}
	src, dst, payload := udpv4Parts(t, eg.injected[0])
	if src.Addr() != netip.MustParseAddr("192.0.2.1") || dst != netip.MustParseAddrPort("192.0.2.2:15514") {
		t.Fatalf("datagram %s -> %s", src, dst)
	}
	if src.Port() < 49152 {
		t.Fatalf("source port %d is not in the dynamic range", src.Port())
	}
	if string(payload) != "<134>1 record one" {
		t.Fatalf("payload %q", payload)
	}
	// Routed in the egress interface's table, not the first owner of the
	// source address: two VRFs may share a gateway address.
	if eg.inputIfs[0] != 7 {
		t.Fatalf("input interface %d, want the resolved egress 7", eg.inputIfs[0])
	}
	// The same source port on every datagram of the sender: an IPFIX
	// collector keys its transport session on it.
	src2, _, _ := udpv4Parts(t, eg.injected[1])
	if src2.Port() != src.Port() {
		t.Fatalf("source port moved %d -> %d within one sender", src.Port(), src2.Port())
	}
	// One resolve served both datagrams: the choice is cached between
	// rechecks, not paid per record.
	if eg.resolves != 1 {
		t.Fatalf("%d resolves for 2 datagrams", eg.resolves)
	}
}

// TestUDPSenderKernelKeepsWhatItCanReach: with the route to the collector on
// a port that still has a kernel netdev (af_xdp, afpacket), or only the
// default route through the dataplane, the kernel socket stays in charge and
// nothing is injected. This is every deployment before the dataplane path
// existed.
func TestUDPSenderKernelKeepsWhatItCanReach(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := c.LocalAddr().(*net.UDPAddr).Port
	for _, tc := range []struct {
		name string
		eg   localUDPEgress
	}{
		// The kernel's socket to 127.0.0.1 sources from 127.0.0.1, which is
		// also what the dataplane would use: same interface, kernel keeps it.
		{"netdev port, same source", localUDPEgress{Status: dataplane.EgressOK, Src: netip.MustParseAddr("127.0.0.1"), Netdev: true, Interface: "veth0"}},
		{"default route only", localUDPEgress{Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"), Netdev: false, Default: true, Interface: "dpdk0"}},
		{"no dataplane route", localUDPEgress{Status: dataplane.EgressNoRoute}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eg := newFakeEgress(tc.eg)
			u := newUDPSender("127.0.0.1", port, "")
			u.egress = eg
			defer u.close()
			u.send([]byte("hello"), time.Now())
			buf := make([]byte, 64)
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			n, _, err := c.ReadFrom(buf)
			if err != nil || string(buf[:n]) != "hello" {
				t.Fatalf("kernel socket did not deliver: %v %q", err, buf[:n])
			}
			if len(eg.injected) != 0 {
				t.Fatal("injected although the kernel could deliver")
			}
			if got := u.transport(); got != "kernel" {
				t.Fatalf("transport %q", got)
			}
		})
	}
}

// TestUDPSenderInjectsWhenTheKernelWouldUseAnotherInterface: the port has a
// kernel netdev (afpacket, af_xdp), but the address the dataplane sends
// from is not the one the kernel's routing picks for the collector, so the
// kernel would send the datagram out some other interface. The dataplane's
// specific route wins and the datagram is injected.
func TestUDPSenderInjectsWhenTheKernelWouldUseAnotherInterface(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := c.LocalAddr().(*net.UDPAddr).Port
	eg := newFakeEgress(localUDPEgress{
		Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"),
		Netdev: true, Interface: "veth0",
	})
	u := newUDPSender("127.0.0.1", port, "")
	u.egress = eg
	defer u.close()
	u.send([]byte("x"), time.Now())
	if len(eg.injected) != 1 {
		t.Fatalf("injected %d, want 1", len(eg.injected))
	}
	if u.conn != nil {
		t.Fatal("the probe socket outlived the decision")
	}
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, err := c.ReadFrom(buf); err == nil {
		t.Fatalf("the kernel socket carried %q as well", buf[:n])
	}
}

// TestUDPSenderInjectsWhenTheKernelRefusesTheSocket: the kernel has no route
// at all to the collector (or cannot bind the source), so dial fails. Before,
// that was a failure counted every five seconds and nothing on the wire; now
// the dataplane's route, default or not, carries it.
func TestUDPSenderInjectsWhenTheKernelRefusesTheSocket(t *testing.T) {
	// 192.0.2.0/24 is TEST-NET-1: no kernel route to it on any sane host,
	// but a host with a default route would still dial it, so pin the
	// source to an address the kernel does not have.
	eg := newFakeEgress(localUDPEgress{
		Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"),
		Netdev: false, Default: true, Owned: true, Interface: "dpdk0",
	})
	u := newUDPSender("192.0.2.2", 4739, "192.0.2.1")
	u.egress = eg
	defer u.close()
	// Pretend the kernel does own the source, so the path is not chosen up
	// front and the dial is what fails: the kernel cannot bind an address
	// it does not have, and that refusal is what hands the datagram to the
	// dataplane.
	defer stubKernelOwnsAddr(true)()
	u.send([]byte("x"), time.Now())
	// Two resolves: choosePath's, which kept the kernel (a default route
	// decides nothing), and injectable's after the dial refused.
	if u.path != udpPathInject || eg.resolves != 2 {
		t.Fatalf("path %v after %d resolves: the dial refusal did not route to the dataplane", u.path, eg.resolves)
	}
	if len(eg.injected) != 1 {
		sent, failed, lastErr := u.stats()
		t.Fatalf("not injected: sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
	}
	src, _, _ := udpv4Parts(t, eg.injected[0])
	if src.Addr() != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("source %s, want the configured 192.0.2.1", src)
	}
	if sent, failed, _ := u.stats(); sent != 1 || failed != 0 {
		t.Fatalf("sent=%d failed=%d", sent, failed)
	}
}

// TestUDPSenderUnresolvedNextHopIsAFailure: an injected datagram toward an
// adjacency ARP has not resolved would be dropped in the graph without a
// trace. The sender waits briefly for the resolution, then counts the
// failure rather than the send.
func TestUDPSenderUnresolvedNextHopIsAFailure(t *testing.T) {
	pending := localUDPEgress{Status: dataplane.EgressPending, Netdev: false, Interface: "dpdk0"}
	eg := newFakeEgress(pending, pending)
	u := newUDPSender("192.0.2.2", 15514, "")
	u.egress = eg
	defer u.close()
	u.send([]byte("x"), time.Now())
	sent, failed, lastErr := u.stats()
	if sent != 0 || failed != 1 || lastErr == "" {
		t.Fatalf("sent=%d failed=%d lastErr=%q, want 0/1/reason", sent, failed, lastErr)
	}
	if len(eg.injected) != 0 {
		t.Fatal("injected toward an unresolved next hop")
	}
	// While it stays unresolved the path is held: the next datagram is a
	// counter, not another wait and not another worker round-trip.
	resolves := eg.resolves
	start := time.Now()
	u.send([]byte("x2"), start)
	if d := time.Since(start); d > udpResolveWait/2 {
		t.Fatalf("a held datagram waited %v", d)
	}
	if eg.resolves != resolves {
		t.Fatal("a held datagram resolved again")
	}
	if _, failed, _ := u.stats(); failed != 2 {
		t.Fatalf("failed=%d, want 2", failed)
	}
	// ARP answers: at the next recheck the datagram goes.
	eg.answers = []localUDPEgress{{Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"), Interface: "dpdk0"}}
	u.send([]byte("y"), time.Now().Add(udpRedialInterval))
	if sent, _, _ := u.stats(); sent != 1 || len(eg.injected) != 1 {
		t.Fatalf("after resolution: sent=%d injected=%d", sent, len(eg.injected))
	}
}

// TestUDPSenderRouteLossFallsBackToTheKernel: the dataplane route to the
// collector goes away (the port is removed from the config); the next
// datagram re-asks and, the kernel now being the only way, uses it.
func TestUDPSenderRouteLossFallsBackToTheKernel(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := c.LocalAddr().(*net.UDPAddr).Port
	eg := newFakeEgress(
		localUDPEgress{Status: dataplane.EgressOK, Src: netip.MustParseAddr("127.0.0.2"), Interface: "dpdk0"}, // first: inject
		localUDPEgress{Status: dataplane.EgressNoRoute},                                                       // recheck: gone
		localUDPEgress{Status: dataplane.EgressNoRoute},
	)
	u := newUDPSender("127.0.0.1", port, "")
	u.egress = eg
	defer u.close()
	now := time.Now()
	u.send([]byte("one"), now)
	if len(eg.injected) != 1 {
		t.Fatal("first datagram not injected")
	}
	u.send([]byte("two"), now.Add(udpRedialInterval)) // the recheck is due
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := c.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "two" {
		t.Fatalf("kernel socket did not deliver after the route loss: %v %q", err, buf[:n])
	}
	if sent, failed, _ := u.stats(); sent != 2 || failed != 0 {
		t.Fatalf("sent=%d failed=%d", sent, failed)
	}
}

// TestUDPSenderManagementSourcePinsTheKernel: `source` set to an address the
// dataplane does not own (the management interface's) is the operator
// saying which way to go. The resolve reports no dataplane path for it and
// the kernel socket, bound to that address, carries the datagram.
func TestUDPSenderManagementSourcePinsTheKernel(t *testing.T) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := c.LocalAddr().(*net.UDPAddr).Port
	eg := newFakeEgress(localUDPEgress{Status: dataplane.EgressNoRoute, Owned: false})
	u := newUDPSender("127.0.0.1", port, "127.0.0.1")
	u.egress = eg
	defer u.close()
	u.send([]byte("mgmt"), time.Now())
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, from, err := c.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "mgmt" {
		t.Fatalf("kernel socket did not deliver: %v %q", err, buf[:n])
	}
	if from.(*net.UDPAddr).IP.String() != "127.0.0.1" {
		t.Fatalf("source %s, want the pinned 127.0.0.1", from)
	}
	if len(eg.injected) != 0 || u.transport() != "kernel" {
		t.Fatalf("injected=%d transport=%q", len(eg.injected), u.transport())
	}
}

// stubKernelOwnsAddr makes every address the kernel's, or none, for the
// duration of a test; the returned func restores the real check.
func stubKernelOwnsAddr(owns bool) func() {
	real := kernelOwnsAddr
	kernelOwnsAddr = func(netip.Addr) bool { return owns }
	return func() { kernelOwnsAddr = real }
}

// TestUDPSenderNextHopThatDiesLaterIsAFailure: the collector resolved once
// and records flowed; then its host went away and the neighbour entry fell
// back to incomplete. The cached source must not have the next datagram
// injected toward an adjacency the dataplane just reported unresolved, and
// counted sent: the recheck that sees Pending clears the cache, the datagram
// waits, fails, and holds. This is the shape a QA run found, with the old
// kernel path reporting EHOSTUNREACH for the same outage.
func TestUDPSenderNextHopThatDiesLaterIsAFailure(t *testing.T) {
	ok := localUDPEgress{Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"), Interface: "dpdk0"}
	pending := localUDPEgress{Status: dataplane.EgressPending, Interface: "dpdk0"}
	eg := newFakeEgress(ok, pending)
	u := newUDPSender("192.0.2.2", 15514, "")
	u.egress = eg
	defer u.close()
	now := time.Now()
	u.send([]byte("alive"), now)
	if len(eg.injected) != 1 {
		t.Fatal("first datagram not injected")
	}
	u.send([]byte("dead"), now.Add(udpRedialInterval)) // the recheck sees Pending
	if len(eg.injected) != 1 {
		t.Fatalf("injected %d: a datagram went toward an unresolved next hop", len(eg.injected))
	}
	sent, failed, lastErr := u.stats()
	if sent != 1 || failed != 1 || lastErr == "" {
		t.Fatalf("sent=%d failed=%d lastErr=%q, want 1/1/reason", sent, failed, lastErr)
	}
	if u.path != udpPathInject {
		t.Fatalf("path %v: a pending next hop is not a reason to leave the dataplane", u.path)
	}
}

// TestUDPSenderPinnedSourceNeverFallsBackToTheKernel: `source` is an address
// only the dataplane owns, the documented way to pick a VRF. When that table
// loses its route the kernel is not an alternative (it cannot bind the
// source), so the loss is counted as the failure it is, with the reason, and
// the sender stays where it was for the route's return.
func TestUDPSenderPinnedSourceNeverFallsBackToTheKernel(t *testing.T) {
	defer stubKernelOwnsAddr(false)()
	ok := localUDPEgress{Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"), Owned: true, Interface: "wan2"}
	gone := localUDPEgress{Status: dataplane.EgressNoRoute, Owned: true}
	eg := newFakeEgress(ok, gone, gone, gone)
	u := newUDPSender("192.0.2.2", 15514, "192.0.2.1")
	u.egress = eg
	defer u.close()
	now := time.Now()
	u.send([]byte("one"), now)
	if len(eg.injected) != 1 || !u.pinned {
		t.Fatalf("injected=%d pinned=%v", len(eg.injected), u.pinned)
	}
	u.send([]byte("two"), now.Add(udpRedialInterval))
	u.send([]byte("three"), now.Add(udpRedialInterval+time.Second))
	if len(eg.injected) != 1 || u.conn != nil {
		t.Fatalf("injected=%d conn=%v: a pinned sender tried another way", len(eg.injected), u.conn != nil)
	}
	sent, failed, lastErr := u.stats()
	if sent != 1 || failed != 2 || lastErr != "dataplane: no route to the collector" {
		t.Fatalf("sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
	}
	// The route comes back: the next recheck resumes without a restart.
	eg.answers = []localUDPEgress{ok}
	u.send([]byte("four"), now.Add(2*udpRedialInterval))
	if len(eg.injected) != 2 {
		t.Fatal("the returned route was not used")
	}
}

// TestUDPSenderStoppedDataplaneIsNotTheKernel: at shutdown the workers exit
// before the attribution log drains its release records. A resolve then
// answers nothing; that must keep the sender on the dataplane and count the
// records as failed, not hand them to a kernel socket that would send them
// out the management interface, which is the defect this path exists to
// close.
func TestUDPSenderStoppedDataplaneIsNotTheKernel(t *testing.T) {
	ok := localUDPEgress{Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"), Interface: "dpdk0"}
	eg := newFakeEgress(ok, localUDPEgress{Status: dataplane.EgressStopped})
	u := newUDPSender("192.0.2.2", 15514, "")
	u.egress = eg
	defer u.close()
	now := time.Now()
	u.send([]byte("one"), now)
	eg.stopped = true
	u.send([]byte("release"), now.Add(udpRedialInterval))
	if u.conn != nil || u.path != udpPathInject {
		t.Fatalf("conn=%v path=%v: the stopped dataplane sent the sender to the kernel", u.conn != nil, u.path)
	}
	sent, failed, lastErr := u.stats()
	if sent != 1 || failed != 1 || lastErr != "dataplane: dataplane stopped" {
		t.Fatalf("sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
	}
}

// TestUDPSenderCountsWhatTheGraphAccepted: the graph takes a batch only as
// far as its buffer pool allows. What it did not take is not sent.
func TestUDPSenderCountsWhatTheGraphAccepted(t *testing.T) {
	eg := newFakeEgress(localUDPEgress{Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"), Interface: "dpdk0"})
	eg.accept = 2
	u := newUDPSender("192.0.2.2", 15514, "")
	u.egress = eg
	defer u.close()
	now := time.Now()
	for _, b := range []string{"a", "b", "c"} {
		u.queue([]byte(b), now)
	}
	u.flush()
	if eg.batches != 1 {
		t.Fatalf("%d round-trips for one batch", eg.batches)
	}
	sent, failed, lastErr := u.stats()
	if sent != 2 || failed != 1 || lastErr != "dataplane: buffer pool exhausted" {
		t.Fatalf("sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
	}
}

// TestUDPSenderNoAddressHoldsThePath: an egress interface with no address
// in the collector's family cannot source a datagram. That is one failure
// per interval, not a worker round-trip per record.
func TestUDPSenderNoAddressHoldsThePath(t *testing.T) {
	eg := newFakeEgress(localUDPEgress{Status: dataplane.EgressOK, Interface: "dpdk0"})
	u := newUDPSender("192.0.2.2", 15514, "")
	u.egress = eg
	defer u.close()
	now := time.Now()
	for i := 0; i < 10; i++ {
		u.send([]byte("x"), now.Add(time.Duration(i)*time.Millisecond))
	}
	if eg.resolves > 2 {
		t.Fatalf("%d resolves for 10 records on an interface with no address", eg.resolves)
	}
	if sent, failed, lastErr := u.stats(); sent != 0 || failed != 10 || lastErr == "" {
		t.Fatalf("sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
	}
}

// TestUDPSenderWaitsForTheFIBOnce: the first decision after Start may land
// before the engine has installed any route. The sender waits for that
// rather than reading "no route" off an empty table and sending the first
// records (an IPFIX template among them) out the management interface.
func TestUDPSenderWaitsForTheFIBOnce(t *testing.T) {
	notReady := localUDPEgress{Status: dataplane.EgressNotReady}
	ok := localUDPEgress{Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"), Interface: "dpdk0"}
	eg := newFakeEgress(notReady, notReady, notReady, ok)
	u := newUDPSender("192.0.2.2", 15514, "")
	u.egress = eg
	defer u.close()
	u.send([]byte("template"), time.Now())
	if len(eg.injected) != 1 || u.conn != nil {
		sent, failed, lastErr := u.stats()
		t.Fatalf("injected=%d conn=%v sent=%d failed=%d lastErr=%q", len(eg.injected), u.conn != nil, sent, failed, lastErr)
	}
}

// TestUDPSenderFirstSendOnAStoppedDataplaneStaysOffTheKernel: a collector
// whose first record is drained at shutdown has no path yet. The kernel is
// not a default to fall into there: a socket might carry the record out the
// management interface, which is the misdelivery this path exists to stop.
func TestUDPSenderFirstSendOnAStoppedDataplaneStaysOffTheKernel(t *testing.T) {
	eg := newFakeEgress(localUDPEgress{Status: dataplane.EgressStopped})
	eg.stopped = true
	u := newUDPSender("192.0.2.2", 15514, "")
	u.egress = eg
	defer u.close()
	u.send([]byte("release"), time.Now())
	if u.conn != nil || u.path != udpPathInject {
		t.Fatalf("conn=%v path=%v: a stopped dataplane sent the first record to the kernel", u.conn != nil, u.path)
	}
	if sent, failed, lastErr := u.stats(); sent != 0 || failed != 1 || lastErr != "dataplane: dataplane stopped" {
		t.Fatalf("sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
	}
}

// TestUDPSenderAnUnprogrammedFIBIsNotTheKernel: the exporters start inside
// Runner.Start, before the workers and before the engine's first
// ApplyRoutes. On DPDK that gap is the EAL's start-up, seconds long on an
// X550, and outlasts the one wait for the FIB. The IPFIX templates sent in it
// went to a kernel socket, which routed them out the management port and
// counted them sent; the collector behind the vfio port then decoded nothing
// until the next template interval. Found on the Ashburn X550 pair. The
// templates must fail where they are, and the sender decide once the FIB can
// answer, here for the kernel because the collector is on loopback.
func TestUDPSenderAnUnprogrammedFIBIsNotTheKernel(t *testing.T) {
	defer func(w time.Duration) { udpReadyWait = w }(udpReadyWait)
	udpReadyWait = 20 * time.Millisecond
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	port := c.LocalAddr().(*net.UDPAddr).Port
	eg := newFakeEgress(localUDPEgress{Status: dataplane.EgressNotReady})
	u := newUDPSender("127.0.0.1", port, "")
	u.egress = eg
	defer u.close()
	now := time.Now()
	u.send([]byte("templates"), now)
	if u.conn != nil || u.path == udpPathKernel {
		t.Fatalf("conn=%v path=%v: an unprogrammed FIB handed the datagram to the kernel", u.conn != nil, u.path)
	}
	if sent, failed, lastErr := u.stats(); sent != 0 || failed != 1 || lastErr != "dataplane: the FIB is not programmed yet" {
		t.Fatalf("sent=%d failed=%d lastErr=%q", sent, failed, lastErr)
	}
	// The FIB is programmed and has no route to the collector: the kernel's.
	eg.answers = []localUDPEgress{{Status: dataplane.EgressNoRoute}}
	u.send([]byte("records"), now.Add(time.Millisecond))
	if u.path != udpPathKernel {
		t.Fatalf("path %v once the FIB answered: the sender did not ask again", u.path)
	}
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := c.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "records" {
		t.Fatalf("the loopback collector got %q, %v", buf[:n], err)
	}
}

// TestIPFIXSinkReteachesTemplatesThatFailed: the attribution log's IPFIX
// templates go out as the exporter starts, which on a DPDK port is before the
// FIB is programmed. On the X550 that booked a failure per idle tick for the
// whole EAL start-up (82 of them) against a collector that was fine, and
// once the route existed the templates were only re-sent on the template
// interval, so the collector held data sets it could not decode. Now an
// unprogrammed FIB books nothing and leaves the templates due; a template
// send that genuinely failed (an unresolved next hop) leaves them due too;
// and the first write that can reach the collector teaches it first.
func TestIPFIXSinkReteachesTemplatesThatFailed(t *testing.T) {
	defer func(w time.Duration) { udpReadyWait = w }(udpReadyWait)
	udpReadyWait = time.Millisecond
	eg := newFakeEgress(localUDPEgress{Status: dataplane.EgressNotReady})
	s := newIPFIXSink(config.NATCollector{Address: "192.0.2.2", Format: "ipfix"}, 1, time.Now())
	s.sender.egress = eg
	defer s.Close()
	for i := 0; i < 5; i++ {
		s.Tick()
	}
	if sent, failed, _ := s.sender.stats(); sent != 0 || failed != 0 || len(eg.injected) != 0 {
		t.Fatalf("sent=%d failed=%d injected=%d: nothing should be attempted before the FIB is programmed", sent, failed, len(eg.injected))
	}
	// The FIB is up; the collector's next hop does not answer yet.
	eg.answers = []localUDPEgress{{Status: dataplane.EgressPending, Src: netip.MustParseAddr("192.0.2.1"), Interface: "dpdk0"}}
	s.Tick()
	if _, failed, _ := s.sender.stats(); failed == 0 || len(eg.injected) != 0 {
		t.Fatalf("failed=%d injected=%d: the templates to an unresolved next hop should have failed", failed, len(eg.injected))
	}
	eg.answers = []localUDPEgress{{Status: dataplane.EgressOK, Src: netip.MustParseAddr("192.0.2.1"), Interface: "dpdk0"}}
	s.sender.injectHoldUntil = time.Time{} // the test is about what follows the hold-down
	s.Write(nil)
	if len(eg.injected) != 1 {
		t.Fatalf("injected %d datagrams once the next hop answered, want the templates", len(eg.injected))
	}
	_, _, payload := udpv4Parts(t, eg.injected[0])
	if len(payload) < 18 || binary.BigEndian.Uint16(payload[16:18]) != 2 {
		t.Fatalf("the first datagram after recovery is not a template set: % x", payload[:min(len(payload), 20)])
	}
	s.Write(nil)
	if len(eg.injected) != 1 {
		t.Fatal("templates re-sent again although the last send went out")
	}
}
