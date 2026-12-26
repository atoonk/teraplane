package memif

// Phase 2 of the robustness program (docs/DESIGN-ROBUSTNESS.md): the memif peer
// is a SEPARATE, UNTRUSTED process. A hostile or buggy peer must not crash,
// hang, corrupt, or leak the master. These tests speak the wire protocol
// directly (and tamper a well-formed Peer's descriptors) to drive each attack
// the audit found, asserting the master rejects it cleanly — no panic
// (Port.Panics() stays 0, i.e. the ROOT fix rejected it, not just the recover
// backstop), no out-of-bounds access, no leak.

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/shmguard"
	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/robustness"
)

// rawDial connects to the master and consumes the HELLO, returning the control
// conn positioned to send INIT.
// msgType is msgTypeOf for a buffer that may be short or nil, which is what
// recv returns on an error. The production decoder is deliberately strict --
// its callers length-check first (see the short-control-message guard) -- so
// the tolerance lives here, where failure paths print diagnostics.
func msgType(b []byte) MsgType {
	if len(b) < 2 {
		return MsgType(0xffff)
	}
	return msgTypeOf(b)
}

func rawDial(t *testing.T, sock string) *msgConn {
	t.Helper()
	fd, err := dialSeqpacket(sock)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	mc := &msgConn{fd: fd}
	buf, _, err := mc.recv()
	// msgType, not msgTypeOf: on an error recv returns a NIL buffer, and the
	// failure message evaluated the decoder on it -- so a connection the master
	// dropped surfaced as a panic in the helper instead of the diagnostic it
	// was trying to print.
	if err != nil || msgType(buf) != MsgHello {
		t.Fatalf("expected hello, got %v (%v)", msgType(buf), err)
	}
	return mc
}

func doInit(t *testing.T, mc *msgConn, id uint32) {
	t.Helper()
	if err := mc.send((&Init{Version: Version, ID: id, Mode: ModeEthernet}).encode(), -1); err != nil {
		t.Fatalf("send init: %v", err)
	}
	if buf, _, err := mc.recv(); err != nil || msgType(buf) != MsgAck {
		// The master says WHY when it refuses: print it rather than the bare
		// message type, which says only that something went wrong.
		reason := ""
		if len(buf) >= MsgSize && msgType(buf) == MsgDisconnect {
			reason = ": " + decodeDisconnect(buf).Reason
		}
		t.Fatalf("expected ack, got %v%s (%v)", msgType(buf), reason, err)
	}
}

func hostileMemfd(t *testing.T, size int) int {
	t.Helper()
	fd, err := unix.MemfdCreate("hostile", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatalf("memfd: %v", err)
	}
	if err := unix.Ftruncate(fd, int64(size)); err != nil {
		t.Fatalf("ftruncate: %v", err)
	}
	if err := shmguard.Seal(fd); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	return fd
}

// expectRejected asserts the master rejected the last message: it sends a
// Disconnect (or drops the socket) and never panics.
func expectRejected(t *testing.T, mc *msgConn, p *Port) {
	t.Helper()
	buf, fd, err := mc.recv()
	if fd >= 0 {
		unix.Close(fd)
	}
	if err == nil && msgTypeOf(buf) != MsgDisconnect {
		t.Fatalf("expected disconnect or EOF, got %v", msgTypeOf(buf))
	}
	settle()
	if n := p.Panics(); n != 0 {
		t.Fatalf("master recovered %d panic(s) — the root fix should reject cleanly, not panic", n)
	}
}

func settle() { time.Sleep(20 * time.Millisecond) }

func waitDisconnected(t *testing.T, port *Port) {
	t.Helper()
	deadline := time.Now().Add(connectDeadline)
	for time.Now().Before(deadline) {
		if !port.Connected() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("peer never disconnected")
}

// --- control-message attacks -------------------------------------------------

func TestHostileShortControlMessage(t *testing.T) {
	p := openMaster(t, "hostile-short", 0)
	mc := rawDial(t, p.Socket())
	// a 2-byte datagram: msgTypeOf reads b[0:2]; the decoders would read far
	// past it. The length guard must reject before any decode.
	if err := mc.send([]byte{byte(MsgInit), 0}, -1); err != nil {
		t.Fatalf("send: %v", err)
	}
	expectRejected(t, mc, p)
	mc.close()
	// the accept loop must still be alive for the next peer.
	pr := connectPeer(t, p.Socket(), 0)
	waitConnected(t, p)
	pr.Close()
}

func TestHostileOversizeRegion(t *testing.T) {
	p := openMaster(t, "hostile-region", 0)

	// (a) claimed size far exceeds the backing fd → would SIGBUS on access.
	mc := rawDial(t, p.Socket())
	doInit(t, mc, 0)
	fd := hostileMemfd(t, 4096)
	if err := mc.send((&AddRegion{Index: 0, Size: 1 << 20}).encode(), fd); err != nil {
		t.Fatalf("send add_region: %v", err)
	}
	unix.Close(fd)
	expectRejected(t, mc, p)
	mc.close()

	// (b) size beyond the hard cap.
	mc2 := rawDial(t, p.Socket())
	doInit(t, mc2, 0)
	fd2 := hostileMemfd(t, 4096)
	if err := mc2.send((&AddRegion{Index: 0, Size: MaxRegionSize + 1}).encode(), fd2); err != nil {
		t.Fatalf("send add_region: %v", err)
	}
	unix.Close(fd2)
	expectRejected(t, mc2, p)
	mc2.close()
}

func TestHostileRingOffset(t *testing.T) {
	p := openMaster(t, "hostile-ring", 0)
	mc := rawDial(t, p.Socket())
	doInit(t, mc, 0)

	const regionSize = 1 << 16
	fd := hostileMemfd(t, regionSize)
	if err := mc.send((&AddRegion{Index: 0, Size: regionSize}).encode(), fd); err != nil {
		t.Fatalf("send add_region: %v", err)
	}
	unix.Close(fd)
	if buf, _, err := mc.recv(); err != nil || msgTypeOf(buf) != MsgAck {
		t.Fatalf("region not acked: %v %v", msgTypeOf(buf), err)
	}
	// ring offset at the very end of the region → header + descriptors run off
	// the mapping. Must be rejected before finalize reads the cookie.
	evfd, _ := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err := mc.send((&AddRing{S2M: true, Index: 0, Region: 0, Offset: regionSize - 8, Log2RingSize: 8}).encode(), evfd); err != nil {
		t.Fatalf("send add_ring: %v", err)
	}
	unix.Close(evfd)
	expectRejected(t, mc, p)
	mc.close()
}

// --- descriptor attacks (well-formed handshake, then a poisoned descriptor) --

// hostileS2M publishes an S2M descriptor pointing outside any region — a
// hostile "here is a received packet at <garbage>".
func (pr *Peer) hostileS2M(reg uint16, off, ln uint32) {
	slot := pr.q[0].s2mHead
	pr.q[0].s2m.setDesc(slot, reg, off, ln, 0)
	pr.q[0].s2mHead++
	pr.q[0].s2m.storeHeadFlags(pr.q[0].s2mHead, 0)
}

// hostileM2S poisons a donated M2S descriptor (a buffer the master will write a
// forwarded packet into) to point outside any region.
func (pr *Peer) hostileM2S(slot, reg uint16, off uint32) {
	pr.q[0].m2s.setDesc(slot, reg, off, uint32(pr.bufSize), 0)
}

func TestHostileDescriptorRead(t *testing.T) {
	p := openMaster(t, "hostile-rx", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitConnected(t, p)

	// point a "received" descriptor way past the region, and one at a bad region.
	pr.hostileS2M(0, 1<<28, 64)
	pr.hostileS2M(99, 0, 64)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	var f dataplane.Frame
	// must not panic (no forwardOnce recover on this test goroutine) or OOB-read.
	p.Read(dp, &f, 64)
	if p.Panics() != 0 {
		t.Fatal("hostile RX descriptor caused a recovered panic")
	}
	// A descriptor pointing nowhere usable yields no packet at all, and says so.
	// It used to produce a zero-length buffer, which travelled into the graph as
	// if it were a packet the peer had sent.
	if f.N != 0 {
		for i := 0; i < f.N; i++ {
			if l := dp.Pool.Meta(f.Buffers[i]).Length; l != 0 {
				t.Fatalf("bogus descriptor yielded a %d-byte buffer, want none", l)
			}
		}
		t.Errorf("bogus descriptors produced %d buffers, want none", f.N)
	}
	if p.RxDrops() == 0 {
		t.Error("nothing was counted for the refused descriptors: an operator " +
			"watching a peer send garbage sees a silent interface")
	}
	pr.Close()
}

func TestHostileDescriptorWrite(t *testing.T) {
	p := openMaster(t, "hostile-tx", 0)
	pr := connectPeer(t, p.Socket(), 0)
	waitConnected(t, p)

	// poison the first two donated M2S buffers the master will write into.
	pr.hostileM2S(0, 0, 1<<28)
	pr.hostileM2S(1, 77, 0)

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	var f dataplane.Frame
	for i := 0; i < 2; i++ {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool alloc")
		}
		copy(dp.Pool.Data(id)[dataplane.Headroom:], []byte{0xde, 0xad, 0xbe, 0xef})
		dp.Pool.Meta(id).Reset(dataplane.Headroom, 4, 0)
		f.Buffers[f.N] = id
		f.N++
	}
	// must not OOB-write into unmapped memory; the poisoned descriptors are
	// skipped and their frames dropped.
	p.Write(dp, &f)
	if p.Panics() != 0 {
		t.Fatal("hostile TX descriptor caused a recovered panic")
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak after hostile TX: NumFree %d != Cap %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
	pr.Close()
}

// --- lifecycle: reconnect churn and aborted handshakes must not leak ----------

func TestReconnectChurnNoLeak(t *testing.T) {
	p := openMaster(t, "churn", 0)
	// warm up one cycle so first-time allocations (buffers, maps) don't count.
	connectPeer(t, p.Socket(), 0).Close()
	waitDisconnected(t, p)

	base := robustness.Take()
	for i := 0; i < 40; i++ {
		pr, err := Connect(PeerConfig{Socket: p.Socket(), ID: 0, Mode: ModeEthernet, Log2RingSize: 8})
		if err != nil {
			t.Fatalf("cycle %d connect: %v", i, err)
		}
		waitConnected(t, p)
		pr.Close()
		waitDisconnected(t, p)
	}
	if d := robustness.Take().Since(base); d.Leaked(2, 2) {
		t.Fatalf("reconnect churn leaked: %s (retired conns / eventfds / goroutines not reclaimed)", d)
	}
}

func TestAbortedHandshakeNoLeak(t *testing.T) {
	p := openMaster(t, "aborted", 0)
	base := robustness.Take()
	for i := 0; i < 40; i++ {
		mc := rawDial(t, p.Socket())
		doInit(t, mc, 0)
		// map a real region + ring, then abort with garbage — the master has
		// mmapped and opened an eventfd it must free on the error path.
		const regionSize = 1 << 16
		fd := hostileMemfd(t, regionSize)
		mc.send((&AddRegion{Index: 0, Size: regionSize}).encode(), fd)
		unix.Close(fd)
		mc.recv() // ack
		evfd, _ := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		mc.send((&AddRing{S2M: true, Index: 0, Region: 0, Offset: 0, Log2RingSize: 8}).encode(), evfd)
		unix.Close(evfd)
		mc.recv()                       // ack
		mc.send([]byte{0xff, 0xff}, -1) // garbage → handshake errors after mapping
		mc.recv()                       // disconnect/EOF
		mc.close()
		settle()
	}
	if d := robustness.Take().Since(base); d.Leaked(2, 2) {
		t.Fatalf("aborted handshakes leaked: %s (partial conn regions/eventfds not freed)", d)
	}
	if p.Panics() != 0 {
		t.Fatalf("aborted handshakes recovered %d panic(s)", p.Panics())
	}
}
