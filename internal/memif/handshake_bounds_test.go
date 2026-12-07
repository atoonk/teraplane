package memif

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/robustness"
	"golang.org/x/sys/unix"
)

// TestHandshakeRingCountIsBounded: a peer that never says CONNECT can keep
// sending ADD_RING, and each one hands the master an eventfd it holds for the
// life of the connection. Nothing counted them, so one peer could walk the
// daemon into its file-descriptor limit before the handshake ever completed --
// and a router that cannot open a file descriptor cannot open a socket, accept
// a management connection, or bring up a port.
func TestHandshakeRingCountIsBounded(t *testing.T) {
	p := openMaster(t, "ringflood", 0)
	mc := rawDial(t, p.Socket())
	defer mc.close()
	doInit(t, mc, 0)

	const regionSize = 1 << 16
	rfd := hostileMemfd(t, regionSize)
	if err := mc.send((&AddRegion{Index: 0, Size: regionSize}).encode(), rfd); err != nil {
		t.Fatal(err)
	}
	unix.Close(rfd)
	mc.recv() // ack

	base := robustness.Take()
	const flood = 400
	accepted := 0
	for i := 0; i < flood; i++ {
		evfd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
		if err != nil {
			t.Fatalf("the TEST ran out of descriptors at %d; it cannot measure the "+
				"daemon's bound: %v", i, err)
		}
		err = mc.send((&AddRing{S2M: true, Index: uint16(i), Region: 0, Offset: 0,
			Log2RingSize: 8}).encode(), evfd)
		unix.Close(evfd)
		if err != nil {
			break // the master hung up: bounded
		}
		buf, _, rerr := mc.recv()
		if rerr != nil || msgTypeOf(buf) != MsgAck {
			break // rejected or disconnected: bounded
		}
		accepted++
	}

	d := robustness.Take().Since(base)
	t.Logf("accepted %d of %d ADD_RING messages; %s", accepted, flood, d)
	if accepted == flood {
		t.Errorf("the master accepted all %d rings on one un-CONNECTed handshake, "+
			"holding an eventfd for each: a single peer can exhaust the daemon's "+
			"descriptors before it ever finishes connecting", flood)
	}
}

// TestHandshakeRegionCountIsBounded: the same shape with ADD_REGION, where each
// accepted message mmaps peer-supplied memory. The size of one region is
// capped; the NUMBER of them was not.
func TestHandshakeRegionCountIsBounded(t *testing.T) {
	p := openMaster(t, "regionflood", 0)
	mc := rawDial(t, p.Socket())
	defer mc.close()
	doInit(t, mc, 0)

	const regionSize = 1 << 20 // 1 MiB each; the cap on ONE region is 1 GiB
	const flood = 300
	accepted := 0
	for i := 0; i < flood; i++ {
		fd := hostileMemfd(t, regionSize)
		err := mc.send((&AddRegion{Index: uint16(i), Size: regionSize}).encode(), fd)
		unix.Close(fd)
		if err != nil {
			break
		}
		buf, _, rerr := mc.recv()
		if rerr != nil || msgTypeOf(buf) != MsgAck {
			break
		}
		accepted++
	}
	t.Logf("accepted %d of %d ADD_REGION messages (%d MiB mapped)", accepted, flood, accepted)
	if accepted == flood {
		t.Errorf("the master mapped all %d regions on one un-CONNECTed handshake: "+
			"a peer chooses both the count and the size, so nothing bounds how much "+
			"address space one connection can take", flood)
	}
}

// TestSilentPeerDoesNotBlockTheListener: the accept loop runs each peer's
// handshake INLINE and the control socket had no read timeout, so a peer that
// connected and then said nothing parked the loop forever. No other peer could
// connect -- including the real one, retrying after a crash. A goroutine dump
// showed acceptLoop stopped in handshake->recv while a second Connect sat in
// recv waiting for the HELLO that could not be sent.
//
// This needs no malice: a peer that hangs while starting up does it too.
//
// The second peer here is a RAW socket with its own receive timeout rather
// than Connect, because Connect blocks forever when this regresses and a test
// that hangs to prove a hang helps nobody.
func TestSilentPeerDoesNotBlockTheListener(t *testing.T) {
	// Shortened on THIS port so the test does not sit out the production
	// bound. What is under test is that the stall ends, not how long it is
	// allowed to last.
	sock := filepath.Join(t.TempDir(), "silent.sock")
	p, err := Open(Config{Name: "silent", Socket: sock, ID: 0, Mode: ModeEthernet,
		HandshakeTimeout: 250 * time.Millisecond})
	if err != nil {
		t.Fatalf("open master: %v", err)
	}
	t.Cleanup(func() { p.Close() })

	// A peer that connects and never speaks.
	silentFd, err := dialSeqpacket(p.Socket())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer unix.Close(silentFd)

	// The real peer, arriving after it, waiting a bounded time for HELLO.
	fd, err := dialSeqpacket(p.Socket())
	if err != nil {
		t.Fatalf("second dial: %v", err)
	}
	defer unix.Close(fd)
	tv := unix.Timeval{Sec: 10}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, MsgSize)
	if _, _, _, _, err := unix.Recvmsg(fd, buf, nil, 0); err != nil {
		t.Errorf("the second peer never got a HELLO (%v): a peer that connected "+
			"and said nothing is holding the accept loop, and nothing times it out", err)
		return
	}
	if mt := msgTypeOf(buf); mt != MsgHello {
		t.Errorf("second peer got %v, want HELLO", mt)
	}
}
