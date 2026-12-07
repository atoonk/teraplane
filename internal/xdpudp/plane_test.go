package xdpudp

import (
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/atoonk/teraplane/internal/tsconn"
)

// Plane must satisfy the interface tsnet binds against. This is the whole point
// of the package; a signature drift in tsconn.Dataplane breaks it here.
var _ tsconn.Dataplane = (*Plane)(nil)

// The port dispatch table routes a parsed frame to the claiming handler, counts
// a miss when no handler is registered, and releases on a nil claim. This
// exercises the RX demux without an AF_XDP socket.
func TestPortDispatch(t *testing.T) {
	p := &Plane{}
	p.cfg.Logf = func(string, ...any) {}

	var got atomic.Int64
	p.ClaimUDPPort(9001, func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int) {
		got.Add(int64(len(payload)))
	})

	// Build a frame addressed to the claimed port and run the same dispatch the
	// rx loop does.
	frame := make([]byte, 2048)
	n := buildUDPFrame(frame, [6]byte{}, [6]byte{}, 2131,
		mustAddrPort("192.168.0.3:40000"), mustAddrPort("192.168.0.11:9001"), []byte("hello"))
	dispatch := func(f []byte) {
		_, dstPort, srcIP, srcPort, payload, ok := ParseUDPFrame(f)
		if !ok {
			t.Fatal("frame did not parse")
		}
		if h := p.handlers[dstPort].Load(); h != nil {
			h.deliver(payload, srcIP, srcPort, 0, 0)
		} else {
			p.RxNoPort.Add(1)
		}
	}
	dispatch(frame[:n])
	if got.Load() != 5 {
		t.Fatalf("handler saw %d bytes, want 5", got.Load())
	}

	// A frame to an unclaimed port counts as no-port, does not panic.
	other := make([]byte, 2048)
	m := buildUDPFrame(other, [6]byte{}, [6]byte{}, 0,
		mustAddrPort("192.168.0.3:40000"), mustAddrPort("192.168.0.11:9999"), []byte("x"))
	dispatch(other[:m])
	if p.RxNoPort.Load() != 1 {
		t.Fatalf("RxNoPort = %d, want 1", p.RxNoPort.Load())
	}

	// Releasing the port makes subsequent frames miss.
	p.ClaimUDPPort(9001, nil)
	dispatch(frame[:n])
	if got.Load() != 5 {
		t.Fatalf("handler fired after release: %d bytes", got.Load())
	}
	if p.RxNoPort.Load() != 2 {
		t.Fatalf("RxNoPort = %d after release, want 2", p.RxNoPort.Load())
	}
}

// A second live claim on a port is counted (two clients on one port is a config
// error the tsconn interface cannot report by return value).
func TestPortCollisionCounted(t *testing.T) {
	p := &Plane{}
	p.cfg.Logf = func(string, ...any) {}
	f := func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int) {}
	p.ClaimUDPPort(5000, f)
	p.ClaimUDPPort(5000, f)
	if p.portCollisions.Load() != 1 {
		t.Fatalf("portCollisions = %d, want 1", p.portCollisions.Load())
	}
}

func TestQueueRejectsV6(t *testing.T) {
	p := &Plane{}
	p.cfg.Logf = func(string, ...any) {}
	err := p.QueueUDP(netip.MustParseAddrPort("[fd00::1]:1000"), netip.MustParseAddrPort("[fd00::2]:2000"), []byte("x"))
	if err == nil {
		t.Fatal("QueueUDP accepted an IPv6 address pair")
	}
}

// A closed AF_XDP socket makes QueueUDPBatch stop and count rather than return
// an error. Returning one would travel up through magicsock into wireguard-go's
// per-batch Errorf, which logs once per outbound batch for as long as the sender
// keeps trying, so a dead socket would turn into a log flood.
//
// The error path itself needs a real socket and is exercised on hardware; what
// is checked here is that the counter exists and is surfaced, because a counter
// nobody can read is the same as no counter at all.
func TestTxClosedIsSurfaced(t *testing.T) {
	p := &Plane{}
	p.TxClosed.Store(7)
	p.TxPkts.Store(11)

	line := p.StatsLine()
	if !strings.Contains(line, "closed 7") {
		t.Fatalf("StatsLine does not report the closed-socket counter: %s", line)
	}
	if !strings.Contains(line, "tx 11") {
		t.Fatalf("StatsLine lost the sent count: %s", line)
	}
}
