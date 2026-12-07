package runner

import (
	"encoding/binary"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/robustness"
)

// TestMultiIfaceMemifSharedTX: a memif master beside a 4-queue AF_XDP
// interface -- the memif-beside-NIC shape, and the one that puts the
// shared-transmit lock on an interface that actually carries the traffic. The
// memif's single ring pair is worker 0's receive queue and every worker's
// transmit queue, so 64 flows spread over the wide side's four queues all
// leave through it, three of the four writers not owning it. The slave is
// the in-process memif.Peer: it drains what arrives and injects the reverse
// direction.
func TestMultiIfaceMemifSharedTX(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths")
	}
	defer robustness.LockE2E()()
	wide := mqVeths(t, "mqw", 1, 4)[0]
	sock := t.TempDir() + "/mem0.sock"

	// Sorted: mem0 is port 0, mqw0 is port 1.
	conf := fmt.Sprintf(`system { hostname t; }
bridge-domains { tenant { } }
interfaces {
    %s { driver afxdp; generic; queues 4; bridge-domain tenant; }
    mem0 { driver memif; mac 02:00:00:00:00:01; memif { socket %s; id 0; } bridge-domain tenant; }
}
routing { table main { } }
`, wide, sock)
	c, err := config.Parse("t", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(c.Effective()); err != nil {
		t.Fatalf("validate refused memif beside a 4-queue interface: %v", err)
	}
	before := rxQueues(t, wide)
	r, err := Start(c.Effective(), 64)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer r.Stop()
	if got := rxQueues(t, wide); got != before {
		t.Fatalf("%s went from %d to %d rx queues: the wide interface was narrowed to fit", wide, before, got)
	}
	memIdx, wideIdx := 0, 1
	if len(r.Workers) != 4 {
		t.Fatalf("workers = %d, want 4", len(r.Workers))
	}
	var mu *queueLock
	var sharedPort *memif.Port
	for k, w := range r.Workers {
		mp := w.io.(*workerPort)
		sm, ok := mp.ports[memIdx].(sharedMember)
		if !ok {
			t.Fatalf("worker %d: the memif port is %T, want sharedMember", k, mp.ports[memIdx])
		}
		if mu == nil {
			mu = sm.mu
			sharedPort = sm.queueMember.(memifMember).memifRings.(*memif.Port)
		}
		if sm.mu != mu {
			t.Errorf("worker %d holds a different lock for the memif ring", k)
		}
		if sm.queueMember.(memifMember).memifRings.(*memif.Port) != sharedPort {
			t.Errorf("worker %d transmits on a different memif port", k)
		}
		if _, shared := mp.ports[wideIdx].(sharedMember); shared {
			t.Errorf("worker %d: the wide port is behind a lock it does not need", k)
		}
		wantRx := 1
		if k == 0 {
			wantRx = 2
		}
		if len(mp.rx) != wantRx {
			t.Fatalf("worker %d sweeps %d queues, want %d", k, len(mp.rx), wantRx)
		}
		for _, m := range mp.rx {
			if _, locked := m.(sharedMember); locked {
				t.Errorf("worker %d sweeps through the transmit lock", k)
			}
		}
	}

	peer, err := memif.Connect(memif.PeerConfig{Socket: sock, ID: 0, Mode: memif.ModeEthernet, Name: "t"})
	if err != nil {
		t.Fatalf("memif peer: %v", err)
	}
	defer peer.Close()
	for deadline := time.Now().Add(3 * time.Second); ; {
		if up, _ := r.MemifConnected("mem0"); up {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the memif master never saw the peer connect")
		}
		time.Sleep(10 * time.Millisecond)
	}

	wideSock := openRaw(t, wide+"p")
	hostM := [6]byte{0x02, 0xa0, 0, 0, 0, 0x01} // behind the memif
	hostW := [6]byte{0x02, 0xb0, 0, 0, 0, 0x02} // behind the wide interface
	isFlow := func(dst [6]byte, lo, hi uint16) func([]byte) bool {
		return func(b []byte) bool {
			if len(b) < 14+20+8 || binary.BigEndian.Uint16(b[12:]) != 0x0800 {
				return false
			}
			var d [6]byte
			copy(d[:], b[:6])
			sp := binary.BigEndian.Uint16(b[34:])
			return d == dst && sp >= lo && sp < hi
		}
	}
	// memif -> wide: worker 0 sweeps the memif ring and floods out of the
	// wide side's queue 0.
	if err := peer.Inject(udpFrame(hostW, hostM, 40000, []byte("m-to-w"))); err != nil {
		t.Fatal(err)
	}
	if wideSock.recvMatch(time.Now().Add(3*time.Second), isFlow(hostW, 40000, 40001)) == nil {
		t.Fatal("a frame injected on the memif never reached the wide peer")
	}
	// Wide -> memif, 64 flows over four queues, all through the one ring.
	// Drops are counted from here: the kernel side of the veth pair floods
	// its own ND/MLD chatter into the domain as it comes up, and whatever
	// arrived before the peer connected was dropped as "no peer".
	drops0 := sharedPort.TxDrops()
	const flows = 64
	for i := 0; i < flows; i++ {
		wideSock.send(t, udpFrame(hostM, hostW, 50000+uint16(i), []byte("w-to-m")))
	}
	got := 0
	deadline := time.Now().Add(5 * time.Second)
	for got < flows && time.Now().Before(deadline) {
		for _, b := range peer.Recv(deadline) {
			if isFlow(hostM, 50000, 50000+flows)(b) {
				got++
			}
		}
	}
	if got != flows {
		t.Fatalf("%d of %d flows crossed the shared memif ring", got, flows)
	}
	writers := 0
	for _, ws := range r.Stats() {
		if ws.TxPerIf[memIdx] > 0 {
			writers++
		}
	}
	if writers < 2 {
		t.Fatalf("%d workers transmitted on the memif ring; 64 flows over 4 queues should have "+
			"reached several", writers)
	}
	if d := sharedPort.TxDrops() - drops0; d != 0 {
		t.Errorf("the memif ring dropped %d frames on transmit with the peer connected", d)
	}
	t.Logf("%d workers transmitted through the shared memif ring", writers)
}

// TestMultiIfaceMemifPerWorkerRings: the same shape with `queues 4` on the
// memif, so it has a ring pair per worker. Nothing is shared: worker k reads
// and writes the memif's ring k, without the lock. Traffic crosses both ways:
// the peer's bursts rotate over its four S2M rings (four workers sweep
// them), and 64 flows over the wide side's four queues leave through four
// different M2S rings.
func TestMultiIfaceMemifPerWorkerRings(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths")
	}
	defer robustness.LockE2E()()
	wide := mqVeths(t, "mqr", 1, 4)[0]
	sock := t.TempDir() + "/mem0.sock"
	conf := fmt.Sprintf(`system { hostname t; }
bridge-domains { tenant { } }
interfaces {
    %s { driver afxdp; generic; queues 4; bridge-domain tenant; }
    mem0 { driver memif; queues 4; mac 02:00:00:00:00:01; memif { socket %s; id 0; } bridge-domain tenant; }
}
routing { table main { } }
`, wide, sock)
	c, err := config.Parse("t", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r, err := Start(c.Effective(), 64)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer r.Stop()
	memIdx := 0
	if len(r.Workers) != 4 {
		t.Fatalf("workers = %d, want 4", len(r.Workers))
	}
	var port *memif.Port
	for k, w := range r.Workers {
		mp := w.io.(*workerPort)
		mm, ok := mp.ports[memIdx].(memifMember)
		if !ok {
			t.Fatalf("worker %d: the memif port is %T, want an unlocked memifMember", k, mp.ports[memIdx])
		}
		q, ok := mm.memifRings.(*memif.Queue)
		if !ok {
			t.Fatalf("worker %d transmits on a %T, want a *memif.Queue", k, mm.memifRings)
		}
		if port == nil {
			port = q.Port()
		}
		if q != port.Queue(k) {
			t.Errorf("worker %d transmits on another worker's memif queue", k)
		}
		if len(mp.rx) != 2 {
			t.Errorf("worker %d sweeps %d queues, want its wide queue and its memif ring", k, len(mp.rx))
		}
	}

	peer, err := memif.Connect(memif.PeerConfig{Socket: sock, ID: 0, Mode: memif.ModeEthernet, Name: "t", Queues: 4})
	if err != nil {
		t.Fatalf("memif peer: %v", err)
	}
	defer peer.Close()
	if peer.Queues() != 4 {
		t.Fatalf("peer opened %d ring pairs, want 4", peer.Queues())
	}
	for deadline := time.Now().Add(3 * time.Second); ; {
		if up, _ := r.MemifConnected("mem0"); up {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the memif master never saw the peer connect")
		}
		time.Sleep(10 * time.Millisecond)
	}

	wideSock := openRaw(t, wide+"p")
	hostM := [6]byte{0x02, 0xa0, 0, 0, 0, 0x01}
	hostW := [6]byte{0x02, 0xb0, 0, 0, 0, 0x02}
	isFlow := func(dst [6]byte, lo, hi uint16) func([]byte) bool {
		return func(b []byte) bool {
			if len(b) < 14+20+8 || binary.BigEndian.Uint16(b[12:]) != 0x0800 {
				return false
			}
			var d [6]byte
			copy(d[:], b[:6])
			sp := binary.BigEndian.Uint16(b[34:])
			return d == dst && sp >= lo && sp < hi
		}
	}
	// memif -> wide: one frame on each of the four S2M rings.
	for i := 0; i < 4; i++ {
		fr := udpFrame(hostW, hostM, 40000+uint16(i), []byte("m-to-w"))
		if peer.TxBurst(1, func(_ int, b []byte) int { return copy(b, fr) }) != 1 {
			t.Fatal("TxBurst sent nothing")
		}
	}
	seen := map[uint16]bool{}
	for deadline := time.Now().Add(3 * time.Second); len(seen) < 4 && time.Now().Before(deadline); {
		b := wideSock.recvMatch(deadline, isFlow(hostW, 40000, 40004))
		if b == nil {
			break
		}
		seen[binary.BigEndian.Uint16(b[34:])] = true
	}
	if len(seen) != 4 {
		t.Fatalf("%d of 4 frames injected on the four memif rings reached the wide peer", len(seen))
	}
	drops0 := port.TxDrops()
	const flows = 64
	for i := 0; i < flows; i++ {
		wideSock.send(t, udpFrame(hostM, hostW, 50000+uint16(i), []byte("w-to-m")))
	}
	got := 0
	deadline := time.Now().Add(5 * time.Second)
	for got < flows && time.Now().Before(deadline) {
		for _, b := range peer.Recv(deadline) {
			if isFlow(hostM, 50000, 50000+flows)(b) {
				got++
			}
		}
	}
	if got != flows {
		t.Fatalf("%d of %d flows crossed the memif", got, flows)
	}
	writers := 0
	for _, ws := range r.Stats() {
		if ws.TxPerIf[memIdx] > 0 {
			writers++
		}
	}
	if writers < 2 {
		t.Fatalf("%d workers transmitted on the memif; 64 flows over 4 queues should reach several", writers)
	}
	if d := port.TxDrops() - drops0; d != 0 {
		t.Errorf("the memif dropped %d frames on transmit with the peer connected", d)
	}
	t.Logf("%d workers transmitted, each on its own memif ring", writers)
}
