package main

// In-process (no QEMU) end-to-end for MULTIQUEUE TWO-PORT BRIDGING
// (docs/DESIGN-VHOST-USER.md §12): two vhost-user interfaces with Q queue pairs
// each, worker k owning queue pair k of both. Validates the v1 behavioral
// contract: per-queue distribution, per-flow ordering both directions, 2-port
// known/unknown-unicast semantics, exactly-once flooding, per-queue GSO
// passthrough, MAC movement, reconnect under traffic, and config churn +
// shutdown under load. Run with -race for the dynamic single-writer proof (a
// vring touched by two workers would trip the detector on its plain-field
// cursors). NOTE: the frontend harness has no TX backpressure (a real guest
// respects used-index lag), so senders here pace against confirmed receptions
// where exact delivery counts matter.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

const mqQ = 4 // queue pairs per interface in these tests

// bootMQBridgeSockets boots the daemon with the 2-port MQ-bridge config and
// returns the engine plus the two listen sockets (frontends dialed by tests).
func bootMQBridgeSockets(t *testing.T, q int) (eng *engine.Engine, s0, s1 string) {
	t.Helper()
	dir := t.TempDir()
	s0 = filepath.Join(dir, "vm0.sock")
	s1 = filepath.Join(dir, "vm1.sock")
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket %s; } bridge-domain lan; queues %d; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket %s; } bridge-domain lan; queues %d; }
}
routing { table main { } }
`, s0, q, s1, q)
	return bootMemifd(t, dir, conf), s0, s1
}

func bootMQBridge(t *testing.T, q int) (eng *engine.Engine, f0, f1 *vhostuser.Frontend) {
	t.Helper()
	eng, s0, s1 := bootMQBridgeSockets(t, q)
	f0 = dialMQ(t, s0, q)
	f1 = dialMQ(t, s1, q)
	waitVhostQueues(t, eng, "vm0", q)
	waitVhostQueues(t, eng, "vm1", q)
	return eng, f0, f1
}

// waitVhostQueues waits until every queue pair of dev is enabled. Connect
// returns as soon as its messages are written, and the backend brings the
// pairs up one message at a time after queue pair 0 publishes the device; a
// frame injected on a pair that is not enabled yet is dropped, so a test that
// injects per queue right after dialing must wait for the last pair, not the
// first. (Under load from a preceding test the gap is long enough to lose the
// q3 frame every time.)
func waitVhostQueues(t *testing.T, eng *engine.Engine, dev string, q int) {
	t.Helper()
	waitVhost(t, eng, dev)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ready := true
		for k := 0; k < q; k++ {
			if r, ok := eng.Runner().VhostQueueReady(dev, k); !ok || !r {
				ready = false
				break
			}
		}
		if ready {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("vhost-user %s: not all %d queue pairs came up", dev, q)
}

func dialMQ(t *testing.T, sock string, q int) *vhostuser.Frontend {
	t.Helper()
	f, err := vhostuser.Connect(sock, vhostuser.FrontendConfig{QueuePairs: q, BufSize: 1 << 16})
	if err != nil {
		t.Fatalf("connect %s: %v", sock, err)
	}
	t.Cleanup(f.Close)
	return f
}

func waitVhostGone(t *testing.T, eng *engine.Engine, dev string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if c, _ := eng.Runner().VhostConnected(dev); !c {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("%s guest never disconnected", dev)
}

// bframe builds a minimal Ethernet frame with a 4-byte sequence tag in the
// payload (offset 14..18) and filler to length n.
func bframe(dst, src [6]byte, seq uint32, n int) []byte {
	if n < 64 {
		n = 64
	}
	f := make([]byte, n)
	copy(f[0:6], dst[:])
	copy(f[6:12], src[:])
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	binary.BigEndian.PutUint32(f[14:18], seq)
	return f
}

var (
	bcastMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	mcastMAC = [6]byte{0x01, 0x00, 0x5e, 0x00, 0x00, 0x01}
	macA     = [6]byte{0x02, 0, 0, 0, 0, 0xa0} // station behind vm0
	macB     = [6]byte{0x02, 0, 0, 0, 0, 0xb0} // station behind vm1
)

// drainAllQueues collects every frame deliverable on ALL queues of f for `wait`.
func drainAllQueues(f *vhostuser.Frontend, q int, wait time.Duration) map[int][][]byte {
	out := map[int][][]byte{}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		for k := 0; k < q; k++ {
			out[k] = append(out[k], f.RecvQ(k, time.Now().Add(2*time.Millisecond))...)
		}
	}
	return out
}

func countAllQueues(m map[int][][]byte) int {
	n := 0
	for _, v := range m {
		n += len(v)
	}
	return n
}

// TestMQBridgeQueueDistribution: a frame injected on vm0 queue k is delivered on
// vm1 queue k (worker k end to end) for every k, and per-worker Rx counters show
// every worker forwarded.
func TestMQBridgeQueueDistribution(t *testing.T) {
	eng, f0, f1 := bootMQBridge(t, mqQ)
	for k := 0; k < mqQ; k++ {
		w := bframe(macB, macA, uint32(0x100+k), 128)
		if err := f0.InjectQ(k, w); err != nil {
			t.Fatalf("q%d inject: %v", k, err)
		}
		got := f1.RecvQ(k, time.Now().Add(2*time.Second))
		if len(got) != 1 || !bytes.Equal(got[0], w) {
			t.Fatalf("q%d: got %d frames on the matching queue", k, len(got))
		}
	}
	for _, ws := range eng.Runner().Stats() {
		if ws.RxPackets == 0 {
			t.Fatalf("worker %d forwarded nothing — distribution broken", ws.ID)
		}
	}
}

// TestMQBridgeBidirectionalOrdering: numbered flows on every queue in BOTH
// directions concurrently; each flow must arrive complete and in order. Senders
// pace against confirmed receptions to stay within the TX ring (the harness has
// no backpressure).
func TestMQBridgeBidirectionalOrdering(t *testing.T) {
	_, f0, f1 := bootMQBridge(t, mqQ)
	const perFlow = 300
	var wg sync.WaitGroup
	errs := make(chan error, 2*mqQ)

	flow := func(tx, rx *vhostuser.Frontend, k int, dst, src [6]byte, tag uint32) {
		defer wg.Done()
		var rcvd atomic.Int64
		var got []uint32
		done := make(chan struct{})
		go func() {
			defer close(done)
			deadline := time.Now().Add(15 * time.Second)
			for len(got) < perFlow && time.Now().Before(deadline) {
				for _, fr := range rx.RecvQ(k, time.Now().Add(5*time.Millisecond)) {
					s := binary.BigEndian.Uint32(fr[14:18])
					if s&0xffff0000 == tag {
						got = append(got, s)
						rcvd.Add(1)
					}
				}
			}
		}()
		for i := 0; i < perFlow; i++ {
			for int64(i)-rcvd.Load() > 128 { // stay well inside the 256-slot ring
				time.Sleep(100 * time.Microsecond)
			}
			if err := tx.InjectQ(k, bframe(dst, src, tag|uint32(i), 96)); err != nil {
				errs <- fmt.Errorf("q%d tag %#x: inject %d: %v", k, tag, i, err)
				return
			}
		}
		<-done
		if len(got) != perFlow {
			errs <- fmt.Errorf("q%d tag %#x: received %d/%d", k, tag, len(got), perFlow)
			return
		}
		for i, s := range got {
			if s != tag|uint32(i) {
				errs <- fmt.Errorf("q%d tag %#x: out of order at %d: got %#x", k, tag, i, s)
				return
			}
		}
	}
	for k := 0; k < mqQ; k++ {
		wg.Add(2)
		go flow(f0, f1, k, macB, macA, 0xa0000000|uint32(k)<<16)
		go flow(f1, f0, k, macA, macB, 0xb0000000|uint32(k)<<16)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// TestMQBridgeUnicastSemantics: unknown unicast is delivered (2-port flood ==
// forward), known unicast is delivered, and hairpin (dst learned on the ingress
// port) is filtered — per queue.
func TestMQBridgeUnicastSemantics(t *testing.T) {
	_, f0, f1 := bootMQBridge(t, mqQ)
	for k := 0; k < mqQ; k++ {
		// unknown unicast: nobody has seen this dst on worker k.
		u := bframe([6]byte{2, 9, 9, 9, 9, byte(k)}, macA, 1, 96)
		_ = f0.InjectQ(k, u)
		if got := f1.RecvQ(k, time.Now().Add(2*time.Second)); len(got) != 1 {
			t.Fatalf("q%d: unknown unicast not delivered (%d)", k, len(got))
		}
		// teach worker k that macB lives behind vm1 (source learning).
		_ = f1.InjectQ(k, bframe(macA, macB, 2, 96))
		if got := f0.RecvQ(k, time.Now().Add(2*time.Second)); len(got) != 1 {
			t.Fatalf("q%d: reverse frame not delivered", k)
		}
		// known unicast to macB forwards.
		_ = f0.InjectQ(k, bframe(macB, macA, 3, 96))
		if got := f1.RecvQ(k, time.Now().Add(2*time.Second)); len(got) != 1 {
			t.Fatalf("q%d: known unicast not delivered", k)
		}
		// hairpin: macA was learned from vm0; a vm0 frame TO macA must be filtered.
		_ = f0.InjectQ(k, bframe(macA, [6]byte{2, 8, 8, 8, 8, byte(k)}, 4, 96))
		if got := f1.RecvQ(k, time.Now().Add(300*time.Millisecond)); len(got) != 0 {
			t.Fatalf("q%d: hairpin frame leaked to vm1 (%d)", k, len(got))
		}
	}
}

// TestMQBridgeFloodExactlyOnce: broadcast, multicast, and ARP frames injected on
// one queue are delivered to the peer EXACTLY once (no duplicates across queues,
// no reflection to the sender).
func TestMQBridgeFloodExactlyOnce(t *testing.T) {
	_, f0, f1 := bootMQBridge(t, mqQ)
	arp := make([]byte, 64)
	copy(arp[0:6], bcastMAC[:])
	copy(arp[6:12], macA[:])
	binary.BigEndian.PutUint16(arp[12:14], 0x0806)

	cases := map[string][]byte{
		"broadcast": bframe(bcastMAC, macA, 0x11, 96),
		"multicast": bframe(mcastMAC, macA, 0x22, 96),
		"arp":       arp,
	}
	for name, frame := range cases {
		for k := 0; k < mqQ; k++ {
			if err := f0.InjectQ(k, frame); err != nil {
				t.Fatalf("%s q%d: %v", name, k, err)
			}
			if n := countAllQueues(drainAllQueues(f1, mqQ, 300*time.Millisecond)); n != 1 {
				t.Fatalf("%s q%d: peer received %d copies, want exactly 1", name, k, n)
			}
			if n := countAllQueues(drainAllQueues(f0, mqQ, 100*time.Millisecond)); n != 0 {
				t.Fatalf("%s q%d: sender got %d reflected copies", name, k, n)
			}
		}
	}
}

// TestMQBridgeGSOPerQueue: GSO passthrough works independently on every queue
// pair, and the interface-level stats aggregate across queue workers.
func TestMQBridgeGSOPerQueue(t *testing.T) {
	defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(true))
	eng, f0, f1 := bootMQBridge(t, mqQ)

	for k := 0; k < mqQ; k++ {
		super, hdrLen, csumStart := tcp4Super(macB, macA, 6000+k*100)
		if err := f0.InjectQGSO(k, super, 1 /*GSO_TCPV4*/, 1448, hdrLen, csumStart); err != nil {
			t.Fatalf("q%d inject GSO: %v", k, err)
		}
		got := f1.RecvQ(k, time.Now().Add(2*time.Second))
		if len(got) != 1 || !bytes.Equal(got[0], super) {
			t.Fatalf("q%d: super-frame not passed intact (%d frames)", k, len(got))
		}
	}
	st, ok := eng.Runner().VhostGSOStats("vm1")
	if !ok || st.PassObjects != mqQ {
		t.Fatalf("aggregated vm1 GSO PassObjects = %d (ok=%v), want %d", st.PassObjects, ok, mqQ)
	}
	if st0, _ := eng.Runner().VhostGSOStats("vm0"); st0.RxObjects != mqQ {
		t.Fatalf("aggregated vm0 GSO RxObjects = %d, want %d", st0.RxObjects, mqQ)
	}
}

// TestMQBridgeMACMove: a station moving between ports is relearned per worker —
// hairpin filtering flips to forwarding once the MAC is seen from the other side.
func TestMQBridgeMACMove(t *testing.T) {
	_, f0, f1 := bootMQBridge(t, mqQ)
	m := [6]byte{2, 0xdd, 0, 0, 0, 0x33}
	for k := 0; k < mqQ; k++ {
		// M is first seen behind vm0 on worker k.
		_ = f0.InjectQ(k, bframe(macB, m, 1, 96))
		f1.RecvQ(k, time.Now().Add(time.Second)) // flush
		// vm0 frame TO M: hairpin (M is on vm0) -> filtered.
		_ = f0.InjectQ(k, bframe(m, macA, 2, 96))
		if got := f1.RecvQ(k, time.Now().Add(300*time.Millisecond)); len(got) != 0 {
			t.Fatalf("q%d: pre-move frame to M leaked (%d)", k, len(got))
		}
		// M moves behind vm1 (source-learn from the other side).
		_ = f1.InjectQ(k, bframe(macA, m, 3, 96))
		f0.RecvQ(k, time.Now().Add(time.Second)) // flush
		// now vm0 -> M forwards to vm1.
		_ = f0.InjectQ(k, bframe(m, macA, 4, 96))
		if got := f1.RecvQ(k, time.Now().Add(2*time.Second)); len(got) != 1 {
			t.Fatalf("q%d: post-move frame to M not delivered (%d)", k, len(got))
		}
	}
}

// TestMQBridgeReconnectUnderTraffic: vm1 disconnects and reconnects while vm0
// keeps injecting on all queues; delivery resumes on every queue pair.
func TestMQBridgeReconnectUnderTraffic(t *testing.T) {
	eng, s0, s1 := bootMQBridgeSockets(t, mqQ)
	f0 := dialMQ(t, s0, mqQ)
	f1, err := vhostuser.Connect(s1, vhostuser.FrontendConfig{QueuePairs: mqQ, BufSize: 1 << 16})
	if err != nil {
		t.Fatalf("connect vm1: %v", err)
	}
	waitVhostQueues(t, eng, "vm0", mqQ)
	waitVhostQueues(t, eng, "vm1", mqQ)

	stopInj := make(chan struct{})
	var injWG sync.WaitGroup
	injWG.Add(mqQ)
	for k := 0; k < mqQ; k++ {
		go func(k int) {
			defer injWG.Done()
			for seq := uint32(0); ; seq++ {
				select {
				case <-stopInj:
					return
				default:
				}
				_ = f0.InjectQ(k, bframe(macB, macA, seq, 96))
				time.Sleep(100 * time.Microsecond)
			}
		}(k)
	}
	time.Sleep(30 * time.Millisecond) // traffic flowing

	f1.Close() // guest goes away mid-flow (deliveries drop safely)
	waitVhostGone(t, eng, "vm1")
	time.Sleep(20 * time.Millisecond) // keep injecting into the void

	f1b := dialMQ(t, s1, mqQ) // guest returns
	waitVhostQueues(t, eng, "vm1", mqQ)
	close(stopInj)
	injWG.Wait()

	drainAllQueues(f1b, mqQ, 100*time.Millisecond) // flush the restart burst
	for k := 0; k < mqQ; k++ {
		w := bframe(macB, macA, 0xdead0000|uint32(k), 128)
		_ = f0.InjectQ(k, w)
		if got := f1b.RecvQ(k, time.Now().Add(2*time.Second)); len(got) == 0 {
			t.Fatalf("q%d: no delivery after reconnect", k)
		}
	}
}

// TestMQBridgeChurnAndShutdownUnderLoad: live config commits (route add/remove —
// non-restart changes) and finally a full runner stop, all while every queue is
// pushed bidirectionally. Passing = no deadlock, no panic, no lost wakeup.
func TestMQBridgeChurnAndShutdownUnderLoad(t *testing.T) {
	eng, f0, f1 := bootMQBridge(t, mqQ)
	stopInj := make(chan struct{})
	var injWG sync.WaitGroup
	var sent atomic.Int64
	pump := func(tx, rx *vhostuser.Frontend, k int, dst, src [6]byte) {
		defer injWG.Done()
		for i := uint32(0); ; i++ {
			select {
			case <-stopInj:
				return
			default:
			}
			_ = tx.InjectQ(k, bframe(dst, src, i, 256))
			sent.Add(1)
			rx.RecvQ(k, time.Time{}) // opportunistic drain (returns after one pass)
		}
	}
	for k := 0; k < mqQ; k++ {
		injWG.Add(2)
		go pump(f0, f1, k, macB, macA)
		go pump(f1, f0, k, macA, macB)
	}
	// Stop the pumps BEFORE the frontends' t.Cleanup(Close) can run (munmap under
	// a live InjectQ is a segfault) — including on the Fatalf paths below.
	var stopOnce sync.Once
	stopPumps := func() { stopOnce.Do(func() { close(stopInj) }); injWG.Wait() }
	defer stopPumps()

	for i := 0; i < 10; i++ { // live (KindMTU, non-restart) commits under load
		mtu := 1500 + (i%2)*100
		if err := eng.EditCandidate(func(c *config.Config) error {
			return config.ApplySet(c, fmt.Sprintf("set interfaces vm0 mtu %d", mtu))
		}); err != nil {
			t.Fatalf("edit %d: %v", i, err)
		}
		if _, err := eng.Commit(engine.CommitOpts{}); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
	}

	done := make(chan struct{}) // shutdown while injectors still run
	go func() { eng.Runner().Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Runner.Stop deadlocked under saturated multiqueue traffic")
	}
	stopPumps()
	if sent.Load() == 0 {
		t.Fatal("no traffic flowed during churn")
	}
}
