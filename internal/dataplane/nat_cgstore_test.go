package dataplane

// Correctness of the CGNAT session store (M1, docs/DESIGN-CGNAT.md §4).
// This store will carry every translated packet, so the tests here are about
// the properties the datapath depends on: a session is findable from both
// directions, ports are unique while allocated and reusable after, the index
// survives churn, and expiry reclaims exactly what is idle.

import (
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type atomicInt64 = atomic.Int64

// wholeRange is the pool spec a plain masquerade external gets: these
// addresses, the whole dynamic port range.
func wholeRange(addrs ...uint32) []CGPoolSpec { return []CGPoolSpec{{Addrs: addrs}} }

func newTestStore(t testing.TB, maxSessions uint32, exts ...uint32) *cgStore {
	t.Helper()
	if len(exts) == 0 {
		exts = []uint32{natExt}
	}
	return newCGStore(maxSessions, newCGPortSpace(wholeRange(exts...), nil))
}

// create is newSession for the tests that go on with the session.
func (st *cgStore) create(req cgCreateReq) (*cgSession, uint32) {
	idx, _, got := st.newSession(req)
	if got != cgSessNew {
		return nil, cgNil
	}
	return st.sessions.at(idx), idx
}

// accept sends an inbound packet to an external port and returns the session it has then.
func (st *cgStore) accept(proto uint8, remAddr uint32, remPort uint16, extAddr uint32, extPort uint16, nowSec uint32) *cgSession {
	if _, _, ok := st.acceptInbound(proto, remAddr, remPort, extAddr, extPort, nowSec); !ok {
		return nil
	}
	idx, ok := st.lookup(cgMakeKey(proto, remAddr, extAddr, remPort, extPort, 0), cgRev)
	if !ok {
		return nil
	}
	return st.sessions.at(idx)
}

// lookup resolves a key to its session.
func (st *cgStore) lookup(k cgKey, dir cgDir) (uint32, bool) {
	_, idx, sh, ok := st.find(k, dir)
	release(sh)
	return idx, ok
}

// insert puts in one entry of a session.
func (st *cgStore) insert(k cgKey, idx uint32, dir cgDir) {
	h := k.hash()
	sh := st.index.shardFor(h)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	slot, sess := st.place(sh, k, h, dir, 0)
	if sess == cgNil {
		sh.used++
	}
	slot.store(h, idx|cgSlotDir(dir))
}

func mkReq(proto uint8, in uint32, inPort uint16, rem uint32, remPort uint16, now uint32) cgCreateReq {
	return cgCreateReq{Proto: proto, InAddr: in, InPort: inPort,
		RemAddr: rem, RemPort: remPort, NowSec: now}
}

// eachSession visits every session record of a store at rest: it holds no lock.
func (st *cgStore) eachSession(fn func(idx uint32, se *cgSession) bool) {
	st.sessions.mu.Lock()
	n := st.sessions.next
	st.sessions.mu.Unlock()
	for idx := uint32(0); idx < n; idx++ {
		c := st.sessions.chunks[idx>>cgChunkBits].Load()
		if c == nil {
			continue
		}
		se := &c[idx&cgChunkMask]
		// A freed slot is zeroed, and a new session has no state before it is
		// published.
		if se.state.Load() == 0 {
			continue
		}
		if !fn(idx, se) {
			return
		}
	}
}

// A created session must be findable by both the forward key (the inside
// host's own tuple) and the reverse key (what the remote sends back). That
// bidirectional visibility is the whole reason the store is shared between
// workers.
func TestCGStoreForwardAndReverse(t *testing.T) {
	st := newTestStore(t, 1024)
	se, idx := st.create(mkReq(protoTCP, lanHost, 1234, wanHost, 80, 100))
	if se == nil {
		t.Fatal("create failed")
	}
	if se.extAddr != natExt || se.extPort == 0 {
		t.Fatalf("no external mapping allocated: %+v", se)
	}

	fk := cgMakeKey(protoTCP, lanHost, wanHost, 1234, 80, 0)
	gotIdx, ok := st.lookup(fk, cgFwd)
	if !ok || gotIdx != idx {
		t.Fatalf("forward lookup: idx=%d ok=%v (want %d,true)", gotIdx, ok, idx)
	}
	rk := cgMakeKey(protoTCP, wanHost, natExt, 80, se.extPort, 0)
	gotIdx, ok = st.lookup(rk, cgRev)
	if !ok || gotIdx != idx {
		t.Fatalf("reverse lookup: idx=%d ok=%v (want %d,true)", gotIdx, ok, idx)
	}

	// A tuple nobody created must not resolve — this is the check that keeps
	// unsolicited inbound traffic out.
	if _, ok := st.lookup(cgMakeKey(protoTCP, wanHost, natExt, 80, 9999, 0), cgRev); ok {
		t.Fatal("an unallocated external port resolved to a session")
	}
}

// The forward key is VRF-scoped: two subscribers with the same address in
// different routing tables are different sessions and must not cross-wire.
func TestCGStoreVRFScoping(t *testing.T) {
	st := newTestStore(t, 1024)
	a := mkReq(protoTCP, lanHost, 1234, wanHost, 80, 100)
	a.VRF = 1
	b := mkReq(protoTCP, lanHost, 1234, wanHost, 80, 100)
	b.VRF = 2
	sa, ia := st.create(a)
	sb, ib := st.create(b)
	if sa == nil || sb == nil {
		t.Fatal("create failed")
	}
	if ia == ib {
		t.Fatal("same session reused across VRFs")
	}
	if sa.extPort == sb.extPort {
		t.Fatalf("two VRFs' sessions share external port %d: return traffic is ambiguous", sa.extPort)
	}
	for _, tc := range []struct {
		vrf  uint32
		want uint32
	}{{1, ia}, {2, ib}} {
		got, ok := st.lookup(cgMakeKey(protoTCP, lanHost, wanHost, 1234, 80, tc.vrf), cgFwd)
		if !ok || got != tc.want {
			t.Fatalf("vrf %d resolved to %d, want %d", tc.vrf, got, tc.want)
		}
	}
}

// Every live session holds a distinct external port, and a reclaimed port
// becomes available again. Port uniqueness is what makes the reverse key
// unambiguous, so this is a correctness property, not an efficiency one.
func TestCGStorePortUniqueness(t *testing.T) {
	st := newTestStore(t, 4096)
	seen := map[uint16]bool{}
	var idxs []uint32
	for i := 0; i < 2000; i++ {
		se, idx := st.create(mkReq(protoTCP, lanHost, uint16(1024+i), wanHost, 80, 100))
		if se == nil {
			t.Fatalf("create %d failed", i)
		}
		if seen[se.extPort] {
			t.Fatalf("external port %d handed out twice", se.extPort)
		}
		seen[se.extPort] = true
		idxs = append(idxs, idx)
	}
	// Reclaim everything; every port must come back.
	for _, idx := range idxs {
		se := st.sessions.at(idx)
		st.remove(se.keyOf(cgFwd).hash(), idx, cgFwd)
		st.reclaim(idx)
	}
	if n := st.ports.used()[natExt].Used; n != 0 {
		t.Fatalf("%d ports still allocated after reclaiming every session", n)
	}
	if st.Active() != 0 {
		t.Fatalf("%d sessions still live", st.Active())
	}
}

// Port preservation: a flow keeps its own source port when it is free.
func TestCGStorePortPreservation(t *testing.T) {
	st := newTestStore(t, 1024)
	se, _ := st.create(mkReq(protoTCP, lanHost, 40000, wanHost, 80, 100))
	if se.extPort != 40000 {
		t.Fatalf("source port not preserved: 40000 -> %d", se.extPort)
	}
	// A second flow wanting the same port must get a different one, because
	// the reverse key has to stay unique.
	se2, _ := st.create(mkReq(protoTCP, 0x0a000006, 40000, wanHost, 80, 100))
	if se2.extPort == 40000 {
		t.Fatal("two sessions were given the same external port")
	}
}

// Exhaustion is reported, never silent, and never a panic.
func TestCGStoreExhaustion(t *testing.T) {
	t.Run("session limit", func(t *testing.T) {
		st := newTestStore(t, 64)
		n := 0
		for i := 0; i < 200; i++ {
			if se, _ := st.create(mkReq(protoTCP, lanHost, uint16(1024+i), wanHost, 80, 100)); se != nil {
				n++
			}
		}
		if n != 64 {
			t.Fatalf("created %d sessions with a limit of 64", n)
		}
		if st.full.Load() == 0 {
			t.Fatal("hitting the session limit was not counted")
		}
	})

	t.Run("port exhaustion", func(t *testing.T) {
		// One address, a session limit above the port count: the port space
		// runs out first.
		st := newTestStore(t, 200000)
		n := 0
		for i := 0; i < cgPortsPerAddr+100; i++ {
			req := mkReq(protoTCP, lanHost|uint32(i&0xff), uint16(1024+i%60000), wanHost, uint16(i%65535), 100)
			if se, _ := st.create(req); se != nil {
				n++
			}
		}
		if n != cgPortsPerAddr {
			t.Fatalf("allocated %d ports, want the full %d", n, cgPortsPerAddr)
		}
		if st.noPort.Load() == 0 {
			t.Fatal("port exhaustion was not counted")
		}
	})
}

// Portless protocols (GRE, ESP) consume no port and still round-trip.
func TestCGStorePortlessProtocol(t *testing.T) {
	st := newTestStore(t, 1024)
	const protoGRE = 47
	se, idx := st.create(mkReq(protoGRE, lanHost, 0, wanHost, 0, 100))
	if se == nil {
		t.Fatal("create failed")
	}
	if se.extPort != 0 {
		t.Fatalf("a portless protocol was given port %d", se.extPort)
	}
	if n := st.ports.used()[natExt].Used; n != 0 {
		t.Fatalf("a portless session consumed %d ports", n)
	}
	got, ok := st.lookup(cgMakeKey(protoGRE, wanHost, natExt, 0, 0, 0), cgRev)
	if !ok || got != idx {
		t.Fatal("portless session not findable in the return direction")
	}
}

// Expiry: idle sessions are reclaimed on their own protocol's clock, active
// ones are left alone, and reclaimed ports return to the pool.
func TestCGStoreExpiry(t *testing.T) {
	st := newTestStore(t, 1024)
	st.SetTimeouts(NATTimeoutSet{UDP: 30, ICMP: 10})

	// TCP goes to SYN-sent on create, which uses the transitory timeout.
	tcpSe, _ := st.create(mkReq(protoTCP, lanHost, 1111, wanHost, 80, 0))
	udpSe, _ := st.create(mkReq(protoUDP, lanHost, 2222, wanHost, 53, 0))
	icmpSe, icmpIdx := st.create(mkReq(protoICMP, lanHost, 3333, wanHost, 0, 0))
	if tcpSe == nil || udpSe == nil || icmpSe == nil {
		t.Fatal("create failed")
	}
	if st.Active() != 3 {
		t.Fatalf("expected 3 sessions, got %d", st.Active())
	}

	icmpFwd, icmpRev := icmpSe.keyOf(cgFwd), icmpSe.keyOf(cgRev) // the sweep clears the record

	// Sweeping the whole wheel at t=15 must take only the ICMP session
	// (10s timeout); UDP is 30s and TCP transitory is 240s.
	sweepAll(st, 15)
	if st.Active() != 2 {
		t.Fatalf("at t=15 expected 2 sessions left, got %d", st.Active())
	}
	for i := range st.index.shards {
		for j := range st.index.shards[i].slots {
			h, sess := st.index.shards[i].slots[j].load()
			if sess != cgNil && (sess&cgSlotIdxMask == icmpIdx || h == icmpFwd.hash() || h == icmpRev.hash()) {
				t.Fatal("the expired ICMP session is still indexed")
			}
		}
	}
	if st.sessions.at(icmpIdx).state.Load() != 0 {
		t.Fatal("the expired session's slab slot was not released")
	}

	sweepAll(st, 40)
	if st.Active() != 1 {
		t.Fatalf("at t=40 expected only the TCP session, got %d", st.Active())
	}
	sweepAll(st, 300)
	if st.Active() != 0 {
		t.Fatalf("at t=300 expected an empty table, got %d", st.Active())
	}
	if n := st.ports.used()[natExt].Used; n != 0 {
		t.Fatalf("%d ports were not returned by expiry", n)
	}
}

// A session that keeps seeing traffic is never reclaimed, however many sweeps
// pass over it. This is the property the revisit cap must not break.
func TestCGStoreActiveSessionSurvives(t *testing.T) {
	st := newTestStore(t, 1024)
	st.SetTimeouts(NATTimeoutSet{UDP: 30})
	se, _ := st.create(mkReq(protoUDP, lanHost, 1234, wanHost, 53, 0))
	for now := uint32(0); now < 3000; now += 10 {
		se.touch(now, 100) // busy every 10s, timeout is 30s
		sweepAll(st, now)
	}
	if st.Active() != 1 {
		t.Fatal("an active session was reclaimed")
	}
	if _, ok := st.lookup(se.keyOf(cgFwd), cgFwd); !ok {
		t.Fatal("an active session lost its index entry")
	}
}

// The index must stay correct through heavy create/expire churn — this is
// where backward-shift deletion earns its place: a bug there silently cuts
// probe sequences, and sessions become unfindable rather than crashing.
func TestCGStoreIndexChurn(t *testing.T) {
	st := newTestStore(t, 8192, natExt, natExt+1)
	rng := rand.New(rand.NewSource(1))
	live := map[uint32]cgKey{} // idx -> forward key

	for round := 0; round < 20000; round++ {
		if len(live) > 2000 || (len(live) > 0 && rng.Intn(2) == 0) {
			// Reclaim a random live session.
			for idx, fk := range live {
				st.remove(fk.hash(), idx, cgFwd)
				st.reclaim(idx)
				delete(live, idx)
				break
			}
			continue
		}
		req := mkReq(protoTCP, lanHost|uint32(rng.Intn(4096)), uint16(1024+rng.Intn(60000)),
			wanHost|uint32(rng.Intn(256)), uint16(rng.Intn(65535)), uint32(round))
		se, idx := st.create(req)
		if se == nil {
			continue // limits are legitimate; unfindability is not
		}
		live[idx] = se.keyOf(cgFwd)
	}

	// Every session that should be live must still resolve, in both
	// directions, to itself.
	for idx, fk := range live {
		got, ok := st.lookup(fk, cgFwd)
		if !ok || got != idx {
			t.Fatalf("session %d lost its forward entry after churn (ok=%v got=%d)", idx, ok, got)
		}
		rk := st.sessions.at(idx).keyOf(cgRev)
		got, ok = st.lookup(rk, cgRev)
		if !ok || got != idx {
			t.Fatalf("session %d lost its reverse entry after churn", idx)
		}
	}
	// And the index must hold exactly two entries per live session: a leak
	// here would eventually fill the table with unreachable slots.
	used, _ := st.index.stats()
	if used != len(live)*2 {
		t.Fatalf("index holds %d entries for %d live sessions (want %d)", used, len(live), len(live)*2)
	}
}

// Concurrent workers: the store is shared, so creation, lookup, and expiry all
// happen at once on different cores. Run under -race, this is the guard that
// the locking discipline in §4.4 actually holds.
func TestCGStoreConcurrent(t *testing.T) {
	st := newTestStore(t, 65536, natExt, natExt+1, natExt+2, natExt+3)
	const workers = 8
	const perWorker = 2000

	var wg sync.WaitGroup
	// Creators, each on its own inside address so their sessions are distinct.
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				req := mkReq(protoTCP, lanHost|uint32(w)<<8, uint16(1024+i), wanHost, 80, uint32(i))
				if _, idx := st.create(req); idx != cgNil {
					// Use it the way the datapath does: find (which returns
					// holding the shard read lock), touch, release. Touching a
					// session without that lock is a use-after-free waiting to
					// happen — the sweeper can be freeing the slab record and
					// handing it to another flow while the write lands.
					//
					// The key is rebuilt from the REQUEST, not from the returned
					// session: create() publishes the session before returning,
					// so it is already reclaimable and reading its fields is the
					// very race this is meant to avoid.
					key := cgMakeKey(req.Proto, req.InAddr, req.RemAddr, req.InPort, req.RemPort, req.VRF)
					found, gotIdx, sh, ok := st.find(key, cgFwd)
					if !ok {
						continue // reclaimed already; legitimate under churn
					}
					if gotIdx != idx {
						release(sh)
						t.Errorf("worker %d: session %d resolved to %d", w, idx, gotIdx)
						return
					}
					found.touch(uint32(i), 100)
					release(sh)
				}
			}
		}(w)
	}
	// Readers, racing the creators.
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				st.lookup(cgMakeKey(protoTCP, lanHost, wanHost, uint16(1024+i), 80, 0), cgFwd)
			}
		}()
	}
	// The sweeper running concurrently. It runs until the others are done, so it
	// is waited for separately.
	stop := make(chan struct{})
	swept := make(chan struct{})
	go func() {
		defer close(swept)
		for now := uint32(0); ; now++ {
			select {
			case <-stop:
				return
			default:
			}
			st.sweepSessions(cgLastTick(now), 1)
		}
	}()

	waitDone := make(chan struct{})
	go func() { wg.Wait(); close(waitDone) }()
	select {
	case <-waitDone:
	case <-time.After(30 * time.Second):
		t.Fatal("workers did not finish in 30s (deadlock?)")
	}
	close(stop)
	<-swept

	// Whatever survived must be internally consistent: every live session
	// findable both ways, every allocated port accounted for.
	live := 0
	st.eachSession(func(idx uint32, se *cgSession) bool {
		live++
		if got, ok := st.lookup(se.keyOf(cgFwd), cgFwd); !ok || got != idx {
			t.Fatalf("live session %d is not findable", idx)
		}
		return true
	})
	if live != st.Active() {
		t.Fatalf("slab says %d live sessions, the walk found %d", st.Active(), live)
	}
}

// The expedite path (RST / second FIN) must reclaim a closed session within a
// tick or two rather than at its original deadline.
func TestCGStoreExpedite(t *testing.T) {
	st := newTestStore(t, 1024)
	se, idx := st.create(mkReq(protoTCP, lanHost, 1234, wanHost, 80, 0))
	// Establish, then reset.
	se.state.Store(cgPackState(protoTCP, cgTCPEstablished, true))
	se.touch(100, 64)
	sweepAll(st, 200)
	if st.Active() != 1 {
		t.Fatal("an established session was reclaimed early")
	}

	se.state.Store(cgPackState(protoTCP, cgTCPClosed, true) | cgStateRST)
	closeAndExpedite(st, idx, 200)
	// The closed timeout is 10s, so a sweep a little later takes it — long
	// before the 600s established timeout would have.
	sweepAll(st, 215)
	if st.Active() != 0 {
		t.Fatalf("a reset connection was not reclaimed promptly: %d live", st.Active())
	}
	if st.expedited.Load() != 1 {
		t.Fatalf("expedite not counted: %d", st.expedited.Load())
	}
}

// Clear removes exactly what was asked for and returns the ports.
func TestCGStoreClear(t *testing.T) {
	st := newTestStore(t, 1024)
	const other = 0x0a000006
	st.create(mkReq(protoTCP, lanHost, 1111, wanHost, 80, 0))
	st.create(mkReq(protoTCP, lanHost, 2222, wanHost, 80, 0))
	st.create(mkReq(protoTCP, other, 3333, wanHost, 80, 0))

	if n := st.Clear(lanHost, st.nowSec(time.Now().UnixNano())); n != 2 {
		t.Fatalf("clearing one host cleared %d sessions, want 2", n)
	}
	if st.Active() != 1 {
		t.Fatalf("%d sessions left, want 1", st.Active())
	}
	if n := st.ports.used()[natExt].Used; n != 1 {
		t.Fatalf("%d ports still held after clearing 2 of 3 sessions", n)
	}
	if n := st.Clear(0, st.nowSec(time.Now().UnixNano())); n != 1 {
		t.Fatalf("full clear removed %d, want 1", n)
	}
	if st.ports.used()[natExt].Used != 0 {
		t.Fatal("ports were not returned by a full clear")
	}
}

// Paired pooling (RFC 4787 REQ-2): one subscriber's sessions all leave from
// the same external address, so a remote sees one identity per subscriber.
func TestCGStorePairedPooling(t *testing.T) {
	st := newTestStore(t, 4096, natExt, natExt+1, natExt+2, natExt+3)
	for host := uint32(0); host < 16; host++ {
		in := lanHost | host<<8
		var addr uint32
		for i := 0; i < 20; i++ {
			se, _ := st.create(mkReq(protoTCP, in, uint16(1024+i), wanHost, 80, 0))
			if se == nil {
				t.Fatal("create failed")
			}
			if addr == 0 {
				addr = se.extAddr
			} else if se.extAddr != addr {
				t.Fatalf("subscriber %08x was split across external addresses %08x and %08x",
					in, addr, se.extAddr)
			}
		}
	}
}

// sweepASecond is the ticks of one second of the store's own clock: SweepSessions as
// often as its owner calls it in a second. A test that moves the clock on by a second
// and sweeps calls this, not SweepSessions once, which is an eighth of it.
func (h *CGStoreHandle) sweepASecond() {
	for range cgSweepHz {
		h.SweepSessions()
	}
}

// sweepSlot is one hold of the expiry sweep over one wheel slot: up to cgSweepChunk
// sessions. It does not count what it takes as expired.
func (st *cgStore) sweepSlot(shard, slot, nowSec uint32) int {
	return st.sweepSlotN(shard, slot, nowSec, cgSweepChunk, cgClearSpec{})
}

// sweepAll drives every wheel slot at the given time, ignoring the clock-based
// pacing that the real sweep uses. Test-only.
func sweepAll(st *cgStore, nowSec uint32) int {
	n := 0
	for shard := uint32(0); shard < cgIndexShards; shard++ {
		for slot := uint32(0); slot < cgWheelSlots; slot++ {
			n += st.sweepSlot(shard, slot, nowSec)
		}
	}
	return n
}

// scaleRungs is the session-count ladder. The large rungs are gated on
// TERAPLANE_SCALE (the convention from internal/memif/scaling_test.go).
func scaleRungs() []int {
	rungs := []int{1_000, 10_000, 100_000}
	if os.Getenv("TERAPLANE_SCALE") != "" {
		rungs = append(rungs, 1_000_000, 5_000_000)
	}
	return rungs
}

// atomicCounter is a tiny monotonic counter for parallel benchmarks.
type atomicCounter struct{ v atomicInt64 }

func (c *atomicCounter) next() int { return int(c.v.Add(1)) }

// The store's own scale ladder. (The NAT-4 baseline it was measured against in
// docs/RESULTS-CGNAT-STORE.md is historical; that store has been retired.)
func BenchmarkCGStoreLookupHit(b *testing.B) {
	for _, n := range scaleRungs() {
		b.Run(fmt.Sprintf("sessions-%d", n), func(b *testing.B) {
			st, probe := fillCGStore(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, ok := st.lookup(probe, cgFwd); !ok {
					b.Fatal("probe session missing")
				}
			}
		})
	}
}

func BenchmarkCGStoreLookupMiss(b *testing.B) {
	for _, n := range scaleRungs() {
		b.Run(fmt.Sprintf("sessions-%d", n), func(b *testing.B) {
			st, _ := fillCGStore(b, n)
			miss := cgMakeKey(protoTCP, 0x7f000001, 0x7f000002, 9, 9, 0)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, ok := st.lookup(miss, cgFwd); ok {
					b.Fatal("miss key resolved")
				}
			}
		})
	}
}

func BenchmarkCGStoreCreate(b *testing.B) {
	st := newTestStore(b, 1<<21, natExt, natExt+1, natExt+2, natExt+3)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i%200000 == 0 && i > 0 {
			b.StopTimer()
			st.Clear(0, st.nowSec(time.Now().UnixNano()))
			b.StartTimer()
		}
		req := mkReq(protoTCP, lanHost|uint32(i&0xffff), uint16(1024+i%60000), wanHost, 443, uint32(i))
		st.create(req)
	}
}

func BenchmarkCGStoreCreateParallel(b *testing.B) {
	st := newTestStore(b, 1<<22, natExt, natExt+1, natExt+2, natExt+3)
	var seq atomicCounter
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := seq.next()
			req := mkReq(protoTCP, lanHost|uint32(i&0xffff), uint16(1024+i%60000), wanHost, 443, uint32(i))
			st.create(req)
		}
	})
}

func BenchmarkCGStoreLookupParallel(b *testing.B) {
	st, probe := fillCGStore(b, 100_000)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, ok := st.lookup(probe, cgFwd); !ok {
				b.Fatal("probe session missing")
			}
		}
	})
}

// BenchmarkCGStoreSweepTick prices one tick of the control plane's expiry sweep, the
// work that replaces the NAT-4 store's full-table scan.
func BenchmarkCGStoreSweepTick(b *testing.B) {
	for _, n := range scaleRungs() {
		b.Run(fmt.Sprintf("sessions-%d", n), func(b *testing.B) {
			st, _ := fillCGStore(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				st.sweepSessions(uint64(i), cgSweepHz)
			}
		})
	}
}

func fillCGStore(b *testing.B, n int) (*cgStore, cgKey) {
	b.Helper()
	nExt := n/60000 + 1
	exts := make([]uint32, nExt)
	for i := range exts {
		exts[i] = natExt + uint32(i)
	}
	st := newCGStore(uint32(n)+1024, newCGPortSpace(wholeRange(exts...), nil))
	var probe cgKey
	for i := 0; i < n; i++ {
		src := uint32(0x0a000000) | uint32(i%65536)
		dst := uint32(0xcb000000) | uint32((i/7)%65536)
		sport := uint16(1024 + i%60000)
		se, _ := st.create(mkReq(protoTCP, src, sport, dst, 443, 0))
		if se == nil {
			b.Fatalf("store filled only %d of %d sessions", i, n)
		}
		if i == n/2 {
			probe = se.keyOf(cgFwd)
		}
	}
	return st, probe
}

// TestCGStoreMemoryFootprint measures resident bytes per session, the
// constraint that decides whether millions of sessions fit in a sane amount of
// RAM. Reported, never asserted — a threshold here would just be a flaky test.
func TestCGStoreMemoryFootprint(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates a few hundred MB")
	}
	const n = 200_000
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	st, _ := fillCGStoreT(t, n)

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	perSession := float64(after.HeapAlloc-before.HeapAlloc) / float64(n)
	objs := float64(after.HeapObjects - before.HeapObjects)
	t.Logf("cgStore, %d sessions: %.0f bytes/session, %.0f heap objects total (%.4f per session), %.1f MB",
		n, perSession, objs, objs/float64(n), float64(after.HeapAlloc-before.HeapAlloc)/(1<<20))
	t.Logf("extrapolated: 1M = %.0f MB, 5M = %.2f GB, 10M = %.2f GB",
		perSession*1e6/(1<<20), perSession*5e6/(1<<30), perSession*10e6/(1<<30))
	if st.Active() != n {
		t.Fatalf("store lost sessions: %d of %d", st.Active(), n)
	}
}

// TestCGStoreSweepLatency measures the cost of one tick of the expiry sweep, the
// number that replaces the NAT-4 store's full-table scan (69 ms at 500k sessions).
func TestCGStoreSweepLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates a few hundred MB")
	}
	for _, n := range []int{10_000, 100_000, 500_000} {
		st, _ := fillCGStoreT(t, n)
		worst := time.Duration(0)
		var total time.Duration
		const calls = 2000
		for i := 0; i < calls; i++ {
			start := time.Now()
			st.sweepSessions(uint64(i), cgSweepHz)
			d := time.Since(start)
			total += d
			if d > worst {
				worst = d
			}
		}
		t.Logf("%d sessions: worst tick of the sweep %v, mean %v over %d ticks (bounded by budget, not table size)",
			n, worst, total/calls, calls)
	}
}

func fillCGStoreT(t *testing.T, n int) (*cgStore, cgKey) {
	t.Helper()
	nExt := n/60000 + 1
	exts := make([]uint32, nExt)
	for i := range exts {
		exts[i] = natExt + uint32(i)
	}
	st := newCGStore(uint32(n)+1024, newCGPortSpace(wholeRange(exts...), nil))
	var probe cgKey
	for i := 0; i < n; i++ {
		src := uint32(0x0a000000) | uint32(i%65536)
		dst := uint32(0xcb000000) | uint32((i/7)%65536)
		se, _ := st.create(mkReq(protoTCP, src, uint16(1024+i%60000), dst, 443, 0))
		if se == nil {
			t.Fatalf("store filled only %d of %d sessions", i, n)
		}
		if i == n/2 {
			probe = se.keyOf(cgFwd)
		}
	}
	return st, probe
}

// TestCGStoreSweepBudgetOverflow pins a bug the first implementation had: when
// a wheel slot holds more sessions than one sweep's budget, the sessions past
// the budget must stay in the slot and be swept later. The original code
// walked the chain a second time to re-file the remainder, after re-filing had
// already rewritten the links it was walking — losing sessions into an
// unreachable state where they were live, indexed, holding a port, and never
// examined again.
//
// A burst of new flows all landing in one slot is not exotic: every session
// created in the same second with the same timeout shares a slot.
func TestCGStoreSweepBudgetOverflow(t *testing.T) {
	// Sessions spread across the shards by key hash, so overflowing ONE
	// shard's slot takes budget x shards sessions, all created in the same
	// second so they share a deadline.
	const n = cgSweepChunk * cgIndexShards * 2
	st := newTestStore(t, n+1024, natExt, natExt+1)
	st.SetTimeouts(NATTimeoutSet{UDP: 30})

	for i := 0; i < n; i++ {
		req := mkReq(protoUDP, lanHost|uint32(i>>8&0xff)<<8, uint16(1024+i%60000), wanHost, 53, 0)
		if se, _ := st.create(req); se == nil {
			t.Fatalf("create %d failed", i)
		}
	}
	// Confirm the setup actually overflows a budget somewhere, or the test
	// proves nothing.
	deepest := 0
	for shard := uint32(0); shard < cgIndexShards; shard++ {
		for slot := uint32(0); slot < cgWheelSlots; slot++ {
			d := 0
			for idx := st.wheels[shard].slots[slot]; idx != cgNil; idx = st.sessions.at(idx).wheelNext {
				d++
			}
			if d > deepest {
				deepest = d
			}
		}
	}
	if deepest <= cgSweepChunk {
		t.Fatalf("setup does not overflow a sweep budget: deepest slot holds %d, budget is %d",
			deepest, cgSweepChunk)
	}
	t.Logf("deepest wheel slot holds %d sessions (budget %d)", deepest, cgSweepChunk)
	if st.Active() != n {
		t.Fatalf("expected %d sessions, got %d", n, st.Active())
	}

	// Sweep repeatedly while they are still fresh: nothing should expire, and
	// nothing should get lost from the wheel.
	for i := 0; i < 20; i++ {
		sweepAll(st, 5)
	}
	if st.Active() != n {
		t.Fatalf("sweeping live sessions lost %d of them", n-st.Active())
	}

	// Now let them all age out. Every session must be reachable by the
	// sweeper, however many budget-sized bites it takes.
	for i := 0; i < 200 && st.Active() > 0; i++ {
		sweepAll(st, 100)
	}
	if st.Active() != 0 {
		t.Fatalf("%d sessions were stranded in the wheel: idle, indexed, holding ports, never swept", st.Active())
	}
	if n := st.ports.used()[natExt].Used; n != 0 {
		t.Fatalf("%d ports leaked", n)
	}
	used, _ := st.index.stats()
	if used != 0 {
		t.Fatalf("%d index entries leaked", used)
	}
}

// An inbound accept resolves a mapping and takes its reference in one locked
// step: otherwise the last outbound session can end in the gap, free the
// mapping, and the inbound path can resurrect the zeroed slot (or a mapping
// later allocated there). This pins the reference-transfer contract.
func TestMapLookupRefPinsMappingForInboundSession(t *testing.T) {
	st := newTestStore(t, 1024)
	se, _ := st.create(mkReq(protoTCP, lanHost, 1234, wanHost, 80, 100))
	if se == nil {
		t.Fatal("setup: outbound create failed")
	}
	snap, mapIdx, ok := st.mapLookupRef(st.mapRev, mapRevKey(protoTCP, se.extAddr, se.extPort), cgRev)
	if !ok {
		t.Fatal("reverse mapping not found")
	}
	if snap.inAddr != lanHost || snap.extAddr != se.extAddr || snap.extPort != se.extPort || snap.proto != protoTCP {
		t.Fatalf("snapshot lost mapping identity: %+v", snap)
	}

	// The outbound session expires while the inbound path is between its lookup
	// and the session installation. The lookup's reference must keep the
	// mapping alive.
	if sweepAll(st, 100000); st.Active() != 0 {
		t.Fatal("setup: the outbound session has not expired")
	}
	if n := st.mappings.at(mapIdx).sessions.Load(); n != 1 {
		t.Fatalf("the mapping has %d references, want mapLookupRef's", n)
	}
	if _, ok := st.mapLookup(st.mapRev, mapRevKey(protoTCP, snap.extAddr, snap.extPort), cgRev); !ok {
		t.Fatal("mapping vanished from the reverse index")
	}

	idx, got := st.createOnMapping(mapIdx, snap, wanHost, 81, 100000)
	if got != cgSessNew {
		t.Fatal("inbound session on the referenced mapping was refused")
	}
	in := st.sessions.at(idx)
	if in.inAddr != lanHost || in.extAddr != snap.extAddr || in.extPort != snap.extPort {
		t.Fatalf("inbound session has the wrong mapping: %+v", in)
	}

	// The created session owns the reference now, so the mapping, its port and the
	// subscriber go with it.
	sweepAll(st, 200000)
	if st.Active() != 0 || st.mappings.live() != 0 || st.subs.live() != 0 {
		t.Fatalf("%d sessions, %d mappings and %d subscribers are left", st.Active(), st.mappings.live(), st.subs.live())
	}
}

// A session touched after the sweep sampled its clock has lastSeen ahead of
// the sweep's now. It is not expired: the unsigned difference used to wrap to
// some four billion seconds and end a session that had just been used.
func TestCGStoreSweepTouchedAfterNow(t *testing.T) {
	st := newTestStore(t, 1024)
	st.SetTimeouts(NATTimeoutSet{UDP: 30})
	se, _ := st.create(mkReq(protoUDP, lanHost, 2222, wanHost, 53, 0))
	if se == nil {
		t.Fatal("create failed")
	}
	se.lastSeen.Store(10) // a worker's touch at t=10 ...
	sweepAll(st, 9)       // ... and a sweep whose clock was sampled at t=9
	if st.Active() != 1 {
		t.Fatal("a session used after the sweep's clock was read was expired")
	}
}

func TestCGIdle(t *testing.T) {
	if cgIdle(9, 10) != 0 || cgIdle(10, 4) != 6 {
		t.Fatal("cgIdle")
	}
}

// A targeted clear walks every slot, so it also visits the sessions of other
// subscribers, and one of those can have been touched after the clear's clock
// was sampled. Its lastSeen is then ahead of the clear's now: without the
// guard the unsigned idle time wraps to some four billion seconds, the session
// reads as expired, and a clear aimed at one subscriber takes another's.
func TestCGStoreClearTouchedAfterNow(t *testing.T) {
	st := newTestStore(t, 1024)
	const other = 0x0a000006
	target, _ := st.create(mkReq(protoUDP, lanHost, 1111, wanHost, 53, 0))
	kept, _ := st.create(mkReq(protoUDP, other, 2222, wanHost, 53, 0))
	if target == nil || kept == nil {
		t.Fatal("create failed")
	}
	kept.touch(10, 64)                     // a worker's touch at t=10 ...
	if n := st.Clear(lanHost, 9); n != 1 { // ... and a clear whose clock was sampled at t=9
		t.Fatalf("the clear of one subscriber removed %d sessions, want 1", n)
	}
	if n := st.Active(); n != 1 {
		t.Fatalf("%d sessions active after the clear, want 1: the other subscriber's", n)
	}
}
