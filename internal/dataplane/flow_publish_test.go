package dataplane

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The moment between the two index entries of a new record (createInit). The
// record can be found by one of its keys and still be taken back. A test holds
// it there with the lock of the shard its second entry goes into: the creator
// waits for that lock, and the first entry is in.

// halfMade starts the creation of k and returns when its first entry is in the
// index and the second cannot be. finish lets the creator go on and returns
// what it got.
type halfMade struct {
	ft     *flowTable
	first  sessKey // the key the record can be found under
	second sessKey
	sh     *idxShard // the second key's, locked
	done   chan uint32
	idx    uint32
	rev    bool
}

func startHalf(t *testing.T, ft *flowTable, k sessKey, create func() uint32) *halfMade {
	t.Helper()
	r := k.reversed()
	h := &halfMade{ft: ft, first: k, second: r, done: make(chan uint32, 1)}
	if keyFirst(r, r.hash(), k, k.hash()) {
		h.first, h.second = r, k
	}
	h.sh = ft.index.shardFor(h.second.hash())
	if h.sh == ft.index.shardFor(h.first.hash()) {
		t.Fatal("setup: both keys in one shard; choose another tuple")
	}
	before := ft.slab.live()
	h.sh.mu.Lock()
	go func() { h.done <- create() }()
	for deadline := time.Now().Add(5 * time.Second); ; {
		idx, rev, sh, ok := ft.lookup(h.first)
		if ok {
			ft.release(sh)
			if ft.slab.live() == before {
				t.Fatal("setup: found another record")
			}
			h.idx, h.rev = idx, rev
			return h
		}
		if time.Now().After(deadline) {
			h.sh.mu.Unlock()
			t.Fatal("no record under the key that goes in first")
		}
		runtime.Gosched()
	}
}

func (h *halfMade) finish() uint32 {
	h.sh.mu.Unlock()
	return <-h.done
}

func halfTuple(reverse bool) sessKey {
	k := makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 1234, 80, 1)
	first := keyFirst(k, k.hash(), k.reversed(), k.reversed().hash())
	if first == reverse {
		return k.reversed()
	}
	return k // its own key goes in first, unless reverse
}

func eachOrientation(t *testing.T, fn func(t *testing.T, k sessKey)) {
	t.Run("found by the initiator's key", func(t *testing.T) { fn(t, halfTuple(false)) })
	t.Run("found by the answer's key", func(t *testing.T) { fn(t, halfTuple(true)) })
}

// reset is what the packet path does with a RST for the record found in h: the
// state moves under the lock the record was found under, and then the record is
// to be filed for an early visit. The second part runs with the forward key's
// shard locked, which in one orientation is the one the test holds.
func (h *halfMade) reset(t *testing.T, nowSec uint32) {
	t.Helper()
	ft := h.ft
	_, rev, sh, ok := ft.lookup(h.first)
	if !ok {
		t.Fatal("setup: the record is gone")
	}
	f := ft.at(h.idx)
	fwd := ft.index.key.keyOf(f, false)
	closed := ft.trackTCP(f, tcpFlagRST, rev)
	ft.release(sh)
	if !closed {
		t.Fatal("setup: the reset did not close the flow")
	}
	fs := ft.index.shardFor(fwd.hash())
	if fs != h.sh {
		ft.expedite(h.idx, nowSec, fwd)
		return
	}
	ft.expediteLocked(fs, fwd.hash(), h.idx, nowSec, fwd)
}

func wantClean(t *testing.T, what string, ft *flowTable) {
	t.Helper()
	if v := ft.Verify(); len(v) != 0 {
		t.Fatalf("%s: %+v", what, v)
	}
}

// An older record of the same conversation is being torn down: its forward
// entry is gone, the other is not. The new one gets one entry in, a reset is
// handled on it, and the second entry is taken. The record is taken back and
// must be in no chain of the wheel.
func TestRecordTakenBackIsNotFiled(t *testing.T) {
	eachOrientation(t, func(t *testing.T, k sessKey) {
		ft := newFlowTable(4, 1_000_000)
		// The old record's reverse entry has to be the new one's second.
		oldKey := k
		if keyFirst(k.reversed(), k.reversed().hash(), k, k.hash()) {
			oldKey = k.reversed()
		}
		old := ft.create(oldKey, 0, 1, tcpFlagSYN, true)
		if !ft.claim(old) {
			t.Fatal("setup: claim refused")
		}
		h := startHalf(t, ft, k, func() uint32 { return ft.create(k, 0, 2, tcpFlagSYN, true) })
		h.reset(t, 2)
		if ft.at(h.idx).wheelSlot != idxNil {
			t.Fatal("filed a record its creator has not finished")
		}
		if ft.index.shardFor(k.hash()) != h.sh && ft.claim(h.idx) {
			t.Fatal("claimed a record its creator has not finished")
		}
		if got := h.finish(); got != idxNil {
			t.Fatal("setup: the second entry was not taken")
		}
		ft.reclaim(old)
		wantClean(t, "taken back", ft)
		if n := ft.active(); n != 0 {
			t.Fatalf("%d records left", n)
		}
		// The slab hands the same index out again, for other conversations.
		for i := uint16(0); i < 4; i++ {
			mustCreate(t, ft, fk(flowProtoUDP, 0x0a000005, 0x0a000006, 100+i, 53), 3)
		}
		wantClean(t, "reused", ft)
		ft.clear(1_000_004, func(*flowRec) bool { return true })
		wantClean(t, "cleared", ft)
		if n := ft.active(); n != 0 {
			t.Fatalf("%d records after a clear", n)
		}
	})
}

// The control: nothing is in the way of the second entry. The reset is not
// lost: the creator files the record by the state it has by then, and it goes
// after the short timeout of a closed connection.
func TestRecordResetWhileItIsMade(t *testing.T) {
	eachOrientation(t, func(t *testing.T, k sessKey) {
		ft := newFlowTable(4, 1_000_000)
		ft.sweepControlPlane(1_000_000)
		h := startHalf(t, ft, k, func() uint32 { return ft.create(k, 0, 2, tcpFlagSYN, true) })
		h.reset(t, 2)
		idx := h.finish()
		if idx != h.idx {
			t.Fatalf("created %d, found %d", idx, h.idx)
		}
		wantClean(t, "created", ft)
		if slot := ft.at(idx).wheelSlot; slot != (2+10)/flowTickSec {
			t.Fatalf("filed in slot %d, want the closed timeout's, %d", slot, (2+10)/flowTickSec)
		}
		for s := int64(1); s <= 30; s++ {
			ft.sweepControlPlane(1_000_000 + s)
		}
		if n := ft.active(); n != 0 {
			t.Fatal("a closed connection is still there 28 s later")
		}
		wantClean(t, "expired", ft)
	})
}

// What the packet path does to a record it finds half made stays: the creator
// has written all of its own before anybody could see it.
func TestRecordFoundHalfMadeKeepsItsCounts(t *testing.T) {
	eachOrientation(t, func(t *testing.T, k sessKey) {
		dp := NewForwarder(Config{Routes: -1, Outputs: 2})
		fh := NewFlowTable(16, 1_000_000)
		fh.SetExporter(NewFlowExporter(16))
		ft := fh.ft
		id, _ := dp.Pool.Alloc()
		m := dp.Pool.Meta(id)
		m.Reset(Headroom, 60, 0)
		m.L3Off = EthHeaderLen
		pf := pktFields{hasL4: true, hasTCP: true, tcpFlags: tcpFlagSYN}
		pf.fwdDec = fwdWordOf(fwdUseFIB, false)
		tr := flowLookupG(dp, ft, k, true, flowProtoTCP, &pf)
		var idx uint32
		h := startHalf(t, ft, k, func() uint32 {
			flowCommitG(dp, ft, &tr, m, &pf, true, false, fwdActNone, false, false)
			i, _, sh, ok := ft.lookup(k)
			if !ok {
				return idxNil
			}
			ft.release(sh)
			return i
		})
		_, _, sh, _ := ft.lookup(h.first)
		f := ft.at(h.idx)
		if f.pkts.Load() != 1 || f.state.Load()&flowStInFwd == 0 || f.fwdDecision() != pf.fwdDec {
			t.Errorf("found with %d packets, state %#x, decision %v: the first packet is missing",
				f.pkts.Load(), f.state.Load(), f.fwdDecision())
		}
		// The answer, on another worker.
		ft.touch(f, h.idx, 1, 40, true)
		ft.noteTCPFlags(h.idx, tcpFlagSYN|tcpFlagACK, true)
		f.state.Or(flowStAdmitted)
		ft.release(sh)
		if idx = h.finish(); idx != h.idx {
			t.Fatalf("created %d, found %d", idx, h.idx)
		}
		side := ft.exp.at(idx)
		if f.pkts.Load() != 2 || side.revPkts.Load() != 1 || side.revBytes.Load() != 40 {
			t.Fatalf("%d packets, %d of them back (%d bytes); want 2 and 1 (40)", f.pkts.Load(), side.revPkts.Load(), side.revBytes.Load())
		}
		if fl := side.flags.Load() >> expFlagsRevSh & 0xff; uint8(fl) != tcpFlagSYN|tcpFlagACK {
			t.Fatalf("the answer's TCP flags: %#x", fl)
		}
		if f.state.Load()&flowStAdmitted == 0 {
			t.Fatal("the admission was lost")
		}
		wantClean(t, "created", ft)
	})
}

// The interim export stamps a record. It keeps off one that can be taken back
// and handed to another conversation.
func TestInterimExportSkipsAHalfMadeRecord(t *testing.T) {
	k := halfTuple(false) // the export locks the forward key's shard
	fh := NewFlowTable(16, 1_000_000)
	exp := NewFlowExporter(16)
	fh.SetExporter(exp)
	ft := fh.ft
	private := func(f *flowRec, idx uint32) {
		ft.expReset(idx, 0)
		ft.touch(f, idx, 100, 40, false)
	}
	h := startHalf(t, ft, k, func() uint32 {
		return ft.createInit(k, 0, 1, tcpFlagSYN, true, private, nil)
	})
	var cur FlowInterimCursor
	if n := fh.ExportInterim(&cur, 16, 60, 1_000_100); n != 0 {
		t.Errorf("%d records exported of a flow that is being made", n)
	}
	// Nor if the hash is right before the record is filed: a slot that a
	// record of the same hash had before.
	ft.expFiled(h.idx, k.hash())
	if n := fh.ExportInterim(&cur, 16, 60, 1_000_100); n != 0 {
		t.Errorf("%d records exported of a flow with an index entry that is not filed", n)
	}
	if h.finish() == idxNil {
		t.Fatal("setup: not created")
	}
	cur = FlowInterimCursor{}
	if n := fh.ExportInterim(&cur, 16, 60, 1_000_100); n != 1 {
		t.Fatalf("%d records exported once it is made, want 1", n)
	}
}

// Creation, resets, expiry and clearing of the same conversations by many
// workers at about the same time, so that they meet. At least 240,000 attempts, and a
// table in order at the end.
func TestFlowCreateExpireClearStress(t *testing.T) {
	// With few CPUs the workers can be done before a sweeper has had its turn. So they
	// go on until something was expired and cleared, up to a limit.
	const workers, each, limit = 6, 40_000, 1_000_000
	ft := newFlowTable(4096, 1_000_000)
	ft.setTimeouts(flowTimeouts{tcpTransitory: 1, tcpClosed: 1, udp: 1})
	key := func(w, i int) sessKey {
		proto := uint8(flowProtoTCP)
		if i%5 == 0 {
			proto = flowProtoUDP
		}
		k := makeSessKey(proto, 10, 20, uint16(i%1999), 345, 0)
		if w%2 == 1 {
			return k.reversed()
		}
		return k
	}
	met := func() bool { return ft.expired.Load() != 0 && ft.cleared.Load() != 0 }
	var clock atomic.Int64 // the table's, moved on by the workers
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each || i < limit && !met(); i++ {
				k, now := key(w, i), uint32(clock.Add(1)/64)
				ft.create(k, 0, now, tcpFlagSYN, k.proto() == flowProtoTCP)
				ft.admit(k, flowStAdmitted)
				if i%3 != 0 {
					continue
				}
				// A reset for whatever is found, as flowCommitG handles one.
				if idx, rev, sh, ok := ft.lookup(k); ok {
					f := ft.at(idx)
					ft.touch(f, idx, now, 40, rev)
					closed := ft.trackTCP(f, tcpFlagRST, rev)
					fwd := ft.index.key.keyOf(f, false)
					ft.release(sh)
					if closed {
						ft.expedite(idx, now, fwd)
					}
				}
			}
		}()
	}
	var sweepers sync.WaitGroup
	sweepers.Add(2)
	go func() {
		defer sweepers.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			now := 1_000_000 + clock.Load()/64
			ft.sweepControlPlane(now)
			ft.sweepBudget(now)
		}
	}()
	go func() {
		defer sweepers.Done()
		for {
			select {
			case <-stop:
				return
			default:
				ft.clear(1_000_000+clock.Load()/64, func(f *flowRec) bool { return f.srcP%2 == 0 })
			}
		}
	}()
	wg.Wait()
	close(stop)
	sweepers.Wait()
	wantClean(t, "after the storm", ft)
	if ft.created.Load() < workers*each/100 || !met() {
		t.Fatalf("setup: %d created, %d expired, %d cleared: nothing met", ft.created.Load(), ft.expired.Load(), ft.cleared.Load())
	}
	ft.clear(1_100_000, func(*flowRec) bool { return true })
	if n := ft.active(); n != 0 || ft.udpN.Load() != 0 || ft.tcpN.Load() != 0 {
		t.Fatalf("%d records left, gauges tcp %d udp %d", n, ft.tcpN.Load(), ft.udpN.Load())
	}
	wantClean(t, "empty", ft)
	t.Logf("%d created, %d expired, %d cleared, %d refused for room", ft.created.Load(), ft.expired.Load(), ft.cleared.Load(), ft.full.Load())
}

// The order holds where the hashes say nothing: by the ports, and where those
// are the same, by the addresses. A tie would let two workers begin at the two
// ends of one conversation.
func TestKeyFirstBreaksTies(t *testing.T) {
	ordered := func(name string, one, other bool) {
		t.Helper()
		if one == other {
			t.Errorf("%s: the two keys are not ordered (%v from both ends)", name, one)
		}
	}
	for _, tc := range []struct {
		name         string
		src, dst     uint32
		sport, dport uint16
	}{
		{"ports", 0x0a000001, 0x0a000002, 1000, 53},
		{"ports, one address", 0x0a000001, 0x0a000001, 1000, 53},
		{"addresses", 0x0a000001, 0x0a000002, 53, 53},
	} {
		k := fk(flowProtoUDP, tc.src, tc.dst, tc.sport, tc.dport)
		r := k.reversed()
		ordered(tc.name, keyFirst(k, 7, r, 7), keyFirst(r, 7, k, 7))
		ordered(tc.name+", by hash", keyFirst(k, 7, r, 8), keyFirst(r, 8, k, 7))
		k6 := makeSessKey6(flowProtoUDP, [16]byte{15: byte(tc.src)}, [16]byte{15: byte(tc.dst)}, tc.sport, tc.dport, 0)
		r6 := k6.reversed()
		ordered(tc.name+", IPv6", keyFirst(k6, 7, r6, 7), keyFirst(r6, 7, k6, 7))
	}
}
