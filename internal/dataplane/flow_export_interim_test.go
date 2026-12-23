package dataplane

import (
	"sync"
	"sync/atomic"
	"testing"
)

// The interim export walks the slab by index. What it exports has to be a
// flow: not a record that is being made and may be taken back, not a free one.

// interimRig is a table with an exporter, and create as the packet path does
// it: one packet of 40 bytes counted before the record can be found.
func interimRig(limit uint32) (fh *FlowHandle, exp *FlowExporter, create func(k sessKey, nowSec uint32) uint32) {
	fh = NewFlowTable(limit, 1_000_000)
	exp = NewFlowExporter(4096)
	fh.SetExporter(exp)
	ft := fh.ft
	return fh, exp, func(k sessKey, nowSec uint32) uint32 {
		return ft.createInit(k, 0, nowSec, tcpFlagSYN, k.proto() == flowProtoTCP, func(f *flowRec, idx uint32) {
			ft.expReset(idx, 0)
			ft.touch(f, idx, nowSec, 40, false)
		}, nil)
	}
}

// A conversation exists already, and is idle: it is not the interim export's to
// report. Workers that try to create it again are refused every time, and none
// of the records they give back may be exported.
func TestInterimExportOfRefusedCreations(t *testing.T) {
	for _, symmetric := range []bool{false, true} {
		fh, exp, create := interimRig(128)
		k := makeSessKey(flowProtoTCP, 10, 20, 1234, 80, 1)
		if symmetric { // one key, one entry
			k = makeSessKey(flowProtoTCP, 10, 10, 80, 80, 1)
		}
		if create(k, 1) == idxNil {
			t.Fatal("setup: not created")
		}
		var made atomic.Uint32
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				key := k
				if w == 1 {
					key = k.reversed()
				}
				// Due and active on the face of it: created long ago for the
				// walk's clock, with a packet a moment ago.
				for i := 0; i < 400_000; i++ {
					if fh.ft.createInit(key, 0, 1, tcpFlagSYN, true, func(f *flowRec, idx uint32) {
						fh.ft.expReset(idx, 0)
						fh.ft.touch(f, idx, 100, 40, false)
					}, nil) != idxNil {
						made.Add(1)
					}
				}
			}()
		}
		go func() { wg.Wait(); close(stop) }()
		var cur FlowInterimCursor
		for done := false; !done; {
			select {
			case <-stop:
				done = true
			default:
			}
			if n := fh.ExportInterim(&cur, 4, 60, 1_000_100); n != 0 {
				t.Errorf("exported %d records of creations that were refused: %+v", n, exp.Drain(nil))
				<-stop
				break
			}
		}
		if made.Load() != 0 {
			t.Fatalf("setup: %d second records of one conversation", made.Load())
		}
		wantClean(t, "after the refusals", fh.ft)
	}
}

// An exporter that is attached later finds the flows that are there.
func TestInterimExportAttachedToAPopulatedTable(t *testing.T) {
	fh := NewFlowTable(256, 1_000_000)
	ft := fh.ft
	const flows = 100
	for i := uint16(0); i < flows; i++ {
		k := fk(flowProtoUDP, 0x0a000001, 0x0a000002, 1000+i, 53)
		if i%2 == 1 {
			k = k.reversed()
		}
		if i == 0 {
			k = makeSessKey(flowProtoUDP, 10, 10, 53, 53, 0) // symmetric
		}
		idx := mustCreate(t, ft, k, 1)
		ft.touch(ft.at(idx), idx, 90, 40, false)
	}
	gone := mustCreate(t, ft, fk(flowProtoUDP, 0x0a000001, 0x0a000003, 1, 53), 1)
	ft.claim(gone)
	ft.reclaim(gone)
	k6 := makeSessKey6(flowProtoUDP, [16]byte{1}, [16]byte{2}, 1, 53, 0)
	i6 := fh.ft6.create(k6, 0, 1, 0, false)
	fh.ft6.touch(fh.ft6.at(i6), i6, 90, 40, false)

	for round := 0; round < 2; round++ { // attached, taken off, attached again
		exp := NewFlowExporter(4096)
		fh.SetExporter(exp)
		var cur FlowInterimCursor
		if n := fh.ExportInterim(&cur, 2*fh.InterimSlots(), 60, 1_000_100); n != flows+1 {
			t.Fatalf("round %d: %d flows exported, want %d", round, n, flows+1)
		}
		if got := len(exp.Drain(nil)); got != flows+1 {
			t.Fatalf("round %d: %d records, want %d", round, got, flows+1)
		}
		fh.SetExporter(nil)
	}
}

// The hash goes with the record, and a new one in the slot has none until it is
// filed.
func TestExportHashFollowsTheRecord(t *testing.T) {
	fh, _, create := interimRig(1) // one slot
	ft := fh.ft
	hash := func() uint32 { return ft.exp.at(0).fwdHash.Load() }
	k := fk(flowProtoTCP, 0x0a000001, 0x0a000002, 1000, 53)
	idx := create(k, 1)
	if hash() != k.hash() {
		t.Fatalf("filed: hash %#x, want %#x", hash(), k.hash())
	}
	ft.claim(idx)
	ft.reclaim(idx)
	if hash() != 0 {
		t.Fatalf("freed: hash %#x", hash())
	}
	ft.exp.at(0).fwdHash.Store(k.hash()) // whatever a slot may be left with
	k2 := fk(flowProtoTCP, 0x0a000003, 0x0a000004, 1000, 53)
	h := startHalf(t, ft, k2, func() uint32 { return create(k2, 1) })
	if hash() != 0 {
		t.Errorf("being made: hash %#x", hash())
	}
	h.finish()
	if hash() != k2.hash() {
		t.Fatalf("filed: hash %#x, want %#x", hash(), k2.hash())
	}
}

// Flows that stay, with packets all the time, among others that come and go and
// creations that are refused because the flow is there already. Each
// that stays is exported once per interval and with all of its packets, and
// nothing is exported that was never made.
func TestInterimExportUnderChurn(t *testing.T) {
	const stay, intervals, active = 64, 20, 60
	fh, exp, create := interimRig(4096)
	ft := fh.ft
	type side struct{ count, packets int }
	keep := make([]sessKey, stay)
	for i := range keep {
		keep[i] = fk(flowProtoUDP, 0x0a000001, 0x0a000002, uint16(10_000+i), 53)
		if create(keep[i], 0) == idxNil {
			t.Fatal("setup: not created")
		}
	}
	var clock atomic.Uint32
	var room atomic.Int64 // final records the exporter has room for: its buffer is finite
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < 3; w++ { // come and go, and be refused
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if create(keep[i%stay], clock.Load()) != idxNil {
					t.Error("a second record of a flow that is there")
				}
				if room.Add(-1) < 0 {
					continue
				}
				k := fk(flowProtoTCP, 0x0a000005, 0x0a000006, uint16(1+i%500), 53)
				if w == 1 {
					k = k.reversed()
				}
				if idx := create(k, clock.Load()); idx != idxNil && ft.claim(idx) {
					ft.reclaim(idx)
				}
			}
		}()
	}
	exported := map[uint16]*side{}
	collect := func(reason uint8) {
		for _, ev := range exp.Drain(nil) {
			switch {
			case ev.SrcPort >= 10_000 && ev.Reason == reason:
				s := exported[ev.SrcPort]
				if s == nil {
					s = &side{}
					exported[ev.SrcPort] = s
				}
				s.count++
				s.packets += int(ev.Packets)
			case ev.Reason == FlowEndActive:
				t.Errorf("exported as active: %+v", ev)
			}
		}
	}
	var cur FlowInterimCursor
	sent := 1 // the opener
	for n := 1; n <= intervals; n++ {
		for step := uint32(1); step <= 6; step++ { // a packet every ten seconds
			now := uint32(n-1)*active + step*10
			clock.Store(now)
			for _, k := range keep {
				idx, rev, sh, ok := ft.lookup(k)
				if !ok {
					t.Fatal("setup: a flow that stays is gone")
				}
				ft.touch(ft.at(idx), idx, now, 40, rev)
				ft.release(sh)
			}
			sent++
			room.Store(100)
			// More than a pass, each time.
			fh.ExportInterim(&cur, 3*fh.InterimSlots(), active, 1_000_000+int64(now))
			collect(FlowEndActive)
		}
		for _, k := range keep {
			if s := exported[k.srcPort()]; s == nil || s.count != n {
				t.Fatalf("interval %d: flow %d exported %+v, want %d times", n, k.srcPort(), s, n)
			}
		}
	}
	close(stop)
	wg.Wait()
	for _, k := range keep {
		if s := exported[k.srcPort()]; s.packets != sent {
			t.Fatalf("flow %d: %d packets exported, %d sent", k.srcPort(), s.packets, sent)
		}
	}
	if n := exp.Stats().Dropped; n != 0 {
		t.Fatalf("setup: %d records did not fit the exporter", n)
	}
	wantClean(t, "after the churn", ft)
}

// 0 is what fwdHash is cleared to, and it is a hash like any other: a record
// whose forward key has it is exported too. What decides is the index entry.
func TestInterimExportOfAKeyThatHashesToZero(t *testing.T) {
	// FNV multiplies by an odd number, so it can be undone: the ports that take
	// the accumulator to the last word, which then cancels it.
	const prime = uint32(16777619)
	inverse := prime
	for i := 0; i < 5; i++ {
		inverse *= 2 - prime*inverse
	}
	k := makeSessKey(flowProtoUDP, 0x0a000001, 0x0a000002, 0, 0, 0)
	k.ports = k.addrs.hashMix(2166136261) ^ k.aux*inverse
	if k.hash() != 0 {
		t.Fatalf("setup: the hash is %#x", k.hash())
	}
	fh, exp, create := interimRig(16)
	idx := create(k, 1)
	fh.ft.touch(fh.ft.at(idx), idx, 90, 40, false)
	var cur FlowInterimCursor
	if n := fh.ExportInterim(&cur, 16, 60, 1_000_100); n != 1 {
		t.Fatalf("%d records exported, want 1", n)
	}
	if ev := exp.Drain(nil); len(ev) != 1 || ev[0].Packets != 2 {
		t.Fatalf("exported: %+v", ev)
	}
	fh.ft.claim(idx)
	fh.ft.reclaim(idx)
	cur = FlowInterimCursor{}
	if n := fh.ExportInterim(&cur, 16, 60, 1_000_200); n != 0 {
		t.Fatalf("%d records exported of an empty table", n)
	}
}
