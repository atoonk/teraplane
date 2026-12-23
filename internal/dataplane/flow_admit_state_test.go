package dataplane

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// The bit itself: what sets it, and that a new record does not start with it.

func TestAdmittedIsNotInherited(t *testing.T) {
	ft := newFlowTable(1, 1_000_000) // one slot: the next record is this one again
	k1 := fk(flowProtoUDP, 0x0a000001, 0x0a000002, 1000, 53)
	i1 := mustCreate(t, ft, k1, 1)
	if ft.at(i1).state.Load()&flowStAdmitted != 0 {
		t.Fatal("a new record is admitted")
	}
	both := flowStAdmitted | flowStSynAdmitted
	ft.admit(k1.reversed(), both) // either direction's key
	if ft.at(i1).state.Load()&both != both {
		t.Fatal("admit did not find the record by its reverse key")
	}
	if !ft.claim(i1) {
		t.Fatal("claim refused")
	}
	ft.reclaim(i1)
	ft.admit(k1, flowStAdmitted) // gone: nothing to do, and nothing to create
	if n := ft.active(); n != 0 {
		t.Fatalf("admit created a record: %d live", n)
	}
	i2 := mustCreate(t, ft, fk(flowProtoUDP, 0x0a000003, 0x0a000004, 1000, 53), 2)
	if i2 != i1 {
		t.Fatalf("setup: slot %d was not reused (got %d)", i1, i2)
	}
	if ft.at(i2).state.Load()&both != 0 {
		t.Fatal("a reused slot inherited the admission of the conversation before")
	}
}

// admit counts nothing and refreshes nothing: it is not a packet.
func TestAdmitIsNotAPacket(t *testing.T) {
	ft := newFlowTable(16, 1_000_000)
	k := fk(flowProtoUDP, 0x0a000001, 0x0a000002, 1000, 53)
	f := ft.at(mustCreate(t, ft, k, 7))
	pkts, seen := f.pkts.Load(), f.lastSeen.Load()
	ft.admit(k, flowStAdmitted)
	if f.pkts.Load() != pkts || f.lastSeen.Load() != seen {
		t.Fatal("admit moved the packet count or the idle clock")
	}
}

// The bit shares its word with the TCP state and the FIN marks of the other
// direction, on another worker.
func TestAdmitConcurrentWithTheStateWord(t *testing.T) {
	ft := newFlowTable(16, 1_000_000)
	k := fk(flowProtoTCP, 0x0a000001, 0x0a000002, 1000, 443)
	both := flowStAdmitted | flowStSynAdmitted
	for i := 0; i < 2000; i++ {
		idx := mustCreate(t, ft, k, 1)
		f := ft.at(idx)
		var wg sync.WaitGroup
		wg.Add(3)
		// Picked up on one worker, opened on another: opened counts for more.
		go func() { defer wg.Done(); ft.admit(k, both) }()
		go func() { defer wg.Done(); ft.admit(k.reversed(), flowStAdmitted) }()
		go func() {
			defer wg.Done()
			ft.trackTCP(f, tcpFlagSYN|tcpFlagACK, true)
			ft.trackTCP(f, tcpFlagFIN, true)
		}()
		wg.Wait()
		if st := f.state.Load(); st&both != both || st&flowStFinRev == 0 {
			t.Fatalf("round %d: state %#x lost a mark", i, st)
		}
		ft.claim(idx)
		ft.reclaim(idx)
	}
}

// A record that is not admitted is still the conversation's record: what is
// known about the application and where the flow was sent are read from it.
func TestUnadmittedRecordIsStillRead(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	ft := newFlowTable(16, 1_000_000)
	k := fk(flowProtoTCP, 0x0a000001, 0x0a000002, 1000, 443)
	idx := mustCreate(t, ft, k, 1)
	want := fwdWordOf(fwdMemberBase+3, true)
	ft.at(idx).setDecisionInit(want)
	ft.at(idx).app.Store(packApp(7, 0, cstClassified, 0, 0))
	for _, tc := range []struct {
		name  string
		flags uint8
		admit bool
		state uint8
	}{
		{"SYN", tcpFlagSYN, false, flowMatchNew},
		{"ACK", tcpFlagACK, false, flowMatchInvalid},
		{"ACK of an admitted connection", tcpFlagACK, true, flowMatchEstablished},
	} {
		if tc.admit {
			ft.admit(k, flowStAdmitted)
		}
		pf := pktFields{hasTCP: true, tcpFlags: tc.flags}
		tr := flowLookupG(dp, ft, k, true, flowProtoTCP, &pf)
		if pf.flowState != tc.state || tr.admitted != tc.admit {
			t.Fatalf("%s: state %d, admitted %v; want %d, %v", tc.name, pf.flowState, tr.admitted, tc.state, tc.admit)
		}
		if tr.idx != idx || pf.fwdDec != want || !pf.appFinal || pf.appID != 7 {
			t.Fatalf("%s: record %d, decision %v, application %d (final %v): not read from the record",
				tc.name, tr.idx, pf.fwdDec, pf.appID, pf.appFinal)
		}
	}
}

// The output found no record, permitted the packet, and lost the race to make
// one to a worker with a packet of the other direction. The packet has passed,
// so the record that won is admitted.
func TestAdmitWhenTheRecordIsMadeByAnother(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	ft := newFlowTable(16, 1_000_000)
	k := fk(flowProtoUDP, 0x0a000001, 0x0a000002, 1000, 53)
	id, _ := dp.Pool.Alloc()
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, 60, 0)
	m.L3Off = EthHeaderLen
	pf := pktFields{hasL4: true, sport: 1000, dport: 53}
	tr := flowLookupG(dp, ft, k, true, flowProtoUDP, &pf)
	idx := mustCreate(t, ft, k.reversed(), 1)
	flowCommitG(dp, ft, &tr, m, &pf, true, false, fwdActNone, true, true)
	if ft.at(idx).state.Load()&flowStAdmitted == 0 {
		t.Fatal("the packet passed and its conversation is not admitted")
	}
	// Refused instead: nothing.
	k2 := fk(flowProtoUDP, 0x0a000001, 0x0a000002, 1001, 53)
	tr = flowLookupG(dp, ft, k2, true, flowProtoUDP, &pf)
	idx = mustCreate(t, ft, k2.reversed(), 1)
	flowCommitG(dp, ft, &tr, m, &pf, false, false, fwdActNone, true, true)
	if ft.at(idx).state.Load()&flowStAdmitted != 0 {
		t.Fatal("a refused packet admitted the conversation")
	}
	// A SYN opens it, a SYN-ACK does not.
	for flags, want := range map[uint8]uint32{tcpFlagSYN: flowStAdmitted | flowStSynAdmitted, tcpFlagSYN | tcpFlagACK: flowStAdmitted} {
		k3 := fk(flowProtoTCP, 0x0a000001, 0x0a000002, 1000+uint16(flags), 443)
		pf := pktFields{hasL4: true, hasTCP: true, tcpFlags: flags}
		tr = flowLookupG(dp, ft, k3, true, flowProtoTCP, &pf)
		idx = mustCreate(t, ft, k3.reversed(), 1)
		flowCommitG(dp, ft, &tr, m, &pf, true, false, fwdActNone, true, true)
		if got := ft.at(idx).state.Load() & (flowStAdmitted | flowStSynAdmitted); got != want {
			t.Fatalf("flags %#x: admission %#x, want %#x", flags, got, want)
		}
	}
}

// Both ends of a conversation speak first, on two workers. One of the two
// creates makes the record and the other finds it taken; it must not happen
// that each finds the other's half-made record and both give up, or a packet
// that has left the router has left no conversation behind for its answer.
func TestFlowCreateRaceFromBothSides(t *testing.T) {
	ft := newFlowTable(64, 1_000_000)
	const rounds = 200_000
	var start, done [2]atomic.Uint32
	var got [2]uint32
	keys := func(i int) [2]sessKey {
		k := fk(flowProtoUDP, 0x0a000001, 0x0a000002, uint16(i), uint16(i>>4))
		return [2]sessKey{k, k.reversed()}
	}
	go func() {
		for i := 1; i <= rounds; i++ {
			for start[1].Load() != uint32(i) {
				runtime.Gosched()
			}
			got[1] = ft.create(keys(i)[1], 1, 1, 0, false)
			done[1].Store(uint32(i))
		}
	}()
	none := 0
	for i := 1; i <= rounds; i++ {
		start[1].Store(uint32(i))
		got[0] = ft.create(keys(i)[0], 0, 1, 0, false)
		for done[1].Load() != uint32(i) {
			runtime.Gosched()
		}
		if keys(i)[0] == keys(i)[1] {
			t.Fatal("setup: a symmetric tuple")
		}
		won := idxNil
		for _, idx := range got {
			if idx != idxNil {
				if won != idxNil {
					t.Fatalf("round %d: two records of one conversation", i)
				}
				won = idx
			}
		}
		if won == idxNil {
			none++
			continue
		}
		ft.claim(won)
		ft.reclaim(won)
	}
	if none != 0 {
		t.Fatalf("%d of %d conversations got no record", none, rounds)
	}
	if n := ft.active(); n != 0 {
		t.Fatalf("%d records left", n)
	}
}

// A record in the making is in the index under one of its keys. A packet of
// either direction that passes meanwhile admits it.
func TestAdmitFindsARecordInTheMaking(t *testing.T) {
	k := fk(flowProtoUDP, 0x0a000001, 0x0a000002, 1000, 53)
	for _, missing := range []sessKey{k, k.reversed()} {
		for _, packet := range []sessKey{k, k.reversed()} {
			ft := newFlowTable(16, 1_000_000)
			f := ft.at(mustCreate(t, ft, k, 1))
			ft.index.remove(missing)
			ft.admit(packet, flowStAdmitted)
			if f.state.Load()&flowStAdmitted == 0 {
				t.Fatalf("entry %+v missing, packet %+v: not admitted", missing, packet)
			}
		}
	}
}

// Between the lookup and the commit the record can go, and the slot can be given
// to another conversation. A packet that has passed still admits its own, if
// that has a record again, and nothing else; it makes none.
func TestAdmitWhenTheRecordWentInBetween(t *testing.T) {
	const old, other = 1000, 1001
	for _, rev := range []bool{false, true} {
		for _, tc := range []struct {
			name      string
			next      uint16 // the source port of the record that takes the slot, 0 for none
			mirrored  bool   // made from the other end
			moved     bool   // in another slot, the old one has another conversation
			permitted bool
			last      bool // no filter comes after the one that permitted it
			dying     bool // the old record's reverse entry is still there
			want      bool
		}{
			{"made again elsewhere", old, false, true, true, true, false, true},
			{"made again elsewhere from the other end", old, true, true, true, true, false, true},
			{"made again from the other end", old, true, false, true, true, false, true},
			{"another conversation", other, false, false, true, true, false, false},
			{"no record", 0, false, false, true, true, false, false},
			{"made again elsewhere, the packet refused", old, false, true, false, true, false, false},
			{"made again elsewhere, another filter to come", old, false, true, true, false, false, false},
			{"being torn down", 0, false, false, true, true, true, false},
		} {
			name := tc.name + ", forward"
			if rev {
				name = tc.name + ", reverse"
			}
			t.Run(name, func(t *testing.T) {
				dp := NewForwarder(Config{Routes: -1, Outputs: 2})
				ft := newFlowTable(2, 1_000_000)
				tuple := func(sport uint16) sessKey { return fk(flowProtoTCP, 0x0a000001, 0x0a000002, sport, 443) }
				first := mustCreate(t, ft, tuple(old), 1)
				k := tuple(old)
				if rev {
					k = k.reversed()
				}
				id, _ := dp.Pool.Alloc()
				m := dp.Pool.Meta(id)
				m.Reset(Headroom, 60, 0)
				m.L3Off = EthHeaderLen
				pf := pktFields{hasL4: true, hasTCP: true, tcpFlags: tcpFlagSYN}
				tr := flowLookupG(dp, ft, k, true, flowProtoTCP, &pf)
				if !ft.claim(first) {
					t.Fatal("setup: claim refused")
				}
				if !tc.dying {
					ft.reclaim(first)
				}
				at := first // where the conversation of tc.next is
				if tc.moved && mustCreate(t, ft, tuple(other+1), 2) != first {
					t.Fatal("setup: the slot was not taken")
				}
				if tc.next != 0 {
					n := tuple(tc.next)
					if tc.mirrored {
						n = n.reversed()
					}
					if at = mustCreate(t, ft, n, 2); (at == first) == tc.moved {
						t.Fatal("setup: the wrong slot")
					}
				}
				live := ft.active()
				pkts := ft.at(at).pkts.Load()
				flowCommitG(dp, ft, &tr, m, &pf, tc.permitted, false, fwdActNone, true, tc.last)
				both := flowStAdmitted | flowStSynAdmitted
				st := ft.at(at).state.Load()
				if got := st&both == both; got != tc.want || !tc.want && st&both != 0 {
					t.Fatalf("admission %#x, want %v", st&both, tc.want)
				}
				if at != first && ft.at(first).state.Load()&both != 0 {
					t.Fatal("the conversation in the old slot was admitted")
				}
				if ft.active() != live || ft.at(at).pkts.Load() != pkts {
					t.Fatal("something besides the admission was carried over")
				}
				if tc.dying {
					ft.reclaim(first)
				}
				wantClean(t, "after the commit", ft)
			})
		}
	}
}

// An old record of the conversation is being torn down and still in the index
// under its reverse key; the one that takes its place is there under the other.
func TestAdmitPassesOverADyingRecord(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	id, _ := dp.Pool.Alloc()
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, 60, 0)
	m.L3Off = EthHeaderLen
	ft := newFlowTable(4, 1_000_000)
	k := fk(flowProtoTCP, 0x0a000001, 0x0a000002, 1000, 443)
	old := mustCreate(t, ft, k, 1)
	// A packet that is under way has found the old record by its reverse key.
	pf := pktFields{hasL4: true, hasTCP: true, tcpFlags: tcpFlagSYN}
	tr := flowLookupG(dp, ft, k.reversed(), true, flowProtoTCP, &pf)
	ft.claim(old)
	// Its place is taken: a creation holds the first entry and waits for the
	// second.
	next := ft.slab.alloc()
	f := ft.at(next)
	f.addrs, f.srcP, f.dstP, f.wheelSlot = k.addrs, k.srcPort(), k.dstPort(), idxNil
	f.state.Store(uint32(flowProtoTCP)<<flowStProtoSh | flowStPublished)
	if ok, _ := ft.index.insertNew(k, k.hash(), next, false); !ok {
		t.Fatal("setup: the forward key is taken")
	}
	for _, packet := range []sessKey{k, k.reversed()} {
		f.state.And(^flowStAdmitted)
		ft.admit(packet, flowStAdmitted)
		if f.state.Load()&flowStAdmitted == 0 {
			t.Fatalf("packet %+v: the record that took over is not admitted", packet)
		}
		if ft.at(old).state.Load()&flowStAdmitted != 0 {
			t.Fatalf("packet %+v: the dying record was admitted", packet)
		}
	}
	f.state.And(^flowStAdmitted)
	flowCommitG(dp, ft, &tr, m, &pf, true, false, fwdActNone, true, true)
	if both := flowStAdmitted | flowStSynAdmitted; f.state.Load()&both != both || ft.at(old).state.Load()&both != 0 {
		t.Fatalf("a permit for the old record: state %#x, and %#x of the one that took over",
			ft.at(old).state.Load(), f.state.Load())
	}
}
