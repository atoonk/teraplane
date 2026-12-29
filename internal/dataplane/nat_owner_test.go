package dataplane

import (
	"encoding/binary"
	"fmt"
	"maps"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// An entry of an index belongs to one record. These tests are about records that want
// the same entry: two workers that create one conversation, a conversation that starts
// again while its old session is being reclaimed, and mappings without a port.

// ownerSound fails the test if the store disagrees with itself, does not hold n
// sessions, or has a mapping without its two entries.
func ownerSound(t *testing.T, h *CGStoreHandle, n int) {
	t.Helper()
	if v := h.verifyAtRest(); len(v) != 0 {
		dumpViolations(t, v)
		if v[0].Check == "test-lock" {
			t.FailNow() // what follows would wait for it
		}
		t.Errorf("the store has %d faults", len(v))
	}
	if got := h.Active(); got != n {
		t.Errorf("%d sessions, want %d", got, n)
	}
	st, live := h.st, 0
	for i := range st.mappings.next {
		m := st.mappings.at(i)
		if m.sessions.Load() <= 0 {
			continue
		}
		live++
		if at, ok := st.mapLookup(st.mapFwd, m.fwdKey(), cgFwd); !ok || at != i {
			t.Errorf("mapping %d has no forward entry", i)
		}
		if at, ok := st.mapLookup(st.mapRev, m.revKey(), cgRev); !ok || at != i {
			t.Errorf("mapping %d has no reverse entry", i)
		}
	}
	if fwd, rev := st.mapFwd.used(), st.mapRev.used(); fwd != live || rev != live || st.mappings.live() != live {
		t.Errorf("%d mappings in use, %d allocated, %d forward and %d reverse entries", live, st.mappings.live(), fwd, rev)
	}
	ports := 0
	for _, p := range h.Stats().Ports {
		ports += p.Used
	}
	if live == 0 && (st.subs.live() != 0 || ports != 0) {
		t.Errorf("no mapping is left, but %d subscribers and %d ports", st.subs.live(), ports)
	}
}

// verifyCounted is VerifyCounted, and says only whether the counts were compared.
func (h *CGStoreHandle) verifyCounted() ([]CGViolation, bool) {
	v, counts := h.VerifyCounted()
	return v, counts == CGCountsCompared
}

// verifyAtRest is Verify for a store at which no worker is busy. There the counts must have
// been compared. If not, a piece of bookkeeping was begun and is never done, or it was done
// twice, and Verify would not say so.
//
// A worker that has not given a lock back would stop Verify for ever. That is looked for
// first, so it is a failed test and no test that hangs.
func (h *CGStoreHandle) verifyAtRest() []CGViolation {
	for i := range h.st.index.shards {
		mu := &h.st.index.shards[i].mu
		for end := time.Now().Add(10 * time.Second); !mu.TryLock(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				return []CGViolation{{Check: "test-lock", Index: cgNil, Detail: fmt.Sprintf("the lock of shard %d is still held", i)}}
			}
		}
		mu.Unlock()
	}
	v, counted := h.verifyCounted()
	if b, d := h.st.booksBegun(), h.st.booksDone(); b != d || !counted {
		v = append(v, CGViolation{Check: "test-books", Index: cgNil,
			Detail: fmt.Sprintf("%d pieces of bookkeeping begun, %d done, counts compared: %v", b, d, counted)})
	}
	return v
}

// deadline ends the test program with all stacks if the test is not done in time: workers
// that wait for each other never are.
func deadline(t *testing.T) {
	timer := time.AfterFunc(3*time.Minute, func() { panic(t.Name() + " does not end: do its workers wait for each other?") })
	t.Cleanup(func() { timer.Stop() })
}

// leased3000 makes a lease for the port 3000 of lanHost.
func leased3000(t *testing.T, h *CGStoreHandle) CGPinResult {
	t.Helper()
	pin, got := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost, InPort: 3000, ExtAddr: natExt})
	if got != CGPinOK {
		t.Error("setup: the lease was refused:", got)
	}
	return pin
}

func (ix *cgMapIndex) used() (n int) {
	for i := range ix.shards {
		n += ix.shards[i].used
	}
	return n
}

// GRE has no port, so behind one external address only one inside host can have it. Two
// hosts with one address in two tables are two hosts. The first one keeps its mapping.
func TestPortlessSameHostInTwoTables(t *testing.T) {
	for _, rem := range []uint32{wanHost, wanHost + 1} { // the first one's remote, and another
		h := NewCGStore(64, wholeRange(natExt), nil)
		st := h.st
		one := mkReq(protoGRE, lanHost, 0, wanHost, 0, 100)
		st.create(one)
		two := one
		two.VRF, two.RemAddr = 7, rem
		if se, _ := st.create(two); se != nil {
			t.Error("the second host has got the address too")
		}
		if m, ok := st.mappingByExternal(protoGRE, natExt, 0); !ok || m.vrf != 0 {
			t.Error("the first host has lost its mapping")
		}
		if n := st.collide.Load(); n != 1 {
			t.Errorf("counted %d refusals, want 1", n)
		}
		ownerSound(t, h, 1)
		one.RemAddr = wanHost + 2
		if se, _ := st.create(one); se == nil {
			t.Error("the first host can talk to no other remote")
		}
		ownerSound(t, h, 2)
		h.Clear(0, nil)
		if se, _ := st.create(two); se == nil {
			t.Error("the address is free again, but the second host does not get it")
		}
		ownerSound(t, h, 1)
		h.Clear(0, nil)
		ownerSound(t, h, 0)
	}
}

// The second host's packets are refused for the address's sake. There are free ports, so
// they are not counted as out of ports: the server raises an alarm for an empty pool then.
func TestPortlessRefusalIsNoEmptyPool(t *testing.T) {
	dp, h := cgRig(t, 64)
	if out, _ := natInject(t, dp, 0, mkGRE(lanHost, wanHost)); out == nil {
		t.Fatal("setup: the first host's packet was dropped")
	}
	for n := uint64(1); n <= 2; n++ {
		if out, _ := natInject(t, dp, 0, mkGRE(lanHost+1, wanHost)); out != nil {
			t.Error("the second host's packet left")
		}
		if r := h.Refusals(); r != (CGRefusals{PortlessCollision: n}) || dp.Nat.OutOfPorts != 0 || dp.Nat.TableFull != 0 {
			t.Errorf("packet %d: counted %+v, %d out of ports, %d table full", n, r, dp.Nat.OutOfPorts, dp.Nat.TableFull)
		}
	}
	// Nor is it one that a moment later is none, which a lease would be told.
	if _, got := h.PinMapping(CGPinReq{Proto: protoGRE, InAddr: lanHost + 1, ExtAddr: natExt}); got != CGPinNoResources {
		t.Error("a lease for the second host:", got)
	}
	ownerSound(t, h, 1)
}

// A refusal that is not for want of a port or a block is not out of ports, which is what
// the server raises its alarm for an empty pool for. Each has a reason of its own.
//
// All that the search for a port or a block ends with is out of ports. So no real exhaustion
// is missed, but there is a known false alarm: one subscriber that has used up its own part
// (its block, its blocks, its address) raises it too, while the pool has free ports.
func TestOnlyWantOfAPortIsOutOfPorts(t *testing.T) {
	const detHost = lanHost + 1
	ports := func(addr uint32, lo, hi uint16) []CGPoolSpec {
		return []CGPoolSpec{{Addrs: []uint32{addr}, PortLo: lo, PortHi: hi}}
	}
	det := func(t *testing.T, h *CGStoreHandle) {
		t.Helper()
		// Two hosts with a block each, and the ports from 2176 on are nobody's.
		if err := h.SetDeterministic(DetSpec{From: []NATExtRange{{Lo: detHost, Hi: detHost + 1}}, Addrs: []uint32{natExt},
			PortLo: 2048, PortHi: 2180, BlocksPerAddr: 2, PortsPerSub: 64}); err != nil {
			t.Fatal(err)
		}
	}
	fill := func(t *testing.T, h *CGStoreHandle, host uint32, n int) {
		t.Helper()
		for i := range n {
			if se, _ := h.st.create(mkReq(protoUDP, host, uint16(3000+i), wanHost, 80, 100)); se == nil {
				t.Fatal("setup: no session")
			}
		}
	}
	blocks := func(maxPorts int) func(t *testing.T, h *CGStoreHandle) {
		return func(t *testing.T, h *CGStoreHandle) { h.SetPortBlocks(64, 0, maxPorts, nil) }
	}
	blocksAnd := func(hosts, n int) func(t *testing.T, h *CGStoreHandle) {
		return func(t *testing.T, h *CGStoreHandle) {
			h.SetPortBlocks(64, 0, 64, nil)
			for i := range hosts {
				fill(t, h, lanHost+2+uint32(i), n)
			}
		}
	}
	two := []CGPoolSpec{{Addrs: []uint32{natExt, natExt + 1}, PortLo: 2048, PortHi: 2111}}
	for _, tc := range []struct {
		name  string
		pool  []CGPoolSpec // the rule names no address if it has two
		setup func(t *testing.T, h *CGStoreHandle)
		host  uint32
		open  int // sessions of the host that fit
		ports uint64
		table uint64
		want  CGRefusals
	}{
		{"no free port", ports(natExt, 2048, 2049), nil, lanHost, 2, 1, 0, CGRefusals{PoolExhausted: 1}},
		{"no free port on either address", two, func(t *testing.T, h *CGStoreHandle) {
			fill(t, h, lanHost+2, 64) // a host stays on one address
			fill(t, h, lanHost+3, 64)
		}, lanHost, 0, 1, 0, CGRefusals{PoolExhausted: 1}},
		{"no room for a block", ports(natExt, 2048, 2111), blocksAnd(1, 1), lanHost, 0, 1, 0, CGRefusals{BlockGridFull: 1}},
		{"no room for a block on either address", two, blocksAnd(2, 1), lanHost, 0, 1, 0, CGRefusals{BlockGridFull: 1}},
		{"no block on either address has a free port", two, blocksAnd(2, 64), lanHost, 0, 1, 0, CGRefusals{BlockGridFull: 1}},
		{"deterministic blocks all used up", ports(natExt, 2040, 2180), func(t *testing.T, h *CGStoreHandle) {
			det(t, h)
			fill(t, h, detHost+1, 64)
		}, detHost, 64, 1, 0, CGRefusals{PoolExhausted: 1}},
		{"deterministic, and the other blocks are nobody's", []CGPoolSpec{{Addrs: []uint32{natExt}, PortLo: 2048, PortHi: 2239}, {Addrs: []uint32{natExt + 1}}},
			func(t *testing.T, h *CGStoreHandle) {
				if err := h.SetDeterministic(DetSpec{From: []NATExtRange{{Lo: detHost, Hi: detHost}}, Addrs: []uint32{natExt},
					PortLo: 2048, PortHi: 2239, BlocksPerAddr: 3, PortsPerSub: 64}); err != nil {
					t.Fatal(err)
				}
			}, detHost, 64, 1, 0, CGRefusals{PoolExhausted: 1}},
		{"half a block is left", ports(natExt, 2048, 2239), func(t *testing.T, h *CGStoreHandle) {
			h.SetPortBlocks(128, 0, 128, nil)
			fill(t, h, lanHost+2, 128)
		}, lanHost, 0, 1, 0, CGRefusals{BlockGridFull: 1}},
		{"two halves of a block are left, not side by side", ports(natExt, 2048, 2239), func(t *testing.T, h *CGStoreHandle) {
			h.SetPortBlocks(128, 0, 128, nil)
			ap := h.st.ports.byIP[natExt]
			one, oneHi, _ := ap.allocBlock(1)
			ap.allocBlock(1)
			three, threeHi, _ := ap.allocBlock(1)
			ap.freeBlock(one, oneHi)
			ap.freeBlock(three, threeHi)
		}, lanHost, 0, 1, 0, CGRefusals{BlockGridFull: 1}},

		// The known false alarm.
		{"its address is full, the other idle", two, nil, lanHost, 64, 1, 0, CGRefusals{PoolExhausted: 1}},
		{"deterministic block used up", ports(natExt, 2048, 2180), det, detHost, 64, 1, 0, CGRefusals{PoolExhausted: 1}},
		{"last block used up", ports(natExt, 2048, 4095), blocks(64), lanHost, 64, 1, 0, CGRefusals{PoolExhausted: 1}},
		{"room for its next block only on the other address", two, blocks(128), lanHost, 64, 1, 0, CGRefusals{BlockGridFull: 1}},

		{"session limit", nil, func(t *testing.T, h *CGStoreHandle) { h.SetLimits(1, 0) }, lanHost, 1, 0, 0, CGRefusals{SessionLimit: 1}},
		{"port limit", nil, func(t *testing.T, h *CGStoreHandle) { h.SetLimits(0, 1) }, lanHost, 1, 0, 0, CGRefusals{PortLimit: 1}},
		{"address of a deterministic pool", ports(natExt, 2048, 2180), det, lanHost, 0, 0, 0, CGRefusals{DetGround: 1}},
		{"no subscriber record", nil, func(t *testing.T, h *CGStoreHandle) { h.st.subs.limit = h.st.subs.next }, lanHost, 0, 0, 1, CGRefusals{StoreFull: 1}},
		{"no mapping record", nil, func(t *testing.T, h *CGStoreHandle) { h.st.mappings.limit = h.st.mappings.next }, lanHost, 0, 0, 1, CGRefusals{StoreFull: 1}},
		{"no slot for the mapping", nil, func(t *testing.T, h *CGStoreHandle) {
			for i := range h.st.mapFwd.shards {
				h.st.mapFwd.shards[i].used = len(h.st.mapFwd.shards[i].slots) - 1
			}
		}, lanHost, 0, 0, 1, CGRefusals{StoreFull: 1}},
		{"no session record", nil, func(t *testing.T, h *CGStoreHandle) { h.st.sessions.limit = h.st.sessions.next }, lanHost, 0, 0, 1, CGRefusals{StoreFull: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.pool == nil {
				tc.pool = wholeRange(natExt)
			}
			h := NewCGStore(1024, tc.pool, nil)
			h.st.epoch -= int64(time.Minute) // no record is made in its first second
			rule := NATMasqRule{Name: "m", Prefix: lanHost &^ 0xff, Mask: 0xffffff00, ExtAddr: natExt}
			if len(tc.pool[0].Addrs) > 1 {
				rule.ExtAddr = 0
			}
			cfg := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside}, Masquerade: []NATMasqRule{rule}}
			cfg.SetCGStore(h)
			dp := natRig(t, cfg)
			if tc.setup != nil {
				tc.setup(t, h)
			}
			h.EnableNATLogging(1 << 12)
			for i := range tc.open + 1 {
				out, _ := natInject(t, dp, 0, mkUDPPol(tc.host, wanHost, uint16(5000+i), 80))
				if (out != nil) != (i < tc.open) {
					t.Fatalf("packet %d of %d that fit: sent %t", i+1, tc.open, out != nil)
				}
			}
			if r := h.Refusals(); r != tc.want || dp.Nat.OutOfPorts != tc.ports || dp.Nat.TableFull != tc.table {
				t.Errorf("counted %d out of ports, %d table full and %+v, want %d, %d and %+v",
					dp.Nat.OutOfPorts, dp.Nat.TableFull, r, tc.ports, tc.table, tc.want)
			}
			// The log record.
			got, want := map[NATLogKind]uint64{}, map[NATLogKind]uint64{}
			evs := make([]NATLogEvent, 1<<12)
			for _, e := range evs[:h.DrainNATLog(evs)] {
				if e.Kind == NATLogPoolExhaust || e.Kind == NATLogQuota {
					got[e.Kind]++
				}
			}
			switch {
			case tc.want.SessionLimit+tc.want.PortLimit != 0 || tc.name == "last block used up":
				want[NATLogQuota] = 1
			case tc.want.StoreFull == 0:
				want[NATLogPoolExhaust] = 1
			}
			if !maps.Equal(got, want) {
				t.Errorf("log records by kind: %v, want %v", got, want)
			}
		})
	}

	// Two rules with a pool each. What the pool of the other rule has free is no help.
	for _, tc := range []struct {
		name  string
		first uint16 // ports of the pool of the first rule, from 2048 on
		setup func(t *testing.T, h *CGStoreHandle)
		open  int
		want  CGRefusals
	}{
		{"pool of its rule full, the other idle", 2, nil, 2, CGRefusals{PoolExhausted: 1}},
		{"no block in the pool of its rule, the other idle", 64, func(t *testing.T, h *CGStoreHandle) {
			h.SetPortBlocks(64, 0, 64, nil)
			h.st.ports.byIP[natExt].allocBlock(1)
		}, 0, CGRefusals{BlockGridFull: 1}},
		{"deterministic rule beside one with port blocks", 128, func(t *testing.T, h *CGStoreHandle) {
			if err := h.SetDeterministic(DetSpec{From: []NATExtRange{{Lo: lanHost, Hi: lanHost + 1}}, Addrs: []uint32{natExt},
				PortLo: 2048, PortHi: 2175, BlocksPerAddr: 2, PortsPerSub: 64}); err != nil {
				t.Fatal(err)
			}
			h.SetPortBlocks(64, 0, 64, nil)
		}, 64, CGRefusals{PoolExhausted: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const other = lanHost + 0x100
			h := NewCGStore(1024, []CGPoolSpec{
				{Addrs: []uint32{natExt}, PortLo: 2048, PortHi: 2047 + tc.first}, {Addrs: []uint32{natExt + 1}}}, nil)
			cfg := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside}, Masquerade: []NATMasqRule{
				{Name: "a", Prefix: lanHost &^ 0xff, Mask: 0xffffff00, Pool: []NATExtRange{{Lo: natExt, Hi: natExt}}},
				{Name: "b", Prefix: other &^ 0xff, Mask: 0xffffff00, Pool: []NATExtRange{{Lo: natExt + 1, Hi: natExt + 1}}}}}
			cfg.SetCGStore(h)
			dp := natRig(t, cfg)
			if tc.setup != nil {
				tc.setup(t, h)
			}
			for i := range tc.open + 1 {
				out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, uint16(5000+i), 80))
				if (out != nil) != (i < tc.open) {
					t.Fatalf("packet %d of %d that fit: sent %t", i+1, tc.open, out != nil)
				}
			}
			if out, _ := natInject(t, dp, 0, mkUDPPol(other, wanHost, 5000, 80)); out == nil {
				t.Error("a host of the other rule was refused")
			}
			if r := h.Refusals(); r != tc.want || dp.Nat.OutOfPorts != 1 || dp.Nat.TableFull != 0 {
				t.Errorf("counted %d out of ports, %d table full and %+v, want 1, 0 and %+v",
					dp.Nat.OutOfPorts, dp.Nat.TableFull, r, tc.want)
			}
		})
	}

	t.Run("the mapping is about to go", func(t *testing.T) {
		dp, h := cgRig(t, 64)
		if out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 80)); out == nil {
			t.Fatal("setup: the packet was dropped")
		}
		h.st.mappings.at(0).sessions.Store(0)
		if out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 81)); out != nil {
			t.Error("the packet left")
		}
		if r := h.Refusals(); r != (CGRefusals{Transient: 1}) || dp.Nat.OutOfPorts != 0 || dp.Nat.TableFull != 0 {
			t.Errorf("counted %d out of ports, %d table full and %+v", dp.Nat.OutOfPorts, dp.Nat.TableFull, r)
		}
	})
}

// Every count of the store is in its totals, under its own name, and is added.
func TestCGTotalsHaveEveryCount(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	want := CGTotals{Created: 1, Expired: 2, Cleared: 3, EIFAccepted: 4, Hairpin: 5, Refused: CGRefusals{
		SessionLimit: 6, PortLimit: 7, PoolExhausted: 8, StoreFull: 9,
		PortlessCollision: 10, BlockGridFull: 11, DetGround: 12, KeyTaken: 13, Transient: 14}}
	for i, c := range []*atomic.Uint64{&st.created, &st.expired, &st.cleared, &st.eifAccept, &st.hairpin,
		&st.subSessionLimit, &st.subPortLimit, &st.noPort, &st.full,
		&st.collide, &st.gridFull, &st.ports.detRefused, &st.taken, &st.transient} {
		c.Store(uint64(i + 1))
	}
	got := h.Totals()
	if got != want {
		t.Errorf("read %+v, want %+v", got, want)
	}
	// By reflection, so that a count that is new is not forgotten.
	got.Add(want)
	var fields func(v, w reflect.Value)
	fields = func(v, w reflect.Value) {
		for i := range v.NumField() {
			if name := v.Type().Field(i).Name; v.Field(i).Kind() == reflect.Struct {
				fields(v.Field(i), w.Field(i))
			} else if one := w.Field(i).Uint(); one == 0 || v.Field(i).Uint() != 2*one {
				t.Errorf("%s: %d and %d make %d", name, one, one, v.Field(i).Uint())
			}
		}
	}
	fields(reflect.ValueOf(got), reflect.ValueOf(want))
}

// Two workers open the first two mappings of a subscriber at once. The one that comes second
// has chosen another address and is refused, which is not so a moment later. It never gets a port on the address of the first unasked: that can
// be one of another rule's pool, if a commit has just moved the subscriber.
func TestFirstBlocksAtOnce(t *testing.T) {
	const a, b, c uint32 = natExt, natExt + 1, natExt + 2 // the rule's pool, and another rule's
	for _, tc := range []struct {
		name string
		same bool // the first one's address is of the rule's pool
	}{
		{"another address", true},
		{"another pool", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline(t)
			h := NewCGStore(64, []CGPoolSpec{{Addrs: []uint32{a, b}, PortLo: 2048, PortHi: 2111}, {Addrs: []uint32{c}, PortLo: 2048, PortHi: 2111}}, nil)
			h.SetPortBlocks(64, 0, 0, nil)
			st := h.st
			st.epoch -= int64(time.Minute) // no record is made in its first second
			h.EnableNATLogging(1 << 12)
			_, sub, ok := st.subscriberAcquire(lanHost, 0, 100)
			if !ok {
				t.Fatal("setup: no subscriber")
			}
			chosen := st.ports.pickIn(st.ports.plan.Load(), 0, a, lanHost, 1)
			first := st.ports.byIP[a^b^chosen.addr]
			if !tc.same {
				first = st.ports.byIP[c]
			}
			sub.blkAcquire()
			req := mkReq(protoUDP, lanHost, 5000, wanHost, 80, 100)
			req.PoolAddr = a
			type result struct {
				idx uint32
				got cgPublished
			}
			done := make(chan result)
			go func() {
				idx, _, got := st.newSession(req)
				done <- result{idx, got}
			}()
			met := waitForStacks("(*cgStore).allocInBlocks(", 1)
			// What the first worker does.
			lo, hi, _ := first.allocBlock(1)
			sub.blocks[0] = cgPortBlock{lo: lo, hi: hi}
			sub.nblocks.Add(1)
			sub.blkAddr.Store(first.addr)
			st.blkLive.Add(1)
			sub.blkRelease()
			r := <-done
			if !met {
				t.Fatal("setup: the worker did not wait")
			}
			if n := h.Refusals(); r != (result{cgNil, cgSessRetry}) || n != (CGRefusals{Transient: 1}) {
				t.Errorf("got %+v and counted %+v, want one transient refusal", r, n)
			}
			if n := h.DrainNATLog(make([]NATLogEvent, 8)); n != 0 {
				t.Errorf("%d log records of a transient refusal", n)
			}
			if used := first.n + chosen.n; used != 0 {
				t.Errorf("%d ports are in use", used)
			}
			if tc.same { // and a moment later
				if se, _ := st.create(req); se == nil || se.extAddr != first.addr {
					t.Error("the next packet did not get a port on the subscriber's address")
				}
			}
		})
	}
}

// What the block allocator says where only a change of the configuration gets it.
func TestAllocInBlocksRareReasons(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	st, ap := h.st, h.st.ports.byIP[natExt]
	_, sub, _ := st.subscriberAcquire(lanHost, 0, 100)
	if _, _, got := st.allocInBlocks(sub, ap, 0); got != cgSessRetry {
		t.Errorf("blocks have just been switched off: reason %d", got)
	}
	h.SetPortBlocks(64, 0, 0, nil)
	for i := range sub.blocks {
		lo, hi, _ := ap.allocBlock(1)
		for p := lo; p <= hi; p++ {
			ap.take(p)
		}
		sub.blocks[i] = cgPortBlock{lo: lo, hi: hi}
	}
	st.blocks.maxBlk.Store(cgMaxSubBlocks + 1)
	if _, _, got := st.allocInBlocks(sub, ap, 0); got != cgSessNoPort {
		t.Errorf("no place for another block: reason %d", got)
	}
}

// Several workers at once are refused for different reasons, each packet for a known one.
// What the workers have counted is what the store has, and all of it is what was sent: no
// refusal is taken for that of another worker at the same moment. That the two are equal is
// so for packets from inside only: a refused lease, or a new remote whose packet from
// outside finds the table full, counts in the store alone.
func TestRefusalsOfManyWorkersAddUp(t *testing.T) {
	deadline(t)
	const workers, rounds, room = 4, 20000, 64
	const small, ground = natExt + 1, natExt + 2 // one port, and an address of a deterministic pool
	h := NewCGStore(room, []CGPoolSpec{{Addrs: []uint32{natExt}}, {Addrs: []uint32{small}, PortLo: 2048, PortHi: 2048},
		{Addrs: []uint32{ground}, PortLo: 2048, PortHi: 2111}}, nil)
	if err := h.SetDeterministic(DetSpec{From: []NATExtRange{{Lo: lanHost + 100, Hi: lanHost + 100}}, Addrs: []uint32{ground},
		PortLo: 2048, PortHi: 2111, BlocksPerAddr: 1, PortsPerSub: 64}); err != nil {
		t.Fatal(err)
	}
	hosts := [3]uint32{lanHost, lanHost + 1, lanHost + 2}
	cfg := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside}, Masquerade: []NATMasqRule{
		{Name: "a", Prefix: hosts[0], Mask: 0xffffffff, ExtAddr: natExt},
		{Name: "b", Prefix: hosts[1], Mask: 0xffffffff, ExtAddr: small},
		{Name: "c", Prefix: hosts[2], Mask: 0xffffffff, ExtAddr: ground}}}
	cfg.SetCGStore(h)
	var dps [workers]*Dataplane
	for i := range dps {
		dps[i] = natRig(t, cfg)
	}
	natInject(t, dps[0], 0, mkUDPPol(hosts[1], wanHost, 1000, 80))
	for i := range uint16(room - 1) {
		natInject(t, dps[0], 0, mkUDPPol(hosts[0], wanHost, 1000+i, 80))
	}
	if n, r := h.Active(), h.Refusals(); n != room || r != (CGRefusals{}) {
		t.Fatalf("setup: %d sessions, want %d, and refused %+v", n, room, r)
	}
	var wg sync.WaitGroup
	for i, dp := range dps {
		wg.Go(func() {
			for n := range rounds {
				soakInject(dp, 0, mkUDPPol(hosts[(n+i)%3], wanHost, uint16(5000+i*rounds/2+n/2), 80+uint16(n%2)))
			}
		})
	}
	wg.Wait()
	var sent [3]uint64
	var ports, table uint64
	for i, dp := range dps {
		for n := range rounds {
			sent[(n+i)%3]++
		}
		ports += dp.Nat.OutOfPorts
		table += dp.Nat.TableFull
	}
	r := h.Refusals()
	if want := (CGRefusals{StoreFull: sent[0], PoolExhausted: sent[1], DetGround: sent[2]}); r != want {
		t.Errorf("the store has counted %+v, want %+v", r, want)
	}
	if ports != r.PoolExhausted || table != r.StoreFull {
		t.Errorf("the workers have counted %d out of ports and %d table full, the store %d and %d", ports, table, r.PoolExhausted, r.StoreFull)
	}
	ownerSound(t, h, room)
}

// Two hosts want the one external address for GRE at the same moment.
func TestPortlessTwoHostsAtOnce(t *testing.T) {
	deadline(t)
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	cfg := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "m", Prefix: lanHost &^ 0xff, Mask: 0xffffff00, ExtAddr: natExt}}}
	cfg.SetCGStore(h)
	dps := []*Dataplane{natRig(t, cfg), natRig(t, cfg)}
	// Nobody gets a mapping record while this is held. That is where the two meet, after
	// each has chosen its address and before either has published it.
	st.mappings.freeMu.Lock()
	got := make(chan []byte)
	for i, dp := range dps {
		go func() {
			out, _ := natInject(t, dp, 0, mkGRE(lanHost+uint32(i), wanHost+uint32(i)))
			got <- out
		}()
	}
	met := waitForStacks("(*mapSlab).alloc(", 2)
	st.mappings.freeMu.Unlock()
	a, b := <-got, <-got
	if !met {
		t.Fatal("setup: the two did not meet")
	}
	if (a == nil) == (b == nil) {
		t.Error("not one of the two hosts has got the address:", a != nil, b != nil)
	}
	for _, dp := range dps {
		if n := h.Refusals(); n != (CGRefusals{PortlessCollision: 1}) || dp.Nat.OutOfPorts != 0 || dp.Nat.TableFull != 0 {
			t.Errorf("counted %+v, %d out of ports, %d table full", n, dp.Nat.OutOfPorts, dp.Nat.TableFull)
		}
	}
	ownerSound(t, h, 1)
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}

// The number of records in use is right at any moment: a record that is made and given
// back while it is being worked out must not be missing in one half of it only.
func TestLiveWhileRecordsComeAndGo(t *testing.T) {
	deadline(t)
	st := NewCGStore(64, wholeRange(natExt), nil).st
	for _, s := range []struct {
		name       string
		mu, freeMu *sync.Mutex
		next, free *uint32
		live       func() int
	}{
		{"sessSlab", &st.sessions.mu, &st.sessions.freeMu, &st.sessions.next, &st.sessions.freeN, st.sessions.live},
		{"mapSlab", &st.mappings.mu, &st.mappings.freeMu, &st.mappings.next, &st.mappings.freeN, st.mappings.live},
		{"subSlab", &st.subs.mu, &st.subs.freeMu, &st.subs.next, &st.subs.freeN, st.subs.live},
	} {
		s.freeMu.Lock()
		got := make(chan int)
		go func() { got <- s.live() }()
		met := waitForStacks("(*"+s.name+").live(", 1)
		if s.mu.TryLock() { // a worker could make a record now, and give it back
			*s.next++
			*s.free++
			s.mu.Unlock()
		}
		s.freeMu.Unlock()
		if n := <-got; !met || n != 0 {
			t.Errorf("%s: %d records in use, want 0 (setup: %v)", s.name, n, met)
		}
	}
}

// waitForStacks waits until n goroutines are in the function f. Two tests name a function
// of package sync here, because there is none of ours to wait for. If a new Go version
// names it otherwise, they fail with "setup", and only the name has to be changed.
func waitForStacks(f string, n int) bool {
	buf := make([]byte, 1<<20)
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		in := 0
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(g, f) {
				in++
			}
		}
		if in == n {
			return true
		}
	}
	return false
}

// If there is no slot for one of its entries, a mapping gets none, and gives back what it
// took.
func TestMappingIsPublishedWholeOrNotAtAll(t *testing.T) {
	for _, ix := range []string{"forward", "reverse"} {
		h := NewCGStore(64, wholeRange(natExt), nil)
		st := h.st
		req := mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100)
		sh := st.mapFwd.shardFor(mapFwdKey(protoUDP, lanHost, 3000, 0).hash())
		if ix == "reverse" {
			sh = st.mapRev.shardFor(mapRevKey(protoUDP, natExt, 3000).hash())
		}
		sh.used = len(sh.slots) - 1
		if se, _ := st.create(req); se != nil || st.full.Load() != 1 {
			t.Errorf("%s index full: session %v, counted %d", ix, se != nil, st.full.Load())
		}
		sh.used = 0
		ownerSound(t, h, 0)
		if se, _ := st.create(req); se == nil || se.extPort != 3000 {
			t.Errorf("%s index: no session or another port when there is room again", ix)
		}
		ownerSound(t, h, 1)
	}
}

// The new mapping waits for the reverse index, where there is no room for it. Nobody has
// found it in the forward one meanwhile.
func TestNobodySeesHalfAMapping(t *testing.T) {
	deadline(t)
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	sh := st.mapRev.shardFor(mapRevKey(protoUDP, natExt, 3000).hash())
	sh.mu.Lock()
	sh.used = len(sh.slots) - 1
	made := make(chan bool)
	go func() {
		se, _ := st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
		made <- se != nil
	}()
	if !waitForStacks("(*cgStore).mapPublish(", 1) {
		t.Error("setup: the worker did not get to its publishing")
	}
	seen := make(chan bool)
	go func() {
		_, ok := st.mapLookup(st.mapFwd, mapFwdKey(protoUDP, lanHost, 3000, 0), cgFwd)
		seen <- ok
	}()
	found := false
	select {
	case found = <-seen:
		seen = nil
	case <-time.After(50 * time.Millisecond): // it waits for the forward shard
	}
	sh.mu.Unlock()
	if <-made {
		t.Error("setup: there was room")
	}
	if seen != nil {
		found = <-seen
	}
	if found {
		t.Error("the forward entry was seen of a mapping that does not come to be")
	}
	sh.used = 0
	ownerSound(t, h, 0)
}

// No record is left for a mapping, and another host has the external address for GRE. It is
// the host that is in the way, and that is what is counted.
func TestPortlessCollisionInAFullTable(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	st.create(mkReq(protoGRE, lanHost, 0, wanHost, 0, 100))
	st.create(mkReq(protoUDP, lanHost+1, 3000, wanHost, 80, 100))
	for st.mappings.alloc() != cgNil {
	}
	if se, _ := st.create(mkReq(protoGRE, lanHost+1, 0, wanHost, 0, 100)); se != nil {
		t.Fatal("the second host has got the address too")
	}
	if c, f := st.collide.Load(), st.full.Load(); c != 1 || f != 0 {
		t.Errorf("counted %d collisions and %d times a full table", c, f)
	}
}

// Mappings with one hash next to each other in a chain that runs over the end of its
// shard: a removal takes the entry of the record that it names.
func TestMapIndexRemovesItsOwnEntry(t *testing.T) {
	ix := newCGMapIndex(0)
	sh := &ix.shards[0]
	h := sh.mask - 1 // the last slot but one
	for idx := range uint32(5) {
		sh.put(h, idx)
	}
	for _, idx := range []uint32{2, 0, 4} {
		if ix.remove(h, 9) || ix.remove(h+1, idx) || !ix.remove(h, idx) || ix.remove(h, idx) {
			t.Fatalf("record %d: removed something else, or not once", idx)
		}
	}
	var left []uint32
	for j := range uint32(5) {
		if idx := sh.slots[(h+j)&sh.mask].idx; idx != cgNil {
			left = append(left, idx)
		}
	}
	if len(left) != 2 || left[0]+left[1] != 4 || sh.used != 2 || sh.slots[h].idx == cgNil || sh.slots[h+1].idx == cgNil {
		t.Errorf("left are %v, used %d", left, sh.used)
	}
}

// Two workers get the first packets of one conversation at the same moment. The
// conversation goes on after the time at which an unused session would have expired:
// under address-dependent filtering every answer needs the session.
func TestOneConversationFromTwoWorkers(t *testing.T) {
	rule := NATMasqRule{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}
	h := NewCGStore(64, wholeRange(natExt), nil)
	h.SetFiltering(false)
	r, other := newReopenRig(t, h, rule), newReopenRig(t, h, rule)
	send := func(r *reopenRig, side uint16) bool {
		p := mkUDPPol(lanHost, wanHost, 3000, 53)
		if side == 1 {
			p = mkUDPPol(wanHost, natExt, 53, r.ext)
		}
		r.out = false
		soakInject(r.dp, side, p)
		return r.out
	}
	hooked := false
	testHookMapRace = func() { // the other worker is as far, and finishes first
		if !hooked {
			hooked = true
			if !send(other, 0) {
				t.Error("the other worker's packet was dropped")
			}
		}
	}
	defer func() { testHookMapRace = nil }()
	if !send(r, 0) || !hooked || r.ext != other.ext {
		t.Fatalf("setup: the packets left from ports %d and %d", r.ext, other.ext)
	}
	ownerSound(t, h, 1)
	for at := 0; at < 900; at += 10 {
		r.pass(10)
		if !send(r, 1) {
			t.Fatalf("after %d seconds an answer was dropped", at)
		}
		if !send(r, 0) {
			t.Fatalf("after %d seconds a packet was dropped", at)
		}
	}
	if c, _, _, _ := h.Counters(); c != 1 {
		t.Errorf("created %d sessions for one conversation", c)
	}
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}

// A packet from outside found no session, but when it has made one there is one already.
// It is let in with that one, and nothing is counted or kept for its own.
func TestInboundPacketIsLateWithItsSession(t *testing.T) {
	deadline(t)
	h := NewCGStore(64, wholeRange(natExt), nil)
	rule := NATMasqRule{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}
	r := newReopenRig(t, h, rule)
	other := newReopenRig(t, h, rule)
	out, _ := natInject(t, other.dp, 0, mkUDPPol(lanHost, wanHost, 3000, 81)) // the mapping
	if out == nil {
		t.Fatal("setup")
	}
	// The packet has found the mapping. Its subscriber is locked until the inside host has
	// made the same session.
	sub := &h.st.subLocks[mix32(lanHost)&(cgMapLockShards-1)]
	sub.Lock()
	var in []byte
	r.dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		if m.OutputIf == 0 {
			in = append(in, b...)
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); soakInject(r.dp, 1, mkUDPPol(wanHost, natExt, 80, 3000)) }()
	if !waitForStacks("(*cgStore).subscriberAcquire(", 1) {
		t.Error("setup: the packet did not find the mapping")
	}
	m, mapIdx, _ := h.st.mapLookupRef(h.st.mapFwd, mapFwdKey(protoUDP, lanHost, 3000, 0), cgFwd)
	idx, _ := h.st.subLookup(subKey(lanHost, 0))
	h.st.bookBegun.Add(1)
	h.st.subs.at(idx).sessions.Add(1)
	if _, got := h.st.install(mapIdx, idx, m, wanHost, 80, 100); got != cgSessNew {
		t.Error("setup: no session")
	}
	sub.Unlock()
	<-done
	if in == nil || binary.BigEndian.Uint32(in[EthHeaderLen+16:]) != lanHost {
		t.Errorf("the packet was not let in to the inside host: %x", in)
	}
	ownerSound(t, h, 2) // before anything that waits for a lock
	if made, _, _, _ := h.Counters(); made != 2 || h.st.eifAccept.Load() != 0 {
		t.Errorf("created %d sessions, %d of them from outside", made, h.st.eifAccept.Load())
	}
	h.Clear(0, nil)
	ownerSound(t, h, 0)
	h.st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	ownerSound(t, h, 1)
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}

// Both shards of a new session are locked in ascending order, as Verify and everybody else
// does. A worker that holds the higher one and waits for the lower one stops the router.
func TestPublishLocksInAscendingOrder(t *testing.T) {
	deadline(t)
	for name, up := range map[string]bool{"the forward shard is the lower one": true, "the reverse shard is the lower one": false} {
		h := NewCGStore(64, wholeRange(natExt), nil)
		port, rem := portsWith(t, func(f, r uint32) bool { return f>>24 != r>>24 && (f < r) == up })
		low, high := cgMakeKey(protoUDP, lanHost, wanHost, port, rem, 0).hash()>>24, cgMakeKey(protoUDP, wanHost, natExt, rem, port, 0).hash()>>24
		if low > high {
			low, high = high, low
		}
		h.st.index.shards[low].mu.Lock()
		done := make(chan struct{})
		go func() { defer close(done); h.st.newSession(mkReq(protoUDP, lanHost, port, wanHost, rem, 100)) }()
		if !waitForStacks("sync.(*RWMutex).Lock(", 1) {
			t.Error("setup: the worker does not wait for the lower shard")
		}
		if h.st.index.shards[high].mu.TryLock() {
			h.st.index.shards[high].mu.Unlock()
		} else {
			t.Errorf("%s: the worker holds the higher one and waits for the lower one", name)
		}
		h.st.index.shards[low].mu.Unlock()
		<-done
		ownerSound(t, h, 1)
	}
}

// Three workers at once with one conversation, two from inside and one from outside, with
// and without a quota of one session for the host, and with a PCP lease on its port
// (which counts as a session).
func TestOneConversationAtOnce(t *testing.T) {
	deadline(t)
	rounds := 400
	if raceEnabled {
		rounds = 100
	}
	// In every second round the test holds the shard of the reverse entry, which a new
	// session needs and the search for it does not. It is the lower one, so that nobody
	// has the other one's lock and waits for this.
	rem, back := uint16(0), uint32(0)
	for f := uint32(0); back >= f; {
		rem++
		f = cgMakeKey(protoUDP, lanHost, wanHost, 3000, rem, 0).hash() >> 24
		back = cgMakeKey(protoUDP, wanHost, natExt, rem, 3000, 0).hash() >> 24
	}
	for _, tc := range []struct {
		name  string
		quota int32
		pin   bool
	}{{"no limit", 0, false}, {"quota of one", 1, false}, {"leased port", 0, true}, {"leased port and quota of one", 1 + 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			rule := NATMasqRule{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}
			h := NewCGStore(64, wholeRange(natExt), nil)
			h.SetLimits(tc.quota, 0)
			back := &h.st.index.shards[back]
			var w [3]*reopenRig
			for i := range w {
				w[i] = newReopenRig(t, h, rule)
			}
			outside := 0
			for round := range rounds {
				var pin CGPinResult
				if tc.pin {
					pin = leased3000(t, h)
				}
				made, _, _, _ := h.Counters()
				limited := h.Refusals().SessionLimit
				var before, after NatStats
				var wg sync.WaitGroup
				start := make(chan struct{})
				hold := round%2 == 0
				if hold {
					// The workers have no sweep to do in the next seconds: it would
					// wait for the lock too.
					due := h.st.nowSec(time.Now().UnixNano()) + 5 - h.st.sched.startSec.Load()
					h.st.sched.cursor.Store(uint64(due) * cgIndexShards / cgTickSec)
					back.mu.Lock()
				}
				for i, r := range w {
					before.SessCreated += r.dp.Nat.SessCreated
					before.OutOfPorts += r.dp.Nat.OutOfPorts
					before.TableFull += r.dp.Nat.TableFull
					r.out = false
					wg.Go(func() {
						<-start
						if i < 2 {
							soakInject(r.dp, 0, mkUDPPol(lanHost, wanHost, 3000, rem))
						} else {
							soakInject(r.dp, 1, mkUDPPol(wanHost, natExt, rem, 3000))
						}
					})
				}
				close(start)
				if hold {
					// Whoever has found no session and was admitted now has one to
					// publish: both, or with a quota one.
					n := 2
					if tc.quota != 0 {
						n = 1
					}
					met := waitForStacks("(*cgStore).publish(", n)
					back.mu.Unlock()
					if !met {
						wg.Wait()
						t.Fatal("setup: the workers did not meet")
					}
				}
				wg.Wait()
				sent := 0
				for i, r := range w {
					after.SessCreated += r.dp.Nat.SessCreated
					after.OutOfPorts += r.dp.Nat.OutOfPorts
					after.TableFull += r.dp.Nat.TableFull
					if i < 2 && r.out {
						sent++
					}
				}
				limited = h.Refusals().SessionLimit - limited
				// With a quota, one that was refused may look before the winner has
				// published. The winner can be the packet from outside.
				least := 2
				if tc.quota != 0 {
					least = 1
				}
				if tc.quota != 0 && tc.pin {
					least = 0
				}
				if sent < least || int(limited) < 2-sent || after.OutOfPorts != before.OutOfPorts || after.TableFull != before.TableFull {
					t.Fatalf("round %d: %d of 2 packets left, %d refused by the limit, %d counted as out of ports, %d as table full", round, sent, limited, after.OutOfPorts-before.OutOfPorts, after.TableFull-before.TableFull)
				}
				if n, _, _, _ := h.Counters(); n != made+1 || after.SessCreated-before.SessCreated > 1 {
					t.Fatalf("round %d: created %d sessions, the workers say %d", round, n-made, after.SessCreated-before.SessCreated)
				}
				if h.st.taken.Load() != 0 || h.st.full.Load() != 0 {
					t.Fatalf("round %d: counted %d collisions and %d times no room", round, h.st.taken.Load(), h.st.full.Load())
				}
				if after.SessCreated == before.SessCreated {
					outside++
				}
				if round%50 == 0 {
					ownerSound(t, h, 1)
				}
				h.Clear(0, nil)
				if tc.pin {
					if n := h.PinnedMappings(); n != 1 {
						t.Fatalf("round %d: %d leases after the clear, want one", round, n)
					}
					h.UnpinMapping(pin.MapIdx, pin.SubIdx)
				}
				if round%50 == 0 {
					ownerSound(t, h, 0)
				}
				if t.Failed() {
					t.Fatal("round", round)
				}
			}
			t.Logf("%d rounds, the session is from outside in %d", rounds, outside)
		})
	}
}

// A worker marks a session while a sweeper decides to take it. The mark stays.
func TestClaimKeepsTheStateOfASession(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	one, _ := st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	shard, slot := one.keyOf(cgFwd).hash()>>24, one.wheelSlot
	two := mkReq(protoUDP, lanHost, 3000, wanHost, 81, 100)
	for cgMakeKey(protoUDP, lanHost, two.RemAddr, 3000, two.RemPort, 0).hash()>>24 != shard {
		two.RemPort++
	}
	first, _ := st.create(two) // the sweeper comes to the last one filed first
	asked := 0
	st.sweepSlotN(shard, slot, 100, 100, cgClearSpec{on: true, uncovered: func(uint32, uint32, uint32) bool {
		if asked++; asked == 1 {
			first.state.Or(cgStateHairpin)
		} else if s := first.state.Load(); s&cgStateDying == 0 || s&cgStateHairpin == 0 {
			t.Errorf("the state of the claimed session is %x", s)
		}
		return true
	}})
	if asked != 2 {
		t.Fatal("setup: asked about", asked)
	}
	ownerSound(t, h, 0)
}

// delayedReclaim is a store in which a sweeper has claimed a UDP session and waits,
// before it reclaims it, until finish is called.
type delayedReclaim struct {
	h      *CGStoreHandle
	req    cgCreateReq
	old    uint32 // the claimed session
	fk, rk cgKey
	finish func()
}

func newDelayedReclaim(t *testing.T, h *CGStoreHandle, req cgCreateReq) *delayedReclaim {
	t.Helper()
	st := h.st
	se, old := st.create(req)
	if se == nil {
		t.Fatal("setup: no session")
	}
	d := &delayedReclaim{h: h, req: req, old: old, fk: se.keyOf(cgFwd), rk: se.keyOf(cgRev)}
	// Another session of the same shard and slot, which the sweeper reclaims first
	// because it was filed last. It waits for the shard of that one's reverse entry. It
	// is a GRE session, for that needs no port, with a UDP session's timeout.
	var held *cgIndexShard
	gre := mkReq(protoGRE, lanHost+1, 0, 0, 0, req.NowSec)
	for gre.RemAddr = wanHost; held == nil; gre.RemAddr++ {
		f := cgMakeKey(protoGRE, gre.InAddr, gre.RemAddr, 0, 0, 0).hash()
		r := cgMakeKey(protoGRE, gre.RemAddr, se.extAddr, 0, 0, 0).hash()
		if f>>24 == d.fk.hash()>>24 && r>>24 != f>>24 && r>>24 != d.rk.hash()>>24 {
			if g, _ := st.create(gre); g == nil || g.wheelSlot != se.wheelSlot {
				t.Fatal("setup: no other session in the same slot")
			}
			held = st.index.shardFor(r)
		}
	}
	slot := se.wheelSlot
	held.mu.Lock()
	swept := make(chan int)
	go func() { swept <- st.sweepSlotN(d.fk.hash()>>24, slot, 100000, ^uint32(0), cgClearSpec{}) }()
	d.finish = func() {
		held.mu.Unlock()
		if n := <-swept; n != 2 {
			t.Errorf("setup: swept %d sessions, want 2", n)
		}
	}
	for end := time.Now().Add(20 * time.Second); st.sessions.at(old).state.Load()&cgStateDying == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			d.finish()
			t.Fatal("setup: the sweeper did not claim the session")
		}
	}
	return d
}

// again creates the conversation anew.
func (d *delayedReclaim) again(t *testing.T) uint32 {
	t.Helper()
	se, idx := d.h.st.create(d.req)
	if se == nil || idx == d.old || se.keyOf(cgRev) != d.rk {
		t.Fatal("setup: not the same conversation in another record")
	}
	return idx
}

// A sweeper has claimed a session and not yet reclaimed it, and its conversation starts
// again. What is left of the old session goes, the new one stays whole.
func TestConversationStartsAgainDuringReclaim(t *testing.T) {
	h := NewCGStore(1<<10, wholeRange(natExt), nil)
	d := newDelayedReclaim(t, h, mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	idx := d.again(t)
	d.finish()
	for dir, k := range []cgKey{cgFwd: d.fk, cgRev: d.rk} {
		if at, ok := h.st.lookup(k, cgDir(dir)); !ok || at != idx {
			t.Errorf("the new session has lost its %s entry", cgEntryName[dir])
		}
	}
	ownerSound(t, h, 1)
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}

// An answer that comes while the sweeper has claimed its session and not yet reclaimed it
// is still translated by it, as if the session were live, and nothing is made for it. That
// goes for a remote outside, for a host inside that the session's host sent to directly,
// and for one that it reached by its external address.
func TestAnswerDuringReclaim(t *testing.T) {
	const b = lanHost + 2 // the inside host that answers
	type tuple struct {
		src, dst     uint32
		sport, dport uint16
	}
	for _, tc := range []struct {
		name    string
		remote  uint32
		port    uint16
		inIf    uint16
		hairpin bool
		want    tuple
	}{
		{"from outside", wanHost, 80, 1, false, tuple{wanHost, lanHost, 80, 3000}},
		{"from inside", b, 5000, 0, false, tuple{b, lanHost, 5000, 3000}},
		{"from inside, hairpinned", b, 5000, 0, true, tuple{natExt, lanHost, 5000, 3000}},
	} {
		for _, eif := range []bool{true, false} {
			for _, claimed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, eif %v, claimed %v", tc.name, eif, claimed), func(t *testing.T) {
					dp, h := cgRig(t, 1<<10)
					h.SetFiltering(eif)
					st, rest := h.st, 0
					if tc.hairpin { // b's own side of the conversation
						st.create(mkReq(protoUDP, b, 5000, lanHost, 3000, 100))
						rest = 1
					}
					req := mkReq(protoUDP, lanHost, 3000, tc.remote, tc.port, 100)
					var se *cgSession
					finish := func() { h.Clear(lanHost, nil) }
					if claimed {
						d := newDelayedReclaim(t, h, req)
						se, finish = st.sessions.at(d.old), d.finish
					} else {
						se, _ = st.create(req)
					}
					if tc.hairpin {
						se.state.Or(cgStateHairpin)
					}
					sessions, mappings, made := h.Active(), st.mappings.live(), st.created.Load()
					answer := mkUDPPol(tc.remote, natExt, tc.port, 3000)
					if v := dp.natInsideViewFor(answer, EthHeaderLen, IPv4HeaderLen, protoUDP); !v.valid {
						t.Error("the flow view knows nothing of the session")
					}
					out, _ := natInject(t, dp, tc.inIf, answer)
					if out == nil {
						t.Error("the answer was dropped")
					} else {
						ip := out[EthHeaderLen:]
						got := tuple{beU32(ip[12:]), beU32(ip[16:]), binary.BigEndian.Uint16(ip[20:]), binary.BigEndian.Uint16(ip[22:])}
						if got != tc.want {
							t.Errorf("the answer went out as %x, want %x", got, tc.want)
						}
					}
					if h.Active() != sessions || st.mappings.live() != mappings || st.created.Load() != made || st.eifAccept.Load() != 0 {
						t.Errorf("the answer made something: %d sessions, %d mappings, were %d and %d", h.Active(), st.mappings.live(), sessions, mappings)
					}
					finish()
					ownerSound(t, h, rest)
				})
			}
		}
	}
}

// The same, but the new session has gone too, and its record is another conversation's,
// before the sweeper goes on with the old one. There is one external port, so all three
// have it, and with a lease nobody gives it back. The port is the only one of the pool, or
// the host's own part of a deterministic pool.
func TestSuccessorGoesBeforeItsPredecessor(t *testing.T) {
	for n := range 4 {
		leased, fixed := n&1 != 0, n&2 != 0
		last := uint16(3000)
		if fixed {
			last = 3001 // the next host's
		}
		h := NewCGStore(1<<10, []CGPoolSpec{{Addrs: []uint32{natExt}, PortLo: 3000, PortHi: last}}, nil)
		st := h.st
		if fixed {
			if err := h.SetDeterministic(DetSpec{From: []NATExtRange{{Lo: lanHost, Hi: lanHost + 1}}, Addrs: []uint32{natExt},
				PortLo: 3000, PortHi: last, BlocksPerAddr: 2, PortsPerSub: 1}); err != nil {
				t.Fatal(err)
			}
		}
		var pin CGPinResult
		if leased {
			pin = leased3000(t, h)
		}
		d := newDelayedReclaim(t, h, mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
		next := d.again(t)
		se := st.sessions.at(next)
		if n := st.sweepSlotN(d.fk.hash()>>24, se.wheelSlot, 100, ^uint32(0), cgClearSpec{on: true, inAddr: lanHost}); n != 1 {
			t.Fatal("setup: cleared", n)
		}
		if _, ok := st.lookup(d.rk, cgRev); ok {
			t.Error("the reverse entry is still there")
		}
		other := d.req
		other.RemPort = 81
		third, idx := st.create(other)
		if third == nil || idx != next || third.extPort != 3000 {
			t.Fatal("setup: the record was not used again")
		}
		again, _ := st.create(d.req)
		if again == nil || again.extPort != 3000 {
			t.Fatal("setup: the first conversation did not start a third time")
		}
		d.finish()
		ownerSound(t, h, 2)
		if se, _ := st.create(mkReq(protoUDP, lanHost, 3001, wanHost, 80, 100)); se != nil {
			t.Error("the one port was given to a second socket")
		}
		h.Clear(0, nil)
		if leased {
			ownerSound(t, h, 0)
			if n := h.PinnedMappings(); n != 1 {
				t.Errorf("%d leases after the clear, want one", n)
			}
			h.UnpinMapping(pin.MapIdx, pin.SubIdx)
		}
		ownerSound(t, h, 0)
		if se, _ := st.create(mkReq(protoUDP, lanHost, 3001, wanHost, 80, 100)); se == nil {
			t.Error("the port has not come back")
		}
	}
}

// A record is not used again while an entry names it.
func TestRecordIsFreeAfterItsLastEntry(t *testing.T) {
	deadline(t)
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	port, rem := portsWith(t, func(f, r uint32) bool { return f>>24 != r>>24 })
	se, idx := st.create(mkReq(protoUDP, lanHost, port, wanHost, rem, 100))
	rk := se.keyOf(cgRev)
	back := st.index.shardFor(rk.hash())
	back.mu.Lock()
	swept := make(chan int)
	shard, slot := se.keyOf(cgFwd).hash()>>24, se.wheelSlot
	go func() { swept <- st.sweepSlotN(shard, slot, 100000, 100, cgClearSpec{}) }()
	if !waitForStacks("(*cgStore).reclaim(", 1) {
		t.Error("setup: the sweeper did not get to its reverse entry")
	}
	if _, sess := st.place(back, rk, rk.hash(), cgRev, 0); sess != idx|cgSlotRevBit {
		t.Error("the entry does not name its session any more")
	}
	var all []uint32
	for i := st.sessions.alloc(); i != cgNil; i = st.sessions.alloc() {
		if i == idx {
			t.Error("the record was given out while its reverse entry was there")
		}
		all = append(all, i)
	}
	for _, i := range all {
		st.sessions.free(i)
	}
	back.mu.Unlock()
	if n := <-swept; n != 1 {
		t.Error("swept", n)
	}
	ownerSound(t, h, 0)
}

// B has sent to an external address and port before A got it, and then A talks to B. The
// reverse key of A's session is the forward key of B's. Whichever was first, each packet
// finds the right one: B's packet to that port is an answer to A.
func TestForwardKeyIsAnothersReverseKey(t *testing.T) {
	const a, b = adfA, adfB
	for _, hairpin := range []bool{false, true} { // A dials B's external port, or its inside address
		for _, first := range []string{"A", "B"} {
			t.Run(fmt.Sprintf("hairpin %v, %s first", hairpin, first), func(t *testing.T) {
				dp, h := cgRig(t, 64)
				h.SetFiltering(false)
				st := h.st
				toA := mkUDPPol(b, natExt, 5000, 3000)
				natInject(t, dp, 0, mkUDPPol(b, wanHost, 5000, 53)) // B has a mapping
				fk := cgMakeKey(protoUDP, b, natExt, 5000, 3000, 0)
				dialB := func() {
					p := mkUDPPol(a, b, 3000, 5000)
					if hairpin {
						// B has sent to A's port, so A's packet is admitted.
						h.SetFiltering(true)
						defer h.SetFiltering(false)
						p = mkUDPPol(a, natExt, 3000, 5000)
					}
					if out, _ := natInject(t, dp, 0, p); out == nil {
						t.Fatal("setup: A's packet was dropped")
					}
				}
				if first == "A" {
					dialB()
					st.create(mkReq(protoUDP, b, 5000, natExt, 3000, st.nowSec(time.Now().UnixNano())))
				} else {
					natInject(t, dp, 0, toA)
					dialB()
				}
				idxB, okB := st.lookup(fk, cgFwd)
				idxA, okA := st.lookup(fk, cgRev)
				if !okA || !okB || idxA == idxB {
					t.Fatalf("setup: B's session %d %v, A's %d %v", idxB, okB, idxA, okA)
				}
				ownerSound(t, h, 3)

				answered := func() {
					t.Helper()
					out, m := natInject(t, dp, 0, toA)
					if out == nil || m.OutputIf != 0 {
						t.Fatal("B's answer did not get to the inside")
					}
					from, port := b, uint16(5000)
					if hairpin {
						from = natExt
					}
					if src, dst, sp, dport := tuple(out); src != from || sp != port || dst != a || dport != 3000 {
						t.Errorf("B's answer came as %08x:%d > %08x:%d", src, sp, dst, dport)
					}
				}
				answered()
				if v := dp.natInsideViewFor(toA, EthHeaderLen, IPv4HeaderLen, protoUDP); !v.valid || v.addr != a || v.port != 3000 {
					t.Errorf("the flow view of B's answer is %+v", v)
				}
				if v := dp.natSourceViewFor(mkUDPPol(natExt, b, 3000, 5000), EthHeaderLen, IPv4HeaderLen, protoUDP); !v.valid || v.addr != a || v.port != 3000 {
					t.Errorf("the flow view of A's translated packet is %+v", v)
				}
				// An error of B about a packet from that port. To A it quotes A's own packet.
				out, _ := natInject(t, dp, 0, mkICMPError(b, natExt, 3, 3, natExt, b, 3000, 5000))
				if out == nil {
					t.Error("B's error did not get to A")
				} else if qs, _, qsp, _ := quoteOf(out); beU32(out[EthHeaderLen+16:]) != a || qs != a || qsp != 3000 {
					t.Errorf("B's error went to %08x and quotes %08x:%d", beU32(out[EthHeaderLen+16:]), qs, qsp)
				}
				// To somebody outside it quotes B as it is known there.
				out, _ = natInject(t, dp, 0, mkICMPError(b, wanHost, 3, 3, natExt, b, 3000, 5000))
				if out == nil {
					t.Error("B's error did not leave")
				} else if _, qd, _, qdp := quoteOf(out); beU32(out[EthHeaderLen+12:]) != natExt || qd != natExt || qdp != 5000 {
					t.Errorf("B's error left from %08x and quotes %08x:%d", beU32(out[EthHeaderLen+12:]), qd, qdp)
				}
				if r := h.Lookup(protoUDP, b, 5000, natExt, 3000, 0); !r.Found || r.Direction != "outbound" || r.InAddr != b {
					t.Errorf("the lookup command says %+v", r)
				}

				// One of them goes, the one that was there first. The other keeps its entry.
				goes, stays, dir := idxA, idxB, cgFwd
				if first == "B" {
					goes, stays, dir = idxB, idxA, cgRev
				}
				for _, idx := range liveIndices(st) {
					st.sessions.at(idx).lastSeen.Store(100000)
				}
				st.sessions.at(goes).lastSeen.Store(0)
				left := h.Active() - 1
				if n := sweepAll(st, 100000); n != 1 {
					t.Fatal("setup: swept", n)
				}
				ownerSound(t, h, left)
				if at, ok := st.lookup(fk, dir); !ok || at != stays {
					t.Fatal("the other session has lost its entry")
				}
				if first == "B" {
					answered()
				}
			})
		}
	}
}

// portsWith finds two ports for which the hashes of a UDP session's keys are as ok wants.
// The external port is the inside one.
func portsWith(t *testing.T, ok func(fh, rh uint32) bool) (port, rem uint16) {
	t.Helper()
	for p := uint16(2000); p < 60000; p++ {
		for r := uint16(1); r < 200; r++ {
			if ok(cgMakeKey(protoUDP, lanHost, wanHost, p, r, 0).hash(), cgMakeKey(protoUDP, wanHost, natExt, r, p, 0).hash()) {
				return p, r
			}
		}
	}
	t.Fatal("setup: no such ports")
	return 0, 0
}

// Both keys want the same empty slot, or there is room for only one of them, or for none.
func TestSessionIsPublishedWholeOrNotAtAll(t *testing.T) {
	newStore := func() (*CGStoreHandle, *cgStore) {
		h := NewCGStore(64, wholeRange(natExt), nil)
		return h, h.st
	}
	refused := func(h *CGStoreHandle, req cgCreateReq, what string) {
		t.Helper()
		full := h.st.full.Load()
		if _, _, got := h.st.newSession(req); got != cgSessFull || h.st.full.Load() != full+1 {
			t.Errorf("%s: %v, counted %d times", what, got, h.st.full.Load()-full)
		}
		for i := range h.st.index.shards {
			for j := range h.st.index.shards[i].slots {
				if _, sess := h.st.index.shards[i].slots[j].load(); sess != cgNil {
					t.Fatalf("%s: an entry for session %x is left", what, sess)
				}
			}
		}
	}

	h, st := newStore()
	mask := st.index.shards[0].mask
	port, rem := portsWith(t, func(f, r uint32) bool { return f>>24 == r>>24 && f&mask == r&mask })
	req := mkReq(protoUDP, lanHost, port, wanHost, rem, 100)
	sh := st.index.shardFor(cgMakeKey(protoUDP, lanHost, wanHost, port, rem, 0).hash())
	sh.used = len(sh.slots) - 2
	refused(h, req, "room for one of two")
	sh.used = len(sh.slots) - 3
	se, idx := st.create(req)
	if se == nil || sh.used != len(sh.slots)-1 {
		t.Fatalf("room for two: %v, %d used", se != nil, sh.used)
	}
	if _, _, got := st.newSession(req); got != cgSessTwin || sh.used != len(sh.slots)-1 {
		t.Errorf("the same conversation in a full shard: %v, %d used", got, sh.used)
	}
	// The sweeper has claimed it. Its reverse entry is there and can be replaced.
	st.wheelUnlinkLocked(uint32(cgMakeKey(protoUDP, lanHost, wanHost, port, rem, 0).hash()>>24), idx)
	se.state.Or(cgStateDying)
	sh.remove(se.keyOf(cgFwd).hash(), idx, cgFwd)
	again, idx2 := st.create(req)
	if again == nil || idx2 == idx || sh.used != len(sh.slots)-1 {
		t.Fatalf("in place of a claimed session: %v, %d used", again != nil, sh.used)
	}
	st.reclaim(idx)
	sh.used -= len(sh.slots) - 3
	ownerSound(t, h, 1)
	h.Clear(0, nil)
	ownerSound(t, h, 0)

	for _, which := range []string{"forward", "reverse"} {
		h, st := newStore()
		port, rem := portsWith(t, func(f, r uint32) bool { return f>>24 != r>>24 })
		k := cgMakeKey(protoUDP, lanHost, wanHost, port, rem, 0)
		if which == "reverse" {
			k = cgMakeKey(protoUDP, wanHost, natExt, rem, port, 0)
		}
		sh := st.index.shardFor(k.hash())
		sh.used = len(sh.slots) - 1
		refused(h, mkReq(protoUDP, lanHost, port, wanHost, rem, 100), "no room for the "+which+" entry")
		sh.used = 0
		ownerSound(t, h, 0)
	}
}

// The new session waits for the second shard, where there is no room for it. Nobody has
// found it in the first one meanwhile, and `show nat sessions` does not list it.
func TestNobodySeesHalfASession(t *testing.T) {
	deadline(t)
	for _, fwdFirst := range []bool{true, false} {
		h := NewCGStore(64, wholeRange(natExt), nil)
		st := h.st
		port, rem := portsWith(t, func(f, r uint32) bool { return f>>24 != r>>24 && (f>>24 < r>>24) == fwdFirst })
		k, other, dir := cgMakeKey(protoUDP, lanHost, wanHost, port, rem, 0), cgMakeKey(protoUDP, wanHost, natExt, rem, port, 0), cgFwd
		if !fwdFirst {
			k, other, dir = other, k, cgRev
		}
		sh := st.index.shardFor(other.hash())
		sh.mu.Lock()
		sh.used = len(sh.slots) - 1
		made := make(chan cgPublished)
		go func() {
			_, _, got := st.newSession(mkReq(protoUDP, lanHost, port, wanHost, rem, 100))
			made <- got
		}()
		if !waitForStacks("(*cgStore).publish(", 1) {
			t.Error("setup: the worker did not get to its publishing")
		}
		listed := make(chan int)
		go func() { // it waits for the shard too
			_, n := h.SnapshotFiltered(NATSessionFilter{}, func(uint32, uint32) string { return "" })
			listed <- n
		}()
		seen := make(chan bool)
		go func() { _, ok := st.lookup(k, dir); seen <- ok }()
		found := false
		select {
		case found = <-seen:
			seen = nil
		case <-time.After(50 * time.Millisecond): // it waits for the first shard
		}
		sh.mu.Unlock()
		if got := <-made; got != cgSessFull {
			t.Errorf("setup: %v", got)
		}
		if seen != nil {
			found = <-seen
		}
		if n := <-listed; n != 0 {
			t.Error("a session is listed that does not come to be")
		}
		if found {
			t.Errorf("the %s entry was seen of a session that does not come to be", cgEntryName[dir])
		}
		sh.used = 0
		ownerSound(t, h, 0)
	}
}

// Workers make the same conversations at the same moment, so many a session is given back
// unpublished, while the sessions are listed. Each is listed once, and as it is.
func TestSessionListDuringTwins(t *testing.T) {
	deadline(t)
	h := NewCGStore(1<<10, wholeRange(natExt), nil)
	st := h.st
	const conversations = 300
	listed := make(chan struct{}) // with the workers in the middle of their work
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for i := range uint32(conversations) {
				if i == conversations/2 {
					<-listed
				}
				st.newSession(mkReq(protoUDP, lanHost+i, uint16(3000+i), wanHost+i, uint16(5000+i), 100))
			}
		})
	}
	all := make(chan struct{})
	go func() { wg.Wait(); close(all) }()
	once := false
	for busy := true; busy; {
		select {
		case <-all:
			busy = false
		default:
		}
		l, n := h.SnapshotFiltered(NATSessionFilter{}, func(uint32, uint32) string { return "" })
		seen := map[uint32]bool{}
		for _, s := range l {
			i := s.RemAddr - wanHost
			if i >= conversations || seen[s.RemAddr] || s.InAddr != lanHost+i || s.InPort != uint16(3000+i) || s.RemPort != uint16(5000+i) || s.ExtPort != s.InPort {
				t.Fatalf("listed %+v", s)
			}
			seen[s.RemAddr] = true
		}
		if len(l) != n {
			t.Fatalf("%d sessions listed, and %d counted", len(l), n)
		}
		if n > 0 && !once {
			once = true
			close(listed)
		}
		if !busy && n != conversations {
			t.Errorf("%d sessions listed, want %d", n, conversations)
		}
	}
	ownerSound(t, h, conversations)
}

// The listing has noted a shard's entries. Before it reads the records, a session ends, and
// its record is a new session's: one that is published, or one that is not published
// before the listing is through. No session is listed that is over, or not there yet, and
// none as a mixture of two.
func TestListedSessionEndsAndItsRecordIsUsedAgain(t *testing.T) {
	deadline(t)
	defer func() { testHookSessList = nil }()
	names := func(uint32, uint32) string { return "" }
	port, rem := portsWith(t, func(f, r uint32) bool { return f>>24 == 7 && r>>24 == 9 })
	old := mkReq(protoUDP, lanHost, port, wanHost, rem, 100)
	// A request whose forward entry goes to shard f, and its reverse one to a shard before 7.
	to := func(f uint32) cgCreateReq {
		for in := uint32(lanHost + 1); ; in++ {
			for p := uint16(4000); p < 5000; p++ {
				if cgMakeKey(protoUDP, in, wanHost, 4000, p, 0).hash()>>24 == f &&
					cgMakeKey(protoUDP, wanHost, natExt, p, 4000, 0).hash()>>24 < 7 {
					return mkReq(protoUDP, in, 4000, wanHost, p, 100)
				}
			}
		}
	}
	for _, tc := range []struct {
		name  string
		shard uint32
		held  bool // the new one is not published before the listing is through
		again bool // the old conversation starts again, in another record
		want  int
	}{
		{"in the same shard", 7, false, false, 0}, // it came after the entries were noted
		{"in a later shard", 200, false, false, 1},
		{"in an earlier shard", 3, false, false, 0},
		{"in an earlier shard, and the old one again", 3, false, true, 0},
		{"not published, in the same shard", 7, true, false, 0},
		{"not published, in a later shard", 200, true, false, 0},
	} {
		h := NewCGStore(64, wholeRange(natExt), nil)
		st := h.st
		if _, idx := st.create(old); idx != 0 {
			t.Fatal("setup")
		}
		req, shards := to(tc.shard), 0
		done, release := make(chan struct{}), func() {}
		testHookSessList = func() {
			if shards++; shards != 8 {
				return
			}
			h.Clear(0, nil)
			if !tc.held {
				if _, idx := st.create(req); idx != 0 {
					t.Error("setup: another record")
				}
				if tc.again {
					if _, idx := st.create(old); idx == 0 || idx == cgNil {
						t.Error("setup: the old conversation has its record again")
					}
				}
				close(done)
				return
			}
			// The worker waits for the shard of its reverse entry, which it locks first.
			// The listing is past that one.
			first := st.index.shardFor(cgMakeKey(protoUDP, wanHost, natExt, req.RemPort, 4000, 0).hash())
			first.mu.Lock()
			release = first.mu.Unlock
			go func() { defer close(done); st.newSession(req) }()
			if !waitForStacks("(*cgStore).publish(", 1) {
				t.Error("setup: the worker did not get to its publishing")
			}
		}
		l, n := h.SnapshotFiltered(NATSessionFilter{}, names)
		release()
		<-done
		testHookSessList = nil
		if idx, ok := st.lookup(cgMakeKey(protoUDP, req.InAddr, wanHost, 4000, req.RemPort, 0), cgFwd); !ok || idx != 0 {
			t.Errorf("%s: setup: the new session has record %d", tc.name, idx)
		}
		if n != tc.want {
			t.Errorf("%s: %d listed, want %d: %+v", tc.name, n, tc.want, l)
		}
		for _, s := range l {
			if s.InAddr != req.InAddr || s.InPort != 4000 || s.RemPort != req.RemPort || s.ExtPort != 4000 {
				t.Errorf("%s: listed %+v", tc.name, s)
			}
		}
		left := 1
		if tc.again {
			left = 2
		}
		ownerSound(t, h, left)
	}
}

// A listing gets every session of a shard that is as full as it can be.
func TestSessionListOfAFullShard(t *testing.T) {
	h := NewCGStore(1<<14, wholeRange(natExt), nil)
	st := h.st
	sh, made := &st.index.shards[7], 0
	for i := uint32(0); sh.used < len(sh.slots)-1; i++ {
		in, rem := lanHost+i>>16, uint16(i)
		if f := cgMakeKey(protoUDP, in, wanHost, 3000, rem, 0); f.hash()>>24 == 7 {
			if se, _ := st.create(mkReq(protoUDP, in, 3000, wanHost, rem, 100)); se != nil {
				made++
			}
		}
	}
	if made < 3*cgListBatch {
		t.Fatal("setup: only", made)
	}
	seen := map[[2]uint32]bool{}
	l, n := h.SnapshotFiltered(NATSessionFilter{}, func(uint32, uint32) string { return "" })
	for _, s := range l {
		seen[[2]uint32{s.InAddr, uint32(s.RemPort)}] = true
	}
	if n != made || len(seen) != made {
		t.Errorf("%d sessions made, %d listed, %d different ones", made, n, len(seen))
	}
	ownerSound(t, h, made)
}

// Thousands of entries in one cluster are listed without a search for each, which would be
// quadratic. If they have moved, each is searched for, but only a few under one hold of the
// lock, for the packets wait for it.
func TestSessionListOfACluster(t *testing.T) {
	const shard, n = 7, 3000
	h := NewCGStore(1<<18, wholeRange(natExt, natExt+1), nil)
	clusterOf(t, h, shard, n)
	sh, hooked := &h.st.index.shards[shard], 0
	searches, inHold, most := 0, 0, 0
	testHookSessMoved = func() { searches++; inHold++; most = max(most, inHold) }
	defer func() { testHookSessMoved, testHookSessList = nil, nil }()
	list := func() int {
		seen := map[[3]uint32]bool{}
		h.st.listSessions(func(s *cgListed) {
			inHold = 0 // no lock is held here
			seen[[3]uint32{s.inAddr, uint32(s.inPort), uint32(s.remPort)}] = true
		})
		return len(seen)
	}
	if got := list(); got != n || searches != 0 {
		t.Errorf("%d of %d listed, with %d searches", got, n, searches)
	}
	// One of the first entries goes, and others behind it move.
	testHookSessList = func() {
		if hooked++; hooked != shard+1 { // after this shard's entries were noted
			return
		}
		for j := range sh.slots {
			if hash, sess := sh.slots[j].load(); sess != cgNil && sess&cgSlotRevBit == 0 {
				h.st.remove(hash, sess, cgFwd)
				return
			}
		}
	}
	if got := list(); got != n-1 {
		t.Errorf("%d of %d listed", got, n-1)
	}
	if searches == 0 || most > cgListSearches {
		t.Errorf("%d searches, up to %d under one hold of the lock", searches, most)
	}
}

// The sessions are listed while they come, some twice at the same moment, expire and are
// cleared, and their records are used again at once. Each is listed as it is.
func TestSessionListWhileSessionsComeAndGo(t *testing.T) {
	deadline(t)
	h := NewCGStore(256, wholeRange(natExt), nil)
	st := h.st
	remOf := func(in uint32, port uint16) uint32 { return wanHost + in*7 + uint32(port)*13 }
	stop := make(chan struct{})
	var wg sync.WaitGroup
	run := func(f func(i uint32)) {
		wg.Go(func() {
			for i := uint32(0); ; i++ {
				select {
				case <-stop:
					return
				default:
					f(i)
				}
			}
		})
	}
	for range 3 {
		run(func(i uint32) {
			in, port := lanHost+i%11, uint16(3000+i%17)
			st.newSession(mkReq(protoUDP, in, port, remOf(in, port), port+1, 100))
		})
	}
	run(func(uint32) { sweepAll(st, 100000) })
	run(func(i uint32) { h.Clear(lanHost+i%11, nil) })
	rounds, listed := 300, 0
	if raceEnabled {
		rounds = 60
	}
	for i := 0; i < rounds || listed < 1000; i++ { // the workers can be late
		l, _ := h.SnapshotFiltered(NATSessionFilter{}, func(uint32, uint32) string { return "" })
		for _, s := range l {
			if s.Proto != protoUDP || s.InAddr-lanHost >= 11 || s.InPort-3000 >= 17 || s.RemAddr != remOf(s.InAddr, s.InPort) || s.RemPort != s.InPort+1 || s.ExtAddr != natExt {
				t.Errorf("listed %+v", s)
			}
		}
		listed += len(l)
	}
	close(stop)
	wg.Wait()
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}

// A live session has a key of the one that a packet asks for, and is another mapping's.
// It cannot come to that, so the tests change a record. The packet is not translated, and
// does not go with that session: one from inside is dropped, one from outside goes on as it
// was.
func TestPacketDoesNotUseAnotherMappingsSession(t *testing.T) {
	deadline(t)
	port, rem := portsWith(t, func(f, r uint32) bool { return f>>24 < r>>24 })
	req := mkReq(protoUDP, lanHost, port, wanHost, rem, 100)
	refused := func(t *testing.T, dp *Dataplane, h *CGStoreHandle, se *cgSession) {
		t.Helper()
		if n := h.Refusals(); n.KeyTaken != 1 || n.PortlessCollision != 0 {
			t.Errorf("counted %+v", n)
		}
		if s := dp.Nat; s.SessCreated != 0 || s.OutOfPorts != 0 || s.TableFull != 0 {
			t.Errorf("the worker counted %+v", s)
		}
		if se.pkts.Load() != 0 {
			t.Error("the packet is counted for the other session")
		}
	}

	t.Run("from inside", func(t *testing.T) {
		dp, h := cgRig(t, 64)
		st := h.st
		foreign, _ := st.create(mkReq(protoUDP, lanHost+1, 4000, wanHost, 80, 100))
		var se *cgSession
		var mapIdx uint32
		testHookMapRace = func() {
			testHookMapRace = nil
			se, _ = st.create(req)
			mapIdx, se.mapIdx = se.mapIdx, foreign.mapIdx
		}
		out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, port, rem))
		if out != nil {
			t.Error("the packet went out")
		}
		refused(t, dp, h, se)
		se.mapIdx = mapIdx
		ownerSound(t, h, 2)
	})

	t.Run("from outside", func(t *testing.T) {
		dp, h := cgRig(t, 64)
		dp.AddRouteV4(natExt, 32, wanHost, 1) // for a packet that is not translated
		st := h.st
		st.create(mkReq(protoUDP, lanHost, port, wanHost+1, 80, 100)) // the mapping
		se, idx := st.create(mkReq(protoUDP, lanHost+1, 4000, wanHost, rem, 100))
		own := se.keyOf(cgRev)
		// The packet has found no session and waits to publish its own.
		held := st.index.shardFor(cgMakeKey(protoUDP, lanHost, wanHost, port, rem, 0).hash())
		held.mu.Lock()
		var out []byte
		done := make(chan struct{})
		go func() {
			defer close(done)
			out, _ = natInject(t, dp, 1, mkUDPPol(wanHost, natExt, rem, port))
		}()
		if !waitForStacks("(*cgStore).publish(", 1) {
			t.Error("setup: the packet did not get to its session")
		}
		st.remove(own.hash(), idx, cgRev)
		ext := se.extPort
		se.extPort = port
		st.insert(se.keyOf(cgRev), idx, cgRev)
		held.mu.Unlock()
		<-done
		if out == nil {
			t.Error("the packet was dropped")
		} else if ip := out[EthHeaderLen:]; beU32(ip[12:]) != wanHost || beU32(ip[16:]) != natExt ||
			binary.BigEndian.Uint16(ip[20:]) != rem || binary.BigEndian.Uint16(ip[22:]) != port {
			t.Errorf("the packet is translated: % x", ip[12:24])
		}
		refused(t, dp, h, se)
		st.remove(se.keyOf(cgRev).hash(), idx, cgRev)
		se.extPort = ext
		st.insert(own, idx, cgRev)
		ownerSound(t, h, 2)
	})
}

// A session is a mapping's if it has the same socket inside and outside.
func TestMappingOwnsItsSessions(t *testing.T) {
	m := mappingSnapshot{inAddr: 1, extAddr: 2, vrf: 3, inPort: 4, extPort: 5, proto: protoUDP, retIf: 6}
	for n, change := range []func(se *cgSession){
		func(*cgSession) {},
		func(se *cgSession) { se.inAddr++ },
		func(se *cgSession) { se.extAddr++ },
		func(se *cgSession) { se.vrf++ },
		func(se *cgSession) { se.inPort++ },
		func(se *cgSession) { se.extPort++ },
	} {
		se := &cgSession{inAddr: 1, extAddr: 2, vrf: 3, inPort: 4, extPort: 5, remAddr: 7, remPort: 8, retIf: 9}
		change(se)
		if m.owns(se) != (n == 0) {
			t.Errorf("change %d: %v", n, n != 0)
		}
	}
}

// Between the creation and the look for the session everything changes: the session has
// gone, and its key has a new owner with another mapping. The packet is not for that one.
func TestWinnerIsReplacedBeforeTheLook(t *testing.T) {
	deadline(t)
	for _, tc := range []struct {
		name string
		side uint16
		twin bool
	}{{"own session, from inside", 0, false}, {"another worker's, from inside", 0, true}, {"own session, from outside", 1, false}, {"another worker's, from outside", 1, true}} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() { testHookMapRace, testHookSessRace = nil, nil }()
			dp, h := cgRig(t, 64)
			st := h.st
			port, rem := portsWith(t, func(f, r uint32) bool { return f>>24 < r>>24 })
			req := mkReq(protoUDP, lanHost, port, wanHost, rem, 100)
			if tc.side == 1 { // there is a mapping
				st.create(mkReq(protoUDP, lanHost, port, wanHost+1, 80, 100))
			}
			var next *cgSession
			testHookSessRace = func() {
				testHookSessRace = nil
				h.Clear(0, nil)
				// Another host gets the port. It has the reverse key then, and the first
				// conversation gets another port.
				taker := mkReq(protoUDP, lanHost+1, port, wanHost, rem, 100)
				if tc.side == 0 {
					st.create(taker)
					next, _ = st.create(req)
				} else {
					next, _ = st.create(taker)
				}
				if next == nil || (next.extPort == port) != (tc.side == 1) {
					t.Error("setup: not the port that was wanted")
				}
			}
			pkt := mkUDPPol(lanHost, wanHost, port, rem)
			if tc.side == 1 {
				pkt = mkUDPPol(wanHost, natExt, rem, port)
			}
			var out []byte
			switch {
			case tc.twin && tc.side == 0:
				testHookMapRace = func() { testHookMapRace = nil; st.create(req) }
				out, _ = natInject(t, dp, 0, pkt)
			case tc.twin:
				// Both wait for the shard of the forward entry, and one of them is second.
				held := st.index.shardFor(cgMakeKey(protoUDP, lanHost, wanHost, port, rem, 0).hash())
				held.mu.Lock()
				done := make(chan struct{})
				go func() {
					defer close(done)
					st.create(req)
				}()
				if !waitForStacks("(*cgStore).publish(", 1) {
					t.Error("setup: the other worker did not get to its session")
				}
				sent := make(chan struct{})
				go func() {
					defer close(sent)
					out, _ = natInject(t, dp, 1, pkt)
				}()
				if !waitForStacks("(*cgStore).publish(", 2) {
					t.Error("setup: the packet did not get to its session")
				}
				held.mu.Unlock()
				<-done
				<-sent
			default:
				out, _ = natInject(t, dp, tc.side, pkt)
			}
			if next == nil {
				t.Fatal("setup: nothing was replaced")
			}
			if next.pkts.Load() != 0 {
				t.Errorf("the packet went with the new owner's session: %x", out)
			}
			if s := dp.Nat; s.OutOfPorts != 0 || s.TableFull != 0 || h.Refusals().KeyTaken != 0 {
				t.Errorf("counted %+v", s)
			}
			ownerSound(t, h, map[uint16]int{0: 2, 1: 1}[tc.side])
			// The next packet is the owner's.
			natInject(t, dp, tc.side, pkt)
			if next.pkts.Load() != 1 {
				t.Error("the next packet did not go with it")
			}
		})
	}
}

// The host is at its limit, so the packet's own session is refused. If another worker has
// made one of the same conversation, the packet goes with that.
func TestRefusedPacketUsesTheOtherWorkersSession(t *testing.T) {
	defer func() { testHookSessRace = nil }()
	for _, side := range []uint16{0, 1} {
		dp, h := cgRig(t, 64)
		h.SetLimits(1, 0)
		st := h.st
		st.create(mkReq(protoUDP, lanHost, 3000, wanHost+1, 80, 100))
		var se *cgSession
		testHookSessRace = func() {
			testHookSessRace = nil
			h.Clear(0, nil)
			se, _ = st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
		}
		pkt := mkUDPPol(lanHost, wanHost, 3000, 80)
		if side == 1 {
			pkt = mkUDPPol(wanHost, natExt, 80, 3000)
		}
		out, _ := natInject(t, dp, side, pkt)
		if h.Refusals().SessionLimit != 1 || se == nil {
			t.Fatal("setup: the packet's session was not refused")
		}
		if out == nil || se.pkts.Load() != 1 || dp.Nat.OutOfPorts != 0 {
			t.Errorf("side %d: the packet did not go with the session: %x", side, out)
		}
		ownerSound(t, h, 1)
	}
}

// The two keys of a session can have one hash. Then only the direction says which entry
// is to go.
func TestSessionKeysWithOneHash(t *testing.T) {
	const h = 0x12345678
	for dir, other := range map[cgDir]cgDir{cgFwd: cgRev, cgRev: cgFwd} {
		st := NewCGStore(64, wholeRange(natExt), nil).st
		sh := st.index.shardFor(h)
		at := h & sh.mask
		sh.slots[at].store(h, 7|cgSlotDir(other)) // the one that stays is first
		sh.slots[(at+1)&sh.mask].store(h, 7|cgSlotDir(dir))
		sh.used = 2
		if !st.remove(h, 7, dir) || sh.used != 1 {
			t.Fatal("not removed")
		}
		if _, sess := sh.slots[at].load(); sess != 7|cgSlotDir(other) {
			t.Errorf("direction %d: %x is left", dir, sess)
		}
	}
}

// Both keys of a session have one hash, and the sweeper has claimed it. Its forward entry
// has gone, and the reverse one names a record that still has the forward key. Only the
// direction in the slot says that it is no forward entry.
func TestReclaimedSessionWithOneHash(t *testing.T) {
	// The first two words of a key, as cgKey.hash mixes them. The ports are chosen so
	// that the third makes up for the difference.
	mix := func(a1, a2 uint32) uint32 { return ((2166136261^a1)*16777619 ^ a2) * 16777619 }
	diff := mix(lanHost, wanHost) ^ mix(wanHost, natExt)
	const remPort = 20000
	req := mkReq(protoUDP, lanHost, remPort^uint16(diff>>16), wanHost, remPort, 100)
	req.PreferPort = remPort ^ uint16(diff)
	h := NewCGStore(1<<10, wholeRange(natExt), nil)
	d := newDelayedReclaim(t, h, req)
	if d.fk == d.rk || d.fk.hash() != d.rk.hash() {
		t.Error("setup: not two keys with one hash", d.fk, d.rk)
	}
	if at, ok := h.st.lookup(d.fk, cgFwd); ok {
		t.Errorf("a packet from inside gets session %d, which the sweeper has claimed", at)
	}
	idx := d.again(t)
	d.finish()
	for dir, k := range []cgKey{cgFwd: d.fk, cgRev: d.rk} {
		if at, ok := h.st.lookup(k, cgDir(dir)); !ok || at != idx {
			t.Errorf("the new session has lost its %s entry", cgEntryName[dir])
		}
	}
	ownerSound(t, h, 1)
}

// The same for a forward key alone, and for two keys that two sessions have. The second
// is not a conversation that another worker has made, though the first of the two sessions
// is one of the new one's mapping.
func TestForwardKeyOfAnotherConversation(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	a, idxA := st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	b, idxB := st.create(mkReq(protoUDP, lanHost, 4000, wanHost, 80, 100))
	m := st.mappings.at(a.mapIdx).snapshot()
	for n, port := range []uint16{5000, b.extPort} {
		m.extPort = port
		st.mappings.at(a.mapIdx).tryRef()
		sub, _, _ := st.subscriberAcquire(lanHost, 0, 100)
		if _, got := st.install(a.mapIdx, sub, m, wanHost, 80, 100); got != cgSessTaken || h.Refusals().KeyTaken != uint64(n+1) {
			t.Errorf("external port %d: %v, counted %+v", port, got, h.Refusals())
		}
		for _, x := range []struct {
			k   cgKey
			dir cgDir
			idx uint32
		}{{a.keyOf(cgFwd), cgFwd, idxA}, {a.keyOf(cgRev), cgRev, idxA}, {b.keyOf(cgFwd), cgFwd, idxB}, {b.keyOf(cgRev), cgRev, idxB}} {
			if at, ok := st.lookup(x.k, x.dir); !ok || at != x.idx {
				t.Errorf("external port %d: session %d has lost its %s entry", port, x.idx, cgEntryName[x.dir])
			}
		}
		ownerSound(t, h, 2)
	}
}

// The lookup command is given the addresses of an answer.
func TestLookupOfAnAnswer(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	se, _ := h.st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	if r := h.Lookup(protoUDP, wanHost, 80, natExt, se.extPort, 0); !r.Found || r.Direction != "inbound" || r.InAddr != lanHost || r.InPort != 3000 {
		t.Errorf("%+v", r)
	}
}

// The port space gives a port that a mapping still has. It must not, but if it did, the
// new socket would be refused, and that would be counted as a fault and not as a pool
// without free ports.
func TestPortOfAnotherMapping(t *testing.T) {
	dp, h := cgRig(t, 64)
	st := h.st
	first, _ := st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	fault := func() { st.ports.free(natExt, first.extPort, true) }
	// The port is the first mapping's still, whatever becomes of the other one.
	kept := func(when string, ports int) {
		t.Helper()
		if n := h.Stats().Ports[natExt].Used; n != ports || !st.ports.inUse(natExt, first.extPort) {
			t.Errorf("after %s: %d ports in use, want %d; the first host's is one: %v", when, n, ports, st.ports.inUse(natExt, first.extPort))
		}
	}

	fault()
	if out, _ := natInject(t, dp, 0, mkUDPPol(lanHost+1, wanHost, 3000, 80)); out != nil {
		t.Error("the packet left")
	}
	if n := h.Refusals(); n != (CGRefusals{KeyTaken: 1}) || dp.Nat.OutOfPorts != 0 || dp.Nat.TableFull != 0 {
		t.Errorf("counted %+v, %d out of ports, %d table full", n, dp.Nat.OutOfPorts, dp.Nat.TableFull)
	}
	kept("a packet", 1)
	// So it is refused once and not again: the same socket gets another port, and the
	// first host's is not given for another protocol either.
	for i, proto := range []uint8{protoUDP, protoTCP} {
		if se, _ := st.create(mkReq(proto, lanHost+1, 3000, wanHost, 80, 100)); se == nil || se.extPort == first.extPort {
			t.Errorf("protocol %d gets %+v", proto, se)
		}
		kept("another socket", i+2)
	}
	h.Clear(lanHost+1, nil)
	fault()
	if _, got := h.PinMapping(CGPinReq{Proto: protoUDP, InAddr: lanHost + 1, InPort: 3000, ExtAddr: natExt}); got != CGPinNoResources {
		t.Errorf("a lease gets %v, want %v", got, CGPinNoResources)
	}
	if n := h.Refusals(); n != (CGRefusals{KeyTaken: 2}) {
		t.Errorf("counted %+v", n)
	}
	if m, ok := st.mappingByExternal(protoUDP, natExt, first.extPort); !ok || m.inAddr != lanHost {
		t.Error("the first host has lost its mapping")
	}
	kept("a lease", 1)
	ownerSound(t, h, 1)
	h.Clear(0, nil)
	ownerSound(t, h, 0) // and the port has gone back
}

// The same, and the mapping that has the port goes before the refused worker is done. The
// port is free then, and nobody takes it again for a mapping that is gone.
func TestPortOfAnotherMappingThatGoes(t *testing.T) {
	deadline(t)
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	first, _ := st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	port := first.extPort
	st.ports.free(natExt, port, true)
	lk := &st.subLocks[mix32(lanHost+1)&(cgMapLockShards-1)]
	if lk == &st.subLocks[mix32(lanHost)&(cgMapLockShards-1)] {
		t.Fatal("setup: the hosts share a lock")
	}
	defer func() { testHookMapRace = nil }()
	testHookMapRace = lk.Lock // the refused worker waits when it gives its subscriber back
	done := make(chan cgPublished)
	go func() {
		_, _, got := st.newSession(mkReq(protoUDP, lanHost+1, 3000, wanHost, 80, 100))
		done <- got
	}()
	if !waitForStacks("(*cgStore).subscriberRelease(", 1) {
		t.Error("setup: the worker did not get there")
	}
	h.Clear(lanHost, nil)
	free := !st.ports.inUse(natExt, port)
	lk.Unlock()
	if got := <-done; got != cgSessTaken || !free || st.ports.inUse(natExt, port) {
		t.Errorf("%v; the port was free: %v, and still is: %v", got, free, !st.ports.inUse(natExt, port))
	}
	ownerSound(t, h, 0)
	testHookMapRace = nil
	if se, _ := st.create(mkReq(protoTCP, lanHost+1, 3000, wanHost, 80, 100)); se == nil || se.extPort != port {
		t.Error("the port cannot be had again")
	}
}

// inUse reports whether a port is reserved for a mapping.
func (ps *cgPortSpace) inUse(addr uint32, port uint16) bool {
	i := uint32(port) - cgPortMin
	return ps.byIP[addr].used[i/64]&(1<<(i%64)) != 0
}

// A live session of another conversation has the reverse key. That cannot come from
// packets, for a mapping has its external port alone. If it did, the new one would be
// refused, and would not use the other's.
func TestSessionKeyOfAnotherConversation(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	first, idx := st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	mine := st.mappings.at(first.mapIdx).snapshot()
	mapIdx, _, _ := st.mappingFor(mkReq(protoUDP, lanHost, 4000, wanHost, 80, 100), nil)
	other := st.mappings.at(mapIdx).snapshot()
	other.extPort = first.extPort
	st.mappings.at(mapIdx).sessions.Add(1) // one for each attempt
	// With the reverse key only, and with both keys but not of the same mapping.
	for n, m := range []mappingSnapshot{other, mine} {
		sub, s, _ := st.subscriberAcquire(lanHost, 0, 100)
		s.ports.Add(int32(n)) // the second attempt gives the mapping's port back
		if _, got := st.install(mapIdx, sub, m, wanHost, 80, 100); got != cgSessTaken || h.Refusals().KeyTaken != uint64(n+1) || st.collide.Load() != 0 {
			t.Errorf("attempt %d: %v, counted %+v", n, got, h.Refusals())
		}
	}
	if at, ok := st.lookup(first.keyOf(cgRev), cgRev); !ok || at != idx {
		t.Error("the first session has lost its reverse entry")
	}
	ownerSound(t, h, 1)
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}

// claim does to a session what a sweeper does before it reclaims it.
func (st *cgStore) claim(idx uint32) {
	se := st.sessions.at(idx)
	fh := se.keyOf(cgFwd).hash()
	sh := st.index.shardFor(fh)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st.wheelUnlinkLocked(fh>>24, idx)
	se.state.Or(cgStateDying)
	se.wheelSlot = cgNil
	sh.remove(fh, idx, cgFwd)
	st.wheels[fh>>24].reclaimsBegun++
}

func verifyFinds(t *testing.T, h *CGStoreHandle, when string, count bool, want ...string) {
	t.Helper()
	var got []string
	v, counted := h.verifyCounted()
	if counted != count {
		t.Errorf("%s: counts compared: %v", when, counted)
	}
	for _, x := range v {
		got = append(got, x.Check)
	}
	if !slices.Equal(got, want) {
		dumpViolations(t, v)
		t.Errorf("%s: found %q, want %q", when, got, want)
	}
}

// A sweeper that has claimed a session and not yet reclaimed it is no fault. If no
// sweeper is at it, it is one.
func TestVerifyDuringReclaim(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	_, idx := h.st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	h.st.claim(idx)
	verifyFinds(t, h, "during the reclaim", false)
	h.st.bookDone.Add(1)
	verifyFinds(t, h, "without a sweeper", true, "orphan-claim")
	h.st.reclaim(idx)
	ownerSound(t, h, 0)
}

// While any bookkeeping is in progress, nothing is said about the counts and about records
// that nothing names, for a worker can be the reason. Once it is done, every one that is
// off is reported. What a worker cannot be the reason for is reported in both cases.
func TestVerifyJudgesTheCountsAtRest(t *testing.T) {
	session := func(st *cgStore, idx uint32) *cgSession { return st.sessions.at(idx) }
	for _, tc := range []struct {
		check string
		busy  bool // it is found on a busy store too
		do    func(st *cgStore, idx uint32)
	}{
		{"orphan-index", false, func(st *cgStore, _ uint32) { st.sessions.alloc() }},
		{"orphan-claim", false, func(st *cgStore, idx uint32) { st.claim(idx); st.bookDone.Add(1) }},
		{"mapping-refcount", false, func(st *cgStore, idx uint32) { st.mappings.at(session(st, idx).mapIdx).sessions.Add(1) }},
		{"mapping-refcount", false, func(st *cgStore, idx uint32) { st.mappings.at(session(st, idx).mapIdx).sessions.Add(-1) }},
		{"mapping-refcount", false, func(st *cgStore, _ uint32) { st.mappings.at(st.mappings.alloc()).sessions.Store(-1) }},
		{"subscriber-sessions", false, func(st *cgStore, idx uint32) { st.subs.at(session(st, idx).subIdx).sessions.Add(1) }},
		{"subscriber-ports", false, func(st *cgStore, idx uint32) { st.subs.at(session(st, idx).subIdx).ports.Add(-1) }},
		{"gauge-udp", false, func(st *cgStore, _ uint32) { st.udpN.Add(1) }},
		{"index-missing", true, func(st *cgStore, idx uint32) { st.remove(session(st, idx).keyOf(cgRev).hash(), idx, cgRev) }},
		{"wheel-claimed", true, func(st *cgStore, idx uint32) { session(st, idx).state.Or(cgStateDying) }},
		{"index-claimed", true, func(st *cgStore, idx uint32) {
			st.claim(idx)
			st.insert(session(st, idx).keyOf(cgFwd), idx, cgFwd)
		}},
	} {
		h := NewCGStore(64, wholeRange(natExt), nil)
		_, idx := h.st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
		h.st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 81, 100))
		h.st.bookBegun.Add(1)
		tc.do(h.st, idx)
		var now []string
		if tc.busy {
			now = []string{tc.check}
		}
		verifyFinds(t, h, tc.check+", busy", false, now...)
		h.st.bookDone.Add(1)
		if tc.check == "index-claimed" { // the sweeper has not reclaimed it either
			verifyFinds(t, h, tc.check+", its sweeper at work", false, tc.check)
			h.st.bookDone.Add(1)
			verifyFinds(t, h, tc.check+", at rest", true, tc.check, "orphan-claim")
			continue
		}
		verifyFinds(t, h, tc.check+", at rest", true, tc.check)
	}
}

// The slab does not grow between the look at its size and the walk of its free list, so a
// record that is new and free again at once is no fault.
func TestVerifyTakesSlabAndFreeListTogether(t *testing.T) {
	deadline(t)
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	st.sessions.freeMu.Lock()
	found := make(chan []CGViolation)
	go func() { found <- h.Verify() }()
	if !waitForStacks("sync.(*Mutex).lockSlow(", 1) {
		t.Error("setup: Verify has not got to the free list")
	}
	grown := st.sessions.mu.TryLock()
	if grown {
		idx := st.sessions.next
		st.sessions.next++
		st.sessions.mu.Unlock()
		st.sessions.at(idx).wheelNext = st.sessions.freeHead
		st.sessions.freeHead = idx
		st.sessions.freeN++
	}
	st.sessions.freeMu.Unlock()
	if v := <-found; grown || len(v) != 0 {
		t.Errorf("the slab could grow: %v, found %v", grown, v)
	}
	ownerSound(t, h, 1)
}

// Verify waits a little for a moment without bookkeeping, and holds no lock meanwhile that
// a worker would notice. A walk stops the traffic, so it makes one, also if something begins
// and ends during it.
func TestVerifyTriesAgain(t *testing.T) {
	defer func() { testHookVerifySteps = nil }()
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	walks, disturb := 0, 0
	testHookVerifySteps = func(uint64) {
		if walks++; walks <= disturb {
			st.bookBegun.Add(1)
			st.bookDone.Add(1)
		}
	}
	for disturb = range 2 {
		walks = 0
		if v, counted := h.verifyCounted(); len(v) != 0 || counted != (disturb == 0) || walks != 1 {
			t.Errorf("%d walks disturbed: %d made, counts compared: %v, found %v", disturb, walks, counted, v)
		}
	}
	walks, disturb = 0, 0
	st.bookBegun.Add(1)
	if v, counted := h.verifyCounted(); len(v) != 0 || counted || walks != 1 {
		t.Errorf("always busy: %d walks, counts compared: %v, found %v", walks, counted, v)
	}
	walks = 0
	time.AfterFunc(cgVerifyWait, func() { st.bookDone.Add(1) })
	if v, counted := h.verifyCounted(); len(v) != 0 || !counted || walks != 1 {
		t.Errorf("busy at first: %d walks, counts compared: %v, found %v", walks, counted, v)
	}
}

// Verify says so if the bookkeeping that kept it from comparing the counts did not move at
// all, and only then.
func TestVerifySaysThatNothingMoved(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
	defer func() { testHookVerifySteps = nil }()
	open := func(n int) {
		for range n {
			st.bookBegun.Add(1)
		}
	}
	for _, tc := range []struct {
		name   string
		before func()
		during func()
		want   CGCounts
	}{
		{"at rest", func() {}, nil, CGCountsCompared},
		{"one is open", func() { open(1) }, nil, CGCountsOpen},
		{"one is open and others come and go", func() {
			open(1)
			time.AfterFunc(cgVerifyWait, func() { open(1); st.bookDone.Add(1) })
		}, nil, CGCountsBusy},
		{"one begins during the walk and stays open", func() {}, func() { open(1) }, CGCountsBusy},
		{"open at first, finishes during the walk", func() { open(1) }, func() { st.bookDone.Add(1) }, CGCountsBusy},
	} {
		testHookVerifySteps = func(uint64) {
			if tc.during != nil {
				tc.during()
			}
		}
		tc.before()
		if v, got := h.VerifyCounted(); len(v) != 0 || got != tc.want {
			t.Errorf("%s: %d, want %d, found %v", tc.name, got, tc.want, v)
		}
		testHookVerifySteps = nil
		st.bookDone.Add(st.booksBegun() - st.booksDone())
	}
	ownerSound(t, h, 1)
}

// A session that has lost both entries is still in the wheel. Verify finds that, goes on
// along the chain behind it, and finds nothing else.
func TestVerifyOfASessionThatOnlyTheWheelKnows(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	port, rem := portsWith(t, func(f, _ uint32) bool { return f>>24 == 7 })
	h.st.create(mkReq(protoUDP, lanHost, port, wanHost, rem, 100))
	var se *cgSession
	idx := cgNil
	for in := uint32(lanHost + 1); idx == cgNil; in++ { // the next one in the same chain
		if cgMakeKey(protoUDP, in, wanHost, port, rem, 0).hash()>>24 == 7 {
			se, idx = h.st.create(mkReq(protoUDP, in, port, wanHost, rem, 100))
		}
	}
	if se.wheelNext != 0 {
		t.Fatal("setup: the sessions are not in one chain")
	}
	for _, dir := range []cgDir{cgFwd, cgRev} {
		h.st.remove(se.keyOf(dir).hash(), idx, dir)
	}
	verifyFinds(t, h, "without its entries", true, "index-missing", "index-missing")
}

// The slab's own count of its sessions is wrong, in either direction.
func TestVerifySeesTheLiveCountDrift(t *testing.T) {
	for _, by := range []uint32{1, ^uint32(0)} {
		h := NewCGStore(64, wholeRange(natExt), nil)
		h.st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
		h.st.create(mkReq(protoUDP, lanHost+1, 3000, wanHost, 80, 100))
		h.Clear(lanHost, nil)
		h.st.sessions.freeN += by
		verifyFinds(t, h, fmt.Sprintf("freeN off by %d", int32(by)), true, "free-list-count", "live-count")
	}
}

// An outbound creation or a lease that is refused is done then, for each reason: its
// bookkeeping is counted as done, and what it had reserved is given back. After one that is
// not, the counts are never compared again. For what else can end one, see
// TestVerifyDuringBookkeeping.
func TestRefusedOutboundCreationIsDone(t *testing.T) {
	first := mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100)
	other := mkReq(protoUDP, lanHost, 3001, wanHost, 80, 100) // needs a port of its own
	third := mkReq(protoUDP, lanHost+1, 3000, wanHost, 80, 100)
	onDet := third
	onDet.ExtAddr = natExt + 1
	fullMaps := func(ix *cgMapIndex) (undo func()) {
		var used [cgIndexShards]int
		for i := range ix.shards {
			used[i] = ix.shards[i].used
			ix.shards[i].used = len(ix.shards[i].slots) - 1
		}
		return func() {
			for i := range ix.shards {
				ix.shards[i].used = used[i]
			}
		}
	}
	none := func() {}
	for _, tc := range []struct {
		name  string
		pool  []CGPoolSpec
		req   cgCreateReq
		setup func(st *cgStore) (undo func())
		got   cgPublished
		pin   CGPinStatus // what a lease of the same socket gets
	}{
		{"session quota", nil, other, func(st *cgStore) func() { st.SetLimits(1, 0); return none }, cgSessRefused, CGPinSessionQuota},
		{"port quota", nil, other, func(st *cgStore) func() { st.SetLimits(0, 1); return none }, cgSessRefused, CGPinPortQuota},
		{"no subscriber record", nil, third, func(st *cgStore) func() {
			limit := st.subs.limit
			st.subs.limit = st.subs.next
			return func() { st.subs.limit = limit }
		}, cgSessFull, CGPinNoResources},
		{"no slot for the subscriber", nil, third, func(st *cgStore) func() { return fullMaps(st.subIndex) }, cgSessFull, CGPinNoResources},
		{"no free port", []CGPoolSpec{{Addrs: []uint32{natExt}, PortLo: 3000, PortHi: 3000}}, other, func(*cgStore) func() { return none }, cgSessNoPort, CGPinNoResources},
		{"no mapping record", nil, other, func(st *cgStore) func() {
			limit := st.mappings.limit
			st.mappings.limit = st.mappings.next
			return func() { st.mappings.limit = limit }
		}, cgSessFull, CGPinNoResources},
		{"no slot for the mapping", nil, other, func(st *cgStore) func() { return fullMaps(st.mapFwd) }, cgSessFull, CGPinNoResources},
		{"the mapping is about to go", nil, first, func(st *cgStore) func() {
			m := st.mappings.at(0)
			m.sessions.Store(0)
			return func() { m.sessions.Store(1) }
		}, cgSessRetry, CGPinRetry},
		{"no room for a block", []CGPoolSpec{{Addrs: []uint32{natExt}, PortLo: 2048, PortHi: 2111}}, third, func(st *cgStore) func() {
			(&CGStoreHandle{st: st}).SetPortBlocks(64, 0, 0, nil)
			if se, _ := st.create(mkReq(protoUDP, lanHost+2, 3000, wanHost, 80, 100)); se == nil {
				t.Fatal("setup: no session")
			}
			return func() { st.Clear(lanHost+2, 100) }
		}, cgSessNoRoom, CGPinNoResources},
		{"address of a deterministic pool", []CGPoolSpec{{Addrs: []uint32{natExt, natExt + 1}}}, onDet, func(st *cgStore) func() {
			if err := (&CGStoreHandle{st: st}).SetDeterministic(DetSpec{From: []NATExtRange{{Lo: lanHost + 2, Hi: lanHost + 2}},
				Addrs: []uint32{natExt + 1}, PortLo: 2048, PortHi: 2111, BlocksPerAddr: 1, PortsPerSub: 64}); err != nil {
				t.Fatal(err)
			}
			return none
		}, cgSessRefused, CGPinNoResources},
	} {
		if tc.pool == nil {
			tc.pool = wholeRange(natExt)
		}
		h := NewCGStore(64, tc.pool, nil)
		st := h.st
		if se, _ := st.create(first); se == nil {
			t.Fatal(tc.name, "setup")
		}
		undo := tc.setup(st)
		if _, _, got := st.newSession(tc.req); got != tc.got {
			t.Errorf("%s: session: %v, want %v", tc.name, got, tc.got)
		}
		if _, got := h.PinMapping(CGPinReq{Proto: tc.req.Proto, InAddr: tc.req.InAddr, InPort: tc.req.InPort, ExtAddr: tc.req.ExtAddr}); got != tc.pin {
			t.Errorf("%s: lease: %v, want %v", tc.name, got, tc.pin)
		}
		undo()
		ownerSound(t, h, 1)
	}
}

// Entries that all want one slot are the worst case of a shard: the search for one passes
// all those before it. Verify makes each search once.
func TestVerifyCostOfACluster(t *testing.T) {
	defer func() { testHookVerifySteps = nil }()
	const n = 100
	h := NewCGStore(1<<15, wholeRange(natExt), nil)
	st := h.st
	mask := st.index.shards[0].mask
	made := 0
	for port := uint32(1024); port < 60000 && made < n; port++ {
		for rem := uint32(1); rem < 2000 && made < n; rem++ {
			fh := cgMakeKey(protoUDP, lanHost, wanHost, uint16(port), uint16(rem), 0).hash()
			rh := cgMakeKey(protoUDP, wanHost, natExt, uint16(rem), uint16(port), 0).hash()
			if fh>>24 == 7 && fh&mask == 7 && rh>>24 != 7 {
				if se, _ := st.create(mkReq(protoUDP, lanHost, uint16(port), wanHost, uint16(rem), 100)); se == nil || uint32(se.extPort) != port {
					t.Fatal("setup")
				}
				made++
			}
		}
	}
	walks, steps := 0, uint64(0)
	testHookVerifySteps = func(s uint64) { walks++; steps = s }
	ownerSound(t, h, n)
	if walks != 1 || steps < n*(n-1)/2 || steps > n*(n-1)/2+n {
		t.Errorf("%d entries in one cluster: %d walks, %d steps", made, walks, steps)
	}
}

// clusterOf makes n sessions whose forward entries all want one of the first slots of a
// shard. It returns the last one.
func clusterOf(t *testing.T, h *CGStoreHandle, shard, n uint32) (last uint32) {
	mask := h.st.index.shards[shard].mask
	for i, made := uint32(0), uint32(0); made < n; i++ {
		host, port, rem := lanHost+i>>26, uint16(1024+i>>16&0x3ff), uint16(i)
		f := cgMakeKey(protoUDP, host, wanHost, port, rem, 0).hash()
		if f>>24 != shard || f&mask >= 256 {
			continue
		}
		se, idx := h.st.create(mkReq(protoUDP, host, port, wanHost, rem, 100))
		if se == nil {
			t.Fatal("setup")
		}
		last = idx
		made++
	}
	return last
}

// A cluster of thousands of entries does not hold the packets up: Verify leaves the far ones
// out, and says so. It still sees one that no lookup reaches.
func TestVerifyBoundsTheSearchInACluster(t *testing.T) {
	defer func() { testHookVerifySteps = nil }()
	const shard, n = 7, 4000
	h := NewCGStore(1<<18, wholeRange(natExt, natExt+1), nil)
	sh := &h.st.index.shards[shard]
	last := clusterOf(t, h, shard, n)
	steps := uint64(0)
	testHookVerifySteps = func(s uint64) { steps = s }
	began := time.Now()
	v := h.Verify()
	took := time.Since(began)
	if len(v) != 1 || v[0].Check != CGNotChecked {
		t.Error("a sound store:", v)
	}
	t.Logf("%d steps, %v", steps, took)
	if steps == 0 || steps > 2*n*cgVerifySearch {
		t.Errorf("%d steps for %d entries", steps, n)
	}
	if took > 5*time.Second { // it is some milliseconds; without a bound, minutes in a large table
		t.Error("it took", took)
	}
	// An empty slot before the last one.
	key := h.st.sessions.at(last).keyOf(cgFwd).hash()
	for i := key & sh.mask; ; i = (i + 1) & sh.mask {
		if _, sess := sh.slots[i].load(); sess == last {
			sh.slots[(i-1)&sh.mask].store(0, cgNil)
			break
		}
	}
	if v := h.Verify(); !hasCheck(v, "index-unreachable") {
		t.Error("no index-unreachable in", v)
	}
}

// Verify does not call it a fault that a worker is in the middle of its bookkeeping: it
// has reserved a session and a port of the subscriber and has no record yet, or it has
// given the record back and not yet the port. It says that it has not compared the counts.
func TestVerifyDuringBookkeeping(t *testing.T) {
	deadline(t)
	sound := func(t *testing.T, h *CGStoreHandle, when string) {
		t.Helper()
		verifyFinds(t, h, when, false)
	}
	// The worker waits for a lock of the test's, in f, while the store is checked.
	during := func(t *testing.T, h *CGStoreHandle, mu *sync.Mutex, f string, work func()) {
		t.Helper()
		mu.Lock()
		done := make(chan struct{})
		go func() { defer close(done); work() }()
		if !waitForStacks(f, 1) {
			t.Error("setup: the worker did not get to", f)
		}
		sound(t, h, "during "+f)
		mu.Unlock()
		<-done
	}
	req := mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100)
	lockOf := func(st *cgStore) *sync.Mutex {
		return &st.mapLocks[mix32(lanHost^uint32(3000))&(cgMapLockShards-1)]
	}

	t.Run("a new session", func(t *testing.T) {
		h := NewCGStore(64, wholeRange(natExt), nil)
		defer func() { testHookMapRace = nil }()
		testHookMapRace = func() { sound(t, h, "after the reservation") }
		h.st.create(req)
		ownerSound(t, h, 1)
	})
	t.Run("a session without a mapping yet", func(t *testing.T) {
		h := NewCGStore(64, wholeRange(natExt), nil)
		during(t, h, lockOf(h.st), "(*cgStore).mappingFor(", func() { h.st.create(req) })
		ownerSound(t, h, 1)
	})
	// Verify cannot run while the test holds the lock of a shard, so here only the count.
	for name, work := range map[string]func(st *cgStore){
		"before the session is published": func(st *cgStore) { st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 81, 100)) },
		"the same, from outside":          func(st *cgStore) { st.acceptInbound(protoUDP, wanHost, 81, natExt, 3000, 100) },
	} {
		t.Run(name, func(t *testing.T) {
			h := NewCGStore(64, wholeRange(natExt), nil)
			h.st.create(req)
			sh := h.st.index.shardFor(cgMakeKey(protoUDP, lanHost, wanHost, 3000, 81, 0).hash())
			sh.mu.Lock()
			done := make(chan struct{})
			go func() { defer close(done); work(h.st) }()
			if !waitForStacks("(*cgStore).publish(", 1) {
				t.Error("setup: the worker did not get to its publishing")
			}
			if h.st.booksBegun() == h.st.booksDone() {
				t.Error("the store looks as if it were at rest")
			}
			sh.mu.Unlock()
			<-done
			ownerSound(t, h, 2)
		})
	}
	t.Run("a session from outside", func(t *testing.T) {
		h := NewCGStore(64, wholeRange(natExt), nil)
		h.st.create(req)
		sub := &h.st.subLocks[mix32(lanHost)&(cgMapLockShards-1)]
		sub.Lock()
		done := make(chan struct{})
		go func() { defer close(done); h.st.acceptInbound(protoUDP, wanHost, 81, natExt, 3000, 100) }()
		if !waitForStacks("(*cgStore).subscriberAcquire(", 1) {
			t.Error("setup: the packet did not find the mapping")
		}
		// It has its reference and no more. Verify needs the same lock for its count, so
		// again only the part without it.
		if h.st.bookBegun.Load() == h.st.bookDone.Load() {
			t.Error("the store looks as if it were at rest")
		}
		sub.Unlock()
		<-done
		ownerSound(t, h, 2)
	})
	t.Run("a refused session from outside", func(t *testing.T) {
		// The packet finds the mapping. Then the mapping's last session goes, and the
		// host is at its limit. So the packet has nothing but the port to give back.
		h := NewCGStore(64, wholeRange(natExt), nil)
		first, _ := h.st.create(req)
		h.st.create(mkReq(protoUDP, lanHost, 3001, wanHost, 80, 100))
		sub, port := &h.st.subLocks[mix32(lanHost)&(cgMapLockShards-1)], lockOf(h.st)
		sub.Lock()
		port.Lock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.st.acceptInbound(protoUDP, wanHost, 81, natExt, 3000, 100)
		}()
		if !waitForStacks("(*cgStore).subscriberAcquire(", 1) {
			t.Error("setup: the packet did not find the mapping")
		}
		if n := h.st.sweepSlotN(first.keyOf(cgFwd).hash()>>24, first.wheelSlot, 100000, 100, cgClearSpec{}); n != 1 {
			t.Error("setup: swept", n)
		}
		h.SetLimits(1, 0)
		sub.Unlock()
		if !waitForStacks("(*cgStore).releaseMapping(", 1) {
			t.Error("setup: the packet was not refused")
		}
		sound(t, h, "with the port to give back")
		port.Unlock()
		<-done
		ownerSound(t, h, 1)
	})
	t.Run("a reclaim", func(t *testing.T) {
		h := NewCGStore(64, wholeRange(natExt), nil)
		h.st.create(req)
		during(t, h, lockOf(h.st), "(*cgStore).releaseMapping(", func() { h.Clear(0, nil) })
		ownerSound(t, h, 0)
	})
	t.Run("two claimed sessions of one socket", func(t *testing.T) {
		// Their conversations have started again, so no entry names the old ones. The
		// sweeper is still busy with a third.
		h := NewCGStore(64, wholeRange(natExt), nil)
		reqs := []cgCreateReq{req, req, mkReq(protoUDP, lanHost+1, 4000, wanHost, 80, 100)}
		first, _ := h.st.create(req)
		shard, slot := first.keyOf(cgFwd).hash()>>24, first.wheelSlot
		for i := 1; i < 3; i++ {
			r := &reqs[i]
			for r.RemPort++; cgMakeKey(protoUDP, r.InAddr, r.RemAddr, r.InPort, r.RemPort, 0).hash()>>24 != shard; {
				r.RemPort++
			}
			h.st.create(*r)
		}
		mu := &h.st.mapLocks[mix32(reqs[2].InAddr^uint32(4000))&(cgMapLockShards-1)]
		if mu == lockOf(h.st) {
			t.Fatal("setup: one lock for both sockets")
		}
		mu.Lock()
		done := make(chan struct{})
		go func() { defer close(done); h.st.sweepSlotN(shard, slot, 100000, 100, cgClearSpec{}) }()
		if !waitForStacks("(*cgStore).releaseMapping(", 1) {
			t.Error("setup: the sweeper did not get to the third session")
		}
		h.st.create(reqs[0])
		h.st.create(reqs[1])
		if n := h.st.mappings.at(first.mapIdx).sessions.Load(); n != 4 {
			t.Errorf("setup: the mapping has %d references, want 4", n)
		}
		sound(t, h, "with two sessions to reclaim")
		mu.Unlock()
		<-done
		ownerSound(t, h, 2)
	})
	t.Run("damage besides", func(t *testing.T) {
		h := NewCGStore(64, wholeRange(natExt), nil)
		other, _ := h.st.create(mkReq(protoUDP, lanHost+1, 4000, wanHost, 80, 100))
		held := &h.st.mappings.at(other.mapIdx).sessions
		defer func() { testHookMapRace = nil }()
		testHookMapRace = func() {
			held.Add(1)
			sound(t, h, "with a wrong count, which could be the worker's")
			st := h.st
			st.remove(other.keyOf(cgFwd).hash(), 0, cgFwd)
			verifyFinds(t, h, "with a missing entry", false, "index-missing")
			st.insert(other.keyOf(cgFwd), 0, cgFwd)
		}
		h.st.create(req)
		verifyFinds(t, h, "when the worker is done", true, "mapping-refcount")
		held.Add(-1)
		ownerSound(t, h, 2)
	})
	t.Run("a lease", func(t *testing.T) {
		h := NewCGStore(64, wholeRange(natExt), nil)
		var pin CGPinResult
		during(t, h, lockOf(h.st), "(*cgStore).mappingFor(", func() {
			pin = leased3000(t, h)
		})
		verifyFinds(t, h, "with the lease", true)
		during(t, h, lockOf(h.st), "(*cgStore).releaseMapping(", func() { h.UnpinMapping(pin.MapIdx, pin.SubIdx) })
		ownerSound(t, h, 0)
	})
}

// Workers make sessions, some of them the same one at the same moment, and sweepers take
// them, while the store is checked. The check reads no record that somebody is writing, and
// finds nothing wrong.
func TestVerifyWhileSessionsComeAndGo(t *testing.T) {
	deadline(t)
	h := NewCGStore(1<<12, wholeRange(natExt), nil)
	st := h.st
	rounds := 60
	if raceEnabled {
		rounds = 15
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := uint32(w); ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				// Few hosts and remotes, so that keys and records come back soon.
				r := mkReq(protoUDP, lanHost+i%3, uint16(3000+i%40), wanHost+i%5, 53, 100)
				if i%4 == 3 {
					st.acceptInbound(protoUDP, r.RemAddr, 54, natExt, r.InPort, 100)
				} else {
					st.newSession(r)
				}
			}
		})
	}
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
				h.Clear(lanHost+1, nil)
				h.Clear(0, nil)
			}
		}
	})
	wg.Go(func() { // a worker that never gets as far as publishing
		for {
			select {
			case <-stop:
				return
			default:
				st.bookBegun.Add(1)
				if idx := st.sessions.alloc(); idx != cgNil {
					se := st.sessions.at(idx)
					se.inAddr, se.remAddr, se.extAddr, se.vrf = lanHost, wanHost, natExt, 0
					se.inPort, se.extPort, se.remPort, se.retIf = 1, 1, 1, 0
					se.mapIdx, se.subIdx = 0, 0
					se.wheelNext, se.wheelSlot = cgNil, cgNil
					runtime.Gosched()
					st.sessions.free(idx)
				}
				st.bookDone.Add(1)
			}
		}
	})
	var counted atomic.Int32
	var checks sync.WaitGroup
	for range 2 { // two at once
		checks.Go(func() {
			for i := range rounds {
				v, all := h.verifyCounted()
				if len(v) != 0 {
					dumpViolations(t, v)
					t.Errorf("round %d: %d faults in a sound store", i, len(v))
					return
				}
				if all {
					counted.Add(1)
				}
			}
		})
	}
	checks.Wait()
	close(stop)
	wg.Wait()
	// Under this load the counts can go without a comparison every time. That they are
	// compared, and right, once the workers rest is what ownerSound looks at.
	made, _, _, _ := h.Counters()
	if made == 0 {
		t.Error("no session was made")
	}
	t.Logf("%d sessions made, the counts compared in %d of %d checks", made, counted.Load(), 2*rounds)
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}

// Verify sees a session without an entry, with another one's, and behind another one
// with the same key.
func TestCGNATVerifyCatchesWrongEntries(t *testing.T) {
	for _, tc := range []struct {
		check string
		do    func(st *cgStore, idx, other uint32)
	}{
		{"index-missing", func(st *cgStore, idx, _ uint32) { st.remove(st.sessions.at(idx).keyOf(cgRev).hash(), idx, cgRev) }},
		{"index-missing", func(st *cgStore, idx, _ uint32) { st.remove(st.sessions.at(idx).keyOf(cgFwd).hash(), idx, cgFwd) }},
		{"index-foreign", func(st *cgStore, idx, _ uint32) { st.sessions.at(idx).remPort++ }},
		{"orphan-index", func(st *cgStore, _, _ uint32) { st.sessions.alloc() }},
		{"wheel-claimed", func(st *cgStore, idx, _ uint32) { st.sessions.at(idx).state.Or(cgStateDying) }},
		{"mapping-refcount", func(st *cgStore, idx, _ uint32) { st.mappings.at(st.sessions.at(idx).mapIdx).sessions.Add(-1) }},
		{"mapping-refcount", func(st *cgStore, idx, _ uint32) { st.mappings.at(st.sessions.at(idx).mapIdx).sessions.Add(1) }},
		{"gauge-udp", func(st *cgStore, _, _ uint32) { st.udpN.Add(1) }},
		{"gauge-udp", func(st *cgStore, _, _ uint32) { st.udpN.Add(-1) }},
		{"index-full", func(st *cgStore, idx, _ uint32) {
			// Sound entries fill the shard up to its last slot.
			sh := st.index.shardFor(st.sessions.at(idx).keyOf(cgFwd).hash())
			for port := uint16(5000); sh.used < len(sh.slots); port++ {
				r := mkReq(protoUDP, lanHost, 3000, wanHost, port, 100)
				rk := cgMakeKey(protoUDP, wanHost, natExt, port, 3000, 0)
				if f := cgMakeKey(protoUDP, lanHost, wanHost, 3000, port, 0); st.index.shardFor(f.hash()) != sh || st.index.shardFor(rk.hash()) == sh {
					continue
				}
				last := sh.used == len(sh.slots)-1
				if last {
					sh.used--
				}
				st.create(r)
				if last {
					sh.used++
				}
			}
		}},
		{"wheel-freed", func(st *cgStore, idx, _ uint32) { st.sessions.free(idx) }},
		{"wheel-shard", func(st *cgStore, idx, _ uint32) {
			se := st.sessions.at(idx)
			shard, slot := se.keyOf(cgFwd).hash()>>24, se.wheelSlot
			st.wheelUnlinkLocked(shard, idx)
			w := &st.wheels[(shard+1)%cgIndexShards]
			se.wheelSlot, se.wheelNext = slot, w.slots[slot]
			w.slots[slot] = idx
		}},
		{"index-foreign", func(st *cgStore, idx, _ uint32) { // the right hash in the wrong shard
			h := st.sessions.at(idx).keyOf(cgRev).hash()
			st.remove(h, idx, cgRev)
			sh := &st.index.shards[(h>>24+1)%cgIndexShards]
			sh.slots[h&sh.mask].store(h, idx|cgSlotRevBit)
			sh.used++
		}},
		{"index-foreign", func(st *cgStore, idx, _ uint32) { // two of one shard have each other's hash
			h := st.sessions.at(idx).keyOf(cgFwd).hash()
			sh := st.index.shardFor(h)
			for port := uint16(5000); ; port++ {
				h2 := cgMakeKey(protoUDP, lanHost, wanHost, 3000, port, 0).hash()
				if st.index.shardFor(h2) != sh {
					continue
				}
				_, idx2 := st.create(mkReq(protoUDP, lanHost, 3000, wanHost, port, 100))
				for j := range sh.slots {
					switch _, sess := sh.slots[j].load(); sess {
					case idx:
						sh.slots[j].store(h2, sess)
					case idx2:
						sh.slots[j].store(h, sess)
					}
				}
				return
			}
		}},
		{"index-used", func(st *cgStore, _, _ uint32) { st.index.shards[0].used++ }},
		{"index-duplicate", func(st *cgStore, idx, other uint32) {
			a, b := st.sessions.at(idx), st.sessions.at(other)
			st.remove(b.keyOf(cgRev).hash(), other, cgRev)
			b.remPort, b.extPort = a.remPort, a.extPort
			h := b.keyOf(cgRev).hash()
			sh := st.index.shardFor(h)
			i := h & sh.mask
			for ; ; i = (i + 1) & sh.mask {
				if _, sess := sh.slots[i].load(); sess == cgNil {
					break
				}
			}
			sh.slots[i].store(h, other|cgSlotRevBit)
			sh.used++
		}},
		{"index-unreachable", func(st *cgStore, idx, _ uint32) {
			h := st.sessions.at(idx).keyOf(cgRev).hash()
			st.remove(h, idx, cgRev)
			sh := st.index.shardFor(h)
			i := h & sh.mask
			for n := 0; n < 2; i = (i + 1) & sh.mask {
				if _, sess := sh.slots[i].load(); sess == cgNil {
					n++
				}
			}
			sh.slots[(i-1)&sh.mask].store(h, idx|cgSlotRevBit)
			sh.used++
		}},
	} {
		h := NewCGStore(1<<10, wholeRange(natExt), nil)
		_, idx := h.st.create(mkReq(protoUDP, lanHost, 3000, wanHost, 80, 100))
		_, other := h.st.create(mkReq(protoUDP, lanHost+1, 4000, wanHost, 81, 100))
		ownerSound(t, h, 2)
		tc.do(h.st, idx, other)
		v := h.Verify()
		if !hasCheck(v, tc.check) {
			t.Errorf("no %s in %v", tc.check, v)
		}
		if tc.check == "wheel-freed" && (hasCheck(v, "wheel-shard") || hasCheck(v, "wheel-slot-mismatch")) {
			t.Errorf("a free record was read: %v", v)
		}
	}
}

// A store that is damaged all over makes the report full, and no more: what is not in it
// takes no memory, for the packets wait for the walk.
func TestVerifyKeepsNoMoreThanItReports(t *testing.T) {
	const n = 1 << 16
	exts := []uint32{natExt, natExt + 1}
	full := func(t *testing.T) *CGStoreHandle {
		h := NewCGStore(n, wholeRange(exts...), nil)
		for i := range uint32(n) { // a mapping each
			if se, _ := h.st.create(mkReq(protoUDP, lanHost+i%256, uint16(1024+i/256), wanHost, 80, 100)); se == nil {
				t.Fatal("setup")
			}
		}
		return h
	}
	allocated := func(h *CGStoreHandle) ([]CGViolation, uint64) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		v, _ := h.st.verify()
		runtime.ReadMemStats(&after)
		return v, after.TotalAlloc - before.TotalAlloc
	}
	unchain := func(st *cgStore) {
		for i := range st.wheels {
			for j := range st.wheels[i].slots {
				st.wheels[i].slots[j] = cgNil
			}
		}
	}
	h := full(t)
	v, sound := allocated(h)
	if len(v) != 0 {
		t.Fatal("setup:", v[0])
	}
	for _, tc := range []struct {
		check string
		hurt  func(st *cgStore)
	}{
		{"mapping-refcount", func(st *cgStore) {
			for i := range uint32(n) {
				st.mappings.at(i).sessions.Add(1)
			}
		}},
		{"index-foreign", func(st *cgStore) {
			for i := range uint32(n) {
				st.sessions.at(i).remPort++
			}
		}},
		{"index-missing", func(st *cgStore) {
			for i := range uint32(n) {
				st.remove(st.sessions.at(i).keyOf(cgRev).hash(), i, cgRev)
			}
		}},
		{"wheel-slot-mismatch", func(st *cgStore) {
			for i := range uint32(n) {
				st.sessions.at(i).wheelSlot++
			}
		}},
		{"orphan-claim", func(st *cgStore) {
			unchain(st)
			for i := range uint32(n) {
				se := st.sessions.at(i)
				se.state.Or(cgStateDying)
				st.remove(se.keyOf(cgFwd).hash(), i, cgFwd)
			}
		}},
		{"orphan-index", func(st *cgStore) {
			unchain(st)
			for i := range uint32(n) {
				se := st.sessions.at(i)
				st.remove(se.keyOf(cgFwd).hash(), i, cgFwd)
				st.remove(se.keyOf(cgRev).hash(), i, cgRev)
			}
			// The counts are as they should be if there were no session.
			st.udpN.Store(0)
			for i := range uint32(n) {
				st.mappings.at(i).sessions.Store(0)
			}
			for i := range st.subs.next {
				st.subs.at(i).sessions.Store(0)
				st.subs.at(i).ports.Store(0)
			}
		}},
	} {
		h := full(t)
		tc.hurt(h.st)
		v, all := allocated(h)
		if len(v) != cgVerifyMaxViolations+1 || v[len(v)-1].Check != "truncated" {
			t.Errorf("%s: %d findings, and the last one is not that there are more", tc.check, len(v))
			continue
		}
		for _, f := range v[:len(v)-1] {
			if f.Check != tc.check {
				t.Errorf("found %v, want only %s", f, tc.check)
				break
			}
		}
		if all > sound+1<<18 {
			t.Errorf("%s: a check allocates %d bytes, and %d if nothing is wrong", tc.check, all, sound)
		}
	}
}

// `show nat lookup` explains a socket by its mapping while the mapping goes and its record
// becomes another host's. It must not show the other host's.
func TestLookupWhileTheMappingGoes(t *testing.T) {
	deadline(t)
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for host := uint32(0); !stop.Load(); host ^= 1 {
			se, _ := st.create(mkReq(protoUDP, lanHost+host, uint16(3000+host), wanHost, 80, 100))
			st.sweepSlotN(se.keyOf(cgFwd).hash()>>24, se.wheelSlot, 100, ^uint32(0), cgClearSpec{on: true})
		}
	})
	for seen := 0; seen < 20000; {
		l := h.Lookup(protoUDP, lanHost, 3000, wanHost, 81, 0) // no session with this remote
		if !l.HasMapping {
			continue
		}
		seen++
		if l.InAddr != lanHost || l.InPort != 3000 || l.ExtAddr != natExt || l.ExtPort != 3000 {
			t.Errorf("the mapping is shown as %x:%d behind %x:%d", l.InAddr, l.InPort, l.ExtAddr, l.ExtPort)
			break
		}
	}
	stop.Store(true)
	wg.Wait()
}

// Workers open a few conversations from both sides while they, an operator and a sweeper end
// them, and while the store is checked and listed. Each session that a look finds has the
// key that was asked for, and its external port is its own mapping's.
func TestSessionsFromBothSidesWhileTheyEnd(t *testing.T) {
	deadline(t)
	h := NewCGStore(1<<10, wholeRange(natExt), nil)
	st := h.st
	var stop atomic.Bool
	var wg sync.WaitGroup
	var used [2]atomic.Int64
	check := func(se *cgSession, k cgKey, dir cgDir) {
		if se.keyOf(dir) != k {
			t.Error("found a session with another key")
			stop.Store(true)
			return
		}
		m, ok := st.mappingByExternal(protoUDP, se.extAddr, se.extPort)
		if !ok || !m.owns(se) {
			t.Errorf("the external port of %x:%d is of the mapping %+v (%v)", se.inAddr, se.inPort, m, ok)
			stop.Store(true)
		}
		used[dir].Add(1)
	}
	for w := range uint32(4) {
		wg.Go(func() {
			var ext [16]uint16 // the last external port of each inside socket
			for i := w * 7; !stop.Load(); i++ {
				sock := i % 16
				in, inPort, rem := lanHost+sock%2, uint16(3000+sock/2), wanHost+i/16%2
				if i%3 != 2 || ext[sock] == 0 {
					k := cgMakeKey(protoUDP, in, rem, inPort, 53, 0)
					se, _, sh, ok := st.find(k, cgFwd)
					if !ok {
						_, mapping, got := st.newSession(mkReq(protoUDP, in, inPort, rem, 53, 100))
						if se, _, sh, ok = st.findMade(k, cgFwd, mapping, got); !ok {
							continue
						}
					}
					check(se, k, cgFwd)
					ext[sock] = se.extPort
					slot := se.wheelSlot
					release(sh)
					if i%5 == 0 && slot != cgNil {
						st.sweepSlotN(k.hash()>>24, slot, 100, cgSweepSessionBudget, cgClearSpec{on: true})
					}
					continue
				}
				// To the port that the socket had: it can be gone, or another socket's by now.
				k := cgMakeKey(protoUDP, rem, natExt, 53, ext[sock], 0)
				se, _, sh, ok := st.find(k, cgRev)
				if !ok {
					mapping, got, tried := st.acceptInbound(protoUDP, rem, 53, natExt, ext[sock], 100)
					if !tried {
						continue
					}
					if se, _, sh, ok = st.findMade(k, cgRev, mapping, got); !ok {
						continue
					}
				}
				check(se, k, cgRev)
				release(sh)
			}
		})
	}
	wg.Go(func() {
		for inside := uint32(0); !stop.Load(); inside ^= lanHost {
			h.Clear(inside, nil)
		}
	})
	for end := time.Now().Add(time.Second); time.Now().Before(end) || used[cgFwd].Load() == 0 || used[cgRev].Load() == 0; {
		if v := h.Verify(); len(v) != 0 {
			dumpViolations(t, v)
			t.Errorf("%d faults in a sound store", len(v))
		}
		h.SnapshotFiltered(NATSessionFilter{}, func(uint32, uint32) string { return "" })
		if t.Failed() {
			break
		}
	}
	stop.Store(true)
	wg.Wait()
	if n := st.taken.Load(); n != 0 {
		t.Errorf("%d times a key was another session's", n)
	}
	t.Logf("%d looks from inside, %d from outside", used[cgFwd].Load(), used[cgRev].Load())
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}
