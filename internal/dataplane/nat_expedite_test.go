package dataplane

import (
	"runtime"
	"testing"
	"time"
)

// closeSession is what a reset does to a session.
func closeSession(se *cgSession) {
	se.state.Store(se.state.Load()&^cgStateTCPMask | cgTCPClosed | cgStateRST)
}

func closeAndExpedite(st *cgStore, idx, nowSec uint32) {
	se := st.sessions.at(idx)
	closeSession(se)
	st.expedite(idx, nowSec, se.keyOf(cgFwd))
}

// sameShardPort is a port that gives host a conversation in the shard of k.
func sameShardPort(k cgKey, host uint32) uint16 {
	for p := uint16(7000); ; p++ {
		if cgMakeKey(protoTCP, host, wanHost, p, 80, 0).hash()>>24 == k.hash()>>24 {
			return p
		}
	}
}

func expediteStore() (*CGStoreHandle, func(host uint32, port uint16) uint32) {
	h := NewCGStore(1<<12, wholeRange(natExt), nil)
	h.st.epoch = time.Now().UnixNano() - 100*1e9
	return h, func(host uint32, port uint16) uint32 {
		_, idx := h.st.create(cgCreateReq{Proto: protoTCP, InAddr: host, InPort: port, RemAddr: wanHost, RemPort: 80,
			ExtAddr: natExt, NowSec: h.st.nowSec(time.Now().UnixNano())})
		return idx
	}
}

// Between the packet that closes a session and expedite, the session goes and
// its record is used again. The new session is left where it is, also when it
// is of the same inside socket at the same external port.
func TestExpediteLeavesTheNextOwnerAlone(t *testing.T) {
	for _, next := range []struct {
		name string
		host uint32
		port uint16
		rem  uint16

		closed bool // the new session is closed too
	}{{"another host", 0x0a000009, 7000, 80, false}, {"the same socket, another remote port", 0x0a000001, 3000, 81, false},
		{"the same conversation, opened again", 0x0a000001, 3000, 80, false},
		{"a closed one of the same shard", 0x0a000009, 0, 80, true}} {
		h, mk := expediteStore()
		st := h.st
		for i := range uint32(50) {
			mk(0x0a000100+i, 5)
		}
		old := mk(0x0a000001, 3000)
		key := st.sessions.at(old).keyOf(cgFwd)
		if next.port == 0 {
			next.port = sameShardPort(key, next.host)
		}
		slot := cgNil
		testHookExpediteWindow = func() {
			if h.Clear(0x0a000001, nil) != 1 {
				t.Error("the session was not cleared")
			}
			_, idx := st.create(cgCreateReq{Proto: protoTCP, InAddr: next.host, InPort: next.port, RemAddr: wanHost, RemPort: next.rem,
				ExtAddr: natExt, NowSec: st.nowSec(time.Now().UnixNano()) + 50})
			if idx != old {
				t.Errorf("the record was not used again: %d, not %d", idx, old)
			}
			slot = st.sessions.at(idx).wheelSlot
			if next.closed {
				closeSession(st.sessions.at(idx))
			}
		}
		later := st.nowSec(time.Now().UnixNano()) + 100 // than the new session
		st.expedite(old, later, key)
		testHookExpediteWindow = nil
		if n := st.expedited.Load(); n != 0 || st.sessions.at(old).wheelSlot != slot {
			t.Fatalf("%s: the new session was moved (%d times) to slot %d of the wheel, from %d", next.name, n, st.sessions.at(old).wheelSlot, slot)
		}
		if v := h.verifyAtRest(); len(v) != 0 {
			t.Fatal(next.name, v)
		}
		// a closed session that is still there is moved
		closeAndExpedite(st, old, later)
		if st.expedited.Load() != 1 || st.sessions.at(old).wheelSlot == slot {
			t.Fatalf("%s: a session that is there was not moved", next.name)
		}
		if v := h.verifyAtRest(); len(v) != 0 {
			t.Fatal(next.name, v)
		}
	}
}

// The conversation is opened again, and gets another record, while the old one
// goes to somebody else: the index has the key, but not for that record.
func TestExpediteSameConversationInAnotherRecord(t *testing.T) {
	h, mk := expediteStore()
	st := h.st
	old := mk(0x0a000001, 3000)
	key := st.sessions.at(old).keyOf(cgFwd)
	slot, again := cgNil, cgNil
	testHookExpediteWindow = func() {
		h.Clear(0x0a000001, nil)
		if idx := mk(0x0a000009, sameShardPort(key, 0x0a000009)); idx != old {
			t.Errorf("the record was not used again: %d, not %d", idx, old)
		}
		closeSession(st.sessions.at(old))
		again = mk(0x0a000001, 3000)
		slot = st.sessions.at(old).wheelSlot
	}
	defer func() { testHookExpediteWindow = nil }()
	st.expedite(old, st.nowSec(time.Now().UnixNano())+50, key)
	if again == old || st.sessions.at(again).keyOf(cgFwd) != key {
		t.Fatal("setup")
	}
	if n := st.expedited.Load(); n != 0 || st.sessions.at(old).wheelSlot != slot {
		t.Fatalf("the new session was moved (%d times) to slot %d of the wheel, from %d", n, st.sessions.at(old).wheelSlot, slot)
	}
}

// The record goes to a session whose reverse key is the old one's forward key:
// its inside host sends, from the external address that the old session sent to,
// to the old session's inside socket. The index names the record for the key,
// but the session is filed under another shard than the one of that key.
func TestExpediteReverseKeyOfTheNextOwner(t *testing.T) {
	const inside, port = uint32(0x0a000001), uint16(3000)
	tried := 0
	for host := uint32(0x0a000009); host < 0x0a000009+8; host++ {
		h, _ := expediteStore()
		st := h.st
		now := st.nowSec(time.Now().UnixNano())
		_, old := st.create(cgCreateReq{Proto: protoTCP, InAddr: inside, InPort: port, RemAddr: natExt, RemPort: 7000, ExtAddr: natExt, NowSec: now})
		key := st.sessions.at(old).keyOf(cgFwd)
		wrong := key.hash() >> 24 & (cgIndexShards - 1)
		slot, same := cgNil, false
		testHookExpediteWindow = func() {
			h.Clear(inside, nil)
			_, idx := st.create(cgCreateReq{Proto: protoTCP, InAddr: host, InPort: 7000, RemAddr: inside, RemPort: port, ExtAddr: natExt, NowSec: now})
			se := st.sessions.at(old)
			if idx != old || se.keyOf(cgRev) != key {
				t.Errorf("setup: record %d, not %d, or reverse key %+v, not %+v", idx, old, se.keyOf(cgRev), key)
			}
			closeSession(se)
			slot = se.wheelSlot
			if same = st.index.shardFor(se.keyOf(cgFwd).hash()) == st.index.shardFor(key.hash()); !same {
				// The session is never in the wheel of the old key's shard, so
				// looking for it there finds nothing and leaves no trace. Put
				// there on purpose, it does: it is moved.
				st.wheels[wrong].slots[slot] = old
			}
		}
		st.expedite(old, now, key)
		testHookExpediteWindow = nil
		if same {
			continue
		}
		tried++
		if n := st.expedited.Load(); n != 0 || st.sessions.at(old).wheelSlot != slot {
			t.Fatalf("moved under the lock of another shard (%d times), to slot %d of the wheel, from %d", n, st.sessions.at(old).wheelSlot, slot)
		}
		st.wheels[wrong].slots[slot] = cgNil
		if v := h.verifyAtRest(); len(v) != 0 {
			t.Error(v)
		}
	}
	if tried == 0 {
		t.Fatal("setup: no session of another shard")
	}
}

// Another packet used the session after the one that closed it, and before
// expedite had the lock. The session goes into the slot after that later time,
// which can be another one: a step of the wheel is eight seconds. The slot after
// the earlier time can be behind the clock.
func TestExpediteLateRequest(t *testing.T) {
	const tick = 20 * cgTickSec // a time at which a step begins
	for _, tc := range []struct {
		name       string
		asked      uint32 // the time that expedite is given
		used, step uint32 // when the session was last used, and the step it goes into
	}{
		{"not used again", tick + 3, tick + 3, 21},
		{"used in the same step", tick + 3, tick + 5, 21},
		{"used in the next step", tick + 7, tick + 8, 22},
		{"used many steps later", tick + 7, tick + 5*cgTickSec, 26},
		{"last used before", tick + 8, tick + 7, 22},
	} {
		h, mk := expediteStore()
		st := h.st
		idx := mk(0x0a000001, 3000)
		se := st.sessions.at(idx)
		if se.wheelSlot == tc.step {
			t.Fatalf("setup: it is in slot %d already", tc.step)
		}
		se.lastSeen.Store(tc.used)
		closeAndExpedite(st, idx, tc.asked)
		if n := st.expedited.Load(); n != 1 || se.wheelSlot != tc.step {
			t.Errorf("%s: moved %d times, to slot %d of the wheel, want once, to %d", tc.name, n, se.wheelSlot, tc.step)
		}
		if v := h.verifyAtRest(); len(v) != 0 {
			t.Error(tc.name, v)
		}
	}
}

// A reset is acted on whichever side sends it, and so is the second FIN.
func TestExpediteFromEitherSide(t *testing.T) {
	for _, tc := range []struct {
		name  string
		sides []uint16 // where the closing packets come from
		flags uint8
	}{{"reset from inside", []uint16{0}, 4}, {"reset from outside", []uint16{1}, 4},
		{"last FIN from inside", []uint16{1, 0}, 0x11}, {"last FIN from outside", []uint16{0, 1}, 0x11}} {
		dp := natRig(t, NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
			Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}}})
		out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 3000, 80))
		_, _, ext, _ := tuple(out)
		for i, side := range tc.sides {
			if n := dp.nat.cg.expedited.Load(); n != 0 {
				t.Fatalf("%s: expedited %d before the last packet", tc.name, n)
			}
			p := mkTCP(lanHost, wanHost, 3000, 80)
			if side == 1 {
				p = mkTCP(wanHost, natExt, 80, ext)
			}
			if out, _ := natInject(t, dp, side, withTCPFlags(p, tc.flags)); out == nil {
				t.Fatalf("%s: packet %d dropped", tc.name, i)
			}
		}
		if n := dp.nat.cg.expedited.Load(); n != 1 {
			t.Fatalf("%s: expedited %d", tc.name, n)
		}
	}
}

// Another goroutine clears the session, and its record is zeroed, while expedite
// is between its caller's lock and its own. Only the locks of the store order the
// two, so with -race this fails if expedite, or its caller after giving the lock
// back, reads a record that is not known to be the session's. The goroutine is
// there before the packet, and waits for a flag that the race detector does not
// see: to start it in the window would put the caller's reads before it.
func TestExpediteReadsNoFreedRecord(t *testing.T) {
	dp := natRig(t, NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}}})
	h := &CGStoreHandle{st: dp.nat.cg}
	defer func() { testHookExpediteWindow = nil }()
	for i := range 40 { // the detector does not see every race the first time
		fromRemote := i%2 == 0
		out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 3000, 80))
		_, _, ext, _ := tuple(out)
		se, cleared := h.st.sessions.at(liveIndices(h.st)[0]), make(chan int, 1)
		inWindow := new(uint32)
		go func() {
			for unseenRead(inWindow) == 0 {
				runtime.Gosched()
			}
			cleared <- h.Clear(lanHost, nil)
		}()
		testHookExpediteWindow = func() {
			unseenWrite(inWindow, 1)
			for until := time.Now().Add(10 * time.Second); unseenRead(&se.inAddr) != 0; {
				if time.Now().After(until) {
					t.Error("setup: the session was not cleared")
					return
				}
				runtime.Gosched()
			}
		}
		if fromRemote {
			natInject(t, dp, 1, withTCPFlags(mkTCP(wanHost, natExt, 80, ext), 0x04))
		} else {
			natInject(t, dp, 0, withTCPFlags(mkTCP(lanHost, wanHost, 3000, 80), 0x04))
		}
		if n := <-cleared; n != 1 {
			t.Fatalf("setup: cleared %d sessions", n)
		}
		if v := h.verifyAtRest(); len(v) != 0 || h.Active() != 0 {
			t.Fatal(v, h.Active())
		}
	}
}

// unseenRead and unseenWrite are for a word that two goroutines share. They
// neither order the two nor are reported by the race detector.
//
//go:norace
//go:noinline
func unseenRead(p *uint32) uint32 { return *p }

//go:norace
//go:noinline
func unseenWrite(p *uint32, v uint32) { *p = v }

func withTCPFlags(p []byte, flags uint8) []byte {
	ip := p[EthHeaderLen:]
	ip[IPv4HeaderLen+13] = flags
	ip[IPv4HeaderLen+16], ip[IPv4HeaderLen+17] = 0, 0
	setTCPChecksum(ip, ip[IPv4HeaderLen:])
	return p
}
