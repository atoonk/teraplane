package dataplane

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// An entry of an index belongs to one record. These tests are about records that want
// the same entry.

// ownerSound fails the test if the store disagrees with itself, does not hold n
// sessions, or has a mapping without its two entries.
func ownerSound(t *testing.T, h *CGStoreHandle, n int) {
	t.Helper()
	if v := h.Verify(); len(v) != 0 {
		dumpViolations(t, v)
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
		if at, ok := st.mapLookup(st.mapFwd, m.fwdKey(), false); !ok || at != i {
			t.Errorf("mapping %d has no forward entry", i)
		}
		if at, ok := st.mapLookup(st.mapRev, m.revKey(), true); !ok || at != i {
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

// Two hosts want the one external address for GRE at the same moment.
func TestPortlessTwoHostsAtOnce(t *testing.T) {
	h := NewCGStore(64, wholeRange(natExt), nil)
	st := h.st
	// Nobody gets a mapping record while this is held. That is where the two meet, after
	// each has chosen its address and before either has published it.
	st.mappings.freeMu.Lock()
	got := make(chan *cgSession)
	for i := range uint32(2) {
		go func() {
			se, _ := st.create(mkReq(protoGRE, lanHost+i, 0, wanHost+i, 0, 100))
			got <- se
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
	ownerSound(t, h, 1)
	h.Clear(0, nil)
	ownerSound(t, h, 0)
}

// waitForStacks waits until n goroutines are in the function f.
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
		_, ok := st.mapLookup(st.mapFwd, mapFwdKey(protoUDP, lanHost, 3000, 0), false)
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
