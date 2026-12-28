package dataplane

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

func TestCGSlotWord(t *testing.T) {
	if n := unsafe.Sizeof(cgSlot{}); n != 8 {
		t.Fatalf("a slot has %d bytes", n)
	}
	// Atomic functions need an address that 8 divides. A 32-bit CPU gives that to the
	// first slot of a shard, not to every uint64.
	ix := newCGIndex(0)
	for i := range ix.shards {
		if at := uintptr(unsafe.Pointer(&ix.shards[i].slots[0])); at%8 != 0 {
			t.Fatalf("the slots of shard %d begin at %#x", i, at)
		}
	}
	var s cgSlot
	for _, hash := range []uint32{0, 1, 0x7fffffff, 0x80000000, cgNil} {
		for _, sess := range []uint32{0, 1, cgSlotRevBit, cgSlotRevBit | 1, cgSlotIdxMask, cgNil - 1, cgNil} {
			s.store(hash, sess)
			if h, x := s.load(); h != hash || x != sess {
				t.Errorf("stored %x %x, loaded %x %x", hash, sess, h, x)
			}
		}
	}
}

func TestCGIndexIsMadeEmpty(t *testing.T) {
	for _, capacity := range []uint32{0, 1, 5000, 1 << 17} {
		ix := newCGIndex(capacity)
		for i := range ix.shards {
			for j := range ix.shards[i].slots {
				if hash, sess := ix.shards[i].slots[j].load(); hash != 0 || sess != cgNil {
					t.Fatalf("capacity %d: slot %d of shard %d holds %x %x", capacity, j, i, hash, sess)
				}
			}
		}
	}
}

// The race detector's records for a new store of the default size stay small, so that
// the tests that make one can run under it. In a process of its own, to count nothing
// else.
func TestCGStoreMemoryUnderRace(t *testing.T) {
	if !raceEnabled {
		t.Skip("only the race detector keeps such records")
	}
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("measured only on Linux:", err)
	}
	if os.Getenv("CGSTORE_MEMORY_CHILD") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCGStoreMemoryUnderRace$", "-test.v")
		cmd.Env = append(os.Environ(), "CGSTORE_MEMORY_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if !strings.Contains(string(out), "at most ") {
			t.Fatalf("the child has not measured:\n%s", out)
		}
		return
	}
	h := NewCGStore(0, wholeRange(natExt), nil)
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	_, line, _ := strings.Cut(string(status), "VmHWM:")
	var kB int
	if _, err := fmt.Sscan(line, &kB); err != nil {
		t.Fatal(err)
	}
	t.Logf("at most %d MB", kB>>10) // about 280
	if kB>>10 > 500 {
		t.Errorf("the process took %d MB, want no more than 500", kB>>10)
	}
	runtime.KeepAlive(h)
}

// Entries put in one shard and taken out in random order, on a full table whose
// chains run over its end: every key that is there is found, no other one is.
func TestCGSlotShiftOverTheEnd(t *testing.T) {
	st := newTestStore(t, 1<<12)
	sh := st.index.shardFor(0)
	rng := rand.New(rand.NewSource(1))
	type entry struct {
		k   cgKey
		idx uint32
		dir cgDir
	}
	var all []entry
	for p := uint32(1); len(all) < int(sh.mask)-2; p++ { // hashes of shard 0 that want the last 8 slots or the first 4
		k := cgMakeKey(protoUDP, 0x0a000001+p>>16, wanHost, uint16(p), 80, 0)
		if h := k.hash(); h>>24 != 0 || (h+8)&sh.mask >= 12 {
			continue
		}
		idx := st.sessions.alloc()
		if idx == cgNil {
			t.Fatal("no record")
		}
		se := st.sessions.at(idx)
		se.state.Store(cgPackState(protoUDP, 0, true))
		dir := cgDir(len(all) % 2)
		if dir == cgRev {
			se.remAddr, se.extAddr, se.remPort, se.extPort = k.a1, k.a2, uint16(k.ports>>16), uint16(k.ports)
		} else {
			se.inAddr, se.remAddr, se.inPort, se.remPort = k.a1, k.a2, uint16(k.ports>>16), uint16(k.ports)
		}
		all = append(all, entry{k, idx, dir})
	}
	in := map[int]bool{}
	wrapped := 0
	for step := range 6000 {
		i := rng.Intn(len(all))
		e := all[i]
		if !in[i] && (len(in) < 16 || step%2000 < 1000) {
			st.insert(e.k, e.idx, e.dir)
			in[i] = true
		} else if in[i] {
			if !st.remove(e.k.hash(), e.idx, e.dir) {
				t.Fatal("not removed")
			}
			delete(in, i)
		}
		if _, s := sh.slots[sh.mask].load(); s != cgNil {
			if _, s = sh.slots[0].load(); s != cgNil {
				wrapped++
			}
		}
		if sh.used != len(in) {
			t.Fatalf("step %d: %d used, %d in", step, sh.used, len(in))
		}
		for j, e := range all {
			idx, ok := st.lookup(e.k, e.dir)
			_, other := st.lookup(e.k, cgRev-e.dir)
			if ok != in[j] || ok && idx != e.idx || other {
				t.Fatalf("step %d, entry %d: found %v (%d), want %v (%d); the other way round %v", step, j, ok, idx, in[j], e.idx, other)
			}
		}
	}
	if wrapped < 1000 {
		t.Fatal("hardly a chain over the end", wrapped)
	}
}

// A slot of a store at work, read without the lock, has a hash of its shard and the
// index of a record. Under -race this looks for changes that are not atomic. How often an
// entry moves up here is chance: see the next test.
func TestCGSlotReadWithoutTheLock(t *testing.T) {
	st := newTestStore(t, 1<<10)
	var stop atomic.Bool
	var wg sync.WaitGroup
	seen := make([]int, 2)
	for w := range seen {
		wg.Go(func() {
			for !stop.Load() {
				for i := range st.index.shards {
					sh := &st.index.shards[i]
					for j := range sh.slots {
						h, sess := sh.slots[j].load()
						if sess == cgNil {
							continue
						}
						seen[w]++
						if h>>24 != uint32(i) || sess&cgSlotIdxMask >= 1<<10 {
							t.Errorf("shard %d has hash %x, session %x", i, h, sess)
							return
						}
					}
				}
			}
		})
	}
	for i := range uint32(30000) {
		st.create(mkReq(protoUDP, 0x0a000001+i%50, uint16(3000+i%700), wanHost, uint16(i), 100+i/20))
		if i%200 == 0 {
			sweepAll(st, 100+i/20)
		}
		if i%8000 == 7999 {
			st.Clear(0, 100+i/20)
		}
	}
	stop.Store(true)
	wg.Wait()
	if gone := int(st.created.Load()) - st.Active(); seen[0]+seen[1] == 0 || gone < 5000 {
		t.Fatalf("saw %v entries, %d sessions went", seen, gone)
	}
}

// Eight entries that want the same slot are put in and taken out while somebody looks,
// and are seen to move up. Under -race a move that is not atomic is reported.
func TestCGSlotMovedWithoutTheLock(t *testing.T) {
	st := newTestStore(t, 1<<10)
	sh := st.index.shardFor(0)
	var keys []cgKey
	var recs []uint32
	for p := uint32(1); len(keys) < 8; p++ {
		k := cgMakeKey(protoUDP, 0x0a000001+p>>16, wanHost, uint16(p), 80, 0)
		if h := k.hash(); h>>24 != 0 || h&sh.mask != 5 {
			continue
		}
		idx := st.sessions.alloc()
		se := st.sessions.at(idx)
		se.inAddr, se.remAddr, se.inPort, se.remPort = k.a1, k.a2, uint16(k.ports>>16), uint16(k.ports)
		se.state.Store(cgPackState(protoUDP, 0, true))
		keys, recs = append(keys, k), append(recs, idx)
	}
	var stop atomic.Bool
	var writer sync.WaitGroup
	writer.Go(func() {
		for !stop.Load() {
			for i, k := range keys {
				st.insert(k, recs[i], cgFwd)
			}
			for i, k := range keys {
				st.remove(k.hash(), recs[i], cgFwd)
			}
		}
	})
	place := map[uint32]int{}
	moves := 0
	for start := time.Now(); cgSlotLookOn(start, moves, 5000); {
		for j := 5; j < 13; j++ {
			_, sess := sh.slots[j].load()
			if sess == cgNil {
				continue
			}
			if old, ok := place[sess]; ok && j < old {
				moves++
			}
			place[sess] = j
		}
	}
	stop.Store(true)
	writer.Wait()
	t.Log(moves, "moves seen")
	if moves < cgSlotEnough {
		t.Errorf("saw %d entries move up, want %d", moves, cgSlotEnough)
	}
}

// cgSlotLookOn says whether to look for more changes: for a second, or until most are
// seen, and with fewer than cgSlotEnough for up to 20 seconds. With one CPU they are rare.
func cgSlotLookOn(start time.Time, seen, most int) bool {
	d := time.Second
	if seen < cgSlotEnough {
		d = 20 * time.Second
	}
	return seen < most && time.Since(start) < d
}

const cgSlotEnough = 5

// A slot is never seen half changed: two entries take turns in it that have nothing in
// common, and whoever looks sees one or the other.
func TestCGSlotIsNeverHalfChanged(t *testing.T) {
	entries := [2][2]uint32{{0x11111111, 0x22222222}, {0xeeeeeeee, 0x5ddddddd}} // hash and session
	slot := &newCGIndex(0).shards[3].slots[5]
	slot.store(entries[0][0], entries[0][1])
	var readers, writer sync.WaitGroup
	var stop atomic.Bool
	writer.Go(func() {
		for i := 0; !stop.Load(); i++ {
			slot.store(entries[i&1][0], entries[i&1][1])
		}
	})
	for range 2 {
		readers.Go(func() {
			last, changes := 0, 0
			for start := time.Now(); cgSlotLookOn(start, changes, 20000); {
				hash, sess := slot.load()
				now := slices.Index(entries[:], [2]uint32{hash, sess})
				if now < 0 {
					t.Errorf("seen %x %x", hash, sess)
					return
				}
				if now != last {
					last = now
					changes++
				}
			}
			if changes < cgSlotEnough {
				t.Errorf("saw the slot change %d times, want %d", changes, cgSlotEnough)
			}
		})
	}
	readers.Wait()
	stop.Store(true)
	writer.Wait()
}
