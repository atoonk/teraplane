package dataplane

// A soak of everything that walks or files at once, in real time: workers that run
// freely, with a batch clock that is a little old and now and then held up for longer,
// resets, the sweeper at its 8 ticks a simulated second, clears of one host and of
// everything, the consistency check on the store while it works, and stores that are
// replaced, across the end of the wheel. Each worker keeps a model of its own sessions
// and judges when one may be gone and how long one may stay.
//
// It takes as long as it is told, so it runs only when asked for:
//
//	TERAPLANE_NAT_SOAK_SEC=240 go test -race -run TestCGNATWalkersSoak ./internal/dataplane

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type soakStore struct {
	st   *cgStore
	h    *CGStoreHandle
	base uint64 // the global tick at which this store's clock is 0

	hostStarted, hostDone atomic.Uint64
	allStarted, allDone   atomic.Uint64
	clearRet              atomic.Uint64
	modelMade             atomic.Uint64
}

type soakSess struct {
	key        cgKey
	lastUse    uint32
	timeout    uint32
	slow       uint32 // nothing is promised sooner than this (old deadline, true time of a filing)
	tcp        bool
	closed     bool
	idle       bool // the worker sends no more packets
	clearHost  bool
	hostDoneAt uint64
	allDoneAt  uint64
}

func TestCGNATWalkersSoak(t *testing.T) {
	secs, err := strconv.Atoi(os.Getenv("TERAPLANE_NAT_SOAK_SEC"))
	if err != nil || secs <= 0 {
		t.Skip("a soak in real time: set TERAPLANE_NAT_SOAK_SEC to the seconds it is to run")
	}
	clearEvery := 250 * time.Millisecond
	if v, err := strconv.Atoi(os.Getenv("TERAPLANE_NAT_SOAK_CLEAR_MS")); err == nil {
		clearEvery = time.Duration(v) * time.Millisecond
	}
	startTick := uint64(8100 * cgSweepHz)
	if v, err := strconv.Atoi(os.Getenv("TERAPLANE_NAT_SOAK_START_SEC")); err == nil {
		startTick = uint64(v) * cgSweepHz
	}
	const (
		workers   = 4
		udp       = 20
		tcpT      = 700 // above cgRevisitSec
		closedT   = 10
		clearHost = 0x0a00ff01
		liveCap   = 2500
		// How long past its deadline a session may be found: the slot, and two
		// seconds for the actors' clocks, which run freely and are not read at
		// one moment with the sweep's.
		bound = cgTickSec + 2
	)
	var (
		gtick   atomic.Uint64
		cur     atomic.Pointer[soakStore]
		useMu   sync.RWMutex // read: using the current store; write: replacing it
		stop    atomic.Bool
		failMu  sync.Mutex
		fails   []string
		nfail   atomic.Int64
		found   atomic.Int64
		early   atomic.Int64
		late    atomic.Int64
		worst   atomic.Int64 // worst seconds past the deadline a session was still found
		heldUp  atomic.Int64
		swaps   int
		verifys atomic.Int64
	)
	fail := func(format string, args ...any) {
		nfail.Add(1)
		failMu.Lock()
		if len(fails) < 12 {
			fails = append(fails, fmt.Sprintf(format, args...))
		}
		failMu.Unlock()
	}
	newStore := func() *soakStore {
		exts := make([]uint32, 8)
		for i := range exts {
			exts[i] = natExt + uint32(i)
		}
		st := newCGStore(1<<16, newCGPortSpace(wholeRange(exts...), nil))
		st.SetTimeouts(NATTimeoutSet{UDP: udp, TCPEstablished: tcpT, TCPTransitory: tcpT, TCPClosed: closedT})
		// The store's clock begins shortly before the wheel's first turn ends, with the
		// cursor where the schedule has it then.
		st.sched.cursor.Store((startTick - cgSweepTrail) * cgSweepPerTick)
		return &soakStore{st: st, h: &CGStoreHandle{st: st}, base: gtick.Load() - startTick}
	}
	sec := func(g *soakStore) uint32 { return uint32((gtick.Load() - g.base) / cgSweepHz) }
	atRest := func(g *soakStore, what string) {
		st := g.st
		created, expired, _, _ := g.h.Counters()
		cleared := st.cleared.Load()
		if active := uint64(st.Active()); created != expired+cleared+active {
			fail("%s: %d created, %d expired, %d cleared, %d active: do not add up", what, created, expired, cleared, active)
		}
		if cleared != g.clearRet.Load() {
			fail("%s: clears returned %d, the store counts %d", what, g.clearRet.Load(), cleared)
		}
		if created != g.modelMade.Load() {
			fail("%s: the workers made %d, the store counts %d", what, g.modelMade.Load(), created)
		}
		if v := g.h.Verify(); len(v) != 0 {
			fail("%s: Verify: %v", what, v)
		}
		owing, linked := 0, 0
		seen := map[uint32]bool{}
		for shard := range st.wheels {
			for slot := uint32(0); slot < cgWheelSlots; slot++ {
				if st.wheels[shard].isPending(slot) {
					owing++
				}
				for idx, n := st.wheels[shard].slots[slot], 0; idx != cgNil; idx = st.sessions.at(idx).wheelNext {
					if n++; n > 1<<17 {
						fail("%s: a chain that does not end at shard %d slot %d", what, shard, slot)
						break
					}
					if seen[idx] {
						fail("%s: session %d is in two chains (or twice in one)", what, idx)
						break
					}
					seen[idx] = true
					if se := st.sessions.at(idx); se.wheelSlot != slot {
						fail("%s: session %d is in slot %d and says %d", what, idx, slot, se.wheelSlot)
					}
					linked++
				}
			}
		}
		if n := st.pendingN.Load(); n != int64(owing) {
			fail("%s: %d counted as owing, %d marked", what, n, owing)
		}
		if linked != st.Active() {
			fail("%s: %d sessions in the wheels, %d active", what, linked, st.Active())
		}
	}

	gtick.Store(1 << 20)
	cur.Store(newStore())
	var wg sync.WaitGroup

	// The sweeper owns the clock.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			useMu.RLock()
			g := cur.Load()
			tk := gtick.Add(1) - g.base
			g.st.sweepSessions(tk, cgSweepHz)
			useMu.RUnlock()
			time.Sleep(300 * time.Microsecond)
		}
	}()

	for id := 0; id < workers; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(id) + 77))
			var live []*soakSess
			var mine *soakStore
			made := 0
			for !stop.Load() {
				useMu.RLock()
				g := cur.Load()
				if g != mine {
					mine, live, made = g, live[:0], 0
				}
				st := g.st
				now := sec(g) // the batch's reading
				if rng.Intn(3000) == 0 {
					heldUp.Add(1)
					time.Sleep(time.Duration(5+rng.Intn(40)) * time.Millisecond) // held up with the lock of nothing
				}
				for op := 0; op < 24; op++ {
					r := rng.Intn(100)
					if (r < 35 && len(live) < liveCap) || len(live) == 0 {
						s := &soakSess{lastUse: now, timeout: udp, hostDoneAt: g.hostDone.Load(), allDoneAt: g.allDone.Load()}
						proto, host, rem := uint8(protoUDP), uint32(0x0a000100+id), uint16(53)
						if r < 12 {
							proto, s.tcp, s.timeout = protoTCP, true, tcpT
						}
						if r >= 28 {
							host, rem, s.clearHost = clearHost, uint16(1000+id), true
						}
						port := uint16(1024 + made%60000)
						rem += uint16(made / 60000)
						made++
						s.key = cgMakeKey(proto, host, wanHost, port, rem, 0)
						if _, ok := st.lookup(s.key, cgFwd); ok {
							continue // the key of a session that is still there
						}
						if se, _ := st.create(mkReq(proto, host, port, wanHost, rem, now)); se == nil {
							fail("worker %d: could not create at %d (%d active)", id, now, st.Active())
							continue
						}
						g.modelMade.Add(1)
						s.slow = sec(g)
						live = append(live, s)
						continue
					}
					at := rng.Intn(len(live))
					s := live[at]
					before := sec(g)
					se, idx, sh, ok := st.find(s.key, cgFwd)
					if !ok {
						release(sh)
						after := sec(g)
						clearable := g.allStarted.Load() > s.allDoneAt || (s.clearHost && g.hostStarted.Load() > s.hostDoneAt)
						if !clearable && after < s.lastUse+s.timeout {
							early.Add(1)
							fail("worker %d: EARLY: last use %d timeout %d gone at %d (tcp %v closed %v)", id, s.lastUse, s.timeout, after, s.tcp, s.closed)
						}
						live[at] = live[len(live)-1]
						live = live[:len(live)-1]
						continue
					}
					found.Add(1)
					d := max32(s.lastUse+s.timeout, s.slow)
					if before > d {
						for over := int64(before - d); ; {
							w := worst.Load()
							if over <= w || worst.CompareAndSwap(w, over) {
								break
							}
						}
					}
					if before > d+bound {
						late.Add(1)
						fail("worker %d: LATE: last use %d timeout %d (nothing sooner than %d) still there at %d (tcp %v closed %v)",
							id, s.lastUse, s.timeout, s.slow, before, s.tcp, s.closed)
					}
					if r < 70 && rng.Intn(40) == 0 {
						s.idle = true
					}
					switch {
					case s.idle:
						release(sh)
					case r < 70:
						se.touch(now, 100)
						s.lastUse = now
						release(sh)
					case r < 85 && s.tcp && !s.closed:
						oldDeadline := s.lastUse + s.timeout
						se.touch(now, 40)
						for {
							old := se.state.Load()
							if se.state.CompareAndSwap(old, old&^cgStateTCPMask|cgTCPClosed|cgStateRST) {
								break
							}
						}
						release(sh)
						st.expedite(idx, now, s.key)
						s.lastUse, s.timeout, s.closed = now, closedT, true
						s.slow = max32(oldDeadline, sec(g))
					default:
						release(sh)
					}
				}
				useMu.RUnlock()
			}
		}(id)
	}

	// Clears.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; !stop.Load(); i++ {
			time.Sleep(clearEvery)
			useMu.RLock()
			g := cur.Load()
			if i%12 == 0 {
				g.allStarted.Add(1)
				g.clearRet.Add(uint64(g.st.Clear(0, sec(g))))
				g.allDone.Add(1)
			} else {
				g.hostStarted.Add(1)
				g.clearRet.Add(uint64(g.st.Clear(clearHost, sec(g))))
				g.hostDone.Add(1)
			}
			useMu.RUnlock()
		}
	}()
	// A second clearer, so that two clears meet.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			time.Sleep(clearEvery * 61 / 25)
			useMu.RLock()
			g := cur.Load()
			g.hostStarted.Add(1)
			g.clearRet.Add(uint64(g.st.Clear(clearHost, sec(g))))
			g.hostDone.Add(1)
			useMu.RUnlock()
		}
	}()
	// The consistency check and the stats while everything runs.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			time.Sleep(25 * time.Millisecond)
			useMu.RLock()
			g := cur.Load()
			if v := g.h.Verify(); len(v) != 0 {
				fail("Verify while running: %v", v)
			}
			g.st.sweepStats(gtick.Load() - g.base)
			verifys.Add(1)
			useMu.RUnlock()
		}
	}()

	// Store replacements, from here.
	end := time.Now().Add(time.Duration(secs) * time.Second)
	for time.Now().Before(end) {
		time.Sleep(time.Duration(secs) * time.Second / 6)
		useMu.Lock()
		old := cur.Load()
		atRest(old, fmt.Sprintf("store %d at its replacement", swaps))
		cr, ex, _, _ := old.h.Counters()
		t.Logf("store %d replaced at its second %d: %d created, %d expired, %d cleared, %d active, %d moved forward",
			swaps, sec(old), cr, ex, old.st.cleared.Load(), old.st.Active(), old.st.expedited.Load())
		if time.Now().Before(end) {
			cur.Store(newStore())
			swaps++
		}
		useMu.Unlock()
	}
	stop.Store(true)
	wg.Wait()

	// The workers have stopped: everything ends.
	g := cur.Load()
	for tk, last := gtick.Load()-g.base, gtick.Load()-g.base+uint64(tcpT+bound)*cgSweepHz; tk <= last; tk++ {
		g.st.sweepSessions(tk, cgSweepHz)
		gtick.Add(1)
	}
	if n := g.st.Active(); n != 0 {
		t.Errorf("%d sessions left %d s after the workers stopped", n, tcpT+bound)
	}
	atRest(g, "the last store, drained")
	cr, ex, _, _ := g.h.Counters()
	t.Logf("last store: %d created, %d expired, %d cleared, %d moved forward; examined %d",
		cr, ex, g.st.cleared.Load(), g.st.expedited.Load(), g.st.examined.Load())
	t.Logf("%d finds, %d held-up batches, %d live verifies, %d replacements, %d global ticks (%d simulated s); worst %d s past the deadline; early %d late %d",
		found.Load(), heldUp.Load(), verifys.Load(), swaps, gtick.Load(), gtick.Load()/cgSweepHz, worst.Load(), early.Load(), late.Load())
	for _, f := range fails {
		t.Error(f)
	}
	if n := nfail.Load(); n > int64(len(fails)) {
		t.Errorf("and %d more failures", n-int64(len(fails)))
	}
	if found.Load() < 10000 || ex < 100 {
		t.Errorf("the stress did too little")
	}
}
