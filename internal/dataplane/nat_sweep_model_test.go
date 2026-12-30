package dataplane

// The sweep against a model, with several workers, an operator's clears and TCP closes at
// the same time. It is meant for the race detector, and it is short enough to run with it.
//
// The clock is simulated and moves in the sweep's ticks. In each tick the sweep, the
// workers and now and then a clear run at once, and the tick ends when all are done. So
// every actor reads the same time, and what the model allows is exact:
//
//   - a session is never gone before its last use plus its timeout, unless it is of the
//     host that the clears take
//   - a session is not found later than one slot after that. A TCP session that was
//     closed may take until the deadline it had before, if that is later: nothing is
//     promised sooner after a state change.
//
// Each worker has its own sessions, so the last use that the model knows is the last
// one the store was given.

import (
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
)

type modelSess struct {
	key      cgKey
	lastUse  uint32
	timeout  uint32
	slow     uint32 // a closed session: the deadline it had before it was closed
	tcp      bool
	closed   bool
	clearing bool // of the host that the clears take
}

func (s *modelSess) deadline() uint32 { return s.lastUse + s.timeout }

// latest is the last second in which the session may still be found.
func (s *modelSess) latest() uint32 {
	d := s.deadline()
	if s.slow > d {
		d = s.slow
	}
	// One slot, and a second for the sweep of that second to have run: the actors
	// of a tick read the clock before the tick's sweep is over.
	return d + cgTickSec + 1
}

func TestSweepModelWithWorkersClearsAndCloses(t *testing.T) {
	const (
		workers   = 4
		seconds   = 240
		opsATick  = 6
		start     = 1000
		udp       = 20
		tcp       = 40
		closed    = 10
		clearHost = 0x0a00ff01
	)
	st := newCGStore(1<<16, newCGPortSpace(wholeRange(natExt, natExt+1), nil))
	st.SetTimeouts(NATTimeoutSet{UDP: udp, TCPEstablished: tcp, TCPTransitory: tcp, TCPClosed: closed})
	h := &CGStoreHandle{st: st}
	for sec := uint32(1); sec <= start; sec++ {
		h.SweepSessionsAt(sec)
	}

	var worstHold atomic.Int64
	testHookSweepHold = func(_, _ uint32, examined int, clear bool) {
		for !clear {
			was := worstHold.Load()
			if int64(examined) <= was || worstHold.CompareAndSwap(was, int64(examined)) {
				return
			}
		}
	}
	t.Cleanup(func() { testHookSweepHold = nil })

	var (
		failMu   sync.Mutex
		failures []string
		found    atomic.Int64
		closes   atomic.Int64
		cleared  atomic.Int64
	)
	fail := func(format string, args ...any) {
		failMu.Lock()
		if len(failures) < 5 {
			failures = append(failures, fmt.Sprintf(format, args...))
		}
		failMu.Unlock()
	}

	type worker struct {
		rng  *rand.Rand
		live []*modelSess
		made int
	}
	ws := make([]*worker, workers)
	for i := range ws {
		ws[i] = &worker{rng: rand.New(rand.NewSource(int64(i) + 1))}
	}

	// gone takes a session out of a worker's model.
	gone := func(w *worker, at int) {
		w.live[at] = w.live[len(w.live)-1]
		w.live = w.live[:len(w.live)-1]
	}
	// round is one worker's part of a tick.
	round := func(id int, w *worker, sec uint32) {
		for op := 0; op < opsATick; op++ {
			switch r := w.rng.Intn(100); {
			case r < 50 || len(w.live) == 0: // a new session
				s := &modelSess{lastUse: sec, timeout: udp}
				proto, host, rem := uint8(protoUDP), uint32(0x0a000100+id), uint16(53)
				if r < 12 {
					proto, s.tcp, s.timeout = protoTCP, true, tcp
				}
				if r >= 40 {
					host, rem, s.clearing = clearHost, uint16(1000+id), true
				}
				port := uint16(1024 + w.made)
				w.made++
				s.key = cgMakeKey(proto, host, wanHost, port, rem, 0)
				if se, _ := st.create(mkReq(proto, host, port, wanHost, rem, sec)); se == nil {
					fail("worker %d: session %d could not be created at second %d", id, w.made, sec)
					continue
				}
				w.live = append(w.live, s)
			default: // a packet of a session, a look at one, or a reset
				at := w.rng.Intn(len(w.live))
				s := w.live[at]
				se, idx, sh, ok := st.find(s.key, cgFwd)
				if !ok {
					release(sh)
					if !s.clearing && sec < s.deadline() {
						fail("worker %d: a session last used at %d with a timeout of %d s was gone at second %d (closed: %v)",
							id, s.lastUse, s.timeout, sec, s.closed)
					}
					gone(w, at)
					continue
				}
				found.Add(1)
				if sec > s.latest() {
					fail("worker %d: a session last used at %d with a timeout of %d s was still there at second %d (closed: %v, deadline before: %d)",
						id, s.lastUse, s.timeout, sec, s.closed, s.slow)
				}
				switch {
				case r < 80:
					se.touch(sec, 100)
					s.lastUse = sec
					release(sh)
				case r < 90 && s.tcp && !s.closed:
					// A reset, as the packet path does it: the state under the shard's
					// lock, then the session is moved forward without it.
					s.slow = s.deadline()
					se.touch(sec, 40)
					for {
						old := se.state.Load()
						if se.state.CompareAndSwap(old, old&^cgStateTCPMask|cgTCPClosed|cgStateRST) {
							break
						}
					}
					release(sh)
					st.expedite(idx, sec, s.key)
					s.lastUse, s.timeout, s.closed = sec, closed, true
					closes.Add(1)
				default:
					release(sh)
				}
			}
		}
	}

	tick := uint64(start) * cgSweepHz
	for range seconds * cgSweepHz {
		tick++
		sec := uint32(tick / cgSweepHz)
		var wg sync.WaitGroup
		wg.Go(func() { st.sweepSessions(tick, cgSweepHz) })
		for id, w := range ws {
			wg.Go(func() { round(id, w, sec) })
		}
		// A clear now and then. Not often: it looks at every session, and takes those
		// that are past their timeout as well, so it does the sweep's work.
		if tick%403 == 0 {
			wg.Go(func() { cleared.Add(int64(st.Clear(clearHost, sec))) })
		}
		wg.Wait()
	}
	// The workers stop. The sweep goes on until everything has ended.
	end := uint32(tick/cgSweepHz) + tcp + 3*cgTickSec
	for uint32(tick/cgSweepHz) < end {
		tick++
		st.sweepSessions(tick, cgSweepHz)
	}

	for _, f := range failures {
		t.Error(f)
	}
	left := 0
	for _, w := range ws {
		for _, s := range w.live {
			if _, ok := st.lookup(s.key, cgFwd); ok {
				left++
			}
		}
	}
	created, expired, _, _ := h.Counters()
	t.Logf("%d sessions created, %d expired, %d cleared, %d moved forward by a reset; %d found by a packet; at most %d looked at under one hold",
		created, expired, st.cleared.Load(), st.expedited.Load(), found.Load(), worstHold.Load())
	if left != 0 || st.Active() != 0 {
		t.Errorf("%d sessions of the model and %d of the store are left %d s after the workers stopped", left, st.Active(), tcp+3*cgTickSec)
	}
	if created != expired+st.cleared.Load() || uint64(cleared.Load()) != st.cleared.Load() {
		t.Errorf("%d created, %d expired, %d cleared (the clears returned %d): these do not add up",
			created, expired, st.cleared.Load(), cleared.Load())
	}
	if v := h.Verify(); len(v) != 0 {
		t.Errorf("the store is not consistent: %v", v)
	}
	if n := st.pendingN.Load(); n != 0 {
		t.Errorf("%d positions are counted as owing work in an empty store", n)
	}
	if worstHold.Load() > cgSweepChunk {
		t.Errorf("one hold of a shard's lock by the sweep looked at %d sessions, want at most %d", worstHold.Load(), cgSweepChunk)
	}
	// A run that did nothing passes all of the above.
	if created < 10000 || expired < 1000 || st.cleared.Load() < 100 || st.expedited.Load() < 100 || found.Load() < 1000 {
		t.Errorf("the model did too little: %d created, %d expired, %d cleared, %d moved forward, %d found",
			created, expired, st.cleared.Load(), st.expedited.Load(), found.Load())
	}
}
