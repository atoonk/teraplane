package dataplane

// How long an idle session lives.
//
// The promise that is tested here: an idle session whose timeout does not change
// ends at its timeout or after it, never before, and no later than one wheel slot
// (cgTickSec, 8 s) after it. That holds for a session that was idle from the
// start and for one that had traffic, for a timeout shorter than a slot, and
// across an operator's clear of other sessions. All of this with a sweep that is
// on time and with clock readings that are current: what the sweep is late is
// added.
//
// The tests drive the control plane's sweep once a simulated second, with a
// second's work each time (the runner's ticker comes eight times a second with an
// eighth of it), and note the second in which each session is gone from the
// index.

import (
	"fmt"
	"testing"
)

// lifeSess is one session of a lifetime test.
type lifeSess struct {
	key      cgKey
	shard    uint32
	deadline uint32 // its last use plus its timeout
	bound    uint32 // how long after the deadline it may still be there
	goneAt   uint32 // the second after whose sweep it was gone; 0 while it is there
}

// lifeRig is a store with a simulated clock that the sweep has kept up with.
type lifeRig struct {
	t    *testing.T
	st   *cgStore
	h    *CGStoreHandle
	now  uint32
	sess []*lifeSess
	live int
	port int
}

// lifeBase is the second a lifetime test begins at: the first of a slot, and far
// enough from zero that nothing in the test depends on the store being new.
const lifeBase = 1000

func newLifeRig(t *testing.T, timeouts NATTimeoutSet) *lifeRig {
	return newLifeRigOf(t, 1<<15, timeouts)
}

// newLifeRigOf is newLifeRig with a table for so many sessions.
func newLifeRigOf(t *testing.T, sessions uint32, timeouts NATTimeoutSet) *lifeRig {
	t.Helper()
	st := newTestStore(t, sessions, natExt, natExt+1)
	st.SetTimeouts(timeouts)
	r := &lifeRig{t: t, st: st, h: &CGStoreHandle{st: st}}
	for r.now < lifeBase {
		r.tick()
	}
	return r
}

// tick moves the clock one second on and sweeps, then notes which sessions are gone.
func (r *lifeRig) tick() {
	r.now++
	r.h.SweepSessionsAt(r.now)
	if r.st.Active() == r.live {
		return
	}
	r.live = r.st.Active()
	for _, s := range r.sess {
		if s.goneAt != 0 {
			continue
		}
		if _, ok := r.st.lookup(s.key, cgFwd); !ok {
			s.goneAt = r.now
		}
	}
}

// add creates a UDP session now. shard is the wheel shard it has to be in, or -1.
func (r *lifeRig) add(timeout, bound uint32, shard int) *lifeSess {
	r.t.Helper()
	for {
		r.port++
		in, port := lanHost+uint32(r.port>>14), uint16(1024+r.port&0x3fff)
		k := cgMakeKey(protoUDP, in, wanHost, port, 53, 0)
		if shard >= 0 && k.hash()>>24 != uint32(shard) {
			continue
		}
		se, _ := r.st.create(mkReq(protoUDP, in, port, wanHost, 53, r.now))
		if se == nil {
			r.t.Fatalf("no session for port %d at second %d", r.port, r.now)
		}
		s := &lifeSess{key: k, shard: wheelShard(se), deadline: r.now + timeout, bound: bound}
		r.sess = append(r.sess, s)
		r.live = r.st.Active()
		return s
	}
}

// use is a packet of the session now.
func (r *lifeRig) use(s *lifeSess, timeout uint32) {
	r.t.Helper()
	se, _, sh, ok := r.st.find(s.key, cgFwd)
	if !ok {
		release(sh)
		r.t.Fatalf("the session to use is gone at second %d", r.now)
	}
	se.touch(r.now, 100)
	release(sh)
	s.deadline = r.now + timeout
}

// runTo ticks until the clock reads sec.
func (r *lifeRig) runTo(sec uint32) {
	for r.now < sec {
		r.tick()
	}
}

// check runs the clock past every deadline and its bound, and judges each session.
func (r *lifeRig) check() {
	r.t.Helper()
	var last uint32
	for _, s := range r.sess {
		if end := s.deadline + s.bound; end > last {
			last = end
		}
	}
	r.runTo(last + 2*cgTickSec)
	early, late, never, worst := 0, 0, 0, uint32(0)
	var example *lifeSess
	for _, s := range r.sess {
		switch {
		case s.goneAt == 0:
			never++
			example = s
		case s.goneAt < s.deadline:
			early++
			example = s
		case s.goneAt > s.deadline+s.bound:
			late++
			example = s
		}
		if s.goneAt > s.deadline && s.goneAt-s.deadline > worst {
			worst = s.goneAt - s.deadline
		}
	}
	if example != nil {
		r.t.Errorf("of %d sessions %d ended before their deadline, %d later than allowed, and %d were still "+
			"there at second %d. One of them: shard %d, deadline %d, allowed until %d, gone at %d (0: never). "+
			"The latest end was %d s after its deadline",
			len(r.sess), early, late, never, r.now, example.shard, example.deadline,
			example.deadline+example.bound, example.goneAt, worst)
	}
	r.t.Logf("%d sessions, the latest end %d s after its deadline", len(r.sess), worst)
	if n := r.st.Active(); n != never {
		r.t.Errorf("the store has %d sessions, and %d of the test's are in its index", n, never)
	}
}

// spread reports whether the sessions cover the shards that a slot's visit reaches first
// and those it reaches last: without both the test would not meet a session that is looked
// at before its deadline.
func (r *lifeRig) spread() {
	r.t.Helper()
	first, last := false, false
	for _, s := range r.sess {
		first = first || s.shard < 32
		last = last || s.shard >= cgIndexShards-32
	}
	if !first || !last {
		r.t.Fatalf("the sessions do not cover the first and the last shards (first %v, last %v)", first, last)
	}
}

// An idle session ends within one slot after its timeout, whatever the second of the
// slot it was made in and whatever its shard.
//
// It used to live for up to twice its timeout: a slot is visited as its eight seconds
// begin, a session met before its deadline was filed a whole timeout from the visit, and
// with a timeout above cgRevisitSec the same happened at each look.
func TestIdleSessionEndsWithinOneSlotOfItsTimeout(t *testing.T) {
	for _, timeout := range []uint32{8, 9, 60, 120, 300, 511, 512, 513, 514, 519, 520, 521, 528, 600, 1200} {
		t.Run(fmt.Sprint(timeout), func(t *testing.T) {
			r := newLifeRig(t, NATTimeoutSet{UDP: timeout})
			for phase := 0; phase < cgTickSec; phase++ {
				for i := 0; i < 512; i++ {
					r.add(timeout, cgTickSec, -1)
				}
				r.tick()
			}
			r.spread()
			r.check()
		})
	}
}

// addAllShards creates one UDP session now in every shard of the wheel.
func (r *lifeRig) addAllShards(timeout, bound uint32) {
	r.t.Helper()
	var have [cgIndexShards]bool
	for n := 0; n < cgIndexShards; {
		r.port++
		in, port := lanHost+uint32(r.port>>14), uint16(1024+r.port&0x3fff)
		k := cgMakeKey(protoUDP, in, wanHost, port, 53, 0)
		shard := k.hash() >> 24
		if have[shard] {
			continue
		}
		se, _ := r.st.create(mkReq(protoUDP, in, port, wanHost, 53, r.now))
		if se == nil {
			r.t.Fatalf("no session for port %d at second %d", r.port, r.now)
		}
		have[shard] = true
		n++
		r.sess = append(r.sess, &lifeSess{key: k, shard: shard, deadline: r.now + timeout, bound: bound})
	}
	r.live = r.st.Active()
}

// A timeout a little above cgRevisitSec, or above twice that: the session is looked at
// once before its deadline, cgRevisitSec after it was last filed, and the deadline is then
// a few seconds away. If that look came in the slot of the deadline, the session went to
// the next slot and ended up to two slots late: with 514 s, made at second 1007 in the
// last shard, looked at at 1520, due at 1521, gone at 1536. So that look is never put
// there: a deadline that is a slot or less past the furthest a session may be filed is
// filed for directly.
//
// Every shard, every second of the slot.
func TestIdleSessionEndsWithinOneSlotNearTheRevisitTime(t *testing.T) {
	if testing.Short() {
		t.Skip("fifty timeouts, a simulated quarter of an hour each")
	}
	var timeouts []uint32
	for timeout := uint32(505); timeout <= 530; timeout++ {
		timeouts = append(timeouts, timeout)
	}
	for timeout := uint32(1017); timeout <= 1040; timeout++ {
		timeouts = append(timeouts, timeout)
	}
	for _, timeout := range timeouts {
		t.Run(fmt.Sprint(timeout), func(t *testing.T) {
			r := newLifeRig(t, NATTimeoutSet{UDP: timeout})
			for phase := 0; phase < cgTickSec; phase++ {
				r.addAllShards(timeout, cgTickSec)
				r.tick()
			}
			r.check()
		})
	}
}

// A timeout shorter than a slot has its deadline in the slot the clock is in, or in the
// next. Such a session ends within one slot as well: it is filed in the clock's slot if
// the sweep has not come to its shard there. The last shard is the one visited latest.
func TestShortTimeoutEndsWithinOneSlot(t *testing.T) {
	for _, timeout := range []uint32{1, 5, 7} {
		t.Run(fmt.Sprint(timeout), func(t *testing.T) {
			r := newLifeRig(t, NATTimeoutSet{UDP: timeout})
			for phase := 0; phase < cgTickSec; phase++ {
				r.addAllShards(timeout, cgTickSec)
				r.tick()
			}
			r.check()
		})
	}
}

// A session with traffic lives from its last packet: one timeout, and at most a slot more.
func TestUsedSessionLivesFromItsLastUse(t *testing.T) {
	const timeout = 60
	r := newLifeRig(t, NATTimeoutSet{UDP: timeout})
	for i := 0; i < 512; i++ {
		r.add(timeout, cgTickSec, -1)
	}
	r.spread()
	r.runTo(lifeBase + 30)
	for _, s := range r.sess {
		r.use(s, timeout)
	}
	r.check()
}

// The same for every second of the slot a session is made in, every shard, and a last
// packet any number of seconds later.
//
// A session is in the slot of the deadline it had when it was filed. A packet moves the
// deadline and not the session, so the look comes at the old place. If the clock was by
// then in the slot of the new deadline, the session went to the slot after that one, where
// nothing was filed that the clock was in, and ended up to two slots late: made at second
// 1000 with a timeout of 8 s, last packet at 1009, last shard, looked at at 1016, due at
// 1017, gone at 1032. The sweep has not come to that shard of the clock's slot at second
// 1016, and that is what counts: the session is filed there and is gone at 1024.
func TestUsedSessionEndsWithinOneSlotOfItsLastUse(t *testing.T) {
	if testing.Short() {
		t.Skip("some hundred thousand sessions")
	}
	for _, timeout := range []uint32{8, 9, 12, 16, 17, 60} {
		t.Run(fmt.Sprint(timeout), func(t *testing.T) {
			var offsets []uint32
			for off := uint32(1); off < timeout && off <= 17; off++ {
				offsets = append(offsets, off)
			}
			if timeout > 18 {
				offsets = append(offsets, timeout/2, timeout-1)
			}
			r := newLifeRigOf(t, 1<<17, NATTimeoutSet{UDP: timeout})
			uses := map[uint32][]*lifeSess{} // the second of the last packet
			for phase := 0; phase < cgTickSec || len(uses) > 0; phase++ {
				for _, s := range uses[r.now] {
					r.use(s, timeout)
				}
				delete(uses, r.now)
				for _, off := range offsets {
					if phase >= cgTickSec {
						break
					}
					from := len(r.sess)
					r.addAllShards(timeout, cgTickSec)
					uses[r.now+off] = append(uses[r.now+off], r.sess[from:]...)
				}
				r.tick()
			}
			r.check()
		})
	}
}

// A clear of somebody else's sessions looks at every session and files those it keeps.
// They keep their deadline and their place, whenever the clear comes.
func TestClearKeepsTheDeadlines(t *testing.T) {
	for _, c := range []struct {
		name           string
		timeout, clear uint32 // the clear is so many seconds after the sessions were made
	}{
		{"shortly before the deadline", 60, 57},
		{"early", 60, 20},
		{"long timeout, idle for longer than the revisit time", 1200, 600},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newLifeRig(t, NATTimeoutSet{UDP: c.timeout})
			for phase := 0; phase < cgTickSec; phase++ {
				r.addAllShards(c.timeout, cgTickSec)
				r.tick()
			}
			r.runTo(lifeBase + c.clear)
			// Sessions past their timeout are a clear's to take as well: none is.
			if n := r.st.Clear(lanHost+0x00100000, r.now); n != 0 {
				t.Fatalf("the clear of another host took %d sessions", n)
			}
			r.check()
		})
	}
}

// A timeout that is made shorter while a session waits is seen when the session is next
// looked at, which is up to cgRevisitSec and a slot away. Nothing sooner is promised. This
// holds what the store does about it today.
func TestShorterTimeoutIsSeenAtTheNextLook(t *testing.T) {
	t.Run("a long timeout", func(t *testing.T) {
		r := newLifeRig(t, NATTimeoutSet{UDP: 1200})
		for i := 0; i < 256; i++ {
			s := r.add(1200, 0, -1)
			// Filed cgRevisitSec ahead; ended at that look.
			s.deadline, s.bound = lifeBase+cgRevisitSec, cgTickSec
		}
		r.runTo(lifeBase + 100)
		r.st.SetTimeouts(NATTimeoutSet{UDP: 60})
		r.check()
	})
	// The furthest a session is filed: a deadline in the slot after cgRevisitSec is
	// filed for directly. Made in the first second of a slot with a timeout of 520 s,
	// and the timeout changed at once: the session is in the slot that begins 520 s
	// later, and the last shard of that slot is looked at as its ninth second ends,
	// 529 s after the session was made. The sweep here comes once a second, in the
	// second before that: 528.
	t.Run("the furthest a session is filed", func(t *testing.T) {
		r := newLifeRig(t, NATTimeoutSet{UDP: 520})
		made := r.now
		if made%cgTickSec != 0 {
			t.Fatalf("second %d is not the first of a slot", made)
		}
		r.addAllShards(520, 0)
		r.st.SetTimeouts(NATTimeoutSet{UDP: 1})
		for _, s := range r.sess {
			s.deadline, s.bound = made+520, cgTickSec
		}
		r.check()
		var last uint32
		for _, s := range r.sess {
			if s.goneAt > last {
				last = s.goneAt
			}
		}
		if last-made != cgRevisitSec+2*cgTickSec {
			t.Errorf("the last session was gone %d s after it was made, want %d", last-made, cgRevisitSec+2*cgTickSec)
		}
	})
}

// A TCP session that was reset ends within one slot of its closed timeout, like any
// other session of its timeout, also when that timeout is shorter than a slot. A reset
// moves the session by its new deadline, as everything else is filed. It used to move it
// to the slot after the clock's whatever the deadline, and with a closed timeout under
// 8 s the session ended up to two slots late.
func TestClosedSessionEndsWithinOneSlotOfItsClosedTimeout(t *testing.T) {
	for _, closed := range []uint32{1, 5, 7, 10, 30} {
		t.Run(fmt.Sprint(closed), func(t *testing.T) {
			r := newLifeRigOf(t, 1<<16, NATTimeoutSet{TCPEstablished: 3600, TCPTransitory: 3600, TCPClosed: closed})
			// reset is a reset of the session now, as the packet path does it: the packet
			// is counted, the state changes, and then the session is moved.
			reset := func(s *lifeSess) {
				se, idx, sh, ok := r.st.find(s.key, cgFwd)
				if !ok {
					release(sh)
					t.Fatal("a session is gone before its reset")
				}
				se.touch(r.now, 40)
				closeSession(se)
				release(sh)
				r.st.expedite(idx, r.now, s.key)
				s.deadline = r.now + closed
			}
			resets := map[uint32][]*lifeSess{}
			for phase := 0; phase < cgTickSec || len(resets) > 0; phase++ {
				for _, s := range resets[r.now] {
					reset(s)
				}
				delete(resets, r.now)
				// One session in every shard, reset in this second, and one in three.
				for _, after := range []uint32{0, 3} {
					if phase >= cgTickSec {
						break
					}
					var have [cgIndexShards]bool
					for n := 0; n < cgIndexShards; {
						r.port++
						in, port := lanHost+uint32(r.port>>14), uint16(1024+r.port&0x3fff)
						k := cgMakeKey(protoTCP, in, wanHost, port, 80, 0)
						if shard := k.hash() >> 24; !have[shard] {
							if se, _ := r.st.create(mkReq(protoTCP, in, port, wanHost, 80, r.now)); se == nil {
								t.Fatalf("no session for port %d", r.port)
							}
							have[shard] = true
							n++
							s := &lifeSess{key: k, shard: shard, bound: cgTickSec}
							r.sess = append(r.sess, s)
							if after == 0 {
								reset(s)
							} else {
								resets[r.now+after] = append(resets[r.now+after], s)
							}
						}
					}
				}
				r.live = r.st.Active()
				r.tick()
			}
			r.check()
			if got := r.st.expedited.Load(); got == 0 {
				t.Error("no reset moved its session")
			}
		})
	}
}
