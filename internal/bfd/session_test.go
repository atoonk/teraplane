package bfd

import (
	"math/rand/v2"
	"testing"
	"time"
)

var (
	t0  = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	def = Params{Interval: 300 * time.Millisecond, Multiplier: 3}
)

// The tests run without jitter unless they say otherwise.
func init() { jitter = func() float64 { return 1 } }

// peer is a packet from discriminator 9, still at the slow rate.
func peer(st State, your uint32) Packet {
	return Packet{State: st, DetectMult: 3, MyDisc: 9, YourDisc: your,
		DesiredMinTx: time.Second, RequiredMinRx: 300 * time.Millisecond}
}

// up is a session with discriminator 1 brought Up at t0 by peer 9.
func up(t *testing.T, p Params) *Session {
	t.Helper()
	s := NewSession(1, p, t0)
	s.Receive(peer(StateDown, 0), t0)
	s.Receive(peer(StateInit, 1), t0)
	if s.State() != StateUp || !s.Usable() {
		t.Fatalf("state %v usable %v, want up", s.State(), s.Usable())
	}
	s.Packets()
	return s
}

// fast completes the Poll sequence of an up session: its Poll leaves at now
// (a Final answers only a Poll that was sent), the peer answers with Final,
// then sends a plain packet once it has itself moved to 300 ms.
func fast(t *testing.T, s *Session, now time.Time) {
	t.Helper()
	if s.polling && !s.pollSent {
		s.nextTx = now
		s.Advance(now)
		s.Packets()
	}
	p := peer(StateUp, 1)
	p.Final, p.DesiredMinTx = true, 300*time.Millisecond
	s.Receive(p, now)
	p.Final = false
	s.Receive(p, now)
	if s.TxInterval() != 300*time.Millisecond || s.DetectTime() != 900*time.Millisecond {
		t.Fatalf("tx %v detect %v after final", s.TxInterval(), s.DetectTime())
	}
}

// tick advances to the next wake-up and returns it with what was sent.
func tick(s *Session) (time.Time, []Packet) {
	now := s.Wake()
	s.Advance(now)
	return now, s.Packets()
}

func TestSessionHandshake(t *testing.T) {
	s := NewSession(1, def, t0)
	if s.Wake() != t0 {
		t.Fatalf("first wake %v, want t0", s.Wake())
	}
	_, out := tick(s)
	want := Packet{State: StateDown, DetectMult: 3, MyDisc: 1, DesiredMinTx: time.Second, RequiredMinRx: 300 * time.Millisecond}
	if len(out) != 1 || out[0] != want {
		t.Fatalf("first packet %+v, want %+v", out, want)
	}
	s.Receive(peer(StateDown, 0), t0)
	if s.State() != StateInit {
		t.Fatalf("after peer down: %v, want init", s.State())
	}
	s.Receive(peer(StateInit, 1), t0)
	if s.State() != StateUp || s.RemoteState() != StateInit || s.Diag() != DiagNone {
		t.Fatalf("after peer init: %v remote %v diag %v", s.State(), s.RemoteState(), s.Diag())
	}

	// Two sessions wired to each other, packets carried as bytes.
	a, b := NewSession(1, def, t0), NewSession(2, def, t0.Add(400*time.Millisecond))
	carry := func(from, to *Session, now time.Time) {
		for _, p := range from.Packets() {
			q, err := ParsePacket(p.Marshal())
			if err != nil {
				t.Fatal(err)
			}
			to.Receive(q, now)
		}
	}
	for now := t0; now.Before(t0.Add(5 * time.Second)); now = now.Add(10 * time.Millisecond) {
		a.Advance(now)
		b.Advance(now)
		carry(a, b, now)
		carry(b, a, now)
	}
	if a.State() != StateUp || b.State() != StateUp {
		t.Fatalf("wired sessions: %v and %v, want up", a.State(), b.State())
	}
	if a.TxInterval() != 300*time.Millisecond || b.TxInterval() != 300*time.Millisecond {
		t.Fatalf("wired sessions tx %v and %v, want 300ms after the poll", a.TxInterval(), b.TxInterval())
	}
}

func TestSessionSlowUntilUp(t *testing.T) {
	s := NewSession(1, def, t0)
	var last time.Time
	for i := 0; i < 5; i++ {
		now, out := tick(s)
		if len(out) != 1 || out[0].DesiredMinTx != time.Second {
			t.Fatalf("send %d: %+v", i, out)
		}
		if i > 0 && now.Sub(last) < time.Second {
			t.Fatalf("send %d after %v, want >= 1s", i, now.Sub(last))
		}
		last = now
	}
	s.Receive(peer(StateDown, 0), last)
	if s.State() != StateInit || s.TxInterval() != time.Second {
		t.Fatalf("init: tx %v", s.TxInterval())
	}
}

// A faster Desired Min TX applies at once (RFC 5880 6.8.3), so a lost Final
// leaves only the P bit on: the peer already gets packets at 300 ms.
func TestSessionPollToFast(t *testing.T) {
	s := up(t, def)
	for i := 0; i < 3; i++ {
		now, out := tick(s)
		if len(out) != 1 || !out[0].Poll || out[0].DesiredMinTx != 300*time.Millisecond {
			t.Fatalf("send %d in poll: %+v", i, out)
		}
		if s.TxInterval() != 300*time.Millisecond || s.Wake() != now.Add(300*time.Millisecond) {
			t.Fatalf("send %d: tx %v next in %v, want 300ms with the final lost", i, s.TxInterval(), s.Wake().Sub(now))
		}
		s.Receive(peer(StateUp, 1), now) // keeps detection away, no Final
	}
	fast(t, s, s.Wake())
	if _, out := tick(s); len(out) != 1 || out[0].Poll {
		t.Fatalf("after final: %+v", out)
	}
}

func TestSessionAnswersPoll(t *testing.T) {
	s := up(t, def)
	p := peer(StateUp, 1)
	p.Poll = true
	s.Receive(p, t0.Add(time.Millisecond))
	out := s.Packets()
	if len(out) != 1 || !out[0].Final || out[0].Poll || out[0].State != StateUp || out[0].YourDisc != 9 {
		t.Fatalf("answer to poll: %+v", out)
	}
}

func TestSessionDetect(t *testing.T) {
	s := up(t, def)
	t1 := t0.Add(100 * time.Millisecond)
	fast(t, s, t1)
	s.Advance(t1.Add(899 * time.Millisecond))
	if s.State() != StateUp {
		t.Fatalf("at 899ms: %v", s.State())
	}
	if s.Wake().After(t1.Add(900 * time.Millisecond)) {
		t.Fatalf("wake %v after the detection time", s.Wake().Sub(t1))
	}
	s.Packets()
	s.Advance(t1.Add(900 * time.Millisecond))
	if s.State() != StateDown || s.Diag() != DiagTimeExpired || !s.LastDownFailed() || s.Downs() != 1 || s.Usable() {
		t.Fatalf("at 900ms: %v diag %v detected %v downs %d usable %v",
			s.State(), s.Diag(), s.LastDownFailed(), s.Downs(), s.Usable())
	}
	_, out := tick(s)
	if len(out) != 1 || out[0].YourDisc != 0 || out[0].DesiredMinTx != time.Second || out[0].Diag != DiagTimeExpired {
		t.Fatalf("after detection: %+v", out)
	}

	// Detection from Init goes Down too, without counting as a down.
	s.Receive(peer(StateDown, 0), t0.Add(10*time.Second))
	s.Advance(t0.Add(13 * time.Second))
	if s.State() != StateDown || s.Downs() != 1 {
		t.Fatalf("init detection: %v downs %d", s.State(), s.Downs())
	}
}

// The peer saying Down (it detected us, diag 3 here) is a failure like our
// own detection: the clients act on it.
func TestSessionPeerSignaledDown(t *testing.T) {
	s := up(t, def)
	s.Receive(peer(StateDown, 1), t0.Add(time.Second))
	if s.State() != StateDown || s.Diag() != DiagNeighborDown || s.Usable() || !s.LastDownFailed() || s.Downs() != 1 {
		t.Fatalf("peer said down: %v diag %v usable %v failed %v downs %d",
			s.State(), s.Diag(), s.Usable(), s.LastDownFailed(), s.Downs())
	}
}

// The peer's AdminDown is no failure (a client with liveness detection of its
// own takes no action, RFC 5882 4.2), and the session is not usable: a client
// without one assumes Down (3.2). A peer that said AdminDown and went silent
// leaves the session unusable, not a dead path in use.
func TestSessionPeerAdminDown(t *testing.T) {
	s := up(t, def)
	p := peer(StateAdminDown, 1)
	p.Diag = DiagAdminDown
	s.Receive(p, t0.Add(time.Second))
	if s.State() != StateDown || s.Diag() != DiagNeighborDown || s.Usable() || s.LastDownFailed() || s.Downs() != 1 {
		t.Fatalf("peer admin down: %v diag %v usable %v detected %v downs %d",
			s.State(), s.Diag(), s.Usable(), s.LastDownFailed(), s.Downs())
	}
	s.Advance(t0.Add(time.Minute)) // the peer went silent
	if s.Usable() || s.LastDownFailed() {
		t.Fatalf("after the peer went silent: usable %v failed %v", s.Usable(), s.LastDownFailed())
	}
	// The peer comes back; once Up and detected down again, it is not usable.
	s.Receive(peer(StateDown, 0), t0.Add(time.Minute))
	s.Receive(peer(StateUp, 1), t0.Add(time.Minute))
	if s.State() != StateUp {
		t.Fatalf("back: %v", s.State())
	}
	s.Advance(t0.Add(2 * time.Minute))
	if s.State() != StateDown || s.Usable() || !s.LastDownFailed() {
		t.Fatalf("detected after admin down: %v usable %v", s.State(), s.Usable())
	}

	// AdminDown while only Init: down, but never usable.
	s = NewSession(1, def, t0)
	s.Receive(peer(StateDown, 0), t0)
	s.Receive(p, t0)
	if s.State() != StateDown || s.Usable() || s.Downs() != 0 {
		t.Fatalf("admin down from init: %v usable %v downs %d", s.State(), s.Usable(), s.Downs())
	}
}

func TestSessionPeerRestart(t *testing.T) {
	s := up(t, def)
	restarted := Packet{State: StateDown, DetectMult: 3, MyDisc: 77,
		DesiredMinTx: time.Second, RequiredMinRx: 300 * time.Millisecond}
	s.Receive(restarted, t0.Add(time.Second))
	if s.State() != StateDown || s.Diag() != DiagNeighborDown || s.Downs() != 1 {
		t.Fatalf("restart: %v diag %v downs %d", s.State(), s.Diag(), s.Downs())
	}
	s.Receive(restarted, t0.Add(2*time.Second))
	if s.State() != StateInit {
		t.Fatalf("restart then down: %v, want init", s.State())
	}
	_, out := tick(s)
	if len(out) != 1 || out[0].YourDisc != 77 {
		t.Fatalf("after restart: %+v, want your disc 77", out)
	}
	back := restarted
	back.State, back.YourDisc = StateInit, 1
	s.Receive(back, t0.Add(3*time.Second))
	if s.State() != StateUp {
		t.Fatalf("restart: %v, want up again", s.State())
	}
}

func TestSessionDiscards(t *testing.T) {
	s := up(t, def)
	for _, p := range []Packet{
		peer(StateDown, 0),  // not discarded: a Down with no YourDisc is legal...
		peer(StateUp, 0),    // ...an Up with none is not
		peer(StateInit, 0),  // nor an Init
		peer(StateDown, 42), // and the YourDisc must be ours
	} {
		s.Receive(p, t0)
	}
	if s.State() != StateDown || s.Downs() != 1 {
		t.Fatalf("after discards: %v downs %d, want down once", s.State(), s.Downs())
	}
}

func TestSessionJitter(t *testing.T) {
	defer func(j func() float64) { jitter = j }(jitter)
	jitter = rand.Float64
	for _, c := range []struct {
		mult     uint8
		min, max time.Duration
	}{{3, 225 * time.Millisecond, 300 * time.Millisecond}, {1, 225 * time.Millisecond, 270 * time.Millisecond}} {
		s := up(t, Params{Interval: 300 * time.Millisecond, Multiplier: c.mult})
		fast(t, s, t0)
		for i := 0; i < 1000; i++ {
			now, out := tick(s)
			s.Receive(peer(StateUp, 1), now)
			if len(out) == 0 {
				continue
			}
			if gap := s.Wake().Sub(now); gap < c.min || gap > c.max {
				t.Fatalf("mult %d: gap %v outside [%v, %v]", c.mult, gap, c.min, c.max)
			}
		}
	}
}

func TestSessionSetParams(t *testing.T) {
	s := up(t, def)
	fast(t, s, t0)
	s.SetParams(Params{Interval: time.Second, Multiplier: 5}, t0)
	_, out := tick(s)
	if len(out) != 1 || !out[0].Poll || out[0].DesiredMinTx != time.Second || out[0].DetectMult != 5 {
		t.Fatalf("set params: %+v", out)
	}
	if s.TxInterval() != 300*time.Millisecond {
		t.Fatalf("tx %v, want 300ms until the final", s.TxInterval())
	}
	p := peer(StateUp, 1)
	p.Final = true
	s.Receive(p, t0.Add(100*time.Millisecond))
	if s.TxInterval() != time.Second {
		t.Fatalf("tx %v after final, want 1s", s.TxInterval())
	}
}

func TestSessionShutdown(t *testing.T) {
	s := up(t, def)
	s.Shutdown(t0)
	out := s.Packets()
	if len(out) != 1 || out[0].State != StateAdminDown || out[0].Diag != DiagAdminDown {
		t.Fatalf("shutdown: %+v", out)
	}
	if s.State() != StateAdminDown || s.Usable() || s.Downs() != 0 {
		t.Fatalf("shutdown: %v usable %v downs %d", s.State(), s.Usable(), s.Downs())
	}
	s.Receive(peer(StateUp, 1), t0) // ignored while AdminDown
	if _, out := tick(s); len(out) != 1 || out[0].State != StateAdminDown {
		t.Fatalf("after shutdown: %+v", out)
	}
	if s.Done(t0.Add(3*time.Second-1)) || !s.Done(t0.Add(3*time.Second)) {
		t.Fatal("done not after one detection time (3s)")
	}

	n := NewSession(1, def, t0) // never up: 3 s too
	n.Shutdown(t0)
	if n.Done(t0.Add(2*time.Second)) || !n.Done(t0.Add(3*time.Second)) {
		t.Fatal("never-up session not done after 3s")
	}
}

// A peer polling a faster rate may keep its old one until our Final, as this
// session does: detection stays on the old rate until it stops polling.
func TestSessionPeerPollKeepsDetection(t *testing.T) {
	s := up(t, def)
	p := peer(StateUp, 1)
	p.Poll, p.DesiredMinTx = true, 300*time.Millisecond
	s.Receive(p, t0)
	if s.DetectTime() != 3*time.Second {
		t.Fatalf("detect %v while the peer polls, want 3s", s.DetectTime())
	}
	p.Poll, p.Final = false, true // FRR announces its new timers in the F answer too
	s.Receive(p, t0)
	if s.DetectTime() != 3*time.Second {
		t.Fatalf("detect %v on the peer's final, want 3s", s.DetectTime())
	}
	p.Final = false
	s.Receive(p, t0)
	if s.DetectTime() != 900*time.Millisecond {
		t.Fatalf("detect %v after the poll, want 900ms", s.DetectTime())
	}
}

// Two wired sessions brought up from every start offset with random jitter
// never time each other out during the switch to the fast rate.
func TestSessionNoFlapOnBringUp(t *testing.T) {
	defer func(j func() float64) { jitter = j }(jitter)
	jitter = rand.New(rand.NewPCG(1, 2)).Float64
	for seed := 0; seed < 3; seed++ {
		for off := 0; off <= 1000; off += 7 {
			a, b := NewSession(1, def, t0), NewSession(2, def, t0.Add(time.Duration(off)*time.Millisecond))
			for now := t0; now.Before(t0.Add(8 * time.Second)); now = now.Add(time.Millisecond) {
				a.Advance(now)
				b.Advance(now)
				for _, p := range a.Packets() {
					b.Receive(p, now)
				}
				for _, p := range b.Packets() {
					a.Receive(p, now)
				}
			}
			if a.Downs()+b.Downs() != 0 || a.State() != StateUp || b.State() != StateUp {
				t.Fatalf("run %d offset %dms: a %v downs %d, b %v downs %d",
					seed, off, a.State(), a.Downs(), b.State(), b.Downs())
			}
		}
	}
}

// AdminDown repeats at the rate the peer expects, so one lost copy does not
// make it time out with diag 1.
func TestSessionShutdownKeepsRate(t *testing.T) {
	s := up(t, def)
	fast(t, s, t0)
	s.Shutdown(t0)
	// It announces a Desired Min TX of 1 s at least (RFC 5880 6.8.3), while
	// still sending at 300 ms.
	if out := s.Packets(); len(out) != 1 || out[0].DesiredMinTx != time.Second {
		t.Fatalf("first AdminDown: %+v, want Desired Min TX 1s", out)
	}
	if now, out := tick(s); len(out) != 1 || out[0].State != StateAdminDown || now != t0.Add(300*time.Millisecond) ||
		out[0].DesiredMinTx != time.Second {
		t.Fatalf("second AdminDown at %v: %+v, want 300ms, Desired Min TX 1s", now.Sub(t0), out)
	}
}

// A peer lowering its Required Min RX gets the faster rate from now, not
// after the packet already planned at the old one.
func TestSessionRemoteRxPullsIn(t *testing.T) {
	s := up(t, def)
	fast(t, s, t0)
	p := peer(StateUp, 1)
	p.RequiredMinRx = 2 * time.Second
	s.Receive(p, t0)
	now, _ := tick(s)
	if s.Wake() != now.Add(2*time.Second) {
		t.Fatalf("next in %v, want 2s", s.Wake().Sub(now))
	}
	p.RequiredMinRx = 300 * time.Millisecond
	s.Receive(p, now.Add(100*time.Millisecond))
	if s.Wake() != now.Add(400*time.Millisecond) {
		t.Fatalf("next in %v after the peer's faster rx, want 400ms", s.Wake().Sub(now))
	}
}

// A second change of the timers while a Poll is out waits for its Final (RFC
// 5880 6.5): the Final applies what that Poll announced, not the newer value
// the peer has not seen, and a new Poll for the newer value follows. Applied
// early, a detection time cut to 150 ms ran out while the peer still sent at
// the 300 ms it had agreed to.
func TestSessionPollDuringPoll(t *testing.T) {
	ms := time.Millisecond
	s := up(t, Params{time.Second, 3})
	p := peer(StateUp, 1)
	p.RequiredMinRx, p.DesiredMinTx = time.Second, 50*ms
	s.Receive(p, t0)
	s.Advance(t0)
	s.Packets()
	s.SetParams(Params{300 * ms, 3}, t0.Add(ms))
	at, out := tick(s)
	if len(out) != 1 || !out[0].Poll || out[0].RequiredMinRx != 300*ms {
		t.Fatalf("first Poll: %+v", out)
	}
	s.SetParams(Params{50 * ms, 3}, at.Add(ms))
	p.Final = true
	s.Receive(p, at.Add(2*ms)) // the Final for 300 ms
	if d := s.DetectTime(); d != 900*ms {
		t.Fatalf("after the first Final detection is %v, want 900ms (3 x the 300 ms that Poll announced)", d)
	}
	s.Advance(at.Add(152 * ms))
	if !s.Usable() {
		t.Fatalf("down at +152 ms: %v %v", s.State(), s.Diag())
	}
	// The change made during the first Poll gets its own: the next packet
	// sent is a Poll for 50 ms. The peer goes on sending plain packets.
	plain := p
	plain.Final = false
	now := at.Add(152 * ms)
	var poll *Packet
	for i := 0; i < 20 && poll == nil; i++ {
		now = now.Add(100 * ms)
		s.Receive(plain, now)
		s.Advance(now)
		for _, q := range s.Packets() {
			if q.Poll {
				poll = &q
			}
		}
	}
	if poll == nil || poll.RequiredMinRx != 50*ms || poll.DesiredMinTx != 50*ms {
		t.Fatalf("second Poll: %+v", poll)
	}
	if d := s.DetectTime(); d != 900*ms {
		t.Fatalf("before the second Final detection is %v, want 900ms still", d)
	}
	s.Receive(p, now.Add(ms)) // its Final
	if d := s.DetectTime(); d != 150*ms {
		t.Fatalf("after the second Final detection is %v, want 150ms", d)
	}
}

// A Poll sent twice is answered by two Finals. The first applies it and lets
// a change made meanwhile start its own Poll; the second answers the first
// Poll too, and must not complete the new one, which has not left yet:
// applied, it cut detection to 150 ms while the peer had seen no 50 ms.
func TestSessionFinalBeforeNewPollLeaves(t *testing.T) {
	ms := time.Millisecond
	s := up(t, Params{time.Second, 3})
	p := peer(StateUp, 1)
	p.DesiredMinTx, p.RequiredMinRx = 50*ms, 300*ms
	s.Receive(p, t0)
	s.Advance(t0)
	s.Packets()
	s.SetParams(Params{300 * ms, 3}, t0.Add(ms))
	at, o := tick(s)
	at2, o2 := tick(s)
	for _, q := range [][]Packet{o, o2} {
		if len(q) != 1 || !q[0].Poll || q[0].RequiredMinRx != 300*ms {
			t.Fatalf("the 300 ms Polls: %+v", q)
		}
	}
	s.SetParams(Params{50 * ms, 3}, at2.Add(ms))
	p.Final = true
	s.Receive(p, at.Add(305*ms))
	s.Receive(p, at.Add(315*ms))
	if d := s.DetectTime(); d != 900*ms {
		t.Fatalf("after two Finals for the 300 ms Poll detection is %v, want 900ms", d)
	}
	s.Advance(at.Add(466 * ms))
	if !s.Usable() {
		t.Fatalf("down before the 50 ms Poll left: %v %v", s.State(), s.Diag())
	}
	// The 50 ms Poll leaves; its own Final applies it.
	var poll *Packet
	now := at.Add(466 * ms)
	plain := p
	plain.Final = false
	for i := 0; i < 20 && poll == nil; i++ {
		now = now.Add(100 * ms)
		s.Receive(plain, now)
		s.Advance(now)
		for _, q := range s.Packets() {
			if q.Poll {
				poll = &q
			}
		}
	}
	if poll == nil || poll.RequiredMinRx != 50*ms {
		t.Fatalf("the 50 ms Poll: %+v", poll)
	}
	s.Receive(p, now.Add(ms))
	if d := s.DetectTime(); d != 150*ms {
		t.Fatalf("after its Final detection is %v, want 150ms", d)
	}
}

// A change waiting for a Poll's Final when the session goes down applies
// with everything else out of Up: what is announced is what detection uses.
// Left at the old value, Init timed out in 3 s while the peer was told 10 s.
func TestSessionPendingThenDown(t *testing.T) {
	ms := time.Millisecond
	s := up(t, Params{time.Second, 3})
	s.Advance(t0)
	s.Packets()
	s.SetParams(Params{300 * ms, 3}, t0.Add(ms))
	at, o := tick(s)
	if len(o) != 1 || !o[0].Poll {
		t.Fatalf("the Poll: %+v", o)
	}
	s.SetParams(Params{10 * time.Second, 3}, at.Add(ms))
	p := peer(StateDown, 0)
	s.Receive(p, at.Add(2*ms))
	d, out := tick(s)
	if len(out) != 1 || out[0].State != StateDown || out[0].RequiredMinRx != 10*time.Second {
		t.Fatalf("Down: %+v", out)
	}
	s.Receive(p, d.Add(ms))
	if s.State() != StateInit {
		t.Fatalf("state %v, want init", s.State())
	}
	s.Advance(d.Add(3002 * ms))
	if s.State() != StateInit {
		t.Fatalf("Init timed out at 3 s while 10 s was announced: %v %v", s.State(), s.Diag())
	}
}

// simPeer is the other end of a session, a packet at a time, on a clock in
// 1 ms steps: it sends a plain packet every max(its Desired Min TX, our
// Required Min RX as it last heard it), answers each Poll with a Final, and
// sees ours and we see its after delay. dup delivers each Final twice, 10 ms
// apart; lose drops the Finals of the first lose Polls; loseOut drops the
// first loseOut of our packets that carry a new Required Min RX.
type simPeer struct {
	p       Packet
	desired time.Duration
	delay   time.Duration
	dup     bool
	lose    int
	loseOut int
	ourRx   time.Duration
	toPeer  []simPkt
	toUs    []simPkt
	next    time.Time
	polls   int
}

type simPkt struct {
	at time.Time
	p  Packet
}

// run steps s and the peer from `from` for d, failing the test the moment s
// is not usable (the peer never stops sending), and returns the end time.
func (q *simPeer) run(t *testing.T, s *Session, from time.Time, d time.Duration, change map[time.Duration]time.Duration) time.Time {
	t.Helper()
	now := from
	for i := time.Duration(0); i < d; i += time.Millisecond {
		now = from.Add(i)
		if iv, ok := change[i]; ok {
			s.SetParams(Params{iv, 3}, now)
		}
		var keep []simPkt
		for _, x := range q.toPeer {
			if now.Before(x.at) {
				keep = append(keep, x)
				continue
			}
			if x.p.RequiredMinRx != q.ourRx && q.loseOut > 0 {
				q.loseOut--
				continue
			}
			if x.p.RequiredMinRx < q.ourRx {
				// It sends at the faster rate from now (6.8.7), as FRR and
				// this session do (pullIn): not a full old interval on.
				if n := now.Add(max(q.desired, x.p.RequiredMinRx)); n.Before(q.next) {
					q.next = n
				}
			}
			q.ourRx = x.p.RequiredMinRx
			if x.p.Poll {
				q.polls++
				if q.polls > q.lose {
					f := q.p
					f.Final = true
					q.toUs = append(q.toUs, simPkt{now.Add(q.delay), f})
					if q.dup {
						q.toUs = append(q.toUs, simPkt{now.Add(q.delay + 10*time.Millisecond), f})
					}
				}
			}
		}
		q.toPeer = keep
		if !now.Before(q.next) {
			q.toUs = append(q.toUs, simPkt{now.Add(q.delay), q.p})
			q.next = now.Add(max(q.desired, q.ourRx))
		}
		keep = nil
		for _, x := range q.toUs {
			if now.Before(x.at) {
				keep = append(keep, x)
				continue
			}
			s.Receive(x.p, now)
		}
		q.toUs = keep
		s.Advance(now)
		for _, x := range s.Packets() {
			q.toPeer = append(q.toPeer, simPkt{now.Add(q.delay), x})
		}
		if !s.Usable() {
			t.Fatalf("down at +%v: %v %v (detection %v, peer sends every %v)", i, s.State(), s.Diag(), s.DetectTime(), max(q.desired, q.ourRx))
		}
	}
	return now
}

// upFor is a session at interval iv brought Up by a simulated peer that
// wants to send every desired, with detect multiplier mult, the two
// exchanging packets with delay each way.
func upFor(t *testing.T, iv, desired, delay time.Duration, mult uint8) (*Session, *simPeer, time.Time) {
	t.Helper()
	s := up(t, Params{iv, 3})
	p := peer(StateUp, 1)
	p.DesiredMinTx, p.RequiredMinRx, p.DetectMult = desired, 50*time.Millisecond, mult
	q := &simPeer{p: p, desired: desired, delay: delay, ourRx: iv, next: t0}
	now := q.run(t, s, t0, 5*time.Second, nil)
	return s, q, now
}

// Timer changes, one at a time and one made while a Poll is out, against a
// peer that keeps sending as told: the session never goes down and ends at
// the timers last set. Out of scope by design (RFC-literal, as FRR): a Final
// delayed past the next Poll's transmission and duplicated, which can apply
// timers the peer has not seen; a Final carries nothing that says which Poll
// it answers (RFC 5880 6.5).
func TestSessionTimerChangesNeverFalseDown(t *testing.T) {
	ms := time.Millisecond
	for _, tc := range []struct {
		name    string
		delay   time.Duration
		lose    int
		loseOut int
		mult    uint8
	}{
		{"near", ms, 0, 0, 3},
		{"20 ms each way", 20 * ms, 0, 0, 3},
		{"first Finals lost", 20 * ms, 2, 0, 3},
		{"multiplier 1", 5 * ms, 0, 0, 1},
		{"one of ours lost", 20 * ms, 0, 1, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, q, now := upFor(t, time.Second, 50*ms, tc.delay, tc.mult)
			q.lose, q.loseOut = tc.lose, tc.loseOut
			now = q.run(t, s, now, 20*time.Second, map[time.Duration]time.Duration{
				0: 300 * ms, 301 * ms: 50 * ms, 8 * time.Second: time.Second, 8*time.Second + 50*ms: 100 * ms,
			})
			if s.polling {
				t.Fatal("still polling after 20 s")
			}
			if d, want := s.DetectTime(), time.Duration(tc.mult)*100*ms; d != want {
				t.Fatalf("detection %v, want %v (%d x the 100 ms last set)", d, want, tc.mult)
			}
			if tx := s.TxInterval(); tx != 100*ms {
				t.Fatalf("transmit interval %v, want the 100 ms last set", tx)
			}
		})
	}
}
