package lacp

import (
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"
)

// A sim is a set of aggregators joined by cables, driven by a clock the test
// owns. Nothing here sleeps: a ninety-second timeout takes microseconds.
type sim struct {
	t     *testing.T
	now   time.Time
	start time.Time
	aggs  []*Aggregator
	wires []*wire
	sent  []sentPDU
}

type end struct {
	agg  int
	port uint16
}

// A wire carries frames both ways between two ports. cut stops one direction
// (index 0: from a to b) while the link stays up, as a failed optic does.
type wire struct {
	a, b end
	cut  [2]bool
}

type sentPDU struct {
	at   time.Duration
	from end
	pdu  PDU
}

func newSim(t *testing.T) *sim {
	s := &sim{t: t, now: time.Unix(5000, 0)}
	s.start = s.now
	return s
}

// agg adds an aggregator with n members, IDs 0..n-1, links down.
func (s *sim) agg(cfg Config, n int) int {
	idx := len(s.aggs)
	if cfg.System == ([6]byte{}) {
		cfg.System = [6]byte{0x02, 0, 0, 0, 0, byte(idx + 1)}
	}
	if cfg.Key == 0 {
		cfg.Key = uint16(idx + 1)
	}
	a := New(cfg)
	for i := 0; i < n; i++ {
		a.AddPort(Port{ID: uint16(i), Number: uint16(i + 1), Priority: 32768,
			MAC: [6]byte{0x02, 0xaa, 0, 0, byte(idx), byte(i)}})
	}
	s.aggs = append(s.aggs, a)
	return idx
}

// cable joins two ports and brings both links up.
func (s *sim) cable(a int, ap uint16, b int, bp uint16) *wire {
	w := &wire{a: end{a, ap}, b: end{b, bp}}
	s.wires = append(s.wires, w)
	s.aggs[a].SetLink(ap, true, s.now)
	s.aggs[b].SetLink(bp, true, s.now)
	s.deliver()
	return w
}

// unplug takes both ends' links down and removes the cable.
func (s *sim) unplug(w *wire) {
	for i, x := range s.wires {
		if x == w {
			s.wires = append(s.wires[:i], s.wires[i+1:]...)
		}
	}
	s.aggs[w.a.agg].SetLink(w.a.port, false, s.now)
	s.aggs[w.b.agg].SetLink(w.b.port, false, s.now)
	s.deliver()
}

func (s *sim) deliver() {
	for quiet := false; !quiet; {
		quiet = true
		for ai, a := range s.aggs {
			for _, f := range a.Drain() {
				quiet = false
				from := end{ai, f.Port}
				if pdu, err := Parse(f.Data); err == nil {
					s.sent = append(s.sent, sentPDU{s.now.Sub(s.start), from, pdu})
				}
				for _, w := range s.wires {
					switch {
					case w.a == from && !w.cut[0]:
						s.aggs[w.b.agg].Receive(w.b.port, f.Data, s.now)
					case w.b == from && !w.cut[1]:
						s.aggs[w.a.agg].Receive(w.a.port, f.Data, s.now)
					}
				}
			}
		}
	}
}

// run advances the clock by d in 100 ms ticks.
func (s *sim) run(d time.Duration) {
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(100 * time.Millisecond)
		for _, a := range s.aggs {
			a.Advance(s.now)
		}
		s.deliver()
	}
}

func (s *sim) elapsed() time.Duration { return s.now.Sub(s.start) }

func (s *sim) want(agg int, collecting, distributing []uint16) {
	s.t.Helper()
	a := s.aggs[agg]
	if got := a.Collecting(); !sameIDs(got, collecting) {
		s.t.Errorf("at %v: aggregator %d collecting on %v, want %v\n%s", s.elapsed(), agg, got, collecting, s.dump(agg))
	}
	if got := a.Distributing(); !sameIDs(got, distributing) {
		s.t.Errorf("at %v: aggregator %d distributing on %v, want %v\n%s", s.elapsed(), agg, got, distributing, s.dump(agg))
	}
}

func sameIDs(a, b []uint16) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func (s *sim) dump(agg int) string {
	out := ""
	for _, st := range s.aggs[agg].Status() {
		out += fmt.Sprintf("  port %d link=%v rx=%v mux=%v %v actor=%v partner=%v %x key %d\n",
			st.ID, st.LinkUp, st.Rx, st.Mux, st.Selected, st.Actor.State, st.Partner.State, st.Partner.System, st.Partner.Key)
	}
	return out
}

// count returns how many LACPDUs an end sent in [from, to).
func (s *sim) count(e end, from, to time.Duration) int {
	n := 0
	for _, p := range s.sent {
		if p.from == e && p.at >= from && p.at < to {
			n++
		}
	}
	return n
}

func ids(n ...uint16) []uint16 { return n }

func TestTwoActiveEndsFormABundle(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.cable(a, 0, b, 0)
	s.cable(a, 1, b, 1)

	// Nothing carries traffic during the aggregate wait.
	s.run(1900 * time.Millisecond)
	s.want(a, nil, nil)
	s.want(b, nil, nil)
	s.run(600 * time.Millisecond)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(b, ids(0, 1), ids(0, 1))

	for _, st := range s.aggs[a].Status() {
		const up = Activity | Timeout | Aggregation | Synchronization | Collecting | Distributing
		if st.Actor.State != up || st.Partner.State != up {
			t.Errorf("port %d: actor %v partner %v, want both %v", st.ID, st.Actor.State, st.Partner.State, up)
		}
		if st.Partner.System != s.aggs[b].Config().System || st.Partner.Key != s.aggs[b].Config().Key {
			t.Errorf("port %d: partner %x key %d", st.ID, st.Partner.System, st.Partner.Key)
		}
		if st.Rx != RxCurrent || st.Mux != MuxDistributing || st.Selected != IsSelected {
			t.Errorf("port %d: rx %v mux %v %v", st.ID, st.Rx, st.Mux, st.Selected)
		}
	}

	// Settled, each link sends one LACPDU a second at the fast rate, and the
	// bundle stays up for as long as that goes on.
	from := s.elapsed()
	s.run(60 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	for _, e := range []end{{a, 0}, {a, 1}, {b, 0}, {b, 1}} {
		if n := s.count(e, from, s.elapsed()); n < 58 || n > 62 {
			t.Errorf("%v sent %d LACPDUs in 60 s at the fast rate, want about 60", e, n)
		}
	}
}

// A link never sends more than three LACPDUs in a second, however much
// changes at once.
func TestTransmitRateLimit(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.cable(a, 0, b, 0)
	s.cable(a, 1, b, 1)
	s.run(10 * time.Second)
	for _, e := range []end{{a, 0}, {a, 1}, {b, 0}, {b, 1}} {
		for from := time.Duration(0); from < 10*time.Second; from += 100 * time.Millisecond {
			if n := s.count(e, from, from+time.Second); n > maxTxPerSecond {
				t.Errorf("%v sent %d LACPDUs in the second from %v", e, n, from)
			}
		}
	}
}

func TestSlowRate(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{}, 1)
	b := s.agg(Config{}, 1)
	w := s.cable(a, 0, b, 0)
	s.run(5 * time.Second)
	s.want(a, ids(0), ids(0))
	from := s.elapsed()
	s.run(300 * time.Second)
	s.want(a, ids(0), ids(0))
	if n := s.count(end{a, 0}, from, s.elapsed()); n < 9 || n > 11 {
		t.Errorf("%d LACPDUs in 300 s at the slow rate, want 10", n)
	}

	// b goes silent with the link still up. At the slow rate a holds on for
	// 90 s, then expires, then gives up 3 s later.
	w.cut[1] = true
	cutAt := s.elapsed()
	s.run(59 * time.Second) // the last LACPDU was at most 30 s before the cut
	s.want(a, ids(0), ids(0))
	s.run(32 * time.Second)
	s.want(a, nil, nil)
	if st := s.aggs[a].Status()[0]; st.Rx != RxExpired && st.Rx != RxDefaulted {
		t.Errorf("%v after the cut: rx %v", s.elapsed()-cutAt, st.Rx)
	}
	s.run(4 * time.Second)
	if st := s.aggs[a].Status()[0]; st.Rx != RxDefaulted || st.Actor.State&Defaulted == 0 || st.Expiries != 1 {
		t.Errorf("rx %v actor %v expiries %d, want defaulted after one expiry", st.Rx, st.Actor.State, st.Expiries)
	}
}

// One direction of one link dies while both ends still see carrier. Link
// state cannot catch this; LACP is what does.
func TestSilentMemberIsRemovedAndComesBack(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.cable(a, 0, b, 0)
	w := s.cable(a, 1, b, 1)
	s.run(3 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))

	w.cut[1] = true // b to a on link 1
	s.run(2 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1)) // inside the 3 s timeout
	s.run(1500 * time.Millisecond)
	// a stopped hearing b on link 1 and takes the link out. b still hears a,
	// which now says "expired, not collecting", so b stops sending there at
	// once. b keeps accepting until a gives up on the link 3 s later and
	// drops out of sync: nothing is lost, since a sends nothing on it.
	s.want(a, ids(0), ids(0))
	s.want(b, ids(0, 1), ids(0))
	s.run(10 * time.Second)
	s.want(a, ids(0), ids(0))
	s.want(b, ids(0), ids(0))

	// Repaired. The link was detached, so it waits out the aggregate wait.
	w.cut[1] = false
	s.run(1500 * time.Millisecond)
	s.want(a, ids(0), ids(0))
	s.run(2 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(b, ids(0, 1), ids(0, 1))
}

func TestLinkDownAndUp(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.cable(a, 0, b, 0)
	w := s.cable(a, 1, b, 1)
	s.run(3 * time.Second)

	s.unplug(w)
	// Link down takes the member out at once: no timer.
	s.want(a, ids(0), ids(0))
	s.want(b, ids(0), ids(0))
	s.run(20 * time.Second)
	if n := s.count(end{a, 1}, s.elapsed()-19*time.Second, s.elapsed()); n != 0 {
		t.Errorf("%d LACPDUs sent on a link that is down", n)
	}

	// Back to the same partner: it rejoins on the first exchange, without
	// the aggregate wait.
	s.cable(a, 1, b, 1)
	s.run(500 * time.Millisecond)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(b, ids(0, 1), ids(0, 1))
}

func TestActivePassive(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 1)
	b := s.agg(Config{Fast: true, Passive: true}, 1)
	s.cable(a, 0, b, 0)
	s.run(3 * time.Second)
	s.want(a, ids(0), ids(0))
	s.want(b, ids(0), ids(0))
	if st := s.aggs[b].Status()[0]; st.Actor.State&Activity != 0 {
		t.Errorf("the passive end advertises activity: %v", st.Actor.State)
	}
}

// Two passive ends wait for each other forever, in silence.
func TestPassivePassiveStaysDown(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true, Passive: true}, 1)
	b := s.agg(Config{Fast: true, Passive: true}, 1)
	s.cable(a, 0, b, 0)
	s.run(120 * time.Second)
	s.want(a, nil, nil)
	s.want(b, nil, nil)
	if len(s.sent) != 0 {
		t.Errorf("%d LACPDUs sent between two passive ends", len(s.sent))
	}
}

// A member with no LACP partner (a switch port left in static mode, or
// nothing configured at all) never carries traffic.
func TestNoPartnerNoTraffic(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	s.aggs[a].SetLink(0, true, s.now)
	s.aggs[a].SetLink(1, true, s.now)
	s.run(30 * time.Second)
	s.want(a, nil, nil)
	for _, st := range s.aggs[a].Status() {
		if st.Rx != RxDefaulted || st.Selected != Unselected || st.Mux != MuxDetached {
			t.Errorf("port %d: rx %v %v mux %v", st.ID, st.Rx, st.Selected, st.Mux)
		}
	}
	// It keeps asking, once a second.
	if n := s.count(end{a, 0}, 10*time.Second, 30*time.Second); n < 19 || n > 21 {
		t.Errorf("%d LACPDUs in 20 s while looking for a partner, want 20", n)
	}
}

// Three members: two cabled to one switch, one to another by mistake. The
// bundle forms with the pair; the stray stays out, and says why.
func TestWrongPartnerIsStandby(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 3)
	b := s.agg(Config{Fast: true}, 2)
	c := s.agg(Config{Fast: true}, 1)
	// The stray is the FIRST member and comes up first: order must not decide.
	s.cable(a, 0, c, 0)
	s.run(3 * time.Second)
	s.want(a, ids(0), ids(0)) // alone, it is the bundle
	wb1 := s.cable(a, 1, b, 0)
	wb2 := s.cable(a, 2, b, 1)
	s.run(5 * time.Second)
	s.want(a, ids(1, 2), ids(1, 2))
	s.want(c, nil, nil)
	st := s.aggs[a].Status()
	if st[0].Selected != Standby || st[0].Rx != RxCurrent || st[0].Actor.State&Synchronization != 0 {
		t.Errorf("stray: %v rx %v actor %v, want standby, current, not in sync", st[0].Selected, st[0].Rx, st[0].Actor.State)
	}
	if st[0].Partner.System != s.aggs[c].Config().System {
		t.Errorf("stray partner %x", st[0].Partner.System)
	}

	// One of the pair fails: one link each. A tie stays where it is.
	s.unplug(wb1)
	s.run(5 * time.Second)
	s.want(a, ids(2), ids(2))
	// The other fails too: the stray is all that is left, and takes over.
	s.unplug(wb2)
	s.run(5 * time.Second)
	s.want(a, ids(0), ids(0))
	s.want(c, ids(0), ids(0))
	// The pair returns: two beat one.
	s.cable(a, 1, b, 0)
	s.cable(a, 2, b, 1)
	s.run(5 * time.Second)
	s.want(a, ids(1, 2), ids(1, 2))
	s.want(c, nil, nil)
}

// Two members cabled to each other. The LACPDUs that come back carry our own
// system ID, and are not a partner.
func TestLoopedMembers(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	s.cable(a, 0, a, 1)
	s.run(30 * time.Second)
	s.want(a, nil, nil)
	for _, st := range s.aggs[a].Status() {
		if st.RxLoop == 0 || st.RxPDUs != 0 {
			t.Errorf("port %d: %d looped, %d accepted", st.ID, st.RxLoop, st.RxPDUs)
		}
	}
}

// A partner port that refuses to aggregate is a bundle of one.
func TestIndividualPartnerPorts(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	s.aggs[a].SetLink(0, true, s.now)
	s.aggs[a].SetLink(1, true, s.now)
	partner := func(port uint16, sync bool) {
		st := s.aggs[a].Status()[port]
		p := PDU{
			Actor: Info{SystemPriority: 1, System: [6]byte{2, 9, 9, 9, 9, 9}, Key: 3, Port: port + 1,
				State: Activity | Timeout | Collecting | Distributing}, // no Aggregation bit
			Partner: st.Actor,
		}
		if sync {
			p.Actor.State |= Synchronization
		}
		s.aggs[a].Receive(port, p.AppendFrame(nil, [6]byte{2, 9, 9, 9, 9, byte(port)}), s.now)
	}
	for i := 0; i < 50; i++ {
		partner(0, true)
		partner(1, true)
		s.run(500 * time.Millisecond)
	}
	// Same system, same key, but individual: only one of them makes the bundle.
	s.want(a, ids(0), ids(0))
	if st := s.aggs[a].Status()[1]; st.Selected != Standby {
		t.Errorf("second individual port: %v", st.Selected)
	}
}

// A member is moved to another port of the same partner. It must go out of
// sync before it rejoins, so the partner sees it leave.
func TestRecabledMemberDetachesFirst(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 1)
	b := s.agg(Config{Fast: true}, 2)
	w := s.cable(a, 0, b, 0)
	s.run(3 * time.Second)
	s.want(a, ids(0), ids(0))

	// Swap the far end without a link-down on a (a patch panel move behind a
	// media converter).
	w.b = end{b, 1}
	s.aggs[b].SetLink(0, false, s.now)
	s.aggs[b].SetLink(1, true, s.now)
	mark := len(s.sent)
	s.run(1 * time.Second)
	s.want(a, nil, nil)
	sawOut := false
	for _, p := range s.sent[mark:] {
		if p.from == (end{a, 0}) && p.pdu.Actor.State&Synchronization == 0 {
			sawOut = true
		}
	}
	if !sawOut {
		t.Error("a never told the new partner port it was out of sync")
	}
	s.run(3 * time.Second)
	s.want(a, ids(0), ids(0))
	s.want(b, ids(1), ids(1))
}

// Collecting comes before distributing: we do not send on a link until the
// partner says it accepts frames from it.
func TestDistributingWaitsForPartnerCollecting(t *testing.T) {
	a := New(Config{System: [6]byte{2, 0, 0, 0, 0, 1}, Key: 1, Fast: true})
	a.AddPort(Port{ID: 0, Number: 1})
	now := time.Unix(100, 0)
	a.SetLink(0, true, now)
	partner := func(st State) {
		p := PDU{Actor: Info{System: [6]byte{2, 0, 0, 0, 0, 2}, Key: 5, Port: 1, State: st},
			Partner: a.Status()[0].Actor}
		a.Receive(0, p.AppendFrame(nil, [6]byte{2, 0, 0, 0, 0, 2}), now)
	}
	const base = Activity | Timeout | Aggregation
	for i := 0; i < 30; i++ {
		partner(base | Synchronization)
		now = now.Add(100 * time.Millisecond)
		a.Advance(now)
	}
	if c, d := a.Collecting(), a.Distributing(); len(c) != 1 || len(d) != 0 {
		t.Fatalf("partner in sync but not collecting: we collect on %v, distribute on %v; want [0] and nothing", c, d)
	}
	partner(base | Synchronization | Collecting)
	if d := a.Distributing(); len(d) != 1 {
		t.Fatalf("partner collecting: distributing on %v, want [0]", d)
	}
	// The partner stops collecting: we stop sending but keep accepting.
	partner(base | Synchronization)
	if c, d := a.Collecting(), a.Distributing(); len(c) != 1 || len(d) != 0 {
		t.Fatalf("partner stopped collecting: we collect on %v, distribute on %v", c, d)
	}
	// The partner goes out of sync: nothing.
	partner(base)
	if c, d := a.Collecting(), a.Distributing(); len(c) != 0 || len(d) != 0 {
		t.Fatalf("partner out of sync: we collect on %v, distribute on %v", c, d)
	}
}

// A partner that claims sync while holding a wrong picture of us (another
// system's ID in its partner fields) is not in sync with us.
func TestPartnerSyncNeedsItsViewOfUsToMatch(t *testing.T) {
	a := New(Config{System: [6]byte{2, 0, 0, 0, 0, 1}, Key: 1, Fast: true})
	a.AddPort(Port{ID: 0, Number: 1})
	now := time.Unix(100, 0)
	a.SetLink(0, true, now)
	for i := 0; i < 50; i++ {
		wrong := a.Status()[0].Actor
		wrong.System = [6]byte{2, 7, 7, 7, 7, 7}
		p := PDU{Actor: Info{System: [6]byte{2, 0, 0, 0, 0, 2}, Key: 5, Port: 1,
			State: Activity | Timeout | Aggregation | Synchronization | Collecting | Distributing}, Partner: wrong}
		a.Receive(0, p.AppendFrame(nil, [6]byte{2, 0, 0, 0, 0, 2}), now)
		now = now.Add(100 * time.Millisecond)
		a.Advance(now)
	}
	if c := a.Collecting(); len(c) != 0 {
		t.Errorf("collecting on %v from a partner that is in sync with someone else", c)
	}
	if st := a.Status()[0]; st.Mux != MuxAttached {
		t.Errorf("mux %v, want attached and waiting for the partner", st.Mux)
	}
}

func TestRemovePort(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.cable(a, 0, b, 0)
	s.cable(a, 1, b, 1)
	s.run(3 * time.Second)
	s.aggs[a].RemovePort(1)
	s.run(5 * time.Second)
	s.want(a, ids(0), ids(0))
	s.want(b, ids(0), ids(0))                                       // b's link 1 expired: nobody answers there
	s.aggs[a].Receive(1, PDU{}.AppendFrame(nil, [6]byte{2}), s.now) // unknown port: ignored
	s.aggs[a].SetLink(1, true, s.now)
}

// A commit that changes the rate or active/passive must not cost the bundle
// its traffic: the members tell the partner and stay in place.
func TestSetModeKeepsTheBundle(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.cable(a, 0, b, 0)
	s.cable(a, 1, b, 1)
	s.run(5 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))

	// held checks that neither end left the bundle at any tick of d.
	held := func(what string, d time.Duration) {
		t.Helper()
		for end := s.now.Add(d); s.now.Before(end); {
			s.run(100 * time.Millisecond)
			for _, x := range []int{a, b} {
				if got := s.aggs[x].Distributing(); !sameIDs(got, ids(0, 1)) {
					t.Fatalf("%s: at %v aggregator %d distributes on %v\n%s", what, s.elapsed(), x, got, s.dump(x))
				}
			}
		}
	}

	// Fast to slow. b hears it and sends every 30 s from then on, so a must
	// not still be holding b to the 3 s timeout.
	s.aggs[a].SetMode(false, false, s.now)
	s.deliver()
	from := s.elapsed()
	held("fast to slow", 100*time.Second)
	if st := s.aggs[a].Status()[0]; st.Actor.State&Timeout != 0 || st.Expiries != 0 {
		t.Errorf("after fast to slow: actor %v, %d expiries", st.Actor.State, st.Expiries)
	}
	if n := s.count(end{b, 0}, from+time.Second, s.elapsed()); n < 2 || n > 5 {
		t.Errorf("b sent %d LACPDUs in 99 s to a slow-rate partner, want 3 or 4", n)
	}

	// Slow to fast: b sends every second again, at once.
	s.aggs[a].SetMode(false, true, s.now)
	s.deliver()
	from = s.elapsed()
	held("slow to fast", 10*time.Second)
	if n := s.count(end{b, 0}, from, s.elapsed()); n < 9 || n > 12 {
		t.Errorf("b sent %d LACPDUs in 10 s to a fast-rate partner, want 10", n)
	}

	// Active to passive, with an active partner: nothing moves.
	s.aggs[a].SetMode(true, true, s.now)
	s.deliver()
	held("active to passive", 10*time.Second)
	if st := s.aggs[a].Status()[1]; st.Actor.State&Activity != 0 {
		t.Errorf("a passive member advertises activity: %v", st.Actor.State)
	}
	if got := s.aggs[a].Config(); !got.Passive || !got.Fast {
		t.Errorf("Config() = %+v after SetMode(true, true)", got)
	}

	// Both passive: they fall silent, and a silent bundle does not last.
	s.aggs[b].SetMode(true, true, s.now)
	s.deliver()
	s.run(10 * time.Second)
	s.want(a, nil, nil)
	s.want(b, nil, nil)

	// One end active again brings it back.
	s.aggs[b].SetMode(false, true, s.now)
	s.deliver()
	s.run(5 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(b, ids(0, 1), ids(0, 1))
}

// A router that is stopping says so. The partner takes the links out of use
// when it reads that, not when its timeout runs out.
func TestLeave(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{}, 3) // slow rate: the partner's timeout is 90 s
	b := s.agg(Config{}, 3)
	s.cable(a, 0, b, 0)
	s.cable(a, 1, b, 1) // a's port 2 has no link
	s.run(40 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(b, ids(0, 1), ids(0, 1))

	// The transmit limit is used up on both links: Leave sends all the same.
	for _, p := range s.aggs[a].ports {
		p.txWindow, p.txInWindow = s.now, maxTxPerSecond
	}
	before, at := len(s.sent), s.elapsed()
	s.aggs[a].Leave(s.now)
	s.deliver()
	s.want(a, nil, nil)
	s.want(b, nil, nil) // in the same instant: no timer was involved
	var said []sentPDU
	for _, p := range s.sent[before:] {
		if p.from.agg == a {
			said = append(said, p)
		}
	}
	if len(said) != 2 || said[0].from.port != 0 || said[1].from.port != 1 {
		t.Fatalf("Leave sent %d LACPDUs (%v), want one on each of ports 0 and 1", len(said), said)
	}
	for _, p := range said {
		if p.pdu.Actor.State&(Synchronization|Collecting|Distributing) != 0 {
			t.Errorf("port %d left saying %v, want out of sync, not collecting, not distributing", p.from.port, p.pdu.Actor.State)
		}
		if p.pdu.Actor.State&Aggregation == 0 || p.pdu.Actor.System != s.aggs[a].Config().System {
			t.Errorf("port %d: the leaving LACPDU is not from this bundle: %+v", p.from.port, p.pdu.Actor)
		}
	}

	// It stays left: b keeps talking, and neither that nor the clock brings
	// a back or makes it say another word.
	s.run(200 * time.Second)
	s.want(a, nil, nil)
	s.want(b, nil, nil)
	if n := s.count(end{a, 0}, at+time.Millisecond, s.elapsed()+time.Second) + s.count(end{a, 1}, at+time.Millisecond, s.elapsed()+time.Second); n != 0 {
		t.Errorf("%d LACPDUs sent after Leave", n)
	}
	for _, st := range s.aggs[a].Status() {
		if st.Mux != MuxDetached || st.Selected != Unselected {
			t.Errorf("port %d after Leave: %v, %v", st.ID, st.Mux, st.Selected)
		}
	}
	s.aggs[a].Leave(s.now)
	if f := s.aggs[a].Drain(); len(f) != 0 {
		t.Errorf("a second Leave sent %d frames", len(f))
	}
}

// What Leave saves: a router that stops without a word is sent traffic for
// the rest of the partner's timeout.
func TestStoppingWithoutLeave(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{}, 2)
	b := s.agg(Config{}, 2)
	w0 := s.cable(a, 0, b, 0)
	w1 := s.cable(a, 1, b, 1)
	s.run(40 * time.Second)
	s.want(b, ids(0, 1), ids(0, 1))
	w0.cut[0], w1.cut[0] = true, true // a is gone; the links stay up
	s.run(55 * time.Second)
	s.want(b, ids(0, 1), ids(0, 1)) // still sending to it
	s.run(40 * time.Second)
	s.want(b, nil, nil)
}

// Two passive ends were saying nothing, and say nothing on the way out.
func TestLeavePassivePassive(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true, Passive: true}, 1)
	b := s.agg(Config{Fast: true, Passive: true}, 1)
	s.cable(a, 0, b, 0)
	s.run(5 * time.Second)
	s.aggs[a].Leave(s.now)
	s.deliver()
	if len(s.sent) != 0 {
		t.Errorf("%d LACPDUs sent between two passive ends", len(s.sent))
	}
}

// A member taken out of a running bundle says so on its link, so the partner
// stops sending there at once and not when its timeout runs out (90 s here).
func TestRemovePortTellsThePartner(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{}, 2) // slow rate
	b := s.agg(Config{}, 2)
	s.cable(a, 0, b, 0)
	s.cable(a, 1, b, 1)
	s.run(40 * time.Second)
	s.want(b, ids(0, 1), ids(0, 1))

	// The transmit limit is used up: the goodbye goes out all the same.
	for _, p := range s.aggs[a].ports {
		p.txWindow, p.txInWindow = s.now, maxTxPerSecond
	}
	before := len(s.sent)
	s.aggs[a].RemovePort(1)
	s.deliver()
	s.want(a, ids(0), ids(0))
	s.want(b, ids(0), ids(0)) // in the same instant: no timer was involved
	var said []sentPDU
	for _, p := range s.sent[before:] {
		if p.from == (end{a, 1}) {
			said = append(said, p)
		}
	}
	if len(said) != 1 {
		t.Fatalf("the removed port sent %d LACPDUs, want 1", len(said))
	}
	if st := said[0].pdu.Actor.State; st&(Synchronization|Collecting|Distributing) != 0 {
		t.Errorf("the removed port left saying %v, want out of sync", st)
	}
	// The member that stays is not disturbed, then or later.
	s.run(100 * time.Second)
	s.want(a, ids(0), ids(0))
	s.want(b, ids(0), ids(0))
}

// A removed member that was saying nothing (its link is down) says nothing.
func TestRemovePortLinkDownIsSilent(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.cable(a, 0, b, 0)
	w := s.cable(a, 1, b, 1)
	s.run(4 * time.Second)
	s.unplug(w)
	s.aggs[a].Drain()
	s.aggs[a].RemovePort(1)
	if f := s.aggs[a].Drain(); len(f) != 0 {
		t.Errorf("removing a member whose link is down sent %d frames", len(f))
	}
}

// Below min-links the bundle is held out of sync on every link, so the
// partner stops sending on the links that are left. Both ends may ask for it:
// neither waits for the other.
func TestMinLinks(t *testing.T) {
	for _, both := range []bool{false, true} {
		t.Run(fmt.Sprintf("both=%v", both), func(t *testing.T) {
			s := newSim(t)
			a := s.agg(Config{Fast: true}, 2)
			b := s.agg(Config{Fast: true}, 2)
			s.aggs[a].SetMinLinks(2, s.now)
			if both {
				s.aggs[b].SetMinLinks(2, s.now)
			}
			s.cable(a, 0, b, 0)
			w := s.cable(a, 1, b, 1)
			s.run(4 * time.Second)
			s.want(a, ids(0, 1), ids(0, 1))
			s.want(b, ids(0, 1), ids(0, 1))
			if s.aggs[a].BelowMinLinks() {
				t.Fatal("below min-links with both links in the bundle")
			}

			s.unplug(w)
			s.run(200 * time.Millisecond)
			s.want(a, nil, nil)
			s.want(b, nil, nil) // told, on the link that is left
			if !s.aggs[a].BelowMinLinks() {
				t.Error("BelowMinLinks is false with one link of two")
			}
			st := s.aggs[a].Status()[0]
			if st.Selected != Standby || st.Actor.State&Synchronization != 0 || st.Rx != RxCurrent {
				t.Errorf("the surviving link: %v, flags %v, rx %v; want standby, out of sync, still hearing the partner", st.Selected, st.Actor.State, st.Rx)
			}
			s.run(60 * time.Second)
			s.want(a, nil, nil)
			s.want(b, nil, nil)

			s.cable(a, 1, b, 1)
			s.run(4 * time.Second)
			s.want(a, ids(0, 1), ids(0, 1))
			s.want(b, ids(0, 1), ids(0, 1))
			if s.aggs[a].BelowMinLinks() {
				t.Error("still below min-links with both links back")
			}

			// Lowering it on a running bundle that is below takes effect at once.
			s.unplug(s.wires[len(s.wires)-1])
			s.run(time.Second)
			s.want(a, nil, nil)
			s.aggs[a].SetMinLinks(1, s.now)
			s.aggs[b].SetMinLinks(0, s.now)
			s.run(time.Second)
			s.want(a, ids(0), ids(0))
			s.want(b, ids(0), ids(0))
		})
	}
}

// A link whose partner has gone silent does not count toward min-links.
func TestMinLinksCountsOnlyLinksThatHearThePartner(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.aggs[a].SetMinLinks(2, s.now)
	s.cable(a, 0, b, 0)
	w := s.cable(a, 1, b, 1)
	s.run(4 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	w.cut[1] = true // b's LACPDUs stop arriving on a's port 1; the link stays up
	s.run(3500 * time.Millisecond)
	s.want(a, nil, nil)
	s.want(b, nil, nil)
}

// Marker requests are answered three a second, and answering them delays no
// LACPDU.
func TestMarkerAnswersAreLimited(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 1)
	b := s.agg(Config{Fast: true}, 1)
	s.cable(a, 0, b, 0)
	s.run(4 * time.Second)
	s.want(a, ids(0), ids(0))
	req := make([]byte, 60)
	copy(req, SlowProtocolsMAC[:])
	req[12], req[13] = 0x88, 0x09
	req[14], req[15], req[16], req[17] = SubtypeMarker, 1, markerInfo, markerInfoLen
	if _, ok := MarkerResponse(req, [6]byte{2}); !ok {
		t.Fatal("the test's marker request is not one")
	}
	s.aggs[a].Drain()
	for i := 0; i < 50; i++ {
		s.aggs[a].Receive(0, req, s.now)
	}
	if n := len(s.aggs[a].Drain()); n != maxTxPerSecond {
		t.Errorf("50 marker requests in one instant got %d answers, want %d", n, maxTxPerSecond)
	}
	before := len(s.sent)
	s.run(1100 * time.Millisecond)
	n := 0
	for _, p := range s.sent[before:] {
		if p.from == (end{a, 0}) {
			n++
		}
	}
	if n == 0 {
		t.Error("no LACPDU left in the second after the marker flood")
	}
}

// standbyPartner is a partner with two ports that answers every 100 ms and
// keeps its second port out of sync while standby is set: a switch that has
// put the link in standby (a maximum of one active link, say), and goes on
// sending current LACPDUs on it.
type standbyPartner struct {
	a       *Aggregator
	now     time.Time
	standby bool
}

func (sp *standbyPartner) run(d time.Duration) {
	sys := [6]byte{2, 0, 0, 0, 0, 2}
	for end := sp.now.Add(d); sp.now.Before(end); {
		for i, st := range sp.a.Status() {
			flags := Activity | Timeout | Aggregation | Synchronization
			if i == 1 && sp.standby {
				flags &^= Synchronization
			} else if st.Actor.State&Synchronization != 0 {
				flags |= Collecting | Distributing
			}
			p := PDU{Actor: Info{System: sys, Key: 5, Port: uint16(i + 1), State: flags}, Partner: st.Actor}
			sp.a.Receive(uint16(i), p.AppendFrame(nil, sys), sp.now)
		}
		sp.now = sp.now.Add(100 * time.Millisecond)
		sp.a.Advance(sp.now)
		sp.a.Drain()
	}
}

// A partner that keeps one of two links out of sync, while both stay current,
// leaves a min-links 2 bundle with one usable link. The bundle must say so on
// the good link too: otherwise the partner goes on sending there to a bond
// that sends nothing back.
func TestMinLinksCountsOutALinkThePartnerHoldsBack(t *testing.T) {
	a := New(Config{System: [6]byte{2, 0, 0, 0, 0, 1}, Key: 1, Fast: true})
	a.AddPort(Port{ID: 0, Number: 1})
	a.AddPort(Port{ID: 1, Number: 2})
	sp := &standbyPartner{a: a, now: time.Unix(100, 0)}
	a.SetMinLinks(2, sp.now)
	a.SetLink(0, true, sp.now)
	a.SetLink(1, true, sp.now)
	sp.run(5 * time.Second)
	if c, d := a.Collecting(), a.Distributing(); len(c) != 2 || len(d) != 2 || a.BelowMinLinks() {
		t.Fatalf("both links in sync: collecting %v, distributing %v, below %v", c, d, a.BelowMinLinks())
	}

	sp.standby = true
	// Briefly out of sync is what every renegotiation looks like: no verdict yet.
	sp.run(RefuseWait - time.Second)
	if a.BelowMinLinks() {
		t.Fatalf("below min-links %v after the partner held a link back, before RefuseWait", RefuseWait-time.Second)
	}
	sp.run(2 * time.Second)
	if !a.BelowMinLinks() {
		t.Fatal("the partner holds one of two links out of sync and the bundle is not below min-links 2")
	}
	if all := a.Status(); all[0].HeldBack || !all[1].HeldBack {
		t.Errorf("HeldBack is %v on the good link and %v on the one the partner holds back", all[0].HeldBack, all[1].HeldBack)
	}
	st := a.Status()[0]
	if st.Actor.State&(Synchronization|Collecting|Distributing) != 0 {
		t.Errorf("the good link still tells the partner %v; want out of sync, so the partner stops sending", st.Actor.State)
	}
	// It stays so: saying "out of sync" ourselves does not undo the verdict.
	sp.run(60 * time.Second)
	if !a.BelowMinLinks() || len(a.Collecting()) != 0 {
		t.Errorf("a minute on: below %v, collecting %v; want held", a.BelowMinLinks(), a.Collecting())
	}

	// The partner takes the link back in: the bundle forms again.
	sp.standby = false
	sp.run(5 * time.Second)
	if c, d := a.Collecting(), a.Distributing(); len(c) != 2 || len(d) != 2 || a.BelowMinLinks() {
		t.Errorf("the partner's link back in sync: collecting %v, distributing %v, below %v", c, d, a.BelowMinLinks())
	}
}

// Two ends that both ask for min-links, and each counts out a link the other
// holds back, do not wait for each other for ever: an end that is below says
// "out of sync" itself, and that is no verdict on the other end.
func TestMinLinksBothEndsRecover(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	s.aggs[a].SetMinLinks(2, s.now)
	s.aggs[b].SetMinLinks(2, s.now)
	s.cable(a, 0, b, 0)
	w := s.cable(a, 1, b, 1)
	s.run(5 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(b, ids(0, 1), ids(0, 1))
	// a stops hearing b on one link; b hears a on both and is told on both.
	w.cut[1] = true
	s.run(30 * time.Second)
	s.want(a, nil, nil)
	s.want(b, nil, nil)
	// a is out of sync on every link, which is no link held back: b keeps
	// offering its own, so a has something to come back to.
	if s.aggs[b].BelowMinLinks() {
		t.Error("b counts out links of a partner that is out of sync on all of them")
	}
	w.cut[1] = false
	s.run(10 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(b, ids(0, 1), ids(0, 1))
	// And many times over, cut at every phase of the two ends' timers.
	for i := 0; i < 40; i++ {
		w.cut[i%2] = true
		s.run(time.Duration(3000+i*700) * time.Millisecond)
		w.cut[i%2] = false
		s.run(12 * time.Second)
		if c, d := s.aggs[a].Collecting(), s.aggs[b].Distributing(); len(c) != 2 || len(d) != 2 {
			t.Fatalf("round %d: after the cut healed a collects on %v, b distributes on %v\n%s\n%s", i, c, d, s.dump(a), s.dump(b))
		}
	}
}

// Two ends at the slow rate, both with min-links 2. One link loses its LACPDUs
// in both directions while the bundle forms, carrier up, then delivers again.
// What each end last heard there is from before the other said "in sync":
// that is no refusal, and counting the link out on it leaves both ends
// waiting for the other for good, as each says "out of sync" while it is below.
func TestMinLinksSlowEndsDoNotLockEachOtherOut(t *testing.T) {
	for _, from := range []time.Duration{500 * time.Millisecond, time.Second, 1500 * time.Millisecond, 2 * time.Second, 2500 * time.Millisecond} {
		s := newSim(t)
		a := s.agg(Config{}, 2)
		b := s.agg(Config{}, 2)
		s.aggs[a].SetMinLinks(2, s.now)
		s.aggs[b].SetMinLinks(2, s.now)
		s.cable(a, 0, b, 0)
		w := s.cable(a, 1, b, 1)
		s.run(from)
		w.cut = [2]bool{true, true}
		s.run(9 * time.Second)
		w.cut = [2]bool{}
		s.run(2 * SlowPeriodic)
		if c, d := s.aggs[a].Collecting(), s.aggs[b].Distributing(); len(c) != 2 || len(d) != 2 {
			t.Errorf("LACPDUs lost from %v for 9 s: a minute after they flow again a collects on %v, b distributes on %v\n%s\n%s",
				from, c, d, s.dump(a), s.dump(b))
		}
	}
}

// A partner without min-links that no longer hears this end on one link
// (one direction of it lost, carrier up) drops that link and carries on with
// the other. This end hears the partner on both and must not go on saying
// "in sync" on the good one with too few links to send on.
func TestMinLinksCountsOutALinkThePartnerCannotHearUsOn(t *testing.T) {
	for _, fast := range []bool{true, false} {
		s := newSim(t)
		a := s.agg(Config{Fast: fast}, 2)
		b := s.agg(Config{Fast: fast}, 2)
		s.aggs[a].SetMinLinks(2, s.now)
		s.cable(a, 0, b, 0)
		w := s.cable(a, 1, b, 1)
		s.run(5 * time.Second)
		s.want(a, ids(0, 1), ids(0, 1))
		w.cut[0] = true // a to b
		s.run(2*LongTimeout + 2*SlowPeriodic)
		if !s.aggs[a].BelowMinLinks() || !s.aggs[a].Status()[1].HeldBack {
			t.Errorf("fast=%v: b dropped a link it cannot hear a on; a is below %v, held back %v\n%s\n%s",
				fast, s.aggs[a].BelowMinLinks(), s.aggs[a].Status()[1].HeldBack, s.dump(a), s.dump(b))
		}
		s.want(a, nil, nil)
		s.want(b, nil, nil)
		w.cut[0] = false
		s.run(2 * SlowPeriodic)
		s.want(a, ids(0, 1), ids(0, 1))
		s.want(b, ids(0, 1), ids(0, 1))
	}
}

// Whatever was lost and when, two ends whose links all deliver again form
// the bundle again. Losses are per direction and per link, at random times,
// with min-links on one end or both, at either rate.
func TestMinLinksAlwaysRecoversOnceLACPDUsFlow(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for round := 0; round < 400; round++ {
		s := newSim(t)
		fast := round%2 == 0
		n := 2 + round%2
		a := s.agg(Config{Fast: fast}, n)
		b := s.agg(Config{Fast: rng.Intn(2) == 0}, n)
		s.aggs[a].SetMinLinks(n, s.now)
		if rng.Intn(3) != 0 {
			s.aggs[b].SetMinLinks(n, s.now)
		}
		var ws []*wire
		for i := 0; i < n; i++ {
			ws = append(ws, s.cable(a, uint16(i), b, uint16(i)))
		}
		var log []string
		for step, steps := 0, 3+rng.Intn(12); step < steps; step++ {
			w, dir := ws[rng.Intn(n)], rng.Intn(2)
			w.cut[dir] = rng.Intn(3) != 0
			d := time.Duration(100+rng.Intn(12000)) * time.Millisecond
			if rng.Intn(6) == 0 {
				d += time.Duration(rng.Intn(100)) * time.Second
			}
			log = append(log, fmt.Sprintf("link %d dir %d cut=%v for %v", w.a.port, dir, w.cut[dir], d))
			s.run(d)
		}
		for _, w := range ws {
			w.cut = [2]bool{}
		}
		s.run(LongTimeout + 2*SlowPeriodic + 10*time.Second)
		if c, d := s.aggs[a].Collecting(), s.aggs[b].Distributing(); len(c) != n || len(d) != n {
			t.Fatalf("round %d: with every link delivering again a collects on %v, b distributes on %v\n%s\n%s\n%s",
				round, c, d, strings.Join(log, "\n"), s.dump(a), s.dump(b))
		}
	}
}

// Two of three links have their return strands crossed: a1 and a2 send to b1
// and b2, but b1's light reaches a2 and b2's reaches a1. Both ends hear fresh
// LACPDUs on every link, and on the crossed ones the partner names another
// port of ours: those links never come into sync, and must not be counted as
// if they might. Otherwise the end with min-links 3 keeps offering link 0
// while it sends nothing for being below, and the other end, needing one
// link, sends into a bundle that has no way back. An end sends when it
// distributes on at least its min-links (the runner holds it otherwise):
// both ends must send, or neither.
func TestMinLinksCrossedReturnStrands(t *testing.T) {
	for _, minB := range []int{1, 3} {
		t.Run(fmt.Sprintf("minB=%d", minB), func(t *testing.T) {
			s := newSim(t)
			a := s.agg(Config{Fast: true}, 3)
			b := s.agg(Config{Fast: true}, 3)
			s.aggs[a].SetMinLinks(3, s.now)
			s.aggs[b].SetMinLinks(minB, s.now)
			s.cable(a, 0, b, 0)
			w1 := s.cable(a, 1, b, 1)
			w2 := s.cable(a, 2, b, 2)
			w1.cut[1], w2.cut[1] = true, true // b1 and b2 no longer reach a1 and a2 ...
			x1 := &wire{a: end{b, 1}, b: end{a, 2}, cut: [2]bool{false, true}}
			x2 := &wire{a: end{b, 2}, b: end{a, 1}, cut: [2]bool{false, true}}
			s.wires = append(s.wires, x1, x2) // ... they reach a2 and a1
			s.run(15 * time.Second)
			flips, was := 0, s.aggs[a].BelowMinLinks()
			for i := 0; i < 600; i++ { // a minute, every 100 ms
				s.run(100 * time.Millisecond)
				ad, bd := s.aggs[a].Distributing(), s.aggs[b].Distributing()
				if sendA, sendB := len(ad) >= 3, len(bd) >= minB; sendA || sendB {
					t.Fatalf("at %v: a distributes on %v (min-links 3), b on %v (min-links %d): one end sends into a bundle the other has given up\n%s\n%s",
						s.elapsed(), ad, bd, minB, s.dump(a), s.dump(b))
				}
				if now := s.aggs[a].BelowMinLinks(); now != was {
					flips, was = flips+1, now
				}
			}
			// With min-links 3 at both ends, whichever latches first goes
			// below, is in sync nowhere, and so releases the other: the
			// verdict comes and goes while neither end sends. Only the end
			// that needs one link keeps the other's verdict standing.
			if minB == 1 && (!s.aggs[a].BelowMinLinks() || flips != 0) {
				t.Errorf("a: below min-links %v, changed %d times; want below, steadily\n%s", s.aggs[a].BelowMinLinks(), flips, s.dump(a))
			}
			// The strands put right: the bundle forms on all three.
			s.wires = s.wires[:len(s.wires)-2]
			w1.cut[1], w2.cut[1] = false, false
			s.run(20 * time.Second)
			s.want(a, ids(0, 1, 2), ids(0, 1, 2))
			s.want(b, ids(0, 1, 2), ids(0, 1, 2))
		})
	}
}

// Two working bundles, A-B and C-D, two links each. At the patch panel the
// strands from A's and C's second ports are swapped: A's reaches D, C's
// reaches B, while B's and D's still reach A and C. Every port hears fresh
// LACPDUs, but A's second link hears B naming C as its partner there. That
// is a refusal like any other: A, needing two links, must count the link out
// and stop offering the first, or B (needing one) sends into a bundle that
// sends nothing back.
func TestMinLinksStrandsCrossedBetweenBundles(t *testing.T) {
	s := newSim(t)
	a := s.agg(Config{Fast: true}, 2)
	b := s.agg(Config{Fast: true}, 2)
	c := s.agg(Config{Fast: true}, 2)
	d := s.agg(Config{Fast: true}, 2)
	s.aggs[a].SetMinLinks(2, s.now)
	s.aggs[b].SetMinLinks(1, s.now)
	s.cable(a, 0, b, 0)
	ab := s.cable(a, 1, b, 1)
	s.cable(c, 0, d, 0)
	cd := s.cable(c, 1, d, 1)
	s.run(5 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(c, ids(0, 1), ids(0, 1))

	// The swap: carrier stays up everywhere.
	ab.cut, cd.cut = [2]bool{true, false}, [2]bool{true, false} // b1->a1 and d1->c1 stay
	ax := &wire{a: end{a, 1}, b: end{d, 1}, cut: [2]bool{false, true}}
	cx := &wire{a: end{c, 1}, b: end{b, 1}, cut: [2]bool{false, true}}
	s.wires = append(s.wires, ax, cx)
	s.run(10 * time.Second)
	for i := 0; i < 600; i++ { // a minute, every 100 ms
		s.run(100 * time.Millisecond)
		ad, bd := s.aggs[a].Distributing(), s.aggs[b].Distributing()
		if sendA, sendB := len(ad) >= 2, len(bd) >= 1; sendA != sendB {
			t.Fatalf("at %v: a distributes on %v (min-links 2), b on %v (min-links 1): one end sends into a bundle the other has given up\n%s\n%s",
				s.elapsed(), ad, bd, s.dump(a), s.dump(b))
		}
	}
	if !s.aggs[a].BelowMinLinks() {
		t.Errorf("a is not below min-links with one usable link of two\n%s", s.dump(a))
	}

	// Put back: both bundles form on both links.
	s.wires = s.wires[:len(s.wires)-2]
	ab.cut, cd.cut = [2]bool{}, [2]bool{}
	s.run(20 * time.Second)
	s.want(a, ids(0, 1), ids(0, 1))
	s.want(b, ids(0, 1), ids(0, 1))
	s.want(c, ids(0, 1), ids(0, 1))
	s.want(d, ids(0, 1), ids(0, 1))
}
