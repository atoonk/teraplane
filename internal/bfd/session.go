package bfd

import (
	"math/rand/v2"
	"time"
)

// jitter draws in [0, 1) the share of the transmit interval kept beyond its
// floor (RFC 5880 6.8.7). Tests replace it.
var jitter = rand.Float64

// slow is the floor on Desired Min TX while the session is not Up (6.8.3).
const slow = time.Second

// Params are what the session's clients ask for.
type Params struct {
	Interval   time.Duration // Desired Min TX once Up, and Required Min RX
	Multiplier uint8
}

// Session is one asynchronous-mode BFD session (RFC 5880 6.8). Like the DHCP
// client it owns no socket and no clock: the caller hands it received
// packets, already demultiplexed and TTL-checked, and the time; it sends what
// Packets returns and calls Advance again at Wake. Not safe for concurrent use.
type Session struct {
	p                  Params
	myDisc, yourDisc   uint32
	state, remoteState State
	diag               Diag
	remoteTx, remoteRx time.Duration // the peer's Desired Min TX and Required Min RX
	remoteMult         uint8
	tx, rx             time.Duration // in force: transmit floor and detection's Required Min RX
	txAnnounced        time.Duration // sent; above tx while a slower rate awaits the Final
	rxAnnounced        time.Duration // the Required Min RX sent: the outstanding Poll's while polling
	polling            bool
	// pending: Params changed while a Poll was out. One Poll at a time (RFC
	// 5880 6.5): the Final applies what that Poll announced, and a new Poll
	// for the change follows it.
	pending bool
	// pollSent: the outstanding Poll has left at least once. A Final before
	// that answers an earlier Poll (one sent twice is answered twice), not
	// this one, which the peer has not seen.
	pollSent         bool
	nextTx, detectAt time.Time
	out              []Packet
	downs            uint64
	failed           bool
	lastDetect       time.Duration
	shutdown         bool
	shutdownAt       time.Time
}

// NewSession returns a Down session whose first packet is due at now.
func NewSession(myDisc uint32, p Params, now time.Time) *Session {
	s := &Session{p: p, myDisc: myDisc, state: StateDown, remoteState: StateDown,
		remoteRx: time.Microsecond, // RFC 5880 6.8.1 initial value
		rx:       p.Interval, lastDetect: 3 * slow, nextTx: now}
	s.slow()
	return s
}

func (s *Session) State() State       { return s.state }
func (s *Session) RemoteState() State { return s.remoteState }
func (s *Session) Diag() Diag         { return s.diag }
func (s *Session) Downs() uint64      { return s.downs }

// LastDownFailed says the last Up -> Down was a failure: the detection timer,
// or the peer saying Down (it detected us). The peer's AdminDown is not one:
// a client with liveness detection of its own (BGP, its hold timer) takes no
// action on it (RFC 5882 3.2, 4.2).
func (s *Session) LastDownFailed() bool { return s.failed }

// Usable is Up: what a client without liveness detection of its own (a static
// route) may use. AdminDown, ours or the peer's, is Down for such a client
// (RFC 5882 3.2): it says nothing of the path, and a peer that said it and
// then went silent would otherwise keep a dead path in use for good.
func (s *Session) Usable() bool { return s.state == StateUp }

// TxInterval is the transmit interval before jitter.
func (s *Session) TxInterval() time.Duration { return max(s.tx, s.remoteRx) }

// DetectTime is the peer's Detect Mult times the slower of what we accept and
// what it sends at; 0 before the peer was heard.
func (s *Session) DetectTime() time.Duration {
	return time.Duration(s.remoteMult) * max(s.rx, s.remoteTx)
}

// Packets drains the packets to send.
func (s *Session) Packets() []Packet {
	out := s.out
	s.out = nil
	return out
}

// Wake is the next instant Advance has work; zero is none.
func (s *Session) Wake() time.Time {
	w := s.nextTx
	if s.running() && (w.IsZero() || s.detectAt.Before(w)) {
		w = s.detectAt
	}
	return w
}

func (s *Session) running() bool { return s.state == StateInit || s.state == StateUp }

// slow puts the transmit rate back to the not-Up floor at once.
// Out of Up every timer applies at once, Required Min RX included: what is
// announced is what detection uses, a change that waited for a Final too.
func (s *Session) slow() {
	s.tx = max(slow, s.p.Interval)
	s.txAnnounced, s.polling, s.pollSent = s.tx, false, false
	s.rx, s.rxAnnounced, s.pending = s.p.Interval, s.p.Interval, false
}

// Advance fires the detection timer and the periodic transmission.
func (s *Session) Advance(now time.Time) {
	if s.running() && !now.Before(s.detectAt) {
		s.down(DiagTimeExpired)
		s.yourDisc, s.remoteState = 0, StateDown
	}
	if !s.nextTx.IsZero() && !now.Before(s.nextTx) {
		s.out = append(s.out, s.packet(s.polling, false))
		s.pollSent = s.pollSent || s.polling
		s.schedule(now)
	}
}

// schedule sets the next periodic packet; a peer asking for a Required Min RX
// of 0 gets none (6.8.7), only answers to its polls.
func (s *Session) schedule(now time.Time) {
	if s.remoteRx == 0 {
		s.nextTx = time.Time{}
		return
	}
	f := 0.75 + 0.25*jitter()
	if s.p.Multiplier == 1 {
		f = 0.75 + 0.15*jitter()
	}
	s.nextTx = now.Add(time.Duration(float64(s.TxInterval()) * f))
}

// pullIn reschedules after a faster rate, keeping an earlier planned packet.
func (s *Session) pullIn(now time.Time) {
	old := s.nextTx
	s.schedule(now)
	if !old.IsZero() && !s.nextTx.IsZero() && old.Before(s.nextTx) {
		s.nextTx = old
	}
}

func (s *Session) packet(poll, final bool) Packet {
	tx := s.txAnnounced
	if s.state == StateAdminDown {
		// RFC 5880 6.8.3: 1 s at least, announced only; the AdminDown copies
		// keep the rate the peer's detection expects.
		tx = max(tx, slow)
	}
	return Packet{Diag: s.diag, State: s.state, Poll: poll, Final: final,
		DetectMult: s.p.Multiplier, MyDisc: s.myDisc, YourDisc: s.yourDisc,
		DesiredMinTx: tx, RequiredMinRx: s.rxAnnounced}
}

// down leaves Init or Up for Down; Downs and LastDownFailed count Up only.
// Every Up -> Down is a failure until the caller says otherwise.
func (s *Session) down(d Diag) {
	if s.state == StateUp {
		s.downs++
		s.failed = true
	}
	s.state, s.diag = StateDown, d
	s.slow()
}

// Receive applies a packet from the peer (RFC 5880 6.8.6).
func (s *Session) Receive(p Packet, now time.Time) {
	// 6.8.6 tests the packet's State: a peer that restarted says Down with
	// no Your Discriminator, and must still be heard.
	if p.YourDisc == 0 && p.State != StateDown && p.State != StateAdminDown ||
		p.YourDisc != 0 && p.YourDisc != s.myDisc || s.state == StateAdminDown {
		return
	}
	s.remoteState = p.State
	// A faster Desired Min TX announced in a Poll, or in a Final (FRR does),
	// may not be the peer's rate yet: its own Poll may still be out. Detection
	// follows it once a plain packet confirms it.
	if !p.Poll && !p.Final || p.DesiredMinTx > s.remoteTx {
		s.remoteTx = p.DesiredMinTx
	}
	faster := p.RequiredMinRx < s.remoteRx
	s.remoteRx, s.remoteMult = p.RequiredMinRx, p.DetectMult
	if faster || s.nextTx.IsZero() {
		s.pullIn(now)
	}
	if p.Final && s.polling && s.pollSent {
		// What the Poll announced is in force; a change made since gets its
		// own Poll now.
		s.polling = false
		s.tx, s.rx = s.txAnnounced, s.rxAnnounced
		if s.pending {
			s.pending = false
			s.setRates(now)
		}
	}

	switch {
	case p.State == StateAdminDown:
		wasUp := s.state == StateUp
		if s.state != StateDown {
			s.down(DiagNeighborDown)
		}
		if wasUp {
			s.failed = false
		}
	case s.state == StateDown && p.State == StateDown:
		s.state = StateInit
	case s.state == StateDown && p.State == StateInit,
		s.state == StateInit && (p.State == StateInit || p.State == StateUp):
		s.state, s.diag = StateUp, DiagNone
		s.setRates(now)
	case s.state == StateUp && p.State == StateDown:
		s.down(DiagNeighborDown)
	}
	// Every accepted packet carries the peer's current discriminator; only
	// detection forgets it (Advance), a restarted peer's is learned here.
	s.yourDisc = p.MyDisc

	if p.Poll {
		s.out = append(s.out, s.packet(false, true))
	}
	if s.running() {
		s.detectAt = now.Add(s.DetectTime())
		if s.state == StateUp {
			s.lastDetect = s.DetectTime()
		}
	}
}

// setRates announces Params in Up, with a Poll if a timer changed from what
// was announced (RFC 5880 6.8.3). What cannot hurt the peer applies at once: a
// faster transmit rate and a longer Required Min RX. A slower transmit rate
// and a shorter Required Min RX wait for the Final. While a Poll is out
// nothing changes: the change waits for its Final (pending).
func (s *Session) setRates(now time.Time) {
	if s.polling {
		s.pending = true
		return
	}
	if s.txAnnounced != s.p.Interval || s.rxAnnounced != s.p.Interval {
		s.polling, s.pollSent = true, false
	}
	s.txAnnounced, s.rxAnnounced = s.p.Interval, s.p.Interval
	if s.txAnnounced < s.tx {
		s.tx = s.txAnnounced
		s.pullIn(now)
	}
	s.rx = max(s.rx, s.rxAnnounced)
}

// SetParams changes what the session asks for. In Up it starts a Poll
// sequence; otherwise it applies at once.
func (s *Session) SetParams(p Params, now time.Time) {
	s.p = p
	switch s.state {
	case StateUp:
		s.setRates(now)
	case StateAdminDown:
	default:
		s.rx = p.Interval
		s.slow()
	}
}

// Shutdown sends AdminDown (diag 7) now and repeats it at the current rate,
// so one lost copy does not let the peer time out and act; Done says when it
// may stop.
func (s *Session) Shutdown(now time.Time) {
	s.state, s.diag = StateAdminDown, DiagAdminDown
	s.shutdown, s.shutdownAt = true, now
	s.polling = false
	s.out = append(s.out, s.packet(false, false))
	s.schedule(now)
}

// Done is true once one detection time has passed since Shutdown: the peer
// has either heard AdminDown or timed the session out by itself.
func (s *Session) Done(now time.Time) bool {
	return s.shutdown && !now.Before(s.shutdownAt.Add(s.lastDetect))
}
