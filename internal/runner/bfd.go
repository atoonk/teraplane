package runner

// BFD sessions on the control side. The protocol is internal/bfd, a state
// machine per session that owns no socket and no clock. This file drives one
// per (interface, peer, local address) the engine wants: it feeds it the
// control packets the workers hand over and the time, and sends what it
// queues through InjectLocalFrom, which routes in the interface's table and
// resolves the peer's MAC. Like dhcp.go: one goroutine (monitorBFD) does all
// of it, under bfdMu, and a commit (SetBFD) takes the same lock and
// reconciles, keeping a session whose identity did not change.

import (
	"cmp"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/atoonk/teraplane/internal/bfd"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// bfdRxQueue packets wait for the monitor at most: a few per session between
// two turns. A dropped one is a missed packet, which detection tolerates.
const bfdRxQueue = 256

type bfdPkt struct {
	ifID uint16
	data []byte
}

// bfdSink is where the workers leave BFD control packets. It is called in the
// receive path, so it copies and never blocks: what does not fit is dropped,
// and is not copied first (a full queue under a flood would otherwise cost
// the workers an allocation per packet thrown away).
type bfdSink chan bfdPkt

func (s bfdSink) BFDPacket(ifID uint16, l3 []byte) {
	if len(s) == cap(s) {
		return
	}
	select {
	case s <- bfdPkt{ifID, append([]byte(nil), l3...)}:
	default:
	}
}

// BFDWant is one session the engine asks for.
type BFDWant struct {
	If          config.LogicalIf // zero: no connected network, listed but never run
	Peer, Local netip.Addr
	Params      bfd.Params
	Reason      string // why If is zero
}

func (w BFDWant) key() BFDWant {
	return BFDWant{If: w.If, Peer: w.Peer.Unmap(), Local: w.Local.Unmap()}
}

// bfdSess is one wanted session. s is nil for one that is not run (no
// interface); gone is one no longer wanted, saying AdminDown until Done.
type bfdSess struct {
	want   BFDWant
	ifID   uint16
	sport  uint16
	disc   uint32
	s      *bfd.Session
	gone   bool
	seen   bfd.State // as last reported
	usable bool
	downs  uint64
	since  time.Time
}

type bfdState struct {
	sess    []*bfdSess
	ifs     map[uint16]bool // interfaces marked as running BFD in the workers
	hook    func()
	stop    chan struct{}
	wake    chan struct{}
	stopped bool // Stop ran: nothing starts again
	sinkOn  bool // the workers have the sink
}

// programBFD gives a worker being built the sink. Part of program(); the
// sessions and the interfaces' flags come with SetBFD once the workers run.
func (r *Runner) programBFD(dp *dataplane.Dataplane) {
	if r.bfdRx == nil {
		r.bfdRx = make(bfdSink, bfdRxQueue)
	}
	dp.SetBFDSink(r.bfdRx)
	r.bfd.sinkOn = true
}

// SetBFD reconciles the sessions with wants. A session whose (If, Peer,
// Local) is still wanted is kept, discriminator, state and all; new Params
// reach it through SetParams. One no longer wanted says AdminDown for a
// detection time before it is dropped. A session whose interface now has
// another ifID, or now resolves, is replaced. wants must be unique per
// (If, Peer, Local): the engine merges the clients of one session.
func (r *Runner) SetBFD(wants []BFDWant) {
	now := r.vrrpNow()
	var out []LocalInject
	defer func() { r.bfdSend(out) }() // after the unlock: see bfdSend
	r.bfdMu.Lock()
	defer r.bfdMu.Unlock()
	st := &r.bfd
	if st.stopped {
		return
	}
	if r.bfdRx == nil {
		r.bfdRx = make(bfdSink, bfdRxQueue)
	}
	if !st.sinkOn { // only under test runners: program() always sets the sink
		sink := r.bfdRx
		r.Exec(func(dp *dataplane.Dataplane) { dp.SetBFDSink(sink) })
		st.sinkOn = true
	}
	old := map[BFDWant]*bfdSess{}
	for _, b := range st.sess {
		if !b.gone {
			old[b.want.key()] = b
		}
	}
	var sess []*bfdSess
	for _, w := range wants {
		// Resolved again on every commit: VLANs come and go live (AddVLAN).
		var id uint16
		run := false
		if w.If != (config.LogicalIf{}) {
			if id, run = r.IfID(w.If); !run {
				w.Reason = "interface not there"
			}
		}
		if b := old[w.key()]; b != nil && (b.s != nil) == run && b.ifID == id {
			delete(old, w.key())
			if b.s != nil && b.want.Params != w.Params {
				b.s.SetParams(w.Params, now)
			}
			b.want = w
			sess = append(sess, b)
			continue
		}
		b := &bfdSess{want: w, seen: bfd.StateDown, since: now}
		if run {
			b.ifID = id
			b.disc, b.sport = r.bfdIDs()
			b.s = bfd.NewSession(b.disc, w.Params, now)
			b.s.Advance(now) // the first packet goes now
		}
		st.sess = append(st.sess, b) // seen by bfdIDs for the next one
		sess = append(sess, b)
	}
	for _, b := range st.sess {
		if b.gone {
			sess = append(sess, b)
		} else if old[b.want.key()] == b && b.s != nil {
			b.s.Shutdown(now)
			b.gone = true
			sess = append(sess, b)
		}
	}
	st.sess = sess
	out = r.bfdFlush(now)
	// A test that owns the clock takes the monitor's turns itself.
	if st.stop == nil && r.clock == nil && len(st.ifs) > 0 {
		st.stop, st.wake = make(chan struct{}), make(chan struct{}, 1)
		r.bfdWG.Add(1)
		go r.monitorBFD(st.stop, st.wake)
	}
	select { // the timers changed under a monitor that may be waiting on them
	case st.wake <- struct{}{}:
	default:
	}
}

// bfdIDs draws a discriminator and a source port no live session uses. The
// ports are 16384 (RFC 5881 section 4: 49152 to 65535), and unique SHOULD be,
// not must: past bfdPortTries draws that all hit a port in use, one is shared,
// so a draw ends whatever the number of sessions (it holds bfdMu, and the
// engine waits on that). The discriminator is 32 bits: a free one comes first
// time but for a vanishing chance. Under bfdMu.
func (r *Runner) bfdIDs() (disc uint32, port uint16) {
	used := func(f func(b *bfdSess) bool) bool { return slices.ContainsFunc(r.bfd.sess, f) }
	for disc == 0 || used(func(b *bfdSess) bool { return b.disc == disc }) {
		disc = rand.Uint32()
	}
	for range bfdPortTries {
		port = uint16(49152 + rand.IntN(65536-49152))
		if !used(func(b *bfdSess) bool { return b.sport == port }) {
			return disc, port
		}
	}
	slog.Warn("bfd: no free source port found, sharing one", "port", port, "sessions", len(r.bfd.sess))
	return disc, port
}

// bfdPortTries is how many source ports bfdIDs draws before it shares one.
const bfdPortTries = 64

// bfdFlush returns what the sessions queued, for bfdSend once bfdMu is
// released, reports their changes, drops the gone ones that are done, marks
// the interfaces that run BFD in the workers, and rings the hook once if a
// session's state, usability or Down count changed. Under bfdMu.
func (r *Runner) bfdFlush(now time.Time) []LocalInject {
	st := &r.bfd
	var out []LocalInject
	changed := false
	keep := st.sess[:0]
	ifs := map[uint16]bool{}
	for _, b := range st.sess {
		if b.s == nil {
			keep = append(keep, b)
			continue
		}
		src, dst := netip.AddrPortFrom(b.want.Local, b.sport), netip.AddrPortFrom(b.want.Peer, bfd.Port)
		for _, p := range b.s.Packets() {
			out = append(out, LocalInject{IP: bfd.Frame(src, dst, p.Marshal()), InputIf: b.ifID})
		}
		if state := b.s.State(); state != b.seen {
			slog.Info("bfd", "interface", dhcpName(b.want.If), "peer", b.want.Peer, "from", b.seen, "to", state, "diag", b.s.Diag())
			r.note(BFDChange{If: b.want.If, Peer: b.want.Peer, From: b.seen, To: state, Diag: b.s.Diag()})
			b.seen, b.since, changed = state, now, true
		}
		if u, d := b.s.Usable(), b.s.Downs(); u != b.usable || d != b.downs {
			b.usable, b.downs, changed = u, d, true
		}
		if b.gone && b.s.Done(now) {
			continue
		}
		keep = append(keep, b)
		ifs[b.ifID] = true
	}
	clear(st.sess[len(keep):])
	st.sess = keep
	if !maps.Equal(ifs, st.ifs) {
		was := st.ifs
		r.Exec(func(dp *dataplane.Dataplane) {
			for id := range was {
				if !ifs[id] {
					dp.SetBFD(id, false)
				}
			}
			for id := range ifs {
				dp.SetBFD(id, true)
			}
		})
		st.ifs = ifs
	}
	if changed && st.hook != nil {
		st.hook()
	}
	return out
}

// bfdSend injects the packets, without bfdMu so that reception and the timers
// never wait on a mailbox. ExecOne, not InjectLocalFromBatch: that one waits
// for every worker's mailbox (see TxRawFrame), BFD needs only one, and
// injectLocal touches that worker's own pool and graph only.
func (r *Runner) bfdSend(out []LocalInject) {
	if len(out) == 0 {
		return
	}
	if r.bfdTx != nil {
		r.bfdTx(out)
		return
	}
	// shortcut: ExecOne holds r.mu, so a long r.mu holder (a large ApplyRoutes)
	// delays BFD TX; upgrade to a lock-free per-worker inject queue if that
	// shows up as false Downs.
	r.ExecOne(func(dp *dataplane.Dataplane) {
		for _, p := range out {
			dp.InjectLocalFrom(p.IP, p.InputIf)
		}
	})
}

// bfdMatch is the session a received packet is for, nil if none: by Your
// Discriminator when the peer knows ours, else by interface and source.
// Under bfdMu.
func (r *Runner) bfdMatch(ifID uint16, src netip.Addr, p bfd.Packet) *bfdSess {
	for _, b := range r.bfd.sess {
		if b.s == nil || b.ifID != ifID {
			continue
		}
		if p.YourDisc != 0 && b.disc == p.YourDisc || p.YourDisc == 0 && !b.gone && b.want.Peer.Unmap() == src {
			return b
		}
	}
	return nil
}

// bfdTurn is one turn of the monitor: the packets received, then whatever is
// due.
func (r *Runner) bfdTurn(pkts []bfdPkt) {
	now := r.vrrpNow()
	var out []LocalInject
	defer func() { r.bfdSend(out) }() // after the unlock
	r.bfdMu.Lock()
	defer r.bfdMu.Unlock()
	if r.bfd.stopped {
		return
	}
	for _, pk := range pkts {
		// Unframe slices to the IP lengths: Ethernet padding past them is ignored.
		src, dst, ttl, payload, ok := bfd.Unframe(pk.data)
		if !ok || ttl != 255 || dst.Port() != bfd.Port { // RFC 5881 5: GTSM
			continue
		}
		p, err := bfd.ParsePacket(payload)
		if err != nil {
			continue
		}
		if b := r.bfdMatch(pk.ifID, src.Addr().Unmap(), p); b != nil {
			b.s.Receive(p, now)
		}
	}
	for _, b := range r.bfd.sess {
		if b.s == nil {
			continue
		}
		if w := b.s.Wake(); !w.IsZero() && !now.Before(w) {
			b.s.Advance(now)
		}
	}
	out = r.bfdFlush(now)
}

func (r *Runner) monitorBFD(stop, wake <-chan struct{}) {
	defer r.bfdWG.Done()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		timer.Reset(r.bfdWait(r.vrrpNow()))
		select {
		case <-stop:
			return
		case p := <-r.bfdRx:
			pkts := []bfdPkt{p}
			for len(pkts) < bfdRxQueue && len(r.bfdRx) > 0 {
				pkts = append(pkts, <-r.bfdRx)
			}
			r.bfdTurn(pkts)
		case <-timer.C:
			r.bfdTurn(nil)
		case <-wake:
		}
	}
}

// bfdWait is how long until a session has something to do.
func (r *Runner) bfdWait(now time.Time) time.Duration {
	r.bfdMu.Lock()
	defer r.bfdMu.Unlock()
	wait := time.Hour
	for _, b := range r.bfd.sess {
		if b.s == nil {
			continue
		}
		if w := b.s.Wake(); !w.IsZero() {
			wait = min(wait, max(w.Sub(now), 0))
		}
	}
	return wait
}

// BFDAdminDown says AdminDown once on every live session, sent before it
// returns. The engine calls it on the old runner of a port restart, just
// before Stop: the new runner's sessions start over with new discriminators,
// and a peer still Up on the old ones would take their first Down for a
// failure. AdminDown tells a client of its with liveness detection of its own
// (BGP) not to act, so a restart of about a second costs no BGP session; one
// without (a static route) takes it as Down (RFC 5882 3.2), which it is: the
// ports are closed until the new runner runs.
func (r *Runner) BFDAdminDown() {
	now := r.vrrpNow()
	var out []LocalInject
	defer func() { r.bfdSend(out) }() // after the unlock: see bfdSend
	r.bfdMu.Lock()
	defer r.bfdMu.Unlock()
	if r.bfd.stopped {
		return
	}
	for _, b := range r.bfd.sess {
		if b.s != nil && !b.gone {
			b.s.Shutdown(now)
		}
	}
	out = r.bfdFlush(now)
}

// bfdStop ends the sessions and the monitor for good (Stop), sending
// nothing. On the daemon's exit the forwarding stops with it, so the peer
// must detect the loss: an AdminDown would tell it not to act (RFC 5882 3.2)
// and keep its routes through a box that no longer forwards. A port restart
// says AdminDown first (BFDAdminDown), as SetBFD does when a commit removes
// a session's last client.
func (r *Runner) bfdStop() {
	r.bfdMu.Lock()
	st := &r.bfd
	stop := st.stop
	st.stop, st.stopped, st.sess = nil, true, nil
	r.bfdMu.Unlock()
	if stop != nil {
		close(stop)
		r.bfdWG.Wait()
	}
}

// SetBFDHook sets what is rung when a session's state or usability changes or
// it goes down (the engine acts on routes and BGP sessions). fn runs with the
// BFD lock held: it must not block and must not call back.
func (r *Runner) SetBFDHook(fn func()) {
	r.bfdMu.Lock()
	r.bfd.hook = fn
	r.bfdMu.Unlock()
}

// BFDChange is one reported change of a session's state.
type BFDChange struct {
	If       config.LogicalIf
	Peer     netip.Addr
	From, To bfd.State
	Diag     bfd.Diag
}

// BFDStatus is one session as `show bfd` reports it.
type BFDStatus struct {
	If             config.LogicalIf
	Peer, Local    netip.Addr
	State, Remote  bfd.State
	Diag           bfd.Diag
	Usable         bool
	Downs          uint64
	LastDownFailed bool
	Tx, Detect     time.Duration
	Since          time.Time
	Reason         string
}

// BFDSessions returns every session, the ones going away (admin-down) and the
// ones not run (Down, with a Reason) included, sorted by interface and peer.
func (r *Runner) BFDSessions() []BFDStatus {
	r.bfdMu.Lock()
	defer r.bfdMu.Unlock()
	out := make([]BFDStatus, 0, len(r.bfd.sess))
	for _, b := range r.bfd.sess {
		s := BFDStatus{If: b.want.If, Peer: b.want.Peer, Local: b.want.Local, State: bfd.StateDown,
			Remote: bfd.StateDown, Since: b.since, Reason: b.want.Reason}
		if b.s != nil {
			s.State, s.Remote, s.Diag = b.s.State(), b.s.RemoteState(), b.s.Diag()
			s.Usable, s.Downs, s.LastDownFailed = b.s.Usable(), b.s.Downs(), b.s.LastDownFailed()
			s.Tx, s.Detect = b.s.TxInterval(), b.s.DetectTime()
		}
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b BFDStatus) int {
		return cmp.Or(cmp.Compare(a.If.Device, b.If.Device), cmp.Compare(a.If.VLAN, b.If.VLAN),
			a.Peer.Compare(b.Peer), a.Local.Compare(b.Local))
	})
	return out
}
