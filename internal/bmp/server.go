package bmp

// The BMP receiver: a listener FRR (or any RFC 7854 sender) connects to, feeding
// one routing table's provenance tracker.
//
// Teraplane is the monitoring station, not the sender. FRR is configured with
// `bmp targets X / bmp connect <teraplane> port N`, so the router dials us; we
// never dial it. That direction matters operationally — the router keeps
// retrying on its own, and a Teraplane restart does not need anything
// reconfigured on the routing daemon.
//
// This file is only transport and dispatch. Every decision about what may be
// published lives in provenance.go, so the invariant that a partial rebuild is
// never published does not depend on how bytes arrived.

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// Publish hands a completed table to whoever installs it.
type Publish func(table *dataplane.EligTable, state dataplane.EligState)

// Config is one receiver.
type Config struct {
	// Listen is the address to accept BMP connections on ("[::]:11019").
	Listen string
	// Table is the routing table whose eligibility this feed provides.
	Table string
	// Settle and Expiry override the lifecycle defaults.
	Settle, Expiry time.Duration
	// Targets maps a BGP peer address to the forwarding-eligibility target bit
	// of the member bound to it. A peer that is not in the map contributes
	// nothing but liveness. Replaced at runtime with SetTargets.
	Targets map[netip.Addr]uint32
	// Allow is the set of prefixes a feed may connect from. Empty means the
	// config validator established that Listen is on loopback; see
	// config.BMPConfig.Allow.
	Allow []netip.Prefix
	// Idle is how long a connection may make no progress before it is dropped,
	// so that one silent socket cannot hold the single connection slot against
	// the real sender. 0 = derived from Settle.
	Idle time.Duration
	// Adopt carries the table a previous receiver for this table published, so
	// that restarting the receiver (any edit to the `bmp` block) does not leave
	// an installed table ageing with no clock. See Tracker.Adopt.
	Adopt   *Snapshot
	Publish Publish
	Log     *slog.Logger
}

// Server accepts one BMP feed at a time and keeps a Tracker fed from it.
type Server struct {
	cfg Config
	ln  net.Listener
	log *slog.Logger

	// mu guards the tracker, the stats, the target map and the live
	// connection: the accept loop, the read loop, the ticker and the engine's
	// commit path all touch them.
	// idle is how long a connection may go without producing a complete view
	// before it is dropped; see read.
	idle time.Duration

	// pubMu orders deliveries to the dataplane. Held across snapshot AND
	// delivery, so two publishers can never install their states out of order;
	// see publish.
	pubMu sync.Mutex

	mu      sync.Mutex
	tracker *Tracker
	stats   Stats
	targets map[netip.Addr]uint32
	peers   map[netip.Addr]PeerInfo
	conn    net.Conn

	stop      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// PeerInfo is one monitored BGP session as the FEED describes it.
//
// This is session state, and it is not the same fact as the freshness of the
// provenance table: the sessions are FRR's TCP connections to its peers, the
// feed is FRR's TCP connection to us. A peer can be perfectly Established while
// the feed is stale, and an operator shown one number for both would go looking
// in the wrong place. Stale marks exactly that case — the feed is gone, so what
// we know about the sessions is only what was true when it left.
type PeerInfo struct {
	Addr  netip.Addr `json:"addr"`
	Up    bool       `json:"up"`
	Since time.Time  `json:"since"`
	Stale bool       `json:"stale"`
	Bit   uint32     `json:"-"`
}

// Stats is what an operator needs to tell "the feed is not configured" from
// "the feed is connected and sending nothing I can use".
type Stats struct {
	Connects    uint64
	Disconnects uint64
	Messages    uint64
	Routes      uint64
	PeerUps     uint64
	PeerDowns   uint64
	PrePolicy   uint64 // route monitoring WITH PREFIXES ignored for being pre-policy
	// PrePolicyEmpty counts pre-policy messages that carried no prefix — the
	// end-of-RIB markers FRR sends whatever the target's monitor mode. Benign,
	// and kept apart from PrePolicy so the misconfiguration warning means it.
	PrePolicyEmpty uint64
	Unbound        uint64 // routes from a peer no member is bound to
	ParseErrors    uint64
	// Rejected counts connections closed unread because the sender's address
	// was not in the allow list. Non-zero means someone is trying, or the list
	// is wrong -- both worth seeing.
	Rejected uint64
	// IdleDrops counts connections dropped for making no progress, which is how
	// a silent socket is stopped from holding the single connection slot.
	IdleDrops uint64
	// PeersDropped counts per-peer records not stored because the peer table
	// was full. A feed cannot be allowed to grow this without bound: the
	// address is chosen by whoever is sending, and every entry becomes a
	// Prometheus series.
	PeersDropped uint64
	Connected    bool
	LastError    string
	LastPeerAddr string
}

// Listen starts a receiver. The caller owns Close.
func Listen(cfg Config) (*Server, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	idle := cfg.Idle
	if idle <= 0 {
		// Generous: three settle windows, and never less than a minute, so a
		// slow or large initial dump is never mistaken for a silent socket.
		idle = 3 * cfg.Settle
		if idle < time.Minute {
			idle = time.Minute
		}
	}
	// A feed cannot be judged complete faster than the lifecycle ticks, so an
	// idle window below settle plus a couple of ticks would drop healthy
	// senders before they could ever prove themselves. Clamp rather than
	// trust the caller: this is the kind of interaction that only shows up as
	// a flapping feed in production.
	if floor := cfg.Settle + 2*tickInterval; idle < floor {
		idle = floor
	}
	s := &Server{cfg: cfg, ln: ln, log: cfg.Log, idle: idle,
		tracker: NewTracker(cfg.Settle, cfg.Expiry), stop: make(chan struct{}),
		targets: copyTargets(cfg.Targets), peers: map[netip.Addr]PeerInfo{}}
	if cfg.Adopt != nil {
		s.tracker.Adopt(cfg.Adopt.Table, cfg.Adopt.CompletedAt)
	}
	s.wg.Add(2)
	go s.accept()
	go s.tick()
	return s, nil
}

// Addr is the address actually bound, which matters when the config asked for
// port 0.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Snapshot is the table in force and its age, for handing to a replacement
// receiver across a restart (Config.Adopt).
func (s *Server) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tracker.Snapshot()
}

func copyTargets(in map[netip.Addr]uint32) map[netip.Addr]uint32 {
	out := make(map[netip.Addr]uint32, len(in))
	for a, b := range in {
		out[a] = b
	}
	return out
}

// SetTargets replaces the peer-to-bit map, which changes whenever a commit binds
// or unbinds a forwarding member.
//
// Two things have to happen, and they are not symmetric. A bit that is no longer
// assigned to the same address is cleared from the tracker immediately, because
// the runner will hand that bit to a different target later and the entry would
// then be a lie. A bit that is newly assigned has no entries at all, and the feed
// will not resend the routes that would create them — so the connection is
// dropped, and the sender's reconnect dumps the table again from the beginning.
// The table already in force stays in force, as stale, throughout.
func (s *Server) SetTargets(bits map[netip.Addr]uint32) {
	s.mu.Lock()
	removed, added := uint32(0), false
	for a, b := range s.targets {
		if bits[a] != b {
			removed |= b
		}
	}
	// A bit moving from one address to another counts as removed from the old
	// one (above) and added to the new one, which is what both halves need.
	for a, b := range bits {
		if s.targets[a] != b {
			added = true
			break
		}
	}
	s.targets = copyTargets(bits)
	s.tracker.Retarget(removed, time.Now())
	c := s.conn
	s.mu.Unlock()
	if added && c != nil {
		s.log.Info("bmp: forwarding bindings changed, asking the sender to dump again",
			"table", s.cfg.Table)
		c.Close()
	}
}

// Targets returns the current peer-to-bit map, for observability.
func (s *Server) Targets() map[netip.Addr]uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return copyTargets(s.targets)
}

// Peers returns what the feed has said about the monitored sessions, sorted by
// address.
func (s *Server) Peers() []PeerInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PeerInfo, 0, len(s.peers))
	for _, p := range s.peers {
		p.Stale = !s.stats.Connected
		p.Bit = s.targets[p.Addr]
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr.Less(out[j].Addr) })
	return out
}

// Table is the routing table this feed supplies provenance for.
func (s *Server) Table() string { return s.cfg.Table }

// Allow is the set of prefixes a feed may connect from. Empty means the
// listener is on loopback, where the operating system is the allow list.
func (s *Server) Allow() []netip.Prefix {
	return append([]netip.Prefix(nil), s.cfg.Allow...)
}

// Stats returns a snapshot.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// State returns the current provenance freshness.
func (s *Server) State() dataplane.EligState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tracker.State()
}

// Close stops the receiver. The table it published stays installed: shutting the
// receiver down is not evidence about anyone's routes.
//
// The live connection is closed too, and that is not tidiness. The accept
// goroutine serves a feed inline, and serving it means blocking in a read that a
// quiet sender may not end for minutes — closing only the listener would leave
// Close() waiting on that read, and daemon shutdown waiting on Close().
func (s *Server) Close() error {
	// Idempotent: a receiver can be stopped by a config change and again by
	// daemon shutdown, and the second call must not panic on a closed channel.
	var err error
	s.closeOnce.Do(func() { close(s.stop); err = s.ln.Close() })
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c != nil {
		c.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.stop:
				return
			default:
			}
			// A transient accept error is not worth spinning on.
			s.log.Warn("bmp: accept", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if !s.allowed(c.RemoteAddr()) {
			s.mu.Lock()
			s.stats.Rejected++
			s.mu.Unlock()
			s.log.Warn("bmp: refused a feed from an address that is not in the allow list",
				"from", c.RemoteAddr(), "table", s.cfg.Table)
			c.Close()
			continue
		}
		s.serve(c)
	}
}

// allowed reports whether a sender may feed this receiver.
//
// BMP has no authentication, and what a feed says decides which members hold a
// path to a destination -- so the source address is the only credential there
// is, and the connection is closed WITHOUT BEING READ when it does not match.
// An empty list means the config validator established that the listener is on
// loopback, where the operating system is already the allow-list.
func (s *Server) allowed(ra net.Addr) bool {
	if len(s.cfg.Allow) == 0 {
		return true
	}
	ap, ok := ra.(*net.TCPAddr)
	if !ok {
		return false
	}
	a, ok := netip.AddrFromSlice(ap.IP)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, p := range s.cfg.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// serve reads one connection to completion. Connections are handled one at a
// time: a second sender would be a second opinion about the same table, and
// merging two opinions is precisely the partial-view problem this design
// refuses to have.
func (s *Server) serve(c net.Conn) {
	defer c.Close()
	// A BMP sender has nothing to send on a quiet table, and this protocol has
	// no keepalive of its own, so silence cannot be read as death. TCP
	// keepalive is what turns a sender that vanished — a partition, a killed
	// daemon that left the socket half-open — into a read error, and therefore
	// into STALE and eventually the group's fallback. Without it the feed would
	// read "connected, fresh" for ever with nobody on the other end.
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	now := time.Now()
	s.mu.Lock()
	s.stats.Connects++
	s.stats.Connected = true
	s.stats.LastError = ""
	s.tracker.Connected(now)
	s.conn = c
	s.mu.Unlock()
	s.log.Info("bmp: feed connected", "table", s.cfg.Table, "from", c.RemoteAddr())

	err := s.read(c)

	s.mu.Lock()
	s.conn = nil
	s.stats.Disconnects++
	s.stats.Connected = false
	if err != nil && !errors.Is(err, io.EOF) {
		s.stats.LastError = err.Error()
	}
	// Whatever the rebuild had collected is discarded here, inside the tracker.
	s.tracker.Disconnected(time.Now())
	state := s.tracker.State()
	s.mu.Unlock()
	s.log.Warn("bmp: feed disconnected", "table", s.cfg.Table, "err", err, "state", state)
	s.publish()
}

// read consumes messages until the connection ends.
//
// The idle deadline applies only until this connection has produced a COMPLETE
// view, and then never again. That asymmetry is the whole design:
//
//   - Before completion, silence is suspicious. A sender that connects and then
//     says nothing holds the single connection slot -- connections are served
//     one at a time on purpose -- and locks the real feed out indefinitely,
//     leaving every gated group in its fallback. So it gets dropped.
//   - After completion, silence is ORDINARY. BMP sends route monitoring on
//     change, so a stable table is quiet for hours, and a deadline there would
//     kill exactly the healthy feeds it was meant to protect. TCP keepalive is
//     what turns a vanished sender into a read error from that point on.
func (s *Server) read(c net.Conn) error {
	var hdr [commonHeaderLen]byte
	settled := false
	for {
		select {
		case <-s.stop:
			return nil
		default:
		}
		if !settled {
			if err := c.SetReadDeadline(time.Now().Add(s.idle)); err != nil {
				return err
			}
		}
		n, err := io.ReadFull(c, hdr[:])
		if err != nil {
			ne, isNet := err.(net.Error)
			// A timeout mid-header means we no longer know where the next
			// message starts, so it is fatal like any framing error. Only a
			// timeout that consumed nothing is a clean "said nothing".
			if !isNet || !ne.Timeout() || n != 0 {
				return err
			}
			// Silence is the signal a dump has FINISHED, so this is exactly
			// where a settled feed announces itself -- not on the next message,
			// which a quiet table may never send.
			s.mu.Lock()
			fresh := s.tracker.State() == dataplane.EligFresh
			if !fresh {
				s.stats.IdleDrops++
			}
			s.mu.Unlock()
			if !fresh {
				return fmt.Errorf("no complete view within %v; dropped so another "+
					"sender can be served", s.idle)
			}
			settled = true
			_ = c.SetReadDeadline(time.Time{})
			continue
		}
		h, err := ParseHeader(hdr[:])
		if err != nil {
			// A header we cannot trust means we no longer know where the next
			// message starts. Dropping the connection is the only safe move;
			// the sender will reconnect and start again.
			return err
		}
		body := make([]byte, h.Length-commonHeaderLen)
		if _, err := io.ReadFull(c, body); err != nil {
			return err
		}
		s.dispatch(h, body)
		if !settled {
			s.mu.Lock()
			settled = s.tracker.State() == dataplane.EligFresh
			s.mu.Unlock()
			if settled {
				// Proven: from here a quiet table is just a quiet table.
				_ = c.SetReadDeadline(time.Time{})
			}
		}
	}
}

func (s *Server) dispatch(h Header, body []byte) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.Messages++

	switch h.Type {
	case TypeInitiation, TypeTermination, TypeStatistics, TypeRouteMirroring:
		// Nothing eligibility needs. Statistics and mirroring carry a per-peer
		// header we could read, but neither says anything about which routes a
		// peer has.
		return
	}

	pp, err := ParsePerPeer(body)
	if err != nil {
		s.stats.ParseErrors++
		s.stats.LastError = err.Error()
		return
	}
	s.stats.LastPeerAddr = pp.Address.String()
	bit := s.targets[pp.Address]

	switch h.Type {
	case TypePeerUp:
		s.stats.PeerUps++
		s.setPeer(pp.Address, true, now)
		s.tracker.PeerUp(now)
	case TypePeerDown:
		s.stats.PeerDowns++
		s.setPeer(pp.Address, false, now)
		if bit == 0 {
			s.stats.Unbound++
			return
		}
		s.tracker.PeerDown(bit, now)
	case TypeRouteMonitoring:
		changes, err := ParseRouteMonitoring(body[perPeerHeaderLen:])
		if err != nil {
			s.stats.ParseErrors++
			s.stats.LastError = err.Error()
			return
		}
		if !pp.PostPolicy {
			// Pre-policy is what the peer SENT, not what this router accepted.
			// Eligibility means accepted, so a pre-policy message is ignored
			// rather than quietly treated as equivalent.
			//
			// Only one that CARRIES PREFIXES is worth complaining about, and
			// the distinction is not pedantry: FRR 8.4 sends pre-policy
			// end-of-RIB markers even for a target configured post-policy only,
			// so counting those as misconfiguration would raise a warning on
			// every correctly configured router — and a warning that is always
			// on is a warning nobody reads.
			if len(changes) > 0 {
				s.stats.PrePolicy++
			} else {
				s.stats.PrePolicyEmpty++
			}
			s.tracker.Activity(now)
			return
		}
		if bit == 0 {
			// A peer no forwarding member is bound to. Its routes change
			// nothing, but it still means the feed is alive and sending, so the
			// settle timer must see it.
			s.stats.Unbound++
			s.tracker.Activity(now)
			return
		}
		for _, ch := range changes {
			s.stats.Routes++
			s.tracker.Route(ch.Prefix, bit, ch.Withdraw, now)
		}
		if len(changes) == 0 {
			// End-of-RIB: no prefixes, but the feed is alive.
			s.tracker.Activity(now)
		}
	}
}

// setPeer records a session transition. Called with mu held.
// maxPeers caps the per-peer table. The address is chosen by whoever is
// sending, entries are never removed (a peer that goes down is still worth
// showing), and every entry becomes one exported Prometheus series -- so
// without a cap a feed decides how much memory this process uses and how many
// series the operator's monitoring ingests. A router with more than this many
// monitored sessions is not a shape this feature is for.
const maxPeers = 1024

// tickInterval is how often the lifecycle timers are advanced. It bounds how
// quickly a completed dump can be noticed, which is why the idle deadline is
// floored against it.
const tickInterval = 250 * time.Millisecond

func (s *Server) setPeer(a netip.Addr, up bool, now time.Time) {
	if p, ok := s.peers[a]; ok {
		if p.Up == up {
			return // no transition: keep the original timestamp
		}
		s.peers[a] = PeerInfo{Addr: a, Up: up, Since: now}
		return
	}
	if len(s.peers) >= maxPeers {
		s.stats.PeersDropped++
		return
	}
	s.peers[a] = PeerInfo{Addr: a, Up: up, Since: now}
}

// tick drives the lifecycle timers and publishes when the tracker says so.
func (s *Server) tick() {
	defer s.wg.Done()
	t := time.NewTicker(tickInterval)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.mu.Lock()
			changed := s.tracker.Tick(time.Now())
			s.mu.Unlock()
			if changed {
				s.publish()
			}
		}
	}
}

// publish delivers the tracker's current view to the dataplane.
//
// pubMu serialises the SNAPSHOT and the DELIVERY together. Two goroutines call
// this -- the ticker and the read loop's disconnect path -- and taking the
// snapshot under s.mu and then releasing it before delivering let them
// interleave so that an older state was installed after a newer one:
//
//	tick:  snapshot (fresh) ................... deliver (fresh)  <- wins
//	serve: snapshot (stale) .. deliver (stale)
//
// leaving workers and `show bmp` reporting FRESH for a feed that is gone, with
// nothing to correct it until expiry -- in the one component whose whole job is
// to report freshness honestly.
//
// It cannot invert with s.mu: s.mu is never taken while pubMu is held except by
// this function, which takes them in this order and nowhere else.
func (s *Server) publish() {
	if s.cfg.Publish == nil {
		return
	}
	s.pubMu.Lock()
	defer s.pubMu.Unlock()
	s.mu.Lock()
	tab, state := s.tracker.Table(), s.tracker.State()
	s.mu.Unlock()
	s.cfg.Publish(tab, state)
}
