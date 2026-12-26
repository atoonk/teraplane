package runner

// The two shared session tables of a runner, the DNAT reverse-session store
// of the load balancer (lb.go) and the endpoint policy conntrack (policy.go),
// seen from the control plane: the timer that expires their sessions, their
// limits and counters, and what the log says when one of them fills.

import (
	"log/slog"
	"sync"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// How the expiry timer spends its time.
//
// Every sessExpireInterval it gives each table a number of sessions to look
// at: a hundredth of what the table holds, so that it gets round an evenly
// filled table in about sessExpirePassTicks ticks, ten seconds. That is what
// it aims at, not what it promises: a table that is shrinking takes longer,
// since the share shrinks with it; so does one of more than sessExpireMax
// times a hundred sessions, 13 million, whose share is sessExpireMax; and
// one whose ticks run into their deadline. A session leaves about a pass
// after its idle limit.
//
// The share is at least sessExpireMin, so that a small table is done in few
// ticks, at most sessExpireMax, and never more than the table holds: a tick
// does not look at a session twice (but for a datagram flow that a packet
// moved to the tail of its list meanwhile), and a table with nothing in it
// is not walked at all. Whatever the share, a tick stops when it has spent
// sessExpireBudget on a table. The next tick carries on where this one
// stopped.
const (
	sessExpireInterval  = 100 * time.Millisecond
	sessExpirePassTicks = 100
	sessExpireMin       = 4096
	sessExpireMax       = 1 << 17
	sessExpireBudget    = 20 * time.Millisecond
)

// sessionExpiry is the running expiry timer.
type sessionExpiry struct {
	stop chan struct{}
	wg   sync.WaitGroup
}

// sessTable is what the timer needs of a table.
type sessTable interface {
	Active() int
	Expire(now int64, records int, deadline time.Time) (visited, removed int)
}

// sessExpireShare is how many sessions one tick looks at in a table that
// holds active sessions.
func sessExpireShare(active int) int {
	share := active/sessExpirePassTicks + 1
	if share < sessExpireMin {
		share = sessExpireMin
	}
	if share > sessExpireMax {
		share = sessExpireMax
	}
	if share > active {
		share = active
	}
	return share
}

// expireSessions is one tick's work on one table: one call for the table's
// share of sessions, bounded by each list's pass, and stops at the
// deadline. An empty table is left alone. It returns how many sessions
// it looked at and how many it removed.
func expireSessions(t sessTable, now int64, deadline time.Time) (visited, removed int) {
	share := sessExpireShare(t.Active())
	if share == 0 {
		return 0, 0
	}
	return t.Expire(now, share, deadline)
}

// sessionTables returns the tables there are right now. Either can be nil:
// the DNAT store exists while a VIP uses dnat, the policy conntrack from the
// first endpoint policy on.
func (r *Runner) sessionTables() (*dataplane.LBDNATStore, *dataplane.PolConntrack) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	return r.lbDNATStore, r.polCT
}

// sessionNow is the session clock as the expiry timer reads it: the clock
// the nodes stamp sessions with, so a session's age is the difference of two
// readings of one clock, whatever the wall clock does meanwhile.
func (r *Runner) sessionNow() int64 {
	if r.sessNow != nil {
		return r.sessNow()
	}
	return dataplane.SessionNowNS()
}

// expireSessionTables is one tick: both tables at the session clock's now,
// each with its own deadline. The deadline is real time, since it bounds how
// long a walk may run. It holds neither the runner's command lock nor its
// map lock while it walks.
func (r *Runner) expireSessionTables(now int64) {
	// Held for the tick: the DNAT store is not retired, and its counters
	// not read for the last time, in the middle of a walk (retireLBStore).
	r.sessExpMu.Lock()
	defer r.sessExpMu.Unlock()
	dnat, pol := r.sessionTables()
	if dnat != nil {
		expireSessions(dnat, now, time.Now().Add(sessExpireBudget))
	}
	if pol != nil {
		expireSessions(pol, now, time.Now().Add(sessExpireBudget))
	}
}

// startSessionExpiry runs the expiry timer, replacing one already running.
// The tables age on this timer and not on packets: a table whose node sees
// no traffic still loses its expired sessions, and the packet path never
// walks a table. It runs whether or not `system flows` is on; the flow table
// has a sweeper of its own (flows.go).
func (r *Runner) startSessionExpiry() {
	ex := &sessionExpiry{stop: make(chan struct{})}
	// Counted before anybody can find it: a stop that takes the timer out
	// the moment it is registered waits for the goroutine below.
	ex.wg.Add(1)
	r.mu.Lock()
	old := r.sessExpiry
	r.sessExpiry = ex
	r.mu.Unlock()
	old.halt()

	go func() {
		defer ex.wg.Done()
		t := time.NewTicker(sessExpireInterval)
		defer t.Stop()
		var watch []sessPressure // one per table, in the order SessionTables gives them
		for tick := 1; ; tick++ {
			select {
			case <-ex.stop:
				return
			case <-t.C:
				// The ticker says when to look; what time it is for the
				// sessions is the session clock's to say.
				r.expireSessionTables(r.sessionNow())
				if tick%sessWatchTicks == 0 {
					tables := r.SessionTables()
					if len(watch) != len(tables) {
						watch = make([]sessPressure, len(tables))
					}
					for i, st := range tables {
						if line, ok := watch[i].look(st, time.Now()); ok {
							line.log()
						}
					}
				}
			}
		}
	}()
}

// halt stops a timer and waits for a tick in progress. nil is no timer.
func (ex *sessionExpiry) halt() {
	if ex == nil {
		return
	}
	close(ex.stop)
	ex.wg.Wait()
}

// stopSessionExpiry stops the timer and waits for a tick in progress. The
// runner lock is held only to take the timer out, not while waiting.
func (r *Runner) stopSessionExpiry() {
	r.mu.Lock()
	ex := r.sessExpiry
	r.sessExpiry = nil
	r.mu.Unlock()
	ex.halt()
}

// --- limits and counters ---------------------------------------------------
//
// The limits and the cumulative counters belong to the runner, the gauges to
// the tables. A limit is configuration: it is there before a table is, and
// when the DNAT store goes with the last dnat VIP and comes back with the
// next, it comes back with the limit it had. What a table has done since the
// ports were last started is not lost with the table either: the counters of
// a store that is retired are kept (lbDNATRetired, a SessionTable of which
// only the counters are used) and added to those of the one that follows.

// SessionTable is one session table as the control plane shows it.
type SessionTable struct {
	Name string // lb-dnat | endpoint-policy
	// Present says the table exists now. An absent one has its limit and
	// its counters, and no sessions.
	Present bool

	// Gauges, of the one table all workers share. The classes are those of
	// dataplane/sess_class.go; what is in none of the four is an
	// established TCP connection or an answered session of another
	// protocol.
	Active     int
	Unanswered int // nothing has come back
	HalfOpen   int // TCP, answered, handshake not complete
	Finished   int // TCP, ended by a RST or a FIN from each side
	// AnsweredDatagrams: UDP flows and ICMP exchanges with a packet in
	// return and, in the policy table, TCP fragment records seen one way
	// whose fragments keep coming.
	AnsweredDatagrams int

	Limit     int
	HighWater int // the most the table has been seen to hold since the ports were last started (SessTableStats)

	// Since the ports were last started.
	Created uint64
	Expired uint64
	Evicted uint64 // sessions removed to admit another: the sum of the four below
	// Evictions by the class the session was in.
	EvictedFinished, EvictedUnanswered, EvictedHalfOpen, EvictedDatagrams uint64
	Replaced                                                              uint64 // sessions whose tuple a new connection took
	// Retired, lb-dnat only: sessions that were in the table when it was
	// let go of, with the last DNAT VIP. With them the counters add up,
	// exactly only in a table at rest:
	// created = active + expired + evicted + replaced + retired.
	Retired   uint64
	Refused   uint64 // packets of new connections dropped for want of room
	Conflicts uint64 // lb-dnat only: packets of new connections whose reverse key a mapping of another VIP still held
}

// count adds a table's counters, and takes its high water mark if higher.
func (t *SessionTable) count(st dataplane.SessTableStats, conflicts uint64) {
	t.Created += st.Created
	t.Expired += st.Expired
	t.Evicted += st.Evicted
	t.EvictedFinished += st.EvictedFinished
	t.EvictedUnanswered += st.EvictedUnanswered
	t.EvictedHalfOpen += st.EvictedHalfOpen
	t.EvictedDatagrams += st.EvictedDatagrams
	t.Replaced += st.Replaced
	t.Refused += st.Full
	t.Conflicts += conflicts
	if st.HighWater > t.HighWater {
		t.HighWater = st.HighWater
	}
}

// gauges takes a table's gauges.
func (t *SessionTable) gauges(st dataplane.SessTableStats) {
	t.Present = true
	t.Active, t.Unanswered, t.HalfOpen, t.Finished, t.AnsweredDatagrams = st.Active, st.Unanswered, st.HalfOpen, st.Finished, st.AnsweredDatagrams
}

const (
	SessionTableLBDNAT         = "lb-dnat"
	SessionTableEndpointPolicy = "endpoint-policy"
)

// SetSessionLimits applies `system session-limits`, live: the limits are
// kept for tables made later and handed to those that exist, whatever else
// the commit did or did not change. No port restarts and no session ends. A
// limit below what a table holds stops it admitting until it is back to the
// limit.
// A limit that changed is logged, once, and louder when the new one is
// below what the table holds.
//
// The tables are given their limits under mapMu, as a table made later is
// (newDNATStore): of two callers, the one that wrote r.sessLimits last is
// also the one whose limits the tables end with.
func (r *Runner) SetSessionLimits(cfg *config.Config) {
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	was := r.sessLimits
	r.sessLimits = cfg.System.SessionLimits
	active := func(t sessTable, present bool) int {
		if !present {
			return 0
		}
		return t.Active()
	}
	if from, to := was.LBDNATLimit(), r.sessLimits.LBDNATLimit(); from != to || r.lbDNATStore != nil {
		if r.lbDNATStore != nil {
			r.lbDNATStore.SetLimit(to)
		}
		logSessionLimit(SessionTableLBDNAT, from, to, active(r.lbDNATStore, r.lbDNATStore != nil))
	}
	if from, to := was.EndpointPolicyLimit(), r.sessLimits.EndpointPolicyLimit(); from != to || r.polCT != nil {
		if r.polCT != nil {
			r.polCT.SetLimit(to)
		}
		logSessionLimit(SessionTableEndpointPolicy, from, to, active(r.polCT, r.polCT != nil))
	}
}

// logSessionLimit says that a table's limit changed, if it did.
func logSessionLimit(table string, from, to, active int) {
	if from == to {
		return
	}
	if to < active {
		slog.Warn(table+" session limit lowered below what the table holds: no session ends, and no new connection is admitted until enough have expired",
			"table", table, "from", from, "limit", to, "active", active, "setting", sessSetting(table))
		return
	}
	slog.Info(table+" session limit changed", "table", table, "from", from, "limit", to, "active", active, "setting", sessSetting(table))
}

// sessSetting is the configuration path of a table's limit.
func sessSetting(table string) string { return "system session-limits " + table }

// newDNATStore makes the DNAT store with its limit set, before any worker
// can reach it. Caller holds mapMu.
func (r *Runner) newDNATStore() *dataplane.LBDNATStore {
	s := dataplane.NewLBDNATStore()
	s.SetLimit(r.sessLimits.LBDNATLimit())
	return s
}

// retireDNATStore keeps the counters of a DNAT store the runner lets go of.
// Caller holds mapMu.
func (r *Runner) retireDNATStore(s *dataplane.LBDNATStore) {
	st := s.Stats()
	r.lbDNATRetired.count(st, s.Conflicts())
	r.lbDNATRetired.Retired += uint64(st.Active)
}

// SessionTables reports both tables: lb-dnat first, then endpoint-policy. It
// reads a few counters per shard and walks no sessions.
func (r *Runner) SessionTables() []SessionTable {
	r.mapMu.RLock()
	dnat, pol := r.lbDNATStore, r.polCT
	limits, d := r.sessLimits, r.lbDNATRetired
	r.mapMu.RUnlock()

	d.Name, d.Limit = SessionTableLBDNAT, limits.LBDNATLimit()
	if dnat != nil {
		st := dnat.Stats()
		d.gauges(st)
		d.count(st, dnat.Conflicts())
	}
	p := SessionTable{Name: SessionTableEndpointPolicy, Limit: limits.EndpointPolicyLimit()}
	if pol != nil {
		st := pol.Stats()
		p.gauges(st)
		p.count(st, 0)
	}
	return []SessionTable{d, p}
}

// --- what the log says when a table fills ----------------------------------
//
// A table at its limit is the operator's to know about, and a line per
// refused packet is not how: the expiry timer looks at the cumulative
// counters about once a second (sessWatchTicks) and says, per table,
//
//   - once, when the table first makes sessions make way and has refused
//     nobody: it is at its limit and working as meant;
//   - at once, as a warning, when it first refuses a connection;
//   - while that goes on, a summary at most every sessSummaryEvery, which
//     says refusing only if a connection was refused since the line before
//     and otherwise that the table is still making room;
//   - once, when nothing has been evicted or refused for sessQuietAfter.
//
// Each line has the table, what it holds, its limit, how many packets of
// new connections it has refused (refused_packets: every retransmitted SYN
// counts) and how many sessions it has evicted, by class, since the line
// before, and the setting that raises the limit.

const (
	sessWatchTicks   = 10 // ticks of the expiry timer between looks: a second
	sessSummaryEvery = 60 * time.Second
	sessQuietAfter   = 30 * time.Second
)

// sessPressure is what the watcher remembers of one table.
type sessPressure struct {
	seen, said        SessionTable // the counters at the last look, and at the last line
	noted, refusing   bool         // a line about evictions, about refusals, has been written
	lastLine, lastHit time.Time    // the last line, the last look that found an eviction or a refusal
}

// sessLine is one log line about a table.
type sessLine struct {
	warn bool
	msg  string
	attr []any
}

func (l sessLine) log() {
	if l.warn {
		slog.Warn(l.msg, l.attr...)
		return
	}
	slog.Info(l.msg, l.attr...)
}

// look takes the table's numbers as they are at now and returns the line to
// write, if there is one.
func (p *sessPressure) look(t SessionTable, now time.Time) (sessLine, bool) {
	refused := t.Refused - p.seen.Refused
	evicted := t.Evicted - p.seen.Evicted
	p.seen = t
	if refused > 0 || evicted > 0 {
		p.lastHit = now
	}
	var warn bool
	var msg string
	switch {
	case refused > 0 && !p.refusing:
		p.refusing, warn = true, true
		msg = " session table full, refusing new connections"
	case p.refusing && (refused > 0 || evicted > 0) && now.Sub(p.lastLine) >= sessSummaryEvery:
		// What the summary says is what happened since the line before:
		// refusals, or only sessions making way.
		if t.Refused != p.said.Refused {
			warn = true
			msg = " session table still full, refusing new connections"
		} else {
			msg = " session table still full, making room for new connections"
		}
	case evicted > 0 && !p.refusing && !p.noted:
		p.noted = true
		msg = " session table at its limit, making room for new connections"
	case (p.refusing || p.noted) && now.Sub(p.lastHit) >= sessQuietAfter:
		p.refusing, p.noted = false, false
		msg = " session table no longer under pressure"
	default:
		return sessLine{}, false
	}
	line := sessLine{warn: warn, msg: t.Name + msg, attr: []any{
		"table", t.Name, "active", t.Active, "limit", t.Limit,
		"refused_packets", t.Refused - p.said.Refused,
		"evicted_finished", t.EvictedFinished - p.said.EvictedFinished,
		"evicted_unanswered", t.EvictedUnanswered - p.said.EvictedUnanswered,
		"evicted_half_open", t.EvictedHalfOpen - p.said.EvictedHalfOpen,
		"evicted_datagram", t.EvictedDatagrams - p.said.EvictedDatagrams,
		"setting", sessSetting(t.Name),
	}}
	p.said, p.lastLine = t, now
	return line, true
}
