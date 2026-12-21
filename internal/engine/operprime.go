package engine

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// Asking for an interface's next hops while its link waits out the up hold,
// so that the routes that come back with it at the end of the hold forward
// from their first packet. The runner says when a hold begins (a new
// runner.OperLink.PrimeRev, with a ring of the doorbell), this says what to
// ask for and keeps asking until it is answered or the hold is over, and the
// workers ask (dataplane/neighborprime.go).
//
// What is asked for is every distinct next hop that a route candidate of the
// interface's table names inside one of its connected subnets, and every
// link-local one scoped to it (primeTargetsLocked): static, BGP or any other
// source, every leg of an ECMP route and every group of a floating static.
// Those are the immediate next hops of whatever routes the loss took off the
// interface, and of the routes configured on it since. One address however
// many prefixes are behind it: the next-hop index is read, never the routes,
// and never a host of a subnet that no route names. At most
// dataplane.MaxPrimedPerIf per interface.
//
// The questions go out at once, from a goroutine of the hold's own once the
// sync that began the hold has released e.mu, and again primeRetries later
// for what is still unanswered, at a pace each port sets for all its
// interfaces together: at most primePortBudget questions per primePaceEvery,
// first questions and retries alike. One interface's next hops go out at once, as
// they all fit; a trunk whose hundred VLAN units are back together has its
// questions spread over the windows that follow, every next hop asked for
// within a time its count bounds, and the questions on any other port are
// not held up by them. The asking stops when everything is answered, and when
// the hold it was for is over (the interface is usable again, or its link is
// lost again: the stamp is gone either way), the runner is replaced, or the
// interface leaves the table or loses an address it was asking on
// (primeEndLocked). A loss stamp that lands in the hold (a coalesced one,
// issued late) ends it too, and the hold is asked for anew.

// primeTestAsk, when set, is called with the engine as each question goes to
// the workers (tests).
var primeTestAsk atomic.Pointer[func(*Engine)]

// primeRetries are when what is still unanswered is asked for again, from
// the first question.
var primeRetries = []time.Duration{100 * time.Millisecond, 300 * time.Millisecond}

// primePortBudget is how many questions one port is sent per
// primePaceEvery, all its interfaces (its VLAN units) together: one
// interface's dataplane.MaxPrimedPerIf at once. Variables for the tests.
var (
	primePortBudget = dataplane.MaxPrimedPerIf
	primePaceEvery  = 100 * time.Millisecond
)

// primePacer is the questions each port was sent in the current window of
// primePaceEvery. One per engine, shared by all its asking.
type primePacer struct {
	mu    sync.Mutex
	ports map[string]*primeWindow
}

type primeWindow struct {
	at   time.Time // the window's start
	used int       // questions sent in it
}

// take grants up to want questions on port at now: as many as the window
// has room for, or with all, want or none.
func (p *primePacer) take(port string, want int, now time.Time, all bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	at := now.Truncate(primePaceEvery)
	w := p.ports[port]
	if w == nil {
		if p.ports == nil {
			p.ports = map[string]*primeWindow{}
		}
		w = &primeWindow{}
		p.ports[port] = w
	}
	if !w.at.Equal(at) {
		w.at, w.used = at, 0
	}
	n := min(want, primePortBudget-w.used)
	if n <= 0 || all && n < want {
		return 0
	}
	w.used += n
	return n
}

// primeJob is the asking for one hold of one interface.
type primeJob struct {
	lif     config.LogicalIf
	run     *runner.Runner
	rev     uint64         // the hold's stamp (runner.OperLink.PrimeRev)
	loss    uint64         // the link's loss stamp when it began (runner.OperLink.LossRev)
	table   string         // the table the interface was in
	subnets []netip.Prefix // its connected subnets there, sorted
	stop    chan struct{}  // closed: the asking is over
	// view takes a view of the links (operLinksOf: the current runner's),
	// for the retries to see whether the hold is still on.
	view func() func(config.LogicalIf) runner.OperLink
	// retries is primeRetries when the job began.
	retries []time.Duration
	// ask asks the workers for hops on the interface, making their entries
	// with create, and reports how many are unanswered
	// (runner.PrimeNeighbors). A worker does nothing for it once stop is
	// closed.
	ask func(hops []netip.Addr, create bool) int
	// pace is the engine's: the port's budget, shared with its VLAN units.
	pace *primePacer
	wake chan struct{} // next hops added: the asking looks again

	mu      sync.Mutex
	hops    []netip.Addr // every next hop to ask for in the hold, in order
	asked   int          // hops[:asked] were asked for, their entries made
	rounds  []primeRound // the questions sent, by batch, with retries to come
	running bool         // a goroutine asks (primeAgain)
}

// primeRound is a batch of first questions, hops[from:to], sent at at, and
// the retry of primeRetries it waits for next.
type primeRound struct {
	from, to int
	at       time.Time
	next     int
}

// add adds hops to what j asks for, at most dataplane.MaxPrimedPerIf in all,
// and reports how many it added.
func (j *primeJob) add(hops []netip.Addr) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	n := 0
	for _, a := range hops {
		if len(j.hops) < dataplane.MaxPrimedPerIf && !slices.Contains(j.hops, a) {
			j.hops = append(j.hops, a)
			n++
		}
	}
	return n
}

// step asks for what is due at now, as far as the port's budget goes: the
// retries due of every round, then the first questions not sent yet, as one
// new round. It reports when it is next due, and whether there is anything
// more to do (more). The goroutine that asks for j (primeAgain, claim) stops
// when there is not, and that is decided here, under j.mu, with more: a
// goroutine that finds nothing more has stopped asking by the time anyone
// else looks.
func (j *primeJob) step(now time.Time) (next time.Time, more bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	soon := func(t time.Time) {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	window := now.Truncate(primePaceEvery).Add(primePaceEvery)
	port := j.lif.Device
	rounds := j.rounds[:0]
	for _, r := range j.rounds {
		if !r.at.Add(j.retries[r.next]).After(now) {
			if j.pace.take(port, r.to-r.from, now, true) == 0 {
				soon(window) // no room left in this window
				rounds = append(rounds, r)
				continue
			}
			r.next++
			if j.ask(j.hops[r.from:r.to], false) == 0 || r.next == len(j.retries) {
				continue // all answered, or the last retry
			}
		}
		soon(r.at.Add(j.retries[r.next]))
		rounds = append(rounds, r)
	}
	j.rounds = rounds
	if j.asked < len(j.hops) {
		if n := j.pace.take(port, len(j.hops)-j.asked, now, false); n > 0 {
			r := primeRound{from: j.asked, to: j.asked + n, at: now}
			j.asked = r.to
			if j.ask(j.hops[r.from:r.to], true) > 0 && len(j.retries) > 0 {
				j.rounds = append(j.rounds, r)
				soon(r.at.Add(j.retries[0]))
			}
		}
		if j.asked < len(j.hops) {
			soon(window)
		}
	}
	more = !next.IsZero()
	j.running = more
	return next, more
}

// claim says whether the caller is to start the goroutine that asks for j:
// true when none does, and from then on one does.
func (j *primeJob) claim() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.running {
		return false
	}
	j.running = true
	return true
}

// stopped ends the goroutine's asking for j, which is over.
func (j *primeJob) stopped() {
	j.mu.Lock()
	j.running = false
	j.mu.Unlock()
}

// primeEndLocked ends the asking that is over. Every sync calls it, commits
// and leases too, with the links it read and its mirrors. Caller holds e.mu.
//
// The asking for a hold is over when the hold is (the interface is usable
// again, or lost again: either way its stamp is not the job's), when the
// runner is replaced, and when the interface left the table it was asking in
// or its connected subnets there changed: an address it asked from may be
// gone, and a next hop it asked for may be another interface's. An interface
// still in the hold then is asked for anew at the next sync of the links,
// with what it has then (primeStartLocked).
//
// So is the asking of a hold whose link took a new loss stamp in it: a loss
// within operLossCoalesce of the one before is stamped at the end of that
// window, when the hold that followed it may have begun and been answered
// already. The workers forget what the hold learned when they apply the
// stamp, and the job, which took those answers, would never ask again. One
// begins anew in the same hold, with the stamp the workers have now.
func (e *Engine) primeEndLocked(mirrors []rib.Entry, links rib.Links) {
	run := e.run.Load()
	for lif, j := range e.primeJobs {
		link, ok := links[lif]
		if !ok || link.Eligible || link.Table != j.table || e.operPrimes[lif] != j.rev || link.LossRev != j.loss || j.run != run ||
			!slices.Equal(primeSubnets(mirrors, lif, j.table), j.subnets) {
			close(j.stop)
			delete(e.primeJobs, lif)
		}
	}
}

// primeStartLocked starts the asking for every interface whose hold began
// and is not asked for (operPrimes, sampled with links), and adds to the
// asking for one whose hold goes on the next hops its routes name now and
// did not when it began (a route configured or learned in the hold). A next
// hop no longer named is left to its entry's expiry. A sync of the links
// calls it once the workers have the links and the routes it changed
// (operSyncLocked): a loss and the hold after it that reach the engine as one
// view are cleaned up after (the workers forget what was learned there, and
// the routes through the interface leave with their adjacencies) before
// anything is asked. Caller holds e.mu.
func (e *Engine) primeStartLocked(eff *config.Config, links rib.Links) {
	run := e.run.Load()
	if run == nil || e.operLinksOf == nil || len(e.operPrimes) == 0 {
		return
	}
	mirrors := e.mirrorsLocked(eff)
	for lif, rev := range e.operPrimes {
		link, ok := links[lif]
		if !ok || link.Eligible {
			continue
		}
		if j := e.primeJobs[lif]; j != nil {
			e.primeMoreLocked(mirrors, lif, j)
			continue
		}
		j := &primeJob{lif: lif, run: run, rev: rev, loss: link.LossRev, table: link.Table, stop: make(chan struct{}), view: e.primeViewOf(lif),
			retries: primeRetries, pace: &e.primePace, wake: make(chan struct{}, 1)}
		j.ask = func(hops []netip.Addr, create bool) int {
			if f := primeTestAsk.Load(); f != nil {
				(*f)(e)
			}
			return run.PrimeNeighbors(lif, hops, create, j.stop) // nothing once the job is ended
		}
		j.subnets = primeSubnets(mirrors, lif, link.Table)
		j.add(e.primeTargetsLocked(mirrors, lif, link.Table, j.subnets))
		if e.primeJobs == nil {
			e.primeJobs = map[config.LogicalIf]*primeJob{}
		}
		e.primeJobs[lif] = j
		e.primeAskLocked(j)
	}
}

// primeRefreshLocked is primeStartLocked after a batch that may have changed
// the routes without a change of the links: a commit, and a batch of a
// dynamic source (the route API, BGP). A next hop configured or learned in
// a hold is asked for in it, and an interface whose asking the commit ended
// (its subnets changed, primeEndLocked) is asked for anew with what it has
// now. Without this both waited for the next change of a link, and a link
// that settles in its hold has none: the hold ended with the new gateway
// never asked for. Only a hold still on in the current view is asked for:
// the links fed last (operFed) may be behind it. Caller holds e.mu.
func (e *Engine) primeRefreshLocked(eff *config.Config) {
	if eff == nil || e.run.Load() == nil || e.operLinksOf == nil || len(e.operPrimes) == 0 {
		return
	}
	links := make(rib.Links, len(e.operPrimes))
	for lif, rev := range e.operPrimes {
		if l, ok := e.operFed[lif]; ok && !l.Eligible && e.primeHeld(lif, rev) {
			links[lif] = l
		}
	}
	e.primeStartLocked(eff, links)
}

// primeViewOf is where the asking for lif reads whether its hold is still
// on: the runner's view (operLinksOf), or for an irb unit, which the runner
// does not follow, what the last sync derived of it (irbLinks). The unit's
// hold is its members' (deriveIRB), and the sync that ends one ends the
// other.
func (e *Engine) primeViewOf(lif config.LogicalIf) func() func(config.LogicalIf) runner.OperLink {
	if lif.Device != config.IRBDevice {
		return e.operLinksOf
	}
	return func() func(config.LogicalIf) runner.OperLink {
		m := e.irbLinks.Load()
		return func(l config.LogicalIf) runner.OperLink {
			if m != nil {
				if o, ok := (*m)[l]; ok {
					return o
				}
			}
			return runner.OperLink{Eligible: true} // gone: no hold
		}
	}
}

// primeRefreshActiveLocked is primeRefreshLocked with the active
// configuration, for a batch of a dynamic source. Caller holds e.mu.
func (e *Engine) primeRefreshActiveLocked() {
	if a := e.active.Load(); a != nil {
		e.primeRefreshLocked(a.Effective)
	}
}

// primeHeld says whether lif is in the hold stamped rev in the current
// view. It takes no lock.
func (e *Engine) primeHeld(lif config.LogicalIf, rev uint64) bool {
	l := e.primeViewOf(lif)()(lif)
	return !l.Eligible && l.PrimeRev == rev
}

// primeMoreLocked adds to what j asks for in its hold the next hops lif's
// routes name now that it has not asked for, and asks for them. Caller
// holds e.mu.
func (e *Engine) primeMoreLocked(mirrors []rib.Entry, lif config.LogicalIf, j *primeJob) {
	if j.add(e.primeTargetsLocked(mirrors, lif, j.table, j.subnets)) > 0 {
		e.primeAskLocked(j)
	}
}

// primeAskLocked has j's goroutine ask for what j has due (primeAgain): a
// new one when none does, else the one that does is woken to look again.
// Nothing is asked here: each question is a round trip to the workers, which
// is not made under e.mu. Caller holds e.mu.
func (e *Engine) primeAskLocked(j *primeJob) {
	if j.claim() {
		go e.primeAgain(j)
		return
	}
	select {
	case j.wake <- struct{}{}:
	default:
	}
}

// primeAgain asks for what j has due, when it is due (step: the retries, and
// the first questions the port's budget held back), for as long as the hold
// j is for goes on and there is anything to ask. Its first look is at once,
// once the caller that started it has released e.mu: the sync that started
// it has given the workers its links and routes by then.
func (e *Engine) primeAgain(j *primeJob) {
	// A barrier: the sync that started this holds e.mu until it is done.
	e.mu.Lock()
	e.mu.Unlock()
	var next time.Time // the first look is due now
	for {
		t := time.NewTimer(time.Until(next))
		select {
		case <-j.stop:
			t.Stop()
			j.stopped()
			return
		case <-j.wake:
			t.Stop()
		case <-t.C:
		}
		if !e.primeLive(j.lif, j) {
			j.stopped()
			return
		}
		var more bool
		if next, more = j.step(time.Now()); !more {
			return
		}
	}
}

// primeLive says whether the hold j asks for is still on: nothing ended the
// asking (primeEndLocked), its runner is the current one, and the
// interface's link is in that hold yet. It takes no lock.
func (e *Engine) primeLive(lif config.LogicalIf, j *primeJob) bool {
	select {
	case <-j.stop:
		return false
	default:
	}
	if e.run.Load() != j.run {
		return false
	}
	l := j.view()(lif)
	return !l.Eligible && l.PrimeRev == j.rev && l.LossRev == j.loss
}

// primeSubnets is lif's connected subnets in table, in order.
func primeSubnets(mirrors []rib.Entry, lif config.LogicalIf, table string) []netip.Prefix {
	var out []netip.Prefix
	for _, m := range mirrors {
		if m.If == lif && m.Table == table && m.Source == rib.SourceConnected && !slices.Contains(out, m.Prefix) {
			out = append(out, m.Prefix)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// primeTargetsLocked is what to ask for on lif in table, whose connected
// subnets there are subnets (see the top of this file). Never one of lif's
// own addresses, and at most dataplane.MaxPrimedPerIf. Caller holds e.mu.
func (e *Engine) primeTargetsLocked(mirrors []rib.Entry, lif config.LogicalIf, table string, subnets []netip.Prefix) []netip.Addr {
	own := map[netip.Addr]bool{}
	for _, m := range mirrors {
		if m.If == lif && m.Source == rib.SourceLocal {
			own[m.Prefix.Addr()] = true
		}
	}
	var hops []netip.Addr
	seen := map[netip.Addr]bool{}
	add := func(as []netip.Addr) {
		for _, a := range as {
			if len(hops) < dataplane.MaxPrimedPerIf && !own[a] && !seen[a] {
				seen[a] = true
				hops = append(hops, a)
			}
		}
	}
	for _, p := range subnets {
		add(e.rib.NextHopsIn(table, p, dataplane.MaxPrimedPerIf+len(own)))
	}
	add(e.rib.ScopedNextHops(table, lif, dataplane.MaxPrimedPerIf))
	return hops
}
