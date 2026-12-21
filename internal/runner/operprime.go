package runner

import (
	"net/netip"
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// When to ask for a port's next hops again after its link was lost: as soon
// as the link reads up and routing waits out the up hold. What was learned
// there was forgotten with the loss (OperLink.LossRev), and the routes that
// come back at the end of the hold need it: asked for now, the answers are in
// before the routes are. The engine decides what to ask for and the
// dataplane asks (dataplane/neighborprime.go); this is only the moment.
//
// The moment is published as a stamp beside the decision (OperLink.PrimeRev),
// with a ring of a hook of its own as the hold begins (SetPrimeHook: the
// decision has not changed, and operRev and the oper hook stay its). A
// hold that ends, in routing or in another loss, takes its stamp away, with
// no ring: whoever is still asking for that hold sees it gone and stops.

// operPrimeRevs stamps the up holds, of every port of every runner of the
// process: no two holds have one stamp.
var operPrimeRevs atomic.Uint64

// operPrimeState is the up hold a machine is in, if any.
type operPrimeState struct {
	in  bool   // its link reads up, and routing may not use it yet
	rev uint64 // the stamp of that hold; zero when not in one

	// learned is a hold begun since the last loss stamp, with the port not
	// routed since: the workers may have learned its next hops there, and the
	// next loss confirmed is to take a stamp for them to forget it. A hold
	// that ends in no answer (a read that failed, evidence gone stale) keeps
	// it: not knowing whether the link went does not settle what was learned.
	learned bool
}

// operPrimeLocked records whether m is in an up hold after an input to it
// (operNoteLocked: every input, the ones that changed nothing too), and
// publishes a change of that. A hold that begins takes a new stamp and rings
// the prime hook (primeBell: the caller rings once it holds no lock,
// operRing).
//
// A hold that ends in another loss of the link (read down, or gone) is a
// loss, though routing never used the port in between and its decision does
// not change: the workers asked for its next hops and learned there during
// the hold. It takes a new loss stamp (OperLink.LossRev; coalesced with the
// port's last one when that was less than operLossCoalesce ago), published
// with a revision and a ring of the oper hook as a change of the decision
// is.
//
// A hold that ends in no answer (a read that failed, evidence gone stale) is
// not a loss: nothing says the link went. What the workers learned during it
// must still be forgotten, so the next loss confirmed, with the port not
// routed in between, takes the stamp (operPrimeState.learned). Caller holds
// linkMu.
func (r *Runner) operPrimeLocked(m *operMachine) {
	st := m.status()
	in := !st.Eligible && st.Reason == OperReasonHoldUp
	was := r.operPrime[m]
	now := was
	switch {
	case in && !was.in:
		now = operPrimeState{in: true, rev: operPrimeRevs.Add(1), learned: true}
	case !in:
		now.in, now.rev = false, 0
	}
	if st.Eligible {
		// Routed: a loss from here is a change of the decision, and takes
		// its stamp there (operNoteLocked).
		now.learned = false
	}
	lost := now.learned && !in && !st.Eligible && (m.ev.phys == OperDown || m.ev.absent)
	if lost {
		now.learned = false
	}
	if now == was {
		return
	}
	if r.operPrime == nil {
		r.operPrime = make(map[*operMachine]operPrimeState)
	}
	r.operPrime[m] = now
	stamped := lost && r.operStampLocked(m)
	r.operStoreLocked()
	if in && !was.in {
		r.primeBell.Store(true)
	}
	if stamped {
		r.operRev.Add(1)
		r.operBell.Store(true)
	}
}

// SetPrimeHook registers fn to be called after an up hold began (a new
// OperLink.PrimeRev); nil removes it. One slot: the engine's. It is rung as
// the oper hook is (operRing), with no runner lock held, and the same rules
// hold: fn must not block.
func (r *Runner) SetPrimeHook(fn func()) {
	if fn == nil {
		r.primeHook.Store(nil)
		return
	}
	r.primeHook.Store(&fn)
}

// primeRing rings the prime hook if a hold began since it last rang.
func (r *Runner) primeRing() {
	if !r.primeBell.Swap(false) {
		return
	}
	if fn := r.primeHook.Load(); fn != nil {
		(*fn)()
	}
}

// PrimeNeighbors asks for the next hops hops on lif (dataplane
// PrimeNeighbors). With create, every worker makes an entry for each one
// that has none, and once they all have, one worker asks; without, one
// worker asks again for those of them still unanswered. It reports how many
// are, on the worker that asked (zero for an interface the runner does not
// have).
//
// A link-local IPv6 next hop is asked for without its zone: lif is its scope.
//
// Once stop is closed nothing more is done: a worker that runs either step
// after that makes no entry and asks nothing. The caller closes it when the
// asking is over, before it changes what the workers know of lif (a loss
// that makes them forget what they learned there, a change of its subnets),
// so a step that is still on its way to them cannot follow that change and
// outlive it. nil never closes.
func (r *Runner) PrimeNeighbors(lif config.LogicalIf, hops []netip.Addr, create bool, stop <-chan struct{}) (pending int) {
	id, ok := r.IfID(lif)
	if !ok || len(hops) == 0 {
		return 0
	}
	var v4 []uint32
	var v6 []dataplane.IP6
	for _, a := range hops {
		a = a.WithZone("")
		switch {
		case a.Is4():
			b := a.As4()
			v4 = append(v4, uint32(b[0])<<24|uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3]))
		case a.Is6() && !a.Is4In6():
			v6 = append(v6, dataplane.IP6(a.As16()))
		}
	}
	if create {
		// Every worker makes its entries first, and the questions leave
		// after: an answer that lands on a worker before it has its entry
		// would find none there.
		r.Exec(func(dp *dataplane.Dataplane) {
			if !primeStopped(stop) {
				dp.PrimeNeighbors(id, v4, v6, true, false)
			}
		})
	}
	r.ExecOne(func(dp *dataplane.Dataplane) {
		if !primeStopped(stop) {
			pending = dp.PrimeNeighbors(id, v4, v6, false, true)
		}
	})
	return pending
}

// primeStopped reports whether stop is closed (PrimeNeighbors).
func primeStopped(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}
