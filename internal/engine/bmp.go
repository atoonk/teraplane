package engine

// Wiring of the BMP receiver (internal/bmp) — the provenance plane for routers
// whose BGP speaker is FRR rather than the embedded one.
//
// The embedded speaker already knows which peer contributed which path, so
// Intent-Based Forwarding eligibility falls out of the best-path push
// (bgp.go, pushEligibility). FRR gives Teraplane its routes through linux-cp
// and netlink, and the kernel FIB fundamentally does not record which peer a
// route came from. BMP is the only channel that does.
//
// So this is a control-plane facility that IBF happens to be the first consumer
// of, and it is configured that way: `routing { bmp { listen ...; } }`, beside
// the speaker, not inside `forwarding {}`.
//
// StartBMP wires it at boot; reconcileBMPLocked keeps it in sync on every
// commit. Everything about WHAT may be published lives in internal/bmp.

import (
	"log/slog"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/atoonk/teraplane/internal/bmp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// StartBMP brings up the receiver from the active config. No-op without a bmp
// block. Boot-time and idempotent, like StartBGP.
func (e *Engine) StartBMP(log *slog.Logger) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.bmpLog == nil {
		e.bmpLog = log
	}
	if e.bmpSrv != nil {
		return nil
	}
	e.startBMPLocked(e.active.Load().Effective, nil)
	return nil
}

// reconcileBMPLocked brings the receiver in line with the just-committed config.
// The caller holds e.mu. Non-fatal, like the BGP reconcile.
//
// Two different things bring us here, and only one of them restarts anything:
// the bmp block itself changing (restart — the listener's address or the table
// it feeds is different), and the forwarding config changing which peers are
// bound to members (no restart — the receiver is told the new bindings and
// decides for itself what that costs, see bmp.Server.SetTargets).
func (e *Engine) reconcileBMPLocked(old, new *config.Config) {
	changed := old == nil || !reflect.DeepEqual(old.Routing.BMP, new.Routing.BMP)
	if changed {
		// The table the outgoing receiver published stays INSTALLED across the
		// restart, so its expiry clock has to travel with it. Without this the
		// replacement starts at PENDING with nothing published, expiry never
		// fires (it only ever fires from STALE), and an edit to the block
		// leaves the dataplane enforcing a table with no feed and no clock.
		var adopt *bmp.Snapshot
		if e.bmpSrv != nil {
			snap := e.bmpSrv.Snapshot()
			adopt = &snap
		}
		e.stopBMPLocked()
		e.startBMPLocked(new, adopt)
		return
	}
	if e.bmpSrv != nil {
		e.bmpSrv.SetTargets(e.bmpTargetsLocked(new))
	}
}

// bmpTargetsLocked is the peer-to-bit map for the table the receiver feeds.
func (e *Engine) bmpTargetsLocked(cfg *config.Config) map[netip.Addr]uint32 {
	out := map[netip.Addr]uint32{}
	if cfg.Routing.BMP == nil {
		return out
	}
	run := e.run.Load()
	if run == nil {
		return out
	}
	table := config.BMPTable(cfg.Routing.BMP)
	for _, t := range run.ForwardingEligTargets() {
		if t.Table == table {
			for a, b := range t.Bits {
				out[a] = b
			}
		}
	}
	return out
}

func (e *Engine) startBMPLocked(cfg *config.Config, adopt *bmp.Snapshot) {
	bm := cfg.Routing.BMP
	if bm == nil || bm.Listen == "" {
		return
	}
	table := config.BMPTable(bm)
	log := e.bmpLog
	if log == nil {
		log = slog.Default()
	}
	srv, err := bmp.Listen(bmp.Config{
		Listen:  bm.Listen,
		Table:   table,
		Settle:  time.Duration(bm.SettleMS) * time.Millisecond,
		Expiry:  time.Duration(bm.ExpirySeconds) * time.Second,
		Targets: e.bmpTargetsLocked(cfg),
		Allow:   config.BMPAllow(bm),
		Adopt:   adopt,
		Publish: func(t *dataplane.EligTable, st dataplane.EligState) {
			// Not under e.mu: publishes come from the receiver's own goroutines
			// at BGP churn rates, and the commit lock is not theirs to take.
			if run := e.run.Load(); run != nil {
				run.SetForwardingEligibility(table, t, st)
			}
		},
		Log: log,
	})
	if err != nil {
		// Not fatal, but not invisible either: remember why, and keep the
		// config so the bind can be retried without waiting for a commit.
		e.bmpErr = err.Error()
		e.bmpRetry = cfg
		log.Warn("bmp: listen", "address", bm.Listen, "table", table, "err", err)
		return
	}
	e.bmpErr, e.bmpRetry = "", nil
	e.bmpSrv = srv
	// Arm the table's state immediately. Until the first publish the runner has
	// no entry for this table at all, which reads as EligOff -- documented as
	// "nothing is gated" -- while the gated groups it feeds are very much
	// gating and falling back. A receiver that is configured but has never been
	// connected to is PENDING: nothing has been learned yet.
	//
	// Adoption is the exception: that table is real and already installed, and
	// the tracker has correctly labelled it STALE.
	if run := e.run.Load(); run != nil {
		// The tracker already knows the right answer for both cases: PENDING
		// with no table for a fresh receiver, STALE with the inherited one
		// after an adoption.
		run.SetForwardingEligibility(table, srv.Snapshot().Table, srv.State())
	}
	log.Info("bmp: receiver listening", "address", srv.Addr().String(), "table", table)
}

func (e *Engine) stopBMPLocked() {
	if e.bmpSrv == nil {
		return
	}
	// Stopping the receiver says nothing about anyone's routes, so the table it
	// published stays installed — but nothing is maintaining it any more, and a
	// group that keeps enforcing a table with no feed behind it would be
	// enforcing a guess. Mark it stale on the way out; the expiry timer that
	// would have retired it belongs to the tracker we are dropping, so an
	// operator who removes the block and leaves it removed sees a stale feed
	// rather than a silently frozen one.
	//
	// CLOSE FIRST. Publishes come from the receiver's own goroutines and do not
	// take e.mu, so one already in flight would land after the mark and put the
	// table back to FRESH -- with no feed behind it and nothing left to retire
	// it. Close joins those goroutines, so after it returns the last publish has
	// happened and the mark is the final word.
	table := e.bmpSrv.Table()
	e.bmpSrv.Close()
	if run := e.run.Load(); run != nil {
		if st := run.ForwardingEligState(); st[table] == dataplane.EligFresh {
			run.SetForwardingEligibilityState(table, dataplane.EligStale)
		}
	}
	e.bmpSrv = nil
	e.bmpErr, e.bmpRetry, e.bmpLastRetry = "", nil, time.Time{}
}

// StopBMP shuts the receiver down (daemon shutdown).
func (e *Engine) StopBMP() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopBMPLocked()
}

// BMPStatus is what `show bgp bmp` reports: whether a feed is configured, whether
// it is connected, and how fresh the provenance it produced is.
//
// The freshness is deliberately NOT the BGP session state and must never be read
// as one. A peer can be Established while this feed is stale — the sessions and
// the monitoring channel are different TCP connections to different daemons, and
// conflating them is how an operator ends up debugging the wrong one.
type BMPStatus struct {
	Configured bool                `json:"configured"`
	Listen     string              `json:"listen,omitempty"`
	Table      string              `json:"table,omitempty"`
	State      dataplane.EligState `json:"state"`
	Stats      bmp.Stats           `json:"stats"`
	// Peers is the session state the feed reported, which is NOT the same fact
	// as State above.
	Peers []bmp.PeerInfo `json:"peers,omitempty"`
	// Targets is the bound peer set: the addresses whose routes this feed turns
	// into forwarding eligibility.
	Targets []netip.Addr `json:"targets,omitempty"`
	// Allow is who may connect. Empty means the listener is on loopback, where
	// the operating system already answers the question.
	Allow []string `json:"allow,omitempty"`
	// Error is why the receiver is not running although one is configured.
	Error string `json:"error,omitempty"`
}

// bmpRetryEvery bounds how often a failed bind is retried. Frequent enough that
// an address coming up is picked up promptly, rare enough that a permanently
// bad listen address is not a log every quarter second.
const bmpRetryEvery = 5 * time.Second

// retryBMPLocked re-attempts a bind that failed. The caller holds e.mu.
//
// BGP has rebindBGPForAddrsLocked for exactly this reason -- a listen address
// may not exist yet when the daemon starts -- and BMP had no equivalent, so a
// bind that lost a race to a port, or ran before its address was up, stayed
// dead until somebody happened to commit again.
//
// The monitor that drives this only runs when a forwarding policy exists,
// which is exactly when a feed matters: a BMP receiver with no gated group
// behind it supplies provenance nothing consumes, so leaving it down until the
// next commit costs nothing.
func (e *Engine) retryBMPLocked(now time.Time) {
	if e.bmpSrv != nil || e.bmpRetry == nil {
		return
	}
	if !e.bmpLastRetry.IsZero() && now.Sub(e.bmpLastRetry) < bmpRetryEvery {
		return
	}
	e.bmpLastRetry = now
	e.startBMPLocked(e.bmpRetry, nil)
}

// BMPStatus returns the receiver's status, or Configured=false when there is none.
func (e *Engine) BMPStatus() BMPStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.bmpSrv == nil {
		if e.bmpErr != "" {
			// Configured, and not running. Saying so is the difference between
			// an operator fixing a listen address and an operator re-reading a
			// config block that is already correct.
			st := BMPStatus{Configured: true, Error: e.bmpErr}
			if cfg := e.bmpRetry; cfg != nil && cfg.Routing.BMP != nil {
				st.Listen, st.Table = cfg.Routing.BMP.Listen, config.BMPTable(cfg.Routing.BMP)
				st.Allow = append([]string(nil), cfg.Routing.BMP.Allow...)
			}
			return st
		}
		return BMPStatus{}
	}
	st := BMPStatus{
		Configured: true,
		Listen:     e.bmpSrv.Addr().String(),
		Table:      e.bmpSrv.Table(),
		State:      e.bmpSrv.State(),
		Stats:      e.bmpSrv.Stats(),
		Peers:      e.bmpSrv.Peers(),
	}
	for _, p := range e.bmpSrv.Allow() {
		st.Allow = append(st.Allow, p.String())
	}
	for a := range e.bmpSrv.Targets() {
		st.Targets = append(st.Targets, a)
	}
	sort.Slice(st.Targets, func(i, j int) bool { return st.Targets[i].Less(st.Targets[j]) })
	return st
}

// FwdProvenance describes where one routing table's forwarding eligibility comes
// from, how fresh it is, and what the SESSIONS behind it are doing.
//
// The last two are separate fields because they are separate facts. Freshness is
// about the channel that tells Teraplane which peer holds which route — the
// embedded speaker's own Loc-RIB, or a BMP feed from FRR. Session state is about
// the BGP connections themselves. With the embedded speaker the two rise and
// fall together; with BMP they do not, and an operator staring at a stale feed
// needs to see that every session is still Established rather than conclude the
// peers are gone.
type FwdProvenance struct {
	Table  string              `json:"table"`
	Source string              `json:"source"` // "speaker" | "bmp"
	State  dataplane.EligState `json:"state"`
	Detail string              `json:"detail,omitempty"`
	// Sessions is the state of each bound peer, as the source knows it.
	Sessions map[netip.Addr]string `json:"sessions,omitempty"`
}

// ForwardingProvenance reports, per routing table, where eligibility comes from.
// Empty when nothing is configured.
func (e *Engine) ForwardingProvenance() map[string]FwdProvenance {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]FwdProvenance{}
	run := e.run.Load()
	if run == nil {
		return out
	}
	states := run.ForwardingEligState()
	for _, t := range run.ForwardingEligTargets() {
		if len(t.Bits) == 0 {
			continue
		}
		p := FwdProvenance{Table: t.Table, State: states[t.Table], Sessions: map[netip.Addr]string{}}
		switch {
		case e.bmpSrv != nil && e.bmpSrv.Table() == t.Table:
			p.Source = "bmp"
			st := e.bmpSrv.Stats()
			if st.Connected {
				p.Detail = "feed connected on " + e.bmpSrv.Addr().String()
			} else {
				p.Detail = "no feed connected on " + e.bmpSrv.Addr().String()
			}
			for _, pi := range e.bmpSrv.Peers() {
				switch {
				case pi.Stale && pi.Up:
					// The last thing the feed said was "up", and the feed is
					// gone. Saying "up" would be asserting something nobody is
					// checking any more.
					p.Sessions[pi.Addr] = "up (last seen; feed is gone)"
				case pi.Up:
					p.Sessions[pi.Addr] = "up"
				default:
					p.Sessions[pi.Addr] = "down"
				}
			}
			for a := range t.Bits {
				if _, ok := p.Sessions[a]; !ok {
					p.Sessions[a] = "unknown (the feed has said nothing about this peer)"
				}
			}
		case e.bgpMgrs[t.Table] != nil:
			p.Source = "speaker"
			p.Detail = "the embedded bgp speaker"
			seen := map[netip.Addr]bool{}
			for _, n := range e.bgpMgrs[t.Table].Sessions() {
				a, err := netip.ParseAddr(n.Address)
				if err != nil {
					continue
				}
				if _, bound := t.Bits[a]; !bound {
					continue
				}
				p.Sessions[a], seen[a] = strings.ToLower(n.State), true
			}
			for a := range t.Bits {
				if !seen[a] {
					p.Sessions[a] = "not a configured neighbor"
				}
			}
		default:
			p.Source = "none"
			p.Detail = "no provenance source is running for this table"
			for a := range t.Bits {
				p.Sessions[a] = "unknown"
			}
		}
		out[t.Table] = p
	}
	return out
}
