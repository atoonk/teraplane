package runner

import (
	"log/slog"

	"github.com/atoonk/teraplane/internal/lacp"
)

// What a bond and its members are doing, in the words `show bonds` uses, and
// the one place a change of it is reported: a log line, and a notice the API
// server turns into an event (DrainNotices).

// BondChange is one reported change. Member is empty when it is the bond's
// own state that changed.
type BondChange struct {
	Bond   string
	Member string
	From   string
	To     string
}

// bondSeen is a bond's state as last reported.
type bondSeen struct {
	state   string            // BondStateUp, ...
	members map[string]string // member -> state
}

// The states of a bond.
const (
	BondStateUp       = "up"
	BondStateDown     = "down"
	BondStateBelowMin = "down (below min-links)"
)

// Member states of a static bond. An LACP member's is LACPMemberState.
const (
	bondMemberActive   = "active"
	bondMemberLinkDown = "link down"
	bondMemberHeld     = "held (below min-links)"
)

// LACPMemberState is the one-line state of an LACP member: the mux state, and
// why it is not carrying traffic when the mux state alone would mislead.
// below is whether the bond is under its min-links.
func LACPMemberState(ps lacp.PortStatus, below bool) string {
	state := ps.Mux.String()
	switch {
	case ps.Rx == lacp.RxPortDisabled:
		// The link is down. The member keeps its place and the partner it
		// last had, so it can rejoin without the wait when the link returns;
		// say so, or "attached" reads as a healthy state.
		return state + " (link down)"
	case ps.RxLoop > 0 && ps.Actor.State&lacp.Defaulted != 0:
		return state + " (looped)" // it hears only this router's own LACPDUs
	case ps.HeldBack:
		// The link min-links is short of, when the partner is why.
		return state + " (held out of sync by the partner)"
	case ps.Selected == lacp.Standby && below:
		return state + " (below min-links)"
	case ps.Selected == lacp.Standby:
		return state + " (other partner)" // not the system the bundle is with
	case ps.Rx == lacp.RxExpired && ps.RxPDUs > 0:
		return state + " (partner silent)" // nothing heard for the timeout
	case ps.Rx == lacp.RxExpired:
		return state + " (no partner yet)" // a new member: nothing heard so far
	case ps.Actor.State&lacp.Defaulted != 0:
		return state + " (no partner)"
	}
	return state
}

// bondReport logs what changed in a bond since the last call and queues a
// notice for each change. Nothing is reported the first time a bond is seen:
// that is its starting state, not a change. Caller holds bondMu.
func (r *Runner) bondReport(name, state string, members map[string]string) {
	was, known := r.bondSeen[name]
	if r.bondSeen == nil {
		r.bondSeen = map[string]bondSeen{}
	}
	r.bondSeen[name] = bondSeen{state: state, members: members}
	if !known {
		return
	}
	for m, to := range members {
		from, had := was.members[m]
		if !had {
			from = "not a member"
		}
		if from == to {
			continue
		}
		// A member joining or leaving the set that carries traffic is news.
		// The steps of a negotiation on the way there are not: four lines
		// per member each time a bundle forms.
		if !carrying(from) && !carrying(to) && had {
			slog.Debug("bond member", "bond", name, "member", m, "from", from, "to", to)
			continue
		}
		slog.Info("bond member", "bond", name, "member", m, "from", from, "to", to)
		r.note(BondChange{Bond: name, Member: m, From: from, To: to})
	}
	for m, from := range was.members {
		if _, still := members[m]; !still {
			slog.Info("bond member", "bond", name, "member", m, "from", from, "to", "removed")
			r.note(BondChange{Bond: name, Member: m, From: from, To: "removed"})
		}
	}
	if was.state != state {
		slog.Info("bond", "bond", name, "from", was.state, "to", state)
		r.note(BondChange{Bond: name, From: was.state, To: state})
	}
}

// carrying reports whether a member state is one in which it sends.
func carrying(state string) bool {
	return state == bondMemberActive || state == lacp.MuxDistributing.String()
}

// maxNotes bounds the notices kept for a reader that never comes.
const maxNotes = 1024

func (r *Runner) note(n any) {
	r.noteMu.Lock()
	if len(r.notes) < maxNotes {
		r.notes = append(r.notes, n)
	}
	r.noteMu.Unlock()
}

// takeNotes removes the queued notices take accepts and returns them, oldest
// first, leaving the others queued in order.
func (r *Runner) takeNotes(take func(any) bool) []any {
	r.noteMu.Lock()
	defer r.noteMu.Unlock()
	var out []any
	kept := r.notes[:0]
	for _, n := range r.notes {
		if take(n) {
			out = append(out, n)
			continue
		}
		kept = append(kept, n)
	}
	r.notes = kept
	return out
}

// DrainNotices returns the state changes reported since the last call, oldest
// first: BondChange, VRRPChange, BFDChange, DHCPChange and LinkChange values. The log has each of
// them already; this is for the event stream.
func (r *Runner) DrainNotices() []any {
	r.noteMu.Lock()
	out := r.notes
	r.notes = nil
	r.noteMu.Unlock()
	return out
}

// BondBrief is what `show bonds` says of a bond beyond its counters.
type BondBrief struct {
	State    string          // BondStateUp, ...
	BelowMin bool            // fewer usable members than min-links
	Link     map[string]bool // member -> its link is up
	Member   map[string]string
}

// BondBriefOf returns a bond's reported state. ok is false until the monitor
// has looked at the bond once, and for a name that is no bond.
func (r *Runner) BondBriefOf(name string) (b BondBrief, ok bool) {
	r.bondMu.Lock()
	seen, ok := r.bondSeen[name]
	ap, _, isBond := r.bondPorts(name)
	r.bondMu.Unlock()
	if !ok || !isBond {
		return b, false
	}
	b.State, b.BelowMin = seen.state, seen.state == BondStateBelowMin
	b.Member = seen.members
	b.Link = map[string]bool{}
	for _, m := range ap.members {
		b.Link[m], _, _ = r.bondMemberLink(m)
	}
	return b, true
}
