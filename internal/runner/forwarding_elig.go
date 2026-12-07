package runner

// BGP-aware per-destination forwarding eligibility, control-plane half
// (docs/DESIGN-IBF.md, F2).
//
// Two identifier spaces live here, and both exist for the same reason the member
// id allocator does: something the datapath holds must not change meaning
// underneath it.
//
//   - The TARGET BIT. Each distinct address that binds a member to BGP paths
//     gets one bit per routing table. Allocation is monotonic and per table, not
//     derived from the sorted target set, because a derived assignment renumbers
//     its neighbours every time a target is added — and a member whose bit moved
//     is gated against a table built for the old numbering until the next BGP
//     push replaces it.
//   - The TABLE INDEX, a dense small integer the datapath uses to find a
//     table's eligibility view without a map probe on the packet path.
//
// A newly allocated bit has no entry in any table yet, so its member is
// ineligible until the next push arrives (milliseconds). That is the right way
// round: a member is not presumed to have paths it has not been shown to have.

import (
	"net/netip"
	"sort"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// eligTargetKey identifies one bound target: an address, in a routing table.
type eligTargetKey struct {
	table string
	addr  netip.Addr
}

// eligBitFor returns the stable bit for a target, allocating on first sight.
// Returns 0 when the table's bit space is exhausted — the config validator
// refuses that at commit, so reaching it means a path bypassed validation, and
// an unbound member is a great deal better than one aliased onto someone else's
// bit. Called with mapMu held.
func (r *Runner) eligBitFor(k eligTargetKey) uint32 {
	if r.eligBits == nil {
		r.eligBits = map[eligTargetKey]uint32{}
		r.eligNextBit = map[string]uint{}
	}
	if b, ok := r.eligBits[k]; ok {
		return b
	}
	used := uint32(0)
	for kk, b := range r.eligBits {
		if kk.table == k.table {
			used |= b
		}
	}
	for i := uint(0); i < dataplane.EligMaxTargets; i++ {
		b := uint32(1) << ((r.eligNextBit[k.table] + i) % dataplane.EligMaxTargets)
		if used&b == 0 {
			r.eligBits[k] = b
			r.eligNextBit[k.table]++
			return b
		}
	}
	return 0
}

// eligTabFor returns a routing table's dense eligibility-view index, allocating
// on first sight. Indexes are never reused for a different table while the
// daemon runs, for the same reason member ids are not. Called with mapMu held.
//
// ok is false once the index space is exhausted. The index is a uint8 and
// entries are never removed, so the 257th DISTINCT table name committed over a
// daemon's life used to wrap to 0 and silently read another table's
// eligibility view -- a member answering a question about somebody else's
// routes. Refusing is the only safe answer; the caller drops the member, which
// makes it take no traffic rather than the wrong traffic.
func (r *Runner) eligTabFor(table string) (uint8, bool) {
	if r.eligTabs == nil {
		r.eligTabs = map[string]uint8{}
	}
	if t, ok := r.eligTabs[table]; ok {
		return t, true
	}
	if len(r.eligTabs) > 0xFF {
		return 0, false
	}
	t := uint8(len(r.eligTabs))
	r.eligTabs[table] = t
	return t, true
}

// eligPruneTargets forgets targets the config no longer names, so the per-table
// bit space does not fill with corpses. A target that returns gets a fresh bit,
// which is right: while it was gone, nothing was gated on it.
func (r *Runner) eligPruneTargets(cfg *config.Config) {
	if len(r.eligBits) == 0 {
		return
	}
	live := map[eligTargetKey]bool{}
	for _, g := range cfg.Forwarding.Groups {
		if !g.BGPEligibility {
			continue
		}
		tbl := config.GroupTable(g)
		for _, m := range g.Members {
			if m.Inactive {
				continue
			}
			if a, bound := config.EligBoundTarget(cfg, m); bound {
				live[eligTargetKey{tbl, a}] = true
			}
		}
	}
	for k := range r.eligBits {
		if !live[k] {
			delete(r.eligBits, k)
		}
	}
}

// FwdEligTargets is one routing table's target-to-bit map, handed to whatever
// produces that table's route provenance (the embedded speaker today, a BMP
// feed later). The producer owns the paths; this owns which addresses matter
// and what each one is called.
type FwdEligTargets struct {
	Table string
	Bits  map[netip.Addr]uint32
}

// ForwardingEligTargets returns the current target map per routing table, for
// every table that has an eligibility-enabled group. Empty when the feature is
// not configured anywhere.
func (r *Runner) ForwardingEligTargets() []FwdEligTargets {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	byTable := map[string]map[netip.Addr]uint32{}
	for k, b := range r.eligBits {
		if byTable[k.table] == nil {
			byTable[k.table] = map[netip.Addr]uint32{}
		}
		byTable[k.table][k.addr] = b
	}
	names := make([]string, 0, len(byTable))
	for n := range byTable {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]FwdEligTargets, 0, len(names))
	for _, n := range names {
		out = append(out, FwdEligTargets{Table: n, Bits: byTable[n]})
	}
	return out
}

// SetForwardingEligibility installs one routing table's compiled eligibility on
// every worker. Separate from SetForwarding on purpose: BGP churn replaces this
// many times between config commits, and rebuilding the forwarding program for a
// route update would rebuild every group's bucket table with it.
func (r *Runner) SetForwardingEligibility(table string, t *dataplane.EligTable, state dataplane.EligState) {
	r.mapMu.Lock()
	tab, ok := r.eligTabFor(table)
	if r.eligState == nil {
		r.eligState = map[string]dataplane.EligState{}
	}
	r.eligState[table] = state
	r.mapMu.Unlock()
	if !ok {
		return // no index: no member of this table was gated either
	}
	r.Exec(func(dp *dataplane.Dataplane) { dp.SetForwardingEligibility(tab, t, state) })
}

// SetForwardingEligibilityState changes a table's provenance freshness without
// touching the table itself. Used when the feed goes away: the last complete
// view is still the best information anyone has, but calling it fresh when
// nothing is maintaining it would be a lie.
func (r *Runner) SetForwardingEligibilityState(table string, state dataplane.EligState) {
	r.mapMu.Lock()
	tab, ok := r.eligTabFor(table)
	if r.eligState == nil {
		r.eligState = map[string]dataplane.EligState{}
	}
	r.eligState[table] = state
	r.mapMu.Unlock()
	if !ok {
		return
	}
	r.Exec(func(dp *dataplane.Dataplane) { dp.SetForwardingEligibilityState(tab, state) })
}

// ForwardingEligState reports each table's eligibility state, for observability.
func (r *Runner) ForwardingEligState() map[string]dataplane.EligState {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	out := make(map[string]dataplane.EligState, len(r.eligState))
	for k, v := range r.eligState {
		out[k] = v
	}
	return out
}
