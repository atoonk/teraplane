package engine

import (
	"cmp"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/bfd"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// BFD sessions and the routes that follow them.
//
// The runner runs the sessions (runner/bfd.go); which ones is computed here,
// from the configuration's clients (a static route's next-hops, a BGP
// neighbor) and the connected networks, and handed over whole (SetBFD). Like
// DHCP (dhcp.go), the runner rings a bell when a session changes and the
// engine reads them all. A static route with bfd keeps only the next-hops
// whose session is usable (staticsOf), so a change of usability resyncs the
// static source.

// bfdKey is a session as its clients see it: a peer in a table. The runner's
// key, (interface, peer, local), is what the peer resolves to.
type bfdKey struct {
	Table string
	Peer  netip.Addr
}

// bfdEach calls f for every client of a session in eff: each next-hop of a
// route with bfd and each BGP neighbor with bfd. local is a BGP neighbor's
// local-address, when it has one.
func bfdEach(eff *config.Config, f func(k bfdKey, client string, d *config.BFDConfig, local netip.Addr)) {
	for tn, t := range eff.Routing.Tables {
		for pfx, rt := range t.Routes {
			if rt.BFD == nil {
				continue
			}
			client := "static " + pfx.String()
			if tn != "main" {
				client = "static " + tn + " " + pfx.String()
			}
			for _, h := range rt.Hops() {
				f(bfdKey{tn, h}, client, rt.BFD, netip.Addr{})
			}
		}
	}
	if bg := eff.Routing.BGP; bg != nil {
		for ip, n := range bg.Neighbors {
			if n.BFD == nil {
				continue
			}
			table := cmp.Or(n.Table, "main")
			f(bfdKey{table, ip}, "bgp "+ip.String(), n.BFD, n.LocalAddress)
		}
	}
}

// bfdClientsOf is the clients of each session, sorted, as `show bfd` names
// them: "static [<table> ]<prefix>" and "bgp <peer>".
func bfdClientsOf(eff *config.Config) map[bfdKey][]string {
	out := map[bfdKey][]string{}
	bfdEach(eff, func(k bfdKey, client string, _ *config.BFDConfig, _ netip.Addr) {
		if !slices.Contains(out[k], client) {
			out[k] = append(out[k], client)
		}
	})
	for _, c := range out {
		slices.Sort(c)
	}
	return out
}

// bfdWants is the sessions eff asks for, one per (table, peer), and the
// interface each peer resolved to (zero: none). The interface is the one whose
// connected network in cands(table) is the longest to contain the peer; the
// source is that interface's local address in the network, or a BGP
// neighbor's local-address. Several clients of one peer share the session
// with the smallest interval and the smallest multiplier any asks for. Where
// they disagree on the source, the BGP neighbor's local-address wins: the
// operator named it, the route's is only derived. Sorted by table and peer.
func bfdWants(eff *config.Config, cands func(table string) []rib.Entry) ([]runner.BFDWant, map[bfdKey]config.LogicalIf) {
	type acc struct {
		p     bfd.Params
		local netip.Addr // a BGP neighbor's local-address
	}
	m := map[bfdKey]*acc{}
	bfdEach(eff, func(k bfdKey, _ string, d *config.BFDConfig, local netip.Addr) {
		a := m[k]
		if a == nil {
			a = &acc{p: bfd.Params{Interval: d.Interval(), Multiplier: d.Mult()}}
			m[k] = a
		}
		a.p.Interval, a.p.Multiplier = min(a.p.Interval, d.Interval()), min(a.p.Multiplier, d.Mult())
		if local.IsValid() {
			a.local = local
		}
	})
	keys := slices.SortedFunc(maps.Keys(m), func(a, b bfdKey) int {
		return cmp.Or(cmp.Compare(a.Table, b.Table), a.Peer.Compare(b.Peer))
	})
	ifs := make(map[bfdKey]config.LogicalIf, len(keys))
	var wants []runner.BFDWant
	at := map[runner.BFDWant]int{} // by the runner's key, (If, Peer, Local)
	for _, k := range keys {
		a := m[k]
		w := runner.BFDWant{Peer: k.Peer, Local: a.local, Params: a.p}
		kc := cands(k.Table)
		if conn, ok := bfdConnected(kc, k.Peer); ok {
			w.If = conn.If
			if !w.Local.IsValid() {
				w.Local = bfdLocalIn(kc, conn)
			}
		} else {
			w.Reason = "no connected network"
		}
		ifs[k] = w.If
		// Two tables meet on one runner key only for a peer resolved in
		// neither (no interface): one listing is enough.
		rk := runner.BFDWant{If: w.If, Peer: w.Peer, Local: w.Local}
		if i, ok := at[rk]; ok {
			p := &wants[i].Params
			p.Interval, p.Multiplier = min(p.Interval, w.Params.Interval), min(p.Multiplier, w.Params.Multiplier)
			continue
		}
		at[rk] = len(wants)
		wants = append(wants, w)
	}
	return wants, ifs
}

// bfdConnected is the connected entry with the longest prefix containing peer;
// where several interfaces carry that prefix, the first of them in cands
// (bfdCandsLocked sorts them).
func bfdConnected(cands []rib.Entry, peer netip.Addr) (rib.Entry, bool) {
	var best rib.Entry
	found := false
	for _, c := range cands {
		if c.Source == rib.SourceConnected && c.Prefix.Contains(peer) && (!found || c.Prefix.Bits() > best.Prefix.Bits()) {
			best, found = c, true
		}
	}
	return best, found
}

// bfdLocalIn is the address conn's interface has in conn's network.
func bfdLocalIn(cands []rib.Entry, conn rib.Entry) netip.Addr {
	for _, c := range cands {
		if c.Source == rib.SourceLocal && c.If == conn.If && conn.Prefix.Contains(c.Prefix.Addr()) {
			return c.Prefix.Addr()
		}
	}
	return netip.Addr{}
}

// bfdCandsLocked is the connected and local entries of eff by table: the
// mirrors, read from the config and the leases rather than from the RIB,
// which holds whole routing tables. They are read on the first call: a
// configuration without bfd asks for none.
//
// Sorted by interface, device then VLAN, which is the order the RIB picks the
// owner of a connected prefix in (rib.SyncInterfaces). Where two interfaces
// carry one prefix the session is on the first of them, whatever the order
// the configuration was walked in, and that is the interface the RIB uses
// for the prefix whenever routing may use it at all. The session stays there
// when it may not: it answers for nothing meanwhile (bfdSyncLocked) and is
// there, up or soon up, when the link is back. Caller holds e.mu.
func (e *Engine) bfdCandsLocked(eff *config.Config) func(table string) []rib.Entry {
	var by map[string][]rib.Entry
	return func(table string) []rib.Entry {
		if by == nil {
			by = map[string][]rib.Entry{}
			for _, m := range e.mirrorsLocked(eff) {
				by[m.Table] = append(by[m.Table], m)
			}
			for _, c := range by {
				// Stable: the addresses of one interface stay in the order
				// the configuration lists them (bfdLocalIn takes the first).
				slices.SortStableFunc(c, func(a, b rib.Entry) int {
					return cmp.Or(cmp.Compare(a.If.Device, b.If.Device), cmp.Compare(a.If.VLAN, b.If.VLAN))
				})
			}
		}
		return by[table]
	}
}

// bfdAttachLocked makes run the runner whose sessions the routes follow: at
// boot and after every port restart. A new runner's sessions start Down, so
// what was usable is forgotten (the routes reinstalled next leave out the bfd
// next-hops until their sessions are Up again). Caller holds e.mu.
func (e *Engine) bfdAttachLocked(run *runner.Runner, eff *config.Config) {
	run.SetBFDHook(e.bfdBell)
	e.bfdStatus, e.bfdClients = nil, nil
	if wants, _ := bfdWants(eff, e.bfdCandsLocked(eff)); len(wants) > 0 {
		run.SetBFD(wants)
		// The runner rings only on a change of state: without this read,
		// `show bfd` lists none of these sessions until each first changes,
		// and one to a dead peer never does.
		e.bfdBell()
	}
}

// bfdBell is the runner's doorbell. It runs with the runner's BFD lock held,
// possibly inside a SetBFD a commit makes under e.mu, so it takes no lock and
// starts at most one reader.
func (e *Engine) bfdBell() {
	if e.bfdPending.CompareAndSwap(false, true) {
		go e.bfdSync()
	}
}

func (e *Engine) bfdSync() {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Cleared before the read below: a ring from here on starts a new reader.
	e.bfdPending.Store(false)
	if e.vrrpClosed {
		return
	}
	e.bfdSyncLocked(e.active.Load().Effective)
}

// bfdSyncLocked hands the runner the sessions eff asks for, reads their state
// back, and resyncs the static source when what is usable, or which routes
// ask, changed. Run at the end of every commit (a client's own change, a
// next-hop or a table, is no KindBFD), when the connected networks move
// (dhcpSyncLocked), when an interface's eligibility changes (operSyncLocked),
// and on the bell. Caller holds e.mu.
//
// A next hop is usable on the word of one session, the one on the interface
// its connected network belongs to (bfdCandsLocked), and only while routing
// may use that interface. Two interfaces may carry one subnet: when the one
// the session runs on loses its link the connected route moves to the other,
// and the next hop is out of its routes until the first is back, however long
// the session there stays up. The session is not moved to the other
// interface: nothing vouches for the next hop there.
func (e *Engine) bfdSyncLocked(eff *config.Config) {
	run := e.run.Load()
	if run == nil {
		return
	}
	wants, ifs := bfdWants(eff, e.bfdCandsLocked(eff))
	if len(wants) > 0 || len(e.bfdStatus) > 0 {
		run.SetBFD(wants) // only when there is or was a session: a config without bfd never reaches the runner
	}
	type live struct {
		If   config.LogicalIf
		Peer netip.Addr
	}
	by := map[live]runner.BFDStatus{}
	for _, s := range run.BFDSessions() {
		if s.State != bfd.StateAdminDown { // ours going away, not the one wanted
			by[live{s.If, s.Peer.Unmap()}] = s
		}
	}
	st := make(map[bfdKey]runner.BFDStatus, len(ifs))
	for k, lif := range ifs {
		var s runner.BFDStatus
		if lif != (config.LogicalIf{}) {
			// The session answers for the path through its own interface
			// and no other, so only while that interface is the one the
			// RIB reaches the peer by: while routing may use it. A link
			// that is down has not failed the session yet, and the peer's
			// network may meanwhile be another interface's that carries it
			// too. Usable on the links the RIB has and on the ones last
			// sampled: back only after the routes have returned. The loss
			// before the routes move away is bfdGuardLocked's, in whichever
			// sync reads the change first.
			s = by[live{lif, k.Peer.Unmap()}]
			s.Usable = s.Usable && linkUsable(e.operLinks, k.Table, lif) && linkUsable(e.operFed, k.Table, lif)
		}
		st[k] = s
	}
	clients := bfdClientsOf(eff)
	changed := !maps.EqualFunc(st, e.bfdStatus, func(a, b runner.BFDStatus) bool { return a.Usable == b.Usable }) ||
		!maps.EqualFunc(clients, e.bfdClients, slices.Equal[[]string])
	for _, k := range bfdLost(e.bfdStatus, st) {
		m := e.bgpMgrs[tableKey(k.Table)]
		if m != nil && slices.Contains(clients[k], "bgp "+k.Peer.String()) {
			// like ClearBGPPeer, under e.mu
			if err := m.ResetPeer(k.Peer, "BFD down"); err != nil {
				slog.Warn("bfd: bgp reset failed", "peer", k.Peer, "table", k.Table, "err", err)
			}
		}
	}
	e.bfdStatus, e.bfdClients = st, clients
	if !changed {
		return
	}
	ops := e.syncStaticsLocked(eff)
	run.ApplyRoutes(ops)
	e.publishRouteEvent(rib.SourceStatic, ops)
	// A redistributed static route is announced while it is installed
	// (redistributeRoutes): announced again with what is usable now, by the
	// origin check, which runs once e.mu is released. Not here: inside a
	// commit this runs before the commit installs its export policies, and
	// a route it newly announced went out under the old ones.
	e.requestOriginCheck()
}

// bfdGuardLocked is the BFD authorisation of the static routes, checked
// against links before the RIB is given them (feedConnectedLocked): every
// caller that feeds the connected networks (an eligibility change, a lease, a
// virtual router, a tailscale address, a commit, boot and undo) is the first
// to read a change of a link as often as any other, and the routes must not
// forward through another interface on the word of a session for the length
// of one step of one of them.
//
// A next hop answers on the word of its session only while that session is on
// the interface that owns the next hop's connected network (bfdWants, the
// RIB's order of owners) and routing may use that interface under links. One
// that no longer does is taken out of its routes here, and its routes leave
// the RIB and the workers here, before the connected network moves. This only
// withdraws. Granting again is
// the sessions' sync (bfdSyncLocked), after the feed, by the reader of the
// bell or at the end of a commit; and the sessions themselves are not touched
// here: none is placed, ended or moved (bfdFollowLocked says why not inside
// a commit).
//
// A session runs on one interface and vouches for the path through that one
// alone: a peer reachable over two interfaces that share its subnet is
// protected only on the first of them. Redundant BFD-protected paths need
// distinct next hops, one in each interface's subnet. Caller holds e.mu.
func (e *Engine) bfdGuardLocked(eff *config.Config, links rib.Links) {
	var (
		ifs map[bfdKey]config.LogicalIf
		st  map[bfdKey]runner.BFDStatus
	)
	for k, s := range e.bfdStatus {
		if !s.Usable {
			continue
		}
		if ifs == nil {
			_, ifs = bfdWants(eff, e.bfdCandsLocked(eff))
		}
		if ifs[k] == s.If && linkUsable(links, k.Table, s.If) {
			continue
		}
		if st == nil {
			st = maps.Clone(e.bfdStatus)
		}
		s.Usable = false
		st[k] = s
	}
	if st == nil {
		return
	}
	e.bfdStatus = st
	// Rebuilt from what the statics were built from, not from eff: inside a
	// commit eff is the candidate, and a route the commit changes would be
	// given the RIB here, before the step that is its own (applyAll), against
	// connected networks the commit has not made yet. Only the routes with
	// bfd are rebuilt, and nothing else changed since they were built but the
	// sessions taken away just now: this only withdraws.
	var edits []rib.Change
	e.staticsGivenLocked(func(table string, pfx netip.Prefix, rt config.Route) {
		if rt.BFD == nil {
			return
		}
		if en, ok := staticEntry(table, pfx, rt, e.bfdUsable); ok {
			edits = append(edits, rib.Change{Entry: en})
		} else {
			edits = append(edits, rib.Change{Delete: true,
				Entry: rib.Entry{Table: table, Prefix: pfx, Source: rib.SourceStatic}})
		}
	})
	ops, _ := e.rib.Apply(edits)
	if run := e.run.Load(); run != nil {
		run.ApplyRoutes(ops)
	}
	e.publishRouteEvent(rib.SourceStatic, ops)
	// Announced again without them by the origin check, once e.mu is
	// released: in a commit this runs after its steps but before it installs
	// its export policies (syncMirrorsLocked), where originating would
	// announce under the old ones.
	e.requestOriginCheck()
}

// bfdFollowLocked syncs the sessions after the connected networks moved (a
// DHCP lease came or went, a following virtual router took or gave up its
// subnet). Not while a commit is applied (applying): a step works on a
// configuration that may still be rejected, and a session it ended would stay
// ended, its routes withdrawn, after an undo; the commit syncs at its end
// (commitLocked), and an undone one with the configuration it goes back to
// (revert). Caller holds e.mu.
func (e *Engine) bfdFollowLocked(eff *config.Config) {
	if e.applying {
		return
	}
	e.bfdSyncLocked(eff)
}

// bfdLost is the sessions that failed between two reads: Downs went up and the
// last down was a failure (detection, or the peer saying Down), not the peer's
// AdminDown. Several downs between two reads count once; a session gone from
// cur or never up (no Downs) counts for nothing.
func bfdLost(prev, cur map[bfdKey]runner.BFDStatus) []bfdKey {
	var out []bfdKey
	for k, s := range cur {
		if s.Downs > prev[k].Downs && s.LastDownFailed {
			out = append(out, k)
		}
	}
	return out
}

// bfdUsable says whether the static next-hop nh in table may be used: its
// session, as last read, is usable. A peer with no session is not. Caller
// holds e.mu.
func (e *Engine) bfdUsable(table string, nh netip.Addr) bool {
	return e.bfdStatus[bfdKey{table, nh}].Usable
}

// BFDState is `show bfd`: the runner's sessions joined with the clients and
// the table the engine knows them by.
func (e *Engine) BFDState() api.BFDState {
	run := e.run.Load()
	if run == nil {
		return api.BFDState{Sessions: []api.BFDInfo{}}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return bfdState(run.BFDSessions(), e.bfdStatus, e.bfdClients)
}

// bfdState joins sessions with their clients. A session belongs to the keys
// whose peer it has and whose resolved interface it runs on (st holds the zero
// interface for a peer no interface reaches); a session no client asks for,
// one going away, is left out.
func bfdState(sess []runner.BFDStatus, st map[bfdKey]runner.BFDStatus, clients map[bfdKey][]string) api.BFDState {
	out := api.BFDState{Sessions: []api.BFDInfo{}}
	keys := slices.SortedFunc(maps.Keys(clients), func(a, b bfdKey) int {
		return cmp.Or(cmp.Compare(a.Table, b.Table), a.Peer.Compare(b.Peer))
	})
	for _, s := range sess {
		var cl []string
		table := ""
		for _, k := range keys {
			if k.Peer.Unmap() == s.Peer.Unmap() && st[k].If == s.If {
				table = cmp.Or(table, k.Table)
				for _, c := range clients[k] {
					if !slices.Contains(cl, c) {
						cl = append(cl, c)
					}
				}
			}
		}
		if table == "" {
			continue
		}
		slices.Sort(cl)
		in := api.BFDInfo{Table: table, Peer: s.Peer.Unmap().String(), State: s.State.String(), RemoteState: s.Remote.String(),
			Diag: s.Diag.String(), TxMs: s.Tx.Milliseconds(), DetectMs: s.Detect.Milliseconds(), Downs: s.Downs,
			Clients: cl, Reason: s.Reason}
		if s.If != (config.LogicalIf{}) {
			in.Interface = s.If.Device
			if s.If.VLAN != 0 || s.If.Device == config.IRBDevice {
				in.Interface = fmt.Sprintf("%s.%d", s.If.Device, s.If.VLAN)
			}
		}
		if s.Local.IsValid() {
			in.Local = s.Local.Unmap().String()
		}
		if !s.Since.IsZero() {
			in.Since = s.Since.UTC().Format(time.RFC3339)
		}
		out.Sessions = append(out.Sessions, in)
	}
	return out
}
