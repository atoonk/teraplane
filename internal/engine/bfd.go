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

// bfdConnected is the connected entry with the longest prefix containing peer.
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
// which holds whole routing tables. Caller holds e.mu.
func (e *Engine) bfdCandsLocked(eff *config.Config) func(table string) []rib.Entry {
	by := map[string][]rib.Entry{}
	for _, m := range e.mirrorsLocked(eff) {
		by[m.Table] = append(by[m.Table], m)
	}
	return func(table string) []rib.Entry { return by[table] }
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
// (dhcpSyncLocked), and on the bell. Caller holds e.mu.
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
			s = by[live{lif, k.Peer.Unmap()}]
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
	ops, _ := e.rib.SyncSource(rib.SourceStatic, staticsOf(eff, e.bfdUsable)) // sources pre-registered
	run.ApplyRoutes(ops)
	e.publishRouteEvent(rib.SourceStatic, ops)
	// A redistributed static route is announced while it is installed
	// (redistributeRoutes): announced again with what is usable now.
	e.vrrpReoriginateLocked(eff)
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
