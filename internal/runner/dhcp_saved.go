package runner

import (
	"cmp"
	"log/slog"
	"slices"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dhcp"
)

// What of the DHCP clients survives the daemon: each client's lease, with the
// client it belongs to, handed to the next daemon (CarrySavedDHCP) so that it
// asks for the address it had (INIT-REBOOT, RFC 2131 3.2) instead of
// discovering one, and published as it changes (SetDHCPKeep) for the daemon to
// write down. Nothing here touches a file.

// DHCPRecord is one client's lease as it is kept across a restart: which
// client it is (the interface, the MAC it sends from, and its client
// identifier, raw, empty when it sends none) and the lease with the instants
// it had. It is comparable: a record that equals the last one told is not
// told again.
type DHCPRecord struct {
	If       config.LogicalIf
	MAC      [6]byte
	ClientID string
	Lease    dhcp.Lease
}

// CarrySavedDHCP is what StartCarrying takes for a daemon that starts with
// leases it kept: the first SetDHCP gives each client whose identity matches
// its record the lease to ask for. nil when there are none.
func CarrySavedDHCP(recs []DHCPRecord) *DHCPCarry {
	if len(recs) == 0 {
		return nil
	}
	c := &DHCPCarry{saved: map[config.LogicalIf]DHCPRecord{}}
	for _, rec := range recs {
		c.saved[rec.If] = rec
	}
	return c
}

// dhcpSameClient reports whether rec is of a client the server would take for
// w: its client identifier when it sends one, its MAC when it does not (the
// rule of dhcpBinding). The hostname, the vendor class and the table do not
// count: the server confirms the address or refuses it, and dhcpConflict
// decides against the table the client is in now.
func dhcpSameClient(rec DHCPRecord, w *dhcpIf) bool {
	return rec.ClientID == w.id.opts.clientID && (rec.ClientID != "" || rec.MAC == w.id.mac)
}

// dhcpResume gives the fresh client w the lease the last daemon kept for its
// interface, when it is the same client. Under dhcpMu.
func (st *dhcpState) dhcpResume(w *dhcpIf) {
	rec, ok := st.saved[w.lif]
	if !ok {
		return
	}
	delete(st.saved, w.lif)
	if !dhcpSameClient(rec, w) {
		slog.Info("dhcp: a saved lease is not used: the client is not the one it was kept for",
			"interface", dhcpName(w.lif), "address", rec.Lease.Addr)
		return
	}
	w.c.Resume(rec.Lease, w.reuse)
	slog.Info("dhcp: asking for the lease of before the restart", "interface", dhcpName(w.lif), "address", rec.Lease.Addr)
}

// dhcpUnclaimed says, of the saved leases no client took, why: nothing was
// asking for one on that interface. Under dhcpMu; the records are used once.
func (st *dhcpState) dhcpUnclaimed() {
	for lif, rec := range st.saved {
		slog.Info("dhcp: a saved lease is not used: the interface has no dhcp client now",
			"interface", dhcpName(lif), "address", rec.Lease.Addr)
	}
	st.saved = nil
}

// SetDHCPKeep sets the daemon's side of keeping leases: changed is told the
// leases to keep each time they change (and once now); last is asked at Stop,
// with the leases as they are then, whether they are safe on disk. When it
// says yes the leases are not given back: the next daemon asks for them.
// Both run with the DHCP lock held: neither may block for long or call back
// into the runner.
func (r *Runner) SetDHCPKeep(changed func([]DHCPRecord), last func([]DHCPRecord) bool) {
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	r.dhcp.changed, r.dhcp.last = changed, last
	r.dhcp.told, r.dhcp.toldSet = nil, false
	r.dhcpPublish()
}

// dhcpRecords is the leases worth keeping: each client's lease in use, or
// else the one it is asking for (Client.Saved); the clients a commit being
// applied took away included, which an undo gives back. Sorted by interface.
// Under dhcpMu.
func (r *Runner) dhcpRecords() []DHCPRecord {
	st := &r.dhcp
	out := make([]DHCPRecord, 0, len(st.order)+len(st.parked))
	add := func(d *dhcpIf) bool {
		if d.leaving {
			return false
		}
		l, ok := d.c.Saved()
		if ok {
			out = append(out, DHCPRecord{If: d.lif, MAC: d.id.mac, ClientID: d.id.opts.clientID, Lease: l})
		}
		return ok
	}
	kept := map[config.LogicalIf]bool{}
	for _, d := range st.order {
		kept[d.lif] = add(d)
	}
	// A client a commit being applied replaced still has the lease, until the
	// one that replaces it has one of its own: a crash in between loses nothing.
	for lif, p := range st.parked {
		if !kept[lif] {
			add(p)
		}
	}
	slices.SortFunc(out, func(a, b DHCPRecord) int {
		return cmp.Or(cmp.Compare(a.If.Device, b.If.Device), cmp.Compare(a.If.VLAN, b.If.VLAN))
	})
	return out
}

// dhcpPublish tells the daemon the leases to keep when they are not what it
// was last told. Under dhcpMu.
func (r *Runner) dhcpPublish() {
	st := &r.dhcp
	if st.changed == nil || st.stopped {
		return
	}
	recs := r.dhcpRecords()
	if st.toldSet && slices.Equal(recs, st.told) {
		return
	}
	st.told, st.toldSet = recs, true
	st.changed(slices.Clone(recs))
}

// dhcpKeepAtStop is the first part of dhcpStop: the daemon is asked whether
// the leases as they are now are safe on disk. Only a runner that has not
// stopped asks (a second Stop, and a port restart, which is no stop, do not).
// It says how many leases there are. Under dhcpMu, before dhcpEnd.
func (r *Runner) dhcpKeepAtStop() (kept bool, leases int) {
	st := &r.dhcp
	if st.stopped || st.last == nil {
		return false, 0
	}
	recs := r.dhcpRecords()
	return st.last(recs), len(recs)
}
