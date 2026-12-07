package runner

// EVPN tunnel programming: the SECOND writer of a bridge domain's VXLAN member
// set. The first is the static `vxlan { remote ... }` config (SetBridgeVXLAN);
// this one is the Linux Control Plane's mirror of the FDB zebra programs from
// received EVPN routes (internal/engine/lcp_evpn.go).
//
// The two are reconciled through one merge, the same way MPLS merges its static
// block with LDP's labels: the programmed member list is their UNION. Union
// rather than override because the two mean different things -- a configured
// remote is an operator statement that survives whatever BGP does or does not
// say, and a learned one appears and disappears with the routes. Withdrawing a
// remote the operator typed, because a peer stopped advertising it, would be a
// control plane overruling its own configuration.
//
// The learned set is deliberately NOT a per-route-type set. A remote VTEP is
// wanted if it is referenced by a Type-3 IMET or by any Type-2 MAC, and the
// engine hands over that union already collapsed: reconciling Type-3 alone
// would tear down a tunnel that unicast MAC entries still point at.

import (
	"net/netip"
	"sort"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// appliedVXLAN is what a bridge domain currently has PROGRAMMED in the
// dataplane. Members is the union of the configured remotes and the
// EVPN-learned ones -- deliberately not called Remotes, because "remotes" is
// what the operator typed and this is not that.
type appliedVXLAN struct {
	VNI     uint32
	Local   netip.Addr
	Members []netip.Addr
}

// LcpEVPNDomain is one bridge domain's EVPN-learned state, as the Linux Control
// Plane mirror hands it over: the complete current view, not a delta.
type LcpEVPNDomain struct {
	// Tunnels is the set of remote VTEPs to build tunnels to -- already the
	// union of every route type that references them.
	Tunnels map[netip.Addr]bool
	// MACs are the Type-2 stations: which remote VTEP each MAC lives behind.
	// Every VTEP named here is also in Tunnels, so an entry always has a
	// tunnel to point at by the time it is programmed.
	MACs map[[6]byte]netip.Addr
}

// SetLcpEVPN declaratively replaces the EVPN-learned state for every bridge
// domain. Domains absent from the map lose their learned members, which is what
// makes a torn-down session withdraw its tunnels without anything tracking
// which routes went away.
func (r *Runner) SetLcpEVPN(domains map[string]LcpEVPNDomain) {
	r.mapMu.RLock()
	names := make([]string, 0, len(r.vxlanLearned)+len(domains))
	for n := range r.vxlanLearned {
		names = append(names, n)
	}
	for n := range domains {
		if _, dup := r.vxlanLearned[n]; !dup {
			names = append(names, n)
		}
	}
	r.mapMu.RUnlock()

	for _, name := range names {
		learned := map[netip.Addr]bool{}
		for a := range domains[name].Tunnels {
			learned[a] = true
		}
		macs := map[[6]byte]netip.Addr{}
		for m, a := range domains[name].MACs {
			if learned[a] {
				macs[m] = a
			}
		}
		r.setLearnedVXLAN(name, learned, macs)
	}
}

// setLearnedVXLAN records one domain's learned state and reconciles it.
func (r *Runner) setLearnedVXLAN(name string, learned map[netip.Addr]bool, macs map[[6]byte]netip.Addr) {
	r.vxlanMu.Lock()
	defer r.vxlanMu.Unlock()
	r.mapMu.Lock()
	if len(learned) == 0 {
		delete(r.vxlanLearned, name)
	} else {
		r.vxlanLearned[name] = learned
	}
	if len(macs) == 0 {
		delete(r.vxlanLearnedMACs, name)
	} else {
		r.vxlanLearnedMACs[name] = macs
	}
	r.mapMu.Unlock()
	r.reconcileVXLANLocked(name)
}

// reconcileVXLANLocked diffs a domain's DESIRED member set -- the union of its
// configured remotes and its EVPN-learned ones -- against what is programmed,
// and applies the difference across every worker. Callers hold vxlanMu.
//
// A VNI or local-VTEP change rebuilds every tunnel of the domain: both are
// baked into the encap template and the decap key, so a tunnel built under the
// old pair cannot be edited into one under the new.
func (r *Runner) reconcileVXLANLocked(name string) {
	r.mapMu.RLock()
	st := vxlanState{
		want:     r.vxlanStatic[name],
		learned:  r.vxlanLearned[name],
		wantMACs: r.vxlanLearnedMACs[name],
		haveMACs: r.vxlanAppliedMACs[name],
		have:     r.vxlanApplied[name],
	}
	bdID, haveBD := r.BdIDs[name]
	r.mapMu.RUnlock()
	if !haveBD {
		return // domain unknown to this runner (created by a later port restart)
	}
	d := vxlanDelta(st)
	if d.empty() {
		return
	}
	r.applyVXLANDelta(bdID, d)
	r.recordVXLANDelta(name, st, d)
}

// vxlanState is the input to the delta: the two desired views and the applied one.
type vxlanState struct {
	want     *config.VXLANConfig    // the configured vxlan block
	learned  map[netip.Addr]bool    // EVPN-learned remote VTEPs
	wantMACs map[[6]byte]netip.Addr // EVPN-learned stations
	haveMACs map[[6]byte]netip.Addr // stations currently in the L2FIB
	have     *appliedVXLAN          // what is programmed
}

// vxlanChanges is everything one reconcile must do to the dataplane.
type vxlanChanges struct {
	local, vni uint32
	rmTunnels  map[uint32]uint32 // remote -> the VNI it was built under
	addTunnels map[uint32]bool
	addMACs    map[[6]byte]netip.Addr
	delMACs    [][6]byte
	// members is the union that will be programmed, and surviving is the
	// station set that outlives the tunnel teardown -- both carried so
	// recording does not recompute them.
	members   []netip.Addr
	surviving map[[6]byte]netip.Addr
}

func (d vxlanChanges) empty() bool {
	return len(d.rmTunnels) == 0 && len(d.addTunnels) == 0 &&
		len(d.addMACs) == 0 && len(d.delMACs) == 0
}

// vxlanDelta computes what has to change. Pure: no locks, no dataplane, so the
// arithmetic that used to be buried in a 120-line method can be read (and
// tested) on its own.
func vxlanDelta(st vxlanState) vxlanChanges {
	var d vxlanChanges
	desired := map[uint32]netip.Addr{}
	if st.want != nil {
		d.local, d.vni = be32(st.want.Local), st.want.VNI
		for _, rm := range st.want.Remotes {
			desired[be32(rm)] = rm
		}
		// Learned members join the union ONLY while the domain is opted into
		// EVPN. The engine tears the twin down when the flag drops, but this
		// guard makes the invariant local: even a stale learned set left by a
		// lifecycle bug cannot resurrect tunnels the operator turned off.
		// (They also need the VNI and local VTEP, which only the config
		// carries -- without a vxlan block there is nothing to build.)
		if st.want.EVPN {
			for rm := range st.learned {
				desired[be32(rm)] = rm
			}
		}
	}
	d.members = sortedAddrs(desired)

	// A VNI or local-VTEP change rebuilds every tunnel of the domain: both are
	// baked into the encap template and the decap key, so a tunnel built under
	// the old pair cannot be edited into one under the new. On a rebuild an
	// unchanged remote stays in BOTH sets on purpose -- torn down under the old
	// VNI, rebuilt under the new.
	rebuild := st.have != nil && st.want != nil &&
		(st.have.VNI != st.want.VNI || st.have.Local != st.want.Local)
	d.rmTunnels = map[uint32]uint32{}
	d.addTunnels = map[uint32]bool{}
	if st.have != nil {
		for _, rm := range st.have.Members {
			d.rmTunnels[be32(rm)] = st.have.VNI
		}
	}
	for k := range desired {
		if _, dup := d.rmTunnels[k]; dup && !rebuild {
			delete(d.rmTunnels, k) // unchanged tunnel: keep it
			continue
		}
		d.addTunnels[k] = true
	}

	// Stations. A tunnel that is being removed takes its stations with it --
	// RemoveVXLANTunnel purges the L2FIB behind the interface it tombstones --
	// so an applied MAC behind one is forgotten here, or the next reconcile
	// considers it still programmed and never reinstalls it. Checking
	// rmTunnels alone is enough, including for a rebuild: a rebuild puts every
	// remote in BOTH sets, and a remote that is only in addTunnels was not in
	// the applied set to begin with.
	d.surviving = map[[6]byte]netip.Addr{}
	for m, a := range st.haveMACs {
		if _, gone := d.rmTunnels[be32(a)]; gone {
			continue
		}
		d.surviving[m] = a
	}
	d.addMACs = map[[6]byte]netip.Addr{}
	for m, a := range st.wantMACs {
		// A station that MOVED between VTEPs is one replacement, not a delete
		// and an add: the entry is overwritten in place, so there is no window
		// where the MAC is unknown and its traffic is flooded.
		if prev, ok := d.surviving[m]; !ok || prev != a {
			d.addMACs[m] = a
		}
	}
	for m := range d.surviving {
		if _, keep := st.wantMACs[m]; !keep {
			d.delMACs = append(d.delMACs, m)
		}
	}
	return d
}

// applyVXLANDelta programs one domain's changes on every worker.
func (r *Runner) applyVXLANDelta(bdID dataplane.BdID, d vxlanChanges) {
	// Exec runs the closure on EVERY worker: each has its own shared-nothing
	// dataplane replica, so one call programs them all.
	r.Exec(func(dp *dataplane.Dataplane) {
		for remote, oldVNI := range d.rmTunnels {
			dp.RemoveVXLANTunnel(oldVNI, remote)
		}
		for remote := range d.addTunnels {
			dp.AddVXLANTunnel(bdID, d.local, remote, d.vni)
		}
		// Stations LAST, and inside the same closure: an L2FIB entry names the
		// tunnel's interface id, so the tunnel has to exist first. Doing it in
		// a second Exec would leave a window where the flood list is up but
		// every known station is unknown, which floods rather than forwards.
		for _, m := range d.delMACs {
			dp.DeleteL2Fib(bdID, m)
		}
		for m, a := range d.addMACs {
			ifID, ok := dp.LookupVXLANTunnel(d.vni, be32(a))
			if !ok {
				// Unreachable: the tunnel is created above in this same
				// closure, and SetLcpEVPN only offers MACs whose VTEP is in
				// the tunnel set. Left as a bounds check rather than a silent
				// skip -- if it ever fires, the record below would claim a
				// station that is not programmed.
				continue
			}
			dp.AddL2FibStatic(bdID, m, ifID)
		}
	})
}

// recordVXLANDelta updates the runner's picture of what is now programmed.
func (r *Runner) recordVXLANDelta(name string, st vxlanState, d vxlanChanges) {
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	if st.want == nil {
		delete(r.vxlanApplied, name)
		delete(r.vxlanAppliedMACs, name)
		return
	}
	r.vxlanApplied[name] = &appliedVXLAN{VNI: st.want.VNI, Local: st.want.Local, Members: d.members}
	applied := d.surviving
	for m, a := range d.addMACs {
		applied[m] = a
	}
	for _, m := range d.delMACs {
		delete(applied, m)
	}
	if len(applied) == 0 {
		delete(r.vxlanAppliedMACs, name)
	} else {
		r.vxlanAppliedMACs[name] = applied
	}
}

// sortedAddrs orders a remote set so the applied record is deterministic
// (it is compared and displayed).
func sortedAddrs(m map[uint32]netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(m))
	for _, a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// VXLANMembers reports a bridge domain's programmed remote VTEPs, split by
// where each came from. `show bridge` reads the configured list straight out of
// the config, which for an EVPN domain is empty by design -- so without this the
// operator view of a working domain is indistinguishable from a broken one.
func (r *Runner) VXLANMembers(name string) (static, learned []netip.Addr) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	if vx := r.vxlanStatic[name]; vx != nil {
		static = append(static, vx.Remotes...)
	}
	for a := range r.vxlanLearned[name] {
		learned = append(learned, a)
	}
	idx := map[uint32]netip.Addr{}
	for _, a := range learned {
		idx[be32(a)] = a
	}
	return static, sortedAddrs(idx)
}

// EVPNMACs reports which stations in a domain were programmed from a received
// Type-2 route, so `show bridge-domains` can say where a MAC came from. A
// station learned off a decapsulated frame looks identical in the L2FIB
// otherwise, and telling them apart is the whole difference between EVPN
// working and flood-and-learn covering for it.
func (r *Runner) EVPNMACs(name string) map[[6]byte]netip.Addr {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	out := make(map[[6]byte]netip.Addr, len(r.vxlanAppliedMACs[name]))
	for m, a := range r.vxlanAppliedMACs[name] {
		out[m] = a
	}
	return out
}

// EVPNLocalMACs reports the stations a domain should ADVERTISE: the ones
// reachable through this router rather than through the fabric.
//
// Eligibility is narrow on purpose, because every mistake here is a claim to
// the whole fabric that traffic for a MAC should be sent to us:
//
//   - static entries are excluded. Every static entry in an EVPN domain either
//     came from a received Type-2 (advertising it back would claim someone
//     else's station) or was configured, and configuration is not ours to
//     re-originate.
//   - anything behind one of the domain's own VXLAN tunnels is excluded. The
//     dataplane learns remote MACs off decapsulated frames, so without this
//     every station the fabric taught us would be advertised straight back as
//     local -- a MAC move fight with the router that really owns it.
//   - the BVI is excluded: it is this router's own gateway address, not a
//     station behind a port.
//   - a group or all-zero MAC is not a station.
//   - a station that has not been seen for L2AgeEpochs is about to be swept.
//     Advertising it would put a route into the fabric that we are seconds from
//     withdrawing.
func (r *Runner) EVPNLocalMACs(name string) [][6]byte {
	return r.evpnLocalMACsFrom(name, r.L2Fib())
}

// EVPNLocalMACsBatch answers for several domains from ONE MAC-table snapshot.
//
// The export runs every couple of seconds, and L2Fib() is a fan-out to every
// worker followed by a cross-worker merge. Per domain that was two full worker
// interruptions per tick, forever, on a router with no traffic at all.
func (r *Runner) EVPNLocalMACsBatch(names []string) map[string][][6]byte {
	if len(names) == 0 {
		return nil
	}
	snap := r.L2Fib()
	out := make(map[string][][6]byte, len(names))
	for _, n := range names {
		out[n] = r.evpnLocalMACsFrom(n, snap)
	}
	return out
}

func (r *Runner) evpnLocalMACsFrom(name string, snap []L2FibSnap) [][6]byte {
	r.mapMu.RLock()
	applied := r.vxlanApplied[name]
	bdID, known := r.BdIDs[name]
	r.mapMu.RUnlock()
	if !known || applied == nil {
		return nil
	}
	skip := map[uint16]bool{}
	r.execWorker0(func(dp *dataplane.Dataplane) {
		for _, rm := range applied.Members {
			if id, ok := dp.LookupVXLANTunnel(applied.VNI, be32(rm)); ok {
				skip[id] = true
			}
		}
		if id, ok := dp.BVIFor(bdID); ok {
			skip[id] = true
		}
	})
	return evpnLocalFrom(snap, bdID, skip)
}

// evpnLocalFrom is the eligibility filter itself, over a MAC-table snapshot.
// Separated from the state-gathering above so the rule can be tested directly:
// it is the part where a mistake is a claim on someone else's station, and the
// part that cannot be exercised by driving frames through a test runner.
func evpnLocalFrom(snap []L2FibSnap, bdID dataplane.BdID, skip map[uint16]bool) [][6]byte {
	var out [][6]byte
	for _, e := range snap {
		switch {
		case e.BD != bdID, e.Static, skip[e.IfID]:
			continue
		case e.Age >= dataplane.L2AgeEpochs:
			continue
		case e.MAC == ([6]byte{}), e.MAC[0]&1 == 1:
			continue
		}
		out = append(out, e.MAC)
	}
	return out
}

// VXLANTunnelIfaces maps a domain's tunnel interface ids to the remote VTEP
// each one reaches, so a MAC table can name the tunnel a station sits behind.
// A tunnel is a portless interface with no configured name, and "if2" tells an
// operator nothing about where a frame would go.
func (r *Runner) VXLANTunnelIfaces(name string) map[uint16]netip.Addr {
	r.mapMu.RLock()
	applied := r.vxlanApplied[name]
	r.mapMu.RUnlock()
	if applied == nil {
		return nil
	}
	out := map[uint16]netip.Addr{}
	r.execWorker0(func(dp *dataplane.Dataplane) {
		for _, rm := range applied.Members {
			if id, ok := dp.LookupVXLANTunnel(applied.VNI, be32(rm)); ok {
				out[id] = rm
			}
		}
	})
	return out
}

// setStaticVXLAN records the configured vxlan block for a domain. Split out so
// the boot-time program and the live reconcile seed the same field. A domain
// that is no longer EVPN also forgets everything EVPN taught it -- the learned
// members and stations exist only under the flag, and keeping them around
// would leave the next opt-in starting from a stale view.
func (r *Runner) setStaticVXLAN(name string, vx *config.VXLANConfig) {
	if vx == nil || !vx.EVPN {
		delete(r.vxlanLearned, name)
		delete(r.vxlanLearnedMACs, name)
	}
	if vx == nil {
		delete(r.vxlanStatic, name)
		return
	}
	cp := *vx
	cp.Remotes = append([]netip.Addr(nil), vx.Remotes...)
	r.vxlanStatic[name] = &cp
}
