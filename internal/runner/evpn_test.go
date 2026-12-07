package runner

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

func evpnCfg(remotes ...string) *config.Config {
	c := config.New()
	vx := &config.VXLANConfig{VNI: 100, Local: netip.MustParseAddr("10.0.0.1"), EVPN: true}
	for _, s := range remotes {
		vx.Remotes = append(vx.Remotes, netip.MustParseAddr(s))
	}
	c.Bridges = map[string]*config.BridgeDomain{"lan": {VXLAN: vx}}
	return c
}

func learned(addrs ...string) map[string]LcpEVPNDomain {
	d := LcpEVPNDomain{Tunnels: map[netip.Addr]bool{}}
	for _, s := range addrs {
		d.Tunnels[netip.MustParseAddr(s)] = true
	}
	return map[string]LcpEVPNDomain{"lan": d}
}

// TestSetLcpEVPNReconcile: the learned set is declarative. What arrives is the
// complete current view, so a VTEP that stops being named goes away without
// anything having tracked which route withdrew it.
func TestSetLcpEVPNReconcile(t *testing.T) {
	r := vxlanTestRunner(t)
	check := func(want int, why string) {
		t.Helper()
		for i, n := range tunnelsOn(r) {
			if n != want {
				t.Fatalf("%s: worker %d has %d tunnels, want %d", why, i, n, want)
			}
		}
	}
	// The domain must exist first: learned members need the VNI and local VTEP,
	// which only the config carries.
	r.SetBridgeVXLAN(evpnCfg(), "lan")
	check(0, "an evpn domain with no routes yet")

	r.SetLcpEVPN(learned("10.0.0.9", "10.0.0.10"))
	check(2, "two remote VTEPs learned")

	r.SetLcpEVPN(learned("10.0.0.9", "10.0.0.10", "10.0.0.11"))
	check(3, "a third appeared")

	r.SetLcpEVPN(learned("10.0.0.9"))
	check(1, "two were withdrawn")

	r.SetLcpEVPN(map[string]LcpEVPNDomain{})
	check(0, "the session went down and every route left")
}

// TestEVPNAndStaticRemotesAreAUnion is the one that matters. Two writers own the
// member list, and each reconciles the whole domain -- so whichever runs second
// must not sweep away what the other put there.
//
// A configured remote is an operator statement that outlives whatever BGP says;
// a commit that touches anything at all must not withdraw a learned one.
func TestEVPNAndStaticRemotesAreAUnion(t *testing.T) {
	r := vxlanTestRunner(t)
	tunnels := func() int {
		n := tunnelsOn(r)
		for i := 1; i < len(n); i++ {
			if n[i] != n[0] {
				t.Fatalf("workers disagree on the tunnel count: %v", n)
			}
		}
		return n[0]
	}
	has := func(remote string) bool {
		var found bool
		st, lr := r.VXLANMembers("lan")
		want := netip.MustParseAddr(remote)
		for _, a := range append(append([]netip.Addr(nil), st...), lr...) {
			if a == want {
				found = true
			}
		}
		return found
	}

	r.SetBridgeVXLAN(evpnCfg("10.0.0.2"), "lan") // one configured remote
	r.SetLcpEVPN(learned("10.0.0.9"))            // one learned
	if got := tunnels(); got != 2 {
		t.Fatalf("a configured remote plus a learned one gave %d tunnels, want 2", got)
	}

	// A commit that changes nothing about vxlan still re-runs the reconcile.
	r.SetBridgeVXLAN(evpnCfg("10.0.0.2"), "lan")
	if got := tunnels(); got != 2 {
		t.Fatalf("a config commit withdrew the EVPN-learned member: %d tunnels, want 2", got)
	}
	if !has("10.0.0.9") {
		t.Error("the learned member is no longer reported after a config commit")
	}

	// And the reverse: an EVPN update must not withdraw the configured remote.
	r.SetLcpEVPN(learned("10.0.0.9", "10.0.0.11"))
	if got := tunnels(); got != 3 {
		t.Fatalf("an EVPN update withdrew the configured remote: %d tunnels, want 3", got)
	}
	if !has("10.0.0.2") {
		t.Error("the configured remote is no longer reported after an EVPN update")
	}

	// A session teardown removes only what it taught us.
	r.SetLcpEVPN(nil)
	if got := tunnels(); got != 1 {
		t.Fatalf("after the session dropped, %d tunnels remain, want just the configured one", got)
	}
	if !has("10.0.0.2") {
		t.Error("the configured remote went away with the EVPN session")
	}
}

// TestEVPNRebuildOnVNIChange: the VNI and local VTEP are baked into the encap
// template and the decap key, so a tunnel built under the old pair cannot be
// edited into one under the new. Learned members have to be rebuilt too, and
// they are the ones nothing else would notice -- no config change names them.
func TestEVPNRebuildOnVNIChange(t *testing.T) {
	r := vxlanTestRunner(t)
	r.SetBridgeVXLAN(evpnCfg(), "lan")
	r.SetLcpEVPN(learned("10.0.0.9"))

	c := evpnCfg()
	c.Bridges["lan"].VXLAN.VNI = 200
	r.SetBridgeVXLAN(c, "lan")

	// Indexed, not a shared counter: ExecEach runs the closure on every worker's
	// own goroutine.
	rebuilt := make([]bool, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		_, rebuilt[i] = dp.LookupVXLANTunnel(200, be32(netip.MustParseAddr("10.0.0.9")))
	})
	under200 := 0
	for _, ok := range rebuilt {
		if ok {
			under200++
		}
	}
	if under200 != len(r.Workers) {
		t.Errorf("%d of %d workers rebuilt the learned tunnel under the new VNI; "+
			"the rest are still encapsulating with 100", under200, len(r.Workers))
	}
	for i, n := range tunnelsOn(r) {
		if n != 1 {
			t.Errorf("worker %d has %d tunnels after the VNI changed, want 1 "+
				"(the old one was left behind)", i, n)
		}
	}
}

func mac(b byte) [6]byte { return [6]byte{2, 0, 0, 0, 0, b} }

// learnedWithMACs builds a complete EVPN view: a flood list plus the stations
// behind it.
func learnedWithMACs(macs map[[6]byte]string) map[string]LcpEVPNDomain {
	d := LcpEVPNDomain{Tunnels: map[netip.Addr]bool{}, MACs: map[[6]byte]netip.Addr{}}
	for m, s := range macs {
		a := netip.MustParseAddr(s)
		d.MACs[m] = a
		d.Tunnels[a] = true // the union: a Type-2 references its VTEP too
	}
	return map[string]LcpEVPNDomain{"lan": d}
}

// l2Of reports which interface a MAC resolves to on worker 0, and whether the
// entry is there at all.
func l2Of(t *testing.T, r *Runner, m [6]byte) (uint16, bool) {
	t.Helper()
	var id uint16
	var ok bool
	r.execWorker0(func(dp *dataplane.Dataplane) { id, ok = dp.LookupL2Fib(1, m) })
	return id, ok
}

// TestEVPNType2ProgramsStations: a remote MAC becomes an L2FIB entry pointing at
// the tunnel to the VTEP it lives behind -- and it must be programmed even when
// the tunnel is created in the SAME reconcile, which is the ordinary case: the
// first Type-2 for a VTEP usually arrives with the Type-3 that creates it.
func TestEVPNType2ProgramsStations(t *testing.T) {
	r := vxlanTestRunner(t)
	r.SetBridgeVXLAN(evpnCfg(), "lan")
	r.SetLcpEVPN(learnedWithMACs(map[[6]byte]string{mac(1): "10.0.0.9"}))

	ifID, ok := l2Of(t, r, mac(1))
	if !ok {
		t.Fatal("the Type-2 station was not programmed: an entry created in the " +
			"same reconcile as its tunnel found no tunnel to point at")
	}
	var tunID uint16
	var found bool
	r.execWorker0(func(dp *dataplane.Dataplane) {
		tunID, found = dp.LookupVXLANTunnel(100, be32(netip.MustParseAddr("10.0.0.9")))
	})
	if !found || ifID != tunID {
		t.Errorf("the station points at if%d, want the tunnel if%d", ifID, tunID)
	}
}

// TestEVPNMACMoveIsAReplacement: a station that moves between VTEPs must be
// rewritten in place. A delete followed by an add leaves a window where the MAC
// is unknown, and unknown means flooded to every member -- including back to the
// VTEP it just left.
func TestEVPNMACMoveIsAReplacement(t *testing.T) {
	r := vxlanTestRunner(t)
	r.SetBridgeVXLAN(evpnCfg(), "lan")
	r.SetLcpEVPN(learnedWithMACs(map[[6]byte]string{mac(1): "10.0.0.9"}))
	before, _ := l2Of(t, r, mac(1))

	// The same station, now behind a different VTEP. Both tunnels exist.
	d := learnedWithMACs(map[[6]byte]string{mac(1): "10.0.0.10"})
	d["lan"].Tunnels[netip.MustParseAddr("10.0.0.9")] = true
	r.SetLcpEVPN(d)

	after, ok := l2Of(t, r, mac(1))
	if !ok {
		t.Fatal("the station vanished on the move")
	}
	if after == before {
		t.Error("the station still points at the old VTEP's tunnel")
	}
	var want uint16
	r.execWorker0(func(dp *dataplane.Dataplane) {
		want, _ = dp.LookupVXLANTunnel(100, be32(netip.MustParseAddr("10.0.0.10")))
	})
	if after != want {
		t.Errorf("the station points at if%d, want if%d (the new VTEP's tunnel)", after, want)
	}
}

// TestEVPNStationsFollowTheirTunnel. RemoveVXLANTunnel purges the L2FIB behind
// the interface it tombstones, so a station whose tunnel goes away and comes
// back has to be REINSTALLED -- the runner's record of what it applied is not
// evidence the dataplane still holds it.
func TestEVPNStationsFollowTheirTunnel(t *testing.T) {
	r := vxlanTestRunner(t)
	r.SetBridgeVXLAN(evpnCfg(), "lan")
	full := learnedWithMACs(map[[6]byte]string{mac(1): "10.0.0.9"})
	r.SetLcpEVPN(full)
	if _, ok := l2Of(t, r, mac(1)); !ok {
		t.Fatal("the station was never programmed")
	}

	r.SetLcpEVPN(map[string]LcpEVPNDomain{}) // the session dropped: everything goes
	if _, ok := l2Of(t, r, mac(1)); ok {
		t.Error("the station survived its tunnel being torn down")
	}

	r.SetLcpEVPN(full) // and it all comes back
	if _, ok := l2Of(t, r, mac(1)); !ok {
		t.Error("the station was not reinstalled behind its rebuilt tunnel: the " +
			"runner believed it was still applied, but the tunnel teardown purged it")
	}
}

// TestEVPNWithdrawnStationIsRemoved: a Type-2 withdrawal while the VTEP stays
// (its Type-3 still stands) removes just that station.
func TestEVPNWithdrawnStationIsRemoved(t *testing.T) {
	r := vxlanTestRunner(t)
	r.SetBridgeVXLAN(evpnCfg(), "lan")
	r.SetLcpEVPN(learnedWithMACs(map[[6]byte]string{mac(1): "10.0.0.9", mac(2): "10.0.0.9"}))
	if _, ok := l2Of(t, r, mac(2)); !ok {
		t.Fatal("the second station was never programmed")
	}
	r.SetLcpEVPN(learnedWithMACs(map[[6]byte]string{mac(1): "10.0.0.9"}))
	if _, ok := l2Of(t, r, mac(2)); ok {
		t.Error("the withdrawn station is still programmed")
	}
	if _, ok := l2Of(t, r, mac(1)); !ok {
		t.Error("withdrawing one station removed the other")
	}
	if n := len(r.EVPNMACs("lan")); n != 1 {
		t.Errorf("the runner reports %d EVPN stations, want 1", n)
	}
}

// TestEVPNLocalMACEligibility is the outbound half's whole risk surface. Every
// mistake here advertises to the entire fabric that traffic for a MAC should be
// sent to THIS router, so each exclusion is asserted on its own.
func TestEVPNLocalMACEligibility(t *testing.T) {
	const bd = dataplane.BdID(1)
	const access, tunnel, bvi = uint16(1), uint16(7), uint16(9)
	skip := map[uint16]bool{tunnel: true, bvi: true}

	group := mac(3)
	group[0] |= 1
	snap := []L2FibSnap{
		{BD: bd, MAC: mac(1), IfID: access},
		{BD: bd, MAC: mac(2), IfID: tunnel},                                 // off a decapsulated frame
		{BD: bd, MAC: mac(4), IfID: access, Static: true},                   // a received Type-2
		{BD: bd, MAC: mac(5), IfID: bvi},                                    // our own gateway
		{BD: bd, MAC: group, IfID: access},                                  // not a station
		{BD: bd, MAC: [6]byte{}, IfID: access},                              // not a station
		{BD: bd, MAC: mac(6), IfID: access, Age: dataplane.L2AgeEpochs},     // about to be swept
		{BD: bd + 1, MAC: mac(7), IfID: access},                             // another domain
		{BD: bd, MAC: mac(8), IfID: access, Age: dataplane.L2AgeEpochs - 1}, // seen recently enough
	}
	got := map[[6]byte]bool{}
	for _, m := range evpnLocalFrom(snap, bd, skip) {
		got[m] = true
	}
	for _, tc := range []struct {
		m    [6]byte
		want bool
		why  string
	}{
		{mac(1), true, "an ordinary station on an access port"},
		{mac(8), true, "a station seen recently enough not to be swept"},
		{mac(2), false, "a station learned off a DECAPSULATED frame: advertising it " +
			"claims a MAC that belongs behind another VTEP"},
		{mac(4), false, "a station programmed FROM a received Type-2, advertised back out"},
		{mac(5), false, "the BVI, which is this router's gateway and not a station"},
		{group, false, "a group MAC"},
		{[6]byte{}, false, "the all-zero MAC"},
		{mac(6), false, "a station about to be swept: a route we would withdraw seconds later"},
		{mac(7), false, "a station in a different bridge domain"},
	} {
		if got[tc.m] != tc.want {
			verb := "was not advertised"
			if got[tc.m] {
				verb = "was advertised"
			}
			t.Errorf("%s %s", tc.why, verb)
		}
	}
}

// TestEVPNOffWithdrawsLearnedState: committing `evpn off` must remove every
// member and station EVPN taught the domain, immediately -- not at the next
// FDB sync (which will never come: the twin is being torn down) and not at the
// next restart. A learned tunnel outliving the flag means bgpd was told to
// stop while the dataplane keeps encapsulating to peers the operator cut off.
func TestEVPNOffWithdrawsLearnedState(t *testing.T) {
	r := vxlanTestRunner(t)
	r.SetBridgeVXLAN(evpnCfg("10.0.0.2"), "lan") // one configured remote
	r.SetLcpEVPN(learnedWithMACs(map[[6]byte]string{mac(1): "10.0.0.9"}))
	if got := len(tunnelsOn(r)); got == 0 {
		t.Fatal("fixture: nothing was learned")
	}

	off := evpnCfg("10.0.0.2")
	off.Bridges["lan"].VXLAN.EVPN = false
	r.SetBridgeVXLAN(off, "lan")

	for i, n := range tunnelsOn(r) {
		if n != 1 {
			t.Errorf("worker %d has %d tunnels after `evpn off`, want just the configured "+
				"remote: a learned tunnel outlived the flag", i, n)
		}
	}
	if _, ok := l2Of(t, r, mac(1)); ok {
		t.Error("a Type-2 station outlived `evpn off`")
	}
	if _, learned := r.VXLANMembers("lan"); len(learned) != 0 {
		t.Errorf("the learned list still reports %v after `evpn off`", learned)
	}
}

// TestEVPNLearnedIgnoredWhenNotOptedIn pins the union guard on its own. The
// clear in setStaticVXLAN normally means no stale learned set survives a
// config change -- so this drives the other order: an FDB sync landing for a
// domain that is NOT opted in (a sync racing a teardown, or any future
// lifecycle slip) must program nothing at all.
func TestEVPNLearnedIgnoredWhenNotOptedIn(t *testing.T) {
	r := vxlanTestRunner(t)
	plain := evpnCfg("10.0.0.2")
	plain.Bridges["lan"].VXLAN.EVPN = false
	r.SetBridgeVXLAN(plain, "lan")

	r.SetLcpEVPN(learnedWithMACs(map[[6]byte]string{mac(1): "10.0.0.9"}))

	for i, n := range tunnelsOn(r) {
		if n != 1 {
			t.Errorf("worker %d has %d tunnels, want just the configured remote: a learned "+
				"member was programmed into a domain that never opted into EVPN", i, n)
		}
	}
	if _, ok := l2Of(t, r, mac(1)); ok {
		t.Error("a Type-2 station was programmed into a domain that never opted into EVPN")
	}
}

// TestVXLANDeltaRebuild pins the two pieces of reconcile arithmetic that are
// easy to get wrong and were previously buried in a 120-line method: on a VNI
// or VTEP move every member is torn down under the OLD vni and rebuilt under
// the new (so an unchanged remote is deliberately in both sets), and a station
// behind a torn-down tunnel is forgotten rather than assumed still programmed.
func TestVXLANDeltaRebuild(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.9")
	st := vxlanState{
		want:     &config.VXLANConfig{VNI: 200, Local: netip.MustParseAddr("10.0.0.1"), EVPN: true},
		learned:  map[netip.Addr]bool{a: true},
		wantMACs: map[[6]byte]netip.Addr{mac(1): a},
		haveMACs: map[[6]byte]netip.Addr{mac(1): a},
		have:     &appliedVXLAN{VNI: 100, Local: netip.MustParseAddr("10.0.0.1"), Members: []netip.Addr{a}},
	}
	d := vxlanDelta(st)
	if _, rm := d.rmTunnels[be32(a)]; !rm {
		t.Error("the member was not torn down under the old VNI")
	}
	if d.rmTunnels[be32(a)] != 100 {
		t.Errorf("torn down under VNI %d, want the OLD 100", d.rmTunnels[be32(a)])
	}
	if !d.addTunnels[be32(a)] {
		t.Error("the member was not rebuilt under the new VNI: a rebuild must have it in BOTH sets")
	}
	if len(d.surviving) != 0 {
		t.Errorf("station survived a tunnel teardown that purges the L2FIB: %v", d.surviving)
	}
	if _, re := d.addMACs[mac(1)]; !re {
		t.Error("the station was not reinstalled behind the rebuilt tunnel")
	}
}

// TestVXLANDeltaSteadyState: nothing to do is nothing to do -- a reconcile that
// finds no difference must not churn the dataplane (every commit calls this).
func TestVXLANDeltaSteadyState(t *testing.T) {
	a := netip.MustParseAddr("10.0.0.9")
	st := vxlanState{
		want:     &config.VXLANConfig{VNI: 100, Local: netip.MustParseAddr("10.0.0.1"), EVPN: true},
		learned:  map[netip.Addr]bool{a: true},
		wantMACs: map[[6]byte]netip.Addr{mac(1): a},
		haveMACs: map[[6]byte]netip.Addr{mac(1): a},
		have:     &appliedVXLAN{VNI: 100, Local: netip.MustParseAddr("10.0.0.1"), Members: []netip.Addr{a}},
	}
	if d := vxlanDelta(st); !d.empty() {
		t.Errorf("an unchanged domain produced work: rm=%v add=%v addMACs=%v delMACs=%v",
			d.rmTunnels, d.addTunnels, d.addMACs, d.delMACs)
	}
}

// TestLCPNeighborRoutingByFamily: the runner must route BOTH families' Linux
// Control Plane neighbor imports to the LCP-origin calls. The first version of
// this fix changed only IPv4, so a kernel neighbor withdrawal still deleted
// operator-configured IPv6 statics and unresolved their adjacencies for good.
// Testing at the dataplane alone missed it -- the defect was in the wiring.
func TestLCPNeighborRoutingByFamily(t *testing.T) {
	r := vxlanTestRunner(t)
	mac := [6]byte{0x02, 0xdd, 0, 0, 0, 0x02}
	v4 := netip.MustParseAddr("10.0.0.2")
	v6 := netip.MustParseAddr("2001:db8::2")

	// Operator-pinned statics, both families.
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.AddNeighborStatic(1, be32(v4), mac)
		dp.AddNeighbor6Static(1, dataplane.IP6(v6.As16()), mac)
	})
	// The kernel withdraws both. Neither pin may move.
	r.DelLCPNeighbor(1, v4)
	r.DelLCPNeighbor(1, v6)

	var have4, have6 bool
	r.execWorker0(func(dp *dataplane.Dataplane) {
		_, have4 = dp.LookupNeighbor(1, be32(v4))
		_, have6 = dp.LookupNeighbor6(1, dataplane.IP6(v6.As16()))
	})
	if !have4 {
		t.Error("a kernel withdrawal deleted the operator's IPv4 static")
	}
	if !have6 {
		t.Error("a kernel withdrawal deleted the operator's IPv6 static: the LCP origin " +
			"is not wired up for IPv6")
	}
}
