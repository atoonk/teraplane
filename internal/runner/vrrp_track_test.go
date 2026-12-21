package runner

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/vrrp"
)

func vrrpStatusOf(t *testing.T, v *vrrpRig, k vrrpKey) VRRPRouterStatus {
	t.Helper()
	for _, rt := range v.r.VRRPStatus().Routers {
		if rt.If == k.lif && rt.VRID == k.vrid && rt.V6 == k.v6 {
			return rt
		}
	}
	t.Fatalf("no status for %v", k)
	return VRRPRouterStatus{}
}

// `track eth1`: while eth1 is down the router is out of its group, exactly as
// if its own link were down. It says so on the way out, so the Backup has the
// addresses within its skew time and not after three silent intervals.
func TestVRRPTrackLeaves(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpBoth+" priority 200; track eth1;", ""))
	p := v.peer4(100)
	v.run(4 * time.Second)
	v.want("the better router", vrrpK4, vrrp.Active)
	v.want("the better router", vrrpK6, vrrp.Active)
	first := v.router(vrrpK4).inst
	st := vrrpStatusOf(t, v, vrrpK4)
	if st.HeldBy != "" || st.Configured != 200 || st.Priority != 200 || !st.LinkUp ||
		!reflect.DeepEqual(st.Tracks, []VRRPTrackStatus{{Interface: "eth1", Up: true}}) {
		t.Fatalf("status with eth1 up: %+v", st)
	}
	v.take()
	hooks := v.hooks

	// The goodbyes leave while the workers still hold both routers Active:
	// the rig's tx fails the test otherwise.
	v.link("eth1", false)
	v.step()
	v.want("eth1 down", vrrpK4, vrrp.Init)
	v.want("eth1 down", vrrpK6, vrrp.Init)
	if got := v.take(); kinds(got) != "advert/0 advert/0" || got[0].port != 0 || got[1].port != 0 {
		t.Fatalf("eth1 down: sent %q", kinds(got))
	}
	if len(v.r.VRRPActiveAddrs()) != 0 || v.hooks == hooks {
		t.Fatalf("active addresses %v, hook %d (was %d)", v.r.VRRPActiveAddrs(), v.hooks, hooks)
	}
	st = vrrpStatusOf(t, v, vrrpK4)
	if st.HeldBy != "eth1" || !st.LinkUp || st.State != vrrp.Init || st.Priority != 200 ||
		!reflect.DeepEqual(st.Tracks, []VRRPTrackStatus{{Interface: "eth1"}}) {
		t.Fatalf("status with eth1 down: %+v", st)
	}
	if st6 := vrrpStatusOf(t, v, vrrpK6); st6.HeldBy != "eth1" {
		t.Fatalf("the IPv6 router's status with eth1 down: %+v", st6)
	}
	// The Backup heard the priority 0: its skew time (0.61 s), not 3.6 s.
	v.run(550 * time.Millisecond)
	if p.inst.State() != vrrp.Backup {
		t.Fatalf("0.6 s after the goodbye the peer is %v", p.inst.State())
	}
	v.run(150 * time.Millisecond)
	if p.inst.State() != vrrp.Active {
		t.Fatalf("0.75 s after the goodbye the peer is %v", p.inst.State())
	}
	v.run(10 * time.Second)
	v.want("eth1 still down", vrrpK4, vrrp.Init)
	if got := v.take(); len(got) != 0 {
		t.Fatalf("a router held out of its group sent %v", kinds(got))
	}
	if v.router(vrrpK4).inst != first {
		t.Fatal("the virtual router was replaced")
	}

	// Its own link as well, and back: the tracked one still holds it.
	v.link("eth0", false)
	v.step()
	v.link("eth0", true)
	v.run(time.Second)
	v.want("its own link back, eth1 down", vrrpK4, vrrp.Init)
	if st := vrrpStatusOf(t, v, vrrpK4); st.HeldBy != "eth1" || !st.LinkUp {
		t.Fatalf("status: %+v", st)
	}

	// eth1 returns: a Backup first, and the Active Router again by
	// preemption, 3.22 s after it started.
	v.link("eth1", true)
	v.step()
	v.want("eth1 up", vrrpK4, vrrp.Backup)
	if st := vrrpStatusOf(t, v, vrrpK4); st.HeldBy != "" || !st.Tracks[0].Up {
		t.Fatalf("status with eth1 back: %+v", st)
	}
	v.run(3000 * time.Millisecond)
	v.want("3.05 s after eth1 came up", vrrpK4, vrrp.Backup)
	v.run(300 * time.Millisecond)
	v.want("3.35 s after eth1 came up", vrrpK4, vrrp.Active)
	if got := v.take(); len(got) < 2 || got[0].kind != "advert" || got[0].adv.Priority != 200 {
		t.Fatalf("on taking over again: %q", kinds(got))
	}
	v.run(1100 * time.Millisecond)
	if p.inst.State() != vrrp.Backup {
		t.Fatalf("the peer is %v behind the router that returned", p.inst.State())
	}

	// A Backup that is taken out of its group says nothing.
	v.commit(vrrpSrc(vrrpV4Only+" priority 50; track eth1;", ""))
	v.run(5 * time.Second)
	v.want("the lesser router", vrrpK4, vrrp.Backup)
	v.take()
	v.link("eth1", false)
	v.step()
	v.want("the lesser router, eth1 down", vrrpK4, vrrp.Init)
	if got := v.take(); len(got) != 0 {
		t.Fatalf("a Backup that left its group sent %q", kinds(got))
	}
}

// `track eth1 decrement N`: the router stays in its group with a lower
// priority. Whether another router takes over is then the protocol's
// business: one with a priority in between does, after its Active Down
// interval, and this one takes the addresses back when eth1 returns.
func TestVRRPTrackDecrement(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only+" priority 200; track eth1 decrement 120;", ""))
	p := v.peer4(100)
	v.run(4 * time.Second)
	v.want("the better router", vrrpK4, vrrp.Active)
	first := v.router(vrrpK4).inst
	v.take()

	v.link("eth1", false)
	v.step()
	v.want("eth1 down", vrrpK4, vrrp.Active)
	st := vrrpStatusOf(t, v, vrrpK4)
	if st.Priority != 80 || st.Configured != 200 || st.HeldBy != "" ||
		!reflect.DeepEqual(st.Tracks, []VRRPTrackStatus{{Interface: "eth1", Decrement: 120}}) {
		t.Fatalf("status with eth1 down: %+v", st)
	}
	v.run(time.Second)
	if got := v.take(); kinds(got) != "advert/80" {
		t.Fatalf("with eth1 down the router sent %q", kinds(got))
	}
	// The peer, at 100, does not hear a better router any more: it takes
	// over 3.61 s after the last advertisement of priority 200.
	v.run(1500 * time.Millisecond)
	v.want("2.5 s after eth1 went down", vrrpK4, vrrp.Active)
	v.run(2200 * time.Millisecond)
	v.want("4.7 s after eth1 went down", vrrpK4, vrrp.Backup)
	if p.inst.State() != vrrp.Active {
		t.Fatalf("the peer is %v", p.inst.State())
	}
	if st := vrrpStatusOf(t, v, vrrpK4); st.Priority != 80 || st.ActivePriority != 100 {
		t.Fatalf("status as a Backup: %+v", st)
	}
	v.take()

	// eth1 returns: priority 200 again, and it preempts.
	v.link("eth1", true)
	v.step()
	if st := vrrpStatusOf(t, v, vrrpK4); st.Priority != 200 || !st.Tracks[0].Up || st.State != vrrp.Backup {
		t.Fatalf("status with eth1 back: %+v", st)
	}
	v.run(4500 * time.Millisecond)
	v.want("eth1 back", vrrpK4, vrrp.Active)
	if got := v.take(); len(got) < 2 || kinds(got[:2]) != "advert/200 arp/192.0.2.1" {
		t.Fatalf("on taking over again: %q", kinds(got))
	}
	v.run(1100 * time.Millisecond)
	if p.inst.State() != vrrp.Backup {
		t.Fatalf("the peer is %v behind the router that returned", p.inst.State())
	}
	if v.router(vrrpK4).inst != first {
		t.Fatal("the virtual router was replaced")
	}

	// A decrement that leaves it the better router moves nothing.
	v.commit(vrrpSrc(vrrpV4Only+" priority 200; track eth1 decrement 99;", ""))
	v.take()
	v.link("eth1", false)
	v.run(10 * time.Second)
	v.want("101 against 100", vrrpK4, vrrp.Active)
	got := v.take()
	if len(got) < 9 || len(got) > 11 {
		t.Fatalf("ten seconds at priority 101: %q", kinds(got))
	}
	for _, s := range got {
		if s.kind != "advert" || s.adv.Priority != 101 {
			t.Fatalf("ten seconds at priority 101: %q", kinds(got))
		}
	}
	if p.inst.State() != vrrp.Backup {
		t.Fatalf("the peer is %v", p.inst.State())
	}
	if v.router(vrrpK4).inst != first {
		t.Fatal("a commit of the decrement replaced the virtual router")
	}

	// The floor is 1. Priority 0 is not a low priority: it says "I am
	// stopping", and a router that stays must never send it.
	v.commit(vrrpSrc(vrrpV4Only+" priority 20; track eth1 decrement 254;", ""))
	p.mute, p.deaf = true, true
	v.run(8 * time.Second)
	v.want("alone at the floor", vrrpK4, vrrp.Active)
	got = v.take()
	if n := len(got); n == 0 || got[n-1].kind != "advert" || got[n-1].adv.Priority != 1 {
		t.Fatalf("at the floor: %q", kinds(got))
	}
	if st := vrrpStatusOf(t, v, vrrpK4); st.Priority != 1 || st.Configured != 20 {
		t.Fatalf("status at the floor: %+v", st)
	}
}

// A commit adds, changes and removes a track under a running virtual router:
// the router is the same one, and what the tracked interface says takes
// effect in that commit.
func TestVRRPTrackCommit(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	v.active(vrrpK4)
	first := v.router(vrrpK4).inst
	same := func(what string) {
		t.Helper()
		if v.router(vrrpK4).inst != first {
			t.Fatalf("%s replaced the virtual router", what)
		}
	}
	v.link("eth1", false)
	v.run(time.Second)
	v.want("eth1 down, not tracked", vrrpK4, vrrp.Active)
	v.take()

	// Tracked from now on, and it is down: out, with a goodbye.
	v.commit(vrrpSrc(vrrpV4Only+" track eth1;", ""))
	same("a track")
	v.want("the track was committed", vrrpK4, vrrp.Init)
	if got := v.take(); kinds(got) != "advert/0" {
		t.Fatalf("the commit of a track of a down interface sent %q", kinds(got))
	}
	// The other kind: back in, as a Backup, with the lowered priority from
	// its first advertisement on.
	v.commit(vrrpSrc(vrrpV4Only+" track eth1 decrement 30;", ""))
	same("a decrement")
	v.want("the decrement was committed", vrrpK4, vrrp.Backup)
	if st := vrrpStatusOf(t, v, vrrpK4); st.Priority != 70 || st.Configured != 100 || st.HeldBy != "" {
		t.Fatalf("status: %+v", st)
	}
	// It started with 70, not with 100 and lowered after: its Active Down
	// interval is 3.73 s, where 100 has 3.61 s.
	v.run(3650 * time.Millisecond)
	v.want("3.65 s at 70", vrrpK4, vrrp.Backup)
	v.run(150 * time.Millisecond)
	v.want("alone at 70", vrrpK4, vrrp.Active)
	if got := v.take(); len(got) < 2 || kinds(got[:2]) != "advert/70 arp/192.0.2.1" {
		t.Fatalf("on taking over at the lowered priority: %q", kinds(got))
	}
	// A larger decrement.
	v.commit(vrrpSrc(vrrpV4Only+" track eth1 decrement 60;", ""))
	same("another decrement")
	v.run(time.Second)
	if got := v.take(); kinds(got) != "advert/40" {
		t.Fatalf("after the change of decrement: %q", kinds(got))
	}
	// The configured priority changes under a decrement.
	v.commit(vrrpSrc(vrrpV4Only+" priority 150; track eth1 decrement 60;", ""))
	same("a priority")
	v.run(time.Second)
	if got := v.take(); kinds(got) != "advert/90" {
		t.Fatalf("after the change of priority: %q", kinds(got))
	}
	// No track any more.
	v.commit(vrrpSrc(vrrpV4Only+" priority 150;", ""))
	same("no track")
	v.want("the track was removed", vrrpK4, vrrp.Active)
	v.run(time.Second)
	if got := v.take(); kinds(got) != "advert/150" {
		t.Fatalf("after the track was removed: %q", kinds(got))
	}
	if st := vrrpStatusOf(t, v, vrrpK4); st.Tracks != nil || st.HeldBy != "" || st.Priority != 150 {
		t.Fatalf("status with no track: %+v", st)
	}

	// A virtual router that is configured while what it tracks is down has
	// never run, and starts when that comes up.
	k11 := vrrpKey{lif: vrrpEth0, vrid: 11}
	v.commit(vrrpSrc(vrrpV4Only+" priority 150;", "vrrp 11 { address 192.0.2.5; track eth1; }"))
	v.run(5 * time.Second)
	v.want("configured while eth1 is down", k11, vrrp.Init)
	if st := vrrpStatusOf(t, v, k11); st.HeldBy != "eth1" || st.Age != 0 || st.BecameActive != 0 || st.AdvertsTx != 0 {
		t.Fatalf("a router that never ran: %+v", st)
	}
	v.want("the other group meanwhile", vrrpK4, vrrp.Active)
	v.link("eth1", true)
	v.step()
	v.want("eth1 up", k11, vrrp.Backup)
	v.run(3700 * time.Millisecond)
	v.want("eth1 up for 3.75 s", k11, vrrp.Active)
}

// A bond is tracked as a bundle: one member down is nothing, the bundle down
// is.
func TestVRRPTrackABond(t *testing.T) {
	v := newVRRPRig(t, `interfaces {
    eth0 { driver afpacket; address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; track bond0; } }
    eth1 { driver afpacket; }
    bond0 { bond { member eth1; } address 198.51.100.2/24; }
}
routing { table main { } }
`)
	// Nobody has looked at the bond yet: down.
	v.want("before the bond monitor looked", vrrpK4, vrrp.Init)
	if st := vrrpStatusOf(t, v, vrrpK4); st.HeldBy != "bond0" || st.Age != 0 {
		t.Fatalf("status before the bond monitor looked: %+v", st)
	}
	v.step()
	v.want("the bond is up", vrrpK4, vrrp.Backup)
	v.active(vrrpK4)
	v.link("eth1", false)
	v.step()
	v.want("the bond went down", vrrpK4, vrrp.Init)
	if got := v.take(); kinds(got) != "advert/0" || got[0].port != 0 {
		t.Fatalf("the bond went down: %q", kinds(got))
	}
	if st := vrrpStatusOf(t, v, vrrpK4); st.HeldBy != "bond0" || !st.LinkUp || st.Tracks[0].Up {
		t.Fatalf("status with the bond down: %+v", st)
	}
	v.link("eth1", true)
	v.step()
	v.want("the bond is back", vrrpK4, vrrp.Backup)
}

// vrrpTracked on its own: several tracked interfaces of both kinds.
func TestVRRPTracked(t *testing.T) {
	up := map[string]bool{}
	r := &Runner{linkState: func(n string) bool { return up[n] }, bondUp: map[string]bool{}}
	set := func(names ...string) {
		for k := range up {
			delete(up, k)
		}
		for k := range r.bondUp {
			delete(r.bondUp, k)
		}
		for _, n := range names {
			up[n], r.bondUp[n] = true, true
		}
	}
	w := &vrrpWant{cfg: vrrp.Config{Priority: 200}, tracks: []vrrpTrack{
		{name: "a", netdev: "a", decrement: 30},
		{name: "b", netdev: "b"},
		{name: "bond0", bond: "bond0", decrement: 50},
		{name: "c", netdev: "c"},
		{name: "bond1", bond: "bond1"},
	}}
	for _, tc := range []struct {
		up     []string
		heldBy string
		prio   uint8
		down   []string
	}{
		{[]string{"a", "b", "bond0", "c", "bond1"}, "", 200, nil},
		{[]string{"b", "bond0", "c", "bond1"}, "", 170, []string{"a"}},
		{[]string{"a", "b", "c", "bond1"}, "", 150, []string{"bond0"}},
		{[]string{"b", "c", "bond1"}, "", 120, []string{"a", "bond0"}},
		{[]string{"a", "bond0", "c", "bond1"}, "b", 200, []string{"b"}},
		{[]string{"a", "b", "bond0", "c"}, "bond1", 200, []string{"bond1"}},
		// the first that holds it is the one named
		{[]string{"a", "bond0"}, "b", 200, []string{"b", "c", "bond1"}},
		{[]string{"a", "b", "bond0"}, "c", 200, []string{"c", "bond1"}},
		{nil, "b", 120, []string{"a", "b", "bond0", "c", "bond1"}},
		// a bond is not read as a netdev of the same name, nor the other way
	} {
		set(tc.up...)
		heldBy, prio, down := r.vrrpTracked(w)
		if heldBy != tc.heldBy || prio != tc.prio || !reflect.DeepEqual(down, tc.down) {
			t.Errorf("up %v: held by %q, priority %d, down %v; want %q, %d, %v", tc.up, heldBy, prio, down, tc.heldBy, tc.prio, tc.down)
		}
	}
	// Where the link is read.
	set()
	up["bond0"] = true // a netdev of that name is not the bundle
	if _, prio, _ := r.vrrpTracked(&vrrpWant{cfg: vrrp.Config{Priority: 100}, tracks: []vrrpTrack{{name: "bond0", bond: "bond0", decrement: 1}}}); prio != 99 {
		t.Errorf("a bond was read as a netdev: priority %d", prio)
	}
	set()
	r.bondUp["a"] = true
	if _, prio, _ := r.vrrpTracked(&vrrpWant{cfg: vrrp.Config{Priority: 100}, tracks: []vrrpTrack{{name: "a", netdev: "a", decrement: 1}}}); prio != 99 {
		t.Errorf("a netdev was read as a bond: priority %d", prio)
	}
	// The floor, whatever the sum; and an interface that is not there is down.
	set("a")
	low := &vrrpWant{cfg: vrrp.Config{Priority: 100}, tracks: []vrrpTrack{
		{name: "x", netdev: "x", decrement: 60}, {name: "y", netdev: "y", decrement: 254}, {name: "a", netdev: "a", off: true}}}
	if heldBy, prio, down := r.vrrpTracked(low); heldBy != "a" || prio != 1 || len(down) != 3 {
		t.Errorf("the floor: held by %q, priority %d, down %v", heldBy, prio, down)
	}
	set()
	if _, prio, _ := r.vrrpTracked(&vrrpWant{cfg: vrrp.Config{Priority: 100}, tracks: []vrrpTrack{{name: "x", netdev: "x", decrement: 99}}}); prio != 1 {
		t.Errorf("100 less 99 is %d", prio)
	}
	if _, prio, _ := r.vrrpTracked(&vrrpWant{cfg: vrrp.Config{Priority: 100}, tracks: []vrrpTrack{{name: "x", netdev: "x", decrement: 100}}}); prio != 1 {
		t.Errorf("100 less 100 is %d, and 0 would be a goodbye", prio)
	}
}

// vrrpWanted resolves each tracked interface to where its link is read.
func TestVRRPWantedTracks(t *testing.T) {
	cfg := vrrpParse(t, `interfaces {
    eth0 { driver afpacket; address 192.0.2.2/24; address 2001:db8::2/64;
        vrrp 10 { address 192.0.2.1; address 2001:db8::1; track bond0; track eth3 decrement 7; }
        vlan 5 { address 203.0.113.2/24; vrrp 6 { address 203.0.113.1; track eth3; } } }
    eth1 { driver afpacket; }
    eth3 { driver afxdp; address 198.51.100.130/25; }
    bond0 { bond { member eth1; } address 198.51.100.2/25; }
}
routing { table main { } }
`)
	r := &Runner{
		IfIDs: map[config.LogicalIf]uint16{{Device: "eth0"}: 0, {Device: "eth0", VLAN: 5}: 4},
		Ports: map[string]uint16{"eth0": 0},
	}
	got := map[vrrpKey][]vrrpTrack{}
	for _, w := range r.vrrpWanted(cfg, func(uint16) (netip.Addr, bool) { return netip.MustParseAddr("fe80::2"), true }, nil) {
		got[w.key] = w.tracks
	}
	both := []vrrpTrack{{name: "bond0", bond: "bond0"}, {name: "eth3", netdev: "eth3", decrement: 7}}
	want := map[vrrpKey][]vrrpTrack{
		vrrpK4: both,
		vrrpK6: both,
		{lif: config.LogicalIf{Device: "eth0", VLAN: 5}, vrid: 6}: {{name: "eth3", netdev: "eth3"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tracks:\n got  %+v\n want %+v", got, want)
	}

	// Validation refuses a track of an interface that is not there or is
	// deactivated. Should one get here all the same it holds the router: it
	// must not be read as an interface with no link state, which counts as up.
	delete(cfg.Interfaces, "eth3")
	cfg.Interfaces["bond0"].Inactive = true
	for _, w := range r.vrrpWanted(cfg, func(uint16) (netip.Addr, bool) { return netip.MustParseAddr("fe80::2"), true }, nil) {
		for _, tr := range w.tracks {
			if !tr.off {
				t.Errorf("%v: track %+v is not off", w.key, tr)
			}
		}
		rr := &Runner{linkState: func(string) bool { return true }, bondUp: map[string]bool{"bond0": true}}
		if heldBy, prio, down := rr.vrrpTracked(&w); len(down) != len(w.tracks) || (w.key == vrrpK4 && (heldBy != "bond0" || prio != 93)) {
			t.Errorf("%v: held by %q, priority %d, down %v", w.key, heldBy, prio, down)
		}
	}
}

// A tracked memif or dpdk PCI port is read where the runner reads it (its
// peer, its PMD: LinkReading), not taken as up for good: down lowers the
// priority, up gives it back, and a read that gives no answer is not down.
func TestVRRPTrackAPolledPort(t *testing.T) {
	for _, tc := range []struct {
		name, eth1, driver string
		src                linkSource
		id                 linkIdentity
	}{
		{"memif", `eth1 { driver memif; mac 02:00:00:00:00:a1; memif { socket /run/a.sock; } address 198.51.100.2/24; }`, "memif", linkSrcMemif, memifA},
		{"dpdk-pci", `eth1 { driver dpdk; dpdk { device 0000:03:00.0; } address 198.51.100.2/24; }`, "dpdk", linkSrcPMD, pciA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := strings.Replace(vrrpSrc(vrrpV4Only+" priority 200; track eth1 decrement 120;", ""),
				"eth1 { driver afpacket; address 198.51.100.2/24; }", tc.eth1, 1)
			v := newVRRPRig(t, src)
			tick := linkPollTicker
			t.Cleanup(func() { linkPollTicker = tick })
			linkPollTicker = func() (<-chan time.Time, func()) { return nil, func() {} }
			f := &fakeSource{up: true, gen: 1}
			v.r.runWatches([]*linkWatch{{name: "eth1", driver: tc.driver, src: tc.src, id: tc.id, poll: f}})
			t.Cleanup(v.r.stopLinkMonitor)
			v.peer4(100)
			v.run(4 * time.Second)
			v.want("the better router", vrrpK4, vrrp.Active)
			if st := vrrpStatusOf(t, v, vrrpK4); st.Priority != 200 {
				t.Fatalf("eth1 up: %+v", st)
			}
			poll := func(up bool, err error, want uint8) {
				t.Helper()
				f.set(up, 1, err)
				v.r.pollRound(nil)
				v.step()
				if st := vrrpStatusOf(t, v, vrrpK4); st.Priority != want {
					t.Fatalf("eth1 read up %v (err %v): priority %d, want %d (%+v)", up, err, st.Priority, want, st)
				}
			}
			poll(false, nil, 80)
			poll(true, nil, 200)
			poll(false, errors.New("no answer"), 200)
			poll(false, nil, 80)
		})
	}
}

// A tracked uplink that went down holds the router out of its group until a
// read says it is up again. A read that fails (a PMD that does not answer, a
// netdev the monitor cannot read) or the monitor stopping for a port restart
// is no news of the link: it used to count as up, and the router took its
// group back from the Backup over an uplink that was still dead.
func TestVRRPTrackHoldsDownWhileUnknown(t *testing.T) {
	for _, how := range []string{"read-fails", "still-down", "monitor-stops", "vdev-read-fails"} {
		t.Run(how, func(t *testing.T) {
			eth1 := "eth1 { driver dpdk; dpdk { device 0000:03:00.0; } address 198.51.100.2/24; }"
			if how == "vdev-read-fails" {
				eth1 = strings.Replace(eth1, "0000:03:00.0", `"net_af_packet0,iface=vwan0"`, 1)
			}
			src := strings.Replace(vrrpSrc(vrrpV4Only+" priority 200; track eth1;", ""), "eth1 { driver afpacket; address 198.51.100.2/24; }", eth1, 1)
			v := newVRRPRig(t, src)
			tick := linkPollTicker
			t.Cleanup(func() { linkPollTicker = tick })
			linkPollTicker = func() (<-chan time.Time, func()) { return nil, func() {} }
			f := &fakeSource{up: true}
			var k *fakeKernel
			if how == "vdev-read-fails" {
				k = newFakeKernel(t, map[int]linkRaw{21: rawLink("vwan0", true)})
				v.r.dpdkLinks = map[string]dpdkLink{"eth1": {device: "net_af_packet0,iface=vwan0", driver: "net_af_packet", kernelIfIndex: 21}}
				v.r.runWatches(v.r.driverWatchesOf(v.cfg))
			} else {
				v.r.runWatches([]*linkWatch{{name: "eth1", driver: "dpdk", src: linkSrcPMD, id: pciA, poll: f}})
			}
			t.Cleanup(v.r.stopLinkMonitor)
			p := v.peer4(100)
			v.run(4 * time.Second)
			v.want("the better router", vrrpK4, vrrp.Active)
			if k != nil {
				k.set(func() { k.dev[21] = rawLink("vwan0", false) })
				v.r.linkRead(21, false)
			}
			f.set(false, 0, nil)
			v.r.pollRound(nil)
			v.run(time.Second)
			v.want("eth1 down", vrrpK4, vrrp.Init)
			if p.inst.State() != vrrp.Active {
				t.Fatal("the Backup did not take over")
			}
			switch how {
			case "vdev-read-fails":
				k.set(func() { k.err[21] = errors.New("no answer") })
				v.r.linkRead(21, false)
			case "read-fails":
				f.set(false, 0, errors.New("no answer"))
				v.r.pollRound(nil)
			case "monitor-stops":
				v.r.stopLinkMonitor()
			}
			v.run(7 * time.Second)
			if s := vrrpStatusOf(t, v, vrrpK4); s.State != vrrp.Init || s.HeldBy != "eth1" {
				t.Fatalf("eth1 not read up since it went down: %v held by %q, want init held by eth1", s.State, s.HeldBy)
			}
			if p.inst.State() != vrrp.Active {
				t.Fatalf("the Backup lost the group: %v", p.inst.State())
			}
			if how != "read-fails" {
				return
			}
			// The first read that works and says up gives the group back.
			f.set(true, 0, nil)
			v.r.pollRound(nil)
			v.run(4 * time.Second)
			v.want("eth1 read up", vrrpK4, vrrp.Active)
		})
	}
}

// The same for the router's own link: one read down stays down while the
// reads fail, and the router does not take the group back over it.
func TestVRRPOwnLinkHoldsDownWhileUnknown(t *testing.T) {
	src := strings.Replace(vrrpSrc(vrrpV4Only+" priority 200;", ""), "eth0 { driver afpacket;", "eth0 { driver dpdk; dpdk { device 0000:03:00.0; }", 1)
	v := newVRRPRig(t, src)
	tick := linkPollTicker
	t.Cleanup(func() { linkPollTicker = tick })
	linkPollTicker = func() (<-chan time.Time, func()) { return nil, func() {} }
	f := &fakeSource{up: true}
	v.r.runWatches([]*linkWatch{{name: "eth0", driver: "dpdk", src: linkSrcPMD, id: pciA, poll: f}})
	t.Cleanup(v.r.stopLinkMonitor)
	v.run(4 * time.Second)
	v.want("alone", vrrpK4, vrrp.Active)
	f.set(false, 0, nil)
	v.r.pollRound(nil)
	v.run(time.Second)
	v.want("eth0 down", vrrpK4, vrrp.Init)
	f.set(false, 0, errors.New("no answer"))
	v.r.pollRound(nil)
	v.run(7 * time.Second)
	v.want("eth0 unreadable after down", vrrpK4, vrrp.Init)
	f.set(true, 0, nil)
	v.r.pollRound(nil)
	v.run(4 * time.Second)
	v.want("eth0 read up", vrrpK4, vrrp.Active)
}
