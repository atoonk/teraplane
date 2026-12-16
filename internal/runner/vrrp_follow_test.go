package runner

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/vrrp"
)

// The follow rig: eth0 runs virtual router 10 in both families, and eth1,
// which has no address of its own, has virtual router 20 following it.
const (
	vfLead   = "vrrp 10 { address 192.0.2.1; address 2001:db8::1; }"
	vfFollow = "vrrp 20 { address 198.51.100.1/24; address 2001:db8:1::1/64; follow eth0 vrrp 10; }"
)

func vfSrc(lead, follow string) string {
	return "interfaces {\n" +
		"    eth0 { driver afpacket; address 192.0.2.2/24; address 2001:db8::2/64; " + lead + " }\n" +
		"    eth1 { driver afpacket; " + follow + " }\n}\n" +
		"routing { table main { } table blue { } }\n"
}

var (
	vfEth1 = config.LogicalIf{Device: "eth1"}
	vfK4   = vrrpKey{lif: vfEth1, vrid: 20}
	vfK6   = vrrpKey{lif: vfEth1, vrid: 20, v6: true}
	vfVIP  = netip.MustParseAddr("198.51.100.1")
	vfVIP6 = netip.MustParseAddr("2001:db8:1::1")
	vfNet  = netip.MustParsePrefix("198.51.100.0/24")
	vfNet6 = netip.MustParsePrefix("2001:db8:1::/64")
)

// connected reports, per worker, whether it has a connected route for p.
func (v *vrrpRig) connected(p netip.Prefix) []bool {
	out := make([]bool, len(v.r.Workers))
	v.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		walk := dp.WalkRoutesV4
		if p.Addr().Is6() {
			walk = dp.WalkRoutesV6
		}
		found := false
		walk(0, func(ri dataplane.RouteInfo) {
			if ri.Origin != "connected" || int(ri.Plen) != p.Bits() {
				return
			}
			if ri.V6 {
				found = found || netip.AddrFrom16(ri.Prefix6) == p.Addr()
			} else {
				found = found || ri.Prefix4 == be32(p.Addr())
			}
		})
		out[i] = found
	})
	return out
}

// follower checks the following virtual routers of the rig: their state, the
// workers', the addresses, and that the subnets are connected routes on every
// worker exactly while Active.
func (v *vrrpRig) follower(what string, st vrrp.State) {
	v.t.Helper()
	v.want(what, vfK4, st)
	v.want(what, vfK6, st)
	for _, p := range []netip.Prefix{vfNet, vfNet6} {
		for w, got := range v.connected(p) {
			if got != (st == vrrp.Active) {
				v.t.Fatalf("%s: worker %d has a connected route for %s: %t, while the follower is %v", what, w, p, got, st)
			}
		}
	}
}

// A following virtual router is what the one it follows is, in the same
// step: it sends no advertisement, announces its addresses from its own
// virtual MAC when it takes over, and brings its subnet with it.
func TestVRRPFollower(t *testing.T) {
	v := newVRRPRig(t, vfSrc(vfLead, vfFollow))
	v.follower("at boot", vrrp.Backup)
	v.run(3600 * time.Millisecond)
	v.follower("just before the timer", vrrp.Backup)
	if got := v.take(); len(got) != 0 {
		t.Fatalf("Backups sent %v", kinds(got))
	}
	if len(v.r.VRRPActiveAddrs()) != 0 {
		t.Fatalf("active addresses %v before anything happened", v.r.VRRPActiveAddrs())
	}
	v.step()
	v.want("after the timer", vrrpK4, vrrp.Active)
	v.want("after the timer", vrrpK6, vrrp.Active)
	v.follower("after the timer", vrrp.Active)
	got := v.take()
	const takeover = "advert/100 arp/192.0.2.1 advert/100 na/fe80::200:5eff:fe00:20a na/2001:db8::1 " +
		"arp/198.51.100.1 na/fe80::200:5eff:fe00:214 na/2001:db8:1::1"
	if kinds(got) != takeover {
		t.Fatalf("on taking over the router sent\n %q, want\n %q", kinds(got), takeover)
	}
	for _, s := range got {
		wantPort, wantVRID := uint16(0), byte(10)
		if s.addr == vfVIP || s.addr == vfVIP6 || s.addr == vrrp.LinkLocal(20) {
			wantPort, wantVRID = 1, 20
		}
		if s.port != wantPort || s.srcMAC[5] != wantVRID {
			t.Errorf("%v left port %d from %x", s, s.port, s.srcMAC)
		}
	}
	want := map[config.LogicalIf][]netip.Prefix{
		vrrpEth0: hostPfx(vrrpVIP, vrrpVIP6),
		vfEth1:   {netip.MustParsePrefix("198.51.100.1/24"), netip.MustParsePrefix("2001:db8:1::1/64")},
	}
	if !reflect.DeepEqual(v.r.VRRPActiveAddrs(), want) {
		t.Fatalf("active addresses %v, want %v", v.r.VRRPActiveAddrs(), want)
	}
	if v.hooks != 1 {
		t.Fatalf("the hook was rung %d times for one takeover", v.hooks)
	}
	// From then on the leader's advertisements, and on eth1 the follower's
	// announcement again at the leader's interval: nothing else ever comes
	// from its virtual MAC, and the switches must not forget where it is.
	v.run(3 * time.Second)
	again := map[netip.Addr]int{}
	for _, s := range v.take() {
		switch {
		case s.port == 0 && s.kind == "advert":
		case s.port == 1 && (s.kind == "arp" || s.kind == "na") && s.srcMAC[5] == 20:
			again[s.addr]++
		default:
			t.Fatalf("as the Active Router it sent %v", s)
		}
	}
	for _, a := range []netip.Addr{vfVIP, vfVIP6, vrrp.LinkLocal(20)} {
		if again[a] != 3 {
			t.Fatalf("in three seconds the follower announced %v %d times, want once a second: %v", a, again[a], again)
		}
	}

	// A better router appears on eth0: the leader yields, the follower with it.
	p := v.peer4(200)
	p6 := v.peer(vrrpEth0, vrrp.Config{VRID: 10, Version: 3, Priority: 200, Interval: time.Second,
		Source: netip.MustParseAddr("fe80::3"), Addrs: []netip.Addr{vrrp.LinkLocal(10), vrrpVIP6}})
	v.run(5 * time.Second)
	v.want("a better router", vrrpK4, vrrp.Backup)
	v.want("a better router", vrrpK6, vrrp.Backup)
	v.follower("a better router", vrrp.Backup)
	if len(v.r.VRRPActiveAddrs()) != 0 || v.hooks != 2 {
		t.Fatalf("active addresses %v, hook %d", v.r.VRRPActiveAddrs(), v.hooks)
	}
	v.take()
	// Only the IPv4 router goes away: the IPv4 follower takes over, the IPv6
	// one stays a Backup. Each family follows its own.
	p.mute = true
	v.run(4 * time.Second)
	v.want("IPv4 peer gone", vrrpK4, vrrp.Active)
	v.want("IPv4 peer gone", vfK4, vrrp.Active)
	v.want("IPv4 peer gone", vfK6, vrrp.Backup)
	if got := v.connected(vfNet6); got[0] || got[1] {
		t.Fatal("the IPv6 subnet came with the IPv4 takeover")
	}
	var anns []string
	for _, s := range v.take() {
		if s.kind != "advert" {
			anns = append(anns, s.kind+"/"+s.addr.String())
		}
	}
	// The takeover's two, and then the follower's alone, again.
	if len(anns) < 2 || anns[0] != "arp/192.0.2.1" || anns[1] != "arp/198.51.100.1" ||
		slices.ContainsFunc(anns[2:], func(a string) bool { return a != "arp/198.51.100.1" }) {
		t.Fatalf("the IPv4 takeover announced %v", anns)
	}
	p6.mute = true
	v.run(4 * time.Second)
	v.follower("both peers gone", vrrp.Active)
}

// The follower's own link: down, it holds nothing whatever the leader is;
// up again, it is what the leader is at once and says so on the LAN.
func TestVRRPFollowerLink(t *testing.T) {
	v := newVRRPRig(t, vfSrc(vfLead, vfFollow))
	v.run(3700 * time.Millisecond)
	v.follower("alone", vrrp.Active)
	v.take()
	hooks := v.hooks

	v.link("eth1", false)
	v.step()
	v.want("eth1 down", vrrpK4, vrrp.Active)
	v.follower("eth1 down", vrrp.Init)
	for _, s := range v.take() {
		if s.port != 0 {
			t.Fatalf("a follower whose link went down sent %v", s)
		}
	}
	if want := map[config.LogicalIf][]netip.Prefix{vrrpEth0: hostPfx(vrrpVIP, vrrpVIP6)}; !reflect.DeepEqual(v.r.VRRPActiveAddrs(), want) || v.hooks != hooks+1 {
		t.Fatalf("active addresses %v, hook %d (was %d)", v.r.VRRPActiveAddrs(), v.hooks, hooks)
	}
	st := vrrpStatusOf(t, v, vfK4)
	if st.State != vrrp.Init || st.LinkUp || st.Follows != "eth0 vrrp 10" {
		t.Fatalf("status with its link down: %+v", st)
	}

	v.link("eth1", true)
	v.step()
	v.follower("eth1 up", vrrp.Active)
	var anns []string
	for _, s := range v.take() {
		if s.port == 1 {
			anns = append(anns, s.kind+"/"+s.addr.String())
		}
	}
	if !reflect.DeepEqual(anns, []string{"arp/198.51.100.1", "na/fe80::200:5eff:fe00:214", "na/2001:db8:1::1"}) {
		t.Fatalf("on its link coming back the follower announced %v", anns)
	}

	// The leader's link: both are out of it, and back as Backups first.
	v.link("eth0", false)
	v.step()
	v.want("eth0 down", vrrpK4, vrrp.Init)
	v.follower("eth0 down", vrrp.Init)
	v.link("eth0", true)
	v.step()
	v.want("eth0 up", vrrpK4, vrrp.Backup)
	v.follower("eth0 up", vrrp.Backup)
	v.run(3800 * time.Millisecond)
	v.follower("3.85 s after eth0 came up", vrrp.Active)
}

// An advertisement for the follower's VRID on its LAN is from a router
// configured differently. It is counted and changes nothing.
func TestVRRPFollowerHearsNothing(t *testing.T) {
	v := newVRRPRig(t, vfSrc(vfLead, vfFollow))
	v.run(3700 * time.Millisecond)
	v.follower("alone", vrrp.Active)
	v.peer(vfEth1, vrrp.Config{VRID: 20, Version: 3, Priority: 254, Interval: time.Second,
		Source: netip.MustParseAddr("198.51.100.3"), Addrs: []netip.Addr{vfVIP}})
	v.run(5 * time.Second)
	v.follower("another router advertising its VRID", vrrp.Active)
	ifID, _ := v.r.IfID(vfEth1)
	if n := v.drops(ifID)[vrrpFollowerRx]; n == 0 {
		t.Fatalf("the advertisements were not counted: %v", v.drops(ifID))
	}
	// And said, once: it means the other router is Active there too.
	v.r.vrrpMu.Lock()
	said := v.r.vrrp.routers[vfK4].warnedOwn
	v.r.vrrpMu.Unlock()
	if !said {
		t.Fatal("no warning for advertisements heard by a follower")
	}
}

// What a commit does to a follower, and to the router it follows.
func TestVRRPFollowerCommit(t *testing.T) {
	v := newVRRPRig(t, vfSrc(vfLead, vfFollow))
	v.run(3700 * time.Millisecond)
	v.follower("alone", vrrp.Active)
	v.take()

	// Another length: the same router, another subnet, no announcement.
	v.commit(vfSrc(vfLead, "vrrp 20 { address 198.51.100.1/25; address 2001:db8:1::1/64; follow eth0 vrrp 10; }"))
	v.want("a /25", vfK4, vrrp.Active)
	if got := v.connected(vfNet); got[0] || got[1] {
		t.Fatal("the /24 is still connected")
	}
	if got := v.connected(netip.MustParsePrefix("198.51.100.0/25")); !got[0] || !got[1] {
		t.Fatal("the /25 is not connected")
	}
	if want := netip.MustParsePrefix("198.51.100.1/25"); v.r.VRRPActiveAddrs()[vfEth1][0] != want {
		t.Fatalf("active addresses %v", v.r.VRRPActiveAddrs())
	}
	v.commit(vfSrc(vfLead, vfFollow))
	v.follower("the /24 again", vrrp.Active)

	// The follower removed: nothing left of it, the leader untouched.
	v.take()
	v.commit(vfSrc(vfLead, ""))
	v.want("follower removed", vrrpK4, vrrp.Active)
	for _, p := range []netip.Prefix{vfNet, vfNet6} {
		if got := v.connected(p); got[0] || got[1] {
			t.Fatalf("%s is still connected after the follower was removed", p)
		}
	}
	if _, ok := v.r.VRRPActiveAddrs()[vfEth1]; ok {
		t.Fatalf("active addresses %v", v.r.VRRPActiveAddrs())
	}
	for _, s := range v.take() {
		if s.port != 0 {
			t.Fatalf("a removed follower sent %v", s)
		}
	}

	// Added under an Active leader: Active in that step, announced.
	v.commit(vfSrc(vfLead, vfFollow))
	v.follower("added again", vrrp.Active)
	if got := v.take(); len(got) < 3 {
		t.Fatalf("a follower added under an Active leader announced %v", kinds(got))
	}

	// The leader replaced by a new router (another version): a Backup first,
	// and the follower with it.
	v.commit(vfSrc("vrrp 10 { address 192.0.2.1; version 2; }", vfFollow))
	v.want("leader replaced", vrrpK4, vrrp.Backup)
	v.want("leader replaced", vfK4, vrrp.Backup)
	// The leader has IPv4 only now: the IPv6 follower follows that.
	v.want("leader replaced", vfK6, vrrp.Backup)
	if got := v.router(vfK6).lead; got != vrrpK4 {
		t.Fatalf("the IPv6 follower follows %v", got)
	}
	v.run(3700 * time.Millisecond)
	v.follower("leader alone again", vrrp.Active)
}

// The show output's material.
func TestVRRPFollowerStatus(t *testing.T) {
	v := newVRRPRig(t, vfSrc(vfLead, vfFollow))
	st := vrrpStatusOf(t, v, vfK4)
	if st.State != vrrp.Backup || st.Follows != "eth0 vrrp 10" || !st.LinkUp || !st.Accept || st.Owner ||
		!reflect.DeepEqual(st.Addrs, []netip.Addr{vfVIP}) ||
		!reflect.DeepEqual(st.Prefixes, []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24")}) {
		t.Fatalf("the IPv4 follower: %+v", st)
	}
	st6 := vrrpStatusOf(t, v, vfK6)
	if !reflect.DeepEqual(st6.Addrs, []netip.Addr{vrrp.LinkLocal(20), vfVIP6}) ||
		!reflect.DeepEqual(st6.Prefixes, []netip.Prefix{netip.MustParsePrefix("2001:db8:1::1/64")}) {
		t.Fatalf("the IPv6 follower: %+v", st6)
	}
	if lead := vrrpStatusOf(t, v, vrrpK4); lead.Follows != "" || !reflect.DeepEqual(lead.Prefixes, hostPfx(vrrpVIP)) {
		t.Fatalf("the leader: %+v", lead)
	}
	v.run(3700 * time.Millisecond)
	v.run(2 * time.Second)
	if st := vrrpStatusOf(t, v, vfK4); st.State != vrrp.Active || st.Age < 2*time.Second || st.Age > 2200*time.Millisecond {
		t.Fatalf("two seconds after taking over: %+v", st)
	}
}

// A follower given another router to follow announces at that one's interval
// from then on: the time of its next announcement was set by the interval of
// the one it followed before, and is not waited out.
func TestVRRPFollowerRetargetedAnnouncesAtTheNewInterval(t *testing.T) {
	const lead = "vrrp 10 { address 192.0.2.1; advertise-interval 10; } vrrp 11 { address 192.0.2.5; }"
	follow := func(vrid string) string {
		return "vrrp 20 { address 198.51.100.1/24; follow eth0 vrrp " + vrid + "; }"
	}
	v := newVRRPRig(t, vfSrc(lead, follow("10")))
	v.run(40 * time.Second)
	v.want("alone", vrrpK4, vrrp.Active)
	v.want("alone", vfK4, vrrp.Active)
	// Right after an announcement: the next is ten seconds off.
	for v.take(); ; {
		v.step()
		if slices.ContainsFunc(v.take(), func(s vrrpSent) bool { return s.port == 1 && s.kind == "arp" }) {
			break
		}
	}
	v.commit(vfSrc(lead, follow("11")))
	v.want("retargeted", vfK4, vrrp.Active)
	v.take()
	v.run(3 * time.Second)
	n := 0
	for _, s := range v.take() {
		if s.port == 1 && s.kind == "arp" && s.addr == vfVIP {
			n++
		}
	}
	if n < 3 {
		t.Fatalf("in three seconds after following a router with a one-second interval it announced %d times, want 3", n)
	}
}
