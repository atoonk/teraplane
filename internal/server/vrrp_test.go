package server

import (
	"net/netip"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/vrrp"
)

// vrrpInfo renders the runner's virtual routers for GET /v1/state/vrrp.
func TestVRRPInfo(t *testing.T) {
	if got := vrrpInfo(runner.VRRPStatus{}); got.Routers == nil || len(got.Routers) != 0 || got.Discards != nil {
		t.Fatalf("nothing configured: %+v (routers must be [], not null)", got)
	}
	addr := netip.MustParseAddr
	st := runner.VRRPStatus{
		Routers: []runner.VRRPRouterStatus{
			{ // Active, on a VLAN, mirroring a peer's checksum form
				If: config.LogicalIf{Device: "eth0", VLAN: 100}, VRID: 10,
				Addrs: []netip.Addr{addr("192.0.2.1"), addr("192.0.2.5")}, Source: addr("192.0.2.2"),
				Accept: true, LinkUp: true, Age: 90 * time.Second, Configured: 200,
				Tracks: []runner.VRRPTrackStatus{{Interface: "eth3", Decrement: 50}, {Interface: "bond0", Up: true}},
				Status: vrrp.Status{
					State: vrrp.Active, Version: 3, Priority: 150, Interval: 250 * time.Millisecond, Preempt: true,
					ActiveAddr: addr("192.0.2.2"), ActivePriority: 150, ActiveInterval: 250 * time.Millisecond,
					DownInterval: 853 * time.Millisecond, Pseudo: true,
					Counters: vrrp.Counters{AdvertsRx: 1, AdvertsTx: 2, BecameActive: 3, PriorityZeroRx: 4, PriorityZeroTx: 5,
						VersionMismatch: 6, IntervalMismatch: 7, AddressMismatch: 8, OwnerDiscards: 9, OwnSource: 10},
				},
			},
			{ // Backup behind a router with another interval, IPv6
				If: config.LogicalIf{Device: "eth0"}, VRID: 10,
				Addrs: []netip.Addr{addr("fe80::200:5eff:fe00:20a"), addr("2001:db8::1")}, Source: addr("fe80::2"),
				LinkUp: true, Age: 1500 * time.Millisecond,
				Status: vrrp.Status{
					State: vrrp.Backup, V6: true, Version: 3, Priority: 100, Interval: time.Second,
					ActiveAddr: addr("fe80::3"), ActivePriority: 200, ActiveInterval: 2 * time.Second,
					DownInterval: 7218750 * time.Microsecond,
				},
			},
			{ // version 2, Backup that has heard nobody yet
				If: config.LogicalIf{Device: "bond0"}, VRID: 7, Addrs: []netip.Addr{addr("198.51.100.1")}, Source: addr("198.51.100.2"),
				LinkUp: true, Status: vrrp.Status{State: vrrp.Backup, Version: 2, Priority: 100, Interval: time.Second, Preempt: true},
				Configured: 100,
			},
			{ // out of its group for a tracked interface, its own link up
				If: config.LogicalIf{Device: "eth2"}, VRID: 9, Addrs: []netip.Addr{addr("198.51.100.129")}, Source: addr("198.51.100.130"),
				LinkUp: true, Configured: 120, HeldBy: "bond0",
				Tracks: []runner.VRRPTrackStatus{{Interface: "bond0"}},
				Status: vrrp.Status{State: vrrp.Init, Version: 3, Priority: 120, Interval: time.Second, Preempt: true},
			},
			{ // the owner, held in init by its link
				If: config.LogicalIf{Device: "eth1"}, VRID: 1, Addrs: []netip.Addr{addr("203.0.113.1")}, Source: addr("203.0.113.1"),
				Owner: true, Accept: true,
				Status: vrrp.Status{State: vrrp.Init, Version: 3, Priority: 255, Interval: time.Second, Preempt: true,
					ActiveAddr: addr("203.0.113.9"), ActivePriority: 9},
			},
		},
		Discards: map[config.LogicalIf]map[string]uint64{
			{Device: "eth1"}:            {"no such virtual router here": 4, "bad checksum": 1},
			{Device: "eth0", VLAN: 100}: {"ttl is not 255": 2},
		},
		RxDropped: 12,
	}
	got := vrrpInfo(st)
	want := api.VRRPState{
		Routers: []api.VRRPInfo{
			{
				Interface: "eth0.100", VRID: 10, Family: "ipv4", Version: 3, State: "active", StateSeconds: 90,
				Addresses: []string{"192.0.2.1", "192.0.2.5"}, VirtualMAC: "00:00:5e:00:01:0a", Source: "192.0.2.2",
				Priority: 150, ConfiguredPriority: 200, Preempt: true, Accept: true, LinkUp: true, AdvertiseInterval: 0.25,
				Tracks:             []api.VRRPTrackInfo{{Interface: "eth3", Decrement: 50}, {Interface: "bond0", LinkUp: true}},
				Active:             &api.VRRPActive{Address: "192.0.2.2", Local: true, Priority: 150, AdvertiseInterval: 0.25},
				ActiveDownInterval: 0.853, Checksum: "pseudo-header",
				Counters: api.VRRPCounters{AdvertsRx: 1, AdvertsTx: 2, BecameActive: 3, PriorityZeroRx: 4, PriorityZeroTx: 5,
					VersionMismatch: 6, IntervalMismatch: 7, AddressMismatch: 8, OwnerDiscards: 9, OwnSource: 10},
			},
			{
				Interface: "eth0", VRID: 10, Family: "ipv6", Version: 3, State: "backup", StateSeconds: 1.5,
				Addresses: []string{"fe80::200:5eff:fe00:20a", "2001:db8::1"}, VirtualMAC: "00:00:5e:00:02:0a", Source: "fe80::2",
				Priority: 100, LinkUp: true, AdvertiseInterval: 1,
				Active:             &api.VRRPActive{Address: "fe80::3", Priority: 200, AdvertiseInterval: 2},
				ActiveDownInterval: 7.21875,
			},
			{
				Interface: "bond0", VRID: 7, Family: "ipv4", Version: 2, State: "backup",
				Addresses: []string{"198.51.100.1"}, VirtualMAC: "00:00:5e:00:01:07", Source: "198.51.100.2",
				Priority: 100, ConfiguredPriority: 100, Preempt: true, LinkUp: true, AdvertiseInterval: 1,
			},
			{
				Interface: "eth2", VRID: 9, Family: "ipv4", Version: 3, State: "init",
				Addresses: []string{"198.51.100.129"}, VirtualMAC: "00:00:5e:00:01:09", Source: "198.51.100.130",
				Priority: 120, ConfiguredPriority: 120, Preempt: true, LinkUp: true, AdvertiseInterval: 1, Checksum: "rfc",
				Tracks: []api.VRRPTrackInfo{{Interface: "bond0"}}, HeldBy: "bond0",
			},
			{
				Interface: "eth1", VRID: 1, Family: "ipv4", Version: 3, State: "init",
				Addresses: []string{"203.0.113.1"}, VirtualMAC: "00:00:5e:00:01:01", Source: "203.0.113.1",
				Priority: 255, Owner: true, Preempt: true, Accept: true, AdvertiseInterval: 1, Checksum: "rfc",
			},
		},
		Discards: []api.VRRPDiscard{
			{Interface: "eth0.100", Reason: "ttl is not 255", Packets: 2},
			{Interface: "eth1", Reason: "bad checksum", Packets: 1},
			{Interface: "eth1", Reason: "no such virtual router here", Packets: 4},
		},
		RxDropped: 12,
	}
	if len(got.Routers) != len(want.Routers) {
		t.Fatalf("%d routers, want %d", len(got.Routers), len(want.Routers))
	}
	for i := range want.Routers {
		if !reflect.DeepEqual(got.Routers[i], want.Routers[i]) {
			t.Errorf("router %d:\n got  %+v (active %+v)\n want %+v (active %+v)", i, got.Routers[i], got.Routers[i].Active, want.Routers[i], want.Routers[i].Active)
		}
	}
	if !reflect.DeepEqual(got.Discards, want.Discards) || got.RxDropped != 12 {
		t.Errorf("discards %+v dropped %d, want %+v 12", got.Discards, got.RxDropped, want.Discards)
	}
}

// The API's counters are a hand copy of the protocol's: a counter added to
// one and not the other would be silently absent from `show vrrp`.
func TestVRRPCountersCopyIsComplete(t *testing.T) {
	names := func(v any) []string {
		var out []string
		for i, ty := 0, reflect.TypeOf(v); i < ty.NumField(); i++ {
			out = append(out, ty.Field(i).Name)
		}
		sort.Strings(out)
		return out
	}
	if a, b := names(vrrp.Counters{}), names(api.VRRPCounters{}); !reflect.DeepEqual(a, b) {
		t.Fatalf("vrrp.Counters has %v\napi.VRRPCounters has %v", a, b)
	}
	// And every one of them is carried: a status with each counter distinct.
	var c vrrp.Counters
	for i, v := 0, reflect.ValueOf(&c).Elem(); i < v.NumField(); i++ {
		v.Field(i).SetUint(uint64(i + 1))
	}
	got := vrrpInfo(runner.VRRPStatus{Routers: []runner.VRRPRouterStatus{{Status: vrrp.Status{Counters: c}}}}).Routers[0].Counters
	for i, v := 0, reflect.ValueOf(got); i < v.NumField(); i++ {
		name := v.Type().Field(i).Name
		if want := reflect.ValueOf(c).FieldByName(name).Uint(); v.Field(i).Uint() != want {
			t.Errorf("%s: the API has %d, the protocol %d", name, v.Field(i).Uint(), want)
		}
	}
}

// A virtual router that follows another: what it follows, the subnets its
// addresses bring, and no Active Router of its own.
func TestVRRPInfoFollower(t *testing.T) {
	addr, pfx := netip.MustParseAddr, netip.MustParsePrefix
	got := vrrpInfo(runner.VRRPStatus{Routers: []runner.VRRPRouterStatus{
		{
			If: config.LogicalIf{Device: "eth1"}, VRID: 20, Addrs: []netip.Addr{addr("198.51.100.1"), addr("198.51.100.129")},
			Accept: true, LinkUp: true, Age: 3 * time.Second, Follows: "eth0 vrrp 10",
			Prefixes: []netip.Prefix{pfx("198.51.100.1/25"), pfx("198.51.100.129/32")},
			Status:   vrrp.Status{State: vrrp.Active, Counters: vrrp.Counters{BecameActive: 2}},
		},
		{ // one that runs the protocol says nothing of subnets
			If: config.LogicalIf{Device: "eth0"}, VRID: 10, Addrs: []netip.Addr{addr("192.0.2.1")}, Source: addr("192.0.2.2"),
			LinkUp: true, Prefixes: []netip.Prefix{pfx("192.0.2.1/32")},
			Status: vrrp.Status{State: vrrp.Active, Version: 3, Priority: 100, Interval: time.Second},
		},
	}})
	f := got.Routers[0]
	if f.Follows != "eth0 vrrp 10" || len(f.Subnets) != 1 || f.Subnets[0] != "198.51.100.0/25" || f.Active != nil ||
		f.State != "active" || f.VirtualMAC != "00:00:5e:00:01:14" || f.Counters.BecameActive != 2 || !f.Accept {
		t.Fatalf("the follower: %+v", f)
	}
	if l := got.Routers[1]; l.Follows != "" || l.Subnets != nil || l.Active == nil || !l.Active.Local {
		t.Fatalf("the router it follows: %+v", l)
	}
}
