package config

import (
	"net/netip"
	"strings"
	"testing"
)

// followConf is a leader on eth0 and whatever eth1 is given.
func followConf(eth1 string) string {
	return `system { hostname t; }
interfaces {
    eth0 { driver afpacket; address 10.255.100.1/29; address 2001:db8:ff::1/64;
        vrrp 10 { address 10.255.100.3; address 2001:db8:ff::3; priority 200; }
        vlan 100 { address 10.100.0.2/24; vrrp 11 { address 10.100.0.1; } }
    }
    eth1 { driver afpacket; ` + eth1 + ` }
    eth2 { driver afpacket; address 172.16.0.1/24; }
}
routing { table main { } table red { } }`
}

// TestVRRPFollowParse: the grammar, what it means, and that it prints back.
func TestVRRPFollowParse(t *testing.T) {
	c := mustParse(t, followConf(`vrrp 20 { address 192.168.0.1/24; address 2001:db8:1::1/64; address fe80::20; follow eth0 vrrp 10; accept off; }`))
	if err := Validate(c); err != nil {
		t.Fatalf("refused: %v", err)
	}
	g := c.Interfaces["eth1"].VRRP[20]
	if g.Follow == nil || *g.Follow != (VRRPFollow{Interface: "eth0", VRID: 10}) {
		t.Fatalf("follow: %+v", g.Follow)
	}
	if p, ok := g.Prefix(netip.MustParseAddr("192.168.0.1")); !ok || p != netip.MustParsePrefix("192.168.0.1/24") {
		t.Errorf("v4 prefix: %v %v", p, ok)
	}
	if p, ok := g.Prefix(netip.MustParseAddr("2001:db8:1::1")); !ok || p.Bits() != 64 {
		t.Errorf("v6 prefix: %v %v", p, ok)
	}
	if _, ok := g.Prefix(netip.MustParseAddr("fe80::20")); ok {
		t.Errorf("the link-local address has a prefix length")
	}
	out := Print(c)
	for _, want := range []string{"address 192.168.0.1/24;", "address 2001:db8:1::1/64;", "address fe80::20;", "follow eth0 vrrp 10;"} {
		if !strings.Contains(out, want) {
			t.Errorf("printed without %q:\n%s", want, out)
		}
	}
	again := mustParse(t, out)
	if dump(again.Interfaces["eth1"].VRRP) != dump(c.Interfaces["eth1"].VRRP) {
		t.Errorf("round trip:\n%s\n%s", dump(again.Interfaces["eth1"].VRRP), dump(c.Interfaces["eth1"].VRRP))
	}
	if d := Diff(c, again); len(d) != 0 {
		t.Errorf("round trip differs: %+v", d)
	}
	// The leader, per family.
	if lif, vrid, v6, ok := g.Leader(c, false); !ok || lif != (LogicalIf{Device: "eth0"}) || vrid != 10 || v6 {
		t.Errorf("v4 leader: %v %d %v %v", lif, vrid, v6, ok)
	}
	if _, _, v6, ok := g.Leader(c, true); !ok || !v6 {
		t.Errorf("v6 leader: v6=%v ok=%v", v6, ok)
	}
	// A leader of one family leads both.
	c = mustParse(t, followConf(`vrrp 20 { address 192.168.0.1/24; address 2001:db8:1::1/64; follow eth0.100 vrrp 11; }`))
	if err := Validate(c); err != nil {
		t.Fatalf("refused: %v", err)
	}
	g = c.Interfaces["eth1"].VRRP[20]
	if lif, vrid, v6, ok := g.Leader(c, true); !ok || lif != (LogicalIf{Device: "eth0", VLAN: 100}) || vrid != 11 || v6 {
		t.Errorf("v6 follower of a v4-only leader: %v %d %v %v", lif, vrid, v6, ok)
	}
}

func TestVRRPFollowValidate(t *testing.T) {
	for _, tc := range []struct{ eth1, want string }{
		// accepted
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; }`, ""},
		{`vrrp 20 { address 2001:db8:1::1/64; follow eth0 vrrp 10; }`, ""},
		{`vrrp 20 { address 192.168.0.1/24; address 192.168.1.1/24; follow eth0 vrrp 10; }`, ""},
		{`vrrp 20 { address 192.168.0.1/24; follow eth0.100 vrrp 11; }`, ""},
		{`vrrp 20 { address fe80::20; follow eth0 vrrp 10; }`, ""},
		// an interface with an address of its own: the plain form still works
		{`address 192.168.0.2/24; vrrp 20 { address 192.168.0.1; follow eth0 vrrp 10; }`, ""},
		{`address 192.168.0.2/24; vrrp 20 { address 192.168.0.1; address 192.168.9.1/24; follow eth0 vrrp 10; }`, ""},
		{`vlan 7 { vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; } }`, ""},
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; } vrrp 21 { address 192.168.1.1/24; follow eth0 vrrp 10; }`, ""},
		{`table red; vrrp 20 { address 172.16.0.9/24; follow eth0 vrrp 10; }`, ""},
		{`vrrp 20 { address 192.168.0.1/31; follow eth0 vrrp 10; }`, ""},

		// the prefix length
		{`address 192.168.0.2/24; vrrp 20 { address 192.168.0.1/24; }`, "a prefix length is for a virtual router that follows another"},
		{`vrrp 20 { address 192.168.0.1; follow eth0 vrrp 10; }`, "give it a prefix length (192.168.0.1/<length>)"},
		{`address 192.168.0.2/24; vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; }`, "write it without the prefix length"},
		{`address 192.168.0.2/25; vrrp 20 { address 192.168.0.200/24; follow eth0 vrrp 10; }`, "its subnet overlaps 192.168.0.0/25"},
		{`vrrp 20 { address fe80::20/64; follow eth0 vrrp 10; }`, "a link-local address takes no prefix length"},
		{`vrrp 20 { address 192.168.0.0/24; follow eth0 vrrp 10; }`, "is the network or the broadcast address"},
		{`vrrp 20 { address 192.168.0.255/24; follow eth0 vrrp 10; }`, "is the network or the broadcast address"},
		{`vrrp 20 { address 192.168.0.1/0; follow eth0 vrrp 10; }`, "at least 1"},
		// one owner per subnet
		{`vrrp 20 { address 172.16.0.9/24; follow eth0 vrrp 10; }`, "the subnet 172.16.0.0/24 it brings overlaps 172.16.0.0/24 on eth2"},
		{`vrrp 20 { address 10.255.100.4/29; follow eth0 vrrp 10; }`, "overlaps 10.255.100.0/29 on eth0"},
		{`vrrp 20 { address 10.100.0.9/16; follow eth0 vrrp 10; }`, "overlaps 10.100.0.0/24 on eth0 vlan 100"},
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; } vlan 7 { vrrp 21 { address 192.168.0.129/25; follow eth0 vrrp 10; } }`, "which interface eth1 vrrp 20 brings"},

		// the leader
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 99; }`, "follow eth0 vrrp 99: there is no such virtual router"},
		{`vrrp 20 { address 192.168.0.1/24; follow eth9 vrrp 10; }`, "there is no such virtual router"},
		{`vrrp 20 { address 192.168.0.1/24; follow eth0.200 vrrp 10; }`, "there is no such virtual router"},
		{`vrrp 20 { address 192.168.0.1/24; follow eth1 vrrp 20; }`, "a virtual router cannot follow itself"},
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; } vrrp 21 { address 192.168.1.1/24; follow eth1 vrrp 20; }`,
			"that virtual router follows another itself (eth0 vrrp 10); follow that one"},

		// what is the leader's
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; priority 100; }`, "remove priority"},
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; advertise-interval 2; preempt off; version 2; }`, "remove advertise-interval, preempt, version"},
		// The default written out is refused as well: it is a statement about
		// an election this router does not run.
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; preempt on; }`, "remove preempt"},
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; track eth2; }`, "remove track"},
		{`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; checksum pseudo-header; }`, "remove checksum"},
		// the owner follows nobody
		{`address 192.168.0.1/24; vrrp 20 { address 192.168.0.1; follow eth0 vrrp 10; }`, "the owner follows nobody"},
	} {
		c, err := Parse("t", followConf(tc.eth1))
		if err != nil {
			t.Errorf("%s\n   does not parse: %v", tc.eth1, err)
			continue
		}
		err = Validate(c)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s\n   refused: %v", tc.eth1, err)
		case tc.want != "" && !strings.Contains(problems(err), tc.want):
			t.Errorf("%s\n   got %v\n  want an error with %q", tc.eth1, problems(err), tc.want)
		}
	}
}

// TestVRRPFollowLeaderGone: the router others follow cannot be taken away
// from under them.
func TestVRRPFollowLeaderGone(t *testing.T) {
	c := mustParse(t, followConf(`vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; }`))
	for _, cmd := range []string{"delete interfaces eth0 vrrp 10", "deactivate interfaces eth0"} {
		n := c.Clone()
		if err := ApplySet(n, cmd); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if err := Validate(n); err == nil || !strings.Contains(problems(err), "there is no such virtual router, or its interface is deactivated") {
			t.Errorf("%s: got %v", cmd, err)
		}
	}
}

// TestVRRPFollowSet: the set and delete paths.
func TestVRRPFollowSet(t *testing.T) {
	c := mustParse(t, followConf(``))
	for _, cmd := range []string{
		"set interfaces eth1 vrrp 20 address 192.168.0.1/24",
		"set interfaces eth1 vrrp 20 follow eth0 vrrp 10",
	} {
		if err := ApplySet(c, cmd); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if err := Validate(c); err != nil {
		t.Fatalf("refused: %v", err)
	}
	g := func() *VRRPGroup { return c.Interfaces["eth1"].VRRP[20] }
	a := netip.MustParseAddr("192.168.0.1")
	// The same address again with another length replaces the length.
	if err := ApplySet(c, "set interfaces eth1 vrrp 20 address 192.168.0.1/25"); err != nil {
		t.Fatal(err)
	}
	if p, _ := g().Prefix(a); p.Bits() != 25 || len(g().Addrs) != 1 {
		t.Errorf("after /25: %v %v", p, g().Addrs)
	}
	// A new leader replaces the old.
	if err := ApplySet(c, "set interfaces eth1 vrrp 20 follow eth0.100 vrrp 11"); err != nil {
		t.Fatal(err)
	}
	if *g().Follow != (VRRPFollow{Interface: "eth0.100", VRID: 11}) {
		t.Errorf("follow: %+v", g().Follow)
	}
	// Without the leader the prefix length has no meaning, and says so.
	if err := ApplySet(c, "delete interfaces eth1 vrrp 20 follow"); err != nil {
		t.Fatal(err)
	}
	if g().Follow != nil {
		t.Errorf("follow survived its delete")
	}
	if err := Validate(c); err == nil || !strings.Contains(problems(err), "a prefix length is for a virtual router that follows another") {
		t.Errorf("a prefix length without follow: %v", err)
	}
	// Deleting the address takes its length with it, written either way.
	if err := ApplySet(c, "delete interfaces eth1 vrrp 20 address 192.168.0.1"); err != nil {
		t.Fatal(err)
	}
	if len(g().Addrs) != 0 || g().Bits != nil {
		t.Errorf("after the delete: %+v", g())
	}
}

// TestVRRPFollowDiff: every part of it is a change the diff sees, and a
// clone shares nothing.
func TestVRRPFollowDiff(t *testing.T) {
	const base = `vrrp 20 { address 192.168.0.1/24; follow eth0 vrrp 10; }`
	b := mustParse(t, followConf(base))
	for _, other := range []string{
		`vrrp 20 { address 192.168.0.1/25; follow eth0 vrrp 10; }`,
		`vrrp 20 { address 192.168.0.1/24; follow eth0.100 vrrp 11; }`,
		`address 192.168.0.2/24; vrrp 20 { address 192.168.0.1; follow eth0 vrrp 10; }`,
		`address 192.168.0.2/24; vrrp 20 { address 192.168.0.1; }`,
	} {
		if d := Diff(b, mustParse(t, followConf(other))); len(d) == 0 {
			t.Errorf("no change seen from\n  %s\nto\n  %s", base, other)
		}
	}
	n := b.Clone()
	g := n.Interfaces["eth1"].VRRP[20]
	g.Follow.VRID = 99
	g.Bits[netip.MustParseAddr("192.168.0.1")] = 8
	o := b.Interfaces["eth1"].VRRP[20]
	if o.Follow.VRID != 10 || o.Bits[netip.MustParseAddr("192.168.0.1")] != 24 {
		t.Errorf("the clone shares its follow or its prefix lengths with the original")
	}
}

// Unit 0 of irb carries its own NAT role, like its other units.
func TestNATRoleOfIRBUnitZero(t *testing.T) {
	c, err := Parse("t", `interfaces {
    lan { driver afpacket; bridge-domain bd; }
    irb { unit 0 { address 192.0.2.1/24; nat outside; } unit 5 { address 198.51.100.1/24; nat inside; } }
}
bridge-domains { bd { l3-interface irb.0; } }
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	if got := natRoleOf(c, LogicalIf{Device: IRBDevice}); got != "outside" {
		t.Errorf("irb.0: %q, want outside", got)
	}
	if got := natRoleOf(c, LogicalIf{Device: IRBDevice, VLAN: 5}); got != "inside" {
		t.Errorf("irb.5: %q, want inside", got)
	}
}
