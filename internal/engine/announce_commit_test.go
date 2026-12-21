package engine

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// acAnnounced records every gratuitous ARP and unsolicited neighbor
// advertisement the rig sends, as "address@source MAC".
func acAnnounced(g *acRig) func() []string {
	var mu sync.Mutex
	var sent []string
	g.r.Exec(func(dp *dataplane.Dataplane) {
		dp.TxHook = func(_ dataplane.BufferID, _ *dataplane.PacketBuffer, b []byte) {
			off := 14
			if len(b) >= 18 && binary.BigEndian.Uint16(b[12:14]) == 0x8100 {
				off += 4
			}
			var a string
			switch et := binary.BigEndian.Uint16(b[off-2 : off]); {
			case et == 0x0806 && len(b) >= off+28 && [4]byte(b[off+14:off+18]) == [4]byte(b[off+24:off+28]):
				a = netip.AddrFrom4([4]byte(b[off+14 : off+18])).String()
			case et == 0x86dd && len(b) >= off+64 && b[off+6] == 58 && b[off+40] == 136:
				a = netip.AddrFrom16([16]byte(b[off+48 : off+64])).String()
			}
			if a != "" {
				mu.Lock()
				sent = append(sent, fmt.Sprintf("%s@%x", a, b[6:12]))
				mu.Unlock()
			}
		}
	})
	return func() []string {
		time.Sleep(100 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		out := slices.Clone(sent)
		sent = nil
		return out
	}
}

const acMACa = "020d57000001"

// A unit created with addresses announces them, as an address added to it
// later is: the commit carries a new unit's addresses with the unit.
func TestCommitAnnouncesANewVLANsAddresses(t *testing.T) {
	g := acBoot(t, acText("", ""))
	sent := acAnnounced(g)
	if err := g.commit(acText("vlan 123 { address 192.0.2.1/24; address 2001:db8::1/64; }", "")); err != nil {
		t.Fatal(err)
	}
	if got, want := sent(), []string{"192.0.2.1@" + acMACa, "2001:db8::1@" + acMACa}; !slices.Equal(got, want) {
		t.Errorf("the new unit announced %v, want %v", got, want)
	}
	if err := g.commit(acText("vlan 123 { address 192.0.2.1/24; address 2001:db8::1/64; address 192.0.2.3/24; }", "")); err != nil {
		t.Fatal(err)
	}
	if got, want := sent(), []string{"192.0.2.3@" + acMACa}; !slices.Equal(got, want) {
		t.Errorf("the added address announced %v, want %v", got, want)
	}
}

// A virtual router that goes while the interface keeps its address: the
// hosts have the address at the virtual MAC, and the interface answers from
// its own from here on.
func TestCommitAnnouncesAnAddressAVirtualRouterLeaves(t *testing.T) {
	// An IPv6 address owner has its link-local address in the group and on
	// the interface: without it the configuration is refused, and (this rig
	// does not validate) the IPv6 virtual router never starts.
	const plain = "address 192.0.2.1/24; address 2001:db8::1/64; address fe80::1/64;"
	owner := acText(plain+" vrrp 10 { address 192.0.2.1; address fe80::1; address 2001:db8::1; }", "")
	if c, err := config.Parse("t", owner); err != nil {
		t.Fatal(err)
	} else if err := config.Validate(c); err != nil {
		t.Fatalf("the owner's configuration is not a valid one: %v", err)
	}
	g := acBoot(t, owner)
	vrWait(t, "the owner Active in both families", func() bool {
		n := 0
		for _, st := range g.r.VRRPStatus().Routers {
			if strings.Contains(fmt.Sprint(st), "active") {
				n++
			}
		}
		return n == 2
	})
	sent := acAnnounced(g)
	if err := g.commit(acText(plain, "")); err != nil {
		t.Fatal(err)
	}
	got := sent()
	slices.Sort(got)
	if want := []string{"192.0.2.1@" + acMACa, "2001:db8::1@" + acMACa, "fe80::1@" + acMACa}; !slices.Equal(got, want) {
		t.Errorf("announced %v, want %v", got, want)
	}
}

// A port the commit opens, new or with other attributes, has no address or
// VLAN change in the plan: everything on it is announced.
func TestAnnouncementsOfAPortTheCommitOpens(t *testing.T) {
	parse := func(b string) *config.Config {
		c, err := config.Parse("t", "interfaces {\n    a { driver afpacket; address 192.0.2.2/24; }\n"+b+"\n}")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const b1 = "b { driver afpacket; address 10.9.0.1/24; }"
	const b2 = "b { driver afpacket; address 10.9.0.1/24; address 2001:db8:9::1/64; vlan 7 { address 10.7.0.1/24; } }"
	for _, c := range []struct{ name, from, to, want string }{
		{"a new port", "", b2, "b 10.9.0.1/24 2001:db8:9::1/64; b.7 10.7.0.1/24"},
		{"a port with other attributes, and an address more", b1, strings.Replace(b2, "driver afpacket;", "driver afpacket; linux-cp on;", 1), "b 10.9.0.1/24 2001:db8:9::1/64; b.7 10.7.0.1/24"},
		{"a port removed", b2, "", ""},
	} {
		old, cfg := parse(c.from), parse(c.to)
		changes := config.Diff(old, cfg)
		if !slices.ContainsFunc(changes, func(ch config.Change) bool { return ch.Kind == config.KindPort }) {
			t.Fatalf("%s: the plan has no port change: %+v", c.name, changes)
		}
		var got []string
		for _, a := range announcements(changes, cfg, old) {
			s := a.lif.Device
			if a.lif.VLAN != 0 {
				s += fmt.Sprintf(".%d", a.lif.VLAN)
			}
			for _, p := range a.addrs {
				s += " " + p.String()
			}
			got = append(got, s)
		}
		if g := strings.Join(got, "; "); g != c.want {
			t.Errorf("%s: announces %q, want %q", c.name, g, c.want)
		}
	}
}

// The links an interface announces on: its port's, a bond's bundle, and for
// an IRB unit those of every member of its bridge domain.
func TestLinksOf(t *testing.T) {
	c, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 192.0.2.2/24; vlan 7 { address 10.7.0.1/24; } }
    m1 { driver afpacket; bridge-domain bd; }
    m2 { driver afxdp; vlan 12 { bridge-domain bd; } vlan 9 { bridge-domain bd; } vlan 3 { address 10.3.0.1/24; } }
    p1 { driver afpacket; }
    bond0 { bond { member p1; } bridge-domain bd; }
    other { driver afpacket; bridge-domain bd2; vlan 4 { bridge-domain bd2; } }
    mem { driver memif; address 10.8.0.1/24; }
    irb { unit 0 { address 198.51.100.1/24; } unit 2 { address 198.51.101.1/24; } }
}
bridge-domains { bd { l3-interface irb.0; } bd2 { l3-interface irb.2; } }`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		lif  config.LogicalIf
		want string
	}{
		{config.LogicalIf{Device: "a"}, "a"},
		{config.LogicalIf{Device: "a", VLAN: 7}, "a"},
		{config.LogicalIf{Device: "bond0"}, "bond0 of p1"},
		{config.LogicalIf{Device: "mem"}, "mem (the runner's)"},
		{config.LogicalIf{Device: config.IRBDevice}, "bond0 (untagged) of p1; m1 (untagged); m2 (vlan 9, vlan 12)"},
		{config.LogicalIf{Device: config.IRBDevice, VLAN: 2}, "other (untagged, vlan 4)"},
	} {
		var got []string
		for _, l := range linksOf(c, tc.lif) {
			s := l.String()
			if l.blind {
				s += " unread"
			}
			if l.read {
				s += " (the runner's)"
			}
			got = append(got, s)
		}
		if got := strings.Join(got, "; "); got != tc.want {
			t.Errorf("%v: links %q, want %q", tc.lif, got, tc.want)
		}
	}
}

// What a commit announces, from its plan alone: this is also what a commit
// that restarts the ports announces, which no test rig here can run.
func TestAnnouncements(t *testing.T) {
	parse := func(a, b string) *config.Config {
		c, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; } `+a+` }
    b { driver afpacket; `+b+` }
}`)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const follow = "vrrp 20 { address 198.51.100.1/24; address 2001:db8:1::1/64; follow a vrrp 10; }"
	const own = "address 198.51.100.1/24; address 2001:db8:1::1/64;"
	for _, c := range []struct{ name, fromA, fromB, toA, toB, want string }{
		{"a follower becomes the interface's own addresses", "", follow, "", own, "b 198.51.100.1/24; b 2001:db8:1::1/64"},
		{"the addresses become a follower", "", own, "", follow, ""},
		{"an owner is deleted", "", "address 10.9.0.1/24; vrrp 5 { address 10.9.0.1; }", "", "address 10.9.0.1/24;", "b 10.9.0.1/24"},
		{"an owner stays", "", "address 10.9.0.1/24; vrrp 5 { address 10.9.0.1; }", "", "address 10.9.0.1/24; address 10.9.1.1/24; vrrp 5 { address 10.9.0.1; }", "b 10.9.1.1/24"},
		{"a new unit", "", "", "vlan 7 { address 10.7.0.1/24; }", "", "a.7 10.7.0.1/24"},
		{"an address removed", "", own, "", "address 198.51.100.1/24;", ""},
		{"a prefix length changed", "", "address 10.9.0.1/24;", "", "address 10.9.0.1/25;", "b 10.9.0.1/25"},
	} {
		old, cfg := parse(c.fromA, c.fromB), parse(c.toA, c.toB)
		var got []string
		for _, a := range announcements(config.Diff(old, cfg), cfg, old) {
			s := a.lif.Device
			if a.lif.VLAN != 0 {
				s += fmt.Sprintf(".%d", a.lif.VLAN)
			}
			for _, p := range a.addrs {
				s += " " + p.String()
			}
			got = append(got, s)
		}
		if g := strings.Join(got, "; "); g != c.want {
			t.Errorf("%s: announces %q, want %q", c.name, g, c.want)
		}
	}
}

// A link an IRB unit did not have before the commit has the unit's
// addresses announced: the hosts behind it were told nothing so far.
func TestAnnouncementsOfALinkAnIRBUnitGets(t *testing.T) {
	parse := func(members string) *config.Config {
		c, err := config.Parse("t", `interfaces {
`+members+`
    p1 { driver afpacket; }
    p2 { driver afpacket; }
    irb { unit 0 { address 198.51.100.1/24; address 2001:db8:1::1/64; } unit 2 { address 198.51.101.1/24; } }
}
bridge-domains { bd { l3-interface irb.0; } bd2 { l3-interface irb.2; } }`)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const (
		m1     = "m1 { driver afpacket; bridge-domain bd; }\n"
		tagged = "m2 { driver afpacket; vlan 100 { bridge-domain bd; } }\n"
		plain  = "m2 { driver afpacket; bridge-domain bd; }\n"
		out    = "m2 { driver afpacket; }\n"
		bondA  = "bond0 { bond { member p1; } bridge-domain bd; }\n"
		bondB  = "bond0 { bond { member p2; } bridge-domain bd; }\n"
		unit0  = "irb 198.51.100.1/24 2001:db8:1::1/64"
	)
	for _, c := range []struct{ name, from, to, want string }{
		{"a member joins", m1 + out, m1 + plain, unit0},
		{"a member is in it another way", m1 + tagged, m1 + plain, unit0},
		{"another member leaves and one is in it another way", m1 + tagged, plain, unit0},
		{"a bond gets other members", m1 + bondA, m1 + bondB, unit0},
		{"a member leaves", m1 + plain, m1 + out, ""},
		{"nothing about the members", m1 + plain, m1 + plain, ""},
	} {
		old, cfg := parse(c.from), parse(c.to)
		var got []string
		for _, a := range announcements(config.Diff(old, cfg), cfg, old) {
			s := a.lif.Device
			if a.lif.VLAN != 0 {
				s += fmt.Sprintf(".%d", a.lif.VLAN)
			}
			for _, p := range a.addrs {
				s += " " + p.String()
			}
			got = append(got, s)
		}
		if g := strings.Join(got, "; "); g != c.want {
			t.Errorf("%s: announces %q, want %q", c.name, g, c.want)
		}
	}
}
