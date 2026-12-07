package config

import (
	"fmt"
	"strings"
	"testing"
)

// The jumbo rules: MaxMTU is 9216 on a physical interface, the virtual
// interfaces share that range, a tunnel stays at its own ceiling, a
// subinterface fits its parent, and a memif with subinterfaces leaves room
// for the tag. Each case names the phrase the refusal must carry, because a
// refusal that does not say why sends the operator to the wrong knob.
func TestJumboMTURules(t *testing.T) {
	phys := func(mtu int) string {
		return fmt.Sprintf(`interfaces { a { driver afpacket; address 10.0.0.1/24; mtu %d; } }
routing { table main { } }`, mtu)
	}
	cases := []struct {
		name, text, want string // want "" means accepted
	}{
		{"physical at MaxMTU", phys(MaxMTU), ""},
		{"physical at 9000", phys(9000), ""},
		{"physical one over", phys(MaxMTU + 1), "out of range (68-9216)"},
		{"subinterface within its parent",
			`interfaces { a { driver afpacket; address 10.0.0.1/24; mtu 9216; vlan 5 { mtu 9000; address 10.5.0.1/24; } } }
routing { table main { } }`, ""},
		{"subinterface above its parent",
			`interfaces { a { driver afpacket; address 10.0.0.1/24; mtu 1500; vlan 5 { mtu 9000; address 10.5.0.1/24; } } }
routing { table main { } }`, "vlan 5: mtu 9000 exceeds the parent's mtu 1500"},
		{"subinterface above a parent left at the default",
			`interfaces { a { driver afpacket; address 10.0.0.1/24; vlan 5 { mtu 9000; address 10.5.0.1/24; } } }
routing { table main { } }`, "vlan 5: mtu 9000 exceeds the parent's mtu 1500"},
		{"subinterface one byte above a parent left at the default",
			`interfaces { a { driver afpacket; address 10.0.0.1/24; vlan 5 { mtu 1501; address 10.5.0.1/24; } } }
routing { table main { } }`, "vlan 5: mtu 1501 exceeds the parent's mtu 1500"},
		{"subinterface at the default of a parent left at the default",
			`interfaces { a { driver afpacket; address 10.0.0.1/24; vlan 5 { mtu 1500; address 10.5.0.1/24; } } }
routing { table main { } }`, ""},
		{"subinterface below a parent left at the default",
			`interfaces { a { driver afpacket; address 10.0.0.1/24; vlan 5 { mtu 1400; address 10.5.0.1/24; } } }
routing { table main { } }`, ""},
		{"subinterface above a bond left at the default",
			`interfaces { m1 { driver afpacket; } m2 { driver afpacket; }
  bond0 { bond { member m1; member m2; } address 10.0.0.1/24; vlan 5 { mtu 9000; address 10.5.0.1/24; } } }
routing { table main { } }`, "vlan 5: mtu 9000 exceeds the parent's mtu 1500"},
		{"irb unit above an irb with no mtu: the irb carries no frames",
			`interfaces { a { driver afpacket; bridge-domain bd; mtu 9216; }
  irb { unit 10 { address 10.100.0.1/24; mtu 9000; } } }
bridge-domains { bd { l3-interface irb.10; } }
routing { table main { } }`, ""},
		{"irb unit above an irb mtu that is written",
			`interfaces { a { driver afpacket; bridge-domain bd; mtu 9216; }
  irb { mtu 1500; unit 10 { address 10.100.0.1/24; mtu 9000; } } }
bridge-domains { bd { l3-interface irb.10; } }
routing { table main { } }`, "vlan 10: mtu 9000 exceeds the parent's mtu 1500"},
		{"loopback in range",
			`interfaces { loop0 { loopback { peer loop1; } address 10.0.0.1/24; mtu 9000; }
             loop1 { loopback { peer loop0; } address 10.0.1.1/24; mtu 9000; } }
routing { table main { } }`, ""},
		{"loopback out of range",
			`interfaces { loop0 { loopback { peer loop1; } address 10.0.0.1/24; mtu 65000; }
             loop1 { loopback { peer loop0; } address 10.0.1.1/24; } }
routing { table main { } }`, "interface loop0: mtu 65000 out of range"},
		{"bond in range",
			`interfaces { eth0 { driver afpacket; } eth1 { driver afpacket; }
             bond0 { bond { member eth0; member eth1; } address 10.0.9.1/24; mtu 9000; } }
routing { table main { } }`, ""},
		{"bond out of range",
			`interfaces { eth0 { driver afpacket; } eth1 { driver afpacket; }
             bond0 { bond { member eth0; member eth1; } address 10.0.9.1/24; mtu 9217; } }
routing { table main { } }`, "interface bond0: mtu 9217 out of range"},
		{"gre tunnel in range",
			`interfaces { eth1 { driver afpacket; address 10.0.0.1/24; mtu 9216; }
             gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; } mtu 9000; } }
routing { table main { route 10.0.0.9/32 { next-hop 10.0.0.2; } } }`, ""},
		{"gre tunnel out of range",
			`interfaces { eth1 { driver afpacket; address 10.0.0.1/24; }
             gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; } mtu 9217; } }
routing { table main { route 10.0.0.9/32 { next-hop 10.0.0.2; } } }`, "interface gre0: mtu 9217 out of range"},
		{"tailscale above the tunnel ceiling",
			`interfaces { ts0 { driver tailscale; tailscale { hostname edge-1; auth-key-file /etc/teraplane/ts0.authkey; state-dir /var/lib/teraplane/ts0; } mtu 1900; } }
routing { table main { } }`, "too large for a tailscale interface (max 1888)"},
		{"memif with a subinterface needs 18 bytes",
			`interfaces { m0 { driver memif; address 10.0.0.1/24; mtu 2034; mac 02:00:00:00:00:01; memif { socket /tmp/m.sock; id 0; }
             vlan 5 { address 10.5.0.1/24; } } }
routing { table main { } }`, "memif buffer"},
		{"memif without a subinterface needs 14",
			`interfaces { m0 { driver memif; address 10.0.0.1/24; mtu 2034; mac 02:00:00:00:00:01; memif { socket /tmp/m.sock; id 0; } } }
routing { table main { } }`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.text)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(c.Effective())
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.want != "" && err == nil:
				t.Errorf("accepted; want a refusal saying %q", tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Errorf("refused for the wrong reason: %v\nwant %q", err, tc.want)
			}
		})
	}
}

// TestPoolBufSizeTiers pins the three strides and their MTU edges: the
// default configs must stay on 2048-byte buffers, and MaxMTU must fit the
// largest tier exactly.
func TestPoolBufSizeTiers(t *testing.T) {
	cases := []struct{ mtu, want int }{
		{1500, PoolBufSizeDefault},
		{1966, PoolBufSizeDefault},
		{1967, PoolBufSizeMid},
		{4014, PoolBufSizeMid},
		{4015, PoolBufSizeJumbo},
		{9000, PoolBufSizeJumbo},
		{MaxMTU, PoolBufSizeJumbo},
	}
	for _, tc := range cases {
		if got := PoolBufSizeFor(tc.mtu); got != tc.want {
			t.Errorf("PoolBufSizeFor(%d) = %d, want %d", tc.mtu, got, tc.want)
		}
	}
	if got := PoolMTUCeiling(PoolBufSizeJumbo); got < MaxMTU {
		t.Errorf("the jumbo tier carries mtu %d, MaxMTU is %d", got, MaxMTU)
	}
	if got := PoolMTUCeiling(PoolBufSizeDefault); got != 1966 {
		t.Errorf("the default tier carries mtu %d, want 1966", got)
	}
	// The largest MTU anywhere decides, subinterfaces included; an unset
	// MTU is 1500.
	c, err := Parse("t", `interfaces { a { driver afpacket; address 10.0.0.1/24; }
    b { driver afpacket; address 10.0.1.1/24; mtu 1600; vlan 7 { mtu 1600; address 10.7.0.1/24; } } }
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	if got := MaxConfiguredMTU(c.Effective()); got != 1600 {
		t.Errorf("MaxConfiguredMTU = %d, want 1600", got)
	}
	if got := PoolBufSize(c.Effective()); got != PoolBufSizeDefault {
		t.Errorf("PoolBufSize = %d, want the default", got)
	}
}
