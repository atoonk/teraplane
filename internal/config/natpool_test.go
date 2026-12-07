package config

import (
	"net/netip"
	"testing"
)

func TestNATPoolExpand(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want []string
	}{{
		name: "a prefix yields every address, including the ends",
		src:  "nat { pool p { prefix 203.0.113.0/29; } }",
		want: []string{"203.0.113.0", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.6", "203.0.113.7"},
	}, {
		name: "a /32 is the address itself",
		src:  "nat { pool p { prefix 203.0.113.7/32; } }",
		want: []string{"203.0.113.7"},
	}, {
		name: "a /31 is both of its addresses",
		src:  "nat { pool p { prefix 203.0.113.8/31; } }",
		want: []string{"203.0.113.8", "203.0.113.9"},
	}, {
		name: "range is inclusive",
		src:  "nat { pool p { range 203.0.113.10-203.0.113.13; } }",
		want: []string{"203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"},
	}, {
		name: "sources accumulate and de-duplicate",
		src:  "nat { pool p { prefix 203.0.113.0/30; address 203.0.113.1; address 203.0.113.9; } }",
		want: []string{"203.0.113.0", "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.9"},
	}, {
		name: "exclusions are subtracted",
		src:  "nat { pool p { prefix 203.0.113.0/29; exclude 203.0.113.4/30; } }",
		want: []string{"203.0.113.0", "203.0.113.1", "203.0.113.2", "203.0.113.3"},
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse("t.conf", tc.src)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got, err := cfg.NAT.Pools["p"].Expand()
			if err != nil {
				t.Fatalf("expand: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
			for i, w := range tc.want {
				if got[i] != netip.MustParseAddr(w) {
					t.Fatalf("address %d: got %s, want %s (full: %v)", i, got[i], w, got)
				}
			}
		})
	}
}

// A pool whose exclusions remove everything is a configuration mistake that
// would otherwise surface as "no subscriber can get out".
func TestNATPoolEmptyAfterExclusions(t *testing.T) {
	cfg, _ := Parse("t.conf", "nat { pool p { prefix 203.0.113.0/30; exclude 203.0.113.0/24; } }")
	if _, err := cfg.NAT.Pools["p"].Expand(); err == nil {
		t.Fatal("a pool with nothing left in it should not expand")
	}
}

// Capacity is the sizing number: addresses x usable ports.
func TestNATPoolCapacity(t *testing.T) {
	cfg, _ := Parse("t.conf", "nat { pool p { prefix 203.0.113.0/29; port-range 1024-2023; } }")
	addrs, ports, err := cfg.NAT.Pools["p"].Capacity()
	if err != nil {
		t.Fatal(err)
	}
	// All eight: a pool prefix is routed to the box, so there is no broadcast
	// domain on it and the all-zeros and all-ones hosts are ordinary addresses.
	if addrs != 8 || ports != 8000 {
		t.Fatalf("got %d addresses / %d ports, want 8 / 8000", addrs, ports)
	}
}

// TestPoolPrefixKeepsNetworkAndBroadcast pins the reason a /24 pool is 256
// addresses and not 254.
//
// Skipping the all-zeros and all-ones hosts is a LAN habit that does not apply
// to a NAT pool. The prefix is ROUTED to this box by the upstream — the
// dataplane does not answer ARP for addresses no interface owns, which is how a
// public allocation reaches a CGN in the first place — so there is no broadcast
// domain on it and nothing for a directed broadcast to reach. Reserving them
// threw away 2 of every 256 addresses, which at port-block-size 128 is 1,008
// subscribers per /24.
//
// An operator who wants them gone (a pool on a connected prefix, or the legacy
// middleboxes that still drop x.x.x.0 and x.x.x.255) says so with `exclude`,
// which is the second half of this test.
func TestPoolPrefixKeepsNetworkAndBroadcast(t *testing.T) {
	cfg, err := Parse("t.conf", "nat { pool p { prefix 198.51.100.0/24; } }")
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.NAT.Pools["p"].Expand()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 256 {
		t.Fatalf("a /24 pool expands to %d addresses, want 256", len(got))
	}
	if got[0] != netip.MustParseAddr("198.51.100.0") {
		t.Errorf("the all-zeros host is missing: first address is %s", got[0])
	}
	if got[255] != netip.MustParseAddr("198.51.100.255") {
		t.Errorf("the all-ones host is missing: last address is %s", got[255])
	}

	// And the operator can still opt out.
	cfg2, err := Parse("t.conf", "nat { pool p { prefix 198.51.100.0/24; "+
		"exclude 198.51.100.0/32; exclude 198.51.100.255/32; } }")
	if err != nil {
		t.Fatal(err)
	}
	got2, err := cfg2.NAT.Pools["p"].Expand()
	if err != nil {
		t.Fatal(err)
	}
	if len(got2) != 254 {
		t.Fatalf("excluding both ends leaves %d addresses, want 254", len(got2))
	}
	if got2[0] != netip.MustParseAddr("198.51.100.1") {
		t.Errorf("exclude did not drop the all-zeros host: %s", got2[0])
	}
}
