package config

import (
	"net/netip"
	"strings"
	"testing"
)

// TestTailscaleParse: the driver-tailscale interface block and its sub-block.
func TestTailscaleParse(t *testing.T) {
	src := `system { hostname edge; }
interfaces {
    ts0 {
        driver tailscale;
        tailscale {
            hostname edge-1;
            auth-key-file /etc/teraplane/ts0.authkey;
            state-dir /var/lib/teraplane/ts0;
            login-server https://headscale.example.com;
            advertise-routes [ 10.0.0.0/24 192.168.1.0/24 ];
            accept-routes;
        }
        table main;
        nat inside;
        ingress-acl [ scrub ];
    }
}
acl { filter scrub { term ok { action permit; } } }
routing { table main { } }`
	c, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ifc := c.Interfaces["ts0"]
	if ifc == nil {
		t.Fatal("interface ts0 missing")
	}
	if ifc.Driver != "tailscale" {
		t.Errorf("driver = %q, want tailscale", ifc.Driver)
	}
	ts := ifc.Tailscale
	if ts == nil {
		t.Fatal("tailscale sub-block missing")
	}
	if ts.Hostname != "edge-1" {
		t.Errorf("hostname = %q", ts.Hostname)
	}
	if ts.AuthKeyFile != "/etc/teraplane/ts0.authkey" {
		t.Errorf("auth-key-file = %q", ts.AuthKeyFile)
	}
	if ts.StateDir != "/var/lib/teraplane/ts0" {
		t.Errorf("state-dir = %q", ts.StateDir)
	}
	if ts.LoginServer != "https://headscale.example.com" {
		t.Errorf("login-server = %q", ts.LoginServer)
	}
	if !ts.AcceptRoutes || ts.AdvertiseExitNode || ts.Ephemeral {
		t.Errorf("flags: accept=%v exit=%v ephemeral=%v; want true,false,false",
			ts.AcceptRoutes, ts.AdvertiseExitNode, ts.Ephemeral)
	}
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("192.168.1.0/24"),
	}
	if len(ts.AdvertiseRoutes) != len(want) {
		t.Fatalf("advertise-routes = %v, want %v", ts.AdvertiseRoutes, want)
	}
	for i := range want {
		if ts.AdvertiseRoutes[i] != want[i] {
			t.Errorf("advertise-routes[%d] = %v, want %v", i, ts.AdvertiseRoutes[i], want[i])
		}
	}
	// the generic per-interface attachments must work on a tailscale device too
	if ifc.NAT != "inside" || ifc.Table != "main" || len(ifc.IngressACL) != 1 {
		t.Errorf("attachments: nat=%q table=%q acl=%v", ifc.NAT, ifc.Table, ifc.IngressACL)
	}
}

// TestTailscaleExitNodeAndEphemeral covers the two remaining flags.
func TestTailscaleExitNodeAndEphemeral(t *testing.T) {
	src := `system { hostname e; }
interfaces { ts0 { driver tailscale; tailscale { ephemeral; auth-key-file /run/k; advertise-exit-node; } } }
routing { table main { } }`
	c, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ts := c.Interfaces["ts0"].Tailscale
	if !ts.Ephemeral || !ts.AdvertiseExitNode {
		t.Errorf("ephemeral=%v advertise-exit-node=%v, want both true", ts.Ephemeral, ts.AdvertiseExitNode)
	}
}

// TestTailscaleParseErrors: bad grammar is rejected with a useful message.
func TestTailscaleParseErrors(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{
			"not a block",
			`interfaces { ts0 { driver tailscale; tailscale x; } } routing { table main { } }`,
			"expected: tailscale {",
		},
		{
			"unknown statement",
			`interfaces { ts0 { driver tailscale; tailscale { nope yes; } } } routing { table main { } }`,
			"unknown tailscale statement",
		},
		{
			"bad prefix",
			`interfaces { ts0 { driver tailscale; tailscale { advertise-routes [ notaprefix ]; } } } routing { table main { } }`,
			"bad advertise-routes prefix",
		},
		{
			"advertise-routes without a value",
			`interfaces { ts0 { driver tailscale; tailscale { advertise-routes; } } } routing { table main { } }`,
			"expected: advertise-routes",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("t", tc.src)
			if err == nil {
				t.Fatalf("expected an error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestTailscaleRoundTrip: the canonical printer must reproduce a config that
// parses back identically (the commit path re-renders the file).
func TestTailscaleRoundTrip(t *testing.T) {
	src := `system { hostname edge; }
interfaces {
    ts0 {
        driver tailscale;
        tailscale {
            hostname edge-1;
            auth-key-file /etc/teraplane/ts0.authkey;
            state-dir /var/lib/teraplane/ts0;
            advertise-routes [ 10.0.0.0/24 ];
            advertise-exit-node;
        }
    }
}
routing { table main { } }`
	c1, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	text := Print(c1)
	if !strings.Contains(text, "driver tailscale") || !strings.Contains(text, "tailscale {") {
		t.Fatalf("printed config lost the tailscale block:\n%s", text)
	}
	// the secret itself must never be inlined by the printer (only its path)
	if strings.Contains(text, "tskey-") {
		t.Error("printed config contains a key literal")
	}
	c2, err := Parse("t2", text)
	if err != nil {
		t.Fatalf("reparse of printed config: %v\n%s", err, text)
	}
	a, b := c1.Interfaces["ts0"].Tailscale, c2.Interfaces["ts0"].Tailscale
	if b == nil {
		t.Fatalf("round-trip lost the tailscale sub-block:\n%s", text)
	}
	if a.Hostname != b.Hostname || a.AuthKeyFile != b.AuthKeyFile ||
		a.StateDir != b.StateDir || a.AdvertiseExitNode != b.AdvertiseExitNode ||
		len(a.AdvertiseRoutes) != len(b.AdvertiseRoutes) {
		t.Errorf("round-trip differs:\n before %+v\n after  %+v\n%s", a, b, text)
	}
}

// TestTailscaleValidate: the semantic rules for a tailscale interface.
func TestTailscaleValidate(t *testing.T) {
	for _, tc := range []struct {
		name, src, wantErr string
	}{
		{
			// The whole point of the subnet-router shape: a physical LAN
			// interface and a tailscale device must coexist in one daemon, so
			// the tailscale device must be exempt from the one-driver rule.
			name: "coexists with a physical driver",
			src: `system { hostname e; }
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; nat outside; }
    ts0  { driver tailscale; tailscale { hostname edge; advertise-routes [ 10.0.0.0/24 ]; } nat inside; }
}
routing { table main { } }`,
			wantErr: "",
		},
		{
			name: "address is learned, not configured",
			src: `interfaces { ts0 { driver tailscale; tailscale { hostname x; } address 100.64.0.1/32; } }
routing { table main { } }`,
			wantErr: "takes no address",
		},
		{
			name:    "driver without the block",
			src:     `interfaces { ts0 { driver tailscale; } } routing { table main { } }`,
			wantErr: "requires a tailscale { } block",
		},
		{
			name: "block without the driver",
			src: `interfaces { ts0 { driver afpacket; tailscale { hostname x; } } }
routing { table main { } }`,
			wantErr: "requires driver tailscale",
		},
		{
			name: "no mac (there is no netdev)",
			src: `interfaces { ts0 { driver tailscale; tailscale { hostname x; } mac 02:00:00:00:00:01; } }
routing { table main { } }`,
			wantErr: "takes no bridge, subinterfaces, mac, or queues",
		},
		{
			name: "ephemeral has no state dir",
			src: `interfaces { ts0 { driver tailscale; tailscale { ephemeral; auth-key-file /run/k; state-dir /var/lib/x; } } }
routing { table main { } }`,
			wantErr: "state-dir must not be set",
		},
		{
			// No persisted identity + no key = a node that can never register.
			name: "ephemeral requires an auth key",
			src: `interfaces { ts0 { driver tailscale; tailscale { ephemeral; } } }
routing { table main { } }`,
			wantErr: "ephemeral requires auth-key-file",
		},
		{
			name: "login-server must be a URL",
			src: `interfaces { ts0 { driver tailscale; tailscale { login-server headscale.example.com; } } }
routing { table main { } }`,
			wantErr: "must be an http(s) URL",
		},
		{
			// A tailscale interface is virtual (no XSK socket), so it must not
			// count against the one-interface multiqueue rule: a single
			// multi-queue NIC plus a tailscale interface is a valid router.
			name: "coexists with a multi-queue interface",
			src: `system { hostname e; }
interfaces {
    eno2 { driver afxdp; queues 4; address 10.0.0.1/24; }
    ts0  { driver tailscale; tailscale { hostname edge; advertise-routes [ 10.0.0.0/24 ]; } }
}
routing { table main { } }`,
			wantErr: "",
		},
		{
			// ...but a SECOND physical interface still breaks the rule.
			// The tailscale interface is virtual and must not count as a
			// physical one; what this pins is that the two REAL interfaces
			// are planned on their own (a shared-TX placement, since eno3 is
			// narrower), and that the planner only ever refuses what it
			// cannot build: an mlx5 port beside more workers than it has
			// transmit queues for.
			name: "queue planning counts the real interfaces; tailscale is not one",
			src: `system { hostname e; }
interfaces {
    eno2 { driver afxdp; queues 32; address 10.0.0.1/24; }
    eno3 { driver mlx5; address 10.9.0.1/24; }
    ts0  { driver tailscale; tailscale { hostname edge; } }
}
routing { table main { } }`,
			wantErr: "at most 16 transmit queues",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.src)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(c)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected validation error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected a validation error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// TestTailscaleTransportConfig: the dataplane-transport block, including the
// no-transport-checksum flag, survives a parse -> print -> parse round trip
// and is rejected on the kernel transport.
func TestTailscaleTransportConfig(t *testing.T) {
	src := `system { hostname edge; }
interfaces {
    ts0 {
        driver tailscale;
        tailscale {
            hostname edge-1;
            auth-key-file /etc/teraplane/ts0.authkey;
            port 41999;
            transport dataplane;
            transport-address 192.0.2.1;
            no-transport-checksum;
        }
    }
    lan0 { driver afpacket; address 192.0.2.1/24; }
}
routing { table main { } }`
	c, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ts := c.Interfaces["ts0"].Tailscale
	if ts.Transport != "dataplane" || !ts.NoTransportChecksum || ts.Port != 41999 {
		t.Fatalf("transport=%q noCsum=%v port=%d", ts.Transport, ts.NoTransportChecksum, ts.Port)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v", err)
	}
	out := Print(c)
	if !strings.Contains(out, "no-transport-checksum;") {
		t.Fatalf("print lost no-transport-checksum:\n%s", out)
	}
	c2, err := Parse("t2", out)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if !c2.Interfaces["ts0"].Tailscale.NoTransportChecksum {
		t.Fatal("round trip lost no-transport-checksum")
	}

	// The flag is meaningless (and therefore rejected) on the kernel transport.
	bad := strings.Replace(src, "transport dataplane;", "transport kernel;", 1)
	bad = strings.Replace(bad, "transport-address 192.0.2.1;", "", 1)
	cbad, err := Parse("t3", bad)
	if err != nil {
		t.Fatalf("parse kernel variant: %v", err)
	}
	verr := Validate(cbad)
	if verr == nil || !strings.Contains(verr.Error(), "no-transport-checksum") {
		t.Fatalf("validate should reject no-transport-checksum with transport kernel, got: %v", verr)
	}
}
