package config

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func dhcpCfg(t *testing.T, ifaces string) *Config {
	t.Helper()
	c, err := Parse("t", "system { hostname t; }\ninterfaces {\n"+ifaces+"\n}\nrouting { table main { } }")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDHCPParsePrintRoundTrip(t *testing.T) {
	c := dhcpCfg(t, `wan0 { driver afpacket; dhcp; }`)
	if d := c.Interfaces["wan0"].DHCP; d == nil || *d != (DHCPConfig{}) {
		t.Fatalf("bare dhcp: %+v", d)
	}
	if !strings.Contains(Print(c), "        dhcp;\n") {
		t.Fatalf("not printed as dhcp;:\n%s", Print(c))
	}

	full := dhcpCfg(t, `wan0 { driver afpacket; dhcp {
        no-default-route;
        client-id 01:52:54:00:12:34:56;
        hostname cpe-paris;
        vendor-class teraplane;
    }
    }`)
	out := Print(full)
	c2, err := Parse("t", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	want := DHCPConfig{NoDefaultRoute: true, ClientID: "01:52:54:00:12:34:56", Hostname: "cpe-paris", VendorClass: "teraplane"}
	if got := *c2.Interfaces["wan0"].DHCP; got != want {
		t.Fatalf("got %+v", got)
	}

	v := dhcpCfg(t, `wan0 { driver afpacket; vlan 100 { dhcp { no-default-route; } } }`)
	if d := v.Interfaces["wan0"].VLANs[100].DHCP; d == nil || !d.NoDefaultRoute {
		t.Fatalf("vlan dhcp: %+v", d)
	}
	if v.Interfaces["wan0"].DHCP != nil {
		t.Fatal("dhcp leaked to the parent")
	}
	if cl := v.Clone(); cl.Interfaces["wan0"].VLANs[100].DHCP == v.Interfaces["wan0"].VLANs[100].DHCP {
		t.Fatal("Clone shares the dhcp pointer")
	}
}

func TestDHCPSetPath(t *testing.T) {
	c := dhcpCfg(t, `wan0 { driver afpacket; }`)
	ifc := c.Interfaces["wan0"]
	for _, l := range []string{"set interfaces wan0 dhcp"} {
		if err := ApplySet(c, l); err != nil {
			t.Fatal(l, err)
		}
	}
	if ifc.DHCP == nil {
		t.Fatal("not enabled")
	}
	for _, l := range []string{
		"set interfaces wan0 dhcp client-id 01:52:54:00:12:34:56",
		"set interfaces wan0 dhcp hostname h",
		"set interfaces wan0 vlan 5 dhcp no-default-route",
	} {
		if err := ApplySet(c, l); err != nil {
			t.Fatal(l, err)
		}
	}
	if ifc.DHCP.ClientID != "01:52:54:00:12:34:56" || ifc.DHCP.Hostname != "h" || !ifc.VLANs[5].DHCP.NoDefaultRoute {
		t.Fatalf("%+v", ifc.DHCP)
	}
	if err := ApplySet(c, "delete interfaces wan0 dhcp hostname"); err != nil || ifc.DHCP.Hostname != "" || ifc.DHCP.ClientID == "" {
		t.Fatalf("delete leaf: %v %+v", err, ifc.DHCP)
	}
	if err := ApplySet(c, "delete interfaces wan0 dhcp"); err != nil || ifc.DHCP != nil {
		t.Fatalf("delete: %v %+v", err, ifc.DHCP)
	}
}

func TestDHCPValidate(t *testing.T) {
	bad := map[string]struct{ ifaces, want string }{
		"ipv4 address": {`wan0 { driver afpacket; address 192.0.2.1/24; dhcp; }`, "exclusive"},
		"bridge":       {`wan0 { driver afpacket; bridge-domain b; dhcp; } } bridge-domains { b { }`, "bridged"},
		"bond member":  {`a { driver afpacket; dhcp; } b { driver afpacket; } bond0 { bond { member a; member b; } }`, "member of"},
	}
	for name, tc := range bad {
		c, err := Parse("t", "system { hostname t; }\ninterfaces {\n"+tc.ifaces+"\n}\nrouting { table main { } }")
		if err != nil {
			t.Errorf("%s: parse: %v", name, err)
			continue
		}
		if err := Validate(c); !strings.Contains(problems(err), tc.want) {
			t.Errorf("%s: want %q, got %v", name, tc.want, err)
		}
	}
	for name, set := range map[string]func(*Interface){
		"tunnel":    func(i *Interface) { i.Tunnel = &TunnelConfig{} },
		"loopback":  func(i *Interface) { i.Loopback = &LoopbackConfig{} },
		"wireguard": func(i *Interface) { i.Wireguard = &WireguardConfig{} },
		"tailscale": func(i *Interface) { i.Tailscale = &TailscaleConfig{} },
	} {
		c := dhcpCfg(t, `wan0 { driver afpacket; dhcp; }`)
		set(c.Interfaces["wan0"])
		if err := Validate(c); !strings.Contains(problems(err), "Ethernet") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, ifaces := range map[string]string{
		"ipv6 address":  `wan0 { driver afpacket; address 2001:db8::1/64; dhcp; }`,
		"bond":          `a { driver afpacket; } b { driver afpacket; } bond0 { dhcp; bond { member a; member b; } }`,
		"bond vlan":     `a { driver afpacket; } b { driver afpacket; } bond0 { bond { member a; member b; } vlan 7 { dhcp; } }`,
		"linux-cp":      `wan0 { driver afpacket; linux-cp on; dhcp; }`,
		"linux-cp vlan": `wan0 { driver afpacket; linux-cp on; vlan 7 { linux-cp on; dhcp; } }`,
		"linux-cp bond": `a { driver afpacket; } b { driver afpacket; } bond0 { linux-cp on; dhcp; bond { member a; member b; } }`,
	} {
		c := dhcpCfg(t, ifaces)
		if err := Validate(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseClientID(t *testing.T) {
	got := ParseClientID("01:52:54:00:12:34:56")
	if !bytes.Equal(got, []byte{1, 0x52, 0x54, 0, 0x12, 0x34, 0x56}) {
		t.Fatalf("%v", got)
	}
	got = ParseClientID("cpe-1")
	if !bytes.Equal(got, []byte{0, 'c', 'p', 'e', '-', '1'}) {
		t.Fatalf("%v", got)
	}
	if got := ParseClientID(""); got != nil {
		t.Fatalf("%v", got)
	}
}

func TestDHCPDiff(t *testing.T) {
	base := `wan0 { driver afpacket; mtu 1500; %s }`
	mk := func(s string) *Config { return dhcpCfg(t, strings.Replace(base, "%s", s, 1)) }
	n := func(a, b *Config) int {
		k := 0
		for _, c := range Diff(a, b) {
			if c.Kind == KindDHCP {
				k++
			}
		}
		return k
	}
	off, on, edit := mk(""), mk("dhcp;"), mk("dhcp { hostname x; }")
	if n(off, on) != 1 || n(on, off) != 1 || n(on, edit) != 1 {
		t.Fatal("add/remove/edit must each be one KindDHCP change")
	}
	if n(on, mk("dhcp; ")) != 0 || n(on, dhcpCfg(t, `wan0 { driver afpacket; mtu 1400; dhcp; }`)) != 0 {
		t.Fatal("unrelated edit produced a dhcp change")
	}
}

func TestDHCPDiffSystemHostname(t *testing.T) {
	mk := func(host, ifaces string) *Config {
		t.Helper()
		c, err := Parse("t", "system { hostname "+host+"; }\ninterfaces {\n"+ifaces+"\n}\nrouting { table main { } }")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	n := func(a, b *Config) int {
		k := 0
		for _, c := range Diff(a, b) {
			if c.Kind == KindDHCP {
				k++
			}
		}
		return k
	}
	for _, tc := range []struct {
		ifaces string
		want   int
	}{
		{`wan0 { driver afpacket; dhcp; }`, 1},
		{`wan0 { driver afpacket; vlan 7 { dhcp; } }`, 1},
		{`wan0 { driver afpacket; dhcp { hostname own; } }`, 0},
		{`wan0 { driver afpacket; mtu 1500; }`, 0},
	} {
		if got := n(mk("a", tc.ifaces), mk("b", tc.ifaces)); got != tc.want {
			t.Errorf("%s: %d KindDHCP changes on a hostname change, want %d", tc.ifaces, got, tc.want)
		}
	}
}

func TestDHCPDiffIgnoresTable(t *testing.T) {
	a := dhcpCfg(t, `wan0 { driver afpacket; dhcp; }`)
	b := a.Clone()
	b.Interfaces["wan0"].Table = "blue"
	for _, c := range Diff(a, b) {
		if c.Kind == KindDHCP {
			t.Fatalf("table move gave a dhcp change: %+v", c)
		}
	}
}

// irbDHCPCfg is a bridge domain whose gateway is irb.10, with the given irb
// unit body and extra bridge domain body.
func irbDHCPCfg(t *testing.T, unit, bd string) *Config {
	t.Helper()
	c, err := Parse("t", "system { hostname t; }\ninterfaces {\neth0 { driver afpacket; address 10.1.0.1/24; }\neth1 { driver afpacket; bridge-domain bd1; }\neth2 { driver afpacket; bridge-domain bd1; }\nirb { unit 10 { "+unit+" } }\n}\n"+
		"bridge-domains { bd1 { l3-interface irb.10; "+bd+" } }\nrouting { table main { } }")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDHCPOnIRBUnit(t *testing.T) {
	c := irbDHCPCfg(t, "dhcp;", "")
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	if c.Interfaces["irb"].VLANs[10].DHCP == nil {
		t.Fatal("dhcp not parsed on the irb unit")
	}
	if out := Print(c); !strings.Contains(out, "dhcp;") {
		t.Fatalf("not printed:\n%s", out)
	}
}

func TestDHCPOnIRBRefusedUnbound(t *testing.T) {
	for name, tc := range map[string]struct{ ifaces, want string }{
		"device":  {`irb { dhcp; }`, "dhcp belongs on an irb unit"},
		"unbound": {`irb { unit 10 { dhcp; } }`, "dhcp needs a bridge domain whose l3-interface is irb.10"},
	} {
		if err := Validate(dhcpCfg(t, tc.ifaces)); !strings.Contains(problems(err), tc.want) {
			t.Errorf("%s: want %q, got %v", name, tc.want, err)
		}
	}
}

func TestDHCPOnIRBUnitRefused(t *testing.T) {
	for name, tc := range map[string]struct{ unit, bd, want string }{
		"address":  {"dhcp; address 192.0.2.1/24;", "", "dhcp and the IPv4 address"},
		"linux-cp": {"dhcp; linux-cp on;", "", "irb vlan 10: dhcp is not supported with linux-cp on an irb unit"},
		"vxlan":    {"dhcp;", "vxlan { vni 5000; local 10.1.0.1; remote 10.1.0.2; }", "irb vlan 10: dhcp is not supported on the gateway of a VXLAN bridge domain (bd1)"},
	} {
		if err := Validate(irbDHCPCfg(t, tc.unit, tc.bd)); !strings.Contains(problems(err), tc.want) {
			t.Errorf("%s: want %q, got %v", name, tc.want, err)
		}
	}
}

// reuse-lease-if-silent: off unless written, printed and parsed back, set and
// deleted like the other leaves, a flag with no value, in the JSON only when on.
func TestDHCPReuseLeaseIfSilent(t *testing.T) {
	if d := dhcpCfg(t, `wan0 { driver afpacket; dhcp; }`).Interfaces["wan0"].DHCP; d.ReuseLeaseIfSilent {
		t.Fatal("on by default")
	}
	c := dhcpCfg(t, `wan0 { driver afpacket; dhcp { reuse-lease-if-silent; hostname h; } vlan 5 { dhcp { reuse-lease-if-silent; } } }`)
	ifc := c.Interfaces["wan0"]
	if !ifc.DHCP.ReuseLeaseIfSilent || !ifc.VLANs[5].DHCP.ReuseLeaseIfSilent {
		t.Fatalf("not read: %+v %+v", ifc.DHCP, ifc.VLANs[5].DHCP)
	}
	out := Print(c)
	if !strings.Contains(out, "reuse-lease-if-silent;") {
		t.Fatalf("not printed:\n%s", out)
	}
	if c2, err := Parse("t", out); err != nil || Print(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	if _, err := Parse("t", strings.Replace(out, "reuse-lease-if-silent;", "reuse-lease-if-silent yes;", 1)); err == nil {
		t.Fatal("a value is accepted")
	}

	off := dhcpCfg(t, `wan0 { driver afpacket; dhcp; }`)
	ifc = off.Interfaces["wan0"]
	if err := ApplySet(off, "set interfaces wan0 dhcp reuse-lease-if-silent"); err != nil || !ifc.DHCP.ReuseLeaseIfSilent {
		t.Fatalf("set: %v %+v", err, ifc.DHCP)
	}
	if err := ApplySet(off, "set interfaces wan0 dhcp reuse-lease-if-silent yes"); err == nil {
		t.Fatal("set with a value")
	}
	if err := ApplySet(off, "delete interfaces wan0 dhcp reuse-lease-if-silent"); err != nil || ifc.DHCP == nil || ifc.DHCP.ReuseLeaseIfSilent {
		t.Fatalf("delete: %v %+v", err, ifc.DHCP)
	}

	// The bare `dhcp;` stays the bare statement once the option is deleted.
	if got := Print(off); !strings.Contains(got, "dhcp;") || strings.Contains(got, "reuse-lease") {
		t.Fatalf("after delete:\n%s", got)
	}

	b, _ := json.Marshal(DHCPConfig{})
	if strings.Contains(string(b), "reuse") {
		t.Fatalf("json of the default: %s", b)
	}
	b, _ = json.Marshal(DHCPConfig{ReuseLeaseIfSilent: true})
	if !strings.Contains(string(b), `"reuseLeaseIfSilent":true`) {
		t.Fatalf("json of the option: %s", b)
	}
}

// Changing it is a change of the `dhcp` statement, and a show diff says so.
// (The client it belongs to is not replaced: the runner keeps it, and the
// option acts on it as dhcp.Client.SetReuse says.)
func TestDHCPReuseLeaseIfSilentDiff(t *testing.T) {
	a := dhcpCfg(t, `wan0 { driver afpacket; dhcp; }`)
	b := dhcpCfg(t, `wan0 { driver afpacket; dhcp { reuse-lease-if-silent; } }`)
	n := 0
	for _, c := range Diff(a, b) {
		if c.Kind == KindDHCP {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d dhcp changes, want 1", n)
	}
	if dhcpShown(a) == dhcpShown(b) || !strings.Contains(dhcpShown(b), "reuse-lease-if-silent") {
		t.Fatalf("shown alike: %q %q", dhcpShown(a), dhcpShown(b))
	}
}
