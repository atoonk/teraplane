package config

import (
	"net/netip"
	"strings"
	"testing"
)

func TestApplySet(t *testing.T) {
	cfg := New()
	lines := `
# build a router from one-liners
set interfaces eno2 driver afxdp
set interfaces eno2 queues 4
set interfaces eno2 zerocopy
set interfaces eno2 cores 1 2 3 4
set interfaces eno2 vlan 2131 address 10.2.0.1/24
set interfaces eno2 vlan 2131 address 2001:db8:2::1/64
set routing table main route 0.0.0.0/0 next-hop 10.2.0.254
set routing neighbor 10.2.0.254 02:00:00:aa:00:01
set bridge-domains lan
set interfaces eno3 driver afxdp
set interfaces eno3 bridge-domain lan
`
	if err := ApplySetLines(cfg, lines); err != nil {
		t.Fatal(err)
	}
	ifc := cfg.Interfaces["eno2"]
	if ifc.Driver != "afxdp" || ifc.Queues != 4 || !ifc.ZeroCopy || len(ifc.Cores) != 4 {
		t.Fatalf("port attrs: %+v", ifc)
	}
	if len(ifc.VLANs[2131].Addrs) != 2 {
		t.Fatalf("vlan addrs: %+v", ifc.VLANs[2131])
	}
	if cfg.Interfaces["eno3"].Bridge != "lan" || cfg.Bridges["lan"] == nil {
		t.Fatal("bridge not set")
	}
	def := netip.MustParsePrefix("0.0.0.0/0")
	if cfg.Routing.Tables["main"].Routes[def].NextHop != netip.MustParseAddr("10.2.0.254") {
		t.Fatal("route not set")
	}

	// the result is a valid config that round-trips canonically
	// (queues>1 with two interfaces is rejected by design; clear it first)
	if err := ApplySet(cfg, "delete interfaces eno2 queues"); err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("set-built config invalid: %v", err)
	}
	if _, err := Parse("canon", Print(cfg)); err != nil {
		t.Fatalf("set-built config does not reparse: %v", err)
	}

	// deactivate / activate a route
	if err := ApplySet(cfg, "deactivate routing table main route 0.0.0.0/0"); err != nil {
		t.Fatal(err)
	}
	if !cfg.Routing.Tables["main"].Routes[def].Inactive {
		t.Fatal("route not deactivated")
	}
	if err := ApplySet(cfg, "activate routing table main route 0.0.0.0/0"); err != nil {
		t.Fatal(err)
	}
	if cfg.Routing.Tables["main"].Routes[def].Inactive {
		t.Fatal("route not reactivated")
	}

	// deletes
	for _, l := range []string{
		"delete interfaces eno2 vlan 2131 address 2001:db8:2::1/64",
		"delete routing neighbor 10.2.0.254",
		"delete routing table main route 0.0.0.0/0",
		"delete interfaces eno3",
	} {
		if err := ApplySet(cfg, l); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	if len(cfg.Interfaces["eno2"].VLANs[2131].Addrs) != 1 ||
		len(cfg.Routing.Neighbors) != 0 ||
		len(cfg.Routing.Tables["main"].Routes) != 0 ||
		cfg.Interfaces["eno3"] != nil {
		t.Fatalf("deletes did not apply: %s", Print(cfg))
	}

	// errors carry usable messages
	cases := map[string]string{
		"set bogus x":                                         "unknown section",
		"delete interfaces nosuch":                            "no interface",
		"delete routing table main":                           "cannot be deleted",
		"deactivate routing neighbor 10.0.0.1":                "usage: set routing neighbor",
		"set routing table main route zzz next-hop 1.2.3.4":   "bad prefix",
		"set routing table main route 10.0.0.0/8 via 1.2.3.4": "next-table <table>",
		"frobnicate interfaces eno2":                          "unknown verb",
	}
	for line, want := range cases {
		err := ApplySet(cfg, line)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%q: got %v, want %q", line, err, want)
		}
	}
}

// TestApplySetVXLAN: the flat set-line grammar for a bridge domain's vxlan block
// has parity with the braces grammar (vni/local/remote, idempotent, deletes).
func TestApplySetVXLAN(t *testing.T) {
	cfg := New()
	lines := `set bridge-domains lan vxlan vni 100
set bridge-domains lan vxlan local 10.0.0.1
set bridge-domains lan vxlan remote 10.0.0.9
set bridge-domains lan vxlan remote 10.0.0.10
set bridge-domains lan vxlan remote 10.0.0.9`
	if err := ApplySetLines(cfg, lines); err != nil {
		t.Fatalf("apply: %v", err)
	}
	vx := cfg.Bridges["lan"].VXLAN
	if vx == nil || vx.VNI != 100 || len(vx.Remotes) != 2 { // dup 10.0.0.9 ignored
		t.Fatalf("vxlan set-lines wrong: %+v", vx)
	}
	// delete one remote, then the whole block.
	if err := ApplySet(cfg, "delete bridge-domains lan vxlan remote 10.0.0.9"); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Bridges["lan"].VXLAN.Remotes) != 1 || cfg.Bridges["lan"].VXLAN.Remotes[0].String() != "10.0.0.10" {
		t.Fatalf("remote delete wrong: %+v", cfg.Bridges["lan"].VXLAN.Remotes)
	}
	if err := ApplySet(cfg, "delete bridge-domains lan vxlan"); err != nil {
		t.Fatal(err)
	}
	if cfg.Bridges["lan"].VXLAN != nil {
		t.Fatal("vxlan block not deleted")
	}
}

// TestApplySetLinuxCP: a set line takes `linux-cp` on an interface and on a
// VLAN, in the spellings a config file takes. It was refused on both with
// `unknown statement "linux-cp"`, so a VLAN could be mirrored to the kernel
// only by loading a whole file.
func TestApplySetLinuxCP(t *testing.T) {
	cfg := New()
	lines := `set interfaces e0 driver afpacket
set interfaces e0 linux-cp on
set interfaces e0 vlan 30 address 198.18.30.1/24
set interfaces e0 vlan 30 linux-cp on
set interfaces e0 vlan 40 linux-cp host-if e0v40`
	if err := ApplySetLines(cfg, lines); err != nil {
		t.Fatalf("apply: %v", err)
	}
	ifc := cfg.Interfaces["e0"]
	if ifc.LinuxCP == nil || ifc.VLANs[30].LinuxCP == nil || ifc.VLANs[30].LinuxCP.HostIf != "" {
		t.Fatalf("linux-cp on: interface %+v, vlan 30 %+v", ifc.LinuxCP, ifc.VLANs[30].LinuxCP)
	}
	if lc := ifc.VLANs[40].LinuxCP; lc == nil || lc.HostIf != "e0v40" {
		t.Fatalf("linux-cp host-if: %+v", lc)
	}
	// What the set lines built is what the file form reads back as.
	text := Print(cfg)
	back, err := Parse("t", text)
	if err != nil {
		t.Fatalf("the printed config does not parse: %v\n%s", err, text)
	}
	if b := back.Interfaces["e0"]; b.LinuxCP == nil || b.VLANs[30].LinuxCP == nil ||
		b.VLANs[40].LinuxCP == nil || b.VLANs[40].LinuxCP.HostIf != "e0v40" {
		t.Fatalf("round trip lost linux-cp:\n%s", text)
	}
	// `on` over a named device keeps the name; off and delete both remove it.
	if err := ApplySet(cfg, "set interfaces e0 vlan 40 linux-cp on"); err != nil || ifc.VLANs[40].LinuxCP.HostIf != "e0v40" {
		t.Fatalf("on over host-if: %v %+v", err, ifc.VLANs[40].LinuxCP)
	}
	if err := ApplySet(cfg, "set interfaces e0 vlan 40 linux-cp off"); err != nil || ifc.VLANs[40].LinuxCP != nil {
		t.Fatalf("off: %v %+v", err, ifc.VLANs[40].LinuxCP)
	}
	if err := ApplySet(cfg, "delete interfaces e0 vlan 30 linux-cp"); err != nil || ifc.VLANs[30].LinuxCP != nil {
		t.Fatalf("delete on the vlan: %v %+v", err, ifc.VLANs[30].LinuxCP)
	}
	if err := ApplySet(cfg, "delete interfaces e0 linux-cp"); err != nil || ifc.LinuxCP != nil {
		t.Fatalf("delete on the interface: %v %+v", err, ifc.LinuxCP)
	}
	if err := ApplySet(cfg, "set interfaces e0 linux-cp maybe"); err == nil {
		t.Fatal("`linux-cp maybe` was accepted")
	}
}

// TestApplySetGRE: the flat set-line grammar builds a GRE tunnel + tunnel route.
func TestApplySetGRE(t *testing.T) {
	cfg := New()
	lines := `set interfaces gre0 tunnel source 10.0.0.1
set interfaces gre0 tunnel destination 10.0.0.9
set routing table main route 192.168.2.0/24 tunnel gre0`
	if err := ApplySetLines(cfg, lines); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if tn := cfg.Interfaces["gre0"].Tunnel; tn == nil || tn.Destination != netip.MustParseAddr("10.0.0.9") {
		t.Fatalf("tunnel not set: %+v", tn)
	}
	if cfg.Routing.Tables["main"].Routes[netip.MustParsePrefix("192.168.2.0/24")].Tunnel != "gre0" {
		t.Fatal("tunnel route not set")
	}
	if err := ApplySet(cfg, "delete interfaces gre0 tunnel"); err != nil || cfg.Interfaces["gre0"].Tunnel != nil {
		t.Fatalf("tunnel delete failed: %v", err)
	}
}

// TestApplySetRouteForms: the flat grammar takes every route form the braces
// grammar does (next-hop, tunnel, next-table, discard), and setting one form
// clears the others, so a route never carries two.
func TestApplySetRouteForms(t *testing.T) {
	cfg := New()
	pfx := netip.MustParsePrefix("10.9.0.0/16")
	lines := `set routing table customers route 0.0.0.0/0 next-table main
set routing table main route 10.9.0.0/16 next-hop 10.2.0.254
set routing table main route 10.9.0.0/16 next-table customers`
	if err := ApplySetLines(cfg, lines); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if r := cfg.Routing.Tables["customers"].Routes[netip.MustParsePrefix("0.0.0.0/0")]; r.NextTable != "main" {
		t.Fatalf("leak route not set: %+v", r)
	}
	if r := cfg.Routing.Tables["main"].Routes[pfx]; r.NextTable != "customers" || r.NextHop.IsValid() {
		t.Fatalf("next-table did not replace the next-hop: %+v", r)
	}
	if err := ApplySet(cfg, "set routing table main route 10.9.0.0/16 discard"); err != nil {
		t.Fatal(err)
	}
	if r := cfg.Routing.Tables["main"].Routes[pfx]; !r.Discard || r.NextTable != "" {
		t.Fatalf("discard did not replace the leak: %+v", r)
	}
	if err := ApplySet(cfg, "set routing table main route 10.9.0.0/16 next-hop 10.2.0.1"); err != nil {
		t.Fatal(err)
	}
	if r := cfg.Routing.Tables["main"].Routes[pfx]; r.Discard || r.NextHop != netip.MustParseAddr("10.2.0.1") {
		t.Fatalf("next-hop did not replace the discard: %+v", r)
	}
}
