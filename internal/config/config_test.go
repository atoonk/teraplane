package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

const sample = `
# lab router
interfaces {
    eno2 {
        driver afxdp;
        queues 4;
        zerocopy;
        cores [ 1 2 3 4 ];
        vlan 2131 {
            address 10.2.0.1/24;
            address 2001:db8:2::1/64;
        }
    }
}

routing {
    table main {
        route 0.0.0.0/0    { next-hop 10.2.0.254; }
        route 10.9.0.0/16  { next-hop 10.2.0.7; }
        route 2000::/3     { next-hop 2001:db8:2::254; }
    }
    neighbor 10.2.0.254 02:00:00:aa:00:01;
}
`

func TestParseAndValidate(t *testing.T) {
	cfg, err := Parse("test", sample)
	if err != nil {
		t.Fatal(err)
	}
	ifc := cfg.Interfaces["eno2"]
	if ifc == nil || ifc.Driver != "afxdp" || ifc.Queues != 4 || !ifc.ZeroCopy {
		t.Fatalf("interface parsed wrong: %+v", ifc)
	}
	if len(ifc.Cores) != 4 || ifc.Cores[3] != 4 {
		t.Fatalf("cores: %v", ifc.Cores)
	}
	sub := ifc.VLANs[2131]
	if sub == nil || len(sub.Addrs) != 2 {
		t.Fatalf("vlan 2131: %+v", sub)
	}
	if n := len(cfg.Routing.Tables["main"].Routes); n != 3 {
		t.Fatalf("routes: %d", n)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestCanonicalRoundTrip(t *testing.T) {
	cfg, err := Parse("test", sample)
	if err != nil {
		t.Fatal(err)
	}
	text := Print(cfg)
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("canonical form does not reparse: %v\n%s", err, text)
	}
	if Print(cfg2) != text {
		t.Fatalf("print not idempotent:\n%s\n---\n%s", text, Print(cfg2))
	}
}

func TestParseErrorsCarryLines(t *testing.T) {
	cases := []string{
		"interfaces { eno1 { driver bogus }",              // missing ; and }
		"interfaces { eno1 { address nonsense; } }\n",     // bad address
		"routing { table main { route 10.0.0.0/8 { } } }", // missing next-hop
		"bogus { }",
	}
	for _, src := range cases {
		if _, err := Parse("t", src); err == nil {
			t.Fatalf("no error for %q", src)
		} else if !strings.Contains(err.Error(), "t:") {
			t.Fatalf("error lacks position: %v", err)
		}
	}
}

func TestValidateCatchesReferences(t *testing.T) {
	// next-hop not on any connected subnet
	src := `
interfaces { veth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { route 10.9.0.0/16 { next-hop 172.16.0.1; } } }
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	err = Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "not on any connected subnet") {
		t.Fatalf("unresolvable next-hop not caught: %v", err)
	}
	// unknown table reference
	src2 := `
interfaces { veth0 { driver afpacket; address 10.0.0.1/24; table nosuch; } }
routing { }
`
	cfg2, _ := Parse("t", src2)
	if err := Validate(cfg2); err == nil || !strings.Contains(err.Error(), `table "nosuch"`) {
		t.Fatalf("unknown table not caught: %v", err)
	}
}

func TestDiffAndPlan(t *testing.T) {
	oldC, err := Parse("old", sample)
	if err != nil {
		t.Fatal(err)
	}
	newC := oldC.Clone()
	mainT := newC.Routing.Tables["main"]
	// add, modify, delete a route; add a neighbor
	mainT.Routes[netip.MustParsePrefix("10.55.0.0/16")] = Route{NextHop: netip.MustParseAddr("10.2.0.9")}
	mainT.Routes[netip.MustParsePrefix("10.9.0.0/16")] = Route{NextHop: netip.MustParseAddr("10.2.0.8")}
	delete(mainT.Routes, netip.MustParsePrefix("0.0.0.0/0"))
	var mac MAC
	_ = mac.UnmarshalText([]byte("02:00:00:aa:00:09"))
	newC.Routing.Neighbors[netip.MustParseAddr("10.2.0.9")] = mac

	cs := Diff(oldC, newC)
	if len(cs) != 4 {
		t.Fatalf("want 4 changes, got %d: %+v", len(cs), cs)
	}
	// order: neighbor add (rank 2) before route add/modify (rank 3),
	// deletes last
	if cs[0].Kind != KindNeighbor || cs[0].Verb != Add {
		t.Fatalf("first change: %+v", cs[0])
	}
	if cs[len(cs)-1].Verb != Delete || cs[len(cs)-1].Kind != KindRoute {
		t.Fatalf("last change: %+v", cs[len(cs)-1])
	}
	plan := RenderPlan(cs)
	for _, want := range []string{
		"+ neighbor 10.2.0.9",
		"+ route main 10.55.0.0/16  via 10.2.0.9",
		"~ route main 10.9.0.0/16  via 10.2.0.7 -> via 10.2.0.8",
		"- route main 0.0.0.0/0",
		"Plan: 2 to add, 1 to change, 1 to delete.",
	} {
		if !strings.Contains(plan, want) {
			t.Fatalf("plan missing %q:\n%s", want, plan)
		}
	}

	// identical configs diff to nothing
	if cs := Diff(oldC, oldC.Clone()); len(cs) != 0 {
		t.Fatalf("self-diff not empty: %+v", cs)
	}

	// port-attribute change is a replace (port restart)
	newC2 := oldC.Clone()
	newC2.Interfaces["eno2"].Queues = 2
	cs2 := Diff(oldC, newC2)
	if len(cs2) != 1 || !cs2[0].PortRestart || cs2[0].Verb != Replace {
		t.Fatalf("interface change: %+v", cs2)
	}
}

// TestInactiveAndComments: inactive: subtrees round-trip, disappear from
// the Effective view, and diff as add/delete of the effective object.
func TestInactiveAndComments(t *testing.T) {
	src := `
interfaces {
    # uplink to the lab core
    eno2 {
        driver afpacket;
        address 10.2.0.1/24;
        # parked until the peer rack lands
        inactive: vlan 300 { address 10.30.0.1/24; }
    }
    inactive: eno3 { driver afpacket; address 10.3.0.1/24; }
}
routing {
    table main {
        # emergency drain path
        inactive: route 10.9.0.0/16 { next-hop 10.2.0.7; }
        route 10.8.0.0/16 { next-hop 10.2.0.9; }
    }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Interfaces["eno3"].Inactive || !cfg.Interfaces["eno2"].VLANs[300].Inactive {
		t.Fatal("inactive flags not parsed")
	}
	if cfg.Interfaces["eno2"].Comment != "uplink to the lab core" {
		t.Fatalf("comment: %q", cfg.Interfaces["eno2"].Comment)
	}
	if got := cfg.Interfaces["eno2"].VLANs[300].Comment; got != "parked until the peer rack lands" {
		t.Fatalf("vlan comment: %q", got)
	}

	// canonical round-trip preserves both
	text := Print(cfg)
	for _, want := range []string{
		"# uplink to the lab core", "inactive: eno3 {", "inactive: vlan 300 {",
		"# emergency drain path", "inactive: route 10.9.0.0/16",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("canonical text missing %q:\n%s", want, text)
		}
	}
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if Print(cfg2) != text {
		t.Fatal("round trip not stable")
	}

	// effective view drops all inactive objects
	eff := cfg.Effective()
	if eff.Interfaces["eno3"] != nil || eff.Interfaces["eno2"].VLANs[300] != nil {
		t.Fatal("inactive objects survived Effective()")
	}
	if _, ok := eff.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.9.0.0/16")]; ok {
		t.Fatal("inactive route survived Effective()")
	}
	if err := Validate(eff); err != nil {
		t.Fatalf("effective config invalid: %v", err)
	}

	// activating the route = effective diff shows a route add
	act := cfg.Clone()
	rt := act.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.9.0.0/16")]
	rt.Inactive = false
	act.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.9.0.0/16")] = rt
	cs := Diff(cfg.Effective(), act.Effective())
	if len(cs) != 1 || cs[0].Kind != KindRoute || cs[0].Verb != Add {
		t.Fatalf("activate diff: %+v", cs)
	}
	// comment-only change diffs to nothing (but still persists via commit)
	cmt := cfg.Clone()
	rt2 := cmt.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.8.0.0/16")]
	rt2.Comment = "renamed"
	cmt.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.8.0.0/16")] = rt2
	if cs := Diff(cfg.Effective(), cmt.Effective()); len(cs) != 0 {
		t.Fatalf("comment change produced dataplane changes: %+v", cs)
	}

	// inactive: rejected where unsupported
	if _, err := Parse("t", "routing { inactive: neighbor 10.0.0.1 02:00:00:00:00:01; }"); err == nil ||
		!strings.Contains(err.Error(), "not supported") {
		t.Fatalf("inactive on neighbor not rejected: %v", err)
	}
}

// TestDiffFineGrained: VLAN/address/binding/bridge changes are live
// (no port restart) and ordered by rank.
func TestDiffFineGrained(t *testing.T) {
	oldC, err := Parse("old", sample)
	if err != nil {
		t.Fatal(err)
	}
	newC := oldC.Clone()
	ifc := newC.Interfaces["eno2"]
	// add a vlan, an address on the existing vlan, a bridge domain + member
	ifc.VLANs[300] = &Subinterface{Addrs: []netip.Prefix{netip.MustParsePrefix("10.30.0.1/24")}}
	ifc.VLANs[2131].Addrs = append(ifc.VLANs[2131].Addrs, netip.MustParsePrefix("10.77.0.1/24"))
	newC.Bridges["lan"] = &BridgeDomain{}
	ifc.VLANs[400] = &Subinterface{Bridge: "lan"}

	cs := Diff(oldC, newC)
	for _, c := range cs {
		if c.PortRestart {
			t.Fatalf("live change flagged for restart: %+v", c)
		}
	}
	var kinds []Kind
	for _, c := range cs {
		kinds = append(kinds, c.Kind)
	}
	// vlans (rank 2) must precede addresses (rank 5)
	lastVlan, firstAddr := -1, len(cs)
	for i, c := range cs {
		if c.Kind == KindVLAN {
			lastVlan = i
		}
		if c.Kind == KindAddress && i < firstAddr {
			firstAddr = i
		}
	}
	if lastVlan > firstAddr {
		t.Fatalf("ordering wrong: %v", kinds)
	}
	plan := RenderPlan(cs)
	for _, want := range []string{"+ vlan eno2.300", "+ vlan eno2.400", "+ address eno2 vlan 2131 10.77.0.1/24"} {
		if !strings.Contains(plan, want) {
			t.Fatalf("plan missing %q:\n%s", want, plan)
		}
	}

	// vlan delete + bridge flip
	newC3 := newC.Clone()
	delete(newC3.Interfaces["eno2"].VLANs, 300)
	newC3.Interfaces["eno2"].VLANs[400].Bridge = ""
	cs3 := Diff(newC, newC3)
	plan3 := RenderPlan(cs3)
	for _, want := range []string{"- vlan eno2.300", "~ bridge eno2 vlan 400  lan -> (routed)"} {
		if !strings.Contains(plan3, want) {
			t.Fatalf("plan3 missing %q:\n%s", want, plan3)
		}
	}
}

// TestECMPRouteParsePrintValidate: a route with repeated next-hop is a multipath
// (ECMP) route; it validates, survives a print/parse round trip, and a single
// duplicate next-hop is rejected.
func TestECMPRouteParsePrintValidate(t *testing.T) {
	src := `interfaces {
    eth0 { driver afpacket; address 10.1.0.1/24; }
    eth1 { driver afpacket; address 10.2.0.1/24; }
}
routing {
    table main {
        route 10.9.0.0/16 {
            next-hop 10.1.0.2;
            next-hop 10.2.0.2;
        }
    }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	rt := cfg.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.9.0.0/16")]
	if len(rt.Hops()) != 2 || rt.NextHop != netip.MustParseAddr("10.1.0.2") {
		t.Fatalf("multipath not parsed: %+v", rt)
	}
	// print -> parse round trip is stable.
	text := Print(cfg)
	if !strings.Contains(text, "next-hop 10.1.0.2;") || !strings.Contains(text, "next-hop 10.2.0.2;") {
		t.Fatalf("multipath not printed:\n%s", text)
	}
	cfg2, err := Parse("canon", text)
	if err != nil || Print(cfg2) != text {
		t.Fatalf("round trip unstable:\n%s\n---\n%s", text, Print(cfg2))
	}

	// duplicate next-hop is rejected.
	dup := strings.Replace(src, "next-hop 10.2.0.2;", "next-hop 10.1.0.2;", 1)
	cfgD, _ := Parse("t", dup)
	if err := Validate(cfgD.Effective()); err == nil || !strings.Contains(err.Error(), "duplicate next-hop") {
		t.Fatalf("duplicate next-hop not rejected: %v", err)
	}
}

// TestWeightedECMPParsePrintValidate: `next-hop <ip> weight <n>` parses into
// per-path weights, validates, survives print/parse, and bad shapes are rejected.
func TestWeightedECMPParsePrintValidate(t *testing.T) {
	src := `interfaces {
    eth0 { driver afpacket; address 10.1.0.1/24; }
    eth1 { driver afpacket; address 10.2.0.1/24; }
}
routing {
    table main {
        route 10.9.0.0/16 {
            next-hop 10.1.0.2 weight 3;
            next-hop 10.2.0.2 weight 1;
        }
    }
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	rt := cfg.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.9.0.0/16")]
	if got := rt.HopWeights(); len(got) != 2 || got[0] != 3 || got[1] != 1 {
		t.Fatalf("weights not parsed: %+v (weights=%v)", rt, got)
	}
	// print -> parse round trip is stable and carries the weights.
	text := Print(cfg)
	if !strings.Contains(text, "next-hop 10.1.0.2 weight 3;") || !strings.Contains(text, "next-hop 10.2.0.2 weight 1;") {
		t.Fatalf("weights not printed:\n%s", text)
	}
	cfg2, err := Parse("canon", text)
	if err != nil || Print(cfg2) != text {
		t.Fatalf("round trip unstable:\n%s\n---\n%s", text, Print(cfg2))
	}

	// all-equal weights collapse to equal-cost (no weight printed).
	eq := strings.Replace(src, "weight 3", "weight 1", 1)
	cfgE, err := Parse("t", eq)
	if err != nil {
		t.Fatalf("parse equal: %v", err)
	}
	if rt := cfgE.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.9.0.0/16")]; rt.HopWeights() != nil {
		t.Fatalf("all-equal weights should be equal-cost, got %v", rt.HopWeights())
	}
	if strings.Contains(Print(cfgE), "weight") {
		t.Fatalf("equal-cost route printed a weight:\n%s", Print(cfgE))
	}

	// weight on a single next-hop is rejected.
	bad := `routing { table main { route 10.9.0.0/16 { next-hop 10.1.0.2 weight 3; } } }`
	if _, err := Parse("t", "interfaces { eth0 { driver afpacket; address 10.1.0.1/24; } }\n"+bad); err == nil {
		t.Fatalf("weight on single next-hop not rejected")
	}
	// weight 0 is rejected.
	if _, err := Parse("t", src[:0]+strings.Replace(src, "weight 1", "weight 0", 1)); err == nil {
		t.Fatalf("weight 0 not rejected")
	}
}

// TestVXLANConfigParsePrintValidate: the bridge-domain vxlan block parses,
// validates, and survives a print/parse round trip; bad shapes are rejected.
func TestVXLANConfigParsePrintValidate(t *testing.T) {
	src := `interfaces {
    eth0 { driver afpacket; bridge-domain lan; }
    eth1 { driver afpacket; address 10.0.0.1/24; }
}
bridge-domains {
    lan {
        vxlan {
            vni 100;
            local 10.0.0.1;
            remote 10.0.0.9;
            remote 10.0.0.10;
        }
    }
}
routing { table main { } }
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	vx := cfg.Bridges["lan"].VXLAN
	if vx == nil || vx.VNI != 100 || vx.Local != netip.MustParseAddr("10.0.0.1") || len(vx.Remotes) != 2 {
		t.Fatalf("vxlan not parsed: %+v", vx)
	}
	text := Print(cfg)
	cfg2, err := Parse("canon", text)
	if err != nil || Print(cfg2) != text {
		t.Fatalf("round trip unstable:\n%s", text)
	}
	// typed-JSON REST surface: decode (DisallowUnknownFields) -> normalized print.
	js, _ := json.Marshal(cfg)
	var jc Config
	dec := json.NewDecoder(bytes.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&jc); err != nil {
		t.Fatalf("typed-JSON decode: %v", err)
	}
	if Print(&jc) != text {
		t.Fatalf("JSON round trip diverged from canonical text")
	}

	// Clone deep-copies remotes.
	cl := cfg.Clone()
	cl.Bridges["lan"].VXLAN.Remotes[0] = netip.MustParseAddr("1.1.1.1")
	if cfg.Bridges["lan"].VXLAN.Remotes[0] == netip.MustParseAddr("1.1.1.1") {
		t.Fatal("Clone aliases vxlan remotes")
	}

	// rejection matrix.
	bad := func(mut, want string) {
		t.Helper()
		s := strings.Replace(src, mut[:strings.Index(mut, "=>")], mut[strings.Index(mut, "=>")+2:], 1)
		c, err := Parse("t", s)
		if err != nil {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("mut %q: parse err %v, want %q", mut, err, want)
			}
			return
		}
		if err := Validate(c.Effective()); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("mut %q: got %v, want %q", mut, err, want)
		}
	}
	bad("vni 100;=>vni 16777216;", "out of range")
	bad("local 10.0.0.1;=>local 10.9.9.9;", "not a configured interface address")
	bad("remote 10.0.0.10;=>remote 10.0.0.9;", "duplicate vxlan remote")
	bad("remote 10.0.0.9;=>remote 10.0.0.1;", "is the local VTEP")
	bad("remote 10.0.0.9;\n            remote 10.0.0.10;=>", "at least one remote")
}

// TestGREConfigParsePrintValidate: a GRE tunnel interface + tunnel-egress routes
// parse, validate, and survive a print/parse round trip; bad shapes are rejected.
func TestGREConfigParsePrintValidate(t *testing.T) {
	src := `interfaces {
    eth1 { driver afpacket; address 10.0.0.1/24; }
    gre0 {
        tunnel { source 10.0.0.1; destination 10.0.0.9; key 4242; sequence; }
    }
}
routing {
    table main {
        route 10.0.0.9/32 { next-hop 10.0.0.2; }
        route 192.168.2.0/24 { tunnel gre0; }
        route 2001:db8:2::/64 { tunnel gre0; }
    }
    neighbor 10.0.0.2 02:00:00:00:00:02;
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if tn := cfg.Interfaces["gre0"].Tunnel; tn == nil || tn.Source != netip.MustParseAddr("10.0.0.1") || tn.Key == nil || *tn.Key != 4242 || !tn.Sequence {
		t.Fatalf("tunnel not parsed: %+v", tn)
	}
	if cfg.Routing.Tables["main"].Routes[netip.MustParsePrefix("192.168.2.0/24")].Tunnel != "gre0" {
		t.Fatal("tunnel route not parsed")
	}
	text := Print(cfg)
	if cfg2, err := Parse("c", text); err != nil || Print(cfg2) != text {
		t.Fatalf("round trip unstable:\n%s", text)
	}
	// typed-JSON REST surface.
	js, _ := json.Marshal(cfg)
	var jc Config
	dec := json.NewDecoder(bytes.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&jc); err != nil || Print(&jc) != text {
		t.Fatalf("JSON round trip: %v", err)
	}

	bad := func(mut, want string) {
		t.Helper()
		s := strings.Replace(src, mut[:strings.Index(mut, "=>")], mut[strings.Index(mut, "=>")+2:], 1)
		c, err := Parse("t", s)
		if err != nil {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("mut %q: parse err %v, want %q", mut, err, want)
			}
			return
		}
		if err := Validate(c.Effective()); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("mut %q: got %v, want %q", mut, err, want)
		}
	}
	bad("source 10.0.0.1;=>source 10.9.9.9;", "not a configured interface address")
	bad("tunnel gre0;=>tunnel nope;", "not a GRE or wireguard tunnel interface")
	bad("route 192.168.2.0/24 { tunnel gre0; }=>route 192.168.2.0/24 { tunnel gre0; next-hop 10.0.0.2; }", "mutually exclusive")
}

// TestGRE6ConfigUnderlay: a GRE tunnel over an IPv6 underlay validates (both
// endpoints v6, source a local address); a mixed-family underlay is rejected.
func TestGRE6ConfigUnderlay(t *testing.T) {
	src := `interfaces {
    eth1 { driver afpacket; address 2001:db8:ff::1/64; }
    gre0 { tunnel { source 2001:db8:ff::1; destination 2001:db8:ff::9; } }
}
routing {
    table main {
        route 2001:db8:ff::9/128 { next-hop 2001:db8:ff::2; }
        route 192.168.2.0/24 { tunnel gre0; }
        route 2001:db8:2::/64 { tunnel gre0; }
    }
    neighbor 2001:db8:ff::2 02:00:00:00:00:02;
}
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate v6 underlay: %v", err)
	}
	if tn := cfg.Interfaces["gre0"].Tunnel; tn == nil || !tn.Source.Is6() || !tn.Destination.Is6() {
		t.Fatalf("v6 tunnel not parsed: %+v", tn)
	}
	// mixed-family endpoints must be rejected.
	bad := `interfaces {
    eth1 { driver afpacket; address 10.0.0.1/24; }
    gre0 { tunnel { source 10.0.0.1; destination 2001:db8::9; } }
}`
	bc, err := Parse("b", bad)
	if err != nil {
		t.Fatalf("parse mixed: %v", err)
	}
	if err := Validate(bc.Effective()); err == nil || !strings.Contains(err.Error(), "both be IPv4 or both be IPv6") {
		t.Fatalf("mixed-family tunnel: got %v, want rejection", err)
	}
}

// TestLoopbackConfig: a loopback interface pair parses, validates, round-trips,
// and bad shapes are rejected.
func TestLoopbackConfig(t *testing.T) {
	src := `interfaces {
    loop0 {
        loopback { peer loop1; }
        table red;
        address 10.0.0.1/31;
    }
    loop1 {
        loopback { peer loop0; }
        table blue;
        address 10.0.0.2/31;
    }
    eth0 { driver afpacket; address 192.168.0.1/24; }
}
routing { table red { } table blue { } }
`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if lb := cfg.Interfaces["loop0"].Loopback; lb == nil || lb.Peer != "loop1" {
		t.Fatalf("loopback not parsed: %+v", lb)
	}
	text := Print(cfg)
	if c2, err := Parse("c", text); err != nil || Print(c2) != text {
		t.Fatalf("round trip unstable:\n%s", text)
	}
	bad := func(mut, want string) {
		t.Helper()
		c, err := Parse("t", strings.Replace(src, mut[:strings.Index(mut, "=>")], mut[strings.Index(mut, "=>")+2:], 1))
		if err == nil {
			err = Validate(c.Effective())
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("mut %q: got %v, want %q", mut, err, want)
		}
	}
	bad("peer loop1;=>peer nope;", "not a loopback interface")
	bad("loopback { peer loop1; }\n        table red;=>loopback { peer loop1; } driver afpacket;", "takes no driver")
}

// Regression: egress-acl on a GRE tunnel or loopback must be rejected (its
// egress recirculates and bypasses the output ACL arc — a silent no-op otherwise).
func TestRejectEgressACLOnVirtualInterface(t *testing.T) {
	base := `acl { filter f { term x { action deny; } default-action permit; } }
interfaces {
  eth0 { driver afpacket; address 10.0.0.1/24; }
  %s
}
routing { table main { } }
`
	cases := map[string]string{
		"gre":  `gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; } egress-acl [ f ]; }`,
		"loop": `loop0 { loopback { peer loop1; } address 10.9.0.1/31; egress-acl [ f ]; } loop1 { loopback { peer loop0; } address 10.9.0.2/31; }`,
	}
	for name, ifc := range cases {
		cfg, err := Parse("t", fmt.Sprintf(base, ifc))
		if err == nil {
			err = Validate(cfg.Effective())
		}
		if err == nil || !strings.Contains(err.Error(), "egress-acl is not supported") {
			t.Fatalf("%s: expected egress-acl rejection, got %v", name, err)
		}
		// ingress-acl on the same interface must still be accepted
		cfg2, err2 := Parse("t", fmt.Sprintf(base, strings.Replace(ifc, "egress-acl", "ingress-acl", 1)))
		if err2 == nil {
			err2 = Validate(cfg2.Effective())
		}
		if err2 != nil {
			t.Fatalf("%s: ingress-acl should be allowed, got %v", name, err2)
		}
	}
}

// Regression: nat on a bridged VLAN subinterface must be rejected (frames go to
// l2-input and never reach nat44 — previously accepted as a silent no-op).
func TestRejectNATOnBridgedSubif(t *testing.T) {
	src := `bridge-domains { lan { } }
interfaces { eno2 { driver afpacket;
  vlan 10 { bridge-domain lan; nat inside; }
  vlan 20 { address 10.0.0.1/24; nat outside; } } }
nat { masquerade m { from 10.1.0.0/24; to 10.0.0.1; } }
routing { table main { } }
`
	cfg, err := Parse("t", src)
	if err == nil {
		err = Validate(cfg.Effective())
	}
	if err == nil || !strings.Contains(err.Error(), "nat requires a routed") {
		t.Fatalf("expected bridged-subif nat rejection, got %v", err)
	}
}
