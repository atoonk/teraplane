package config

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// TestBGPConfigRoundTrip parses a routing { bgp { ... } } block, validates it,
// and confirms Print(Parse(Print(c))) is stable and the model is populated.
func TestBGPConfigRoundTrip(t *testing.T) {
	in := `system { hostname r; }
interfaces { eno2 { driver afpacket; address 192.168.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 192.168.0.1;
        neighbor 192.168.0.2 { peer-as 65002; }
        neighbor 192.168.0.3 { peer-as 65003; }
    }
}
`
	c, err := Parse("t", in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	bg := c.Routing.BGP
	if bg == nil || bg.LocalAS != 65001 || bg.RouterID.String() != "192.168.0.1" || len(bg.Neighbors) != 2 {
		t.Fatalf("model not populated: %+v", bg)
	}
	out := Print(c)
	c2, err := Parse("t2", out)
	if err != nil {
		t.Fatalf("reparse of printed config: %v\n%s", err, out)
	}
	if Print(c2) != out {
		t.Fatalf("round-trip not stable:\n%s", out)
	}
}

// TestBGPRemovePrivateAS round-trips the per-neighbor remove-private-as option
// (braces + set-path), checks the model, and rejects a bad mode.
func TestBGPRemovePrivateAS(t *testing.T) {
	in := `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { }
    bgp { local-as 65000; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.2 { peer-as 65003; import accept-all; export accept-all; remove-private-as replace; }
        neighbor 10.0.0.3 { peer-as 65004; import accept-all; export accept-all; remove-private-as; }
    } }`
	c, err := Parse("t", in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got := c.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")].RemovePrivateAS; got != "replace" {
		t.Errorf("neighbor .2 remove-private-as: got %q want replace", got)
	}
	if got := c.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.3")].RemovePrivateAS; got != "all" {
		t.Errorf("neighbor .3 bare remove-private-as: got %q want all", got)
	}
	// Round-trip stable (bare form normalizes to `remove-private-as all;`).
	out := Print(c)
	c2, err := Parse("t2", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("round-trip not stable:\n%s", out)
	}
	if !contains(out, "remove-private-as replace;") || !contains(out, "remove-private-as all;") {
		t.Errorf("printed config missing remove-private-as:\n%s", out)
	}

	// Set-path parity.
	base := `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { }
    bgp { local-as 65000; router-id 10.0.0.1; neighbor 10.0.0.2 { peer-as 65003; } } }`
	sc, _ := Parse("t", base)
	if err := ApplySet(sc, "set routing bgp neighbor 10.0.0.2 remove-private-as replace"); err != nil {
		t.Fatalf("set remove-private-as: %v", err)
	}
	if got := sc.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")].RemovePrivateAS; got != "replace" {
		t.Errorf("set-path remove-private-as: got %q want replace", got)
	}
	if err := ApplySet(sc, "delete routing bgp neighbor 10.0.0.2 remove-private-as"); err != nil {
		t.Fatalf("delete remove-private-as: %v", err)
	}
	if got := sc.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")].RemovePrivateAS; got != "" {
		t.Errorf("after delete: got %q want empty", got)
	}

	// A bad mode is rejected at parse.
	if _, err := Parse("t", strings.Replace(in, "remove-private-as replace", "remove-private-as bogus", 1)); err == nil {
		t.Errorf("remove-private-as bogus should be a parse error")
	}
}

// TestBGPFilterPolicyActions round-trips as-path match + local-pref / as-prepend
// set actions, and checks the model.
func TestBGPFilterPolicyActions(t *testing.T) {
	in := `system { hostname r; }
interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter cust-in {
            deny as-path "_174_";
            permit 192.0.2.0/24 orlonger then { local-pref 200; }
            permit 0.0.0.0/0 orlonger;
        }
        filter to-peer {
            permit 203.0.113.0/24 then { as-prepend 65001 65001; }
        }
        neighbor 10.0.0.2 { peer-as 65002; import cust-in; export to-peer; }
    }
}
`
	c, err := Parse("t", in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	f := c.Routing.BGP.Filters["cust-in"]
	if f == nil || len(f.Rules) != 3 {
		t.Fatalf("cust-in: %+v", f)
	}
	if f.Rules[0].Action != "deny" || f.Rules[0].AsPath != "_174_" {
		t.Errorf("as-path rule: %+v", f.Rules[0])
	}
	if !f.Rules[1].HasLocalPref || f.Rules[1].LocalPref != 200 || f.Rules[1].Match != "orlonger" {
		t.Errorf("local-pref rule: %+v", f.Rules[1])
	}
	if p := c.Routing.BGP.Filters["to-peer"].Rules[0]; p.PrependAS != 65001 || p.PrependN != 2 {
		t.Errorf("as-prepend rule: %+v", p)
	}
	out := Print(c)
	c2, err := Parse("t2", out)
	if err != nil {
		t.Fatalf("reparse of printed config: %v\n%s", err, out)
	}
	if Print(c2) != out {
		t.Fatalf("round-trip not stable:\n%s", out)
	}
}

// TestBGPFilterLocalPrefZeroRejected rejects `local-pref 0` (the speaker treats 0
// as "unset", so the set action would silently do nothing).
func TestBGPFilterLocalPrefZeroRejected(t *testing.T) {
	cfg := `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { }
    bgp { local-as 1; router-id 10.0.0.1; filter f { permit 0.0.0.0/0 orlonger then { local-pref 0; } }
        neighbor 10.0.0.2 { peer-as 2; import f; }
    } }`
	c, err := Parse("t", cfg)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c.Effective()); err == nil || !contains(err.Error(), "local-pref 0 is not supported") {
		t.Errorf("local-pref 0 should be rejected, got: %v", err)
	}
	// A nonzero low value is fine.
	c, _ = Parse("t", strings.Replace(cfg, "local-pref 0", "local-pref 50", 1))
	if err := Validate(c.Effective()); err != nil {
		t.Errorf("local-pref 50 should validate, got: %v", err)
	}
}

// TestBGPFilterSetPath builds the same filters as TestBGPFilterPolicyActions but
// via the imperative `set` path (CLI / API PATCH), and confirms parity: the model
// is identical to the braces-config form.
func TestBGPFilterSetPath(t *testing.T) {
	base := `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { }
    bgp { local-as 65001; router-id 10.0.0.1; neighbor 10.0.0.2 { peer-as 65002; import cust-in; export to-peer; }
    } }`
	c, err := Parse("t", base)
	if err != nil {
		t.Fatalf("parse base: %v", err)
	}
	for _, line := range []string{
		`set routing bgp filter cust-in deny as-path _174_`,
		`set routing bgp filter cust-in permit 192.0.2.0/24 orlonger local-pref 200`,
		`set routing bgp filter cust-in permit 0.0.0.0/0 orlonger`,
		`set routing bgp filter to-peer permit 203.0.113.0/24 as-prepend 65001 65001`,
	} {
		if err := ApplySet(c, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	f := c.Routing.BGP.Filters["cust-in"]
	if f == nil || len(f.Rules) != 3 {
		t.Fatalf("cust-in: %+v", f)
	}
	if f.Rules[0].AsPath != "_174_" || f.Rules[0].Action != "deny" {
		t.Errorf("as-path rule: %+v", f.Rules[0])
	}
	if !f.Rules[1].HasLocalPref || f.Rules[1].LocalPref != 200 || f.Rules[1].Match != "orlonger" {
		t.Errorf("local-pref rule: %+v", f.Rules[1])
	}
	if p := c.Routing.BGP.Filters["to-peer"].Rules[0]; p.PrependAS != 65001 || p.PrependN != 2 {
		t.Errorf("as-prepend rule: %+v", p)
	}
	// Deleting the whole filter works.
	if err := ApplySet(c, "delete routing bgp filter to-peer"); err != nil {
		t.Fatalf("delete filter: %v", err)
	}
	if c.Routing.BGP.Filters["to-peer"] != nil {
		t.Errorf("filter to-peer not deleted")
	}
}

// TestBGPValidation rejects malformed BGP blocks.
func TestBGPValidation(t *testing.T) {
	base := "interfaces { eno2 { driver afpacket; address 192.168.0.1/24; } }\nrouting { "
	bad := map[string]string{
		base + `bgp { router-id 192.168.0.1; } }`:                                                             "local-as is required",
		base + `bgp { local-as 1; } }`:                                                                        "router-id is required",
		base + `bgp { local-as 1; router-id 192.168.0.1; neighbor 192.168.0.2 { } } }`:                        "peer-as is required",
		base + `bgp { local-as 1; router-id 192.168.0.1; neighbor 192.168.0.2 { peer-as 2; table nope; } } }`: `table "nope" does not exist`,
	}
	for cfg, want := range bad {
		c, err := Parse("t", cfg)
		if err != nil { // some are parse errors, that's fine too
			continue
		}
		err = Validate(c.Effective())
		if err == nil || !contains(err.Error(), want) {
			t.Errorf("config %q: got err %v, want containing %q", cfg, err, want)
		}
	}
}

// TestBGPDiff confirms Diff emits a single non-restart KindBGP change on
// enable/modify/disable of the bgp block.
func TestBGPDiff(t *testing.T) {
	noBGP := "interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n"
	withBGP := "interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }\n" +
		"routing { table main { } bgp { local-as 1; router-id 10.0.0.1; neighbor 10.0.0.2 { peer-as 2; } } }\n"

	off, _ := Parse("t", noBGP)
	on, _ := Parse("t", withBGP)

	find := func(cs []Change) *Change {
		for i := range cs {
			if cs[i].Kind == KindBGP {
				return &cs[i]
			}
		}
		return nil
	}

	// enable
	c := find(Diff(off.Effective(), on.Effective()))
	if c == nil || c.Verb != Add || c.PortRestart {
		t.Fatalf("enable BGP: want non-restart Add, got %+v", c)
	}
	// modify (add a neighbor)
	on2, _ := Parse("t", "interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }\n"+
		"routing { table main { } bgp { local-as 1; router-id 10.0.0.1; "+
		"neighbor 10.0.0.2 { peer-as 2; } neighbor 10.0.0.3 { peer-as 3; } } }\n")
	c = find(Diff(on.Effective(), on2.Effective()))
	if c == nil || c.Verb != Modify {
		t.Fatalf("modify BGP: want Modify, got %+v", c)
	}
	// disable
	c = find(Diff(on.Effective(), off.Effective()))
	if c == nil || c.Verb != Delete {
		t.Fatalf("disable BGP: want Delete, got %+v", c)
	}
	// no change -> no KindBGP change
	if c := find(Diff(on.Effective(), on.Effective())); c != nil {
		t.Fatalf("unchanged BGP should emit no change, got %+v", c)
	}
}

// TestBGPNeighborTableReachability rejects a neighbor bound to a table it is not
// reachable in (directly connected in a different table), and accepts the matching
// binding and a multihop peer (not directly connected anywhere).
func TestBGPNeighborTableReachability(t *testing.T) {
	base := `interfaces {
    eth0 { driver afpacket; table blue; address 10.1.0.1/24; }
    eth1 { driver afpacket; table red;  address 10.2.0.1/24; }
}
routing {
    table main { } table blue { } table red { }
    bgp { local-as 1; router-id 10.1.0.1; `
	reject := func(nbr string) string { return base + nbr + "\n} }" }

	// peer on a blue interface but bound to red -> rejected
	c, _ := Parse("t", reject(`neighbor 10.1.0.2 { peer-as 2; table red; }`))
	if err := Validate(c.Effective()); err == nil || !contains(err.Error(), "not reachable in table") {
		t.Errorf("mismatched table should be rejected, got: %v", err)
	}
	// matching binding -> accepted
	c, _ = Parse("t", reject(`neighbor 10.1.0.2 { peer-as 2; table blue; }`))
	if err := Validate(c.Effective()); err != nil {
		t.Errorf("matching table should validate, got: %v", err)
	}
	// multihop peer (not directly connected) with a router-owned local-address -> accepted
	c, _ = Parse("t", reject(`neighbor 203.0.113.9 { peer-as 2; table red; local-address 10.2.0.1; }`))
	if err := Validate(c.Effective()); err != nil {
		t.Errorf("multihop peer with a local-address should validate, got: %v", err)
	}
}

// TestBGPNeighborSource: a directly-connected neighbor is auto-sourced from the
// router's address on its own link (no local-address needed); a multihop neighbor
// with no local-address in its table has no source and is rejected until a
// per-neighbor `local-address` is added.
func TestBGPNeighborSource(t *testing.T) {
	base := `interfaces {
    eth0 { driver afpacket; table main; address 10.0.0.1/24; }
    eth1 { driver afpacket; table red;  address 10.2.0.1/24; }
}
routing {
    table main { } table red { }
    bgp { local-as 1; router-id 10.0.0.1;
`
	// directly-connected neighbor in red -> auto-sourced, valid.
	c, _ := Parse("t", base+`        neighbor 10.2.0.2 { peer-as 2; table red; }`+"\n} }")
	if err := Validate(c.Effective()); err != nil {
		t.Errorf("directly-connected neighbor should auto-source without a local-address, got: %v", err)
	}
	// multihop neighbor in red, no local-address -> no source -> rejected.
	c, _ = Parse("t", base+`        neighbor 203.0.113.9 { peer-as 2; table red; }`+"\n} }")
	if err := Validate(c.Effective()); err == nil || !contains(err.Error(), "no local-address set") {
		t.Errorf("multihop neighbor with no local-address should be rejected, got: %v", err)
	}
	// multihop neighbor in red WITH a router-owned local-address -> valid.
	c, _ = Parse("t", base+`        neighbor 203.0.113.9 { peer-as 2; table red; local-address 10.2.0.1; }`+"\n} }")
	if err := Validate(c.Effective()); err != nil {
		t.Errorf("multihop neighbor with a local-address should validate, got: %v", err)
	}
	// local-address that is not a router-owned address -> rejected.
	c, _ = Parse("t", base+`        neighbor 203.0.113.9 { peer-as 2; table red; local-address 10.9.9.9; }`+"\n} }")
	if err := Validate(c.Effective()); err == nil || !contains(err.Error(), "not a configured interface address") {
		t.Errorf("local-address not owned by the router should be rejected, got: %v", err)
	}
}

// TestBGPNeighborTable round-trips a per-neighbor `table` (VRF) binding and
// confirms it validates against a declared table.
func TestBGPNeighborTable(t *testing.T) {
	in := `system { hostname r; }
interfaces {
    eno2 { driver afpacket; table red; address 10.0.0.1/24; }
}
routing {
    table main { }
    table red { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        neighbor 10.0.0.2 { peer-as 65002; table red; }
    }
}
`
	c, err := Parse("t", in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	n := c.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")]
	if n == nil || n.Table != "red" {
		t.Fatalf("neighbor table not parsed: %+v", n)
	}
	out := Print(c)
	if !contains(out, "table red;") {
		t.Fatalf("printed form missing table:\n%s", out)
	}
	c2, err := Parse("t2", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("round-trip not stable:\n%s", out)
	}
}

// TestBGPSetPath builds a bgp block imperatively (set), edits it, and removes
// pieces (delete), checking the model and that the result round-trips.
func TestBGPSetPath(t *testing.T) {
	c := New()
	must := func(line string) {
		t.Helper()
		if err := ApplySet(c, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	must("set routing bgp local-as 65001")
	must("set routing bgp router-id 10.0.0.1")
	must("set routing bgp neighbor 10.0.0.2 peer-as 65002")
	must("set routing table blue")
	must("set routing bgp neighbor 10.0.0.3 peer-as 65003")
	must("set routing bgp neighbor 10.0.0.3 table blue")

	bg := c.Routing.BGP
	if bg == nil || bg.LocalAS != 65001 || bg.RouterID.String() != "10.0.0.1" || len(bg.Neighbors) != 2 {
		t.Fatalf("model not built: %+v", bg)
	}
	if n := bg.Neighbors[netip.MustParseAddr("10.0.0.3")]; n == nil || n.PeerAS != 65003 || n.Table != "blue" {
		t.Fatalf("neighbor .3 wrong: %+v", n)
	}

	// round-trips through the printer
	out := Print(c)
	c2, err := Parse("t", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("round-trip unstable after set:\n%s\nerr=%v", out, err)
	}

	// clear a neighbor's table (-> main), change an AS, drop a neighbor
	must("delete routing bgp neighbor 10.0.0.3 table")
	if bg.Neighbors[netip.MustParseAddr("10.0.0.3")].Table != "" {
		t.Fatal("table not cleared to main")
	}
	must("set routing bgp neighbor 10.0.0.2 peer-as 65999")
	if bg.Neighbors[netip.MustParseAddr("10.0.0.2")].PeerAS != 65999 {
		t.Fatal("peer-as not updated")
	}
	must("delete routing bgp neighbor 10.0.0.3")
	if len(bg.Neighbors) != 1 {
		t.Fatalf("neighbor not deleted: %d left", len(bg.Neighbors))
	}

	// delete the whole block
	must("delete routing bgp")
	if c.Routing.BGP != nil {
		t.Fatal("bgp block not removed")
	}

	// error cases
	for _, bad := range []string{
		"set routing bgp local-as 0",
		"set routing bgp router-id 2001:db8::1",
		"set routing bgp neighbor bogus peer-as 1",
		"set routing bgp neighbor 10.0.0.9 peer-as 0",
		"set routing bgp what",
	} {
		if err := ApplySet(New(), bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

// TestBGPFilters round-trips named filters + import/export references and
// redistribution, and validates undefined-filter and bad-redistribute rejects.
func TestBGPFilters(t *testing.T) {
	in := `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        redistribute connected;
        redistribute static;
        filter no-rfc1918 {
            deny 10.0.0.0/8;
            permit 0.0.0.0/0;
        }
        filter mine {
            permit 192.0.2.0/24;
        }
        neighbor 10.0.0.2 {
            peer-as 65002;
            import no-rfc1918;
            export mine;
        }
        neighbor 10.0.0.3 {
            peer-as 65003;
            import [ no-rfc1918 mine ];
        }
    }
}
`
	c, err := Parse("t", in)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatal(err)
	}
	bg := c.Routing.BGP
	if len(bg.Filters) != 2 || len(bg.Filters["no-rfc1918"].Rules) != 2 {
		t.Fatalf("filters not parsed: %+v", bg.Filters)
	}
	if len(bg.Redistribute) != 2 || bg.Redistribute[0] != "connected" || bg.Redistribute[1] != "static" {
		t.Fatalf("redistribute not parsed/sorted: %v", bg.Redistribute)
	}
	n2 := bg.Neighbors[netip.MustParseAddr("10.0.0.2")]
	if len(n2.Import) != 1 || n2.Import[0] != "no-rfc1918" || len(n2.Export) != 1 || n2.Export[0] != "mine" {
		t.Fatalf("neighbor refs wrong: %+v", n2)
	}
	n3 := bg.Neighbors[netip.MustParseAddr("10.0.0.3")]
	if len(n3.Import) != 2 || n3.Import[1] != "mine" {
		t.Fatalf("neighbor list ref wrong: %+v", n3)
	}
	out := Print(c)
	c2, err := Parse("t2", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("filter round-trip unstable:\n%s\nerr=%v", out, err)
	}

	// undefined filter reference rejected
	bad, _ := Parse("t", `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } bgp { local-as 1; router-id 10.0.0.1; neighbor 10.0.0.2 { peer-as 2; import nope; } } }`)
	if err := Validate(bad.Effective()); err == nil || !contains(err.Error(), `filter "nope" is not defined`) {
		t.Errorf("undefined filter should be rejected, got: %v", err)
	}
	// bad redistribute kind rejected
	bad2, _ := Parse("t", `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } bgp { local-as 1; router-id 10.0.0.1; redistribute ospf; } }`)
	if err := Validate(bad2.Effective()); err == nil || !contains(err.Error(), "redistribute") {
		t.Errorf("bad redistribute should be rejected, got: %v", err)
	}
}

// TestBGPSetPathFilters exercises set/delete of redistribute, named filters, and
// neighbor import/export references.
func TestBGPSetPathFilters(t *testing.T) {
	c := New()
	must := func(line string) {
		t.Helper()
		if err := ApplySet(c, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	must("set routing bgp local-as 65001")
	must("set routing bgp router-id 10.0.0.1")
	must("set routing bgp redistribute static")
	must("set routing bgp redistribute connected")
	must("set routing bgp filter mine permit 203.0.113.0/24")
	must("set routing bgp filter mine deny 0.0.0.0/0")
	must("set routing bgp neighbor 10.0.0.2 peer-as 65002")
	must("set routing bgp neighbor 10.0.0.2 export mine")
	must("set routing bgp neighbor 10.0.0.2 import mine")

	bg := c.Routing.BGP
	if len(bg.Redistribute) != 2 || bg.Redistribute[0] != "connected" {
		t.Fatalf("redistribute: %v", bg.Redistribute)
	}
	if len(bg.Filters["mine"].Rules) != 2 || bg.Filters["mine"].Rules[0].Action != "permit" {
		t.Fatalf("filter mine: %+v", bg.Filters["mine"])
	}
	n := bg.Neighbors[netip.MustParseAddr("10.0.0.2")]
	if len(n.Export) != 1 || n.Export[0] != "mine" || len(n.Import) != 1 {
		t.Fatalf("neighbor refs: %+v", n)
	}
	// round-trips
	out := Print(c)
	c2, err := Parse("t", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("round-trip:\n%s\nerr %v", out, err)
	}
	// deletes
	must("delete routing bgp redistribute static")
	if len(bg.Redistribute) != 1 || bg.Redistribute[0] != "connected" {
		t.Fatalf("redistribute after delete: %v", bg.Redistribute)
	}
	must("delete routing bgp neighbor 10.0.0.2 export")
	if len(n.Export) != 0 {
		t.Fatalf("export not cleared: %+v", n.Export)
	}
	must("delete routing bgp filter mine")
	if bg.Filters["mine"] != nil {
		t.Fatalf("filter not deleted")
	}
}

// TestBGPFilterLengthMatch round-trips the length keywords, checks LenBounds, and
// rejects out-of-range bounds.
func TestBGPFilterLengthMatch(t *testing.T) {
	in := `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 1; router-id 10.0.0.1; filter f {
            permit 203.0.113.0/24;
            permit 198.51.100.0/24 orlonger;
            permit 192.0.2.0/24 upto 26;
            deny 0.0.0.0/0 length 29-32;
        }
        neighbor 10.0.0.2 { peer-as 2; import f; }
    }
}
`
	c, err := Parse("t", in)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatal(err)
	}
	rules := c.Routing.BGP.Filters["f"].Rules
	want := []struct {
		match  string
		lo, hi uint8
	}{
		{"", 24, 24},         // exact
		{"orlonger", 24, 32}, // >= 24
		{"upto", 24, 26},     // [24,26]
		{"range", 29, 32},    // [29,32]
	}
	if len(rules) != 4 {
		t.Fatalf("want 4 rules, got %d", len(rules))
	}
	for i, w := range want {
		if rules[i].Match != w.match {
			t.Errorf("rule %d: match=%q want %q", i, rules[i].Match, w.match)
		}
		lo, hi := rules[i].LenBounds()
		if lo != w.lo || hi != w.hi {
			t.Errorf("rule %d: bounds=%d-%d want %d-%d", i, lo, hi, w.lo, w.hi)
		}
	}
	out := Print(c)
	if !contains(out, "orlonger") || !contains(out, "upto 26") || !contains(out, "length 29-32") {
		t.Fatalf("keywords not printed:\n%s", out)
	}
	c2, err := Parse("t2", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("length round-trip unstable:\n%s\nerr %v", out, err)
	}

	// validation: upto below the prefix length is rejected
	bad, _ := Parse("t", `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } bgp { local-as 1; router-id 10.0.0.1; filter f { permit 203.0.113.0/24 upto 20; } neighbor 10.0.0.2 { peer-as 2; import f; } } }`)
	if err := Validate(bad.Effective()); err == nil || !contains(err.Error(), "out of range") {
		t.Errorf("upto 20 on a /24 should be rejected, got: %v", err)
	}
	// validation: min > max rejected
	bad2, _ := Parse("t", `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } bgp { local-as 1; router-id 10.0.0.1; filter f { permit 0.0.0.0/0 length 30-24; } neighbor 10.0.0.2 { peer-as 2; import f; } } }`)
	if err := Validate(bad2.Effective()); err == nil || !contains(err.Error(), "min > max") {
		t.Errorf("length 30-24 should be rejected, got: %v", err)
	}
}

// TestBGPAsPathRegexIsValidated: an as-path regex that does not compile must be
// refused at validation, not accepted and then quietly dropped.
//
// gobgp compiles it when the filter is installed; a regex it rejects takes the
// whole rule out of the policy chain, and the commit still succeeds. For a `deny`
// rule that means routes the operator believes are blocked are accepted, with one
// warning in the log and the rule still showing in `show config`.
func TestBGPAsPathRegexIsValidated(t *testing.T) {
	conf := func(re string) string {
		return `system { hostname r; }
interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter cust-in {
            deny as-path "` + re + `";
            permit 0.0.0.0/0 orlonger;
        }
        neighbor 10.0.0.2 { peer-as 65002; import cust-in; }
    }
}
`
	}
	for _, re := range []string{`_174_`, `^65001_`, `_(174|3356)_`, `65001$`} {
		c, err := Parse("t", conf(re))
		if err != nil {
			t.Fatalf("parse %q: %v", re, err)
		}
		if err := Validate(c.Effective()); err != nil {
			t.Errorf("as-path %q rejected but it is a valid regex: %v", re, err)
		}
	}
	// `*` with nothing to repeat, an unclosed group, and `[_]` -- which compiles
	// on its own but not after gobgp substitutes for the underscore.
	for _, re := range []string{`*_174_`, `(65001`, `[_]`} {
		c, err := Parse("t", conf(re))
		if err != nil {
			continue // rejected even earlier, which is fine
		}
		if err := Validate(c.Effective()); err == nil {
			t.Errorf("as-path %q accepted: the speaker cannot compile it, so the rule "+
				"is dropped from the filter chain and the deny never denies", re)
		}
	}
}

// bgpFilterConf builds a config whose single filter holds the given rule lines
// and whose neighbor imports it, for the warning/validation tests below.
func bgpFilterConf(rules string, neighbor string) string {
	if neighbor == "" {
		neighbor = "neighbor 10.0.0.2 { peer-as 65002; import f; export f; }"
	}
	return `system { hostname r; }
interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter f {
` + rules + `
        }
        ` + neighbor + `
    }
}
`
}

// TestBGPSetActionsPermitOnlyIsValidated: set actions on a deny rule are refused
// by validation, not only by the two parsers.
//
// The rule lived in parse.go and setpath.go and in neither of the places every
// config path funnels through, so a rule reaching the model by any other route
// (a JSON candidate, a future API) would install a deny carrying a local-pref.
func TestBGPSetActionsPermitOnlyIsValidated(t *testing.T) {
	c, err := Parse("t", bgpFilterConf(`            permit 10.0.0.0/8;`, ""))
	if err != nil {
		t.Fatal(err)
	}
	// Reach past the parsers, the way a non-parser path would.
	c.Routing.BGP.Filters["f"].Rules[0].Action = "deny"
	c.Routing.BGP.Filters["f"].Rules[0].HasLocalPref = true
	c.Routing.BGP.Filters["f"].Rules[0].LocalPref = 200
	if err := Validate(c.Effective()); err == nil {
		t.Fatal("a deny rule carrying a set action passed validation")
	}
}

// TestBGPAsPrependIsBounded: PrependN is a uint8, so a longer list would wrap --
// 300 prepends silently becoming 44. A traffic-engineering knob that does
// something other than what is written is refused instead.
func TestBGPAsPrependIsBounded(t *testing.T) {
	many := "            permit 10.0.0.0/8 then { as-prepend"
	for i := 0; i < 256; i++ {
		many += " 65001"
	}
	many += "; }"
	if _, err := Parse("t", bgpFilterConf(many, "")); err == nil {
		t.Fatal("256 prepends parsed; PrependN wraps to 0 and the rule prepends nothing")
	}
	// The flat CLI form takes the same bound.
	c, err := Parse("t", bgpFilterConf(`            permit 10.0.0.0/8;`, ""))
	if err != nil {
		t.Fatal(err)
	}
	line := "set routing bgp filter g permit 10.0.0.0/8 as-prepend"
	for i := 0; i < 256; i++ {
		line += " 65001"
	}
	if err := ApplySetLines(c, line); err == nil {
		t.Fatal("256 prepends accepted through set-path")
	}
}

// TestBGPFilterWarnings covers the silent-by-construction configurations:
// default-deny means the mistakes below are all legal, committable, and
// invisible until an operator wonders where their routes went.
func TestBGPFilterWarnings(t *testing.T) {
	cases := []struct {
		name     string
		conf     string
		want     string
		wantNone bool
	}{
		{
			name: "empty filter denies everything",
			conf: bgpFilterConf(``, ""),
			want: "has no rules",
		},
		{
			name: "neighbor with no filters is dead both ways",
			conf: bgpFilterConf(`            permit 10.0.0.0/8;`,
				"neighbor 10.0.0.2 { peer-as 65002; }"),
			want: "no import and no export filter",
		},
		{
			// Receive-only is ordinary practice, not a mistake: no warning.
			name: "neighbor with only an import filter is not warned about",
			conf: bgpFilterConf(`            permit 10.0.0.0/8;`,
				"neighbor 10.0.0.2 { peer-as 65002; import f; }"),
			want: "no import and no export", wantNone: true,
		},
		{
			name: "local-pref exported to an eBGP peer is stripped",
			conf: bgpFilterConf(`            permit 10.0.0.0/8 then { local-pref 200; }`, ""),
			want: "stripped from the advertisement",
		},
		{
			name: "a deny behind a covering permit can never fire",
			conf: bgpFilterConf(`            permit 0.0.0.0/0 orlonger;
            deny 10.0.0.0/8 orlonger;`, ""),
			want: "can never match",
		},
		{
			name: "a rule behind an exact permit is NOT shadowed",
			conf: bgpFilterConf(`            permit 10.0.0.0/8;
            deny 10.0.0.0/8 orlonger;`, ""),
			want: "can never match", wantNone: true,
		},
		{
			name: "a narrower earlier rule does NOT shadow a wider one",
			conf: bgpFilterConf(`            deny 10.1.0.0/16 orlonger;
            permit 10.0.0.0/8 orlonger;`, ""),
			want: "can never match", wantNone: true,
		},
		{
			name: "an as-path rule does NOT shadow a prefix rule",
			conf: bgpFilterConf(`            deny as-path "_174_";
            permit 0.0.0.0/0 orlonger;`, ""),
			want: "can never match", wantNone: true,
		},
		{
			name: "a v6 rule does NOT shadow a v4 rule",
			conf: bgpFilterConf(`            permit ::/0 orlonger;
            deny 10.0.0.0/8 orlonger;`, ""),
			want: "can never match", wantNone: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.conf)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			eff := c.Effective()
			if err := Validate(eff); err != nil {
				t.Fatalf("validate: %v", err)
			}
			var got string
			for _, w := range Warnings(eff) {
				if strings.Contains(w, tc.want) {
					got = w
				}
			}
			if tc.wantNone && got != "" {
				t.Fatalf("false positive: %q", got)
			}
			if !tc.wantNone && got == "" {
				t.Fatalf("no warning containing %q; got %v", tc.want, Warnings(eff))
			}
		})
	}
}

// TestBGPDefaultRouteOnlyWarns: `permit 0.0.0.0/0` is the DEFAULT ROUTE, not
// every route, because the match keyword defaults to `exact`. It is legal and
// occasionally meant, so it warns rather than failing -- but it must warn,
// because the filter is usually named accept-all, one route does arrive, and
// every "is the session working" check therefore passes.
func TestBGPDefaultRouteOnlyWarns(t *testing.T) {
	for _, tc := range []struct {
		name, rule string
		want       bool
	}{
		{"bare v4 default", `            permit 0.0.0.0/0;`, true},
		{"bare v6 default", `            permit ::/0;`, true},
		{"deny form too", `            deny 0.0.0.0/0;`, true},
		{"orlonger is the real accept-all", `            permit 0.0.0.0/0 orlonger;`, false},
		{"an ordinary exact prefix is not this mistake", `            permit 10.0.0.0/8;`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", bgpFilterConf(tc.rule, ""))
			if err != nil {
				t.Fatal(err)
			}
			eff := c.Effective()
			if err := Validate(eff); err != nil {
				t.Fatalf("validate: %v", err)
			}
			var got bool
			for _, w := range Warnings(eff) {
				if strings.Contains(w, "DEFAULT ROUTE ONLY") {
					got = true
				}
			}
			if got != tc.want {
				t.Fatalf("warned=%v want %v; warnings: %v", got, tc.want, Warnings(eff))
			}
		})
	}
}

// TestBGPChainShadowWarns: `import [ a b ]` is ONE rule list -- the filters are
// concatenated and the first match across the whole chain wins -- so a catch-all
// permit in the first filter makes every rule in the second dead.
//
// Checking each filter on its own cannot see that, and it is the mistake the
// chain form invites: "martians then customer-in" is right, "accept-all then
// anything" is not, and they look identical in the config.
func TestBGPChainShadowWarns(t *testing.T) {
	conf := func(order string) string {
		return `system { hostname r; }
interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter wide { permit 0.0.0.0/0 orlonger; }
        filter narrow { deny 10.0.0.0/8 orlonger; }
        neighbor 10.0.0.2 { peer-as 65002; import [ ` + order + ` ]; export wide; }
    }
}
`
	}
	// wide first: every rule in narrow is unreachable.
	c, err := Parse("t", conf("wide narrow"))
	if err != nil {
		t.Fatal(err)
	}
	eff := c.Effective()
	if err := Validate(eff); err != nil {
		t.Fatal(err)
	}
	var warned bool
	for _, w := range Warnings(eff) {
		if strings.Contains(w, "can never match") && strings.Contains(w, "chain import") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("a catch-all permit in the first filter of a chain killed the second "+
			"filter with no warning: %v", Warnings(eff))
	}

	// narrow first: the ordinary, correct arrangement must stay quiet.
	c2, err := Parse("t", conf("narrow wide"))
	if err != nil {
		t.Fatal(err)
	}
	eff2 := c2.Effective()
	if err := Validate(eff2); err != nil {
		t.Fatal(err)
	}
	for _, w := range Warnings(eff2) {
		if strings.Contains(w, "can never match") {
			t.Fatalf("false positive on a correctly ordered chain: %s", w)
		}
	}
}

// TestBGPMaxPrefix round-trips the limit through both config forms and pins the
// validation. A prefix limit is the guard that turns a customer leaking the full
// table into one session going down instead of an outage, so the parsing has to
// be boring and exact.
func TestBGPMaxPrefix(t *testing.T) {
	conf := func(nbr string) string {
		return `system { hostname r; }
interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter f { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.2 { peer-as 65002; import f; export f; ` + nbr + ` }
    }
}
`
	}
	for _, tc := range []struct {
		name              string
		stanza            string
		max               uint32
		threshold         uint8
		warnOnly, badConf bool
	}{
		{name: "plain limit", stanza: "max-prefix 100000;", max: 100000},
		{name: "with threshold", stanza: "max-prefix 100000 threshold 75;", max: 100000, threshold: 75},
		{name: "warn only", stanza: "max-prefix 500 warn-only;", max: 500, warnOnly: true},
		{name: "both options", stanza: "max-prefix 500 threshold 90 warn-only;", max: 500, threshold: 90, warnOnly: true},
		{name: "zero is refused", stanza: "max-prefix 0;", badConf: true},
		{name: "unknown option is refused", stanza: "max-prefix 5 sometimes;", badConf: true},
		{name: "threshold over 100 is refused", stanza: "max-prefix 5 threshold 150;", badConf: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", conf(tc.stanza))
			if err != nil {
				if tc.badConf {
					return // refused at parse, which is fine
				}
				t.Fatalf("parse: %v", err)
			}
			eff := c.Effective()
			verr := Validate(eff)
			if tc.badConf {
				if verr == nil {
					t.Fatal("accepted a max-prefix stanza that should be refused")
				}
				return
			}
			if verr != nil {
				t.Fatalf("validate: %v", verr)
			}
			n := eff.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")]
			if n.MaxPrefix != tc.max || n.MaxPrefixThreshold != tc.threshold ||
				n.MaxPrefixWarnOnly != tc.warnOnly {
				t.Fatalf("got max=%d threshold=%d warnOnly=%v, want %d/%d/%v",
					n.MaxPrefix, n.MaxPrefixThreshold, n.MaxPrefixWarnOnly,
					tc.max, tc.threshold, tc.warnOnly)
			}
			// It must survive a print/parse round trip, or a commit would lose it.
			again, err := Parse("t", Print(eff))
			if err != nil {
				t.Fatalf("reparse: %v", err)
			}
			n2 := again.Effective().Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")]
			if n2.MaxPrefix != tc.max || n2.MaxPrefixThreshold != tc.threshold ||
				n2.MaxPrefixWarnOnly != tc.warnOnly {
				t.Fatalf("round trip lost it: %+v", n2)
			}
		})
	}

	// The CLI form must produce the same model as the braces form.
	c, err := Parse("t", conf(""))
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplySetLines(c, "set routing bgp neighbor 10.0.0.2 max-prefix 250 threshold 80 warn-only"); err != nil {
		t.Fatalf("set: %v", err)
	}
	n := c.Effective().Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")]
	if n.MaxPrefix != 250 || n.MaxPrefixThreshold != 80 || !n.MaxPrefixWarnOnly {
		t.Fatalf("set-path form built %+v", n)
	}
	if err := ApplySetLines(c, "delete routing bgp neighbor 10.0.0.2 max-prefix"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if n := c.Effective().Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")]; n.MaxPrefix != 0 {
		t.Fatalf("delete left %+v", n)
	}
}

// An IPv4 peer written as ::ffff:a.b.c.d is refused: to the speaker it is
// the same peer as a.b.c.d, so beside it the two would be one session.
func TestBGPNeighborMappedAddressRefused(t *testing.T) {
	base := `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { }
    bgp { local-as 1; router-id 10.0.0.1;
`
	c, err := Parse("t", base+`        neighbor 10.0.0.2 { peer-as 2; }
        neighbor ::ffff:10.0.0.2 { peer-as 2; }`+"\n} }")
	if err != nil {
		t.Fatal(err)
	}
	var ve *ValidationError
	if err := Validate(c.Effective()); !errors.As(err, &ve) || !contains(strings.Join(ve.Problems, "\n"), "write the IPv4 peer as 10.0.0.2") {
		t.Errorf("a mapped neighbor address should be refused, got: %v", err)
	}
	c, _ = Parse("t", base+`        neighbor 10.0.0.2 { peer-as 2; }`+"\n} }")
	if err := Validate(c.Effective()); err != nil {
		t.Errorf("the plain IPv4 neighbor should validate, got: %v", err)
	}
}

// A mapped neighbor is tolerated at boot, but only as far as the mapping: the
// checks every neighbor has (its filters, its table) still refuse a bad one,
// as they did before the mapping was noticed.
func TestBGPNeighborMappedAddressKeepsOtherChecksAtBoot(t *testing.T) {
	base := `interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing { table main { }
    bgp { local-as 1; router-id 10.0.0.1;
`
	c, err := Parse("t", base+`        neighbor ::ffff:10.0.0.2 { peer-as 2; local-address 10.0.0.1; import [ nosuch ]; }`+"\n} }")
	if err != nil {
		t.Fatal(err)
	}
	var ve *ValidationError
	if _, err := ValidateBoot(c.Effective()); !errors.As(err, &ve) || !contains(strings.Join(ve.Problems, "\n"), `filter "nosuch" is not defined`) {
		t.Errorf("a mapped neighbor's undefined filter should still refuse the boot, got: %v", err)
	}
}
