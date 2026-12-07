package config

import (
	"net/netip"
	"testing"
)

const mplsBase = `interfaces {
    core0 { driver afpacket; address 198.51.100.1/24; }
    core1 { driver afpacket; address 203.0.113.1/24; }
    edge0 { driver afpacket; address 192.0.2.1/24; }
}
`

// TestMPLSRoundTrip parses the full mpls surface (interface enablement, swap,
// swap-and-push, PHP, pop with table/family, ECMP with weights, labelled
// route next-hops), checks the model, and asserts the Parse(Print(c)) == c
// round-trip contract.
func TestMPLSRoundTrip(t *testing.T) {
	in := mplsBase + `routing {
    table blue { }
    table main {
        route 198.18.0.0/16 {
            next-hop 198.51.100.2 labels [ 16001 ];
            next-hop 203.0.113.2 weight 2 labels [ 16002 24001 ];
        }
        route 198.19.0.0/16 { next-hop 198.51.100.2 labels [ 17000 ]; }
    }
}
mpls {
    interface core0;
    interface core1;
    label 16001 {
        swap 16002;
        next-hop 203.0.113.2;
    }
    label 16005 {
        swap [ 17000 16002 ];
        next-hop 198.51.100.2 weight 2;
        next-hop 203.0.113.2 weight 1;
    }
    label 16010 {
        swap 3;
        next-hop 203.0.113.2;
    }
    label 16020 {
        pop;
        ipv6;
        table blue;
    }
    inactive: label 16030 {
        pop;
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
	m := c.MPLS
	if m == nil || len(m.Interfaces) != 2 || m.Interfaces[0] != "core0" {
		t.Fatalf("mpls interfaces: %+v", m)
	}
	if lr := m.Labels[16001]; len(lr.Swap) != 1 || lr.Swap[0] != 16002 || len(lr.NextHops) != 1 {
		t.Fatalf("label 16001: %+v", lr)
	}
	if lr := m.Labels[16005]; len(lr.Swap) != 2 || lr.Weights[0] != 2 || lr.Weights[1] != 1 {
		t.Fatalf("label 16005: %+v", lr)
	}
	if lr := m.Labels[16010]; len(lr.Swap) != 1 || lr.Swap[0] != 3 {
		t.Fatalf("PHP label 16010: %+v", lr)
	}
	if lr := m.Labels[16020]; !lr.Pop || lr.Payload != "ipv6" || lr.Table != "blue" {
		t.Fatalf("pop label 16020: %+v", lr)
	}
	if lr := m.Labels[16030]; !lr.Inactive {
		t.Fatalf("inactive label 16030: %+v", lr)
	}
	rt := c.Routing.Tables["main"].Routes[netip.MustParsePrefix("198.18.0.0/16")]
	if len(rt.Labels) != 2 || rt.Labels[0][0] != 16001 || len(rt.Labels[1]) != 2 || rt.Labels[1][1] != 24001 {
		t.Fatalf("route labels: %+v", rt.Labels)
	}
	if rt.Weights == nil || rt.Weights[1] != 2 {
		t.Fatalf("route weights alongside labels: %+v", rt.Weights)
	}
	// Effective() prunes the inactive label
	if eff := c.Effective(); eff.MPLS.Labels[16030] != nil {
		t.Fatal("Effective kept an inactive label")
	}
	// round-trip stability
	out := Print(c)
	c2, err := Parse("t2", out)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, out)
	}
	if Print(c2) != out {
		t.Fatalf("round-trip not stable:\n--- first ---\n%s\n--- second ---\n%s", out, Print(c2))
	}
	for _, want := range []string{"mpls {", "interface core0;", "swap [ 17000 16002 ];",
		"labels [ 16002 24001 ]", "inactive: label 16030", "swap 3;"} {
		if !contains(out, want) {
			t.Errorf("printed config missing %q:\n%s", want, out)
		}
	}
	// Clone must not alias the label slices
	cl := c.Clone()
	cl.MPLS.Labels[16005].Swap[0] = 99999
	cl.Routing.Tables["main"].Routes[netip.MustParsePrefix("198.18.0.0/16")].Labels[0][0] = 1
	if c.MPLS.Labels[16005].Swap[0] != 17000 || rt.Labels[0][0] != 16001 {
		t.Fatal("Clone aliases label slices")
	}
}

func TestMPLSValidation(t *testing.T) {
	bad := map[string]string{
		// reserved local label
		mplsBase + `mpls { label 5 { pop; } }`: "labels 0-15 are reserved",
		// swap and pop together
		mplsBase + `mpls { label 16001 { swap 16002; pop; } }`: "mutually exclusive",
		// neither swap nor pop
		mplsBase + `mpls { label 16001 { next-hop 198.51.100.2; } }`: "swap or pop is required",
		// swap without next-hop
		mplsBase + `mpls { label 16001 { swap 16002; } }`: "requires at least one next-hop",
		// pop with a next-hop
		mplsBase + `mpls { label 16001 { pop; next-hop 198.51.100.2; } }`: "pop takes no next-hop",
		// pop into a missing table
		mplsBase + `mpls { label 16001 { pop; table nosuch; } }`: "does not exist",
		// unresolvable next-hop
		mplsBase + `mpls { label 16001 { swap 16002; next-hop 100.64.9.9; } }`: "not on any connected subnet",
		// unknown interface
		mplsBase + `mpls { interface nosuch; }`: "does not exist",
		// reserved out-label in a swap
		mplsBase + `mpls { label 16001 { swap 7; next-hop 198.51.100.2; } }`: "reserved",
		// implicit-null inside a multi-label stack
		mplsBase + `mpls { label 16001 { swap [ 3 16002 ]; next-hop 198.51.100.2; } }`: "cannot appear in a multi-label swap",
		// PHP next-hop family mismatch (v4 payload, v6 next-hop)
		mplsBase + `mpls { label 16001 { swap 3; next-hop 2001:db8::2; } }`: "must match the payload family",
		// table on a swap
		mplsBase + `mpls { label 16001 { swap 16002; table main; next-hop 198.51.100.2; } }`: "table applies to pop only",
		// route: label stack too deep
		mplsBase + `routing { table main { route 198.18.0.0/16 { next-hop 198.51.100.2 labels [ 1000 1001 1002 1003 1004 1005 1006 1007 1008 ]; } } }`: "max 8",
		// route: reserved label imposed
		mplsBase + `routing { table main { route 198.18.0.0/16 { next-hop 198.51.100.2 labels [ 13 ]; } } }`: "reserved",
	}
	for cfg, want := range bad {
		c, err := Parse("t", cfg)
		if err != nil {
			t.Errorf("parse rejected (want validate to): %v", err)
			continue
		}
		err = Validate(c.Effective())
		if err == nil || !contains(err.Error(), want) {
			t.Errorf("want validation error containing %q, got: %v", want, err)
		}
	}
	// grammar-level rejections
	badParse := map[string]string{
		mplsBase + `mpls { label 9999999 { pop; } }`:                                                   "bad label",
		mplsBase + `mpls { label 16001 { swap 16002; } label 16001 { pop; } }`:                         "duplicate label",
		mplsBase + `mpls { interface core0; interface core0; }`:                                        "duplicate mpls interface",
		mplsBase + `mpls { bogus x; }`:                                                                 "unknown mpls statement",
		mplsBase + `mpls { label 16001 { bogus; } }`:                                                   "unknown label statement",
		mplsBase + `mpls { } mpls { }`:                                                                 "duplicate mpls block",
		mplsBase + `routing { table main { route 10.0.0.0/8 { next-hop 198.51.100.2 labels [ ]; } } }`: "at least one label",
	}
	for cfg, want := range badParse {
		if _, err := Parse("t", cfg); err == nil || !contains(err.Error(), want) {
			t.Errorf("want parse error containing %q, got: %v", want, err)
		}
	}
}

// TestMPLSDiffAndSetPath covers the whole-feature diff and the set-path dual.
func TestMPLSDiffAndSetPath(t *testing.T) {
	c1, err := Parse("t", mplsBase)
	if err != nil {
		t.Fatal(err)
	}
	c2 := c1.Clone()
	for _, line := range []string{
		"set mpls interface core0",
		"set mpls label 16001 swap 16002",
		"set mpls label 16001 next-hop 203.0.113.2",
		"set mpls label 16020 pop table main ipv6",
	} {
		if err := ApplySet(c2, line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
	}
	if err := Validate(c2.Effective()); err != nil {
		t.Fatalf("validate after set: %v", err)
	}
	chgs := Diff(c1, c2)
	found := false
	for _, ch := range chgs {
		if ch.Kind == KindMPLS {
			if ch.Verb != Add {
				t.Errorf("mpls change verb = %s, want add", ch.Verb)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("no mpls change in diff: %+v", chgs)
	}
	// modify and delete verbs
	c3 := c2.Clone()
	if err := ApplySet(c3, "set mpls label 16001 swap 16099"); err != nil {
		t.Fatal(err)
	}
	if chgs := Diff(c2, c3); len(chgs) != 1 || chgs[0].Kind != KindMPLS || chgs[0].Verb != Modify {
		t.Fatalf("modify diff: %+v", chgs)
	}
	if err := ApplySet(c3, "delete mpls"); err != nil {
		t.Fatal(err)
	}
	if chgs := Diff(c2, c3); len(chgs) != 1 || chgs[0].Verb != Delete {
		t.Fatalf("delete diff: %+v", chgs)
	}
	// deactivate / activate a label
	if err := ApplySet(c2, "deactivate mpls label 16001"); err != nil {
		t.Fatal(err)
	}
	if !c2.MPLS.Labels[16001].Inactive {
		t.Fatal("deactivate did not mark the label inactive")
	}
	if err := ApplySet(c2, "activate mpls label 16001"); err != nil {
		t.Fatal(err)
	}
	if c2.MPLS.Labels[16001].Inactive {
		t.Fatal("activate did not clear inactive")
	}
	// delete one interface / one label
	if err := ApplySet(c2, "delete mpls interface core0"); err != nil {
		t.Fatal(err)
	}
	if len(c2.MPLS.Interfaces) != 0 {
		t.Fatalf("interface delete: %+v", c2.MPLS.Interfaces)
	}
	if err := ApplySet(c2, "delete mpls label 16020"); err != nil {
		t.Fatal(err)
	}
	if c2.MPLS.Labels[16020] != nil {
		t.Fatal("label delete failed")
	}
}
