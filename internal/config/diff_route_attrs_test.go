package config

import (
	"fmt"
	"testing"
)

// TestDiffSeesRouteWeightAndLabelEdits: a route whose next hops stay the same
// while their weights or label stacks change is a changed route. The diff used
// to compare the hop addresses alone, so such a commit emitted nothing: it
// succeeded, the config file said the new weights, and the dataplane kept the
// old ones until the next restart.
func TestDiffSeesRouteWeightAndLabelEdits(t *testing.T) {
	base := `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    b { driver afpacket; address 10.2.0.1/24; }
}
mpls { interface a; interface b; }
routing { table main {
    %s
} }`
	cases := []struct{ name, old, new string }{
		{"weights swapped",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 weight 3; next-hop 10.2.0.8 weight 1; }",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 weight 1; next-hop 10.2.0.8 weight 3; }"},
		{"weights added",
			"route 10.9.0.0/16 { next-hop 10.1.0.7; next-hop 10.2.0.8; }",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 weight 3; next-hop 10.2.0.8 weight 1; }"},
		{"weights removed",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 weight 3; next-hop 10.2.0.8 weight 1; }",
			"route 10.9.0.0/16 { next-hop 10.1.0.7; next-hop 10.2.0.8; }"},
		{"label changed",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 labels [ 100 ]; }",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 labels [ 200 ]; }"},
		{"label added",
			"route 10.9.0.0/16 { next-hop 10.1.0.7; }",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 labels [ 100 ]; }"},
		{"label removed",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 labels [ 100 ]; }",
			"route 10.9.0.0/16 { next-hop 10.1.0.7; }"},
		{"label stack deepened",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 labels [ 100 ]; }",
			"route 10.9.0.0/16 { next-hop 10.1.0.7 labels [ 100 200 ]; }"},
	}
	for _, c := range cases {
		o, err := Parse("old", fmt.Sprintf(base, c.old))
		if err != nil {
			t.Fatalf("%s: old: %v", c.name, err)
		}
		n, err := Parse("new", fmt.Sprintf(base, c.new))
		if err != nil {
			t.Fatalf("%s: new: %v", c.name, err)
		}
		var got []Change
		for _, ch := range Diff(o, n) {
			if ch.Kind == KindRoute {
				got = append(got, ch)
			}
		}
		if len(got) != 1 || got[0].Verb != Modify {
			t.Errorf("%s: route changes = %+v, want one Modify", c.name, got)
			continue
		}
		if got[0].Old == got[0].New {
			t.Errorf("%s: the diff shows the same text on both sides: %q", c.name, got[0].Old)
		}
	}

	// The control: an edit that changes nothing about forwarding stays silent
	// (equal weights are equal-cost, however they are written).
	o, _ := Parse("old", fmt.Sprintf(base, "route 10.9.0.0/16 { next-hop 10.1.0.7; next-hop 10.2.0.8; }"))
	n, err := Parse("new", fmt.Sprintf(base, "route 10.9.0.0/16 { next-hop 10.1.0.7 weight 2; next-hop 10.2.0.8 weight 2; }"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range Diff(o, n) {
		if ch.Kind == KindRoute {
			t.Errorf("equal weights are equal-cost, yet the diff emitted %+v", ch)
		}
	}
}
