package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// A route whose next hop is on a sub-interface's subnet follows the subnet
// when a commit moves it to another sub-interface, and follows it back. The
// RIB resolves the route onto the new sub-interface before the commit has
// created it: the route has to reach the FIB once it exists. A multipath
// route with one path there is in the configuration too. The state shows one
// path of a route: the count of adjacencies in use is what shows the multipath
// route and the adjacencies a commit frees.
func TestCommitRouteFollowsItsSubinterface(t *testing.T) {
	testCommitRouteFollowsItsSubinterface(t, "main")
}

// The same in a table that is not main: the subinterfaces are bound to it
// and the routes are in it.
func TestCommitRouteFollowsItsSubinterfaceInVRF(t *testing.T) {
	testCommitRouteFollowsItsSubinterface(t, "red")
}

func testCommitRouteFollowsItsSubinterface(t *testing.T, table string) {
	text := func(vid int) string {
		bind, other := "", ""
		if table != "main" {
			bind = "table " + table + "; "
			other = "table main { }"
		}
		return fmt.Sprintf(`interfaces {
    a { driver afpacket; vlan %d { %saddress 198.51.100.1/24; address 2001:db8:a::1/64; } }
    b { driver afpacket; %saddress 10.2.0.1/24; address 2001:db8:2::1/64; }
}
routing {
    %s
    table %s {
        route 0.0.0.0/0 { next-hop 198.51.100.2; }
        route ::/0 { next-hop 2001:db8:a::2; }
        route 203.0.113.0/24 { next-hop 198.51.100.2; next-hop 10.2.0.2; }
    }
}`, vid, bind, bind, other, table)
	}
	g := acBoot(t, acText("", ""))
	if err := g.commit(text(270)); err != nil {
		t.Fatal(err)
	}
	want := g.state()
	for _, r := range []string{
		"0.0.0.0/0 static via 198.51.100.2 if:a.270",
		"::/0 static via 2001:db8:a::2 if:a.270",
	} {
		if !slices.ContainsFunc(want, func(l string) bool { return strings.HasSuffix(l, r) }) {
			t.Fatalf("with vlan 270 created by the commit, no %q in:\n%s", r, strings.Join(want, "\n"))
		}
	}
	if err := g.commit(text(271)); err != nil {
		t.Fatal(err)
	}
	moved := strings.Split(strings.ReplaceAll(strings.Join(want, "\n"), "a.270", "a.271"), "\n")
	if got := g.state(); !slices.Equal(got, moved) {
		t.Errorf("vlan 270 became 271:\n got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(moved, "\n"))
	}
	if err := g.commit(text(270)); err != nil {
		t.Fatal(err)
	}
	if got := g.state(); !slices.Equal(got, want) {
		t.Errorf("vlan 270 again:\n got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
