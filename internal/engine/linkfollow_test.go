package engine

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// `link-follow disable` on a port: routing uses the port and its VLAN units
// whatever the link reads. A port that goes down keeps its connected subnets
// and the static routes through them; turning link-follow back on while it
// is down withdraws them in the commit, and turning it off again brings them
// back. A port without the statement goes on following its link.
func TestLinkFollowDisable(t *testing.T) {
	const routes = "route 198.18.5.0/24 { next-hop 198.51.100.2; } route 198.18.7.0/24 { next-hop 192.0.2.2; } route 198.18.9.0/24 { next-hop 10.2.0.2; }"
	text := func(disable bool) string {
		a := "address 198.51.100.1/24; vlan 270 { address 192.0.2.1/24; }"
		if disable {
			a += " link-follow disable;"
		}
		return acText(a, routes)
	}
	g := acBoot(t, acText("address 198.51.100.1/24;", routes))
	if err := g.commit(text(true)); err != nil {
		t.Fatal(err)
	}
	a, b := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"}
	active := func(p string) bool {
		_, ok := g.e.RIB().ActiveSource("main", netip.MustParsePrefix(p))
		return ok
	}
	want := func(when string, aUp, bUp bool) {
		t.Helper()
		for p, up := range map[string]bool{
			"198.51.100.0/24": aUp, "198.18.5.0/24": aUp, // the port's subnet, and a route through it
			"192.0.2.0/24": aUp, "198.18.7.0/24": aUp, // its VLAN unit's
			"10.2.0.0/24": bUp, "198.18.9.0/24": bUp, // a port that follows its link
		} {
			if got := active(p); got != up {
				t.Errorf("%s: %s active=%v, want %v", when, p, got, up)
			}
		}
	}
	want("both links up", true, true)

	g.operSet(a, b)
	want("both links down, a with link-follow disabled", true, false)
	g.operWant(t, "198.18.5.0/24", "static via 198.51.100.2 if0")

	if err := g.commit(text(false)); err != nil {
		t.Fatal(err)
	}
	want("link-follow enabled on a while its link is down", false, false)
	g.operWant(t, "198.18.5.0/24", "")
	g.operWant(t, "198.51.100.0/24", "")

	if err := g.commit(text(true)); err != nil {
		t.Fatal(err)
	}
	want("link-follow disabled again", true, false)
	g.operWant(t, "198.18.5.0/24", "static via 198.51.100.2 if0")

	g.operSet()
	want("both links back", true, true)
	if err := g.commit(text(false)); err != nil {
		t.Fatal(err)
	}
	want("link-follow enabled with the links up", true, true)
	g.operSet(a)
	want("a down, following", false, true)
}
