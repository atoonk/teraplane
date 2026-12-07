package rib

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// fe80::5 names a link, and a route in a shared table names none. Resolving it
// the ordinary way walks down to whatever covers ::/0 and hands the route the
// DEFAULT route's next hop: traffic an operator scoped to a private link
// leaves by the internet-facing path, silently. Unresolved is the honest
// answer. A link-local next hop that DOES name an interface (linux-cp learns
// them that way) still resolves on that link.
func TestLinkLocalNextHopWithoutInterfaceDoesNotResolve(t *testing.T) {
	r := New()
	r.RegisterSource(SourceStatic, 10)
	r.SyncConnected([]Entry{{Table: "main", Prefix: netip.MustParsePrefix("2001:db8:a::/64"),
		Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}})
	dflt := Entry{Table: "main", Prefix: netip.MustParsePrefix("::/0"),
		NextHop: netip.MustParseAddr("2001:db8:a::9"), Source: SourceStatic}
	scoped := Entry{Table: "main", Prefix: netip.MustParsePrefix("2001:db8:99::/48"),
		NextHop: netip.MustParseAddr("fe80::5"), Source: SourceStatic}
	r.SyncSource(SourceStatic, []Entry{dflt, scoped})
	for _, e := range r.Candidates("main") {
		if e.Prefix != scoped.Prefix {
			continue
		}
		if e.Status == StatusActive {
			t.Errorf("fe80::5 resolved to %v: a link-local next hop with no interface took another route's path", e.Paths)
		}
		return
	}
	t.Error("the scoped route is not a candidate at all")
}

func TestLinkLocalNextHopWithInterfaceStillResolves(t *testing.T) {
	r := New()
	r.RegisterSource(SourceStatic, 10)
	e := Entry{Table: "main", Prefix: netip.MustParsePrefix("2001:db8:99::/48"),
		NextHop:   netip.MustParseAddr("fe80::5"),
		NextHopIf: config.LogicalIf{Device: "eth0"}, Source: SourceStatic}
	r.SyncSource(SourceStatic, []Entry{e})
	for _, c := range r.Candidates("main") {
		if c.Prefix != e.Prefix {
			continue
		}
		if c.Status != StatusActive || len(c.Paths) != 1 || c.Paths[0].If.Device != "eth0" {
			t.Errorf("an interface-scoped fe80:: next hop did not resolve on its link: status=%v paths=%v", c.Status, c.Paths)
		}
		return
	}
	t.Error("the route is not a candidate at all")
}

// A route learned from the kernel as "via fe80::5 dev eth0" that moves to
// "via fe80::5 dev eth1" is a different route: the address is the same on
// every link, the interface is the whole next hop. A second Set that differs
// only in the interface has to reach the FIB.
func TestLinkLocalNextHopMovesInterface(t *testing.T) {
	r := New()
	r.RegisterSource(SourceStatic, 10)
	e := Entry{Table: "main", Prefix: netip.MustParsePrefix("2001:db8:99::/48"),
		NextHop:   netip.MustParseAddr("fe80::5"),
		NextHopIf: config.LogicalIf{Device: "eth0"}, Source: SourceStatic}
	if _, err := r.Set(e); err != nil {
		t.Fatal(err)
	}
	e.NextHopIf = config.LogicalIf{Device: "eth1"}
	ops, err := r.Set(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 1 || !ops[0].Add || len(ops[0].Paths) != 1 || ops[0].Paths[0].If.Device != "eth1" {
		t.Fatalf("moving the route to eth1 gave ops %+v, want one install on eth1", ops)
	}
	for _, c := range r.Candidates("main") {
		if c.Prefix == e.Prefix && (len(c.Paths) != 1 || c.Paths[0].If.Device != "eth1") {
			t.Errorf("the candidate still resolves on %v", c.Paths)
		}
	}
	// And the same Set again is still a no-op.
	if ops, _ := r.Set(e); len(ops) != 0 {
		t.Errorf("an identical Set produced ops %+v", ops)
	}
}
