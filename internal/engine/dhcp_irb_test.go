package engine

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// A commit that moves an irb unit with a lease to another domain and then
// fails is undone, lease and all. The engine applies the move as "irb add cc",
// the other steps, then "irb delete bd"; a geoip database that is not there
// fails the commit between the two, so only the first is undone.
func TestDHCPEngineIRBMoveFailsKeepsLease(t *testing.T) {
	text := func(bd, cc, sys string) string {
		return `system { ` + sys + ` }
interfaces {
    a { driver afpacket; bridge-domain bd; }
    b { driver afpacket; bridge-domain cc; }
    irb { unit 10 { dhcp; } }
}
bridge-domains { bd { ` + bd + ` mac 02:00:00:00:10:01; } cc { ` + cc + ` mac 02:00:00:00:10:02; } }
routing { table main { } table blue { } }`
	}
	irb10 := config.LogicalIf{Device: config.IRBDevice, VLAN: 10}
	cfg, err := config.Parse("t", text("l3-interface irb.10;", "", ""))
	if err != nil {
		t.Fatal(err)
	}
	g := dhBoot(t, text("l3-interface irb.10;", "", ""))
	g.r.BdIDs = map[string]dataplane.BdID{}
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.BdIndex(g.r.CreateBridge("bd")); dp.BdIndex(g.r.CreateBridge("cc")) })
	g.r.SetBridge("a", 0, "bd")
	g.r.SetBridge("b", 0, "cc")
	g.r.SetBridgeIRB(cfg, "bd")
	g.r.SetDHCP(cfg)
	vrWait(t, "the lease of irb.10", func() bool { return dhMirrored(g, "main", irb10, dhLeaseA) })
	since := g.r.DHCPStatus()[0].Lease.Since
	if err := g.commit(text("", "l3-interface irb.10;", "geoip { country-database /nonexistent/teraplane-test.mmdb; }")); err == nil {
		t.Fatal("the commit stood")
	}
	time.Sleep(100 * time.Millisecond) // a client released and started again would be asking by now
	st := g.r.DHCPStatus()
	if len(st) != 1 || st[0].If != irb10 || !st[0].Bound || st[0].Lease.Addr != dhLeaseA || !st[0].Lease.Since.Equal(since) {
		t.Fatalf("after the undo: %+v, want irb.10 still bound to %s from %v", st, dhLeaseA, since)
	}
	if !dhMirrored(g, "main", irb10, dhLeaseA) {
		t.Fatal("the lease is not in the RIB after the undo")
	}
}
