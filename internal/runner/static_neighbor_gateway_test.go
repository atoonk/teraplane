package runner

import (
	"fmt"
	"net/netip"
	"sort"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// A static neighbor names no interface. It belongs to the one that holds its
// subnet, and under a bridge gateway that is the BVI, which exists only while
// a domain names the irb unit. So a bind, an unbind and the removal of the
// neighbor after an unbind all have to move an entry that the commit's own
// neighbor changes do not describe.

func nbrGwCfg(t *testing.T, bound bool, nbrs string) *config.Config {
	t.Helper()
	src := "interfaces {\n    lan { driver afpacket; bridge-domain bd; }\n" +
		"    irb { unit 10 { address 10.100.0.1/24; address 2001:db8:100::1/64; } }\n}\nbridge-domains { bd { "
	if bound {
		src += "l3-interface irb.10; "
	}
	src += "mac 02:00:00:00:10:01; } }\nrouting {\n" + nbrs + "    table main { }\n}\n"
	cfg, err := config.Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	return cfg
}

const nbrGwBoth = "    neighbor 10.100.0.50 02:00:00:00:50:50;\n    neighbor 2001:db8:100::50 02:00:00:00:50:60;\n"

// staticNbrs lists worker 0's static neighbors as "<where> <ip> <mac>", where
// <where> is "bvi" for the domain's gateway and the interface id otherwise.
func staticNbrs(t *testing.T, r *Runner) []string {
	t.Helper()
	var out []string
	r.execWorker0(func(dp *dataplane.Dataplane) {
		bvi, hasBVI := dp.BVIFor(1)
		where := func(id uint16) string {
			if hasBVI && id == bvi {
				return "bvi"
			}
			return fmt.Sprintf("if%d", id)
		}
		for _, n := range dp.Neighbors() {
			if n.State == dataplane.NeighborStatic {
				ip := netip.AddrFrom4([4]byte{byte(n.IP >> 24), byte(n.IP >> 16), byte(n.IP >> 8), byte(n.IP)})
				out = append(out, fmt.Sprintf("%s %s %s", where(n.IfID), ip, config.MAC(n.MAC)))
			}
		}
		for _, n := range dp.Neighbors6() {
			if n.State == dataplane.NeighborStatic {
				out = append(out, fmt.Sprintf("%s %s %s", where(n.IfID), netip.AddrFrom16(n.IP), config.MAC(n.MAC)))
			}
		}
	})
	sort.Strings(out)
	return out
}

// bootNbrs is what programming a worker does with the static neighbors.
func bootNbrs(t *testing.T, r *Runner, cfg *config.Config) {
	t.Helper()
	r.Exec(func(dp *dataplane.Dataplane) {
		for ip, mac := range cfg.Routing.Neighbors {
			if err := r.applyNeighbor(dp, cfg, ip, mac); err != nil {
				t.Errorf("applyNeighbor %s: %v", ip, err)
			}
		}
	})
}

func TestStaticNeighborFollowsGatewayBinding(t *testing.T) {
	r := irbRunner(t)
	unbound, bound := nbrGwCfg(t, false, nbrGwBoth), nbrGwCfg(t, true, nbrGwBoth)
	onBVI := []string{"bvi 10.100.0.50 02:00:00:00:50:50", "bvi 2001:db8:100::50 02:00:00:00:50:60"}

	// Boot with the unit unbound: its subnet has no interface, so the entries
	// are not installed. They used to land on interface 0.
	bootNbrs(t, r, unbound)
	irbSame(t, "boot, unit unbound", staticNbrs(t, r), nil)

	// Bind: the commit holds one KindIRB change and no neighbor change.
	r.SetBridgeIRB(bound, "bd")
	r.SyncStaticNeighbors(bound)
	irbSame(t, "after the bind", staticNbrs(t, r), onBVI)

	// Nothing to do the second time, and nothing undone.
	r.SyncStaticNeighbors(bound)
	irbSame(t, "second sync", staticNbrs(t, r), onBVI)

	// A new MAC for one of them.
	moved := nbrGwCfg(t, true, "    neighbor 10.100.0.50 02:00:00:00:50:51;\n    neighbor 2001:db8:100::50 02:00:00:00:50:60;\n")
	r.SyncStaticNeighbors(moved)
	irbSame(t, "after a MAC change", staticNbrs(t, r),
		[]string{"bvi 10.100.0.50 02:00:00:00:50:51", "bvi 2001:db8:100::50 02:00:00:00:50:60"})

	// Unbind: the entries leave with the gateway.
	r.SetBridgeIRB(unbound, "bd")
	r.SyncStaticNeighbors(unbound)
	irbSame(t, "after the unbind", staticNbrs(t, r), nil)

	// Bind again, then unbind and remove the neighbors in one commit. The
	// neighbor deletes run after the unbind, when the config no longer says
	// where the entries are.
	r.SetBridgeIRB(bound, "bd")
	r.SyncStaticNeighbors(bound)
	irbSame(t, "after the second bind", staticNbrs(t, r), onBVI)
	bare := nbrGwCfg(t, false, "")
	r.SetBridgeIRB(bare, "bd")
	for ip := range bound.Routing.Neighbors {
		r.DeleteNeighbor(bound, ip)
	}
	r.SyncStaticNeighbors(bare)
	irbSame(t, "unbind and delete in one commit", staticNbrs(t, r), nil)
}

// The subnet moves from the gateway to a routed port while the neighbors stay
// in the config: each entry is wanted before and after, on another interface.
func TestStaticNeighborMovesWithItsSubnet(t *testing.T) {
	r := irbRunner(t)
	bound := nbrGwCfg(t, true, nbrGwBoth)
	r.SetBridgeIRB(bound, "bd")
	bootNbrs(t, r, bound)

	src := "interfaces {\n    lan { driver afpacket; bridge-domain bd; }\n" +
		"    wan { driver afpacket; address 10.100.0.1/24; address 2001:db8:100::1/64; }\n}\n" +
		"bridge-domains { bd { mac 02:00:00:00:10:01; } }\nrouting {\n" + nbrGwBoth + "    table main { }\n}\n"
	routed, err := config.Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	r.mapMu.Lock()
	r.IfIDs[config.LogicalIf{Device: "wan"}] = 7
	r.mapMu.Unlock()
	r.SetBridgeIRB(routed, "bd")
	r.SyncStaticNeighbors(routed)
	irbSame(t, "after the move", staticNbrs(t, r),
		[]string{"if7 10.100.0.50 02:00:00:00:50:50", "if7 2001:db8:100::50 02:00:00:00:50:60"})
}

// Control: a boot with the unit bound installs the entries on the gateway, and
// the sync that ends the first commit after it changes nothing.
func TestStaticNeighborBootBound(t *testing.T) {
	r := irbRunner(t)
	bound := nbrGwCfg(t, true, nbrGwBoth)
	r.SetBridgeIRB(bound, "bd")
	bootNbrs(t, r, bound)
	want := []string{"bvi 10.100.0.50 02:00:00:00:50:50", "bvi 2001:db8:100::50 02:00:00:00:50:60"}
	irbSame(t, "boot, unit bound", staticNbrs(t, r), want)
	r.SyncStaticNeighbors(bound)
	irbSame(t, "first commit after boot", staticNbrs(t, r), want)
}
