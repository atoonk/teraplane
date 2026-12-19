package engine

import (
	"fmt"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// egress4 is where the worker sends 203.0.113.9: the matched prefix length and
// the interface.
func (g *acRig) egress4() (plen uint8, ifID uint16, ok bool) {
	g.r.Exec(func(dp *dataplane.Dataplane) {
		e, st := dp.ResolveLocalEgress4(0, 0xcb007109) // 203.0.113.9
		plen, ifID, ok = e.Plen, e.IfID, st != dataplane.EgressNoRoute
	})
	return
}

func irbText(addr, bind string) string {
	return fmt.Sprintf(`interfaces {
    a { driver afpacket; address 198.51.100.1/24; }
    b { driver afpacket; bridge-domain bd; }
    irb { unit 10 { %s } }
}
bridge-domains { bd { %s mac 02:00:00:00:10:01; } }
routing { table main { route 203.0.113.0/24 { next-hop 198.51.100.2; } } }`, addr, bind)
}

func irbRig(t *testing.T, text string) *acRig {
	g := acBoot(t, text)
	g.r.BdIDs = map[string]dataplane.BdID{}
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.BdIndex(g.r.CreateBridge("bd")) })
	g.r.SetBridge("b", 0, "bd")
	return g
}

// An irb unit no bridge domain names has no interface in the dataplane, so its
// subnet cannot take a next hop: a commit that adds one with a more specific
// subnet over a route's next hop leaves the route where it is, and the commit
// that binds the unit moves it there.
func TestUnboundIRBDoesNotTakeARoute(t *testing.T) {
	g := irbRig(t, irbText("", ""))
	if plen, id, ok := g.egress4(); !ok || plen != 24 || id != 0 {
		t.Fatalf("before: /%d via if%d (ok %v), want /24 via if0", plen, id, ok)
	}
	if err := g.commit(irbText("address 198.51.100.3/25;", "")); err != nil {
		t.Fatal(err)
	}
	if plen, id, ok := g.egress4(); !ok || plen != 24 || id != 0 {
		t.Fatalf("an unbound irb unit took the route: /%d via if%d (ok %v), want /24 via if0", plen, id, ok)
	}
	if err := g.commit(irbText("address 198.51.100.3/25;", "l3-interface irb.10;")); err != nil {
		t.Fatal(err)
	}
	irb, mapped := g.r.IfID(config.LogicalIf{Device: "irb", VLAN: 10})
	if !mapped {
		t.Fatal("the bound irb unit has no interface")
	}
	if plen, id, ok := g.egress4(); !ok || plen != 24 || id != irb {
		t.Fatalf("after binding: /%d via if%d (ok %v), want /24 via the irb unit (if%d)", plen, id, ok, irb)
	}
}

// The same at boot: the RIB does not resolve a route onto a unit the
// dataplane does not have.
func TestBootUnboundIRBDoesNotTakeARoute(t *testing.T) {
	g := irbRig(t, irbText("address 198.51.100.3/25;", ""))
	if plen, id, ok := g.egress4(); !ok || plen != 24 || id != 0 {
		t.Fatalf("booted with an unbound irb unit: /%d via if%d (ok %v), want /24 via if0", plen, id, ok)
	}
}

// A commit that creates a subinterface whose subnet is more specific over a
// route's next hop moves the route there without taking it out first: the
// old interface stays usable throughout, so the worker must never fall back
// to a covering route (the default, out b) while the commit runs.
func TestNewSubinterfaceTakesARouteWithoutAGap(t *testing.T) {
	const routes = `route 203.0.113.0/24 { next-hop 198.51.100.2; } route 0.0.0.0/0 { next-hop 10.2.0.2; }`
	g := acBoot(t, acText("address 198.51.100.1/24;", routes))
	if err := g.e.SetCandidate(acText("address 198.51.100.1/24; vlan 270 { address 198.51.100.3/25; }", routes)); err != nil {
		t.Fatal(err)
	}
	type hit struct {
		plen uint8
		id   uint16
	}
	var seen []hit
	done, finished, ready := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		for {
			plen, id, _ := g.egress4()
			if h := (hit{plen, id}); len(seen) == 0 || seen[len(seen)-1] != h {
				seen = append(seen, h)
				if len(seen) == 1 {
					close(ready)
				}
			}
			select {
			case <-done:
				return
			default:
			}
		}
	}()
	<-ready
	_, err := g.e.Commit(CommitOpts{})
	time.Sleep(time.Millisecond)
	close(done)
	<-finished
	if err != nil {
		t.Fatal(err)
	}
	vlan, _ := g.r.IfID(config.LogicalIf{Device: "a", VLAN: 270})
	for _, h := range seen {
		if h.plen != 24 {
			t.Fatalf("the route left the FIB while the commit ran: lookups %v", seen)
		}
	}
	if last := seen[len(seen)-1]; last.id != vlan {
		t.Fatalf("the route did not move to the subinterface (if%d): lookups %v", vlan, seen)
	}
}

// A route for exactly the subnet a commit's new subinterface brings: the
// address takes the slot once the subinterface exists, and the route has it
// again when the subinterface goes.
func TestNewSubinterfaceAddressTakesARoutesSlot(t *testing.T) {
	const routes = `route 198.51.100.0/24 { next-hop 10.2.0.2; }`
	g := acBoot(t, acText("", routes))
	at := func() (plen uint8, ifID uint16) {
		g.r.Exec(func(dp *dataplane.Dataplane) {
			e, _ := dp.ResolveLocalEgress4(0, 0xc6336409) // 198.51.100.9
			plen, ifID = e.Plen, e.IfID
		})
		return
	}
	if _, id := at(); id != 1 {
		t.Fatalf("before: via if%d, want the route out b (if1)", id)
	}
	if err := g.commit(acText("vlan 270 { address 198.51.100.1/24; }", routes)); err != nil {
		t.Fatal(err)
	}
	vlan, _ := g.r.IfID(config.LogicalIf{Device: "a", VLAN: 270})
	if plen, id := at(); plen != 24 || id != vlan {
		t.Fatalf("with the subinterface: /%d via if%d, want its connected /24 (if%d)\n%v", plen, id, vlan, g.state())
	}
	if err := g.commit(acText("", routes)); err != nil {
		t.Fatal(err)
	}
	if plen, id := at(); plen != 24 || id != 1 {
		t.Fatalf("after the subinterface went: /%d via if%d, want the route out b (if1)\n%v", plen, id, g.state())
	}
}
