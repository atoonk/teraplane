package runner

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// The engine applies a move of irb.10 from bd to cc as "irb add cc", then
// "irb delete bd". A commit that fails between the two undoes the first alone:
// irb.10 is bd's gateway again, and still answers for its address.
func TestIRBUndoneBetweenDomainSteps(t *testing.T) {
	r := irbRunner(t)
	r.BdIDs["cc"] = 2
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(2) })
	src := func(bd, cc string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; bridge-domain bd; }
			wan { driver afpacket; bridge-domain cc; }
			irb { unit 10 { address 192.0.2.1/24; address 2001:db8:10::1/64; } }
		}
		bridge-domains { bd { `+bd+` mac `+irbMAC1+`; } cc { `+cc+` mac `+irbMAC2+`; } }`)
	}
	old, moved := src("l3-interface irb.10;", ""), src("", "l3-interface irb.10;")
	r.SetBridgeIRB(old, "bd")
	var gw uint16
	r.execWorker0(func(dp *dataplane.Dataplane) { gw, _ = dp.BVIFor(1) })
	r.SetBridgeIRB(moved, "cc") // applied
	r.SetBridgeIRB(old, "cc")   // undone
	id, ok := r.IfID(config.LogicalIf{Device: config.IRBDevice, VLAN: 10})
	if !ok || id != gw {
		t.Fatalf("after the undo irb.10 is %d (%v), want bd's gateway %d", id, ok, gw)
	}
	// "add cc" put the unit's addresses on cc's gateway, in place of bd's (one
	// entry per prefix), and its undo took them off: bd's gateway has them
	// again, the address and the network, on every worker.
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		for _, c := range []struct {
			dst  string
			plen uint8
		}{{"192.0.2.1", 32}, {"192.0.2.77", 24}} {
			e := dp.ExplainLookup4(dp.V4FibIndex(0), be32(netip.MustParseAddr(c.dst)))
			if !e.Matched || e.Plen != c.plen || e.IfID != gw {
				t.Errorf("worker %d: %s is /%d by %d (matched %v), want /%d by bd's gateway %d", i, c.dst, e.Plen, e.IfID, e.Matched, c.plen, gw)
			}
		}
		for _, c := range []struct {
			dst  string
			plen uint8
		}{{"2001:db8:10::1", 128}, {"2001:db8:10::77", 64}} {
			e := dp.ExplainLookup6(dp.V6FibIndex(0), dataplane.IP6(netip.MustParseAddr(c.dst).As16()))
			if !e.Matched || e.Plen != c.plen || e.IfID != gw {
				t.Errorf("worker %d: %s is /%d by %d (matched %v), want /%d by bd's gateway %d", i, c.dst, e.Plen, e.IfID, e.Matched, c.plen, gw)
			}
		}
	})
}

// One commit swaps two domains' gateways: bd goes from irb.5 to irb.6 and cc
// from irb.6 to irb.5, one domain's step after the other. Each unit ends up
// answering for its addresses on its new gateway, whichever step comes first.
func TestIRBGatewaysSwapped(t *testing.T) {
	for _, first := range []string{"bd", "cc"} {
		t.Run(first+" first", func(t *testing.T) {
			r := irbRunner(t)
			r.BdIDs["cc"] = 2
			r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(2) })
			src := func(bd, cc string) *config.Config {
				return vrrpIRBParse(t, `interfaces {
					lan { driver afpacket; bridge-domain bd; }
					wan { driver afpacket; bridge-domain cc; }
					irb { unit 5 { address 192.0.2.5/24; } unit 6 { address 198.51.100.6/24; } }
				}
				bridge-domains { bd { l3-interface `+bd+`; mac `+irbMAC1+`; } cc { l3-interface `+cc+`; mac `+irbMAC2+`; } }`)
			}
			old, swapped := src("irb.5", "irb.6"), src("irb.6", "irb.5")
			r.SetBridgeIRB(old, "bd")
			r.SetBridgeIRB(old, "cc")
			var gwBd, gwCc uint16
			r.execWorker0(func(dp *dataplane.Dataplane) { gwBd, _ = dp.BVIFor(1); gwCc, _ = dp.BVIFor(2) })
			second := map[string]string{"bd": "cc", "cc": "bd"}[first]
			r.SetBridgeIRB(swapped, first)
			r.SetBridgeIRB(swapped, second)
			r.ExecEach(func(i int, dp *dataplane.Dataplane) {
				for _, c := range []struct {
					dst  string
					plen uint8
					gw   uint16
				}{{"198.51.100.6", 32, gwBd}, {"198.51.100.77", 24, gwBd}, {"192.0.2.5", 32, gwCc}, {"192.0.2.77", 24, gwCc}} {
					e := dp.ExplainLookup4(dp.V4FibIndex(0), be32(netip.MustParseAddr(c.dst)))
					if !e.Matched || e.Plen != c.plen || e.IfID != c.gw {
						t.Errorf("worker %d: %s is /%d by %d (matched %v), want /%d by %d", i, c.dst, e.Plen, e.IfID, e.Matched, c.plen, c.gw)
					}
				}
			})
		})
	}
}
