package runner

import (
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
			irb { unit 10 { address 192.0.2.1/24; } }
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
}
