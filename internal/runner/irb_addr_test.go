package runner

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"
	"sort"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// An irb unit's addresses reach its bridge domain's BVI two ways: with the
// binding (SetBridgeIRB, programBVI), and, while bound, as ordinary address
// changes on the unit (AddAddress, RemoveAddress). The binding keeps its own
// list of what it programmed so it can strip the BVI when the domain lets go
// of the unit, and that list has to follow the second way too.

func irbCfg(t *testing.T, l3 string, units ...string) *config.Config {
	t.Helper()
	src := "interfaces {\n    lan { driver afpacket; bridge-domain bd; }\n    irb {\n"
	for _, u := range units {
		src += "        " + u + "\n"
	}
	src += "    }\n}\nbridge-domains { bd { "
	if l3 != "" {
		src += "l3-interface " + l3 + "; "
	}
	src += "mac 02:00:00:00:10:01; } }\nrouting { table main { } }\n"
	cfg, err := config.Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	return cfg
}

func irbRunner(t *testing.T) *Runner {
	t.Helper()
	r := greTestRunner(t)
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	r.BdIDs = map[string]dataplane.BdID{"bd": 1}
	r.bviAddrs = map[uint16][]netip.Prefix{}
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(1) })
	return r
}

// irbState is what worker 0's BVI answers for and every route that leaves
// through it, plus the irb units the runner maps to it.
func irbState(t *testing.T, r *Runner) []string {
	t.Helper()
	var out []string
	r.execWorker0(func(dp *dataplane.Dataplane) {
		bvi, ok := dp.BVIFor(1)
		if !ok {
			return
		}
		v4, v6 := dp.InterfaceAddrs(bvi)
		for _, a := range v4 {
			out = append(out, "addr "+netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}).String())
		}
		for _, a := range v6 {
			if x := netip.AddrFrom16(a); !x.IsLinkLocalUnicast() {
				out = append(out, "addr "+x.String())
			}
		}
		see := func(ri dataplane.RouteInfo) {
			if ri.IfID != bvi {
				return
			}
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(ri.Prefix4 >> 24), byte(ri.Prefix4 >> 16), byte(ri.Prefix4 >> 8), byte(ri.Prefix4)}), int(ri.Plen))
			if ri.V6 {
				p = netip.PrefixFrom(netip.AddrFrom16(ri.Prefix6), int(ri.Plen))
				if p.Addr().IsLinkLocalUnicast() {
					return
				}
			}
			out = append(out, fmt.Sprintf("route %s %s", p, ri.Origin))
		}
		dp.WalkRoutesV4(0, see)
		dp.WalkRoutesV6(0, see)
	})
	r.mapMu.RLock()
	for lif := range r.IfIDs {
		if lif.Device == config.IRBDevice {
			out = append(out, fmt.Sprintf("unit %d", lif.VLAN))
		}
	}
	r.mapMu.RUnlock()
	sort.Strings(out)
	return out
}

func irbSame(t *testing.T, what string, got, want []string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s:\n got  %v\n want %v", what, got, want)
	}
}

// What the engine does for an address added to, or removed from, a bound irb
// unit: one KindAddress change, with the unit's remaining addresses.
func irbAdd(r *Runner, unit wire.VLAN, a string) {
	r.AddAddress(config.IRBDevice, unit, netip.MustParsePrefix(a))
}

func irbDel(r *Runner, cfg *config.Config, unit wire.VLAN, a string) {
	r.RemoveAddress(config.IRBDevice, unit, netip.MustParsePrefix(a), cfg.Interfaces[config.IRBDevice].VLANs[unit].Addrs)
}

const (
	irbA  = "address 10.10.0.1/24; address 2001:db8:10::1/64;"
	irbB  = "address 10.20.0.1/24; address 2001:db8:20::1/64;"
	irbU1 = "unit 10 { " + irbA + " }"
	irbU2 = "unit 10 { " + irbA + " " + irbB + " }"
)

// The oracle for each case: a runner that binds the final config from nothing.
func irbFresh(t *testing.T, cfg *config.Config) []string {
	t.Helper()
	r := irbRunner(t)
	r.SetBridgeIRB(cfg, "bd")
	return irbState(t, r)
}

func TestIRBUnbindStripsAnAddressAddedWhileBound(t *testing.T) {
	r := irbRunner(t)
	r.SetBridgeIRB(irbCfg(t, "irb.10", irbU1), "bd")
	irbAdd(r, 10, "10.20.0.1/24")
	irbAdd(r, 10, "2001:db8:20::1/64")
	bound := irbCfg(t, "irb.10", irbU2)
	irbSame(t, "control: the address added while bound is not on the BVI", irbState(t, r), irbFresh(t, bound))

	// The domain lets go of the unit; the unit keeps its addresses in the
	// config, so no address change follows to clean up.
	unbound := irbCfg(t, "", irbU2)
	r.SetBridgeIRB(unbound, "bd")
	if got := irbState(t, r); len(got) != 0 {
		t.Fatalf("the unbound BVI still holds %v", got)
	}
}

func TestIRBRebindStripsAnAddressAddedWhileBound(t *testing.T) {
	r := irbRunner(t)
	other := "unit 20 { address 10.30.0.1/24; }"
	r.SetBridgeIRB(irbCfg(t, "irb.10", irbU1, other), "bd")
	irbAdd(r, 10, "10.20.0.1/24")
	irbAdd(r, 10, "2001:db8:20::1/64")

	moved := irbCfg(t, "irb.20", irbU2, other)
	r.SetBridgeIRB(moved, "bd")
	irbSame(t, "the BVI after moving to irb.20", irbState(t, r), irbFresh(t, moved))
}

func TestIRBUnbindAfterAnAddressRemovedWhileBound(t *testing.T) {
	r := irbRunner(t)
	r.SetBridgeIRB(irbCfg(t, "irb.10", irbU2), "bd")
	less := irbCfg(t, "irb.10", irbU1)
	irbDel(r, less, 10, "10.20.0.1/24")
	irbDel(r, less, 10, "2001:db8:20::1/64")
	irbSame(t, "the BVI after the removal", irbState(t, r), irbFresh(t, less))

	// Bind again with the same config: nothing to do, and the list the
	// binding keeps must not resurrect or re-strip what is gone.
	r.SetBridgeIRB(less, "bd")
	irbSame(t, "the BVI after a repeated bind", irbState(t, r), irbFresh(t, less))

	r.SetBridgeIRB(irbCfg(t, "", irbU1), "bd")
	if got := irbState(t, r); len(got) != 0 {
		t.Fatalf("the unbound BVI still holds %v", got)
	}
}

// A changed prefix length on a bound unit, the way the engine applies it: the
// new prefix is added, then the old one removed with what stays.
func TestIRBAddressPrefixLengthChange(t *testing.T) {
	r := irbRunner(t)
	r.SetBridgeIRB(irbCfg(t, "irb.10", "unit 10 { address 10.10.0.1/24; address 2001:db8:10::1/64; }"), "bd")
	wide := irbCfg(t, "irb.10", "unit 10 { address 10.10.0.1/16; address 2001:db8:10::1/48; }")
	irbAdd(r, 10, "10.10.0.1/16")
	irbAdd(r, 10, "2001:db8:10::1/48")
	irbDel(r, wide, 10, "10.10.0.1/24")
	irbDel(r, wide, 10, "2001:db8:10::1/64")
	irbSame(t, "the BVI after the prefix lengths changed", irbState(t, r), irbFresh(t, wide))

	r.SetBridgeIRB(irbCfg(t, "", "unit 10 { address 10.10.0.1/16; address 2001:db8:10::1/48; }"), "bd")
	if got := irbState(t, r); len(got) != 0 {
		t.Fatalf("the unbound BVI still holds %v", got)
	}
}
