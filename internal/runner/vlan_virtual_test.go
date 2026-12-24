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

// A subinterface added or removed by a commit goes through AddVLAN and
// RemoveVLAN, which were written for a physical port: they looked the device
// up in the port map and used what came back. A device that is not a port
// (irb, a bond) is not in that map, and the lookup's zero value is port 0, so
// the "subinterface" of a virtual device landed on the first physical port.
// The oracle here is the boot path for the same configuration.

// virtState is every worker's view of the two physical ports' VLAN
// classification, every route with the interface it leaves through, and the
// runner's name map. The workers must agree.
func virtState(t *testing.T, r *Runner, vids ...wire.VLAN) []string {
	t.Helper()
	r.mapMu.RLock()
	names := map[uint16]string{}
	var out []string
	for lif, id := range r.IfIDs {
		n := lif.Device
		if lif.VLAN != 0 {
			n = lif.Name()
		}
		names[id] = n
		out = append(out, "name "+n)
	}
	r.mapMu.RUnlock()
	name := func(id uint16) string {
		if n, ok := names[id]; ok {
			return n
		}
		return fmt.Sprintf("unnamed-if%d", id)
	}
	per := make([][]string, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		var w []string
		for port := uint16(0); port < 2; port++ {
			for _, vid := range vids {
				if id, ok := dp.VLANInterface(port, vid); ok {
					w = append(w, fmt.Sprintf("port %d vlan %s is %s bundle %v", port, vid, name(id), dp.BondMembers(id)))
				}
			}
		}
		see := func(ri dataplane.RouteInfo) {
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(ri.Prefix4 >> 24), byte(ri.Prefix4 >> 16), byte(ri.Prefix4 >> 8), byte(ri.Prefix4)}), int(ri.Plen))
			if ri.V6 {
				p = netip.PrefixFrom(netip.AddrFrom16(ri.Prefix6), int(ri.Plen))
				if p.Addr().IsLinkLocalUnicast() {
					return
				}
			}
			w = append(w, fmt.Sprintf("route %s %s via %s", p, ri.Origin, name(ri.IfID)))
		}
		dp.WalkRoutesV4(0, see)
		dp.WalkRoutesV6(0, see)
		sort.Strings(w)
		per[i] = w
	})
	for i := 1; i < len(per); i++ {
		if fmt.Sprint(per[i]) != fmt.Sprint(per[0]) {
			t.Fatalf("workers disagree:\n 0: %v\n %d: %v", per[0], i, per[i])
		}
	}
	out = append(out, per[0]...)
	sort.Strings(out)
	return out
}

func virtSame(t *testing.T, what string, got, want []string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s:\n got  %v\n want %v", what, got, want)
	}
}

// --- irb ---------------------------------------------------------------------

// An irb unit is not a subinterface of anything. It exists in the dataplane
// only as the BVI of the bridge domain that names it, so adding a unit no
// domain names programs nothing, exactly as a boot with that config does.
func TestAddingAnUnboundIRBUnitProgramsNothing(t *testing.T) {
	const u10 = "unit 10 { address 10.10.0.1/24; }"
	const u20 = "unit 20 { address 10.30.0.1/24; address 2001:db8:30::1/64; }"
	r := irbRunner(t)
	r.SetBridgeIRB(irbCfg(t, "irb.10", u10), "bd")
	before := virtState(t, r, 10, 20)

	with := irbCfg(t, "irb.10", u10, u20)
	r.AddVLAN(with, config.IRBDevice, 20)
	virtSame(t, "after adding unbound irb unit 20", virtState(t, r, 10, 20), before)

	// And taking it away again touches nothing either: in particular not the
	// BVI, which is what the name map would hand RemoveVLAN for a bound unit.
	r.RemoveVLAN(with, config.IRBDevice, 20)
	virtSame(t, "after removing unbound irb unit 20", virtState(t, r, 10, 20), before)
	r.RemoveVLAN(with, config.IRBDevice, 10)
	virtSame(t, "RemoveVLAN on the bound unit (the binding owns it)", virtState(t, r, 10, 20), before)
}

// A unit added and bound in one commit: AddVLAN runs first (rank 2), then the
// binding (rank 5). The result is the boot's.
func TestAddingAnIRBUnitAndBindingItEqualsBoot(t *testing.T) {
	const u20 = "unit 20 { address 10.30.0.1/24; address 2001:db8:30::1/64; }"
	cfg := irbCfg(t, "irb.20", u20)

	boot := irbRunner(t)
	boot.SetBridgeIRB(cfg, "bd")
	want := virtState(t, boot, 20)

	r := irbRunner(t)
	r.AddVLAN(cfg, config.IRBDevice, 20)
	r.SetBridgeIRB(cfg, "bd")
	virtSame(t, "unit added then bound", virtState(t, r, 20), want)
}

// --- bond --------------------------------------------------------------------

func bondCfg(t *testing.T, vlans string) *config.Config {
	t.Helper()
	src := "interfaces {\n    eth0 { driver afpacket; }\n    eth1 { driver afpacket; }\n" +
		"    bond0 { bond { member eth0; member eth1; } address 10.0.9.1/24; " + vlans + " }\n}\n" +
		"routing { table main { } }\n"
	cfg, err := config.Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	return cfg
}

// bondBoot is the boot path's bond section on a two-port runner.
func bondBoot(t *testing.T, cfg *config.Config) *Runner {
	t.Helper()
	r := greTestRunner(t)
	r.Ports = map[string]uint16{"eth0": 0, "eth1": 1}
	r.bonds = map[string]bondApplied{}
	execBootSerial(r, func(dp *dataplane.Dataplane) { r.programBond(dp, cfg) })
	return r
}

const (
	bondV100 = "vlan 100 { address 10.9.100.1/24; address 2001:db8:100::1/64; }"
	bondV200 = "vlan 200 { address 10.9.200.1/24; }"
)

// bond0.<vid> added by a commit is the subinterface a boot creates: tagged
// frames on EVERY member are it, and it shares the bundle.
func TestBondVLANAddedLiveEqualsBoot(t *testing.T) {
	with := bondCfg(t, bondV100)
	want := virtState(t, bondBoot(t, with), 100, 200)

	r := bondBoot(t, bondCfg(t, ""))
	r.AddVLAN(with, "bond0", 100)
	virtSame(t, "bond0.100 added live", virtState(t, r, 100, 200), want)

	both := bondCfg(t, bondV100+" "+bondV200)
	r.AddVLAN(both, "bond0", 200)
	virtSame(t, "bond0.200 added live", virtState(t, r, 100, 200), virtState(t, bondBoot(t, both), 100, 200))
}

// bond0.<vid> removed by a commit is gone from every member, and a later
// membership change does not bring its classification back.
func TestBondVLANRemovedLiveEqualsBoot(t *testing.T) {
	both := bondCfg(t, bondV100+" "+bondV200)
	only200 := bondCfg(t, bondV200)
	want := virtState(t, bondBoot(t, only200), 100, 200)

	r := bondBoot(t, both)
	r.RemoveVLAN(both, "bond0", 100)
	virtSame(t, "bond0.100 removed live", virtState(t, r, 100, 200), want)

	// eth1 leaves the bundle and comes back (a `member` edit, SetBond).
	one := bondCfg(t, bondV200)
	one.Interfaces["bond0"].Bond.Members = []string{"eth0"}
	r.SetBond(one)
	r.SetBond(only200)
	virtSame(t, "after eth1 left and rejoined the bundle", virtState(t, r, 100, 200), want)
}
