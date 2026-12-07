package runner

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// A bridge domain's gateway is more than its addresses: the domain names a
// BVI, the BVI has a MAC, and that MAC sits in the domain's MAC table so
// frames to it are routed. A binding changed by a live commit has to leave
// all of that as a boot of the new config would.

const (
	irbMAC1 = "02:00:00:00:10:01" // what irbCfg configures
	irbMAC2 = "02:00:00:00:10:02"
)

func irbCfgMAC(t *testing.T, l3, mac string, units ...string) *config.Config {
	t.Helper()
	cfg := irbCfg(t, l3, units...)
	var m config.MAC
	if err := m.UnmarshalText([]byte(mac)); err != nil {
		t.Fatal(err)
	}
	cfg.Bridges["bd"].MAC = &m
	return cfg
}

// irbGateway is the domain's side of the gateway, which every worker must
// hold alike: its BVI and the BVI's MAC, where the two MACs these tests use
// resolve in the domain's table, and every address the BVI answers for,
// link-local included (it is derived from the MAC).
func irbGateway(t *testing.T, r *Runner) string {
	t.Helper()
	per := make([]string, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		var out []string
		bvi, ok := dp.BVIFor(1)
		if mac, has := dp.BVIMAC(1); has || ok {
			out = append(out, fmt.Sprintf("bvi %v mac %x", ok, mac))
			_, v6 := dp.InterfaceAddrs(bvi)
			for _, a := range v6 {
				out = append(out, "addr "+netip.AddrFrom16(a).String())
			}
		}
		for _, s := range []string{irbMAC1, irbMAC2} {
			var m config.MAC
			_ = m.UnmarshalText([]byte(s))
			if id, ok := dp.LookupL2Fib(1, [6]byte(m)); ok {
				out = append(out, fmt.Sprintf("mac %s on bvi=%v", s, id == bvi))
			}
		}
		per[i] = strings.Join(out, "; ")
	})
	for i := range per {
		if per[i] != per[0] {
			t.Fatalf("workers disagree about the gateway:\n 0: %s\n %d: %s", per[0], i, per[i])
		}
	}
	return per[0]
}

func irbBoth(t *testing.T, r *Runner) []string {
	t.Helper()
	return append(irbState(t, r), "gateway: "+irbGateway(t, r))
}

func irbFreshBoth(t *testing.T, cfg *config.Config) []string {
	t.Helper()
	r := irbRunner(t)
	r.SetBridgeIRB(cfg, "bd")
	return irbBoth(t, r)
}

func TestIRBUnbindLeavesAPlainDomain(t *testing.T) {
	r := irbRunner(t)
	bound := irbCfg(t, "irb.10", irbU1)
	r.SetBridgeIRB(bound, "bd")
	if got := irbGateway(t, r); !strings.Contains(got, "mac "+irbMAC1+" on bvi=true") {
		t.Fatalf("control: the bound domain does not hold its gateway MAC: %s", got)
	}
	unbound := irbCfg(t, "", irbU1)
	r.SetBridgeIRB(unbound, "bd")
	irbSame(t, "the domain after its gateway was removed", irbBoth(t, r), irbFreshBoth(t, unbound))

	// Bound again, it is the gateway a boot would make.
	r.SetBridgeIRB(bound, "bd")
	irbSame(t, "the domain after its gateway was given back", irbBoth(t, r), irbFreshBoth(t, bound))
}

func TestIRBGatewayMACChange(t *testing.T) {
	r := irbRunner(t)
	r.SetBridgeIRB(irbCfg(t, "irb.10", irbU1), "bd")
	changed := irbCfgMAC(t, "irb.10", irbMAC2, irbU1)
	if a, b := irbFreshBoth(t, irbCfg(t, "irb.10", irbU1)), irbFreshBoth(t, changed); fmt.Sprint(a) == fmt.Sprint(b) {
		t.Fatalf("control: the two MACs give the same state: %v", a)
	}
	r.SetBridgeIRB(changed, "bd")
	irbSame(t, "the gateway after its MAC changed", irbBoth(t, r), irbFreshBoth(t, changed))

	// With an address added while bound, and the unit moved in the same step.
	irbAdd(r, 10, "10.20.0.1/24")
	other := "unit 20 { address 10.30.0.1/24; }"
	moved := irbCfgMAC(t, "irb.20", irbMAC1, irbU2, other)
	r.SetBridgeIRB(moved, "bd")
	irbSame(t, "the gateway after its MAC and its unit changed", irbBoth(t, r), irbFreshBoth(t, moved))
}
