package engine

import (
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// staticKey renders the static candidates of a RIB (or of a config) in one
// comparable form: what the RIB holds must be what the config says.
func staticKey(ents []rib.Entry) []string {
	var out []string
	for _, e := range ents {
		if e.Source != rib.SourceStatic {
			continue
		}
		hops := e.NextHops
		if len(hops) == 0 && e.NextHop.IsValid() {
			hops = []netip.Addr{e.NextHop}
		}
		out = append(out, fmt.Sprintf("%s %s %s via %v w%v l%v to %q tunnel %q", e.Table, e.Prefix, e.Kind, hops, e.Weights, e.Labels, e.NextTable, e.Tunnel))
	}
	sort.Strings(out)
	return out
}

func opStrings(ops []rib.Op) []string {
	out := make([]string, 0, len(ops))
	for _, o := range ops {
		out = append(out, o.String())
	}
	sort.Strings(out)
	return out
}

// TestLiveCommitLeavesRIBAsBootWould: the static candidates in the RIB after
// a LIVE commit are the ones a boot from the same config would load
// (staticsOf). Every transition a route statement can make is walked, because
// boot is declarative (one sync from the config) and live is a diff: any
// transition the diff or its apply forgets leaves the two apart until restart.
func TestLiveCommitLeavesRIBAsBootWould(t *testing.T) {
	base := `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
    b { driver afpacket; address 10.2.0.1/24; }
    g1 { tunnel { source 10.1.0.1; destination 10.1.0.9; } }
    g2 { tunnel { source 10.2.0.1; destination 10.2.0.9; } }
}
mpls { interface a; interface b; }
routing {
    table main {
        %s
    }
    table red { }
    table blue { }
}`
	forms := map[string]string{
		"absent":    "",
		"nexthop":   "route 10.9.0.0/16 { next-hop 10.1.0.7; }",
		"nexthop2":  "route 10.9.0.0/16 { next-hop 10.2.0.8; }",
		"ecmp":      "route 10.9.0.0/16 { next-hop 10.1.0.7; next-hop 10.2.0.8; }",
		"weighted":  "route 10.9.0.0/16 { next-hop 10.1.0.7 weight 3; next-hop 10.2.0.8 weight 1; }",
		"weighted2": "route 10.9.0.0/16 { next-hop 10.1.0.7 weight 1; next-hop 10.2.0.8 weight 3; }",
		"labelled":  "route 10.9.0.0/16 { next-hop 10.1.0.7 labels [ 100 ]; }",
		"labelled2": "route 10.9.0.0/16 { next-hop 10.1.0.7 labels [ 200 ]; }",
		"discard":   "route 10.9.0.0/16 { discard; }",
		"leak":      "route 10.9.0.0/16 { next-table red; }",
		// The same leak pointed at another table: one route, replaced.
		"leak2": "route 10.9.0.0/16 { next-table blue; }",
		// On a connected prefix: the connected route wins, and the RIB
		// selection must say so whichever way the commit arrived at it.
		"connDiscard": "route 10.1.0.0/24 { discard; }",
		"connNexthop": "route 10.1.0.0/24 { next-hop 10.2.0.8; }",
		"connLeak":    "route 10.1.0.0/24 { next-table red; }",
		// Into a tunnel interface, into another one, and on a connected
		// prefix, where it waits behind the connected route like the rest.
		"tunnel":     "route 10.9.0.0/16 { tunnel g1; }",
		"tunnel2":    "route 10.9.0.0/16 { tunnel g2; }",
		"connTunnel": "route 10.1.0.0/24 { tunnel g1; }",
	}
	// How many routes the RIB installs for each form. A static on a connected
	// prefix loses to the connected route, which the interface lifecycle
	// installs, not the RIB. A leak is a RIB route like the rest.
	installs := map[string]int{"absent": 0, "connDiscard": 0, "connNexthop": 0, "connLeak": 0, "connTunnel": 0}
	for n := range forms {
		if _, ok := installs[n]; !ok {
			installs[n] = 1
		}
	}
	var names []string
	for n := range forms {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, from := range names {
		for _, to := range names {
			if from == to {
				continue
			}
			t.Run(from+"_to_"+to, func(t *testing.T) {
				cfg, err := config.Parse("t", fmt.Sprintf(base, forms[from]))
				if err != nil {
					t.Fatalf("parse %s: %v", from, err)
				}
				e := New(cfg, &runner.Runner{}, "", t.TempDir())
				defer e.Close()
				if err := e.SetCandidate(fmt.Sprintf(base, forms[to])); err != nil {
					t.Fatalf("candidate %s: %v", to, err)
				}
				if _, err := e.Commit(CommitOpts{Comment: to}); err != nil {
					t.Fatalf("commit %s: %v", to, err)
				}
				want := staticKey(staticsOf(e.ActiveConfig().Effective, e.bfdUsable))
				got := staticKey(e.RIB().Candidates("main"))
				if !reflect.DeepEqual(got, want) {
					t.Errorf("RIB static candidates after the live commit:\n  got  %v\n  boot %v", got, want)
				}
				// And what the RIB selected from them: the routes a fresh
				// runner would be handed, against a boot from the same text.
				bootCfg, err := config.Parse("t", fmt.Sprintf(base, forms[to]))
				if err != nil {
					t.Fatalf("parse %s: %v", to, err)
				}
				boot := New(bootCfg, &runner.Runner{}, "", t.TempDir())
				defer boot.Close()
				if live, fresh := opStrings(e.rib.ReinstallOps()), opStrings(boot.rib.ReinstallOps()); !reflect.DeepEqual(live, fresh) {
					t.Errorf("RIB selection after the live commit:\n  live %v\n  boot %v", live, fresh)
				} else if n := installs[to]; len(live) != n {
					// Two empty selections agree: say how many routes the
					// form must install, so that cannot pass for them.
					t.Errorf("RIB selection for %q has %d routes, want %d: %v", to, len(live), n, live)
				}
			})
		}
	}
}
