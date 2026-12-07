package runner

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// TestLiveLBEditReachesTheBootGraph: every load-balancer edit is planned live,
// and a runner taken through it by SetLB has the balancer nodes on its arcs
// that a runner started on the new config has. A live edit used to swap only
// the VIP program, so the first and last VIP of a family were a restart; were
// the switch to miss one of them now, a VIP would be programmed behind a node
// no packet visits (silently unbalanced), or a node would stay on the path of
// a router with nothing to balance.
//
// With and without workload networking, which keeps lb4 and lb4-rev on with
// no VIP configured: there a live edit must not take them off.
func TestLiveLBEditReachesTheBootGraph(t *testing.T) {
	const head = `interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; address 2001:db8:1::1/64; }
    wan0 { driver afpacket; address 203.0.113.1/24; }
}
routing { table main { } }
`
	lbs := map[string]string{
		"none":       ``,
		"v4":         `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; }`,
		"v4 weight":  `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11 weight 4; backend 10.0.0.12; }`,
		"v4 empty":   `vip web { address 198.51.100.10; protocol tcp; port 80; }`,
		"v4 dnat":    `vip web { address 198.51.100.10; protocol tcp; port 80; mode dnat; backend 10.0.0.11; }`,
		"v4 encap":   `vip web { address 198.51.100.10; protocol tcp; port 80; mode dsr-encap; encap { source 10.0.0.1; } backend 10.0.0.11; }`,
		"two v4":     `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; } vip dns { address 198.51.100.11; protocol udp; port 53; }`,
		"v6":         `vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; backend 2001:db8:1::11; }`,
		"v6 weight":  `vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; backend 2001:db8:1::11 weight 3; }`,
		"v4 and v6":  `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; } vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; }`,
		"v4 and 2v6": `vip web { address 198.51.100.10; protocol tcp; port 80; } vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; } vip d6 { address 2001:db8:ff::2; protocol udp; port 53; }`,
	}
	type shape struct {
		name string
		cfg  *config.Config
		boot string // the nodes on the arcs of a runner started on cfg
	}
	var shapes []shape
	for _, workloads := range []bool{false, true} {
		for name, lb := range lbs {
			src := head
			if lb != "" {
				src += "loadbalancer { " + lb + " }\n"
			}
			cfg, err := config.Parse("t", src)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if err := config.Validate(cfg); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			cfg = cfg.Effective()
			cfg.Workloads = workloads
			if workloads {
				name += " +workloads"
			}
			_, w, stop := liveArcRunner(t, cfg)
			boot := arcState(t, w)
			stop()
			shapes = append(shapes, shape{name, cfg, boot})
		}
	}
	// What a start builds is what the config says it builds.
	for _, s := range shapes {
		v4, v6 := s.cfg.LBNodes()
		has := func(n string) bool { return strings.Contains(","+s.boot+",", ","+n+",") }
		if has("lb4") != v4 || has("lb4-rev") != v4 || has("lb6") != v6 {
			t.Fatalf("%s: started with [%s] on, and LBNodes is v4=%v v6=%v", s.name, s.boot, v4, v6)
		}
	}
	live, moved := 0, 0
	for _, a := range shapes {
		for _, b := range shapes {
			if a.cfg.Workloads != b.cfg.Workloads {
				continue // not a commit: the daemon decides workloads at start
			}
			changes := config.Diff(a.cfg, b.cfg)
			if len(changes) == 0 {
				if a.boot != b.boot {
					t.Errorf("%s -> %s: no change, but a start builds [%s] and [%s]", a.name, b.name, a.boot, b.boot)
				}
				continue
			}
			if len(changes) != 1 || changes[0].Kind != config.KindLB || changes[0].PortRestart {
				t.Errorf("%s -> %s: want one live loadbalancer change, got %+v", a.name, b.name, changes)
				continue
			}
			r, w, stop := liveArcRunner(t, a.cfg)
			r.SetLB(b.cfg)
			got := arcState(t, w)
			stop()
			if got != b.boot {
				t.Errorf("%s -> %s, live: [%s] on the arcs; started on it: [%s]", a.name, b.name, got, b.boot)
			}
			live++
			if a.boot != b.boot {
				moved++
			}
		}
	}
	if live == 0 || moved < 20 {
		t.Fatalf("one-sided matrix: %d live edits, %d of them move a node", live, moved)
	}
	t.Logf("%d live edits reach the graph a start builds, %d of them by moving a node", live, moved)
}

// TestLBNodesAreTheLBFeatures: LBNodes is the config's statement of which
// load-balancer nodes exist; the runner's three feature builders must say the
// same, and lb4-rev must come with lb4.
func TestLBNodesAreTheLBFeatures(t *testing.T) {
	for _, tc := range []struct {
		lb        string
		workloads bool
		v4, v6    bool
	}{
		{"", false, false, false},
		{"", true, true, false},
		{`vip web { address 198.51.100.10; protocol tcp; port 80; }`, false, true, false},
		{`vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; }`, false, true, true},
		{`vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; }`, true, true, true},
	} {
		src := "interfaces { lan { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n"
		if tc.lb != "" {
			src += "loadbalancer { " + tc.lb + " }\n"
		}
		cfg, err := config.Parse("t", src)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Workloads = tc.workloads
		v4, v6 := cfg.LBNodes()
		if v4 != tc.v4 || v6 != tc.v6 {
			t.Errorf("%q workloads=%v: LBNodes = %v,%v, want %v,%v", tc.lb, tc.workloads, v4, v6, tc.v4, tc.v6)
		}
		if got := len(lbFeature(cfg)) == 1; got != tc.v4 {
			t.Errorf("%q workloads=%v: lb4 present=%v, want %v", tc.lb, tc.workloads, got, tc.v4)
		}
		if got := len(lbRevFeature(cfg)) == 1; got != tc.v4 {
			t.Errorf("%q workloads=%v: lb4-rev present=%v, want %v", tc.lb, tc.workloads, got, tc.v4)
		}
		if got := len(lbFeature6(cfg)) == 1; got != tc.v6 {
			t.Errorf("%q workloads=%v: lb6 present=%v, want %v", tc.lb, tc.workloads, got, tc.v6)
		}
	}
}
