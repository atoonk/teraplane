package runner

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// graphShape is the set of feature nodes Start would build for a config: the
// four lists handed to the dataplane, by name.
func graphShape(cfg *config.Config) string {
	names := func(fs []dataplane.Feature) string {
		var n []string
		for _, f := range fs {
			n = append(n, f.Name)
		}
		return strings.Join(n, ",")
	}
	return "v4[" + names(ipv4PreFeatures(cfg)) + "] v4out[" + names(aclOutputFeature(cfg)) +
		"] v6[" + names(ipv6PreFeatures(cfg)) + "] v6out[" + names(aclOutput6Feature(cfg)) + "]"
}

// TestLiveLBEditNeedsNoGraphChange: the diff plans a load-balancer edit as
// live exactly when the graph Start would build for the new config is the
// graph that is running. A live edit only swaps the VIP program, so if the
// two ever disagree a VIP is programmed into a graph with no node to run it
// (silently unbalanced) or a restart is paid for nothing.
func TestLiveLBEditNeedsNoGraphChange(t *testing.T) {
	const head = `interfaces { lan { driver afpacket; address 10.0.0.1/24; address 2001:db8:1::1/64; } }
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
			shapes = append(shapes, shape{name, cfg})
		}
	}
	live, restart := 0, 0
	for _, a := range shapes {
		for _, b := range shapes {
			if a.cfg.Workloads != b.cfg.Workloads {
				continue // not a commit: the daemon decides workloads at start
			}
			var lb *config.Change
			for _, c := range config.Diff(a.cfg, b.cfg) {
				c := c
				if c.Kind == config.KindLB {
					lb = &c
				}
			}
			same := graphShape(a.cfg) == graphShape(b.cfg)
			switch {
			case lb == nil:
				if !same {
					t.Errorf("%s -> %s: no load-balancer change, but the graph differs:\n  %s\n  %s",
						a.name, b.name, graphShape(a.cfg), graphShape(b.cfg))
				}
			case lb.PortRestart == same:
				t.Errorf("%s -> %s: planned restart=%v (%q), graph unchanged=%v:\n  %s\n  %s",
					a.name, b.name, lb.PortRestart, lb.RestartWhy, same, graphShape(a.cfg), graphShape(b.cfg))
			case lb.PortRestart:
				restart++
			default:
				live++
			}
		}
	}
	if live == 0 || restart == 0 {
		t.Fatalf("one-sided matrix: %d live edits, %d restarts", live, restart)
	}
	t.Logf("%d live edits and %d restarts agree with the graph", live, restart)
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
