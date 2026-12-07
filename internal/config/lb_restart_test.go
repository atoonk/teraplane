package config

import (
	"strings"
	"testing"
)

const lbBase = `interfaces {
    lan { driver afpacket; address 10.0.0.1/24; address 2001:db8:1::1/64; }
}
routing { table main { } }
`

func lbParse(t *testing.T, lb string) *Config {
	t.Helper()
	src := lbBase
	if lb != "" {
		src += "loadbalancer {\n" + lb + "\n}\n"
	}
	c, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate: %v\n%s", err, src)
	}
	return c
}

func lbChange(t *testing.T, old, new *Config) *Change {
	t.Helper()
	var got *Change
	for _, c := range Diff(old, new) {
		c := c
		if c.Kind == KindLB {
			if got != nil {
				t.Fatalf("two load-balancer changes in one diff")
			}
			got = &c
		} else if c.PortRestart {
			t.Fatalf("a load-balancer edit produced a restart on %s %s", c.Kind, c.Path)
		}
	}
	return got
}

// TestLBEditRestartsOnlyWhenANodeAppears: the load balancer is reprogrammed in
// running workers, so the only edits that reopen the ports are the ones that
// add or remove a feature node: the first and last VIP, and the first and last
// IPv6 VIP. Every other shape was a restart of the whole router before
// (an 8.9 s outage on ixgbe for a backend weight, ledger A-F3).
func TestLBEditRestartsOnlyWhenANodeAppears(t *testing.T) {
	const (
		web   = `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; backend 10.0.0.12; }`
		webW  = `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; backend 10.0.0.12 weight 3; }`
		webW0 = `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; backend 10.0.0.12 weight 0; }`
		web3  = `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; backend 10.0.0.12; backend 10.0.0.13; }`
		web1  = `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; }`
		web0  = `vip web { address 198.51.100.10; protocol tcp; port 80; }`
		webD  = `vip web { address 198.51.100.10; protocol tcp; port 80; mode dnat; backend 10.0.0.11; backend 10.0.0.12; }`
		webE  = `vip web { address 198.51.100.10; protocol tcp; port 80; mode dsr-encap; encap { source 10.0.0.1; } backend 10.0.0.11; backend 10.0.0.12; }`
		webP  = `vip web { address 198.51.100.10; protocol tcp; port 8080; backend 10.0.0.11; backend 10.0.0.12; }`
		webA  = `vip web { address 198.51.100.20; protocol tcp; port 80; backend 10.0.0.11; backend 10.0.0.12; }`
		dns   = `vip dns { address 198.51.100.11; protocol udp; port 53; backend 10.0.0.21; }`
		w6    = `vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; backend 2001:db8:1::11; }`
		w6W   = `vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; backend 2001:db8:1::11 weight 5; }`
		d6    = `vip dns6 { address 2001:db8:ff::2; protocol udp; port 53; backend 2001:db8:1::21; }`
	)
	for _, tc := range []struct {
		name     string
		old, new string
		verb     Verb
		why      string // "" = live
	}{
		{"backend weight", web, webW, Modify, ""},
		{"backend drained to weight 0", web, webW0, Modify, ""},
		{"backend added", web, web3, Modify, ""},
		{"backend removed", web, web1, Modify, ""},
		{"all backends removed", web, web0, Modify, ""},
		{"mode dsr-l2 to dnat", web, webD, Modify, ""},
		{"mode dnat to dsr-l2", webD, web, Modify, ""},
		{"mode dsr-l2 to dsr-encap", web, webE, Modify, ""},
		{"port changed", web, webP, Modify, ""},
		{"address changed", web, webA, Modify, ""},
		{"second VIP", web, web + "\n" + dns, Modify, ""},
		{"one of two VIPs removed", web + "\n" + dns, dns, Modify, ""},
		{"VIP renamed in place", web, strings.Replace(web, "vip web ", "vip www ", 1), Modify, ""},
		{"IPv6 backend weight", web + "\n" + w6, web + "\n" + w6W, Modify, ""},
		{"second IPv6 VIP", w6, w6 + "\n" + d6, Modify, ""},
		{"IPv4 VIP beside an IPv6 one", w6, w6 + "\n" + web, Modify, ""},
		{"IPv4 VIP removed, IPv6 one stays", w6 + "\n" + web, w6, Modify, ""},

		{"first VIP", "", web, Add, "first load-balancer VIP"},
		{"first VIP is IPv6", "", w6, Add, "first load-balancer VIP"},
		{"last VIP removed", web, "", Delete, "last load-balancer VIP removed"},
		{"last VIP removed, it was IPv6", w6, "", Delete, "last load-balancer VIP removed"},
		{"both VIPs removed", web + "\n" + dns, "", Delete, "last load-balancer VIP removed"},
		{"first IPv6 VIP beside an IPv4 one", web, web + "\n" + w6, Modify, "first IPv6 load-balancer VIP"},
		{"last IPv6 VIP removed", web + "\n" + w6, web, Modify, "last IPv6 load-balancer VIP removed"},
		{"IPv4 VIP replaced by an IPv6 one", web, w6, Modify, "first IPv6 load-balancer VIP"},
		{"IPv6 VIP replaced by an IPv4 one", w6, web, Modify, "last IPv6 load-balancer VIP removed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, new := lbParse(t, tc.old), lbParse(t, tc.new)
			c := lbChange(t, old, new)
			if c == nil {
				t.Fatal("no load-balancer change in the diff")
			}
			if c.Verb != tc.verb {
				t.Errorf("verb %q, want %q", c.Verb, tc.verb)
			}
			if c.PortRestart != (tc.why != "") || c.RestartWhy != tc.why {
				t.Errorf("PortRestart=%v why=%q, want restart=%v why=%q",
					c.PortRestart, c.RestartWhy, tc.why != "", tc.why)
			}
			// The rule the diff applies is "the node set changed"; state it
			// independently of diffLB so the two cannot drift together.
			o4, o6 := old.LBNodes()
			n4, n6 := new.LBNodes()
			if nodes := o4 != n4 || o6 != n6; nodes != c.PortRestart {
				t.Errorf("node set changed=%v (v4 %v->%v, v6 %v->%v) but PortRestart=%v",
					nodes, o4, n4, o6, n6, c.PortRestart)
			}
			// And the edit is symmetric: undoing it restarts iff doing it did.
			back := lbChange(t, new, old)
			if back == nil || back.PortRestart != c.PortRestart {
				t.Errorf("reverse edit: %+v, forward PortRestart=%v", back, c.PortRestart)
			}
		})
	}
}

// TestLBNodesWithWorkloads: workload networking keeps lb4 and lb4-rev in the
// graph with no VIP configured (the service VIPs arrive at runtime), so there
// the first config VIP is live too. lb6 is not part of that.
func TestLBNodesWithWorkloads(t *testing.T) {
	const web = `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; }`
	const w6 = `vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; backend 2001:db8:1::11; }`
	none, one, six := lbParse(t, ""), lbParse(t, web), lbParse(t, w6)
	for _, c := range []*Config{none, one, six} {
		c.Workloads = true
	}
	if v4, v6 := none.LBNodes(); !v4 || v6 {
		t.Fatalf("workloads, no VIP: nodes v4=%v v6=%v, want v4 only", v4, v6)
	}
	if c := lbChange(t, none, one); c == nil || c.PortRestart {
		t.Fatalf("workloads: first IPv4 VIP should be live: %+v", c)
	}
	if c := lbChange(t, one, none); c == nil || c.PortRestart {
		t.Fatalf("workloads: last IPv4 VIP removed should be live: %+v", c)
	}
	if c := lbChange(t, none, six); c == nil || !c.PortRestart || c.RestartWhy != "first IPv6 load-balancer VIP" {
		t.Fatalf("workloads: first IPv6 VIP still adds lb6: %+v", c)
	}
}

// TestLBNoChangeNoDiff: an untouched load balancer is not in the diff.
func TestLBNoChangeNoDiff(t *testing.T) {
	const web = `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; }`
	if c := lbChange(t, lbParse(t, web), lbParse(t, web)); c != nil {
		t.Fatalf("unchanged load balancer produced %+v", c)
	}
	if c := lbChange(t, lbParse(t, ""), lbParse(t, "")); c != nil {
		t.Fatalf("absent load balancer produced %+v", c)
	}
}
