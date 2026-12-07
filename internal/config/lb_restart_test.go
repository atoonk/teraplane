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

// TestLBEditIsLive: the load balancer is reprogrammed in running workers,
// every edit of it. A backend, a weight, a mode or a whole VIP swaps the
// program; the first and the last VIP of a family also put lb4 with lb4-rev,
// or lb6, on the input arc or take them off, and that is a switch on a node
// that is always in the graph, not a rebuild. Every shape here was a restart
// of the whole router once (an 8.9 s outage on ixgbe for a backend weight,
// ledger A-F3), and the first and last VIP stayed one until the nodes could
// be switched.
func TestLBEditIsLive(t *testing.T) {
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
	}{
		{"backend weight", web, webW, Modify},
		{"backend drained to weight 0", web, webW0, Modify},
		{"backend added", web, web3, Modify},
		{"backend removed", web, web1, Modify},
		{"all backends removed", web, web0, Modify},
		{"mode dsr-l2 to dnat", web, webD, Modify},
		{"mode dnat to dsr-l2", webD, web, Modify},
		{"mode dsr-l2 to dsr-encap", web, webE, Modify},
		{"port changed", web, webP, Modify},
		{"address changed", web, webA, Modify},
		{"second VIP", web, web + "\n" + dns, Modify},
		{"one of two VIPs removed", web + "\n" + dns, dns, Modify},
		{"VIP renamed in place", web, strings.Replace(web, "vip web ", "vip www ", 1), Modify},
		{"IPv6 backend weight", web + "\n" + w6, web + "\n" + w6W, Modify},
		{"second IPv6 VIP", w6, w6 + "\n" + d6, Modify},
		{"IPv4 VIP beside an IPv6 one", w6, w6 + "\n" + web, Modify},
		{"IPv4 VIP removed, IPv6 one stays", w6 + "\n" + web, w6, Modify},

		{"first VIP", "", web, Add},
		{"first VIP is IPv6", "", w6, Add},
		{"last VIP removed", web, "", Delete},
		{"last VIP removed, it was IPv6", w6, "", Delete},
		{"both VIPs removed", web + "\n" + dns, "", Delete},
		{"first IPv6 VIP beside an IPv4 one", web, web + "\n" + w6, Modify},
		{"last IPv6 VIP removed", web + "\n" + w6, web, Modify},
		{"IPv4 VIP replaced by an IPv6 one", web, w6, Modify},
		{"IPv6 VIP replaced by an IPv4 one", w6, web, Modify},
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
			if c.PortRestart || c.RestartWhy != "" {
				t.Errorf("PortRestart=%v why=%q, want a live change", c.PortRestart, c.RestartWhy)
			}
			// And so is undoing it.
			back := lbChange(t, new, old)
			if back == nil || back.PortRestart || back.RestartWhy != "" {
				t.Errorf("reverse edit: %+v, want a live change", back)
			}
		})
	}
}

// TestLBNodesWithWorkloads: workload networking keeps lb4 and lb4-rev on the
// arc with no VIP configured (the service VIPs arrive at runtime). lb6 is not
// part of that: it follows the IPv6 VIPs, there as anywhere.
func TestLBNodesWithWorkloads(t *testing.T) {
	const web = `vip web { address 198.51.100.10; protocol tcp; port 80; backend 10.0.0.11; }`
	const w6 = `vip web6 { address 2001:db8:ff::1; protocol tcp; port 80; backend 2001:db8:1::11; }`
	none, one, six := lbParse(t, ""), lbParse(t, web), lbParse(t, w6)
	if v4, v6 := none.LBNodes(); v4 || v6 {
		t.Fatalf("no workloads, no VIP: nodes v4=%v v6=%v, want neither", v4, v6)
	}
	for _, c := range []*Config{none, one, six} {
		c.Workloads = true
	}
	if v4, v6 := none.LBNodes(); !v4 || v6 {
		t.Fatalf("workloads, no VIP: nodes v4=%v v6=%v, want v4 only", v4, v6)
	}
	if v4, v6 := six.LBNodes(); !v4 || !v6 {
		t.Fatalf("workloads, an IPv6 VIP: nodes v4=%v v6=%v, want both", v4, v6)
	}
	for _, pair := range [][2]*Config{{none, one}, {one, none}, {none, six}, {six, none}} {
		if c := lbChange(t, pair[0], pair[1]); c == nil || c.PortRestart {
			t.Fatalf("workloads: a VIP edit should be live: %+v", c)
		}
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
