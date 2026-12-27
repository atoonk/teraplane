package server

// M0 (docs/DESIGN-CGNAT.md): NAT metrics. renderMetrics is pure, so the
// exposition can be asserted directly — including the cardinality rule that
// matters for a NAT table: labels come from configuration (pool address, rule
// name, protocol), never from traffic (subscribers, flows).

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

func natMetricsFixture() metricsSnapshot {
	return metricsSnapshot{
		version: "test",
		drops:   map[string]uint64{},
		nat: api.NATState{
			Enabled: true, SNAT: 100, DNAT: 90, Passthrough: 5,
			SessCreated: 42, SessExpired: 12, SessActive: 30, OutOfPorts: 3,
			Sessions: &api.NATSessionSummary{
				TCP: 20, UDP: 8, ICMP: 2,
				Pools: []api.NATPoolInfo{
					{Address: "203.0.113.1", PortsUsed: 30, PortsFree: 64482, Util: 0.000465},
				},
			},
			Timeouts: &api.NATTimeouts{TCPEstablished: 600, UDP: 300, ICMP: 60},
			Rules: []api.NATRuleInfo{
				{Name: "lan-out", Kind: "masquerade", Hits: 100, Bytes: 6400},
			},
		},
	}
}

func TestRenderNATMetrics(t *testing.T) {
	out := renderMetrics(natMetricsFixture())
	want := []string{
		"# TYPE teraplane_nat_sessions_active gauge",
		"teraplane_nat_sessions_active 30",
		"teraplane_nat_sessions_created_total 42",
		"teraplane_nat_sessions_expired_total 12",
		"teraplane_nat_out_of_ports_total 3",
		"teraplane_nat_translations_total 100",
		"teraplane_nat_reverse_translations_total 90",
		"teraplane_nat_passthrough_total 5",
		`teraplane_nat_sessions_active_by_proto{proto="tcp"} 20`,
		`teraplane_nat_sessions_active_by_proto{proto="udp"} 8`,
		`teraplane_nat_sessions_active_by_proto{proto="icmp"} 2`,
		`teraplane_nat_ports_used{pool="203.0.113.1"} 30`,
		`teraplane_nat_ports_free{pool="203.0.113.1"} 64482`,
		`teraplane_nat_pool_utilization{pool="203.0.113.1"} 0.000465`,
		`teraplane_nat_rule_packets_total{rule="lan-out",kind="masquerade"} 100`,
		`teraplane_nat_rule_bytes_total{rule="lan-out",kind="masquerade"} 6400`,
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("metrics missing %q\n--- got ---\n%s", w, out)
		}
	}
	// Every family carries HELP and TYPE, or Prometheus treats it as untyped.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "teraplane_nat_") {
			name, _, _ := strings.Cut(line, "{")
			name, _, _ = strings.Cut(name, " ")
			if !strings.Contains(out, "# TYPE "+name+" ") {
				t.Errorf("series %q has no TYPE line", name)
			}
		}
	}
}

// NAT metrics stay absent when NAT is not configured: an empty family is
// noise on every scrape of every non-NAT router.
func TestRenderNATMetricsAbsentWhenDisabled(t *testing.T) {
	out := renderMetrics(metricsSnapshot{version: "test", drops: map[string]uint64{}})
	if strings.Contains(out, "teraplane_nat_") {
		t.Fatalf("NAT metrics rendered without NAT configured:\n%s", out)
	}
}

// The cardinality rule: NAT label values may only be things an operator
// configured. A session table's natural keys are unbounded, so anything that
// looks like a subscriber, remote peer, or flow must never appear.
func TestNATMetricsCardinalityIsBounded(t *testing.T) {
	m := natMetricsFixture()
	m.nat.Sessions.Pools = append(m.nat.Sessions.Pools,
		api.NATPoolInfo{Address: "203.0.113.2", PortsUsed: 1, PortsFree: 64511})
	out := renderMetrics(m)
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "teraplane_nat_") || !strings.Contains(line, "{") {
			continue
		}
		labels := line[strings.Index(line, "{")+1 : strings.Index(line, "}")]
		for _, kv := range strings.Split(labels, ",") {
			k, _, _ := strings.Cut(kv, "=")
			switch k {
			case "pool", "rule", "kind", "proto", "reason":
			default:
				t.Errorf("unbounded NAT metric label %q in %q", k, line)
			}
		}
	}
}

// A masquerade with no address on its interface drops what it would
// translate; the count is exported, and only once it is not zero.
func TestRenderNATNoExternalMetric(t *testing.T) {
	st := natMetricsFixture()
	if out := renderMetrics(st); strings.Contains(out, "teraplane_nat_no_external_total") {
		t.Error("exported with nothing dropped")
	}
	st.nat.NoExternal = 7
	if out := renderMetrics(st); !strings.Contains(out, "teraplane_nat_no_external_total 7") {
		t.Errorf("not exported:\n%s", out)
	}
}
