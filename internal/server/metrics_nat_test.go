package server

// M0 (docs/DESIGN-CGNAT.md): NAT metrics. renderMetrics is pure, so the
// exposition can be asserted directly — including the cardinality rule that
// matters for a NAT table: labels come from configuration (pool address, rule
// name, protocol), never from traffic (subscribers, flows).

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/dataplane"
)

func natMetricsFixture() metricsSnapshot {
	return metricsSnapshot{
		version: "test",
		drops:   map[string]uint64{},
		nat: api.NATState{
			Enabled: true, SNAT: 100, DNAT: 90, Passthrough: 5,
			SessCreated: 42, SessExpired: 12, SessCleared: 7, SessActive: 23, OutOfPorts: 3,
			SweepExamined: 57, SweepOwing: 4, SweepLagSec: 9, SweepWaitSec: 6, SweepPasses: 77,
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
		"teraplane_nat_sessions_active 23",
		"teraplane_nat_sessions_created_total 42",
		"teraplane_nat_sessions_expired_total 12",
		"teraplane_nat_sessions_cleared_total 7",
		"teraplane_nat_out_of_ports_total 3",
		"# TYPE teraplane_nat_sweep_examined_total counter",
		"teraplane_nat_sweep_examined_total 57",
		"# TYPE teraplane_nat_sweep_owing_positions gauge",
		"teraplane_nat_sweep_owing_positions 4",
		"# TYPE teraplane_nat_sweep_passes_total counter",
		"teraplane_nat_sweep_passes_total 77",
		"# TYPE teraplane_nat_sweep_lag_seconds gauge",
		"teraplane_nat_sweep_lag_seconds 9",
		"# TYPE teraplane_nat_sweep_clock_wait_seconds gauge",
		"teraplane_nat_sweep_clock_wait_seconds 6",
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

// The store's numbers about its sweep reach the state, each in its own field, and from
// there the metrics.
func TestNATSweepNumbersReachTheStateAndTheMetrics(t *testing.T) {
	var st api.NATState
	natSweepState(&st, dataplane.NATSweepStats{Examined: 11, Owing: 22, LagSec: 33, WaitSec: 44, Passes: 55})
	if st.SweepExamined != 11 || st.SweepOwing != 22 || st.SweepLagSec != 33 || st.SweepWaitSec != 44 || st.SweepPasses != 55 {
		t.Fatalf("the state has %+v", st)
	}
	st.Enabled = true
	out := renderMetrics(metricsSnapshot{version: "test", drops: map[string]uint64{}, nat: st})
	for _, w := range []string{
		"teraplane_nat_sweep_examined_total 11",
		"teraplane_nat_sweep_owing_positions 22",
		"teraplane_nat_sweep_lag_seconds 33",
		"teraplane_nat_sweep_clock_wait_seconds 44",
		"teraplane_nat_sweep_passes_total 55",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("metrics missing %q", w)
		}
	}
}
