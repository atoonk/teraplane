package server

// The attribution-log and port-block metrics.
//
// This whole surface had no tests, including teraplane_nat_log_dropped_total —
// the one number the documentation tells operators to alert on. Nothing asserted
// it was emitted at all, so a refactor that dropped it would have shipped, and
// the failure mode is silent: the alert simply never fires, and the gap in the
// log is found by whoever needed the missing record.
//
// renderMetrics is pure, so the exposition is asserted directly.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

func natLogFixture() metricsSnapshot {
	m := natMetricsFixture()
	m.natLog = api.NATLogging{
		Enabled: true, Capacity: 4096, Pending: 12, Emitted: 90210, Dropped: 7,
		RateLimited:   3,
		BlocksEnabled: true, BlockSize: 128, MaxBlocks: 4, BlockIdleSecs: 120,
		BlocksLive: 504, BlocksFreed: 60,
		GridUsed: 1008, GridCap: 2016, GridFull: 5,
		InterimInterval: 900, ObservationDomain: 1,
		Collectors: []api.NATLogCollector{
			{Address: "10.0.0.5", Port: 4739, Format: "ipfix", Sent: 88000, Failed: 2},
			{Address: "10.0.0.6", Port: 514, Format: "syslog", Sent: 1200, Failed: 0},
		},
	}
	return m
}

// TestNATLogMetricsAreEmitted covers every family renderNATLogging produces, by
// name and value. Names are the contract an operator's alerts are written
// against, so renaming one silently is a broken alert nobody notices.
func TestNATLogMetricsAreEmitted(t *testing.T) {
	out := renderMetrics(natLogFixture())
	for _, want := range []string{
		"teraplane_nat_log_events_total 90210",
		"teraplane_nat_log_dropped_total 7",
		"teraplane_nat_log_rate_limited_total 3",
		"teraplane_nat_log_queue_depth 12",
		"teraplane_nat_log_queue_capacity 4096",
		"teraplane_nat_port_blocks_live 504",
		"teraplane_nat_port_blocks_freed_total 60",
		`teraplane_nat_log_sent_total{collector="10.0.0.5:4739",format="ipfix"} 88000`,
		`teraplane_nat_log_send_failed_total{collector="10.0.0.6:514",format="syslog"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing from the exposition:\n  %s", want)
		}
	}
}

// TestNATLogDroppedIsAlwaysPresentWhenLoggingIsOn: the alerting metric must be
// emitted at ZERO too.
//
// A counter that only appears once it is non-zero cannot be alerted on: the
// alert expression has no series to evaluate until the moment it is already too
// late, and "no data" is not an alert state anybody pages on.
func TestNATLogDroppedIsAlwaysPresentWhenLoggingIsOn(t *testing.T) {
	m := natLogFixture()
	m.natLog.Dropped = 0
	m.natLog.RateLimited = 0
	out := renderMetrics(m)
	if !strings.Contains(out, "teraplane_nat_log_dropped_total 0") {
		t.Fatal("teraplane_nat_log_dropped_total is absent at zero, so an alert " +
			"on it has nothing to evaluate until the gap has already happened")
	}
	if !strings.Contains(out, "# TYPE teraplane_nat_log_dropped_total counter") {
		t.Error("the dropped metric has no TYPE line")
	}
}

// TestNATLogMetricsAbsentWhenDisabled: no logging block, no series. A permanently
// zero family on every box that does not use the feature is noise in every
// dashboard and cost in every scrape.
func TestNATLogMetricsAbsentWhenDisabled(t *testing.T) {
	m := natLogFixture()
	m.natLog = api.NATLogging{Enabled: false}
	if out := renderMetrics(m); strings.Contains(out, "teraplane_nat_log_") {
		t.Fatal("attribution-log metrics are emitted with logging disabled")
	}
}

// TestBlockGridMetricsReportTheBindingResource is the observability fix from the
// scale review, at the exposition layer.
//
// Pool utilization used to be computed from ports alone, which under port-block
// allocation reads near zero at the exact moment an address stops seating
// subscribers. The headline gauge must follow the resource that binds.
func TestBlockGridMetricsReportTheBindingResource(t *testing.T) {
	m := natMetricsFixture()
	// An address whose grid is FULL with almost no ports handed out: 1008 of
	// 1008 slots at a 512-port block is 126 subscribers, and each holds one
	// port, so 126 of 64512 ports = 0.2%.
	m.nat.Sessions.Pools = []api.NATPoolInfo{{
		Address: "198.51.100.1", PortsUsed: 126, PortsFree: 64386,
		Util: 1.0, BlocksUsed: 1008, BlocksCap: 1008, BlockUtil: 1.0,
	}}
	out := renderMetrics(m)
	for _, want := range []string{
		`teraplane_nat_port_blocks_used{pool="198.51.100.1"} 1008`,
		`teraplane_nat_port_blocks_capacity{pool="198.51.100.1"} 1008`,
		`teraplane_nat_block_utilization{pool="198.51.100.1"} 1`,
		`teraplane_nat_pool_utilization{pool="198.51.100.1"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing from the exposition:\n  %s", want)
		}
	}
	if strings.Contains(out, `teraplane_nat_pool_utilization{pool="198.51.100.1"} 0.001`) {
		t.Error("pool utilization is still reporting ports on a grid-full address")
	}
}

// TestBlockGridMetricsAbsentWithoutBlocks: an address port blocks do not apply
// to must not grow three permanently-zero series.
func TestBlockGridMetricsAbsentWithoutBlocks(t *testing.T) {
	out := renderMetrics(natMetricsFixture()) // the fixture pool has no grid
	for _, name := range []string{
		"teraplane_nat_port_blocks_used",
		"teraplane_nat_port_blocks_capacity",
		"teraplane_nat_block_utilization",
	} {
		if strings.Contains(out, name) {
			t.Errorf("%s is emitted for a pool with no port blocks", name)
		}
	}
}

// TestNATLogMetricLabelsStayBounded: the cardinality rule, restated for the log
// families. Collector labels come from configuration and are a handful; a
// subscriber label would be a new series per customer.
func TestNATLogMetricLabelsStayBounded(t *testing.T) {
	out := renderMetrics(natLogFixture())
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "teraplane_nat_") || !strings.Contains(line, "{") {
			continue
		}
		labels := line[strings.Index(line, "{")+1 : strings.LastIndex(line, "}")]
		for _, kv := range strings.Split(labels, ",") {
			k := strings.TrimSpace(strings.SplitN(kv, "=", 2)[0])
			switch k {
			case "pool", "rule", "kind", "proto", "collector", "format":
			default:
				t.Errorf("unbounded label %q in: %s", k, line)
			}
		}
	}
}

// TestRefusalReasonsAreExported is the operator's deployment condition: "I can
// watch a gauge climb but I cannot page on customers being turned away."
//
// The refusal table existed only in `show nat errors`. The gauges say a
// resource is nearly gone; this says service is already being denied, and names
// which resource did it — which is the difference between a capacity ticket and
// a page.
func TestRefusalReasonsAreExported(t *testing.T) {
	m := natMetricsFixture()
	m.nat.Failures = []api.NATFailure{
		{Reason: "block-grid-full", Count: 41},
		{Reason: "pool-exhausted", Count: 0},
		{Reason: "subscriber-port-limit", Count: 7},
	}
	out := renderMetrics(m)
	for _, want := range []string{
		`teraplane_nat_refusals_total{reason="block-grid-full"} 41`,
		`teraplane_nat_refusals_total{reason="pool-exhausted"} 0`,
		`teraplane_nat_refusals_total{reason="subscriber-port-limit"} 7`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing from the exposition:\n  %s", want)
		}
	}
}

// TestDroppedRecordsIsSeparateFromDroppedRefusals: the two classes must not
// share one alert.
//
// A dropped attribution record is a permanent hole. A dropped refusal is the
// half-shard reservation doing its job, and anyone who can provoke refusals can
// drive it indefinitely without costing a single attribution record. Alerting on
// the total lets that traffic bury the signal, and an alert that cries wolf for
// a week is an alert nobody reads on the day it matters.
func TestDroppedRecordsIsSeparateFromDroppedRefusals(t *testing.T) {
	m := natLogFixture()
	m.natLog.Dropped = 900000
	m.natLog.DroppedRefusals = 900000
	m.natLog.DroppedRecords = 0
	out := renderMetrics(m)
	if !strings.Contains(out, "teraplane_nat_log_dropped_records_total 0") {
		t.Error("no separate attribution-loss counter, so a refusal flood is " +
			"indistinguishable from a hole in the log")
	}
	if !strings.Contains(out, "teraplane_nat_log_dropped_refusals_total 900000") {
		t.Error("the refusal drops are not reported on their own")
	}
	if !strings.Contains(out, "teraplane_nat_log_dropped_total 900000") {
		t.Error("the combined counter was removed; existing alerts would break silently")
	}
}

// TestRefusalNotesPointTheRightWay guards the class of error a reviewer found in
// two of the four operator-facing remediation strings.
//
// `show nat errors` told the operator to RAISE port-block-size on a grid-full
// pool, and contradicted itself inside its own parenthesis. Raising it is what
// causes grid exhaustion: 128 seats 504 subscribers per address, 512 seats 126.
// A NOC tech following that at 3am halves the remaining capacity mid-incident.
//
// The commit-time path had it right all along, with a comment warning about
// exactly this — which is what makes it worth a test rather than a re-read.
func TestRefusalNotesPointTheRightWay(t *testing.T) {
	for _, f := range natFailureTable(dataplane.CGRefusals{
		SessionLimit: 1, PortLimit: 2, PoolExhausted: 3, StoreFull: 4,
		PortlessCollision: 5, BlockGridFull: 6, DetGround: 7, KeyTaken: 8, Transient: 10,
	}) {
		note := strings.ToLower(f.Note)
		if f.Reason != "block-grid-full" {
			continue
		}
		if strings.Contains(note, "raise port-block-size") &&
			!strings.Contains(note, "raising port-block-size makes this worse") {
			t.Errorf("%s tells the operator to raise port-block-size, which is "+
				"what causes it:\n%s", f.Reason, f.Note)
		}
		if !strings.Contains(note, "lower port-block-size") {
			t.Errorf("%s does not name the remediation that works:\n%s", f.Reason, f.Note)
		}
		if !strings.Contains(note, "block_utilization") {
			t.Errorf("%s does not name the metric to look at:\n%s", f.Reason, f.Note)
		}
	}
	want := map[string]uint64{"pool-exhausted": 3, "transient": 10}
	for _, f := range natFailureTable(dataplane.CGRefusals{PoolExhausted: 3, Transient: 10}) {
		if f.Count != want[f.Reason] {
			t.Errorf("%s: %d, want %d", f.Reason, f.Count, want[f.Reason])
		}
		delete(want, f.Reason)
	}
	if len(want) != 0 {
		t.Errorf("not in the table: %v", want)
	}
	// Every reason must carry a note; a bare count during an incident is a
	// question, not an answer.
	for _, f := range natFailureTable(dataplane.CGRefusals{}) {
		if f.Reason == "" || f.Note == "" {
			t.Errorf("refusal reason %q has no remediation note", f.Reason)
		}
	}
}

// The note on the port limit has to lead to a configuration that is accepted: the limit is one
// for all cgnat rules, and a commit that raises it in one of them only is refused.
func TestPortLimitNoteFitsTheValidation(t *testing.T) {
	valid := func(alpha, beta int) error {
		cfg, err := config.Parse("t", fmt.Sprintf(`interfaces {
    a { driver afpacket; address 10.1.0.1/24; nat inside; }
    b { driver afpacket; address 203.0.113.1/24; nat outside; }
}
nat {
    pool p { prefix 198.51.100.0/30; }
    cgnat alpha { from 10.1.0.0/25; pool p; max-ports-per-subscriber %d; }
    cgnat beta { from 10.1.0.128/25; pool p; max-ports-per-subscriber %d; }
}`, alpha, beta))
		if err != nil {
			t.Fatal(err)
		}
		return config.Validate(cfg)
	}
	for _, same := range []int{128, 256} {
		if err := valid(same, same); err != nil {
			t.Errorf("%d ports in both rules: %v", same, err)
		}
	}
	if err := valid(256, 128); err == nil || !strings.Contains(err.Error(), "max-ports-per-subscriber") {
		t.Errorf("raised in one rule only: %v, want a complaint about max-ports-per-subscriber", err)
	}
	for _, f := range natFailureTable(dataplane.CGRefusals{}) {
		if f.Reason == "subscriber-port-limit" && !strings.Contains(f.Note, "in all of them") {
			t.Errorf("the note does not say to raise it in every rule: %s", f.Note)
		}
	}
}
