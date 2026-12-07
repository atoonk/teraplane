package server

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

// The exposition for Intent-Based Forwarding (docs/DESIGN-IBF.md). Two rules
// are worth pinning: labels are bounded by configuration (group and member
// NAMES, never an address or a flow), and the member's state is a gauge rather
// than a label on the counters — a label whose value changes splits a counter
// into two series and breaks rate() exactly when a member is drained, which is
// the moment a dashboard matters most.
func TestRenderForwardingMetrics(t *testing.T) {
	snap := metricsSnapshot{version: "test", drops: map[string]uint64{}, fwd: api.ForwardingState{
		Enabled:   true,
		Redecided: 7,
		Groups: []api.ForwardingGroupInfo{{
			Name: "isp-all", Table: "main", Fallback: "fib",
			Decisions: 1000, Fallbacks: 3, Drops: 0,
			Members: []api.ForwardingMemberInfo{
				{Name: "isp-a", NextHop: "192.0.2.1", Weight: 3, Admin: "enabled",
					Health: "healthy", State: "active", SharePct: 75, Packets: 500, Bytes: 60000},
				{Name: "isp-b", NextHop: "198.51.100.1", Weight: 1, Admin: "drain",
					AdminReason: "operator", Health: "healthy", State: "draining",
					SharePct: 0, Packets: 20, Bytes: 2400},
			},
		}},
	}}
	out := renderMetrics(snap)
	for _, want := range []string{
		`teraplane_forwarding_member_packets_total{group="isp-all",member="isp-a"} 500`,
		`teraplane_forwarding_member_bytes_total{group="isp-all",member="isp-b"} 2400`,
		`teraplane_forwarding_member_share_percent{group="isp-all",member="isp-a"} 75`,
		`teraplane_forwarding_member_state{group="isp-all",member="isp-a"} 0`,
		`teraplane_forwarding_member_state{group="isp-all",member="isp-b"} 2`, // draining
		`teraplane_forwarding_group_decisions_total{group="isp-all"} 1000`,
		`teraplane_forwarding_group_fallback_total{group="isp-all"} 3`,
		`teraplane_forwarding_redecided_total 7`,
		"# TYPE teraplane_forwarding_member_state gauge",
		"# TYPE teraplane_forwarding_member_packets_total counter",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing metric line:\n%s", want)
		}
	}
	// A member's address must not become a label: renaming a next-hop would
	// silently start a new series, and the operator alerts on the name.
	if strings.Contains(out, `192.0.2.1"`) {
		t.Error("a member's address must not appear as a metric label")
	}
	// And the state must not be a label on the counters.
	if strings.Contains(out, `_total{group="isp-all",member="isp-b",state=`) {
		t.Error("state must not label a counter")
	}
}

// With the feature off, it contributes nothing at all.
func TestRenderForwardingMetricsOff(t *testing.T) {
	out := renderMetrics(metricsSnapshot{version: "test", drops: map[string]uint64{}})
	if strings.Contains(out, "teraplane_forwarding") {
		t.Error("unconfigured forwarding must emit no series")
	}
}

// TestForwardingMetricsReportBothFamilies covers the IPv6 blind spot.
//
// There was one share series, and it was the IPv4 one. A group may legitimately
// mix an IPv4 member with an IPv6 one — the bucket tables are separate — so a
// member carrying ALL of a group's IPv6 traffic exported a share of 0, and an
// IPv6-only group exported 0 for every member it had.
func TestForwardingMetricsReportBothFamilies(t *testing.T) {
	snap := metricsSnapshot{version: "test", drops: map[string]uint64{}, fwd: api.ForwardingState{
		Enabled: true,
		Groups: []api.ForwardingGroupInfo{{
			Name: "mixed", Table: "main", Fallback: "fib",
			Decisions: 40, UntrackedPackets: 9,
			Members: []api.ForwardingMemberInfo{
				// v4-only: carries every IPv4 flow, no IPv6 at all.
				{Name: "v4", NextHop: "192.0.2.1", Weight: 1, Admin: "enabled",
					Health: "healthy", State: "active", SharePct: 100, SharePct6: 0},
				// v6-only: the member the single series used to report as 0.
				{Name: "v6", NextHop: "2001:db8::1", Weight: 1, Admin: "enabled",
					Health: "healthy", State: "active", SharePct: 0, SharePct6: 100},
			},
		}},
	}}
	out := renderMetrics(snap)
	for _, want := range []string{
		`teraplane_forwarding_member_share_percent{group="mixed",member="v4"} 100`,
		`teraplane_forwarding_member_share6_percent{group="mixed",member="v6"} 100`,
		`teraplane_forwarding_member_share_percent{group="mixed",member="v6"} 0`,
		`teraplane_forwarding_member_share6_percent{group="mixed",member="v4"} 0`,
		// Packets steered with no flow behind them are their own series, not
		// added into a count of flows.
		`teraplane_forwarding_group_decisions_total{group="mixed"} 40`,
		`teraplane_forwarding_group_untracked_packets_total{group="mixed"} 9`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing exposition line:\n  %s", want)
		}
	}
}

// TestForwardingEligibilityMetrics: eligibility is a separate dimension from
// admin and health and gets separate series, with the same bounded labels. In
// particular there is no per-destination metric — that would be exactly the
// unbounded cardinality this exposition exists to avoid, and the per-destination
// question belongs to `explain`.
func TestForwardingEligibilityMetrics(t *testing.T) {
	snap := metricsSnapshot{version: "test", drops: map[string]uint64{}, fwd: api.ForwardingState{
		Enabled: true,
		Groups: []api.ForwardingGroupInfo{{
			Name: "internet", Table: "main", Fallback: "fib",
			Members: []api.ForwardingMemberInfo{
				{Name: "isp-a", Admin: "enabled", Health: "healthy", State: "active",
					EligBound: true, EligBinding: "inferred", Coverage: "all", EligState: "fresh"},
				{Name: "isp-b", Admin: "enabled", Health: "healthy", State: "active",
					EligBound: true, EligBinding: "explicit", Coverage: "partial", EligState: "stale"},
				// A v6-only member: no IPv4 coverage at all, full IPv6 coverage.
				{Name: "isp-a6", NextHop: "2001:db8:1::2", Admin: "enabled", Health: "healthy", State: "active",
					EligBound: true, EligBinding: "inferred", Coverage: "none", Coverage6: "all", EligState: "fresh"},
				{Name: "backup", Admin: "enabled", Health: "healthy", State: "active"},
			},
		}},
	}}
	out := renderMetrics(snap)
	for _, want := range []string{
		`teraplane_forwarding_member_eligibility_coverage{group="internet",member="isp-a"} 1`,
		`teraplane_forwarding_member_eligibility_coverage{group="internet",member="isp-b"} 2`,
		// An unbound member reports 0, not "none": eligibility does not apply.
		`teraplane_forwarding_member_eligibility_coverage{group="internet",member="backup"} 0`,
		// Coverage is per family. A single IPv4 series would report the v6-only
		// member as holding a path to nothing, which is the opposite of true —
		// the same mistake a single share series made before it.
		`teraplane_forwarding_member_eligibility_coverage{group="internet",member="isp-a6"} 3`,
		`teraplane_forwarding_member_eligibility_coverage6{group="internet",member="isp-a6"} 1`,
		`teraplane_forwarding_member_eligibility_state{group="internet",member="isp-a"} 2`,
		`teraplane_forwarding_member_eligibility_state{group="internet",member="isp-b"} 3`,
		// A stale feed must NOT show up as degraded health.
		`teraplane_forwarding_member_state{group="internet",member="isp-b"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing exposition line:\n  %s", want)
		}
	}
	if strings.Contains(out, "prefix=") || strings.Contains(out, "destination=") {
		t.Error("a per-destination label appeared in the exposition")
	}
}
