package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// Application identity is exactly the unbounded label the NAT metrics policy
// warns about: a busy edge sees hundreds of applications and a scanner can
// manufacture more, and Prometheus keeps every series it is ever shown. These
// tests pin the bound rather than trusting a comment.

func TestDPIMetricsCapApplicationCardinality(t *testing.T) {
	apps := api.AppState{Enabled: true}
	for i := 0; i < 500; i++ {
		apps.Apps = append(apps.Apps, api.App{
			Name: fmt.Sprintf("App%03d", i), Flows: 1, Packets: uint64(500 - i), Bytes: uint64(500 - i),
		})
	}
	var b strings.Builder
	renderDPIMetrics(&b, api.DPIState{Enabled: true}, apps)
	out := b.String()

	for _, family := range []string{
		"teraplane_application_flows", "teraplane_application_packets_total", "teraplane_application_bytes_total",
	} {
		n := strings.Count(out, family+"{")
		// top-N + other + classifying + unknown
		if want := dpiMaxAppSeries + 3; n != want {
			t.Fatalf("%s emitted %d series for 500 applications, want %d", family, n, want)
		}
		for _, must := range []string{`{application="other"}`, `{application="classifying"}`, `{application="unknown"}`} {
			if !strings.Contains(out, family+must) {
				t.Fatalf("%s is missing the %s bucket", family, must)
			}
		}
	}
	// The busiest applications are the ones that get series.
	if !strings.Contains(out, `teraplane_application_bytes_total{application="App000"}`) {
		t.Fatal("the busiest application did not get its own series")
	}
	if strings.Contains(out, `application="App499"`) {
		t.Fatal("a long-tail application got its own series")
	}
}

// Nothing outside the capped families may carry an application label, and no
// flow/DPI metric may carry a per-flow label (address, port).
func TestDPIMetricsHaveNoPerFlowLabels(t *testing.T) {
	var b strings.Builder
	renderDPIMetrics(&b, api.DPIState{Enabled: true, Classified: 1}, api.AppState{
		Enabled: true, Apps: []api.App{{Name: "GitHub", Flows: 1}},
	})
	renderFlowMetrics(&b, api.FlowState{Enabled: true, Active: 1, V4Active: 1})
	for _, line := range strings.Split(b.String(), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, banned := range []string{"src=", "dst=", "port=", "address=", "flow="} {
			if strings.Contains(line, banned) {
				t.Fatalf("per-flow label in %q", line)
			}
		}
		if strings.Contains(line, "application=") && !strings.HasPrefix(line, "teraplane_application_") {
			t.Fatalf("application label outside the capped families: %q", line)
		}
	}
}

// The counters an operator alerts on must be present whenever DPI is enabled,
// including at zero — an absent series reads as a missing feature.
func TestDPIMetricsAlwaysPresentWhenEnabled(t *testing.T) {
	var b strings.Builder
	renderDPIMetrics(&b, api.DPIState{Enabled: true}, api.AppState{Enabled: true})
	out := b.String()
	for _, want := range []string{
		"teraplane_dpi_flows_classifying",
		"teraplane_dpi_classified_total",
		"teraplane_dpi_unknown_total",
		"teraplane_dpi_giveup_total",
		"teraplane_dpi_orphaned_total",
		"teraplane_dpi_at_capacity_total",
		"teraplane_dpi_provisional_packets_total",
		"teraplane_app_denied_flows_total",
		"teraplane_app_deny_leaked_packets_total",
		"teraplane_app_deny_leaked_bytes_total",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s", want)
		}
	}
}

// Classification off means no DPI series at all, not a wall of zeros.
func TestDPIMetricsSilentWhenDisabled(t *testing.T) {
	var b strings.Builder
	renderDPIMetrics(&b, api.DPIState{}, api.AppState{})
	if b.Len() != 0 {
		t.Fatalf("disabled DPI emitted metrics:\n%s", b.String())
	}
}

// Both families are reported, always exactly two series.
func TestFlowMetricsPerFamily(t *testing.T) {
	var b strings.Builder
	renderFlowMetrics(&b, api.FlowState{Enabled: true, Active: 7, V4Active: 5, V6Active: 2})
	out := b.String()
	if !strings.Contains(out, `teraplane_flows_active_by_family{family="ipv4"} 5`) ||
		!strings.Contains(out, `teraplane_flows_active_by_family{family="ipv6"} 2`) {
		t.Fatalf("per-family gauges wrong:\n%s", out)
	}
	if n := strings.Count(out, "teraplane_flows_active_by_family{"); n != 2 {
		t.Fatalf("%d family series, want exactly 2", n)
	}
}

// Flow export series appear when a collector is configured, carry the numbers
// an operator alerts on, and stay silent otherwise.
func TestFlowExportMetrics(t *testing.T) {
	var b strings.Builder
	renderFlowMetrics(&b, api.FlowState{Enabled: true, Active: 3, V4Active: 3,
		Export: api.FlowExport{
			Enabled: true,
			Collectors: []api.FlowExportCollector{
				{Address: "198.51.100.9:4739", Format: "ipfix", Messages: 30, SendFails: 0},
				{Address: "198.51.100.10:2055", Format: "netflow-v9", Messages: 10, SendFails: 2},
			},
			Records: 1200, Interim: 300, Dropped: 7, Buffered: 12, Messages: 40, SendFails: 2,
		}})
	out := b.String()
	for _, want := range []string{
		"teraplane_flow_export_records_total 1200",
		"teraplane_flow_export_interim_records_total 300",
		// The one to alert on: a dropped record is a flow nobody will ever
		// have an answer about.
		"teraplane_flow_export_dropped_total 7",
		"teraplane_flow_export_messages_total 40",
		"teraplane_flow_export_send_failures_total 2",
		"teraplane_flow_export_buffered 12",
		// Per collector, labelled: which one stopped listening is the
		// question. The label set is bounded by configuration.
		`teraplane_flow_export_collector_messages_total{collector="198.51.100.9:4739",format="ipfix"} 30`,
		`teraplane_flow_export_collector_send_failures_total{collector="198.51.100.10:2055",format="netflow-v9"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

// No collector configured means no export series, not a wall of zeros an
// operator has to learn to ignore.
func TestFlowExportMetricsSilentWhenDisabled(t *testing.T) {
	var b strings.Builder
	renderFlowMetrics(&b, api.FlowState{Enabled: true, Active: 3})
	if strings.Contains(b.String(), "teraplane_flow_export") {
		t.Fatalf("export metrics emitted with no collector:\n%s", b.String())
	}
}

// `show applications -known` answers "what may an application term name?".
// Without it the only way to check a name is a commit that fails, which is
// what the unknown-application error used to point people at.
func TestApplicationsKnownListing(t *testing.T) {
	reg := dataplane.NewAppRegistry([]dataplane.AppEntry{
		{ExternalID: 1, Name: "BitTorrent"},
		{ExternalID: 2, Name: "Github"},
		{ExternalID: 3, Name: "GoogleDrive"},
	})
	// Index 0 is the registry's "no application" label, which the listing
	// excludes: a term naming it is refused at commit, so offering it as a
	// name would be offering a config that cannot be committed.
	all := reg.Names()
	var named []string
	for i, n := range all {
		if n == "" || dataplane.AppID(i) == dataplane.AppUnknown {
			continue
		}
		named = append(named, n)
	}
	if len(named) != 3 {
		t.Fatalf("listing offered %d names, want 3: %q (from %q)", len(named), named, all)
	}
	// The filter is a case-insensitive substring, so an operator can find
	// "GoogleDrive" without knowing how it is capitalised.
	var hits []string
	for _, n := range named {
		if strings.Contains(strings.ToLower(n), "google") {
			hits = append(hits, n)
		}
	}
	if len(hits) != 1 || hits[0] != "GoogleDrive" {
		t.Fatalf("substring match returned %q", hits)
	}
}
