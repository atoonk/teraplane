package server

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

func TestRenderMetrics(t *testing.T) {
	out := renderMetrics(metricsSnapshot{
		version: "0.1.0",
		ifs: []api.Interface{
			{Name: "eth0", RxPackets: 10, RxBytes: 640, TxPackets: 8, TxBytes: 512},
			{Name: "eth1", RxPackets: 3, RxBytes: 192, TxPackets: 3, TxBytes: 192, PeerMemoryFaults: 2, FailedQueues: 3},
		},
		rxPkts: 13, rxBytes: 832, txPkts: 11, txBytes: 704,
		panics:  0,
		workers: 4,
		drops:   map[string]uint64{"no-route": 2, "ttl-expired": 1},
	})

	must := func(substr string) {
		t.Helper()
		if !strings.Contains(out, substr) {
			t.Errorf("metrics output missing %q\n---\n%s", substr, out)
		}
	}
	// HELP/TYPE headers
	must("# HELP teraplane_interface_rx_packets_total")
	must("# TYPE teraplane_interface_rx_packets_total counter")
	must("# TYPE teraplane_workers gauge")
	// per-interface series
	must(`teraplane_interface_rx_packets_total{interface="eth0"} 10`)
	must(`teraplane_interface_tx_bytes_total{interface="eth1"} 192`)
	must(`teraplane_interface_peer_memory_faults_total{interface="eth0"} 0`)
	must(`teraplane_interface_peer_memory_faults_total{interface="eth1"} 2`)
	must("# HELP teraplane_interface_failed_queues Failed queues of the interface, receive and transmit counted separately (expected 0). " + api.FailedQueueAdvice + " The reason is in show interfaces.\n")
	must(`teraplane_interface_failed_queues{interface="eth0"} 0`)
	must(`teraplane_interface_failed_queues{interface="eth1"} 3`)
	// globals
	must("teraplane_rx_packets_total 13\n")
	must("teraplane_workers 4\n")
	must("teraplane_panics_total 0\n")
	// drops by reason, sorted (no-route before ttl-expired)
	must(`teraplane_drops_total{reason="no-route"} 2`)
	must(`teraplane_drops_total{reason="ttl-expired"} 1`)
	if i, j := strings.Index(out, `reason="no-route"`), strings.Index(out, `reason="ttl-expired"`); i > j {
		t.Errorf("drop reasons not sorted: no-route at %d, ttl-expired at %d", i, j)
	}
	// build info
	must(`teraplane_build_info{version="0.1.0"} 1`)
}

func TestPromEsc(t *testing.T) {
	if got := promEsc(`a"b\c`); got != `a\"b\\c` {
		t.Errorf("promEsc = %q", got)
	}
}

func TestRenderBGPMetrics(t *testing.T) {
	out := renderMetrics(metricsSnapshot{
		version: "0.1.0",
		bgp: api.BGPState{
			Enabled: true, LocalAS: 65001,
			Neighbors: []api.BGPNeighborInfo{
				{Address: "10.0.0.2", PeerAS: 65002, Table: "", SessionState: "ESTABLISHED",
					Received: 5, Accepted: 4, UptimeSecs: 90, MsgRcvd: 120, MsgSent: 119},
				{Address: "10.0.1.2", PeerAS: 65003, Table: "red", SessionState: "ACTIVE",
					Received: 0, Accepted: 0, UptimeSecs: 0, MsgRcvd: 0, MsgSent: 3},
			},
		},
	})
	must := func(substr string) {
		t.Helper()
		if !strings.Contains(out, substr) {
			t.Errorf("missing %q\n---\n%s", substr, out)
		}
	}
	must("# TYPE teraplane_bgp_neighbor_up gauge")
	must(`teraplane_bgp_neighbor_up{neighbor="10.0.0.2",peer_as="65002",table="main"} 1`)
	must(`teraplane_bgp_neighbor_up{neighbor="10.0.1.2",peer_as="65003",table="red"} 0`)
	must(`teraplane_bgp_neighbor_uptime_seconds{neighbor="10.0.0.2",peer_as="65002",table="main"} 90`)
	must(`teraplane_bgp_routes_received{neighbor="10.0.0.2",peer_as="65002",table="main"} 5`)
	must(`teraplane_bgp_routes_accepted{neighbor="10.0.0.2",peer_as="65002",table="main"} 4`)
	must(`teraplane_bgp_routes_rejected{neighbor="10.0.0.2",peer_as="65002",table="main"} 1`)
	must(`teraplane_bgp_messages_sent_total{neighbor="10.0.1.2",peer_as="65003",table="red"} 3`)
}

func TestRenderBGPMetricsDisabled(t *testing.T) {
	out := renderMetrics(metricsSnapshot{version: "0.1.0", bgp: api.BGPState{Enabled: false}})
	if strings.Contains(out, "teraplane_bgp_") {
		t.Errorf("BGP metrics should be absent when disabled:\n%s", out)
	}
}
