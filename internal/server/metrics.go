package server

// Prometheus / OpenMetrics exporter. Served on a SEPARATE plain-TCP listener
// (Prometheus scrapes over HTTP, not the management unix socket), enabled by the
// daemon's -metrics <addr> flag. Read-only over the counters the dataplane
// already maintains (WorkerStats + the per-interface aggregation shared with
// GET /v1/state/interfaces), formatted as Prometheus text exposition v0.0.4.

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/atoonk/teraplane/api"
	"time"
)

// MetricsServer returns an *http.Server whose handler serves /metrics (and a
// tiny landing page). The caller sets Addr and runs ListenAndServe; nothing is
// started here, so the daemon owns start/stop.
func (s *Server) MetricsServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", s.metricsHandler)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><head><title>Teraplane</title></head><body>`+
			`<h1>Teraplane</h1><p><a href="/metrics">Metrics</a></p></body></html>`)
	})
	return &http.Server{Handler: mux}
}

// metricsSnapshot is the data the exporter renders — gathered from live state,
// then formatted by the pure renderMetrics so the formatting is unit-testable.
type metricsSnapshot struct {
	version                          string
	ifs                              []api.Interface
	rxPkts, rxBytes, txPkts, txBytes uint64
	panics                           uint64
	workers                          int
	drops                            map[string]uint64      // by reason
	bgp                              api.BGPState           // embedded speaker (Enabled=false if off)
	nat                              api.NATState           // NAT (Enabled=false if no rules)
	natLog                           api.NATLogging         // CGNAT attribution log (Enabled=false if unconfigured)
	pcp                              api.PCPStats           // Port Control Protocol server (Enabled=false if off)
	wg                               api.WireguardStateList // static wireguard interfaces (empty if none)
	flows                            api.FlowState          // generic flow table (Enabled=false if off)
	dpi                              api.DPIState           // classification (Enabled=false if off)
	apps                             api.AppState           // per-application traffic
	geo                              api.GeoIPState         // geo databases (Enabled=false if none loaded)
	mpls                             api.MPLSState          // MPLS label switching (Enabled=false if off)
	fwd                              api.ForwardingState    // intent-based forwarding (Enabled=false if off)
	bmp                              api.BMPState           // BMP provenance feed (Configured=false if off)
	rib                              api.RibStats           // how the RIB recomputed after its changes
	sess                             api.SessionTables      // the DNAT and endpoint-policy session tables
}

// metricsHandler gathers live counters and writes the Prometheus exposition.
func (s *Server) metricsHandler(w http.ResponseWriter, r *http.Request) {
	snap := metricsSnapshot{version: s.version, ifs: s.gatherInterfaces(), drops: map[string]uint64{},
		bgp: s.gatherBGP(), nat: s.gatherNAT(), natLog: s.gatherNATLogging(), pcp: s.gatherPCP(), wg: s.gatherWireguard(),
		flows: s.gatherFlows(), dpi: s.gatherDPI(), apps: s.gatherApps(), geo: s.gatherGeoIP(),
		mpls: s.gatherMPLS(), fwd: s.gatherForwarding(), bmp: s.gatherBMP(),
		rib: ribStatsAPI(s.engine.RIB().Stats()), sess: s.gatherSessionTables()}
	for _, ws := range s.engine.Runner().Stats() {
		snap.rxPkts += ws.RxPackets
		snap.rxBytes += ws.RxBytes
		snap.txPkts += ws.TxPackets
		snap.txBytes += ws.TxBytes
		snap.panics += ws.Panics
		for k, n := range ws.Drops {
			snap.drops[k] += n
		}
		snap.workers++
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(renderMetrics(snap)))
}

// renderMetrics formats a snapshot as Prometheus text exposition. Pure (no I/O,
// no engine) so it is unit-testable.
func renderMetrics(m metricsSnapshot) string {
	var b strings.Builder
	renderFlowMetrics(&b, m.flows)
	renderDPIMetrics(&b, m.dpi, m.apps)
	renderGeoMetrics(&b, m.geo)
	renderMPLSMetrics(&b, m.mpls)
	renderForwardingMetrics(&b, m.fwd)

	metricHead(&b, "teraplane_build_info", "gauge", "Build info; value is always 1.")
	fmt.Fprintf(&b, "teraplane_build_info{version=\"%s\"} 1\n", promEsc(m.version))

	// Per-interface RX/TX (the same aggregation GET /v1/state/interfaces uses).
	family(&b, "teraplane_interface_rx_packets_total", "counter", "Received packets per interface.",
		m.ifs, func(e api.Interface) uint64 { return e.RxPackets })
	family(&b, "teraplane_interface_rx_bytes_total", "counter", "Received bytes per interface.",
		m.ifs, func(e api.Interface) uint64 { return e.RxBytes })
	family(&b, "teraplane_interface_tx_packets_total", "counter", "Transmitted packets per interface.",
		m.ifs, func(e api.Interface) uint64 { return e.TxPackets })
	family(&b, "teraplane_interface_tx_bytes_total", "counter", "Transmitted bytes per interface.",
		m.ifs, func(e api.Interface) uint64 { return e.TxBytes })
	family(&b, "teraplane_interface_rx_kernel_drops_total", "counter",
		"Packets the kernel discarded on the interface's receive ring before the dataplane read them.",
		m.ifs, func(e api.Interface) uint64 { return e.RxKernelDrops })
	family(&b, "teraplane_interface_rx_ring_mismatch_total", "counter",
		"Packets the low-latency AF_PACKET ring read from the socket queue that did not match their ring slot. "+
			"Any value above zero means the kernel does not behave as that ring expects: set TERAPLANE_AFPACKET_LOW_LATENCY=0.",
		m.ifs, func(e api.Interface) uint64 { return e.RxRingMismatch })
	family(&b, "teraplane_interface_failed_queues", "gauge",
		"Failed queues of the interface, receive and transmit counted separately (expected 0). Their traffic is lost until the port is opened again, "+
			"by a commit that restarts the ports or a restart of Teraplane; other queues and ports go on.",
		m.ifs, func(e api.Interface) uint64 { return uint64(e.FailedQueues) })
	family(&b, "teraplane_interface_peer_memory_faults_total", "counter",
		"Times a memif or vhost-user interface gave up a peer connection because the shared memory became inaccessible, the handshake included. "+
			"Starts at 0 again when the port restarts.",
		m.ifs, func(e api.Interface) uint64 { return e.PeerMemoryFaults })

	// Global totals.
	scalar(&b, "teraplane_rx_packets_total", "counter", "Total received packets across all workers.", m.rxPkts)
	scalar(&b, "teraplane_tx_packets_total", "counter", "Total transmitted packets across all workers.", m.txPkts)
	scalar(&b, "teraplane_rx_bytes_total", "counter", "Total received bytes across all workers.", m.rxBytes)
	scalar(&b, "teraplane_tx_bytes_total", "counter", "Total transmitted bytes across all workers.", m.txBytes)
	scalar(&b, "teraplane_workers", "gauge", "Number of dataplane workers.", uint64(m.workers))
	scalar(&b, "teraplane_panics_total", "counter", "Recovered dataplane panics (expected 0).", m.panics)

	// Drops by reason (sorted for stable output).
	metricHead(&b, "teraplane_drops_total", "counter", "Dropped packets by reason.")
	reasons := make([]string, 0, len(m.drops))
	for k := range m.drops {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	for _, k := range reasons {
		fmt.Fprintf(&b, "teraplane_drops_total{reason=\"%s\"} %d\n", promEsc(k), m.drops[k])
	}

	renderRIB(&b, m.rib)
	renderBGP(&b, m.bgp)
	renderBMP(&b, m.bmp)
	renderNAT(&b, m.nat)
	renderSessionTables(&b, m.sess)
	renderWireguard(&b, m.wg)
	renderNATLogging(&b, m.natLog)
	renderPCP(&b, m.pcp)
	return b.String()
}

// renderRIB writes the RIB's settle counters. The one to watch is the full
// settle: it recomputes every table under the engine lock, so its rate times
// its duration is time during which no commit and no other route change runs.
func renderRIB(b *strings.Builder, st api.RibStats) {
	metricHead(b, "teraplane_rib_settles_total", "counter",
		"RIB recomputations by kind. incremental rescored only the changed prefixes, or what depends on a changed connected or local route or link; full-base recomputed every table because a source distance changed; full-resolver because a changed prefix covers a next hop.")
	fmt.Fprintf(b, "teraplane_rib_settles_total{kind=\"incremental\"} %d\n", st.Incremental)
	fmt.Fprintf(b, "teraplane_rib_settles_total{kind=\"full-base\"} %d\n", st.FullBase)
	fmt.Fprintf(b, "teraplane_rib_settles_total{kind=\"full-resolver\"} %d\n", st.FullResolver)
	metricHead(b, "teraplane_rib_full_settle_seconds_total", "counter",
		"Time spent in full RIB recomputations. The engine lock is held throughout.")
	fmt.Fprintf(b, "teraplane_rib_full_settle_seconds_total %g\n", st.FullSeconds)
	metricHead(b, "teraplane_rib_full_settle_max_seconds", "gauge",
		"The longest full RIB recomputation since start.")
	fmt.Fprintf(b, "teraplane_rib_full_settle_max_seconds %g\n", st.MaxFullSeconds)
	scalar(b, "teraplane_rib_next_hops", "gauge", "Distinct next hops the RIB tracks.", uint64(st.NextHops))
	if st.VerifyOK+st.VerifyMismatch > 0 {
		scalar(b, "teraplane_rib_verify_mismatch_total", "counter",
			"Incremental settles whose result differed from a full recomputation (TERAPLANE_RIB_VERIFY only; expected 0).", st.VerifyMismatch)
	}
}

// renderNAT writes NAT metrics. Labels stay bounded by configuration —
// protocol, external pool address, rule name, drop reason — because a NAT
// table's natural keys (subscribers, flows) would blow up cardinality. What an
// operator pages on lives here: pool utilization and out-of-ports.
// renderWireguard emits the static-wireguard families: per-interface tunnel
// and fast-path counters, and per-peer traffic/handshake series. Peer series
// are labeled by interface and config peer name — bounded by config, so the
// cardinality is the operator's own peer count.
func renderWireguard(b *strings.Builder, wl api.WireguardStateList) {
	if len(wl.Interfaces) == 0 {
		return
	}
	metricHead(b, "teraplane_wireguard_rx_packets_total", "counter", "Decrypted packets entering the graph per wireguard interface.")
	for _, w := range wl.Interfaces {
		fmt.Fprintf(b, "teraplane_wireguard_rx_packets_total{interface=\"%s\"} %d\n", promEsc(w.Interface), w.RxPackets)
	}
	metricHead(b, "teraplane_wireguard_tx_packets_total", "counter", "Routed packets handed to wireguard for encryption per interface.")
	for _, w := range wl.Interfaces {
		fmt.Fprintf(b, "teraplane_wireguard_tx_packets_total{interface=\"%s\"} %d\n", promEsc(w.Interface), w.TxPackets)
	}
	metricHead(b, "teraplane_wireguard_fastpath_decrypted_total", "counter", "Packets decrypted inline on the forwarding workers.")
	for _, w := range wl.Interfaces {
		fmt.Fprintf(b, "teraplane_wireguard_fastpath_decrypted_total{interface=\"%s\"} %d\n", promEsc(w.Interface), w.FastPathDecrypted)
	}
	metricHead(b, "teraplane_wireguard_fastpath_encrypted_total", "counter", "Packets encrypted inline on the forwarding workers.")
	for _, w := range wl.Interfaces {
		fmt.Fprintf(b, "teraplane_wireguard_fastpath_encrypted_total{interface=\"%s\"} %d\n", promEsc(w.Interface), w.TxFastPathEncrypted)
	}
	metricHead(b, "teraplane_wireguard_fastpath_unallowed_total", "counter", "Inner packets dropped by cryptokey routing (source not allowed for the sending peer).")
	for _, w := range wl.Interfaces {
		fmt.Fprintf(b, "teraplane_wireguard_fastpath_unallowed_total{interface=\"%s\"} %d\n", promEsc(w.Interface), w.FastPathUnallowed)
	}
	metricHead(b, "teraplane_wireguard_peer_rx_bytes_total", "counter", "Decrypted payload bytes received from each peer.")
	for _, w := range wl.Interfaces {
		for _, p := range w.Peers {
			fmt.Fprintf(b, "teraplane_wireguard_peer_rx_bytes_total{interface=\"%s\",peer=\"%s\"} %d\n",
				promEsc(w.Interface), promEsc(p.Name), p.RxBytes)
		}
	}
	metricHead(b, "teraplane_wireguard_peer_tx_bytes_total", "counter", "Payload bytes encrypted to each peer.")
	for _, w := range wl.Interfaces {
		for _, p := range w.Peers {
			fmt.Fprintf(b, "teraplane_wireguard_peer_tx_bytes_total{interface=\"%s\",peer=\"%s\"} %d\n",
				promEsc(w.Interface), promEsc(p.Name), p.TxBytes)
		}
	}
	metricHead(b, "teraplane_wireguard_peer_last_handshake_seconds", "gauge", "Unix time of each peer's last completed handshake; 0 = never (alert on staleness).")
	for _, w := range wl.Interfaces {
		for _, p := range w.Peers {
			var ts int64
			if p.LastHandshake != "" {
				if t, err := time.Parse(time.RFC3339, p.LastHandshake); err == nil {
					ts = t.Unix()
				}
			}
			fmt.Fprintf(b, "teraplane_wireguard_peer_last_handshake_seconds{interface=\"%s\",peer=\"%s\"} %d\n",
				promEsc(w.Interface), promEsc(p.Name), ts)
		}
	}
}

func renderNAT(b *strings.Builder, st api.NATState) {
	if !st.Enabled && !st.Counted() {
		return
	}
	scalar(b, "teraplane_nat_translations_total", "counter",
		"Packets whose source was translated (SNAT/masquerade direction).", st.SNAT)
	scalar(b, "teraplane_nat_reverse_translations_total", "counter",
		"Packets whose destination was translated (return/DNAT direction).", st.DNAT)
	scalar(b, "teraplane_nat_passthrough_total", "counter",
		"Packets that entered NAT on a nat-role interface but matched no rule.", st.Passthrough)
	scalar(b, "teraplane_nat_sessions_created_total", "counter", "Stateful NAT sessions created.", st.SessCreated)
	scalar(b, "teraplane_nat_sessions_expired_total", "counter", "Stateful NAT sessions reaped by the idle sweep.", st.SessExpired)
	scalar(b, "teraplane_nat_sessions_cleared_total", "counter",
		"Stateful NAT sessions ended by a clear, a change of the rules or a port that becomes reserved. A session past its timeout that such a walk removes first counts here too.", st.SessCleared)
	scalar(b, "teraplane_nat_out_of_ports_total", "counter",
		"Packets dropped because no port could be had: the pool is out of ports, or the subscriber's own ports are (its deterministic block, its port blocks, the address it keeps), or there is no room for another port block on its external address. Other addresses can still have free ports. See teraplane_nat_refusals_total for the reason.", st.OutOfPorts)
	if st.FragDrops > 0 {
		scalar(b, "teraplane_nat_fragment_drops_total", "counter",
			"Non-first fragments dropped because their subscriber was unknown (reordered ahead of the "+
				"first fragment). Persistent nonzero means fragment reordering across workers.", st.FragDrops)
	}
	scalar(b, "teraplane_nat_sessions_active", "gauge", "Live stateful NAT sessions.", uint64(st.SessActive))
	scalar(b, "teraplane_nat_sweep_examined_total", "counter",
		"Sessions the expiry sweep has looked at: those that ended and those it found alive.", st.SweepExamined)
	scalar(b, "teraplane_nat_sweep_owing_positions", "gauge",
		"Positions of the expiry wheel whose visit ended with sessions it had not looked at. The sweep goes on with them as far as "+
			"its budget of each tick allows, so a few are normal at a high rate of new sessions. It matters when it grows.", uint64(st.SweepOwing))
	scalar(b, "teraplane_nat_sweep_passes_total", "counter",
		"Ticks of the expiry sweep: eight a second while the sweeper runs and keeps up, fewer while a tick takes longer or waits for a clear.", st.SweepPasses)
	scalar(b, "teraplane_nat_sweep_lag_seconds", "gauge",
		"How far the expiry sweep is behind: its schedule against the clock, the age of the oldest position with work left "+
			"(known up to 8192 s), or the wait for a clock that was set back, whichever is most. Zero when the sweep keeps up. "+
			"Not the delay of any one session.",
		uint64(st.SweepLagSec))
	scalar(b, "teraplane_nat_sweep_clock_wait_seconds", "gauge",
		"Not zero after the system clock was set back: the sweep's schedule waits this long for the clock to catch up, and idle sessions may stay longer until then. "+
			"Positions with work left are still finished.",
		uint64(st.SweepWaitSec))
	if st.Mappings > 0 || st.EIFAccepted > 0 || st.Hairpin > 0 {
		scalar(b, "teraplane_nat_mappings_active", "gauge",
			"Live endpoint-independent mappings (one per inside socket; each owns an external port).",
			uint64(st.Mappings))
		scalar(b, "teraplane_nat_hairpin_packets_total", "counter",
			"Packets from an inside host to another inside host's external mapping.", st.Hairpin)
		scalar(b, "teraplane_nat_eif_accepted_total", "counter",
			"Inbound packets admitted onto a live mapping by endpoint-independent filtering.", st.EIFAccepted)
	}

	if ss := st.Sessions; ss != nil {
		metricHead(b, "teraplane_nat_sessions_active_by_proto", "gauge", "Live stateful NAT sessions by protocol.")
		for _, p := range []struct {
			name string
			n    int
		}{{"tcp", ss.TCP}, {"udp", ss.UDP}, {"icmp", ss.ICMP}, {"other", ss.Other}} {
			fmt.Fprintf(b, "teraplane_nat_sessions_active_by_proto{proto=\"%s\"} %d\n", p.name, p.n)
		}
		poolFam := func(name, typ, help string, val func(api.NATPoolInfo) string) {
			metricHead(b, name, typ, help)
			for _, p := range ss.Pools {
				fmt.Fprintf(b, "%s{pool=\"%s\"} %s\n", name, promEsc(p.Address), val(p))
			}
		}
		poolFam("teraplane_nat_ports_used", "gauge", "External ports currently allocated, per external address.",
			func(p api.NATPoolInfo) string { return fmt.Sprintf("%d", p.PortsUsed) })
		poolFam("teraplane_nat_ports_free", "gauge", "External ports still available, per external address.",
			func(p api.NATPoolInfo) string { return fmt.Sprintf("%d", p.PortsFree) })
		// The headline gauge is the BINDING resource, not ports. Under dynamic
		// port-block allocation an address can be completely unable to seat
		// another subscriber with under 1% of its ports handed out, and this is
		// the number operators alert on.
		poolFam("teraplane_nat_pool_utilization", "gauge", "Fraction of the external address's binding resource in use: the larger of port and block-grid occupancy (0..1).",
			func(p api.NATPoolInfo) string { return fmt.Sprintf("%g", p.Util) })
		// The grid families are emitted only where blocks apply, so a
		// deployment without them does not grow three permanently-zero series
		// per external address.
		anyBlocks := false
		for _, p := range ss.Pools {
			if p.BlocksCap > 0 {
				anyBlocks = true
				break
			}
		}
		if anyBlocks {
			poolFam("teraplane_nat_port_blocks_used", "gauge", "Port-block grid slots claimed, per external address. A slot is 64 ports; a 128-port block takes two.",
				func(p api.NATPoolInfo) string { return fmt.Sprintf("%d", p.BlocksUsed) })
			poolFam("teraplane_nat_port_blocks_capacity", "gauge", "Port-block grid slots on the external address.",
				func(p api.NATPoolInfo) string { return fmt.Sprintf("%d", p.BlocksCap) })
			poolFam("teraplane_nat_block_utilization", "gauge", "Fraction of the external address's block grid in use (0..1). This is what refuses a new subscriber long before the ports run out.",
				func(p api.NATPoolInfo) string { return fmt.Sprintf("%g", p.BlockUtil) })
		}
	}

	// Refusal reasons, because "customers are being turned away" is the event an
	// operator pages on and it existed only in `show nat errors`. The gauge
	// families above say a resource is nearly gone; this says service is already
	// being denied, and names which resource did it.
	//
	// Bounded label: the reasons are a fixed, compile-time set.
	if len(st.Failures) > 0 {
		metricHead(b, "teraplane_nat_refusals_total", "counter",
			"Session creations and PCP mappings refused, by reason. pool-exhausted means no port could be had, in the pool or among the subscriber's own; block-grid-full means there was no room for another port block.")
		for _, f := range st.Failures {
			fmt.Fprintf(b, "teraplane_nat_refusals_total{reason=\"%s\"} %d\n",
				promEsc(f.Reason), f.Count)
		}
	}

	natRuleFam := func(name, help string, val func(api.NATRuleInfo) uint64) {
		metricHead(b, name, "counter", help)
		for _, r := range st.Rules {
			fmt.Fprintf(b, "%s{rule=\"%s\",kind=\"%s\"} %d\n", name, promEsc(r.Name), promEsc(r.Kind), val(r))
		}
	}
	natRuleFam("teraplane_nat_rule_packets_total", "Packets matched per NAT rule.",
		func(r api.NATRuleInfo) uint64 { return r.Hits })
	natRuleFam("teraplane_nat_rule_bytes_total", "Bytes matched per NAT rule.",
		func(r api.NATRuleInfo) uint64 { return r.Bytes })
}

// renderBGP writes per-neighbor BGP metrics (only when the speaker is enabled).
// One series per neighbor, labeled by neighbor address, peer AS, and table.
func renderBGP(b *strings.Builder, st api.BGPState) {
	if !st.Enabled {
		return
	}
	// Filter health first: it is the one BGP fault that does not show up in any
	// of the per-neighbor series below. A speaker whose filters did not install
	// has healthy sessions and healthy counters -- it is simply denying
	// everything, or (once) filtering nothing -- so without this an operator
	// finds out by reading `show bgp`, which nobody does at 3am unprompted.
	if len(st.Filters) > 0 {
		metricHead(b, "teraplane_bgp_filters_state", "gauge",
			"Filtering state per routing table, by severity: 0 enforcing, 1 recovered from unfiltered, 2 stale (the previously committed filters are still in force), 3 deny-all, 4 UNFILTERED (routes flowing with no filtering), 5 unrecognised. Alert on >= 2.")
		for _, f := range st.Filters {
			fmt.Fprintf(b, "teraplane_bgp_filters_state{table=\"%s\"} %d\n",
				promEsc(f.Table), bgpFilterStateCode(f.State))
		}
	}
	lbl := func(n api.BGPNeighborInfo) string {
		table := n.Table
		if table == "" {
			table = "main"
		}
		return fmt.Sprintf("neighbor=\"%s\",peer_as=\"%d\",table=\"%s\"", promEsc(n.Address), n.PeerAS, promEsc(table))
	}
	bgpFam := func(name, typ, help string, val func(api.BGPNeighborInfo) uint64) {
		metricHead(b, name, typ, help)
		for _, n := range st.Neighbors {
			fmt.Fprintf(b, "%s{%s} %d\n", name, lbl(n), val(n))
		}
	}
	bgpFam("teraplane_bgp_neighbor_up", "gauge", "1 if the BGP session is ESTABLISHED, else 0.",
		func(n api.BGPNeighborInfo) uint64 {
			if n.SessionState == "ESTABLISHED" {
				return 1
			}
			return 0
		})
	bgpFam("teraplane_bgp_neighbor_uptime_seconds", "gauge", "BGP session uptime in seconds (0 if down).",
		func(n api.BGPNeighborInfo) uint64 { return uint64(n.UptimeSecs) })
	bgpFam("teraplane_bgp_routes_received", "gauge", "Prefixes received from the peer (adj-rib-in).",
		func(n api.BGPNeighborInfo) uint64 { return n.Received })
	bgpFam("teraplane_bgp_routes_accepted", "gauge", "Prefixes accepted from the peer.",
		func(n api.BGPNeighborInfo) uint64 { return n.Accepted })
	bgpFam("teraplane_bgp_routes_rejected", "gauge", "Prefixes received but not accepted (received - accepted).",
		func(n api.BGPNeighborInfo) uint64 {
			if n.Received > n.Accepted {
				return n.Received - n.Accepted
			}
			return 0
		})
	bgpFam("teraplane_bgp_messages_received_total", "counter", "Total BGP messages received from the peer.",
		func(n api.BGPNeighborInfo) uint64 { return n.MsgRcvd })
	bgpFam("teraplane_bgp_messages_sent_total", "counter", "Total BGP messages sent to the peer.",
		func(n api.BGPNeighborInfo) uint64 { return n.MsgSent })
}

// bgpFilterStateCode maps the filter health to a number an alert can compare.
// Ordered by SEVERITY, so `>= N` is a meaningful alert: 0 fine, 1 historical,
// 2 stale, 3 denying everything, 4 unfiltered, 5 unrecognised.
//
// An unknown state must not read as healthy. This function is the one that tells
// an operator the router is running without filters, and a state added in
// internal/bgp that nobody mapped here would otherwise silently alert as fine --
// which is the exact failure the typed states were introduced to prevent.
func bgpFilterStateCode(state api.BGPFilterState) int {
	switch state {
	case "", api.FilterEnforced:
		return 0
	case api.FilterWasUnfiltered:
		return 1 // enforcing again, but it ran open earlier in its life
	case api.FilterStale:
		return 2
	case api.FilterDenyAll:
		return 3
	case api.FilterUnfiltered:
		return 4
	}
	return 5
}

// renderBMP exposes the provenance feed.
//
// Two separate series, deliberately: teraplane_bmp_provenance_state is how
// fresh the eligibility data is, and teraplane_bmp_peer_up is what the feed
// says about each monitored SESSION. An alert on one is not an alert on the
// other — with FRR the sessions belong to a different daemon entirely.
func renderBMP(b *strings.Builder, st api.BMPState) {
	if !st.Configured {
		return
	}
	tbl := promEsc(st.Table)
	metricHead(b, "teraplane_bmp_feed_connected", "gauge",
		"1 if a BMP sender is currently connected, else 0.")
	fmt.Fprintf(b, "teraplane_bmp_feed_connected{table=\"%s\"} %d\n", tbl, b2i(st.Connected))
	metricHead(b, "teraplane_bmp_provenance_state", "gauge",
		"Freshness of the forwarding-eligibility data from this feed: 0 off, 1 pending, 2 fresh, 3 stale, 4 expired. NOT a session state.")
	fmt.Fprintf(b, "teraplane_bmp_provenance_state{table=\"%s\"} %d\n", tbl, bmpStateCode(st.State))
	for _, c := range []struct {
		name, help string
		v          uint64
	}{
		{"teraplane_bmp_connects_total", "BMP sender connections accepted.", st.Connects},
		{"teraplane_bmp_disconnects_total", "BMP sender connections lost.", st.Disconnects},
		{"teraplane_bmp_messages_total", "BMP messages received.", st.Messages},
		{"teraplane_bmp_routes_total", "Route monitoring prefix changes applied.", st.Routes},
		{"teraplane_bmp_peer_up_total", "Peer Up messages received.", st.PeerUps},
		{"teraplane_bmp_peer_down_total", "Peer Down messages received.", st.PeerDowns},
		{"teraplane_bmp_pre_policy_ignored_total", "Route monitoring messages WITH PREFIXES ignored for being pre-policy; non-zero means the sender is configured wrongly.", st.PrePolicy},
		{"teraplane_bmp_pre_policy_empty_total", "Pre-policy messages carrying no prefix (end-of-RIB markers). Benign.", st.PrePolicyEmpty},
		{"teraplane_bmp_unbound_total", "Messages about peers no forwarding member is bound to.", st.Unbound},
		{"teraplane_bmp_parse_errors_total", "Messages that could not be parsed.", st.ParseErrors},
		{"teraplane_bmp_rejected_total", "Connections closed unread because the sender was not in the allow list. What a feed says decides which members hold a path, so a rising value is someone trying to influence forwarding, or an allow list that is wrong.", st.Rejected},
		{"teraplane_bmp_idle_drops_total", "Connections dropped for not producing a complete view in time, which stops a silent socket holding the single connection slot.", st.IdleDrops},
		{"teraplane_bmp_peers_dropped_total", "Per-peer records not stored because the peer table was full.", st.PeersDropped},
	} {
		metricHead(b, c.name, "counter", c.help)
		fmt.Fprintf(b, "%s{table=\"%s\"} %d\n", c.name, tbl, c.v)
	}
	metricHead(b, "teraplane_bmp_peer_up", "gauge",
		"1 if the feed last reported this BGP session as up, else 0. The session's state, not the feed's.")
	for _, p := range st.Peers {
		fmt.Fprintf(b, "teraplane_bmp_peer_up{table=\"%s\",peer=\"%s\",bound=\"%t\",stale=\"%t\"} %d\n",
			tbl, promEsc(p.Addr), p.Bound, p.Stale, b2i(p.Up))
	}
}

// eligCoverageCode keeps the exposition's numbering stable and documented.
func eligCoverageCode(cov string) uint64 {
	switch cov {
	case "all":
		return 1
	case "partial":
		return 2
	case "none":
		return 3
	}
	return 0
}

// bmpStateCode keeps the exposition's numbering stable and documented.
func bmpStateCode(s string) int {
	switch s {
	case "pending":
		return 1
	case "fresh":
		return 2
	case "stale":
		return 3
	case "expired":
		return 4
	}
	return 0
}

func b2i(v bool) int {
	if v {
		return 1
	}
	return 0
}

// family writes a per-interface metric family (one series per interface).
func family(b *strings.Builder, name, typ, help string, ifs []api.Interface, val func(api.Interface) uint64) {
	metricHead(b, name, typ, help)
	for _, e := range ifs {
		fmt.Fprintf(b, "%s{interface=\"%s\"} %d\n", name, promEsc(e.Name), val(e))
	}
}

// scalar writes a single unlabeled metric.
func scalar(b *strings.Builder, name, typ, help string, v uint64) {
	metricHead(b, name, typ, help)
	fmt.Fprintf(b, "%s %d\n", name, v)
}

// metricHead writes the # HELP and # TYPE lines for a metric family.
func metricHead(b *strings.Builder, name, typ, help string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

// promEsc escapes a Prometheus label value: backslash, double-quote, newline.
func promEsc(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// renderPCP writes the Port Control Protocol server's counters. Labels are
// fixed sets (opcodes, RFC result codes, drop reasons), so the series count
// is bounded.
func renderPCP(b *strings.Builder, st api.PCPStats) {
	if !st.Enabled {
		return
	}
	fam := func(name, label, help string, rows []api.PCPCounter) {
		metricHead(b, name, "counter", help)
		for _, r := range rows {
			fmt.Fprintf(b, "%s{%s=\"%s\"} %d\n", name, label, promEsc(r.Name), r.Count)
		}
	}
	fam("teraplane_nat_pcp_requests_total", "opcode", "PCP requests received, by opcode.", st.Opcodes)
	fam("teraplane_nat_pcp_responses_total", "result", "PCP responses sent, by RFC 6887 result code.", st.Responses)
	fam("teraplane_nat_pcp_drops_total", "reason", "PCP requests dropped without a reply, by reason. not-inside is a request from a non-subscriber-facing interface; rate-limited and queue-full are the flood controls.", st.Drops)
	fam("teraplane_nat_pcp_refusals_total", "cause", "PCP requests refused, by cause. These are also counted under responses by their result code.", st.Refusals)
	fam("teraplane_nat_pcp_leases_total", "event", "PCP lease lifecycle events.", st.Leases)
	scalar(b, "teraplane_nat_pcp_mappings", "gauge", "Live PCP mappings: external ports held by request rather than by traffic.", uint64(st.Active))
	scalar(b, "teraplane_nat_pcp_epoch_seconds", "gauge", "Seconds since the PCP server last lost its mapping state. A reset tells clients to re-request.", uint64(st.Epoch))
}

// renderNATLogging writes the attribution-log metrics.
//
// The one that matters is _dropped_total. Every other number here can look
// healthy while the log has a hole in it, and a hole in an attribution log is
// only ever discovered when someone needs the record that is missing — so it
// gets its own counter, and the collector label stays off it because a dropped
// event was dropped before any collector saw it.
// renderMPLSMetrics exposes the aggregate MPLS counters. Per-label counters
// stay in the REST/CLI view only (a label value is unbounded cardinality).
func renderMPLSMetrics(b *strings.Builder, st api.MPLSState) {
	if !st.Enabled {
		return
	}
	scalar(b, "teraplane_mpls_switched_packets_total", "counter",
		"Transit MPLS packets label-switched (swap and penultimate-hop pop).", st.Switched)
	scalar(b, "teraplane_mpls_switched_bytes_total", "counter",
		"Transit MPLS bytes label-switched.", st.SwitchedBytes)
	scalar(b, "teraplane_mpls_imposed_packets_total", "counter",
		"IP packets that had an MPLS label stack imposed (labelled routes).", st.Imposed)
	scalar(b, "teraplane_mpls_imposed_bytes_total", "counter",
		"Bytes imposed with MPLS label stacks.", st.ImposedBytes)
	scalar(b, "teraplane_mpls_disposed_packets_total", "counter",
		"MPLS packets popped at bottom-of-stack and routed as IP.", st.Disposed)
	scalar(b, "teraplane_mpls_disposed_bytes_total", "counter",
		"Bytes disposed from MPLS to IP.", st.DisposedBytes)
}

func renderNATLogging(b *strings.Builder, st api.NATLogging) {
	if !st.Enabled {
		return
	}
	metricHead(b, "teraplane_nat_log_events_total", "counter",
		"Attribution events produced by the dataplane.")
	fmt.Fprintf(b, "teraplane_nat_log_events_total %d\n", st.Emitted)

	metricHead(b, "teraplane_nat_log_dropped_total", "counter",
		"Attribution events lost to a full buffer, both classes. Alert on _dropped_records_total instead: this total can be driven by refusal traffic that costs no attribution.")
	fmt.Fprintf(b, "teraplane_nat_log_dropped_total %d\n", st.Dropped)

	// Split, because the two have very different meanings and only one of them
	// is a reason to wake somebody up. A dropped BLOCK record is a permanent
	// hole in attribution; a dropped refusal is the half-shard reservation doing
	// its job, and anyone who can provoke refusals can drive it indefinitely
	// without costing a single attribution record.
	metricHead(b, "teraplane_nat_log_dropped_records_total", "counter",
		"Attribution records lost to a full buffer. ALERT ON THIS: any non-zero value is a permanent gap in attribution.")
	fmt.Fprintf(b, "teraplane_nat_log_dropped_records_total %d\n", st.DroppedRecords)

	metricHead(b, "teraplane_nat_log_dropped_refusals_total", "counter",
		"Refusal records suppressed by the half-shard reservation. Bounded by design; a rising value means something is being refused a lot, not that attribution is lost.")
	fmt.Fprintf(b, "teraplane_nat_log_dropped_refusals_total %d\n", st.DroppedRefusals)

	metricHead(b, "teraplane_nat_log_rate_limited_total", "counter",
		"Attribution records suppressed by a per-class rate limit.")
	fmt.Fprintf(b, "teraplane_nat_log_rate_limited_total %d\n", st.RateLimited)

	metricHead(b, "teraplane_nat_log_queue_depth", "gauge",
		"Attribution events buffered and not yet exported.")
	fmt.Fprintf(b, "teraplane_nat_log_queue_depth %d\n", st.Pending)

	metricHead(b, "teraplane_nat_log_queue_capacity", "gauge",
		"Attribution event buffer size, in records.")
	fmt.Fprintf(b, "teraplane_nat_log_queue_capacity %d\n", st.Capacity)

	metricHead(b, "teraplane_nat_port_blocks_live", "gauge",
		"Port blocks currently held by subscribers.")
	fmt.Fprintf(b, "teraplane_nat_port_blocks_live %d\n", st.BlocksLive)

	metricHead(b, "teraplane_nat_port_blocks_freed_total", "counter",
		"Port blocks returned to their pool.")
	fmt.Fprintf(b, "teraplane_nat_port_blocks_freed_total %d\n", st.BlocksFreed)

	if len(st.Collectors) == 0 {
		return
	}
	// Collector labels are bounded by configuration — a handful of addresses,
	// never per-subscriber.
	colFam := func(name, typ, help string, val func(api.NATLogCollector) uint64) {
		metricHead(b, name, typ, help)
		for _, c := range st.Collectors {
			fmt.Fprintf(b, "%s{collector=\"%s:%d\",format=\"%s\"} %d\n",
				name, promEsc(c.Address), c.Port, promEsc(c.Format), val(c))
		}
	}
	colFam("teraplane_nat_log_sent_total", "counter", "Attribution records sent, per collector.",
		func(c api.NATLogCollector) uint64 { return c.Sent })
	colFam("teraplane_nat_log_send_failed_total", "counter", "Send failures, per collector.",
		func(c api.NATLogCollector) uint64 { return c.Failed })
}

// gatherFlows snapshots the generic flow table's counters. It asks for the
// summary only (Limit -1 would still walk); Stats() is O(shards), never
// O(flows), so a scrape at a million flows costs the same as at ten.
func (s *Server) gatherFlows() api.FlowState {
	h := s.engine.Runner().Flows()
	if h == nil {
		return api.FlowState{}
	}
	st := h.Stats()
	return api.FlowState{
		Enabled: true, Active: st.Active, Capacity: st.Capacity,
		V4Active: st.V4Active, V6Active: st.V6Active,
		Export: flowExportState(s.engine.Runner()),
		TCP:    int(st.TCP), UDP: int(st.UDP), ICMP: int(st.ICMP), Other: int(st.Other),
		Created: st.Created, Expired: st.Expired, Cleared: st.Cleared,
		TableFull: st.Full, IndexFull: st.Collide,
	}
}

// renderForwardingMetrics exposes Intent-Based Forwarding (docs/DESIGN-IBF.md).
// Labels are the group and member NAMES, which configuration bounds; the
// member's address is deliberately not a label (renaming a next-hop would
// silently start a new series, and the name is what an operator alerts on).
//
// State is a gauge rather than a counter label: a label whose value changes
// splits a counter into two series and breaks rate() across the change, which
// is exactly what happens the moment a member is drained.
func renderForwardingMetrics(b *strings.Builder, f api.ForwardingState) {
	if !f.Enabled {
		return
	}
	type mrow struct {
		group, member string
		m             api.ForwardingMemberInfo
	}
	var rows []mrow
	for _, g := range f.Groups {
		for _, m := range g.Members {
			rows = append(rows, mrow{g.Name, m.Name, m})
		}
	}
	memberFamily := func(name, typ, help string, get func(api.ForwardingMemberInfo) uint64) {
		if len(rows) == 0 {
			return
		}
		metricHead(b, name, typ, help)
		for _, r := range rows {
			fmt.Fprintf(b, "%s{group=\"%s\",member=\"%s\"} %d\n",
				name, promEsc(r.group), promEsc(r.member), get(r.m))
		}
	}
	memberFamily("teraplane_forwarding_member_packets_total", "counter",
		"Packets forwarded by a group member.", func(m api.ForwardingMemberInfo) uint64 { return m.Packets })
	memberFamily("teraplane_forwarding_member_bytes_total", "counter",
		"Bytes forwarded by a group member.", func(m api.ForwardingMemberInfo) uint64 { return m.Bytes })
	// Per family, because a group may legitimately mix an IPv4 member with an
	// IPv6 one and the bucket tables are separate. A single share series was
	// the IPv4 one, so a member carrying all of a group's IPv6 traffic
	// exported 0 and an IPv6-only group exported 0 for every member.
	memberFamily("teraplane_forwarding_member_share_percent", "gauge",
		"Share of NEW IPv4 flows this member takes, from the group's IPv4 bucket table.",
		func(m api.ForwardingMemberInfo) uint64 { return uint64(m.SharePct) })
	memberFamily("teraplane_forwarding_member_share6_percent", "gauge",
		"Share of NEW IPv6 flows this member takes, from the group's IPv6 bucket table.",
		func(m api.ForwardingMemberInfo) uint64 { return uint64(m.SharePct6) })
	// Eligibility is its own dimension, and its own metrics. Bounded labels:
	// group and member, as everywhere else here — never a destination prefix,
	// which is exactly the unbounded cardinality this file keeps refusing.
	memberFamily("teraplane_forwarding_member_eligibility_coverage", "gauge",
		"Aggregate BGP eligibility for IPv4: 0 unbound, 1 all, 2 partial, 3 none. Says "+
			"nothing about a particular destination.",
		func(m api.ForwardingMemberInfo) uint64 { return eligCoverageCode(m.Coverage) })
	// Per family, for the same reason share is: a v6-only member's IPv4
	// coverage is always "none", and a single series carrying that reads as a
	// member with no paths when it holds all of them.
	memberFamily("teraplane_forwarding_member_eligibility_coverage6", "gauge",
		"Aggregate BGP eligibility for IPv6: 0 unbound, 1 all, 2 partial, 3 none.",
		func(m api.ForwardingMemberInfo) uint64 { return eligCoverageCode(m.Coverage6) })
	memberFamily("teraplane_forwarding_member_eligibility_state", "gauge",
		"Route provenance freshness for this member's table: 0 off, 1 pending, 2 fresh, "+
			"3 stale, 4 expired. A property of the FEED, not of the member.",
		func(m api.ForwardingMemberInfo) uint64 {
			switch m.EligState {
			case "pending":
				return 1
			case "fresh":
				return 2
			case "stale":
				return 3
			case "expired":
				return 4
			}
			return 0
		})
	// 0 active, 1 degraded, 2 draining, 3 down — the effective state. The two
	// facts behind it are in `teractl show forwarding`, which has room to say
	// WHY; a dashboard needs one number to alert on.
	memberFamily("teraplane_forwarding_member_state", "gauge",
		"Effective member state: 0 active, 1 degraded, 2 draining, 3 down.",
		func(m api.ForwardingMemberInfo) uint64 {
			switch m.State {
			case "degraded":
				return 1
			case "draining":
				return 2
			case "down":
				return 3
			}
			return 0
		})
	if len(f.Groups) > 0 {
		groupFamily := func(name, typ, help string, get func(api.ForwardingGroupInfo) uint64) {
			metricHead(b, name, typ, help)
			for _, g := range f.Groups {
				fmt.Fprintf(b, "%s{group=\"%s\"} %d\n", name, promEsc(g.Name), get(g))
			}
		}
		groupFamily("teraplane_forwarding_group_decisions_total", "counter",
			"Flows assigned to a member of this group.",
			func(g api.ForwardingGroupInfo) uint64 { return g.Decisions })
		// Separate from decisions, not added to it: these packets had no flow
		// behind them (the flow table is off, a later fragment, an ICMP error,
		// a full table), so they were steered one at a time. Folding them into
		// a flow count made that column mean packets for some traffic.
		groupFamily("teraplane_forwarding_group_untracked_packets_total", "counter",
			"Packets steered by this group with no flow record behind them.",
			func(g api.ForwardingGroupInfo) uint64 { return g.UntrackedPackets })
		// The alert: a group falling back means the policy matched and had
		// nowhere to send the traffic.
		groupFamily("teraplane_forwarding_group_fallback_total", "counter",
			"Flows that matched this group but found no eligible member and were routed normally.",
			func(g api.ForwardingGroupInfo) uint64 { return g.Fallbacks })
		groupFamily("teraplane_forwarding_group_dropped_total", "counter",
			"Packets dropped because no member was eligible and the group says drop.",
			func(g api.ForwardingGroupInfo) uint64 { return g.Drops })
	}
	scalar(b, "teraplane_forwarding_redecided_total", "counter",
		"Flows that had to choose a new member because theirs became unusable.", f.Redecided)
	scalar(b, "teraplane_forwarding_app_resteered_total", "counter",
		"Flows moved to another member once their application was identified. A separate "+
			"series from redecided: this one is an application term working, not a path failing.",
		f.AppResteered)
	scalar(b, "teraplane_forwarding_app_rewalks_total", "counter",
		"Late-binding re-walks: flows that walked the policy a second time once their "+
			"application was known, whether or not the answer changed. The excess of "+
			"summed per-term flow counts over unique flows.", f.AppRewalks)
}

// renderFlowMetrics writes the flow-table families. Labels stay bounded by
// protocol — the flow table's natural keys (addresses, ports) are exactly the
// unbounded-cardinality disaster the NAT metrics comment warns about, so
// per-flow series do not exist here and never will. Per-flow detail lives in
// GET /v1/state/flows.
func renderFlowMetrics(b *strings.Builder, f api.FlowState) {
	if !f.Enabled {
		return
	}
	scalar(b, "teraplane_flows_active", "gauge", "Flows currently tracked.", uint64(f.Active))
	scalar(b, "teraplane_flows_capacity", "gauge", "Flow table capacity.", uint64(f.Capacity))
	scalar(b, "teraplane_flows_created_total", "counter", "Flows created.", f.Created)
	scalar(b, "teraplane_flows_expired_total", "counter", "Flows expired on idle timeout.", f.Expired)
	scalar(b, "teraplane_flows_cleared_total", "counter", "Flows reclaimed by an operator clear.", f.Cleared)
	// Alert on these: a refused create means the flow went untracked, so a
	// stateful policy fell through to its default action for that conversation.
	scalar(b, "teraplane_flows_table_full_total", "counter",
		"Flow creates refused because the table was at capacity.", f.TableFull)
	scalar(b, "teraplane_flows_index_full_total", "counter",
		"Flow creates refused because an index shard was full.", f.IndexFull)

	// Per-family, bounded at exactly two series: the same question the CLI
	// answers, for a dashboard.
	if e := f.Export; e.Enabled {
		scalar(b, "teraplane_flow_export_records_total", "counter",
			"Flow records handed to the exporter.", e.Records)
		// The alert: records lost to a full buffer are flows nobody will ever
		// have a record of.
		scalar(b, "teraplane_flow_export_dropped_total", "counter",
			"Flow records lost to a full export buffer.", e.Dropped)
		scalar(b, "teraplane_flow_export_messages_total", "counter",
			"Datagrams sent, all collectors.", e.Messages)
		scalar(b, "teraplane_flow_export_send_failures_total", "counter",
			"Datagrams a collector did not take, all collectors.", e.SendFails)
		scalar(b, "teraplane_flow_export_buffered", "gauge",
			"Flow records waiting for the next drain.", uint64(e.Buffered))
		scalar(b, "teraplane_flow_export_interim_records_total", "counter",
			"Interim (active-timeout) records of flows still running.", e.Interim)
		// Per collector, so a dashboard says WHICH one stopped listening.
		// Labels are bounded by configuration, as the NAT log's are.
		colFam := func(name, help string, val func(api.FlowExportCollector) uint64) {
			metricHead(b, name, "counter", help)
			for _, c := range e.Collectors {
				fmt.Fprintf(b, "%s{collector=\"%s\",format=\"%s\"} %d\n",
					name, promEsc(c.Address), promEsc(c.Format), val(c))
			}
		}
		colFam("teraplane_flow_export_collector_messages_total", "Datagrams sent, per collector.",
			func(c api.FlowExportCollector) uint64 { return c.Messages })
		colFam("teraplane_flow_export_collector_send_failures_total", "Datagrams the collector did not take, per collector.",
			func(c api.FlowExportCollector) uint64 { return c.SendFails })
	}
	metricHead(b, "teraplane_flows_active_by_family", "gauge", "Tracked flows by address family.")
	fmt.Fprintf(b, "teraplane_flows_active_by_family{family=\"ipv4\"} %d\n", f.V4Active)
	fmt.Fprintf(b, "teraplane_flows_active_by_family{family=\"ipv6\"} %d\n", f.V6Active)

	metricHead(b, "teraplane_flows_active_by_proto", "gauge", "Tracked flows by protocol.")
	for _, kv := range []struct {
		proto string
		v     int
	}{{"tcp", f.TCP}, {"udp", f.UDP}, {"icmp", f.ICMP}, {"other", f.Other}} {
		fmt.Fprintf(b, "teraplane_flows_active_by_proto{proto=\"%s\"} %d\n", kv.proto, kv.v)
	}
}

// gatherDPI snapshots classification health (O(workers), never O(flows)).
func (s *Server) gatherDPI() api.DPIState {
	set := s.engine.Runner().DPI()
	reg := set.Registry()
	if reg == nil {
		return api.DPIState{}
	}
	engine, version := set.Engine()
	st := set.Stats()
	return api.DPIState{
		Enabled: true, Engine: engine, Version: version, Applications: reg.Len(),
		InFlight: st.InFlight, Capacity: st.Capacity,
		Classified: st.Classified, UnknownFinal: st.UnknownFinal, GaveUp: st.GaveUp,
		Orphaned: st.Orphaned, AtCapacity: st.AtCapacity,
		PacketsFed: st.Fed, BytesFed: st.FedBytes,
		ProvisionalPackets: st.ProvisionalPkts, ProvisionalBytes: st.ProvisionalBytes,
		AppDeniedFlows: st.AppDenyFlows, LeakedPackets: st.LeakPkts, LeakedBytes: st.LeakBytes,
	}
}

// gatherApps aggregates live traffic by application. This one DOES walk the
// flow table, so it is the most expensive thing a scrape does — bounded by the
// same walk `show flows` performs, and the reason the per-application series
// below are capped rather than emitted for everything ever seen.
func (s *Server) gatherApps() api.AppState {
	// Cached: the walk is O(flow table), the table holds up to 64M records at
	// the configured ceiling, and /metrics is an unauthenticated TCP listener.
	// Without this, anyone who can reach the port can pin a core by scraping in
	// a loop. A scrape interval finer than this is not meaningful anyway --
	// the underlying counters are per-flow totals, not rates.
	s.appsMu.Lock()
	defer s.appsMu.Unlock()
	if !s.appsAt.IsZero() && time.Since(s.appsAt) < appsCacheTTL {
		return s.appsCached
	}
	out := s.gatherAppsUncached()
	s.appsCached, s.appsAt = out, time.Now()
	return out
}

// appsCacheTTL bounds how often a scrape may walk the flow table.
const appsCacheTTL = 5 * time.Second

func (s *Server) gatherAppsUncached() api.AppState {
	run := s.engine.Runner()
	reg := run.DPI().Registry()
	h := run.Flows()
	if reg == nil || h == nil {
		return api.AppState{}
	}
	byApp, classifying, unknown := h.Applications()
	out := api.AppState{Enabled: true,
		Classifying: api.App{Flows: classifying.Flows, Packets: classifying.Packets, Bytes: classifying.Bytes},
		Unknown:     api.App{Flows: unknown.Flows, Packets: unknown.Packets, Bytes: unknown.Bytes},
	}
	for _, c := range byApp {
		out.Apps = append(out.Apps, api.App{Name: reg.Name(c.App), Flows: c.Flows, Packets: c.Packets, Bytes: c.Bytes})
	}
	sort.Slice(out.Apps, func(i, j int) bool { return out.Apps[i].Bytes > out.Apps[j].Bytes })
	return out
}

// dpiMaxAppSeries caps how many applications get their own time series.
//
// Application identity is exactly the unbounded label the NAT metrics comment
// warns about: a busy edge sees hundreds of applications, and a scanner can
// manufacture more. Prometheus would carry every one of them forever. So the
// top N by traffic get series and the rest are summed into "other" — the
// operator's dashboard keeps working, the cardinality is bounded by a
// constant, and `teractl show applications` remains the complete answer.
const dpiMaxAppSeries = 20

func renderDPIMetrics(b *strings.Builder, d api.DPIState, a api.AppState) {
	if !d.Enabled {
		return
	}
	scalar(b, "teraplane_dpi_flows_classifying", "gauge",
		"Flows being classified right now.", uint64(d.InFlight))
	scalar(b, "teraplane_dpi_classify_capacity", "gauge",
		"Concurrent classifications the box allows.", uint64(d.Capacity))
	scalar(b, "teraplane_dpi_classified_total", "counter",
		"Flows that finished classification with an application.", d.Classified)
	scalar(b, "teraplane_dpi_unknown_total", "counter",
		"Flows that finished classification without an application.", d.UnknownFinal)
	scalar(b, "teraplane_dpi_giveup_total", "counter",
		"Classifications ended by the packet budget or the deadline.", d.GaveUp)
	scalar(b, "teraplane_dpi_orphaned_total", "counter",
		"Flows that ended while still being classified.", d.Orphaned)
	// The alert: traffic the box could not describe because it was already
	// classifying as many flows as it is allowed to.
	scalar(b, "teraplane_dpi_at_capacity_total", "counter",
		"Flows left unclassified because the concurrent limit was reached.", d.AtCapacity)
	scalar(b, "teraplane_dpi_packets_fed_total", "counter",
		"Packets handed to the classifier.", d.PacketsFed)
	scalar(b, "teraplane_dpi_bytes_fed_total", "counter",
		"Bytes handed to the classifier.", d.BytesFed)
	// The pre-identification window, measured. provisional = permitted only
	// because classification was pending; leaked = what application-denied
	// flows carried before they were identified.
	scalar(b, "teraplane_dpi_provisional_packets_total", "counter",
		"Packets permitted only because classification was still pending.", d.ProvisionalPackets)
	scalar(b, "teraplane_dpi_provisional_bytes_total", "counter",
		"Bytes permitted only because classification was still pending.", d.ProvisionalBytes)
	scalar(b, "teraplane_app_denied_flows_total", "counter",
		"Flows denied by an application term once identified.", d.AppDeniedFlows)
	scalar(b, "teraplane_app_deny_leaked_packets_total", "counter",
		"Packets that passed before an application-denied flow was identified.", d.LeakedPackets)
	scalar(b, "teraplane_app_deny_leaked_bytes_total", "counter",
		"Bytes that passed before an application-denied flow was identified.", d.LeakedBytes)

	if !a.Enabled {
		return
	}
	metricHead(b, "teraplane_application_flows", "gauge", "Live flows per application.")
	emitApps(b, "teraplane_application_flows", a, func(x api.App) uint64 { return uint64(x.Flows) })
	metricHead(b, "teraplane_application_packets_total", "counter", "Packets per application.")
	emitApps(b, "teraplane_application_packets_total", a, func(x api.App) uint64 { return x.Packets })
	metricHead(b, "teraplane_application_bytes_total", "counter", "Bytes per application.")
	emitApps(b, "teraplane_application_bytes_total", a, func(x api.App) uint64 { return x.Bytes })
}

// emitApps writes one series per top-N application plus the three buckets that
// must always exist: other, classifying, unknown.
func emitApps(b *strings.Builder, name string, a api.AppState, val func(api.App) uint64) {
	var other uint64
	for i, app := range a.Apps {
		if i >= dpiMaxAppSeries {
			other += val(app)
			continue
		}
		fmt.Fprintf(b, "%s{application=\"%s\"} %d\n", name, promEsc(app.Name), val(app))
	}
	fmt.Fprintf(b, "%s{application=\"other\"} %d\n", name, other)
	fmt.Fprintf(b, "%s{application=\"classifying\"} %d\n", name, val(a.Classifying))
	fmt.Fprintf(b, "%s{application=\"unknown\"} %d\n", name, val(a.Unknown))
}

// gatherGeoIP snapshots the geo tables for the exposition. It reuses no HTTP
// handler state; Enabled stays false when nothing is loaded, which keeps the
// series absent rather than reporting a convincing zero.
func (s *Server) gatherGeoIP() api.GeoIPState {
	geo := s.engine.Runner().Geo()
	if geo == nil {
		return api.GeoIPState{}
	}
	st := api.GeoIPState{Enabled: true}
	if t := geo.Table(); t != nil {
		st.Countries, st.ASNs = t.Countries, t.ASNs
		st.NetsCountry4, st.NetsCountry6 = t.NetsCountry4, t.NetsCountry6
		st.NetsASN4, st.NetsASN6 = t.NetsASN4, t.NetsASN6
	}
	for _, m := range geo.Meta() {
		st.Sources = append(st.Sources, api.GeoIPSource{
			Path: m.Path, Type: m.Type, Kind: m.Kind.String(), BuildUnix: m.Build.Unix(),
		})
	}
	if at := geo.LoadedAt(); !at.IsZero() {
		st.LoadedUnix = at.Unix()
		st.AgeSeconds = int64(time.Since(at).Seconds())
	}
	gs := s.engine.Runner().GeoStats()
	st.Lookups, st.NoDB = gs.Lookups, gs.NoDB
	return st
}

func renderGeoMetrics(b *strings.Builder, g api.GeoIPState) {
	if !g.Enabled {
		return
	}
	scalar(b, "teraplane_geoip_lookups_total", "counter",
		"Packets whose geo fields were resolved for an ACL term.", g.Lookups)
	// The alert: a geo term evaluated with no table matches nothing, silently,
	// which is a policy that is not doing what it says.
	scalar(b, "teraplane_geoip_no_database_total", "counter",
		"Packets that hit a geo term with no database loaded (they matched nothing).", g.NoDB)
	scalar(b, "teraplane_geoip_networks", "gauge",
		"Networks in the compiled geo tables.",
		uint64(g.NetsCountry4+g.NetsCountry6+g.NetsASN4+g.NetsASN6))
	scalar(b, "teraplane_geoip_countries", "gauge",
		"Distinct countries in the compiled table.", uint64(g.Countries))
	scalar(b, "teraplane_geoip_table_age_seconds", "gauge",
		"Seconds since the geo tables were compiled from disk.", uint64(g.AgeSeconds))
	// The vendor's own build epoch is the number that says "this data is
	// stale"; a reload of a six-month-old file resets the table age but not
	// this one.
	metricHead(b, "teraplane_geoip_database_build_seconds", "gauge",
		"Unix time the vendor built each loaded database.")
	for _, s := range g.Sources {
		fmt.Fprintf(b, "teraplane_geoip_database_build_seconds{path=\"%s\",kind=\"%s\"} %d\n",
			promEsc(s.Path), promEsc(s.Kind), s.BuildUnix)
	}
}
