#!/usr/bin/env bash
# benchmarks/cgnat/run.sh — CGNAT throughput vs session-table size.
#
# The question this answers, which no existing Teraplane benchmark does: what
# does stateful NAT cost when the session table is the size a carrier NAT
# actually runs at? The published masquerade figure (93.5 Mpps at 64 B) was
# measured with 256 flows — twelve thousand sessions, entirely in cache. These
# runs sweep the session count from that regime up to millions.
#
# One generator instance per NIC queue produces `queues x flows x sport-scatter`
# distinct tuples, each of which is one session on the router. The router's own
# counters are the measurement of record; the generator's NIC counter reports
# what was actually offered.
#
#   ./run.sh                                   # default sweep
#   SESSIONS="10000 1000000" ./run.sh
#   MODES="plain cgnat" PKTSIZES="64 512" ./run.sh
#   MODES="cgnat cgnat_log" ./run.sh           # the cost of turning logging on
#
# Output: results/cgnat-<ts>-<commit>.csv, one row per (mode, sessions, size).
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib.sh"

MODES=${MODES:-"plain cgnat"}          # plain | masq | cgnat | cgnat_log (blocks + exporter)
SESSIONS=${SESSIONS:-"12288 100000 1000000 5000000"}
PKTSIZES=${PKTSIZES:-"64"}
DUR=${DUR:-15}
WARMUP=${WARMUP:-10}                   # ramp: let the session table fill first
PPS=${PPS:-0}                          # 0 = unpaced (find the ceiling)
GEN_QUEUES=${GEN_QUEUES:-16}
TS=$(date -u +%Y%m%dT%H%M%SZ)
# The `commit` column identifies the DUT build: the Teraplane git hash for
# teraplane, the VPP version for the vpp engine, so a merged A/B CSV is unambiguous.
if [[ "$ENGINE" == vpp ]]; then
    COMMIT=$(router 'vpp --version 2>/dev/null | awk "{print \$2}" | head -1' | tr -d '\r')
    COMMIT="vpp-${COMMIT:-unknown}"
else
    COMMIT=$(cd "$REPO" && git rev-parse --short HEAD 2>/dev/null || echo nogit)
fi
OUT=${OUT:-"$HERE/results/cgnat-$ENGINE-$TS.csv"}
mkdir -p "$(dirname "$OUT")"

# split_sessions turns a target session count into (flows, sport-scatter).
#
# The generator's flow index is a uint16 and the per-flow source address is
# base+flow, so the whole generator — every queue — shares ONE 65,536-address
# space. Multiplying by the queue count overstates the session target by 16x,
# which is how an early run of this sweep reported "1,000,000 sessions" while
# the router held 65,536. The source-PORT scatter is the axis that actually
# multiplies: sessions = min(target, 65536) x scatter.
split_sessions() { # target -> "flows scatter"
    local n=$1 flows scatter
    if (( n <= 65536 )); then
        flows=$n; scatter=1
    else
        flows=65536
        scatter=$(( (n + 65535) / 65536 ))
    fi
    echo "$flows $scatter"
}

run_one() { # mode sessions pktsize
    local mode=$1 target=$2 size=$3 flows scatter want
    read -r flows scatter <<<"$(split_sessions "$target")"
    want=$(( flows * scatter ))
    say "$mode | ${want} sessions ($flows source addrs x $scatter source ports) | ${size}B"

    dut_configure "$mode"
    if [[ "$mode" == cgnat_log ]]; then
        # Before the daemon, so the exporter's first datagram has somewhere to
        # land rather than teaching the socket its peer is unreachable.
        start_collector
    fi
    local up; up=$(dut_start "$mode")
    if [[ "$up" != *up* ]]; then warn "DUT did not start: $up"; return 1; fi
    local rmac; rmac=$(mac_of "$RIG_ROUTER" "$RIG_NIC")
    teach_switch

    start_remote "$RIG_SINK" sink \
        "/tmp/teractl traffic sink $RIG_NIC -backend afxdp -queues $GEN_QUEUES" \
        "-duration $(( DUR + WARMUP + 20 ))s -json" >/dev/null
    sleep 1

    local paced=""; [[ "$PPS" != 0 ]] && paced="-pps $PPS"
    start_remote "$RIG_GEN" gen \
        "/tmp/teractl traffic gen $RIG_NIC -backend afxdp -queues $GEN_QUEUES" \
        "-vlan $RIG_VLAN_IN -dst-mac $rmac -src-ip $GEN_SRC_BASE -dst-ip $DST_IP" \
        "-flows $flows -sport-scatter $scatter -size $size $paced" \
        "-duration $(( DUR + WARMUP + 16 ))s -json" >/dev/null

    info "warming up ${WARMUP}s (letting the session table fill)"
    sleep "$WARMUP"

    # Sample the log counters at the START of the measurement window. They are
    # cumulative, so the window's figures are the difference against the sample
    # taken after it; reading one sample and reporting it would quote the whole
    # run's totals, warm-up included, as the steady-state rate.
    local l0_em l0_dr l0_sent l0_fail l0_blk l0_gu l0_gc
    read -r l0_em l0_dr l0_sent l0_fail l0_blk l0_gu l0_gc <<<"$(dut_log_stats)"

    local fwd rxm missed cpu elapsed offered
    read -r fwd rxm missed cpu elapsed <<<"$(measure_router "$DUR")"
    offered=$(gen_rate 3)

    local l1_em l1_dr l1_sent l1_fail l1_blk l1_gu l1_gc
    read -r l1_em l1_dr l1_sent l1_fail l1_blk l1_gu l1_gc <<<"$(dut_log_stats)"
    local log_records=$(( ${l1_em:-0} - ${l0_em:-0} ))
    local log_dropped=$(( ${l1_dr:-0} - ${l0_dr:-0} ))
    local log_sent=$(( ${l1_sent:-0} - ${l0_sent:-0} ))

    local rss sess created noport ports pooladdrs gbps
    rss=$(dut_rss)
    read -r sess created noport ports pooladdrs <<<"$(dut_session_stats)"
    # Gbit/s on the wire: frame + 4 B VLAN tag + 20 B preamble and interframe gap.
    gbps=$(python3 -c "print(round($fwd*1e6*($size+24)*8/1e9, 2))" 2>/dev/null || echo 0)

    info "offered ${offered} Mpps | forwarded ${fwd} Mpps / ${gbps} Gbit/s (rx ${rxm}, nic-missed ${missed})"
    info "sessions ${sess} | ports ${ports} over ${pooladdrs} addrs | cpu ${cpu}% | rss ${rss} MB | window ${elapsed}s"
    [[ "${noport:-0}" != 0 ]] && warn "drops/out-of-ports: $noport"
    if [[ "$mode" == cgnat_log ]]; then
        info "attribution: ${log_records} records in the window (${log_sent} sent, ${log_dropped} DROPPED)"
        info "blocks ${l1_blk:-0} live | grid ${l1_gu:-0}/${l1_gc:-0} slots"
        [[ "${log_dropped:-0}" != 0 ]] && warn "attribution records were dropped: the log has a hole"
        [[ "${l1_fail:-0}" != "${l0_fail:-0}" ]] && warn "collector send failures in the window"
        # The whole reason port blocks exist: the record rate must be the BLOCK
        # rate, not the session rate. Saying it here means a regression that
        # turns this into per-session logging is visible in the run output
        # rather than only in a CSV nobody re-reads.
        if [[ "${sess:-0}" -gt 0 && "${log_records:-0}" -gt "${sess}" ]]; then
            warn "more records than sessions: this is not block logging"
        fi
    fi
    if [[ "$mode" == cgnat && "${sess:-0}" -lt $(( want * 8 / 10 )) ]]; then
        warn "only ${sess} of ${want} expected sessions materialized"
    fi

    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$TS" "$COMMIT" "$mode" "$want" "$size" "$offered" "$fwd" "$gbps" "$rxm" "$missed" \
        "$sess" "$created" "$ports" "$noport" "$cpu" "$rss" \
        "${log_records:-0}" "${log_dropped:-0}" "${l1_gu:-0}" >> "$OUT"

    gen  'sudo pkill -f "teractl traffic" 2>/dev/null; true' >/dev/null
    sink 'sudo pkill -f "teractl traffic" 2>/dev/null; true' >/dev/null
    dut_stop
    [[ "$mode" == cgnat_log ]] && stop_collector
    sleep 1
}

main() {
    build_and_push || exit 1
    rig_up
    echo "ts,commit,mode,sessions,pktsize,offered_mpps,fwd_mpps,fwd_gbps,rx_mpps,nic_missed_mpps,sess_active,sess_created,ports_used,out_of_ports,cpu_pct,rss_mb,log_records,log_dropped,grid_used" > "$OUT"
    for mode in $MODES; do
        for size in $PKTSIZES; do
            for n in $SESSIONS; do
                run_one "$mode" "$n" "$size" || warn "run failed: $mode $n $size"
            done
        done
    done
    rig_down
    say "results: $OUT"
    cat "$OUT"
}

main "$@"
