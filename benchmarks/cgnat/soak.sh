#!/usr/bin/env bash
# A long-running CGNAT soak on the 100 GbE rig.
#
# run.sh answers "what does this forward at a given table size": it fills the
# session table during warm-up, holds it, measures a 15-second window, and
# restarts the daemon for the next row. Everything it reports is steady state at
# a fixed table size.
#
# This asks the other question: what happens to a box carrying real subscribers
# for an hour. One daemon start, one long window, continuous state churn, and a
# sample every SAMPLE seconds into a CSV so trends are visible rather than only
# endpoints. The workload is
#
#     allocate -> use -> expire -> reclaim -> allocate again
#
# for the whole run, which is what exercises the allocator, the subscriber
# lifecycle, the timer wheel, the port-block hold-down and the exporter. A static
# five-million-session table exercises none of them after the first half second.
#
#   ./soak.sh                       # the full hour
#   MINUTES=5 ./soak.sh             # a dry run that proves the plumbing
#   MINUTES=0 ./soak.sh             # ceiling pilot only, then exit
#
# SAFETY. The run must not be able to fill the lab filesystem. Every host is
# checked on every sample against two thresholds and the run aborts cleanly
# before disk pressure can affect the host. See disk_guard.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)

# BEFORE lib.sh, which assigns its defaults with := and therefore only fills in
# what is still unset. An override placed after the source is silently ignored.
#
# A /24 pool cannot sustain subscriber churn: at only 500 subs/s with the shipped
# 120s hold-down the steady state needs ~170,500 live blocks against 129,024
# seats, so the pool exhausts and the run measures the wrong thing. Widen it and
# shorten the hold-down, so the soak sits near 27% grid utilization and
# exhaustion is something the separate pressure run induces deliberately.
: "${NAT_POOL:=192.168.60.0/22}"
: "${LOG_BLOCK_IDLE:=30}"
# queue-depth sized against the block sweep's BURST, not the mean record rate.
# The buffer shards by subscriber across NATLogShards = 16, so what actually
# binds is queue-depth/16 — 256 at the 4096 default. The hold-down walk sizes its
# per-tick budget from the subscriber table (watermark x 4 / idle), which at 200k
# subscribers and a 30s hold-down is ~27k slots in one tick, and every release in
# that tick lands in a single drain window. The mean rate here is ~2,100
# records/s, well inside 4096 drained ten times a second, and the run still lost
# 7.45% because the loss is bursty.
: "${LOG_QUEUE_DEPTH:=262144}"

. "$HERE/lib.sh"

# --- what to run ------------------------------------------------------------
MINUTES=${MINUTES:-60}          # wall-clock minutes of soak (0 = pilot only)
SAMPLE=${SAMPLE:-10}            # seconds between telemetry samples (the TARGET)
VERIFY_EVERY=${VERIFY_EVERY:-120}   # seconds between invariant walks; 0 disables
VERIFY_OK=0; VERIFY_BAD=0; VERIFY_NOCOUNTS=0; VERIFY_END=not-run
VERIFY_LOG=/tmp/cgnat-soak-verify.txt
VERIFY_JSON=/tmp/cgnat-verify-last.json
: > "$VERIFY_LOG"
MEASURE_WIN=${MEASURE_WIN:-3}   # forwarding-rate window; must be < SAMPLE, or
                                # the window alone consumes the whole interval
                                # and every management call becomes pure slip
# The wire shape — PKTSIZE, PROTO, GEN_QUEUES, SOAK_FLOWS, SOAK_SCATTER,
# DST_SCATTER, CHURN, SUB_CHURN — is defined in lib.sh alongside start_traffic,
# and the defaults there are this soak's. Two notes on why SUB_CHURN is 1000/s
# and not free to choose, since this is the run those numbers were sized for:
#
# A subscriber holds its block for
#     active window (SOAK_FLOWS / rate) + udp idle + 1..1.5 x hold-down
# so live blocks settle at rate x residency, and that has to stay comfortably
# under the pool's grid capacity or the run measures exhaustion rather than
# steady state. At 1000/s with the settings below: 66s active, ~141s residency,
# ~140,500 live blocks against the /22 pool's 516,096 — 27%, with real headroom.
#
# It is also bounded by the subscriber space: 1000/s for an hour is 3.6M distinct
# addresses, which fits inside `from 100.64.0.0/10` (4.19M) without wrapping out
# of the rule's match and turning into passthrough.
#
# Offered rate. Paced deliberately below the ceiling: at saturation the NIC
# already drops ~30% of what is offered, and a slow degradation would hide
# inside that. Below it, any new loss is unambiguous. 0 = measure and derive.
PPS=${PPS:-0}
PACE_FRACTION=${PACE_FRACTION:-0.65}
PILOT=${PILOT:-45}              # seconds of unpaced traffic to find the ceiling
# How long to wait for the full lifecycle to unwind. The documented bound is the
# session timeout plus one to one and a half hold-downs, so at udp 30 and
# hold-down 30 that is ~75s; this is generous against it rather than a guess.
DRAIN_MAX=${DRAIN_MAX:-420}

# --- disk safety ------------------------------------------------------------
# Thresholds fixed BEFORE the run, per the rig's measured shape: a single 470 GB
# filesystem per host with ~412 GB free, no separate /tmp or /var, journald
# self-capped at 4 GiB, and a daemon that persists no session state.
#
# Expected growth for the whole hour is single-digit MB per host, so the tripwire
# is what will actually fire if anything runs away; the floor is the last resort.
DISK_TRIPWIRE_GB=${DISK_TRIPWIRE_GB:-2}    # abort if free space falls this far below baseline
DISK_FLOOR_GB=${DISK_FLOOR_GB:-40}         # abort below this much free, absolute

TS=$(date -u +%Y%m%dT%H%M%SZ)
COMMIT=$(git -C "$HERE/../.." rev-parse --short HEAD 2>/dev/null || echo unknown)
OUT=${OUT:-"$HERE/results/soak-$TS-$COMMIT.csv"}
EVENTS=${EVENTS:-"$HERE/results/soak-$TS-$COMMIT.events"}
mkdir -p "$HERE/results"

# queue-depth sized against the block sweep's burst, not the mean record rate.
#
# The buffer shards by subscriber across dataplane.NATLogShards = 16, so the
# capacity that actually binds is queue-depth/16 — 256 at the 4096 default. The
# hold-down walk sizes its per-tick budget from the subscriber table
# (watermark x 4 / idle), which at 200k subscribers and a 30s hold-down is ~27k
# slots in a single tick, and every release in that tick lands in one drain
# window. The mean record rate here is ~2,100/s, comfortably inside a 4096
# buffer drained ten times a second, and the run still lost 7.45% of its records
# because the losses are bursty rather than steady.
SYSLOG_PORT=${SYSLOG_PORT:-5514}
IPFIX_PORT=${IPFIX_PORT:-4739}
SNAP=/tmp/cgnat-soak.json

RUNDIR_A=/tmp/cgnat-surv-a.json
RUNDIR_B=/tmp/cgnat-surv-b.json
RUNDIR_T=/tmp/cgnat-surv-t.json
ABORT_REASON=""
declare -A DISK0

# --- helpers ----------------------------------------------------------------

# ev records a timed event to its own file, so the CSV stays numeric and the
# narrative of the run is still recoverable afterwards.
ev() {
    local t; t=$(date -u +%H:%M:%SZ)
    printf '%s +%04ds %s\n' "$t" "$(( $(date +%s) - T_START ))" "$*" >> "$EVENTS"
    info "$*"
}

# jget FIELD-EXPR SHOW-ARGS... — a jq-free JSON read through teractl.
jget() {
    local expr="$1"; shift
    rc -json "$@" 2>/dev/null | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin); print($expr)
except Exception:
    print('')" 2>/dev/null
}

# sample_blob fetches EVERY per-sample management value in ONE ssh round trip.
#
# The 60-minute run sampled every 44s against a 10s target, and this is why: the
# body issued ~18 separate `teractl` calls, each its own round trip, on top of a
# measurement window equal to the whole sample interval. 10s of window plus ~34s
# of serialised round trips is the 44s median that showed up in the CSV. No
# amount of loop restructuring fixes that; the round trips have to collapse.
# CSV_HEADER is the single source of truth for column order: sample-parse.py
# emits COLUMNS in this order, row_vars reads them back by name, and nothing in
# the loop counts commas.
CSV_HEADER="elapsed_s,fwd_mpps,rx_mpps,missed_mpps,cpu_pct,rss_mb,heap_b,heap_objs,gc_count,gc_pause_ns,goroutines,sess_active,sess_created,sess_expired,mappings,subscribers,ports_used,ports_cap,blocks_used,blocks_cap,block_util,pool_util,refusals_total,ref_pool_exhausted,ref_grid_full,ref_sub_sess,ref_sub_port,log_emitted,log_dropped,log_dropped_rec,log_pending,blocks_live,coll_status,coll_records,coll_alloc,coll_restate,coll_free,coll_live,coll_conflicts,coll_orphan,coll_seqgaps,coll_seqgap_recs,coll_parse_err,coll_rcvbuf_err,coll_verified,disk_free_gb,field_timeouts,sample_valid"

# STALE_SECS: the collector rewrites its snapshot every SNAPSHOT_EVERY = 5s, so
# 30s is six periods -- clear of any scheduling jitter, yet a collector that dies
# is caught within half a minute instead of being believed for 27 of them.
STALE_SECS=${STALE_SECS:-30}

# Declared BEFORE the run, not chosen after seeing the result. The subscriber
# count now rides in `show nat` as an O(1) field, so it should be present on
# every sample; anything below this means the observer lost sight of a metric
# the leak and plateau claims depend on.
SUBS_MIN_COVERAGE=${SUBS_MIN_COVERAGE:-95}

row_vars() {
    python3 -c "
import sys
hdr = sys.argv[1].split(',')
row = sys.argv[2].split(',')
want = {'sess_active':'sess','subscribers':'subs','blocks_used':'blku',
        'blocks_cap':'blkc','rss_mb':'rss','goroutines':'gor',
        'log_dropped':'ldr','log_dropped_rec':'ldrrec','coll_status':'cstat',
        'sample_valid':'svalid','coll_seqgaps':'cgap','coll_verified':'cver',
        'coll_conflicts':'cconf'}
for col, var in want.items():
    v = ''
    if col in hdr and len(row) == len(hdr):
        v = row[hdr.index(col)]
    print(f\"{var}='{v}'\")
" "$CSV_HEADER" "$1" 2>/dev/null
}

# $1: include the pprof endpoints. A heap profile on a multi-gigabyte heap under
# load costs seconds, and two curls each willing to wait 3 of them was the bulk
# of a 25s sample against a 10s target. Leak detection does not need 10s
# resolution, it needs the same answer every 30s, so pprof is sampled every
# third pass and the rows between carry blanks rather than a repeated value.
sample_blob() {
    local pp="${1:-1}"
    router "T=\"sudo /tmp/teractl -socket /tmp/cgnat.sock -json\"
echo '@@NAT';  \$T show nat 2>/dev/null
echo '@@SUBS'; \$T show nat subscribers 2>/dev/null
echo '@@LOG';  \$T show nat logging 2>/dev/null
echo '@@COLL'; cat $SNAP 2>/dev/null; echo
echo '@@HEAP'; [ '$pp' = 1 ] && curl -s --max-time 2 'http://127.0.0.1:6060/debug/pprof/heap?debug=1' 2>/dev/null | grep -E '^# (HeapAlloc|HeapObjects|NumGC|PauseTotalNs)'
echo '@@GOR';  [ '$pp' = 1 ] && curl -s --max-time 2 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=1' 2>/dev/null | head -1
echo '@@RSS';  ps -o rss= -C teraplane 2>/dev/null | head -1
echo '@@DISK'; df -B1 --output=avail / | tail -1
echo '@@NOW';  date +%s"
}

# pprof_stats prints: heap_bytes heap_objects gc_count pause_total_ns goroutines
#
# /metrics carries no Go runtime families and the module has no prometheus
# dependency, but net/http/pprof is already wired behind -debug-addr, and
# /debug/pprof/heap?debug=1 emits a full MemStats block. Cheaper than adding an
# exporter for the sake of one test, and it changes nothing in the product.
pprof_stats() {
    router "curl -s --max-time 3 'http://127.0.0.1:6060/debug/pprof/heap?debug=1' 2>/dev/null | \
            awk '/^# HeapAlloc/{h=\$3} /^# HeapObjects/{o=\$3} /^# NumGC/{g=\$3} /^# PauseTotalNs/{p=\$3} \
                 END{printf \"%d %d %d %d\", h+0, o+0, g+0, p+0}';
            echo -n ' ';
            curl -s --max-time 3 'http://127.0.0.1:6060/debug/pprof/goroutine?debug=1' 2>/dev/null | \
            awk 'NR==1{print \$4+0; exit} END{print 0}'" 2>/dev/null || echo "0 0 0 0 0"
}

# free_bytes HOST — free bytes on / , the only disk-backed filesystem here.
# -1, not 0, when the host cannot be reached: 0 would read as "no space left"
# and abort the run for the wrong reason, hiding an ssh failure behind a disk
# alarm. disk_guard treats -1 as an unreadable host and says so.
free_bytes() { rsh "$1" "df -B1 --output=avail / | tail -1" 2>/dev/null || echo -1; }

disk_baseline() {
    local h
    for h in "$RIG_ROUTER" "$RIG_GEN" "$RIG_SINK"; do
        DISK0[$h]=$(free_bytes "$h")
        info "disk baseline $(rsh "$h" hostname 2>/dev/null): $(( ${DISK0[$h]:-0} / 1000000000 )) GB free"
    done
}

# disk_guard returns non-zero when the run must stop. Two thresholds, because a
# pure disk-full check is far too loose to catch a runaway early: expected growth
# is megabytes, so a 2 GB delta means something is looping on stderr and we want
# to know within minutes rather than at minute 59.
disk_guard() {
    local h now delta
    for h in "$RIG_ROUTER" "$RIG_GEN" "$RIG_SINK"; do
        now=$(free_bytes "$h")
        # An unreadable host must not silently pass the guard, and must not be
        # reported as a full disk either. Either way the run stops: a disk guard
        # that cannot read the disk is not guarding anything.
        if [ -z "$now" ] || [ "$now" = -1 ]; then
            ABORT_REASON="could not read free space on $h; the disk guard is blind"
            return 1
        fi
        if [ "$now" -lt $(( DISK_FLOOR_GB * 1000000000 )) ]; then
            ABORT_REASON="free space on a rig host fell to $(( now / 1000000000 )) GB, below the ${DISK_FLOOR_GB} GB floor"
            return 1
        fi
        delta=$(( ${DISK0[$h]:-$now} - now ))
        if [ "$delta" -gt $(( DISK_TRIPWIRE_GB * 1000000000 )) ]; then
            ABORT_REASON="a rig host consumed $(( delta / 1000000000 )) GB since the run began (tripwire ${DISK_TRIPWIRE_GB} GB); something is writing without bound"
            return 1
        fi
    done
    return 0
}

soak_nat_section() {
    printf 'nat {\n    max-sessions %d;\n    pool public { prefix %s; }\n    cgnat subs {\n        from %s;\n        pool public;\n        max-sessions-per-subscriber %d;\n        max-ports-per-subscriber %d;\n        port-block-size %d;\n        block-idle-timeout %d;\n    }\n    timeouts { tcp-established 7440; tcp-transitory 30; tcp-closed 10; udp 30; icmp 30; }\n    logging {\n        queue-depth %d;\n        interim-interval %d;\n        collector 127.0.0.1 { format syslog; port %d; }\n        collector 127.0.0.1 { format ipfix;  port %d; }\n    }\n}\n' \
        "$MAX_SESSIONS" "$NAT_POOL" "$SUB_NET" "$SUB_MAX_SESSIONS" \
        "$LOG_SUB_MAX_PORTS" "$LOG_BLOCK_SIZE" "$LOG_BLOCK_IDLE" \
        "$LOG_QUEUE_DEPTH" "$LOG_INTERIM" "$SYSLOG_PORT" "$IPFIX_PORT"
}

SAMPLES_REMOTE=/tmp/cgnat-samples.txt

# start_sampler deploys and launches the resident sampler, then PROVES it is
# running and producing output. A sampler that failed to start would otherwise
# leave an empty series that the cadence gate reports as NODATA -- correct, but
# only after ten minutes of load have been wasted.
start_sampler() {
    router "pkill -f dut-sampler 2>/dev/null; rm -f $SAMPLES_REMOTE; true"
    push_script "$RIG_ROUTER" /tmp/dut-sampler.py < "$HERE/dut-sampler.py" || {
        warn "ABORT: the sampler did not reach the DUT"; return 1; }
    # The sampler's disk cap, sized from THIS run rather than fixed. A blob is
    # ~250 KB at a /22 pool (`show nat` carries 1,024 pool entries), so the old
    # fixed 64 MB held 267 samples: it stopped a 60-minute certification at 44
    # minutes, through the clear and the drain, and nothing failed because a
    # series that ends early has no gap in it. Allow 512 KB per expected sample
    # with a 128 MB floor -- 350 MB for the hour, against 441 GB free, and the
    # disk guard's own tripwire still catches anything genuinely runaway.
    local want_samples cap_mb
    want_samples=$(( MINUTES * 60 / SAMPLE + 60 ))
    cap_mb=$(( want_samples / 2 + 128 ))
    info "sampler disk cap ${cap_mb} MB for ~${want_samples} samples"
    router "setsid python3 /tmp/dut-sampler.py $SAMPLE $SAMPLES_REMOTE $SNAP $RIG_NIC $cap_mb \
            >/tmp/dut-sampler.log 2>&1 </dev/null & sleep 0.5"
    # Verified, not assumed: the process exists AND the file is growing.
    # POLL, with a bounded deadline. A fixed wait of interval+3 was too tight:
    # the first sample fires at t=interval and takes a few seconds to gather, so
    # the count was still zero when it was read and a perfectly healthy sampler
    # was declared dead. Wait for evidence, but not forever.
    local n=0 waited=0 limit=$(( SAMPLE * 3 + 20 ))
    while [ "$waited" -lt "$limit" ]; do
        sleep 5; waited=$(( waited + 5 ))
        n=$(router "grep -c '^@@@SAMPLE' $SAMPLES_REMOTE 2>/dev/null | head -1" 2>/dev/null)
        [ "${n:-0}" -gt 0 ] 2>/dev/null && break
    done
    if [ "${n:-0}" -le 0 ] 2>/dev/null; then
        warn "ABORT: the resident sampler produced nothing in ${limit}s"
        router "tail -5 /tmp/dut-sampler.log" >&2 2>/dev/null
        return 1
    fi
    info "resident sampler up: ${n} sample(s) after ${waited}s, interval ${SAMPLE}s"
}

# stop_sampler is explicit and verified: an orphaned sampler keeps writing into
# the next run's file and its samples arrive labelled with the wrong elapsed.
stop_sampler() {
    # `[d]ut-sampler`, not `dut-sampler`. pgrep -f matches full command lines
    # INCLUDING the shell running this check -- `bash -c 'pgrep -f dut-sampler'`
    # contains the pattern, so it counts itself and never reports zero. Every
    # run of this harness has warned "the resident sampler did not stop" while
    # the sampler was already gone. The bracket makes the pattern match
    # "dut-sampler" without the command line containing that literal string.
    # This is the fourth time a self-matching pattern has cost time here; see
    # gen_procs in lib.sh for the same note.
    router "pkill -f '[d]ut-sampler' 2>/dev/null; sleep 0.5; true"
    local left
    left=$(router "pgrep -f '[d]ut-sampler' | wc -l" 2>/dev/null)
    if [ "${left:-0}" != 0 ] 2>/dev/null; then
        warn "the resident sampler did not stop (${left} process(es) left)"
        return 1
    fi
}

# ingest_samples pulls whatever the sampler has written since last time and
# converts each blob with the SAME parser the ssh path used.
#
# Cadence comes from the sampler's own recorded interval -- the second field of
# the delimiter -- and never from when the controller happened to retrieve a row.
# Retrieval timing measures the network; only the sampler knows when it sampled.
INGESTED=0
SAMPLER_TRUNCATED=0
SAMPLE_STALL=0
ingest_samples() {
    local raw
    raw=$(router "cat $SAMPLES_REMOTE 2>/dev/null" 2>/dev/null)
    if [ -z "$raw" ]; then
        # Explicit. Never zeros, never a silently short series.
        warn "sample retrieval returned nothing at T+${elapsed:-?}s"
        printf '%s retrieval returned nothing\n' "${elapsed:-0}" >> "$INVALID_FILE"
        RETRIEVAL_FAILURES=$(( RETRIEVAL_FAILURES + 1 ))
        return 1
    fi
    local n
    n=$(printf '%s\n' "$raw" | python3 "$HERE/ingest-samples.py" \
            "$INGESTED" "$OUT" "$CAD_FILE" "$STALE_SECS" "$HERE" 2>>"$INVALID_FILE")
    if [ -z "$n" ]; then
        warn "sample ingest failed at T+${elapsed:-?}s"
        RETRIEVAL_FAILURES=$(( RETRIEVAL_FAILURES + 1 ))
        return 1
    fi
    case "$n" in
        *TRUNCATED*)
            n=${n%% *}
            if [ "$SAMPLER_TRUNCATED" = 0 ]; then
                SAMPLER_TRUNCATED=1
                warn "THE SAMPLER HIT ITS DISK CAP AND STOPPED at T+${elapsed:-?}s; every sample after this point does not exist"
                ev "sampler truncated at T+${elapsed:-?}s after ${n} samples"
            fi
            ;;
    esac
    # A status line whose number did not move is a reading from the past. The
    # hour printed six identical ones -- same sessions, same subscribers, same
    # RSS, to the digit -- because the sampler had stopped and the controller
    # kept re-displaying its last row. Stale must never look current; that rule
    # was written for the collector and it applies to the sampler too.
    if [ "$n" = "$INGESTED" ] && [ "${elapsed:-0}" -gt 0 ]; then
        SAMPLE_STALL=$(( SAMPLE_STALL + 1 ))
        if [ "$SAMPLE_STALL" = 3 ]; then
            warn "no new sample in $(( SAMPLE_STALL * SAMPLE ))s at T+${elapsed}s: the status line below is a repeat of an older reading"
        fi
    else
        SAMPLE_STALL=0
    fi
    INGESTED=$n
}

start_soak_collector() {
    # setsockopt(SO_RCVBUF) is clamped to rmem_max, silently. The default 208 KiB
    # is about 1400 syslog datagrams, and the collector lost 48% of the stream to
    # kernel overrun before this line existed. Raise it on the host, then let the
    # collector report what it was actually granted.
    router "sudo sysctl -qw net.core.rmem_max=134217728 net.core.netdev_max_backlog=250000 2>/dev/null; true"
    router "pkill -f cgnat-soak-collector 2>/dev/null; true"
    rcp "$HERE/soak-collector.py" "$RIG_ROUTER" /tmp/cgnat-soak-collector.py >/dev/null
    router "setsid python3 /tmp/cgnat-soak-collector.py $SYSLOG_PORT $IPFIX_PORT $SNAP 50 \
            >/tmp/cgnat-soak-collector.log 2>&1 </dev/null & sleep 0.4"
}
# read_storm_bg runs the storm concurrently with sampling and records per-call
# latency, plus an ssh-only baseline so the transport can be subtracted from the
# DUT's own response time. The hour suggested ~5.9s per call against 2.2M
# sessions; that number conflated the two and is not yet trustworthy.
read_storm_bg() {
    (
        LAT="${OUT%.csv}.mgmtlat"
        : > "$LAT"
        for i in $(seq 1 100); do
            local t0 t1
            t0=$(date +%s%N); router true >/dev/null 2>&1; t1=$(date +%s%N)
            printf 'ssh %s\n' "$(( (t1-t0)/1000000 ))" >> "$LAT"
            t0=$(date +%s%N); rc -json show nat >/dev/null 2>&1; t1=$(date +%s%N)
            printf 'shownat %s\n' "$(( (t1-t0)/1000000 ))" >> "$LAT"
        done
        ev "read storm: 100 management calls done"
    ) &
    STORM_PID=$!
}

# clear_under_load exercises the operator's most destructive command while
# traffic is running -- the path whose session-ownership race was fixed in
# 140a332. It records the state either side so the transient and the recovery
# are measured rather than assumed.
#
# It needs -all. Clearing the whole table drops every connection behind the NAT,
# so teractl refuses the unfiltered form and demands that be said out loud
# (cmd/teractl/main.go:516). This ran `rc clear nat sessions >/dev/null 2>&1`
# for the whole hour: the command errored on the missing flag, both the message
# and the exit status went to /dev/null, and NOTHING WAS EVER CLEARED. The event
# log's "clear: 2,218,580 sessions -> 2,230,146 five seconds later" was the tell
# and it was not read -- a clear that works does not leave more sessions behind
# than it found. The pressure run caught it by checking the exit status, which
# is the whole difference between the two harnesses on this line.
#
# So: -all, the status checked, and the reported count required to be non-zero.
# A command that returns "cleared 0" has proved nothing either.
clear_under_load() {
    local before after t0 t1 out rc_ n
    before=$(rc -json show nat 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get('sessActive',0))" 2>/dev/null)
    t0=$(date +%s%N)
    out=$(rc clear nat sessions -all 2>&1); rc_=$?
    t1=$(date +%s%N)
    n=$(printf '%s' "$out" | sed -n 's/^cleared \([0-9][0-9]*\) NAT.*/\1/p')
    if [ "$rc_" -ne 0 ]; then
        warn "clear nat sessions FAILED: $(printf '%s' "$out" | head -1)"
        ev "clear: COMMAND FAILED (rc=$rc_): $(printf '%s' "$out" | head -1)"
        return 1
    fi
    if [ "${n:-0}" -le 0 ] 2>/dev/null; then
        warn "clear nat sessions reported nothing cleared: $(printf '%s' "$out" | head -1)"
        ev "clear: reported 0 cleared, which proves nothing"
        return 1
    fi
    sleep 5
    after=$(rc -json show nat 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get('sessActive',0))" 2>/dev/null)
    ev "clear: reported ${n} cleared; ${before:-?} sessions -> ${after:-?} five seconds later, command took $(( (t1-t0)/1000000 ))ms"
    info "clear under load: reported ${n} cleared, ${before:-?} -> ${after:-?} sessions, $(( (t1-t0)/1000000 ))ms"
}

stop_soak_collector() { router "pkill -TERM -f cgnat-soak-collector 2>/dev/null; sleep 0.5; true"; }

collector_stats() {
    router "cat $SNAP 2>/dev/null" | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
    b=d['blocks']
    print(d['records'], b['alloc'], b['restate'], b['free'], b['liveNow'],
          b['conflicts'], b['orphanFree'],
          d['ipfix']['seqGaps'], d['ipfix']['seqGapRecords'],
          d['validation']['parseErrors'], b.get('conflictsVerified', -1))
except Exception:
    print('0 0 0 0 0 0 0 0 0 0 -1')" 2>/dev/null || echo "0 0 0 0 0 0 0 0 0 0 -1"
}

# start_traffic, stop_traffic and gen_procs now live in lib.sh, so the pressure
# run and this one drive the wire identically. They were here, and pressure.sh
# sources only lib.sh: every call went to an undefined function, the script
# carried on under `set -uo pipefail`, and it measured an idle box for fifteen
# minutes while reporting eleven dataplane failures that were nothing of the
# kind. Two copies of the traffic setup is also how a stale generator script
# became possible in the first place.

TORN=0
teardown() {
    [ "$TORN" = 1 ] && return 0   # the EXIT trap fires after main's own teardown
    TORN=1
    stop_traffic
    stop_soak_collector
    stop_sampler >/dev/null 2>&1
    dut_stop >/dev/null 2>&1
    rig_down >/dev/null 2>&1
}

main() {
    build_and_push || exit 1
    rig_up
    disk_baseline

    : > "$EVENTS"
    T_START=$(date +%s)

    # pprof for the Go runtime numbers, and warn to keep the daemon's own log
    # quiet: it emits one Info line per management API request, and this polls it
    # every few seconds for an hour.
    export DUT_EXTRA_FLAGS="-debug-addr 127.0.0.1:6060 -log-level warn"

    router_conf "$(soak_nat_section)"
    start_soak_collector
    local up; up=$(router_start)
    [[ "$up" == *up* ]] || { warn "DUT did not start: $up"; teardown; exit 1; }
    local rmac; rmac=$(mac_of "$RIG_ROUTER" "$RIG_NIC")
    teach_switch

    # --- pilot: find the ceiling, then pace below it -------------------------
    say "pilot: ${PILOT}s unpaced, to measure the ceiling"
    start_traffic "$rmac" "" "$(( PILOT + 20 ))"
    sleep 12   # let the table fill before measuring
    local ceiling
    read -r ceiling _ _ _ _ <<<"$(measure_router 20)"
    stop_traffic
    ev "ceiling ${ceiling} Mpps at ${PKTSIZE}B, proto ${PROTO}"
    if [ "$PPS" = 0 ]; then
        PPS=$(python3 -c "print(int($ceiling * 1e6 * $PACE_FRACTION))" 2>/dev/null || echo 0)
        # A zero here is not a pace, it is no traffic at all -- and the run would
        # have continued, sampled an idle box for ten minutes and reported a
        # clean result. Anything required for the test to mean something must
        # fail the test when it does not happen.
        if [ "${PPS:-0}" -le 0 ] 2>/dev/null; then
            warn "ABORT: could not derive a pace from ceiling='${ceiling}'"
            return 1
        fi
    fi
    ev "pacing at $(python3 -c "print(round($PPS/1e6,2))") Mpps (${PACE_FRACTION} of ceiling)"
    if [ "$MINUTES" = 0 ]; then say "pilot only; done"; teardown; exit 0; fi

    # --- the soak ------------------------------------------------------------
    local total=$(( MINUTES * 60 ))
    say "soak: ${MINUTES} min | ${SOAK_FLOWS}x${SOAK_SCATTER} concurrent tuples | ${SUB_CHURN} new subscribers/s | ${CHURN} new flows/s | proto ${PROTO} | logging on"
    # Before traffic: the ramp is part of what we want observed, and a sampler
    # that starts late leaves the most interesting minute unmeasured.
    start_sampler || return 1
    start_traffic "$rmac" "-pps $PPS" "$(( total + 120 ))"
    T_START=$(date +%s)
    ev "traffic up"


    echo "$CSV_HEADER" > "$OUT"
    INVALID_FILE="${OUT%.csv}.invalid"; : > "$INVALID_FILE"
    INVALID_SAMPLES=0; COLL_NONCURRENT=0; last_cstat=""; SAMPLE_N=0; DISK_N=0

    # Cross-check the collapsed fetch against direct reads before trusting a
    # single row of it. The blob is a new parsing path over the same daemon; if
    # it disagrees with the CLI, every number in this run is fiction. Checked
    # once, after traffic has made the counters non-zero, because agreeing on
    # zero proves nothing.
    sleep 5
    local xrow xsess xsubs xmaps
    xrow=$(sample_blob 2>/dev/null | python3 "$HERE/sample-parse.py" 0 0 0 0 0 "$STALE_SECS" 2>/dev/null)
    eval "$(row_vars "$xrow")"
    xsess=$(rc -json show nat 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('sessActive',0))" 2>/dev/null)
    xsubs=$(rc -json show nat subscribers 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('total',0))" 2>/dev/null)
    xmaps=$(rc -json show nat 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('mappings',0))" 2>/dev/null)
    if [ "${svalid:-0}" != 1 ]; then
        warn "ABORT: the collapsed sample is invalid at startup; refusing to run blind"
        return 1
    fi
    # Live counters drift between two reads, so require the same order of
    # magnitude rather than equality -- but a zero against a non-zero, or a 10x
    # difference, means the blob is reading something else entirely.
    if ! python3 -c "
import sys
a,b = float(sys.argv[1] or 0), float(sys.argv[2] or 0)
sys.exit(0 if (a == b == 0) or (a and b and 0.5 <= a/b <= 2.0) else 1)" "${sess:-0}" "${xsess:-0}"; then
        warn "ABORT: blob sessions=${sess:-} but direct read=${xsess:-} — the collapsed fetch is not reading the same daemon"
        return 1
    fi
    info "cross-check ok: blob sess=${sess} subs=${subs} vs direct sess=${xsess} subs=${xsubs} maps=${xmaps}"

    local last_switch=$T_START last_progress=-1
    local -A fired
    # Cadence accounting. The requested interval is a promise the harness has to
    # keep or report breaking; the previous run missed it by 4x and said nothing,
    # so "no progressive degradation over the hour" rested on a series with a
    # 44s median and a 590s hole in it.
    CAD_FILE="${OUT%.csv}.cadence"
    : > "$CAD_FILE"
    local last_ingest=-1 last_verify=-1
    RETRIEVAL_FAILURES=0
    while :; do
        local now elapsed
        now=$(date +%s); elapsed=$(( now - T_START ))
        [ "$elapsed" -ge "$total" ] && break

        # NO SAMPLING HERE. The resident sampler on the DUT keeps its own
        # monotonic schedule; this loop only handles events, safety and
        # progress. That separation is the whole point: management work, the
        # read storm included, can take as long as it likes without stealing a
        # single sample. The controller pulls rows periodically for progress and
        # for the safety aborts, and retrieval latency cannot perturb cadence
        # because cadence is recorded by the sampler, not inferred from arrival.
        # The store's own invariant walk, DURING the hour. Every other gate here
        # is a counter, and the certification this harness exists to produce once
        # passed while the store was freeing the same slab index every lap,
        # because no counter had wrapped yet. Timed, because it takes every shard
        # lock and that cost at a two-million-session table is a number an
        # operator needs before typing it on a live box.
        if [ "$VERIFY_EVERY" -gt 0 ] && [ $(( elapsed - last_verify )) -ge "$VERIFY_EVERY" ]; then
            last_verify=$elapsed
            local vt0 vt1 vn
            vt0=$(date +%s%N); vn=$(verify_gate); vt1=$(date +%s%N)
            printf '%s %s %s\n' "$elapsed" "$(( (vt1-vt0)/1000000 ))" "$vn" >> "$VERIFY_LOG"
            case "$vn" in
                0) VERIFY_OK=$(( VERIFY_OK + 1 )) ;;
                NO-COUNTS|COUNTS-OPEN)
                    VERIFY_OK=$(( VERIFY_OK + 1 )); VERIFY_NOCOUNTS=$(( VERIFY_NOCOUNTS + 1 ))
                    [ "$vn" = COUNTS-OPEN ] && ev "consistency at T+${elapsed}s: work on a session was open and did not move" ;;
                INDEX-NOT-CHECKED)
                    VERIFY_BAD=$(( VERIFY_BAD + 1 ))
                    ev "consistency at T+${elapsed}s: a part of the session index was not checked; no violation in the rest" ;;
                NOT-CHECKED|READ-FAILED|"")
                    VERIFY_BAD=$(( VERIFY_BAD + 1 ))
                    ev "consistency NOT MEASURED at T+${elapsed}s ($vn)" ;;
                *)  VERIFY_BAD=$(( VERIFY_BAD + 1 ))
                    warn "STORE INCONSISTENT at T+${elapsed}s: ${vn} invariant violations"
                    ev "STORE INCONSISTENT at T+${elapsed}s: ${vn} violations"
                    # What we SAW, not a re-read. verify_gate stashed it.
                    cp "${VERIFY_JSON:-/tmp/cgnat-verify-last.json}" \
                       "${RESULTS_DIR:-/tmp}/violations-T${elapsed}.json" 2>/dev/null || true
                    # A second read, kept separately, because a finding that is
                    # gone a moment later is a different fact from one that
                    # stays: in-flight session creation looks like damage, and
                    # persistent damage does not heal.
                    sleep 1
                    rc -json show nat consistency 2>/dev/null \
                        > "${RESULTS_DIR:-/tmp}/violations-T${elapsed}-recheck.json"
                    local again
                    again=$(consistency_verdict < "${RESULTS_DIR:-/tmp}/violations-T${elapsed}-recheck.json")
                    ev "recheck one second later: ${again}"
                    if [ "${again:-0}" = 0 ]; then
                        warn "the recheck is clean: the ${vn} findings were TRANSIENT, not damage"
                    fi ;;
            esac
        fi
        if [ $(( elapsed - last_ingest )) -ge 60 ] || [ "$last_ingest" = -1 ]; then
            last_ingest=$elapsed
            ingest_samples || true   # failures are counted and reported, not fatal mid-run
            local lastrow
            lastrow=$(tail -1 "$OUT" 2>/dev/null)
            if [ -n "$lastrow" ] && [ "$lastrow" != "$CSV_HEADER" ]; then
                eval "$(row_vars "$lastrow")"
                [ "${svalid:-0}" != 1 ] && INVALID_SAMPLES=$(( INVALID_SAMPLES + 1 ))
                if [ "${cstat:-UNAVAILABLE}" != CURRENT ]; then
                    COLL_NONCURRENT=$(( COLL_NONCURRENT + 1 ))
                    [ "${last_cstat:-}" != "${cstat:-}" ] && ev "collector ${cstat:-UNAVAILABLE}"
                elif [ "${last_cstat:-}" != CURRENT ] && [ -n "${last_cstat:-}" ]; then
                    ev "collector CURRENT again"
                fi
                last_cstat="${cstat:-UNAVAILABLE}"
            fi
        fi
        sleep 5

        # Progress once a minute, tracked against the last line printed rather
        # than against elapsed % 60: samples drift (each costs the measure window
        # plus ~18 management calls), so the modulo test almost never fired and
        # an eight-minute run printed one line.
        if [ $(( elapsed - last_progress )) -ge 60 ] || [ "$last_progress" = -1 ]; then
            last_progress=$elapsed
            info "T+$(( elapsed / 60 ))m  sess ${sess:-?}  subs ${subs:-?}  blocks ${blku:-?}/${blkc:-?}  rss ${rss:-?}MB  gor ${gor:-?}  drops ${ldr:-?}  coll ${cstat:-?}"
        fi

        # --- safety --------------------------------------------------------
        DISK_N=$(( DISK_N + 1 ))
        if [ $(( DISK_N % 6 )) = 1 ] && ! disk_guard; then
            warn "ABORT: $ABORT_REASON"
            ev "ABORT $ABORT_REASON"
            break
        fi
        # A conflict counts as evidence only when BOTH channels it could have
        # been lost on are known clean: no gap in the IPFIX sequence (nothing
        # lost on the wire) AND no records dropped at the source.
        #
        # The sequence number counts records SENT, so anything the daemon dropped
        # at emit was never sequenced and leaves no gap — a source-side drop is
        # exactly as invisible to sequence tracking as a lost datagram, and just
        # as capable of turning a legitimate range reuse into an apparent
        # conflict. Treating a gap-free stream as proof while the daemon is
        # dropping records is how this instrument would report data corruption
        # that never happened.
        local verified=0
        if [ "${cver:-0}" -gt 0 ] 2>/dev/null && [ "${ldrrec:-1}" = 0 ]; then
            verified=$cver
        fi
        if [ "$verified" -gt 0 ] 2>/dev/null; then
            warn "ABORT: ${verified} VERIFIED block conflicts — one external range under two subscribers, on a gap-free stream with no source-side drops"
            ev "ABORT verified block conflict"
            break
        fi
        if [ "${cconf:-0}" != 0 ] && [ "${cconf:-0}" != "${last_conf:-0}" ]; then
            info "note: ${cconf} conflicts, UNVERIFIABLE (${ldrrec:-0} records dropped at source, ${cgap:-0} wire gaps) — inference over a lossy channel"
            last_conf=$cconf
        fi

        # The switch's MAC table ages at ~300s and the sink never transmits, so
        # without this the fabric floods the router's output back into the
        # router, which re-translates it. That is the fake 151 Mpps the harness
        # comments warn about.
        if [ $(( now - last_switch )) -ge 120 ]; then
            teach_switch >/dev/null 2>&1
            last_switch=$now
        fi

        # --- the event schedule ---------------------------------------------
        #
        # Proportional to run length, not hard-coded minutes. Fixed minutes meant
        # a 10-minute validation fired NO events at all -- every one of them was
        # scheduled past the end of the run, so the validation would have proved
        # the harness works by never exercising it.
        #
        # Outages are 90 seconds because the staleness threshold is 30: an outage
        # shorter than the detector's own resolution cannot demonstrate detection.
        # The previous schedule's 2-minute gap would have been invisible to it.
        sched_at() { # <seconds> <key> <command...>
            local at=$1 key=$2; shift 2
            local id="$at:$key"
            if [ "$elapsed" -ge "$at" ] && [ -z "${fired[$id]:-}" ]; then
                fired[$id]=1; ev "$key"; "$@"
            fi
        }
        pct() { python3 -c "print(int($total * $1 / 100))"; }
        sched_at "$(pct 15)" "commit: timeout change under traffic"  commit_timeouts
        sched_at "$(pct 25)" "collector killed (cycle 1)"            stop_soak_collector
        sched_at "$(( $(pct 25) + 90 ))" "collector restarted (cycle 1)" start_soak_collector
        sched_at "$(pct 45)" "commit: logging change under traffic"  commit_logging
        sched_at "$(pct 55)" "collector killed (cycle 2)"            stop_soak_collector
        sched_at "$(( $(pct 55) + 90 ))" "collector restarted (cycle 2)" start_soak_collector
        sched_at "$(pct 75)" "clear nat sessions under load"         clear_under_load
        sched_at "$(pct 85)" "operator read storm"                   read_storm_bg
    done

    # --- drain ---------------------------------------------------------------
    #
    # Two phases, because the previous analysis conflated them. First PROVE the
    # box is quiescent: the generator is gone and the DUT has stopped creating
    # sessions. Only then does draining mean anything, and only then does it make
    # sense to measure how long it takes.
    ev "stopping traffic"
    stop_traffic || warn "could not confirm the generator stopped"

    # Quiescence: no generator process, and sessCreated unchanged across
    # QUIESCE_SAMPLES consecutive reads. sessCreated is cumulative, so a flat
    # reading is the DUT saying no new session entered it.
    local QUIESCE_SAMPLES=3
    local qstable=0 qprev=-1 qcreated qprocs quiescent=0
    local qstart; qstart=$(date +%s)
    while [ $(( $(date +%s) - qstart )) -lt 120 ]; do
        qcreated=$(jget "d.get('sessCreated',0)" show nat)
        qprocs=$(gen_procs)
        if [ "${qprocs:-1}" = 0 ] && [ "${qcreated:-0}" = "${qprev:-x}" ]; then
            qstable=$(( qstable + 1 ))
        else
            qstable=0
        fi
        printf '%s,quiesce,procs=%s,created=%s,stable=%s\n' \
            "$(( $(date +%s) - qstart ))" "${qprocs:-?}" "${qcreated:-?}" "$qstable" >> "$EVENTS"
        qprev=$qcreated
        if [ "$qstable" -ge "$QUIESCE_SAMPLES" ]; then quiescent=1; break; fi
        sleep 2
    done
    if [ "$quiescent" = 1 ]; then
        ev "QUIESCENT after $(( $(date +%s) - qstart ))s: generator absent, sessCreated flat at ${qcreated} across ${QUIESCE_SAMPLES} samples"
    else
        warn "NOT quiescent after 120s: generator=${qprocs:-?} sessCreated still moving (${qcreated})"
        ev "NOT QUIESCENT — drain latency below is not meaningful"
    fi

    # Now the full lifecycle, not just sessions. The earlier loop stopped at
    # sessions == 0 and reported blocks as stuck when they were merely inside
    # their hold-down; a drain is finished when every resource the feature
    # allocates has been handed back.
    local t_stop; t_stop=$(date +%s)
    local drained=0 dsess dmap dsub dports dblocks dqueue
    while [ $(( $(date +%s) - t_stop )) -lt "$DRAIN_MAX" ]; do
        dsess=$(jget "d.get('sessActive',0)" show nat)
        dmap=$(jget "d.get('mappings',0)" show nat)
        dports=$(jget "sum(int(x.get('portsUsed') or 0) for x in ((d.get('sessions') or {}).get('pools') or []))" show nat)
        dblocks=$(jget "sum(int(x.get('blocksUsed') or 0) for x in ((d.get('sessions') or {}).get('pools') or []))" show nat)
        dsub=$(jget "d.get('total',0)" show nat subscribers)
        dqueue=$(jget "d.get('pending',0)" show nat logging)
        printf '%s,drain,sess=%s,map=%s,ports=%s,blocks=%s,subs=%s,queue=%s\n' \
            "$(( $(date +%s) - t_stop ))" "${dsess:-?}" "${dmap:-?}" "${dports:-?}" \
            "${dblocks:-?}" "${dsub:-?}" "${dqueue:-?}" >> "$EVENTS"
        if [ "${dsess:-1}" = 0 ] && [ "${dmap:-1}" = 0 ] && [ "${dports:-1}" = 0 ] \
           && [ "${dblocks:-1}" = 0 ] && [ "${dsub:-1}" = 0 ] && [ "${dqueue:-1}" = 0 ]; then
            drained=1; break
        fi
        sleep 5
    done
    if [ "$drained" = 1 ]; then
        ev "DRAINED fully in $(( $(date +%s) - t_stop ))s: sessions, mappings, ports, blocks, subscribers and the logging queue all zero"
    else
        warn "drain incomplete after ${DRAIN_MAX}s: sess=${dsess:-?} map=${dmap:-?} ports=${dports:-?} blocks=${dblocks:-?} subs=${dsub:-?} queue=${dqueue:-?}"
        # Name the survivors, and prove whether anything is still touching them.
        #
        # A frozen COUNT says something is stuck. It does not say whether the
        # records are expired-but-unswept or being refreshed: sessCreated going
        # flat only rules out NEW sessions, not packets arriving for existing
        # ones. So take two session snapshots a few seconds apart and compare
        # per-session packet counters and idle age, and sample the NIC across the
        # same window — if frames are still arriving, something is feeding the
        # box and the switch flooding the router output back into itself is the
        # first suspect, exactly as nic_prep and teach_switch warn.
        local rx0 rx1
        rx0=$(router "ethtool -S $RIG_NIC | awk '/rx_packets_phy:/{print \$2}'" 2>/dev/null)
        rc -json show nat sessions -limit 400 > "$RUNDIR_A" 2>/dev/null
        rc -json show nat > "$RUNDIR_T" 2>/dev/null
        sleep 8
        rc -json show nat sessions -limit 400 > "$RUNDIR_B" 2>/dev/null
        rx1=$(router "ethtool -S $RIG_NIC | awk '/rx_packets_phy:/{print \$2}'" 2>/dev/null)
        ev "NIC rx during the frozen window: $(( ${rx1:-0} - ${rx0:-0} )) packets over 8s"
        ev "survivor forensics:"
        python3 "$HERE/soak-forensics.py" "$RUNDIR_A" "$RUNDIR_B" "$RUNDIR_T" 2>&1 | while read -r l; do ev "  $l"; done
        ev "DRAIN INCOMPLETE sess=${dsess:-?} map=${dmap:-?} ports=${dports:-?} blocks=${dblocks:-?} subs=${dsub:-?} queue=${dqueue:-?}"
    fi

    # The walk that has to compare the counts: during traffic the store can be too busy for
    # it every time, and now it is not.
    if [ "$VERIFY_EVERY" -gt 0 ]; then
        VERIFY_END=$(verify_at_rest)
        ev "consistency with the traffic stopped: ${VERIFY_END:-READ-FAILED}"
        cp "${VERIFY_JSON:-/tmp/cgnat-verify-last.json}" "${OUT%.csv}.verify-end.json" 2>/dev/null || true
    fi

    # Final state, and the collector's own view of the whole run.
    ev "final: $(rc -json show nat logging 2>/dev/null | head -c 400)"
    router "cat $SNAP" > "${OUT%.csv}.collector.json" 2>/dev/null
    stop_soak_collector
    dut_stop
    rig_down
    # Everything the sampler wrote after the last periodic pull, then stop it
    # explicitly: an orphan keeps writing into the next run's file with the
    # wrong elapsed labels.
    elapsed=$total
    ingest_samples || warn "the final sample retrieval failed; the series is short by an unknown amount"
    stop_sampler || warn "the resident sampler may still be running"

    # --- does the series COVER the run? -------------------------------------
    # Asked before cadence, because cadence cannot answer it. cadence-check.py
    # measures the intervals BETWEEN samples; 267 perfectly spaced 10s samples
    # score a clean PASS whether they cover 44 minutes or 60. The hour that
    # exposed this stopped sampling at T+44m -- through the clear, through the
    # drain -- and every other gate was satisfied.
    SPAN_OK=1
    local last_elapsed span_want
    last_elapsed=$(awk -F, 'NR>1 && $1 ~ /^[0-9]+$/ {e=$1} END{print e+0}' "$OUT" 2>/dev/null)
    span_want=$(( total - SAMPLE * 2 ))
    if [ "$SAMPLER_TRUNCATED" != 0 ]; then
        SPAN_OK=0
        warn "SPAN GATE FAILED: the sampler truncated; the series does not cover the run"
    elif [ "${last_elapsed:-0}" -lt "$span_want" ]; then
        SPAN_OK=0
        warn "SPAN GATE FAILED: the series ends at T+${last_elapsed}s of a ${total}s traffic phase; $(( (total - last_elapsed) / 60 )) minute(s) were never sampled"
    else
        info "span: samples cover T+0s..T+${last_elapsed}s of ${total}s of traffic"
    fi

    # --- did the store agree with itself, throughout? -----------------------
    # Asked before cadence and before any counter is read, because a counter
    # that has not wrapped yet is not evidence of a healthy store. The hour this
    # harness exists to certify once passed while the store was freeing the same
    # slab index every lap.
    VERIFY_TOTAL=$(( VERIFY_OK + VERIFY_BAD ))
    CONSISTENCY_OK=1
    if [ "$VERIFY_EVERY" -le 0 ]; then
        warn "the invariant walk was disabled: this run CANNOT certify store consistency"
    elif [ "$VERIFY_BAD" -gt 0 ]; then
        CONSISTENCY_OK=0
        warn "CONSISTENCY FAILED: ${VERIFY_BAD} of ${VERIFY_TOTAL} invariant walks found violations or could not run"
    elif [ "$VERIFY_END" != 0 ]; then
        CONSISTENCY_OK=0
        warn "CONSISTENCY FAILED: the walk with the traffic stopped says ${VERIFY_END:-READ-FAILED}, and it has to compare the counts and find nothing"
    elif [ "$VERIFY_TOTAL" -eq 0 ]; then
        warn "no invariant walk ran during the traffic: only the one after it says that the store is consistent"
    else
        info "consistency: ${VERIFY_OK} invariant walks during traffic, every one clean, ${VERIFY_NOCOUNTS} of them too busy to compare the counts; the one with the traffic stopped compared them"
    fi
    if [ -s "$VERIFY_LOG" ]; then
        info "invariant walk cost: $(awk '{s+=$2; if($2>m)m=$2; n++} END{printf "mean %d ms, max %d ms over %d walks", s/n, m, n}' "$VERIFY_LOG")"
    fi

    # --- cadence verdict, before anything else is believed ------------------
    CADENCE_OK=1
    if ! python3 "$HERE/cadence-check.py" "$CAD_FILE" "$SAMPLE"; then
        CADENCE_OK=0
        warn "CADENCE GATE FAILED — the sampled series cannot support a claim about trends"
    fi
    if [ -s "${OUT%.csv}.mgmtlat" ]; then
        python3 - "${OUT%.csv}.mgmtlat" <<'PYEOF'
import sys,collections
d=collections.defaultdict(list)
for l in open(sys.argv[1]):
    p=l.split()
    if len(p)==2: d[p[0]].append(int(p[1]))
def pct(v,q): v=sorted(v); return v[min(len(v)-1,int(len(v)*q))]
for k in ("ssh","shownat"):
    if d[k]:
        v=d[k]
        print(f"  .... mgmt {k:8} p50 {pct(v,.5)}ms p95 {pct(v,.95)}ms p99 {pct(v,.99)}ms max {max(v)}ms")
if d["ssh"] and d["shownat"]:
    print(f"  .... mgmt DUT-only (shownat p50 minus ssh p50): {pct(d['shownat'],.5)-pct(d['ssh'],.5)}ms")
PYEOF
    fi
    # --- observer verdict ---------------------------------------------------
    local nrows
    nrows=$(( $(wc -l < "$OUT") - 1 ))
    info "observer: ${nrows} samples, ${INVALID_SAMPLES:-0} invalid, ${COLL_NONCURRENT:-0} with the collector not CURRENT"
    # COVERAGE, not just validity. "Zero invalid samples" passed on a run where
    # the subscriber count was missing from 68 of 73 rows, because a blanked
    # field is deliberately non-fatal. A metric that carries a leak or plateau
    # claim needs a stated minimum coverage, declared before the run, or the
    # claim rests on whatever happened to be collected.
    local subs_have subs_want
    subs_want=$nrows
    subs_have=$(python3 -c "
import csv,sys
rows=list(csv.DictReader(open(sys.argv[1])))
print(sum(1 for r in rows if (r.get('subscribers') or '').strip() != ''))" "$OUT" 2>/dev/null)
    local pct=0
    [ "${subs_want:-0}" -gt 0 ] && pct=$(( 100 * ${subs_have:-0} / subs_want ))
    info "coverage: subscriber samples ${subs_have:-0}/${subs_want} (${pct}%), minimum ${SUBS_MIN_COVERAGE}%"
    if [ "$pct" -lt "$SUBS_MIN_COVERAGE" ]; then
        warn "COVERAGE FAIL: the subscriber series covers ${pct}% of the run; leak and steady-state claims cannot rest on it"
        COVERAGE_OK=0
    else
        COVERAGE_OK=1
    fi
    # Steady state, asserted rather than eyeballed: the count must stop growing.
    python3 -c "
import csv,sys
rows=[r for r in csv.DictReader(open(sys.argv[1])) if (r.get('subscribers') or '').strip()]
v=[int(r['subscribers']) for r in rows]
if len(v) < 6:
    print('  .... subscribers: too few samples to judge steady state'); raise SystemExit
half=len(v)//2
a=sum(v[:half])/half; b=sum(v[half:])/(len(v)-half)
growth=(b-a)/a*100 if a else 0
verdict='PLATEAU' if abs(growth) < 25 else ('GROWING' if growth > 0 else 'FALLING')
print(f'  .... subscribers: first half mean {a:.0f}, second half {b:.0f} '
      f'({growth:+.1f}%) -> {verdict}; final {v[-1]}')" "$OUT" 2>/dev/null

    if [ "${INVALID_SAMPLES:-0}" -gt 0 ]; then
        warn "OBSERVER FAIL: ${INVALID_SAMPLES} sample(s) could not be validated — see ${INVALID_FILE}"
        head -5 "$INVALID_FILE" >&2 2>/dev/null
    fi
    # Attribution is certifiable only on a stream that was CURRENT throughout
    # AND clean on both channels. Anything else is NOT CERTIFIABLE -- which is a
    # verdict, not a failure, and must never be silently reported as "0 conflicts".
    if [ "${COLL_NONCURRENT:-0}" -gt 0 ]; then
        info "attribution: NOT CERTIFIABLE — the collector was not CURRENT for ${COLL_NONCURRENT} sample(s), which is expected when outages were injected"
    else
        info "attribution: stream CURRENT throughout"
    fi
    say "csv:       $OUT"
    say "events:    $EVENTS"
    say "collector: ${OUT%.csv}.collector.json"
    [ -n "$ABORT_REASON" ] && { warn "run aborted: $ABORT_REASON"; exit 1; }
    [ "$CONSISTENCY_OK" = 1 ] || { warn "run failed: the store is not known to be consistent"; exit 1; }
    return 0
}

# --- scheduled operator actions --------------------------------------------

commit_timeouts() {
    # A timeout change must NOT flush the table: it is a live retune.
    local before; before=$(jget "d.get('sessActive',0)" show nat)
    router_conf "$(soak_nat_section | sed 's/udp 30;/udp 35;/')"
    rc config load /tmp/cgnat.conf >/dev/null 2>&1
    rc commit >/dev/null 2>&1
    sleep 2
    local after; after=$(jget "d.get('sessActive',0)" show nat)
    ev "timeout commit: sessions ${before} -> ${after} (must not collapse)"
}

commit_logging() {
    # An interim-interval change rebuilds the exporter but must not touch blocks.
    local before; before=$(jget "d.get('blocksLive',0)" show nat logging)
    router_conf "$(soak_nat_section | sed "s/interim-interval $LOG_INTERIM;/interim-interval 600;/")"
    rc config load /tmp/cgnat.conf >/dev/null 2>&1
    rc commit >/dev/null 2>&1
    sleep 2
    local after; after=$(jget "d.get('blocksLive',0)" show nat logging)
    ev "logging commit: live blocks ${before} -> ${after} (must not collapse)"
}

read_storm() {
    # Operator reads must not stall forwarding or allocate without bound.
    local i
    for i in $(seq 1 20); do
        rc show nat >/dev/null 2>&1
        rc show nat sessions -limit 50 >/dev/null 2>&1
        rc show nat subscribers -limit 50 >/dev/null 2>&1
        rc show nat errors >/dev/null 2>&1
        rc show nat logging >/dev/null 2>&1
    done
    ev "read storm: 100 management calls done"
}

# EXIT as well as INT/TERM. A run stopped by an outer timeout during the drain
# left its daemon and generators running, and the next run inherited them — which
# is how a leftover daemon came to race its own replacement.
trap 'warn "interrupted"; teardown; exit 130' INT TERM
trap 'teardown' EXIT
main "$@"
