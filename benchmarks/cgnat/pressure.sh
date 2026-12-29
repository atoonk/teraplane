#!/usr/bin/env bash
# Pressure and recovery: drive each resource to its wall and require the box to
# name the RIGHT one.
#
# The soak proves the system survives load. This proves it tells the truth when
# it cannot serve. Those are different properties: a CGN that refuses a
# subscriber and reports the wrong reason sends an operator to widen a pool that
# was never the constraint, while the real wall stays where it is.
#
# The case that motivates the whole script is grid exhaustion. Under port-block
# allocation an address can have 99% of its ports free and still refuse every new
# subscriber, because the 64-port grid has no room for another block. Port
# utilization alone reports that as "0.4% used" -- which is why NATPoolInfo.Util
# is deliberately the LARGER of port and grid occupancy. This asserts that
# distinction on real traffic rather than trusting the comment.
#
# WHY EVERY CASE PROVES TRAFFIC FIRST
#
# The previous run of this script reported "2 passed, 11 failed" with every
# measurement 0/0, and none of it was about the dataplane: start_traffic and
# stop_traffic lived in soak.sh, this script sources only lib.sh, and so every
# traffic call went to an undefined function. Under `set -uo pipefail` and no
# -e, the script carried on and spent fifteen minutes measuring an idle box --
# an idle box refuses nothing, so every exhaustion assertion failed and read
# like eleven dataplane defects.
#
# The structural fixes: the traffic helpers now have exactly one home (lib.sh);
# a preflight proves every helper this script calls actually resolves before any
# case runs; command_not_found_handle turns any other missing command into an
# immediate HARNESS FAIL; and no case can PASS unless it independently proved
# that packets arrived and sessions were created. A case that cannot show
# traffic is a broken harness, not a passing -- or failing -- dataplane.
#
#   ./pressure.sh              # all five cases
#   CASES="2 3" ./pressure.sh  # a subset, by number
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
source "$HERE/lib.sh"

# set -e is deliberately NOT used. It would have caught the undefined function
# above by aborting at the first call, but it is the wrong instrument for
# correctness here: a fifteen-minute rig run has many commands that may return
# non-zero without meaning anything (a grep that finds nothing, a counter read
# during a daemon restart), and an -e abort mid-case is indistinguishable from a
# clean finish unless every one of them is guarded anyway. So the guards are
# explicit, and this catches the specific class that actually bit us -- any
# command or function that does not exist -- without the false positives.
command_not_found_handle() {
    printf '\n\033[1;31mHARNESS FAIL\033[0m: no such command or function: %s\n' "$1" >&2
    printf 'This is a harness defect. No dataplane conclusion may be drawn from this run.\n' >&2
    exit 97
}

RESULTS="$HERE/results"; mkdir -p "$RESULTS"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
COMMIT=$(git -C "$HERE/../.." rev-parse --short HEAD 2>/dev/null || echo unknown)
OUT="$RESULTS/pressure-$STAMP-$COMMIT.log"
SNAP=/tmp/cgnat-soak.json
CASES=${CASES:-"1 2 3 4 5"}
LIVE_WIN=${LIVE_WIN:-4}          # seconds over which traffic must visibly move
RELEASE_WAIT=${RELEASE_WAIT:-75} # udp idle 30 + block hold-down, with margin

PASS=0; FAIL=0; HARNESS=0
CASE=""; CASE_OK=0; CASE_BAD=0; TRAFFIC_PROVEN=0; CASE_ABORT=0; CASE_C0=0

ok()  { CASE_OK=$((CASE_OK+1));  printf '  \033[32mok\033[0m   %s\n' "$1" | tee -a "$OUT"; }
bad() { CASE_BAD=$((CASE_BAD+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1" | tee -a "$OUT"; }
note(){ printf '  .... %s\n' "$1" | tee -a "$OUT"; }
sect(){ printf '\n\033[1;36m== %s ==\033[0m\n' "$1" | tee -a "$OUT"; }

# harness_fail aborts the CASE, not the run: the remaining cases may still be
# meaningful, but nothing this one measured can be read as a dataplane result.
harness_fail() {
    CASE_ABORT=1
    printf '  \033[1;31mHARNESS FAIL\033[0m %s\n' "$1" | tee -a "$OUT"
}

# =========================================================================
# harness preflight -- run BEFORE touching the rig
# =========================================================================
# Every function this script calls, named explicitly. The list is the contract:
# if lib.sh stops providing one of these, the run stops here with the name of
# what is missing, rather than fifteen minutes later with a page of zeros.
REQUIRED_FNS=(
    say info warn                         # output
    rsh rcp router gen sink ssh_mux_close # transport
    push_script start_remote              # verified remote deployment
    rig_up nic_prep mac_of                # rig bring-up
    router_conf router_start rc           # DUT config and control
    verify_gate verify_at_rest verify_or_fail  # the store's own invariant walk
    start_traffic stop_traffic gen_procs  # the load itself
)
preflight() {
    sect "harness preflight"
    local fn missing=()
    for fn in "${REQUIRED_FNS[@]}"; do
        declare -F "$fn" >/dev/null 2>&1 || missing+=("$fn")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        printf '\033[1;31mHARNESS FAIL\033[0m: %d helper(s) undefined: %s\n' \
            "${#missing[@]}" "${missing[*]}" | tee -a "$OUT"
        printf 'These are called by this script and do not exist in this shell.\n' | tee -a "$OUT"
        return 1
    fi
    note "${#REQUIRED_FNS[@]} required helpers all defined"

    local p
    for p in sample-parse.py soak-collector.py; do
        if [ ! -r "$HERE/$p" ]; then
            printf '\033[1;31mHARNESS FAIL\033[0m: %s is missing\n' "$p" | tee -a "$OUT"
            return 1
        fi
    done
    if ! command -v python3 >/dev/null 2>&1; then
        printf '\033[1;31mHARNESS FAIL\033[0m: no python3\n' | tee -a "$OUT"; return 1
    fi

    # The CSV header is lifted out of soak.sh so the two agree by construction.
    # If that extraction breaks, f() returns empty for every field and every
    # numeric test reads as zero -- the silent-zero class again. Prove the
    # extractor works on a synthetic row before trusting it on a real one.
    if [ -z "${CSV_HEADER:-}" ]; then
        printf '\033[1;31mHARNESS FAIL\033[0m: could not read CSV_HEADER from soak.sh\n' | tee -a "$OUT"
        return 1
    fi
    local ncol probe got
    # awk NF, not `tr , \n | wc -l`: that counts SEPARATORS unless the input
    # ends in a newline, so it reported 47 for a 48-column header, built a
    # 47-column probe, and the extractor correctly refused to read it. The
    # preflight caught its own bug, which is the right outcome -- but the
    # counting has to be right or it cries wolf on a working extractor.
    ncol=$(printf '%s\n' "$CSV_HEADER" | awk -F, '{print NF}')
    probe=$(python3 -c "print(','.join(str(i) for i in range($ncol)))")
    got=$(f sample_valid "$probe")
    if [ "$got" != "$((ncol-1))" ]; then
        printf '\033[1;31mHARNESS FAIL\033[0m: field extractor broken (sample_valid -> %q, want %d)\n' \
            "$got" "$((ncol-1))" | tee -a "$OUT"
        return 1
    fi
    note "field extractor verified against a synthetic ${ncol}-column row"
    return 0
}

CSV_HEADER=$(grep -m1 '^CSV_HEADER=' "$HERE/soak.sh" | sed 's/^CSV_HEADER="//; s/"$//')
# f <name> <row> -- one field out of a parsed sample row, by column NAME.
f() { python3 -c "
import sys
h=sys.argv[1].split(','); r=sys.argv[2].split(',')
print(r[h.index(sys.argv[3])] if sys.argv[3] in h and len(r)==len(h) else '')" \
     "$CSV_HEADER" "$2" "$1"; }

# num <value> <default> -- a value that must be an integer, or the default.
# Every numeric test goes through this, so a blank field from a failed read can
# never be silently compared as zero without the caller having said so.
num() { case "${1:-}" in ''|*[!0-9-]*) printf '%s' "$2";; *) printf '%s' "$1";; esac; }

# =========================================================================
# DUT instruments -- deployed as scripts, never as inline ssh quoting
# =========================================================================
# Both of these used to be here-strings passed through ssh. That is how
# measure_router's escaping broke once it left its wrapper, and how a
# root-owned config was silently never written. push_script scp's the file and
# verifies its checksum, so a deployment that did not happen fails here.
deploy_instruments() {
    push_script "$RIG_ROUTER" /tmp/pcount.sh <<'EOS' || return 1
# rx tx sessCreated sessActive -- one line, one round trip.
ethtool -S "$1" 2>/dev/null | awk '
    /rx_packets_phy:/{r=$2} /tx_packets_phy:/{t=$2}
    END{printf "%s %s ", r+0, t+0}'
sudo /tmp/teractl -socket /tmp/cgnat.sock -json show nat 2>/dev/null | python3 -c '
import json,sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("x x"); raise SystemExit(0)
print(d.get("sessCreated", 0), d.get("sessActive", 0))'
EOS
    push_script "$RIG_ROUTER" /tmp/pblob.sh <<'EOS' || return 1
# The same @@-section blob the resident sampler emits, so sample-parse.py --
# with its anchor validation and silent-zero defences -- is the ONE parser that
# reads DUT state in this project. `show nat subscribers` is deliberately
# absent: the count rides in `show nat` in O(1) now.
T="sudo /tmp/teractl -socket /tmp/cgnat.sock -json"
echo '@@NAT';  $T show nat 2>/dev/null
echo ''
echo '@@LOG';  $T show nat logging 2>/dev/null
echo ''
echo '@@COLL'; cat "$1" 2>/dev/null
echo ''
echo '@@HEAP'
echo '@@GOR'
echo '@@RSS';  echo 0
echo '@@DISK'; df -B1 --output=avail / | tail -1
echo '@@NOW';  date +%s
EOS
    return 0
}

dut_counters() { router "bash /tmp/pcount.sh $RIG_NIC" 2>/dev/null | tr -d '\r' | tr '\n' ' '; }
sample() { router "bash /tmp/pblob.sh $SNAP" 2>/dev/null | python3 "$HERE/sample-parse.py" 0 "" "" "" "" 30 2>/dev/null; }

# =========================================================================
# the traffic gate
# =========================================================================
# offer sets the wire shape and starts the load. The shape variables belong to
# lib.sh (they are start_traffic's arguments); assigning them here is how a case
# asks for a different one.
offer() { # <flows> <sport-scatter> <dst-scatter> <churn> <sub-churn> <pps> <duration>
    SOAK_FLOWS=$1; SOAK_SCATTER=$2; DST_SCATTER=$3; CHURN=$4; SUB_CHURN=$5
    if ! start_traffic "$RMAC" "-pps $6" "$7"; then
        harness_fail "the generator or sink failed to launch"
        return 1
    fi
    sleep 3
    return 0
}

# traffic_live is the gate the whole script now hangs on. FOUR independent
# witnesses, because each alone has a way of lying:
#
#   generator process    -- it launched, but says nothing about the wire
#   DUT rx increasing    -- packets arrive, but may all be dropped
#   DUT tx increasing    -- they are being forwarded
#   sessActive > 0       -- the NAT is holding state
#   sessCreated > start  -- and THIS CASE is what allocated it
#
# The last is cumulative, against the value when the case's daemon came up. A
# case at its wall has correctly stopped creating, so demanding creation be in
# progress makes every exhaustion case unprovable -- and demanding it before the
# wall means predicting how fast the generator gets there, which is the model
# that was wrong twice. Each case restarts the daemon, so the baseline is 0.
#
# A case that cannot show all of these is aborted as a HARNESS FAIL. It is not
# recorded as a dataplane failure, because an idle box refusing nothing is not
# evidence about a box under pressure.
traffic_live() {
    local procs a b rx0 tx0 c0 s0 rx1 tx1 c1 s1 v
    procs=$(gen_procs)
    if [ "$(num "$procs" 0)" -lt 1 ]; then
        harness_fail "no generator process on the load host (pgrep -x teractl = '${procs}')"
        return 1
    fi
    a=$(dut_counters); sleep "$LIVE_WIN"; b=$(dut_counters)
    read -r rx0 tx0 c0 s0 <<<"$a"
    read -r rx1 tx1 c1 s1 <<<"$b"
    for v in "$rx0" "$tx0" "$c0" "$s0" "$rx1" "$tx1" "$c1" "$s1"; do
        if [ "$(num "$v" x)" = x ]; then
            harness_fail "DUT counters unreadable ('$a' / '$b') -- the daemon or the NIC is not answering"
            return 1
        fi
    done
    local drx=$((rx1-rx0)) dtx=$((tx1-tx0)) since=$((c1-CASE_C0))
    note "traffic over ${LIVE_WIN}s: rx +${drx}, tx +${dtx}, active ${s1}; sessions created this case ${since}"
    if [ "$drx" -le 0 ]; then harness_fail "the DUT received no packets"; return 1; fi
    if [ "$dtx" -le 0 ]; then harness_fail "the DUT forwarded no packets"; return 1; fi
    if [ "$s1"  -le 0 ]; then harness_fail "no sessions are active"; return 1; fi
    if [ "$since" -le 0 ]; then
        harness_fail "this case created no sessions at all (sessCreated ${c1}, baseline ${CASE_C0})"
        return 1
    fi
    TRAFFIC_PROVEN=1
    return 0
}

# forwarding_live is the weaker check for use DURING exhaustion, where session
# creation has legitimately stopped: the box must still be forwarding what it
# already admitted. This is the "existing sessions keep working" property.
forwarding_live() { # <label>
    local a b rx0 tx0 c0 s0 rx1 tx1 c1 s1
    a=$(dut_counters); sleep "$LIVE_WIN"; b=$(dut_counters)
    read -r rx0 tx0 c0 s0 <<<"$a"
    read -r rx1 tx1 c1 s1 <<<"$b"
    if [ "$(num "$tx0" x)" = x ] || [ "$(num "$tx1" x)" = x ]; then
        bad "$1: DUT counters unreadable"; return 1
    fi
    if [ $((tx1-tx0)) -gt 0 ] && [ "$s1" -gt 0 ]; then
        ok "$1: still forwarding under refusal (+$((tx1-tx0)) tx, ${s1} sessions live)"
    else
        bad "$1: forwarding stopped under refusal (+$((tx1-tx0)) tx, ${s1} sessions live)"
    fi
}

# =========================================================================
# configuration, and proving it landed
# =========================================================================
# There is no max-blocks-per-subscriber keyword -- the parser accepts only
# max-sessions-per-subscriber, max-ports-per-subscriber, ports-per-subscriber,
# port-block-size and block-idle-timeout (internal/config/parse.go:1430). Blocks
# per subscriber is DERIVED: max-ports / port-block-size. Using an invented
# keyword would have made `config load` fail and, before reconfigure checked its
# output, the run would have pressure-tested the previous config while reporting
# success.
nat_section() { # <prefix> <blocksize|""> <max-sess|""> <max-ports|"">
    local blk="" ms="" mp="" ev=""
    [ -n "$2" ] && blk="        port-block-size $2;
        block-idle-timeout 10;"
    [ -n "$3" ] && ms="        max-sessions-per-subscriber $3;"
    [ -n "$4" ] && mp="        max-ports-per-subscriber $4;"
    # With port-block allocation off there is no block to report, and
    # `port-blocks` -- the DEFAULT event class -- is refused at validation
    # rather than accepted into a silently empty attribution stream
    # (config/validate.go:1470). `sessions` is not implemented by any encoder
    # (config/natlog.go:110), so the classes to ask for are the two this case
    # is actually about: the refusals themselves.
    [ -z "$2" ] && ev="            events exhaustion, quota;"
    # The GLOBAL session table, which nothing here is testing and everything
    # here can be stopped by. Omitting it takes the 1,048,576 default, and case
    # 5 duly parked at sessActive == 1048576 exactly while 29.1M refusals piled
    # up under session-table-full -- a wall the case was not about, reported
    # under a reason the case was not watching. Sized like the soak's so the
    # only resources that can bind are the ones each case deliberately narrows.
    printf 'nat {
    max-sessions 12000000;
    pool public { prefix %s; }
    cgnat subs {
        from 100.64.0.0/10;
        pool public;
%s
%s
%s
    }
    timeouts { tcp-established 7440; tcp-transitory 30; tcp-closed 10; udp 30; icmp 30; }
    logging {
        queue-depth 262144;
        interim-interval 900;
        collector 127.0.0.1 {
            format syslog;
            port 5514;
%s
        }
        collector 127.0.0.1 {
            format ipfix;
            port 4739;
%s
        }
    }
}\n' "$1" "$blk" "$ms" "$mp" "$ev" "$ev"
}

# reconfigure writes the config, restarts the daemon onto it, and PROVES the
# running configuration is the one intended.
#
# teraplane boots from -config /tmp/cgnat.conf (router_start), so writing the file
# and restarting IS the reconfiguration; the load/commit pair this used to do
# beforehand was applying a config the restart then re-read from disk anyway.
# Dropping it also removes a real trap: commit prints the capacity advisory for
# any oversubscribed port-block pool, and that text contains the word "refuses"
# (config/validate.go:1618). The old keyword grep for /error|failed|refus/ would
# have declared a HARNESS FAIL on every one of the four port-block cases here --
# a legitimate, expected warning read as a failure. Exit status and readback are
# the honest signals; keyword-sniffing an operator-facing message is not.
#
# Proof the config landed comes in two independent forms:
#
#   1. `show config` returns the daemon's ACTIVE text, so the directives are
#      read back out of the running box rather than out of the file we wrote.
#   2. the caller additionally asserts DERIVED runtime state -- grid capacity,
#      port capacity, block size -- because a config the parser accepted and
#      the dataplane ignored would satisfy (1) on its own.
#
# Each case starts a fresh daemon. Refusal counters therefore begin at zero,
# which turns every later assertion from "is it above zero" into an exact delta
# against a known start, and stops one case's leftover blocks from becoming the
# next case's mysterious baseline.
reconfigure() { # <nat-section> <directive-that-must-appear>...
    local sec=$1; shift
    if ! router_conf "$sec"; then harness_fail "could not write the config to the DUT"; return 1; fi
    local up; up=$(router_start)
    if [[ "$up" != *up* ]]; then
        harness_fail "the daemon did not come up on this config: $(printf '%s' "$up" | tail -3 | tr '\n' ' ')"
        return 1
    fi
    sleep 2

    local active d
    active=$(rc show config 2>/dev/null)
    if [ -z "$active" ]; then harness_fail "the daemon returned no active configuration"; return 1; fi
    for d in "$@"; do
        if ! printf '%s' "$active" | grep -qF "$d"; then
            harness_fail "the running config does not contain '$d' -- the config did not land"
            return 1
        fi
    done
    ok "the running config carries every directive under test ($#)"
    # This case's session-creation baseline, read from the daemon it will run
    # against rather than assumed to be zero -- a restart that silently did not
    # happen would otherwise pass as one, and every later "created" number would
    # be inherited from the previous case.
    local c0; c0=$(dut_counters)
    CASE_C0=$(num "$(printf '%s' "$c0" | awk '{print $3}')" 0)
    if [ "$CASE_C0" -ne 0 ]; then
        bad "the daemon did not restart clean: sessCreated is already ${CASE_C0}"
    fi
    return 0
}

# ports_cap_is asserts the DERIVED port capacity, which is what tells us the
# dataplane actually built the pool the text asked for. A /32 is 64,512 usable
# ports; a /24 is 254 x 64,512.
ports_cap_is() { # <row> <expected> <label>
    local got; got=$(num "$(f ports_cap "$1")" -1)
    if [ "$got" = "$2" ]; then
        ok "$3: the pool built the intended capacity ($2 ports)"
    else
        bad "$3: pool capacity is ${got}, intended ${2} -- the dataplane did not build this config"
        return 1
    fi
}

# =========================================================================
# case scaffolding
# =========================================================================
case_begin() {
    CASE=$1; CASE_OK=0; CASE_BAD=0; TRAFFIC_PROVEN=0; CASE_ABORT=0; CASE_C0=0
    sect "$CASE"
}
case_end() {
    if [ "$CASE_ABORT" = 1 ]; then
        HARNESS=$((HARNESS+1))
        printf '  \033[1;31m>> %s: HARNESS FAIL -- no dataplane conclusion\033[0m\n' "$CASE" | tee -a "$OUT"
        FAIL=$((FAIL+CASE_BAD))
        return
    fi
    # The top-level invariant. A case cannot pass on assertions alone; it has to
    # have moved packets and created sessions, or its passes are void.
    if [ "$TRAFFIC_PROVEN" != 1 ]; then
        HARNESS=$((HARNESS+1))
        printf '  \033[1;31m>> %s: HARNESS FAIL -- traffic was never proven; its %d passing checks are void\033[0m\n' \
            "$CASE" "$CASE_OK" | tee -a "$OUT"
        FAIL=$((FAIL+CASE_BAD))
        return
    fi
    # Every case ends with the store checking itself. Exhaustion, refusal and
    # recovery are exactly the paths that allocate and free under stress, and a
    # case that reached its wall and recovered can still have corrupted the
    # table on the way. Counters would not say so; this does.
    if ! verify_or_fail "$CASE"; then CASE_BAD=$((CASE_BAD+1)); fi
    PASS=$((PASS+CASE_OK)); FAIL=$((FAIL+CASE_BAD))
}

# run_case guarantees the two things a case must not be able to skip: its
# verdicts are counted however it returned, and it leaves no generator running
# for the next case to inherit.
run_case() {
    "case_$1"
    stop_traffic >/dev/null 2>&1
    no_key_taken "case $1"
    case_end
}

# refusals <row> -> "pool grid subsess subport total"
refusals() {
    printf '%s %s %s %s %s' \
        "$(num "$(f ref_pool_exhausted "$1")" 0)" \
        "$(num "$(f ref_grid_full "$1")" 0)" \
        "$(num "$(f ref_sub_sess "$1")" 0)" \
        "$(num "$(f ref_sub_port "$1")" 0)" \
        "$(num "$(f refusals_total "$1")" 0)"
}

# require_valid <row> <label> -- the observer has to be trustworthy for any of
# the numbers taken from it to mean anything.
require_valid() {
    if [ "$(f sample_valid "$1")" = 1 ]; then ok "$2: observer sample valid"; return 0; fi
    bad "$2: the observer produced an INVALID sample; its counters cannot be read"
    return 1
}

# exactly_one_reason asserts that the intended counter moved and the others did
# not substitute for it. "Substitute" is the real risk: charging a grid refusal
# to the port counter is what sends an operator to widen a pool that was never
# the constraint, and both counters read plausibly.
exactly_one_reason() { # <label> <want:pool|grid|subsess|subport> <before-row> <after-row>
    local label=$1 want=$2
    local b0 b1 b2 b3 a0 a1 a2 a3
    read -r b0 b1 b2 b3 _ <<<"$(refusals "$3")"
    read -r a0 a1 a2 a3 _ <<<"$(refusals "$4")"
    local d_pool=$((a0-b0)) d_grid=$((a1-b1)) d_sess=$((a2-b2)) d_port=$((a3-b3))
    note "$label refusal deltas: pool-exhausted +${d_pool}, block-grid-full +${d_grid}, subscriber-session-limit +${d_sess}, subscriber-port-limit +${d_port}"
    # A reason counts refused creations, not lost packets: a packet whose own session was
    # refused can go with one that another worker has made of the same conversation.
    #
    # THE OTHER REASONS. session-table-full, portless-collision, session-key-taken,
    # deterministic-ground and transient are the ones with no column of their own, and the
    # first version of this check tracked only four. That is a substitution
    # blind spot exactly where it matters: case 5 ran into session-table-full
    # 29.1 million times, and a check watching four counters would have said
    # "no other refusal reason moved at all" while it happened. The residual,
    # total minus the four named, catches whatever is not named.
    local b_tot a_tot
    b_tot=$(num "$(f refusals_total "$3")" 0); a_tot=$(num "$(f refusals_total "$4")" 0)
    local d_other=$(( (a_tot-b_tot) - (d_pool+d_grid+d_sess+d_port) ))
    [ "$d_other" -lt 0 ] && d_other=0
    note "$label: other reasons (session-table-full, portless-collision, session-key-taken, deterministic-ground, transient) +${d_other}"

    local want_d others o1 o2 o3 wname
    case "$want" in
        pool)    want_d=$d_pool; others="grid=$d_grid subsess=$d_sess subport=$d_port other=$d_other"; o1=$d_grid; o2=$d_sess; o3=$d_port; wname="pool-exhausted";;
        grid)    want_d=$d_grid; others="pool=$d_pool subsess=$d_sess subport=$d_port other=$d_other"; o1=$d_pool; o2=$d_sess; o3=$d_port; wname="block-grid-full";;
        subsess) want_d=$d_sess; others="pool=$d_pool grid=$d_grid subport=$d_port other=$d_other";   o1=$d_pool; o2=$d_grid; o3=$d_port; wname="subscriber-session-limit";;
        subport) want_d=$d_port; others="pool=$d_pool grid=$d_grid subsess=$d_sess other=$d_other";   o1=$d_pool; o2=$d_grid; o3=$d_sess; wname="subscriber-port-limit";;
        *)       bad "$label: internal error, no such reason '$want'"; return 1;;
    esac
    # The residual competes with the named others for "did something else carry
    # the bulk of these refusals".
    local o4=$d_other
    if [ "$want_d" -gt 0 ]; then
        ok "$label: ${wname} incremented (+${want_d})"
    else
        bad "$label: ${wname} never incremented -- the intended wall was not reported"
        return 1
    fi
    # The others may be non-zero only if they are a small minority: a real box
    # under one wall can tick another once or twice in a race. Substitution
    # means the wrong counter carrying the bulk of the refusals.
    local biggest=$o1
    [ "$o2" -gt "$biggest" ] && biggest=$o2
    [ "$o3" -gt "$biggest" ] && biggest=$o3
    [ "$o4" -gt "$biggest" ] && biggest=$o4
    if [ "$biggest" -eq 0 ]; then
        ok "$label: no other refusal reason moved at all ($others)"
    elif [ $((biggest * 20)) -lt "$want_d" ]; then
        ok "$label: other reasons are noise, under 5% of ${wname} ($others)"
    else
        bad "$label: another refusal reason substituted -- ${wname}=+${want_d} but $others"
        return 1
    fi
    return 0
}

# recover proves the wall comes down: the resource is released when the load
# stops, and a fresh, modest load allocates successfully again without tripping
# the same refusal. Release alone is not recovery -- a store that freed its
# ports but refuses the next request has not recovered.
recover() { # <label> <resource-field> <peak> <want-reason> [probe-flows]
    local label=$1 field=$2 peak=$3 want=$4 pflows=${5:-64}
    if ! stop_traffic >/dev/null 2>&1; then
        bad "$label: could not confirm the generator stopped"
    fi
    note "$label: waiting ${RELEASE_WAIT}s for timeouts and the block hold-down"
    sleep "$RELEASE_WAIT"
    local rel now
    rel=$(sample)
    now=$(num "$(f "$field" "$rel")" -1)
    if [ "$now" -lt 0 ]; then
        bad "$label: could not read ${field} after the load stopped"
    elif [ "$now" -lt $((peak / 4)) ]; then
        ok "$label: ${field} released, ${peak} -> ${now}"
    else
        bad "$label: ${field} did not come back: ${peak} -> ${now}"
    fi

    # Now prove allocation actually works again.
    local before after
    before=$(sample)
    # Instrumented at both ends. Case 2's probe came back "+1,241,732 still
    # refusing" for 64 subscribers needing 512 of 1,008 grid slots, while the
    # identical code returned +0 for cases 3 and 4 -- so the cause is specific
    # to the grid configuration, and guessing at it has already cost two runs.
    note "$label: before the probe -- blocks $(f blocks_used "$before")/$(f blocks_cap "$before"), ports $(f ports_used "$before")/$(f ports_cap "$before"), sessions $(f sess_active "$before")"
    # THE COMPARISON THAT WAS MISSING. `-flows N` is not N subscribers: the
    # generator splits its flow space across GEN_QUEUES workers, each with its
    # own FlowBase (trafficgen/multi.go:54), so the wire carries N x QUEUES
    # distinct source addresses. The probe was 64 flows -- 1,024 subscribers --
    # and under case 2's config each wants a whole 512-port block: 8,192 grid
    # slots against the 1,008 that had just been released. It re-exhausted the
    # grid it was sent to prove empty, and its own refusals were read as a
    # failure to recover.
    #
    # So each case says how big a probe its narrowed config can seat, and the
    # demand is printed against the capacity before the probe runs.
    note "$label: probe introduces $((pflows * GEN_QUEUES)) subscribers (${pflows} flows x ${GEN_QUEUES} generator queues)"
    if ! offer "$pflows" 2 0 0 0 500000 25; then return 1; fi
    sleep 8
    after=$(sample)
    note "$label: after the probe  -- blocks $(f blocks_used "$after")/$(f blocks_cap "$after"), ports $(f ports_used "$after")/$(f ports_cap "$after"), sessions $(f sess_active "$after")"
    local c0 c1
    c0=$(num "$(f sess_created "$before")" 0); c1=$(num "$(f sess_created "$after")" 0)
    if [ "$c1" -gt "$c0" ]; then
        ok "$label: allocation recovered ($((c1-c0)) new sessions after the pressure was removed)"
    else
        bad "$label: nothing could be allocated after recovery (sessCreated flat at ${c1})"
    fi
    local b0 b1 b2 b3 a0 a1 a2 a3 d
    read -r b0 b1 b2 b3 _ <<<"$(refusals "$before")"
    read -r a0 a1 a2 a3 _ <<<"$(refusals "$after")"
    case "$want" in
        pool) d=$((a0-b0));; grid) d=$((a1-b1));; subsess) d=$((a2-b2));; subport) d=$((a3-b3));;
    esac
    if [ "$d" -eq 0 ]; then
        ok "$label: the refusal stopped once the pressure was gone (+0)"
    else
        bad "$label: still refusing after recovery (+${d})"
    fi
    stop_traffic >/dev/null 2>&1
}

# block_residue names the holder of grid slots that outlived every port they
# were allocated for, and classifies what it found. Three outcomes, and they
# call for different things:
#
#   a subscriber with blocks, still inside its hold-down  -> the drain window
#       was short, not a leak; the age says by how much
#   a subscriber with blocks, long past its hold-down     -> reclamation missed
#       it: a real leak, with an address to reproduce from
#   NO subscriber holding anything                        -> the slots are not
#       held by anyone. The counter and the allocator's bitmap have drifted
#       apart, so `show nat` reports capacity nobody owns -- an accounting bug,
#       and the one an operator cannot investigate because there is nothing to
#       look at.
#
# `show nat subscribers` is O(N log N), which is why the soak does not use it --
# but this runs only on a drained table, where N is nearly zero.
block_residue() { # <grid-slots-still-held>
    local js
    js=$(rc -json show nat subscribers -limit 200 2>/dev/null)
    if [ -z "$js" ]; then note "residue: could not read the subscriber list"; return; fi
    printf '%s' "$js" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception as e:
    print("  .... residue: subscriber list unparseable (%s)" % type(e).__name__); raise SystemExit
subs = d.get("subscribers") or []
holders = [s for s in subs if s.get("blocks", 0) > 0]
print("  .... residue: %d subscriber(s) in the table, %d holding blocks" % (d.get("total", len(subs)), len(holders)))
for s in holders[:20]:
    print("  .... residue: %s -> external %s, blocks=%d sessions=%d ports=%d idle=%ss" % (
        s.get("address"), s.get("external", "-"), s["blocks"],
        s.get("sessions", 0), s.get("ports", 0), s.get("blockIdleSecs", 0)))
if not holders:
    print("  .... residue: NO subscriber holds a block -- the grid counter and the")
    print("  .... residue: allocator bitmap have drifted apart. This is an accounting")
    print("  .... residue: bug, not stranded capacity: nothing owns the slots.")
' | tee -a "$OUT"
}

# drained proves the case left nothing behind, so the next one starts clean and
# a leak cannot hide under the next case's allocations.
drained() { # <label>
    local i row s m p b
    # 36 x 5s = 180s. The documented bound is the session timeout plus one to
    # one and a half hold-downs -- 30 + ~15 here -- so this is generous against
    # it rather than a guess. It was 120s, and case 5 finished that window with
    # sessions, mappings and ports all at zero but FOUR grid slots still held.
    for i in $(seq 1 36); do
        row=$(sample)
        s=$(num "$(f sess_active "$row")" -1); m=$(num "$(f mappings "$row")" -1)
        p=$(num "$(f ports_used "$row")" -1); b=$(num "$(f blocks_used "$row")" -1)
        if [ "$s" = 0 ] && [ "$m" = 0 ] && [ "$p" = 0 ] && [ "$b" = 0 ]; then
            ok "$1: drained fully (sessions, mappings, ports and blocks all zero) after $((i*5))s"
            return 0
        fi
        sleep 5
    done
    # Blocks outliving every port they were allocated for is a different and
    # more serious shape than "still draining": a block whose subscriber holds
    # no sessions and no ports should be released one hold-down later, so a
    # residual that survives 180s of silence is a reclamation leak, not a slow
    # drain. Named separately so it cannot be read as ordinary lateness.
    if [ "$s" = 0 ] && [ "$m" = 0 ] && [ "$p" = 0 ] && [ "$b" != 0 ]; then
        bad "$1: BLOCK RESIDUE -- sessions, mappings and ports all zero but ${b} grid slot(s) still held after 180s"
        block_residue "$b"
        return 1
    fi
    bad "$1: did not drain: sessions=${s} mappings=${m} ports=${p} blocks=${b}"
    return 1
}

# =========================================================================
# 1. PORT POOL EXHAUSTION
#    One /32, port-block allocation OFF, per-subscriber caps set far out of the
#    way: the only wall reachable is the address's 64,512 ports.
# =========================================================================
case_1() {
    case_begin "1. port pool exhaustion (ports are the wall)"
    reconfigure "$(nat_section 198.51.100.1/32 "" 1000000 100000)" \
        "prefix 198.51.100.1/32" "max-sessions-per-subscriber 1000000" \
        "max-ports-per-subscriber 100000" || return
    local base; base=$(sample)
    require_valid "$base" "baseline" || return
    ports_cap_is "$base" 64512 "one /32"
    # blocks_cap is NOT the test for "no port-block allocation": every
    # non-masquerade address reports the full 1,008-slot grid capacity whether
    # or not blocks are in use (nat_pba.go:532), so asserting zero here fired on
    # a perfectly correct box. What proves PBA is off is that no block is ever
    # ALLOCATED, which is checked under load below.

    local pre; pre=$base
    # One shape, driven straight at the wall: 2,048 subscribers x 64 source
    # ports = 131,072 distinct inside sockets against 64,512 ports. Ports are
    # the only thing that can run out -- port-block allocation is off, the
    # per-subscriber caps are three orders of magnitude away, and the session
    # table is at 12M. The warm-up phase this used to run was an attempt to
    # prove liveness before the wall arrived, and it kept arriving first.
    note "driving 131,072 inside sockets at one /32 (64,512 ports)"
    if ! offer 2048 64 0 50000 0 4000000 90; then return; fi
    traffic_live || return
    sleep 35
    local row; row=$(sample)
    require_valid "$row" "under exhaustion" || return
    local pu pc; pu=$(num "$(f ports_used "$row")" 0); pc=$(num "$(f ports_cap "$row")" 0)
    local bu_off; bu_off=$(num "$(f blocks_used "$row")" -1)
    note "ports ${pu}/${pc}, pool util $(f pool_util "$row"), blocks allocated ${bu_off}"
    if [ "$bu_off" = 0 ]; then
        ok "no port block was ever allocated, so the grid cannot be what refused"
    else
        bad "port-block allocation is off yet ${bu_off} grid slots are in use"
    fi
    # THE PRECONDITION: the intended resource really reached its limit. Without
    # this, a refusal counter that moved for some other reason would pass.
    if [ "$pc" -gt 0 ] && [ $((pu * 100 / pc)) -ge 95 ]; then
        ok "the pool genuinely reached its limit: ${pu}/${pc} ports ($((pu*100/pc))%)"
    else
        bad "the pool never filled (${pu}/${pc}) -- nothing was proved about exhaustion"
        stop_traffic >/dev/null 2>&1; return
    fi
    exactly_one_reason "pool exhaustion" pool "$pre" "$row"
    forwarding_live "existing sessions"
    recover "pool" ports_used "$pu" pool
    drained "pool"
}

# =========================================================================
# 2. BLOCK-GRID EXHAUSTION -- the case port utilization cannot see
#    512-port blocks are 8 grid slots each, so 126 subscribers fill the
#    1,008-slot grid on one address while the great majority of its ports stay
#    free. max-ports 512 = one block each, so no subscriber can hoard.
# =========================================================================
case_2() {
    case_begin "2. block-grid exhaustion (ports free, no room for a block)"
    reconfigure "$(nat_section 198.51.100.1/32 512 1000000 512)" \
        "port-block-size 512" "max-ports-per-subscriber 512" "prefix 198.51.100.1/32" || return
    local base; base=$(sample)
    require_valid "$base" "baseline" || return
    local bc; bc=$(num "$(f blocks_cap "$base")" 0)
    if [ "$bc" = 1008 ]; then ok "the block grid is active with its full 1,008 slots on the address"
    elif [ "$bc" -gt 0 ]; then bad "grid capacity is ${bc}, expected 1008 on a single address"
    else bad "no block grid -- port-block-size did not take effect"; return; fi
    ports_cap_is "$base" 64512 "one /32"

    # Phase A: 64 subscribers, each taking one 512-port block -- 512 of the
    # 1,008 grid slots, comfortably inside the grid, so traffic is proven while
    # allocation is still succeeding.
    # 64 subscribers, one 512-port block each: 512 of the 1,008 grid slots.
    # Churn advances the epoch ~7.8/s, so each subscriber gains ~8 ports/s and
    # reaches ~300 of its 512 allowance -- creation is continuous, no subscriber
    # needs a second block, and the grid stays half empty.
    if ! offer 64 2 0 1000 0 500000 40; then return; fi
    traffic_live || return
    local pre; pre=$(sample)
    stop_traffic >/dev/null 2>&1

    # Phase B: 4,096 subscribers, each wanting a whole 512-port block, against
    # 126 available blocks. Low churn deliberately: the admitted subscribers
    # must keep opening a FEW new ports (so session creation continues and the
    # box is visibly alive) without opening so many that ports become the wall
    # too and the whole distinction collapses.
    note "offering 4,096 subscribers a grid that seats 126"
    if ! offer 4096 4 0 2000 0 2000000 90; then return; fi
    sleep 45
    local row; row=$(sample)
    require_valid "$row" "under grid exhaustion" || return
    local bu bcap pu pc butil putil
    bu=$(num "$(f blocks_used "$row")" 0);  bcap=$(num "$(f blocks_cap "$row")" 0)
    pu=$(num "$(f ports_used "$row")" 0);   pc=$(num "$(f ports_cap "$row")" 0)
    butil=$(f block_util "$row");           putil=$(f pool_util "$row")
    note "blocks ${bu}/${bcap} (blockUtil ${butil}), ports ${pu}/${pc}, reported util ${putil}"
    # PRECONDITION: the grid, specifically, is what filled.
    if [ "$bcap" -gt 0 ] && [ $((bu * 100 / bcap)) -ge 95 ]; then
        ok "the grid genuinely filled: ${bu}/${bcap} slots ($((bu*100/bcap))%)"
    else
        bad "the grid never filled (${bu}/${bcap}) -- nothing was proved about grid exhaustion"
        stop_traffic >/dev/null 2>&1; return
    fi
    # PRECONDITION: and ports did NOT. This is what makes the case distinct from
    # case 1; without it, "the grid is full" is just "everything is full".
    if [ "$pc" -gt 0 ] && [ $((pu * 100 / pc)) -lt 25 ]; then
        ok "raw port occupancy stayed low while the grid was full: $((pu*100/pc))% of ${pc} ports"
    else
        bad "ports filled too ($((pu*100/pc))%) -- this case cannot distinguish the grid from the pool"
    fi
    exactly_one_reason "grid exhaustion" grid "$pre" "$row"
    # The point of the whole script: the reported utilization must name the
    # BINDING resource. If util tracked ports alone it would read ~0.4% here
    # while the box refused every new subscriber.
    if python3 -c "
import sys
pu,pc,util,butil = [float(x or 0) for x in sys.argv[1:5]]
port_frac = pu/pc if pc else 0.0
sys.exit(0 if butil > 0.9 and abs(util-butil) < 1e-6 and port_frac < butil/2 else 1)" \
       "$pu" "$pc" "$putil" "$butil"; then
        ok "utilization names the grid as the wall (util=${putil}=blockUtil, ports far below it)"
    else
        bad "utilization did not identify the binding resource: util=${putil} blockUtil=${butil} ports=${pu}/${pc}"
    fi
    forwarding_live "seated subscribers"
    recover "grid" blocks_used "$bu" grid 4
    drained "grid"
}

# =========================================================================
# 3. PER-SUBSCRIBER SESSION LIMIT
#    One subscriber, many conversations. The cap is 64 sessions against a
#    512-port allowance, so sessions bind first and the port limit cannot
#    stand in for it.
# =========================================================================
case_3() {
    case_begin "3. per-subscriber session limit"
    reconfigure "$(nat_section 198.51.100.0/24 128 64 512)" \
        "max-sessions-per-subscriber 64" "max-ports-per-subscriber 512" || return
    require_valid "$(sample)" "baseline" || return

    # Phase A: 4,096 subscribers with 2 sessions each -- nowhere near the cap,
    # so this proves traffic without touching the wall under test.
    # 4,096 subscribers gaining ~0.5 sessions/s each. At the 30s udp idle that
    # settles near 17 sessions per subscriber against a cap of 64, so creation
    # never stops and the cap under test is never touched.
    if ! offer 4096 2 0 4000 0 1000000 40; then return; fi
    traffic_live || return
    local pre; pre=$(sample)
    local s0; s0=$(num "$(f ref_sub_sess "$pre")" 0)
    if [ "$s0" = 0 ]; then ok "the session cap has refused nothing yet (a clean baseline of 0)"
    else bad "the session cap was already refusing before the case began (${s0})"; fi
    stop_traffic >/dev/null 2>&1

    # Phase B: ONE subscriber, 8,192 distinct source ports, against a 64-session
    # cap. Everything past the 64th conversation must be refused, and refused as
    # a subscriber limit rather than as pool exhaustion -- a /24 pool has 16.4M
    # ports, so nothing else here is remotely near a wall.
    note "one subscriber offering 8,192 conversations against a 64-session cap"
    if ! offer 1 8192 0 20000 0 2000000 60; then return; fi
    sleep 30
    local row; row=$(sample)
    require_valid "$row" "at the session cap" || return
    exactly_one_reason "session cap" subsess "$pre" "$row"
    forwarding_live "the capped subscriber"
    recover "session cap" sess_active "$(num "$(f sess_active "$row")" 1)" subsess
    drained "session cap"
}

# =========================================================================
# 4. PER-SUBSCRIBER PORT LIMIT
#    Same shape, but the cap is on ports and the session allowance is far
#    above it. reservePort runs before allocPort (nat_cgstore.go:253), so a
#    port refusal must never be charged to the pool.
# =========================================================================
case_4() {
    case_begin "4. per-subscriber port limit"
    reconfigure "$(nat_section 198.51.100.0/24 128 1000000 64)" \
        "max-ports-per-subscriber 64" "max-sessions-per-subscriber 1000000" || return
    require_valid "$(sample)" "baseline" || return

    # As case 3: ~17 ports per subscriber against a cap of 64.
    if ! offer 4096 2 0 4000 0 1000000 40; then return; fi
    traffic_live || return
    local pre; pre=$(sample)
    local p0; p0=$(num "$(f ref_sub_port "$pre")" 0)
    if [ "$p0" = 0 ]; then ok "the port cap has refused nothing yet (a clean baseline of 0)"
    else bad "the port cap was already refusing before the case began (${p0})"; fi
    stop_traffic >/dev/null 2>&1

    note "one subscriber opening 8,192 inside sockets against a 64-port cap"
    if ! offer 1 8192 0 20000 0 2000000 60; then return; fi
    sleep 30
    local row; row=$(sample)
    require_valid "$row" "at the port cap" || return
    exactly_one_reason "port cap" subport "$pre" "$row"
    forwarding_live "the capped subscriber"
    recover "port cap" sess_active "$(num "$(f sess_active "$row")" 1)" subport
    drained "port cap"
}

# =========================================================================
# 5. CLEAR UNDER PRESSURE
#    Independent confirmation of the session-ownership fix in 140a332, on the
#    wire, with allocation churn in flight rather than a quiet table.
# =========================================================================
case_5() {
    case_begin "5. clear under pressure"
    reconfigure "$(nat_section 192.168.60.0/22 128 1000000 512)" \
        "port-block-size 128" "prefix 192.168.60.0/22" || return
    require_valid "$(sample)" "baseline" || return

    if ! offer 16384 8 0 100000 2000 3000000 150; then return; fi
    traffic_live || return
    sleep 20

    # PRECONDITION: there has to be meaningful live state to destroy. Clearing
    # an empty table proves nothing, and the earlier version of this script
    # passed its clear case with 0 -> 0.
    local pre; pre=$(sample)
    local s m b; s=$(num "$(f sess_active "$pre")" 0)
    m=$(num "$(f mappings "$pre")" 0); b=$(num "$(f blocks_used "$pre")" 0)
    note "before the clear: ${s} sessions, ${m} mappings, ${b} block slots"
    if [ "$s" -gt 100000 ] && [ "$m" -gt 0 ] && [ "$b" -gt 0 ]; then
        ok "there is meaningful live state to clear (${s} sessions, ${m} mappings, ${b} blocks)"
    else
        bad "not enough live state for the clear to mean anything (${s} sessions)"
        stop_traffic >/dev/null 2>&1; return
    fi

    # Time the clear AND watch the wire across it. The first run that actually
    # executed the command took 7,096ms over 2.46M sessions, and an arbitrary
    # latency bound is the wrong thing to hang on that: a multi-second
    # control-plane operation on a multi-million-session table is not a defect,
    # whereas a multi-second FORWARDING stall would be a serious one. So the
    # NIC counters are read either side and the question asked is whether
    # packets kept moving while it ran.
    local t0 t1 ms txb txa
    read -r _ txb _ _ <<<"$(dut_counters)"
    t0=$(date +%s%N)
    local cout crc ncleared
    cout=$(rc clear nat sessions -all 2>&1); crc=$?
    t1=$(date +%s%N)
    read -r _ txa _ _ <<<"$(dut_counters)"
    ncleared=$(printf '%s' "$cout" | sed -n 's/^cleared \([0-9][0-9]*\) NAT.*/\1/p')
    if [ "$crc" -ne 0 ]; then
        bad "the clear command failed: $(printf '%s' "$cout" | head -1)"
    elif [ "$(num "$ncleared" 0)" -gt 0 ]; then
        ok "the clear reported ${ncleared} sessions cleared"
    else
        bad "the clear reported nothing cleared: $(printf '%s' "$cout" | head -1)"
    fi
    ms=$(( (t1-t0)/1000000 ))
    # THE question for a clear under load: did the datapath keep forwarding
    # while the control plane walked the whole table? This is what "clear under
    # pressure" is actually asserting; the command's own duration is context.
    if [ "$(num "$txb" x)" != x ] && [ "$(num "$txa" x)" != x ]; then
        local dtx=$((txa-txb))
        if [ "$dtx" -gt 0 ]; then
            ok "the datapath kept forwarding throughout the clear (+${dtx} packets across ${ms}ms)"
        else
            bad "forwarding STALLED across the clear: +${dtx} packets in ${ms}ms"
        fi
    else
        bad "could not measure forwarding across the clear"
    fi
    sleep 6
    local post; post=$(sample)
    note "clear took ${ms}ms: ${s} sessions -> $(f sess_active "$post")"
    require_valid "$post" "immediately after the clear"
    # A bound, but a defensible one rather than a round number: the clear must
    # finish far inside the timeouts and the 8,192s wheel revolution that would
    # otherwise make it indistinguishable from ordinary expiry. 60s is well
    # outside anything measured (7.1s over 2.46M sessions) and well inside
    # anything that would matter to an operator.
    if [ "$ms" -lt 60000 ]; then ok "the clear completed in bounded time (${ms}ms)"
    else bad "the clear took ${ms}ms, which is not a bounded operator command"; fi

    # Recovery WITH the load still running: the box must rebuild state, not sit
    # refusing, and it must do so without any refusal reason firing -- a /24
    # pool is nowhere near a wall here.
    sleep 20
    local rec; rec=$(sample)
    local r0 r1; r0=$(num "$(f refusals_total "$post")" 0); r1=$(num "$(f refusals_total "$rec")" 0)
    local rs; rs=$(num "$(f sess_active "$rec")" 0)
    if [ "$rs" -gt 100000 ]; then ok "sessions re-established after the clear (${rs} live)"
    else bad "traffic did not recover after the clear (${rs} sessions)"; fi
    if [ "$r1" -eq "$r0" ]; then ok "no refusals during the rebuild (+0)"
    else bad "the rebuild was refused $((r1-r0)) times, with no resource near a wall"; fi

    if ! stop_traffic >/dev/null 2>&1; then bad "could not confirm the generator stopped"; fi
    drained "clear"
}

# =========================================================================
# 6. OBSERVER INTEGRITY THROUGHOUT
# =========================================================================
observer_verdict() {
    case_begin "6. observer integrity"
    TRAFFIC_PROVEN=1   # this case measures the instrument, not the dataplane
    local fin; fin=$(sample)
    local cs; cs=$(f coll_status "$fin")
    note "collector ${cs}, disk $(f disk_free_gb "$fin") GB free"
    if [ "$cs" = CURRENT ]; then ok "the collector is CURRENT at the end of the run"
    else bad "the collector is ${cs} at the end of the run"; fi
    if [ "$(num "$(f disk_free_gb "$fin")" 0)" -gt 40 ]; then ok "disk safe"
    else bad "disk below the floor"; fi
    if [ "$(f sample_valid "$fin")" = 1 ]; then ok "the final observer sample is valid"
    else bad "the final observer sample is invalid"; fi
    case_end
}

# =========================================================================
main() {
    say "pressure and recovery | commit $COMMIT"
    preflight || { printf '\naborted in preflight; no case was run\n' | tee -a "$OUT"; exit 97; }

    rig_up || exit 1
    nic_prep || exit 1
    RMAC=$(mac_of "$RIG_ROUTER" "$RIG_NIC")
    if [ -z "${RMAC:-}" ]; then
        printf '\033[1;31mHARNESS FAIL\033[0m: could not read the DUT MAC\n' | tee -a "$OUT"; exit 97
    fi
    if ! build_and_push; then
        printf '\033[1;31mHARNESS FAIL\033[0m: could not build and deploy the binaries\n' | tee -a "$OUT"; exit 97
    fi
    if ! deploy_instruments; then
        printf '\033[1;31mHARNESS FAIL\033[0m: could not deploy the DUT instruments\n' | tee -a "$OUT"; exit 97
    fi
    router "sudo sysctl -qw net.core.rmem_max=134217728 2>/dev/null; true"
    router "pkill -f cgnat-soak-collector 2>/dev/null; true"
    rcp "$HERE/soak-collector.py" "$RIG_ROUTER" /tmp/cgnat-soak-collector.py >/dev/null
    router "setsid python3 /tmp/cgnat-soak-collector.py 5514 4739 $SNAP 200 >/tmp/coll.log 2>&1 </dev/null & sleep 0.4"
    trap 'stop_traffic >/dev/null 2>&1; router "pkill -f cgnat-soak-collector; sudo pkill -x teraplane" >/dev/null 2>&1; ssh_mux_close' EXIT

    # run_case, not a bare call: a case that returns early -- an invalid sample,
    # a precondition that did not hold, a HARNESS FAIL -- must still have its
    # verdicts counted and its generator stopped. Leaving case_end inside each
    # case body meant every early return silently dropped that case from the
    # totals, and a dropped case reads exactly like a case that never failed.
    local c
    for c in $CASES; do
        case "$c" in
            1|2|3|4|5) run_case "$c";;
            *) warn "no such case: $c";;
        esac
    done
    observer_verdict   # has no early returns, so it closes itself

    printf '\n%d passed, %d failed, %d harness failures  (log: %s)\n' \
        "$PASS" "$FAIL" "$HARNESS" "$OUT" | tee -a "$OUT"
    if [ "$HARNESS" -gt 0 ]; then
        printf '\033[1;31mA harness failure means the run measured nothing. Fix the harness and rerun.\033[0m\n' | tee -a "$OUT"
        return 97
    fi
    [ "$FAIL" -eq 0 ]
}

main "$@"
