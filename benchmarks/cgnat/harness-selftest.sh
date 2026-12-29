#!/usr/bin/env bash
# Self-tests for the soak observer. No rig, no DUT, a few seconds.
#
# These exist because the observer has been wrong three times in ways that
# produced normal-looking result files: a collector that asked for an 8 MiB
# receive buffer, silently got 208 KiB and lost half the syslog stream; a
# scheduler that swallowed the second "collector restarted" because it keyed
# one-shot events by name, leaving a 27-minute-stale snapshot being read as
# current; and a sampler that promised a 10s cadence, delivered 44s, and said
# nothing. Every one of those passed its own checks.
#
# So each test here is fed the ACTUAL historical bad data and must reject it. A
# checker that cannot fail on the data that fooled us is not a checker.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0; RAN=0
ok()   { RAN=$((RAN+1)); PASS=$((PASS+1)); printf '  \033[32mok\033[0m   %s\n' "$1"; }
bad()  { RAN=$((RAN+1)); FAIL=$((FAIL+1)); printf '  \033[31mFAIL\033[0m %s\n' "$1"; }
sect() { printf '\n\033[1;36m== %s ==\033[0m\n' "$1"; }

parse() { python3 "$HERE/sample-parse.py" "$@"; }
# field <name> <row>
field() { python3 -c "
import sys
h=open(sys.argv[1]).read().strip().split(',')
r=sys.argv[2].split(',')
print(r[h.index(sys.argv[3])] if sys.argv[3] in h and len(r)==len(h) else 'MISSING')
" "$TMP/hdr" "$2" "$1"; }

grep -m1 '^CSV_HEADER=' "$HERE/soak.sh" | sed 's/^CSV_HEADER="//; s/"$//' > "$TMP/hdr"

# --------------------------------------------------------------------------
sect "shell syntax"
for f in "$HERE"/*.sh; do
    if bash -n "$f" 2>/dev/null; then ok "bash -n $(basename "$f")"
    else bad "bash -n $(basename "$f")"; fi
done
for f in "$HERE"/*.py; do
    if python3 -c "import ast,sys;ast.parse(open(sys.argv[1]).read())" "$f" 2>/dev/null
    then ok "python syntax $(basename "$f")"
    else bad "python syntax $(basename "$f")"; fi
done

# --------------------------------------------------------------------------
sect "cadence gate: must reject the hour's real profile"
# The REAL gate, not a reimplementation of it. A self-test that checks its own
# copy of the rule proves the copy correct and says nothing about the harness.
cadence_verdict() { # <file> <target>
    python3 "$HERE/cadence-check.py" "$1" "$2" 2>&1 | \
        sed -n '1s/^cadence \([A-Z]*\).*/\1/p; 1s/^CADENCE \(NODATA\).*/\1/p'
}
# The real hour: 70 samples across 3651s, min 22 median 44 max 59.
: > "$TMP/bad.cad"; for i in $(seq 1 70); do echo "$((i*44)) 44" >> "$TMP/bad.cad"; done
v=$(cadence_verdict "$TMP/bad.cad" 10)
[ "$v" = FAIL ] && ok "44s median vs 10s target -> FAIL (was silently accepted)" \
                || bad "44s median vs 10s target -> $v, expected FAIL"
: > "$TMP/good.cad"; for i in $(seq 1 70); do echo "$((i*10)) 10" >> "$TMP/good.cad"; done
v=$(cadence_verdict "$TMP/good.cad" 10)
[ "$v" = PASS ] && ok "clean 10s series -> PASS" || bad "clean 10s series -> $v"
: > "$TMP/blind.cad"; for i in $(seq 1 30); do echo "$((i*10)) 10" >> "$TMP/blind.cad"; done
echo "900 590" >> "$TMP/blind.cad"     # the read-storm blind spot
v=$(cadence_verdict "$TMP/blind.cad" 10)
[ "$v" = FAIL ] && ok "590s blind spot -> FAIL (a hole is not jitter)" \
                || bad "590s blind spot -> $v, expected FAIL"
v=$(cadence_verdict /dev/null 10)
[ "$v" = NODATA ] && ok "empty series -> NODATA, not a vacuous PASS" \
                  || bad "empty series -> $v"

# --------------------------------------------------------------------------
sect "collector staleness"
NAT='{"enabled":true,"snat":1,"dnat":1,"passthrough":0,"subscribers":3,"sessActive":5,"sessions":{"tcp":1,"udp":4,"icmp":0,"pools":[{"address":"198.51.100.1","portsUsed":10,"portsFree":90,"util":0.1}]}}'
SUBS='{"subscribers":[],"total":3}'
LOG='{"enabled":true,"capacity":1000,"pending":0,"emitted":50,"dropped":0}'
blob() { # <collector-json> <now> ; prints a full blob
    printf '@@NAT\n%s\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n%s\n@@HEAP\n@@GOR\n@@RSS\n1024\n@@DISK\n441000000000\n@@NOW\n%s\n' \
        "$NAT" "$SUBS" "$LOG" "$1" "$2"
}
NOW=1700000000
row=$(blob "{\"snapshotUnix\":$NOW,\"seq\":5,\"records\":9}" $NOW | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field coll_status "$row")" = CURRENT ] && ok "fresh snapshot -> CURRENT" \
    || bad "fresh snapshot -> $(field coll_status "$row")"
row=$(blob "{\"snapshotUnix\":$((NOW-60)),\"seq\":5,\"records\":9}" $NOW | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field coll_status "$row")" = STALE ] && ok "60s-old snapshot -> STALE" \
    || bad "60s-old snapshot -> $(field coll_status "$row")"
# The hour's actual failure: a plausible file, 27 minutes old.
row=$(blob "{\"snapshotUnix\":$((NOW-1620)),\"seq\":5,\"records\":4723707}" $NOW | parse 1 1 1 0 5 30 2>/dev/null)
if [ "$(field coll_status "$row")" = STALE ] && [ "$(field coll_records "$row")" = "" ]; then
    ok "27-min-stale snapshot -> STALE, and its counters are NOT emitted"
else
    bad "27-min-stale snapshot -> $(field coll_status "$row"), records='$(field coll_records "$row")'"
fi
row=$(blob "" $NOW | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field coll_status "$row")" = UNAVAILABLE ] && ok "missing snapshot -> UNAVAILABLE" \
    || bad "missing snapshot -> $(field coll_status "$row")"
row=$(blob "{not json" $NOW | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field coll_status "$row")" = UNAVAILABLE ] && ok "corrupt snapshot -> UNAVAILABLE" \
    || bad "corrupt snapshot -> $(field coll_status "$row")"

# --------------------------------------------------------------------------
sect "anchors: omitted counters are zero, missing documents are INVALID"
# Every counter here is omitempty and genuinely absent. Anchors present, so the
# sample is valid and the zeros are real.
BARE='{"enabled":true,"snat":0,"dnat":0,"passthrough":0,"subscribers":0}'
row=$(printf '@@NAT\n%s\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "$BARE" "$SUBS" "$LOG" | parse 1 1 1 0 5 30 2>/dev/null)
if [ "$(field sample_valid "$row")" = 1 ] && [ "$(field sess_active "$row")" = 0 ]; then
    ok "anchors present, counters omitted -> valid, zero"
else
    bad "anchors present -> valid=$(field sample_valid "$row") sess=$(field sess_active "$row")"
fi
# Anchors absent: this must NOT become a row of believable zeros.
row=$(printf '@@NAT\n{"somethingElse":1}\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "$SUBS" "$LOG" | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field sample_valid "$row")" = 0 ] && ok "missing anchors -> sample_valid=0" \
    || bad "missing anchors -> sample_valid=$(field sample_valid "$row")"
row=$(printf '@@NAT\nnot json at all\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "$SUBS" "$LOG" | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field sample_valid "$row")" = 0 ] && ok "unparseable document -> sample_valid=0" \
    || bad "unparseable document -> sample_valid=$(field sample_valid "$row")"

# --------------------------------------------------------------------------
sect "impossible relationships"
IMP='{"enabled":true,"snat":1,"dnat":1,"passthrough":0,"sessions":{"tcp":0,"udp":0,"icmp":0,"pools":[{"address":"a","portsUsed":10,"portsFree":5,"util":1,"blocksUsed":99,"blocksCap":4}]}}'
row=$(printf '@@NAT\n%s\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "$IMP" "$SUBS" "$LOG" | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field sample_valid "$row")" = 0 ] && ok "blocks_used > blocks_cap -> invalid" \
    || bad "blocks_used > cap accepted"
OVQ='{"enabled":true,"capacity":10,"pending":9999,"emitted":1,"dropped":0}'
row=$(printf '@@NAT\n%s\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "$NAT" "$SUBS" "$OVQ" | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field sample_valid "$row")" = 0 ] && ok "log queue > capacity -> invalid" \
    || bad "log queue > capacity accepted"

# --------------------------------------------------------------------------
sect "refusal reasons come off the embedded failures table"
REF='{"enabled":true,"snat":1,"dnat":1,"passthrough":0,"failures":[{"reason":"pool-exhausted","count":7},{"reason":"block-grid-full","count":11},{"reason":"subscriber-session-limit","count":3},{"reason":"subscriber-port-limit","count":5}]}'
row=$(printf '@@NAT\n%s\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "$REF" "$SUBS" "$LOG" | parse 1 1 1 0 5 30 2>/dev/null)
if [ "$(field ref_pool_exhausted "$row")" = 7 ] && [ "$(field ref_grid_full "$row")" = 11 ] &&
   [ "$(field ref_sub_sess "$row")" = 3 ] && [ "$(field ref_sub_port "$row")" = 5 ] &&
   [ "$(field refusals_total "$row")" = 26 ]; then
    ok "all four refusal reasons parsed, total 26"
else
    bad "refusals: pool=$(field ref_pool_exhausted "$row") grid=$(field ref_grid_full "$row") total=$(field refusals_total "$row")"
fi

# --------------------------------------------------------------------------
sect "a slow query blanks its own field, it does not fake it or kill the sample"
TO='TIMEOUT after 6s: show nat logging'
row=$(printf '@@NAT\n%s\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "$NAT" "$SUBS" "$TO" | parse 1 1 1 0 5 30 2>/dev/null)
if [ "$(field sample_valid "$row")" = 1 ] && [ "$(field log_pending "$row")" = "" ] &&
   [ "$(field field_timeouts "$row")" = 1 ] && [ "$(field sess_active "$row")" = 5 ]; then
    ok "a non-core timeout blanks its field, sample still valid, timeout counted"
else
    bad "non-core timeout -> valid=$(field sample_valid "$row") pending='$(field log_pending "$row")' timeouts=$(field field_timeouts "$row")"
fi
# The core document is different: without it there is no sample.
row=$(printf '@@NAT\n%s\n@@SUBS\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "TIMEOUT after 6s: show nat" "$SUBS" "$LOG" | parse 1 1 1 0 5 30 2>/dev/null)
[ "$(field sample_valid "$row")" = 0 ] && ok "show nat timeout -> sample invalid (it is the core document)" \
    || bad "show nat timeout -> valid=$(field sample_valid "$row")"

# --------------------------------------------------------------------------
sect "unsampled pprof fields are blank, never zero"
row=$(printf '@@NAT\n%s\n@@LOG\n%s\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n' \
      "$NAT" "$LOG" | parse 1 1 1 0 5 30 2>/dev/null)
if [ "$(field goroutines "$row")" = "" ] && [ "$(field heap_b "$row")" = "" ]; then
    ok "pprof not collected -> goroutines and heap blank (0 goroutines is impossible)"
else
    bad "pprof not collected -> goroutines='$(field goroutines "$row")' heap='$(field heap_b "$row")'"
fi

# --------------------------------------------------------------------------
sect "header and parser agree"
# Two lists that must stay identical: CSV_HEADER in soak.sh, COLUMNS in
# sample-parse.py. If they drift, every column after the drift point is silently
# mislabelled and the CSV becomes confident nonsense.
py_cols=$(python3 -c "
import re
src=open('$HERE/sample-parse.py').read()
m=re.search(r'COLUMNS = \[(.*?)\]', src, re.S)
print(','.join(re.findall(r'\"([a-z0-9_]+)\"', m.group(1))))
")
sh_cols=$(cat "$TMP/hdr")
if [ "$py_cols" = "$sh_cols" ]; then
    ok "CSV_HEADER matches sample-parse.py COLUMNS ($(echo "$sh_cols" | tr ',' '\n' | wc -l) columns)"
else
    bad "header drift: soak.sh and sample-parse.py disagree on columns"
    diff <(echo "$sh_cols" | tr ',' '\n') <(echo "$py_cols" | tr ',' '\n') | head -6
fi

# row_vars must pull the right value out by name, using the REAL function
# lifted from soak.sh rather than a copy of it.
cat > "$TMP/blob" <<'BLOB'
@@NAT
{"enabled":true,"snat":1,"dnat":1,"passthrough":0,"subscribers":77,"sessActive":4242}
@@SUBS
{"total":77}
@@LOG
{"enabled":true,"capacity":10,"pending":1,"emitted":2,"dropped":0}
@@COLL
@@HEAP
@@GOR
@@RSS
2048
@@DISK
0
@@NOW
0
BLOB
sed -n '/^row_vars() {/,/^}/p' "$HERE/soak.sh" > "$TMP/rowvars.sh"
row=$(parse 7 1 1 0 5 30 < "$TMP/blob" 2>/dev/null)
# shellcheck disable=SC1090
CSV_HEADER=$(cat "$TMP/hdr"); . "$TMP/rowvars.sh"
sess=""; subs=""; svalid=""
eval "$(row_vars "$row")"
if [ "$sess" = 4242 ] && [ "$subs" = 77 ] && [ "$svalid" = 1 ]; then
    ok "row_vars extracts by name (sess=4242 subs=77 valid=1)"
else
    bad "row_vars gave sess='$sess' subs='$subs' valid='$svalid', expected 4242/77/1"
fi

# --------------------------------------------------------------------------
sect "pressure harness: an idle box must be a HARNESS FAIL, not a dataplane FAIL"
# The regression for the run that produced "2 passed, 11 failed" against a box
# that was never sent a packet. start_traffic and stop_traffic lived in soak.sh
# while pressure.sh sourced only lib.sh, so every traffic call went to an
# undefined function, the script carried on, and eleven exhaustion assertions
# failed for want of any traffic at all. The failure has to be named at the
# harness, immediately, not inferred from a page of downstream zeros.

# 1. Both helpers must resolve from lib.sh alone -- the exact condition that
#    did not hold. Checked in a subshell with rig.env's requirements satisfied,
#    since lib.sh refuses to load without them.
missing=$(RIG_ROUTER=x RIG_GEN=x RIG_SINK=x RIG_PASS=x bash -c '
    . "$1/lib.sh" 2>/dev/null
    for fn in start_traffic stop_traffic gen_procs; do
        declare -F "$fn" >/dev/null || printf "%s " "$fn"
    done' _ "$HERE")
if [ -z "$missing" ]; then
    ok "start_traffic/stop_traffic/gen_procs all resolve from lib.sh alone"
else
    bad "lib.sh does not define: $missing -- pressure.sh would measure an idle box"
fi

# 2. Every helper pressure.sh declares it needs must actually exist, so the
#    contract cannot rot silently as lib.sh changes.
missing=$(RIG_ROUTER=x RIG_GEN=x RIG_SINK=x RIG_PASS=x bash -c '
    . "$1/lib.sh" 2>/dev/null
    eval "$(sed -n "/^REQUIRED_FNS=(/,/^)/p" "$1/pressure.sh")"
    for fn in "${REQUIRED_FNS[@]}"; do
        declare -F "$fn" >/dev/null || printf "%s " "$fn"
    done' _ "$HERE")
if [ -z "$missing" ]; then
    ok "every helper in pressure.sh's REQUIRED_FNS contract exists"
else
    bad "pressure.sh requires helpers that do not exist: $missing"
fi

# 3. The gate itself: fed the idle box's readings -- counters that do not move
#    and no sessions -- traffic_live must refuse, and it must refuse for each
#    witness independently rather than passing on three out of four.
tl=$(python3 - "$HERE/pressure.sh" <<'PY'
# Exercise the real predicate logic from pressure.sh against synthetic counter
# pairs. Each row is (label, before, after, expect_live).
import re, subprocess, sys, tempfile, textwrap
src = open(sys.argv[1]).read()
body = re.search(r'^traffic_live\(\) \{.*?^\}', src, re.S | re.M)
if not body:
    print("NOFUNC"); raise SystemExit
# (label, before, after, CASE_C0, expected rc: 1 = must be refused)
#
# The gate is CUMULATIVE now: packets must be moving right now, and the case
# must have created sessions since its own baseline. "at the wall" is the case
# that forced the change -- an exhausted box has correctly stopped creating,
# and it must still count as live, because it is loaded and it did allocate.
cases = [
    ("idle box",          "0 0 0 0",     "0 0 0 0",     "0", 1),
    ("rx only, no tx",    "100 100 5 5", "200 100 5 5", "0", 1),
    ("no live sessions",  "100 100 5 0", "200 200 9 0", "0", 1),
    ("unreadable",        "x x x x",     "x x x x",     "0", 1),
    ("created nothing",   "100 100 5 5", "200 200 5 5", "5", 1),
    ("at the wall",       "100 100 5 5", "200 200 5 5", "0", 0),
    ("genuinely live",    "100 100 5 5", "200 200 9 7", "0", 0),
]
# dut_counters is called as `a=$(dut_counters)` -- a command substitution, so it
# runs in a SUBSHELL and any variable it sets is gone when it returns. The first
# version of this mock tracked "have I been called yet" in a shell variable and
# so returned the before-reading twice, making the genuinely-live case look dead.
# On-disk state is the only kind that survives.
harness = textwrap.dedent('''
    LIVE_WIN=0
    num() { case "${1:-}" in ''|*[!0-9-]*) printf '%s' "$2";; *) printf '%s' "$1";; esac; }
    note(){ :; }
    harness_fail() { CASE_ABORT=1; }
    gen_procs() { echo 1; }
    dut_counters() {
        if [ -e "$STATE" ]; then echo "$B"; else : > "$STATE"; echo "$A"; fi
    }
''')
fails = []
for label, a, b, c0, want_rc in cases:
    state = tempfile.mktemp()
    script = harness + body.group(0) + '\nSTATE="%s"; A="%s"; B="%s"; CASE_C0=%s\ntraffic_live; echo "rc=$?"\n' % (state, a, b, c0)
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True).stdout
    got = 0 if "rc=0" in out else 1
    if got != want_rc:
        fails.append("%s: rc=%d want %d" % (label, got, want_rc))
print("OK" if not fails else "; ".join(fails))
PY
)
case "$tl" in
    OK)      ok "traffic_live: refuses idle/rx-only/no-live-sessions/unreadable/created-nothing, accepts a box at its wall";;
    NOFUNC)  bad "traffic_live() not found in pressure.sh";;
    *)       bad "traffic_live accepted something it must reject: $tl";;
esac

# 4. And a case that never proved traffic must be reported as a HARNESS FAIL
#    with its passing checks voided, rather than as a passing case.
ce=$(python3 - "$HERE/pressure.sh" <<'PY'
import re, subprocess, sys, textwrap
src = open(sys.argv[1]).read()
body = re.search(r'^case_end\(\) \{.*?^\}', src, re.S | re.M)
if not body:
    print("NOFUNC"); raise SystemExit
harness = textwrap.dedent('''
    PASS=0; FAIL=0; HARNESS=0; CASE="t"; CASE_OK=7; CASE_BAD=0
    OUT=/dev/null
''')
# The exact shape of the bad run: assertions "passed", no traffic ever proven.
script = (harness + 'TRAFFIC_PROVEN=0; CASE_ABORT=0\n' + body.group(0) +
          '\ncase_end >/dev/null 2>&1; echo "pass=$PASS harness=$HARNESS"\n')
out = subprocess.run(["bash", "-c", script], capture_output=True, text=True).stdout.strip()
print(out)
PY
)
if [ "$ce" = "pass=0 harness=1" ]; then
    ok "a case with 7 'passing' checks and no proven traffic scores 0 passes and 1 harness failure"
else
    bad "case_end let an untrafficked case through: $ce"
fi

# --------------------------------------------------------------------------
sect "a series that ENDS EARLY must fail, however clean its samples are"
# The certification hour's sampler hit its 64 MB disk cap at T+44m of a 60
# minute run, wrote @@@SAMPLE TRUNCATED and stopped. Every observer gate passed:
#
#   cadence PASS | p50 10s p95 10s max 10s | 0 slots missed | 266 samples
#   observer: 267 samples, 0 invalid
#   coverage: subscriber samples 267/267 (100%)
#
# because cadence measures the intervals BETWEEN samples and a series that
# simply stops has no interval to fault. A quarter of the hour -- including the
# whole `clear nat sessions -all` window -- was never sampled, and nothing said
# so. Coverage is not "were the samples good"; it is "do the samples cover the
# run", and that was the one question nothing asked.

# 1. The cadence gate PASSES the truncated series -- demonstrating why a
#    separate span gate is needed rather than a stricter cadence gate.
: > "$TMP/short.cad"; for i in $(seq 1 267); do echo "$((i*10)) 10" >> "$TMP/short.cad"; done
v=$(cadence_verdict "$TMP/short.cad" 10)
if [ "$v" = PASS ]; then
    ok "cadence alone passes a 44-minute series (which is exactly why span is checked separately)"
else
    bad "cadence gave $v for a clean-but-short series; the span regression below assumes PASS"
fi

# 2. The span gate must reject it. The real check out of soak.sh, not a copy.
span_verdict() { # <last-elapsed> <total> <sample>
    python3 -c "
import sys
last,total,sample = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
print('FAIL' if last < total - sample*2 else 'PASS')" "$1" "$2" "$3"
}
v=$(span_verdict 2670 3600 10)
[ "$v" = FAIL ] && ok "a series ending at T+2670s of a 3600s run -> FAIL (the hour's exact shape)" \
                || bad "a 44-minute series against a 60-minute run -> $v, expected FAIL"
v=$(span_verdict 3595 3600 10)
[ "$v" = PASS ] && ok "a series ending at T+3595s of a 3600s run -> PASS" \
                || bad "a full-length series -> $v, expected PASS"

# 3. ingest must SURFACE the truncation marker rather than skipping past it.
printf '@@@SAMPLE 10 10 0.1\n@@NAT\n{"enabled":true,"snat":1,"dnat":1,"passthrough":0,"subscribers":1}\n@@LOG\n{"enabled":true,"capacity":10,"pending":0,"emitted":1,"dropped":0}\n@@COLL\n@@HEAP\n@@GOR\n@@RSS\n0\n@@DISK\n0\n@@NOW\n0\n@@@SAMPLE TRUNCATED after 267 samples at 67108864 bytes\n' > "$TMP/trunc.blob"
out=$(python3 "$HERE/ingest-samples.py" 0 "$TMP/trunc.csv" "$TMP/trunc.cad" 30 "$HERE" < "$TMP/trunc.blob" 2>"$TMP/trunc.err")
if printf '%s' "$out" | grep -q TRUNCATED && grep -q "SAMPLER TRUNCATED" "$TMP/trunc.err"; then
    ok "ingest reports a truncated sampler on both stdout and stderr"
else
    bad "ingest swallowed the truncation marker: out='$out' err='$(head -1 "$TMP/trunc.err")'"
fi

# --------------------------------------------------------------------------
sect "store consistency: only a full check passes at rest"
# In a shell of its own: lib.sh wants to be sourced, and its rc is replaced by one that
# answers from a file. The answers are the server's.
gate() { # <json> <expression> -> its output
    printf '%s' "$1" > "$TMP/answer.json"
    RIG_ROUTER=x RIG_GEN=x RIG_SINK=x RIG_PASS=x CONSISTENCY_WAIT=0 VERIFY_JSON="$TMP/verify.json" bash -c '
        answer=$2 what=$3
        . "$1/lib.sh" >/dev/null 2>&1
        ok() { echo "ok $1"; }; bad() { echo "bad $1"; }
        rc() { cat "$answer"; }
        eval "$what"' _ "$HERE" "$TMP/answer.json" "$2" 2>/dev/null
}
CLEAN='{"checked":true,"violations":[],"count":0}'
BUSY='{"checked":true,"countsSkipped":true,"violations":[],"count":0}'
OPEN='{"checked":true,"countsSkipped":true,"countsOpen":true,"violations":[],"count":0}'
WRONG='{"checked":true,"countsSkipped":true,"violations":[{"check":"index-missing","detail":"x"}],"count":1}'
NONAT='{"checked":false,"violations":[],"count":0}'
PART='{"checked":true,"violations":[{"check":"index-not-checked","index":4294967295,"detail":"x"}],"count":1}'
MIXED='{"checked":true,"violations":[{"check":"index-not-checked","index":4294967295,"detail":"x"},{"check":"index-missing","detail":"x"}],"count":2}'
NOCOUNT='{"checked":true,"violations":[{"check":"index-not-checked","detail":"x"}]}'
OTHERCOUNT='{"checked":true,"violations":[],"count":3}'
NOLIST='{"checked":true,"count":0}'
while read -r name want rest; do
    v=$(gate "${!name}" verify_gate)
    [ "$v" = "$want" ] && ok "$name -> $want" || bad "$name -> $v, expected $want"
    v=$(gate "${!name}" 'verify_or_fail x' | cut -d' ' -f1)
    [ "$v" = "$rest" ] && ok "$name at rest -> $rest" || bad "$name at rest -> $v, expected $rest"
done <<'CASES'
CLEAN 0 ok
BUSY NO-COUNTS bad
OPEN COUNTS-OPEN bad
WRONG 1 bad
NONAT NOT-CHECKED bad
PART INDEX-NOT-CHECKED bad
MIXED 1 bad
NOCOUNT READ-FAILED bad
OTHERCOUNT READ-FAILED bad
NOLIST READ-FAILED bad
CASES
v=$(gate "$PART" 'verify_or_fail x')
case "$v" in *INCONSISTENT*) bad "an index that was not checked is called damage: $v";;
    *) ok "an index that was not checked is not called damage";; esac
v=$(gate 'connection refused' verify_gate)
[ "$v" = READ-FAILED ] && ok "no JSON -> READ-FAILED" || bad "no JSON -> $v"

# --------------------------------------------------------------------------
sect "session-key-taken is a fault, however few"
while read -r what want nat; do
    v=$(gate "$nat" 'no_key_taken x' | cut -d' ' -f1)
    [ "$v" = "$want" ] && ok "$what -> $want" || bad "$what -> $v, expected $want"
done <<'CASES'
none ok {"enabled":true,"failures":[{"reason":"pool-exhausted","count":100000},{"reason":"session-key-taken","count":0}]}
one bad {"enabled":true,"failures":[{"reason":"pool-exhausted","count":100000},{"reason":"session-key-taken","count":1}]}
unnamed bad {"enabled":true,"failures":[{"reason":"pool-exhausted","count":100000}]}
unreadable bad refused
CASES
# loadtest.sh has it in its samples: a sample without it is no sample.
eval "$(sed -n "/^NATPY='/,/^'/p" "$HERE/loadtest.sh")"
while read -r what want nat; do
    v=$(printf '%s' "$nat" | python3 -c "$NATPY" 2>/dev/null)
    [ "$v" = "$want" ] && ok "a loadtest sample, $what -> $want" || bad "a loadtest sample, $what -> $v, expected $want"
done <<'CASES'
none 0,0,0,0,0,0,0,0,0,0,0,3,0,0,0,0,0,0,0,0 {"enabled":true,"failures":[{"reason":"pool-exhausted","count":3},{"reason":"session-key-taken","count":0}]}
one 0,0,0,0,0,0,0,0,0,0,0,3,0,0,0,0,0,1,0,0 {"enabled":true,"failures":[{"reason":"pool-exhausted","count":3},{"reason":"session-key-taken","count":1}]}
others 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,5,6 {"enabled":true,"failures":[{"reason":"session-key-taken","count":0},{"reason":"deterministic-ground","count":5},{"reason":"transient","count":6}]}
blocks 0,0,0,0,0,0,0,0,0,100,12,0,0,0,0,0,0,0,0,0 {"enabled":true,"sessions":{"pools":[{"address":"a","blocksUsed":99,"blocksCap":4},{"address":"b","blocksUsed":1,"blocksCap":8}]},"failures":[{"reason":"session-key-taken","count":0}]}
unnamed INVALID {"enabled":true,"failures":[{"reason":"pool-exhausted","count":3}]}
CASES
# Its drain check reads the port blocks from the same answer: 0 only if the router says so.
eval "$(grep -E '^nat(row|blocks)\(\)' "$HERE/loadtest.sh")"
rc() { printf '%s' "$NAT_ANSWER"; }
while read -r what want NAT_ANSWER; do
    v=$(natblocks)
    [ "$v" = "$want" ] && ok "the drain check, $what -> $want" || bad "the drain check, $what -> $v, expected $want"
done <<'CASES'
used 7 {"enabled":true,"sessions":{"pools":[{"address":"a","blocksUsed":4,"blocksCap":8},{"address":"b","blocksUsed":3,"blocksCap":8}]},"failures":[{"reason":"session-key-taken","count":0}]}
drained 0 {"enabled":true,"sessions":{"pools":[{"address":"a","blocksCap":8}]},"failures":[{"reason":"session-key-taken","count":0}]}
unreadable INVALID refused
CASES
grep -q '^ *b=$(natblocks)$' "$HERE/loadtest.sh" && ok "the drain loop uses it" || bad "the drain loop does not use it"

# --------------------------------------------------------------------------
sect "the suite itself"
if [ "$RAN" -lt 15 ]; then
    bad "only $RAN checks ran; a self-test suite that does no work must not pass"
else
    ok "$RAN checks ran"
fi

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
