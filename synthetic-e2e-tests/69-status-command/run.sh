#!/usr/bin/env bash
# 69 — `teractl status`: the one-line health summary an operator checks first. It reports
# the hostname, daemon + API version, the config GENERATION (which must increment on every
# commit), the worker count, and uptime — in text and JSON. A pending commit-confirmed
# also surfaces its auto-rollback deadline.
source "$(dirname "$0")/../lib/common.sh"
T=e69
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Start the daemon"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname box-$T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

section "status reports hostname, versions, workers, and uptime"
S=$(rc "$SOCK" status 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
info "status: $S"
echo "$S" | grep -qE "box-$T"        && pass "status shows the configured hostname"      || fail "no hostname: $S"
# The banner names the product, not the binary: teractl prints
# "<host>  teraplane <version>  api <api>  ..." (cmd/teractl/main.go). This
# asserted "teraplane .+ api " and so had been failing on the rename, not on
# anything the daemon does wrong.
echo "$S" | grep -qE "teraplane [^ ]+ +api [^ ]+" && pass "status shows daemon + api versions" || fail "no versions: $S"
echo "$S" | grep -qE "workers [1-9]" && pass "status shows a worker count >= 1"          || fail "no workers: $S"
echo "$S" | grep -qE "up [0-9]"      && pass "status shows uptime"                        || fail "no uptime: $S"

section "the generation increments on every commit"
g0=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('generation','?'))" 2>/dev/null)
info "generation before: $g0"
rc "$SOCK" set routing table main route 10.5.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
rc "$SOCK" commit -comment gen-69 >/dev/null 2>&1
g1=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('generation','?'))" 2>/dev/null)
info "generation after one commit: $g1"
[ "${g1:-0}" -gt "${g0:-0}" ] && pass "generation increased after a commit ($g0 -> $g1)" || fail "generation did not advance ($g0 -> $g1)"
rc "$SOCK" set routing table main route 10.6.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
rc "$SOCK" commit -comment gen-69b >/dev/null 2>&1
g2=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin).get('generation','?'))" 2>/dev/null)
[ "${g2:-0}" -gt "${g1:-0}" ] && pass "generation advanced again on the second commit ($g1 -> $g2)" || fail "generation stuck ($g1 -> $g2)"

section "the -json form is valid and carries the same fields"
rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin)
assert d.get('generation') is not None, 'no generation'
assert d.get('workers',0) >= 1, 'no workers'
assert d.get('version'), 'no version'
print('ok')" >/dev/null 2>&1 && pass "status -json is valid JSON with generation/workers/version" || fail "status -json malformed"

section "a pending commit-confirmed surfaces its rollback deadline in status"
rc "$SOCK" set routing table main route 10.7.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
rc "$SOCK" commit -confirm 5m -comment confirm-69 >/dev/null 2>&1
sleep 0.3
rc "$SOCK" status 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qiE "CONFIRM PENDING|auto-rollback" && pass "status shows CONFIRM PENDING with the rollback deadline" || fail "no confirm-pending indicator"
rc "$SOCK" confirm >/dev/null 2>&1   # make it permanent so cleanup is clean
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
