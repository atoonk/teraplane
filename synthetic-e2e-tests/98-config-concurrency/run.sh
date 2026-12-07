#!/usr/bin/env bash
# 98 — optimistic-concurrency control on the config API. Mutations may carry an
# If-Match: <generation> header; the server accepts it only if it still matches the active
# generation, else returns 412 Precondition Failed. This stops two operators (or two
# automation runs) from silently clobbering each other — the loser must re-read and retry.
# No lost updates.
source "$(dirname "$0")/../lib/common.sh"
T=e98
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
gen() { rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['generation'])" 2>/dev/null; }
post() { curl -s -o "$RUNDIR/r.json" -w '%{http_code}' --unix-socket "$SOCK" -X POST -H 'content-type: application/json' "$@"; }

section "Start the daemon"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

section "a mutation with the CURRENT generation in If-Match succeeds"
G0=$(gen); info "active generation: $G0"
code=$(post -H "If-Match: \"$G0\"" -d '{"table":"main","prefix":"10.5.0.0/24","nextHop":"10.1.0.2"}' "http://x/v1/routes")
[ "$code" = 201 ] || [ "$code" = 200 ] && pass "writer A: route add with If-Match $G0 -> $code" || fail "writer A rejected: $code"
G1=$(gen); info "generation after A: $G1"
[ "${G1:-0}" -gt "${G0:-0}" ] && pass "the generation advanced ($G0 -> $G1)" || fail "generation did not advance"

section "a second writer holding the STALE generation is refused (412)"
code=$(post -H "If-Match: \"$G0\"" -d '{"table":"main","prefix":"10.6.0.0/24","nextHop":"10.1.0.2"}' "http://x/v1/routes")
[ "$code" = 412 ] && pass "writer B with the stale If-Match $G0 got 412 Precondition Failed" || fail "expected 412, got $code"
grep -qiE "generation|precondition" "$RUNDIR/r.json" && pass "the 412 body explains the generation mismatch" || fail "412 body unclear"
expect_noshow "the losing writer's route was NOT applied (no lost update)" "$SOCK" "10.6.0.0/24" -- show routes

section "the loser re-reads the current generation and retries successfully"
G1b=$(gen)
code=$(post -H "If-Match: \"$G1b\"" -d '{"table":"main","prefix":"10.6.0.0/24","nextHop":"10.1.0.2"}' "http://x/v1/routes")
[ "$code" = 201 ] || [ "$code" = 200 ] && pass "writer B retried with the fresh generation $G1b -> $code" || fail "retry rejected: $code"
expect_show "both writers' routes are now present" "$SOCK" "10.6.0.0/24" -- show routes
expect_show "and writer A's route is still there" "$SOCK" "10.5.0.0/24" -- show routes

section "a mutation with NO If-Match is unconditionally accepted (opt-in concurrency)"
code=$(post -d '{"table":"main","prefix":"10.7.0.0/24","nextHop":"10.1.0.2"}' "http://x/v1/routes")
[ "$code" = 201 ] || [ "$code" = 200 ] && pass "a no-If-Match mutation succeeds ($code)" || fail "no-If-Match mutation rejected: $code"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
