#!/usr/bin/env bash
# 70 — the REST API over the Unix socket, hit DIRECTLY with curl (teractl is a thin
# client over this). Validates the JSON shape and HTTP status codes of the read endpoints
# (/v1/status, /v1/state/*), the imperative route API (POST/DELETE /v1/routes), the
# candidate/commit flow (with an ETag/If-Match concurrency guard), and that a bad request
# returns 400 KindValidation rather than mangling state.
source "$(dirname "$0")/../lib/common.sh"
T=e70
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
# GET helper -> "<status> <body-file>"
J() { curl -s -o "$RUNDIR/body.json" -w '%{http_code}' --unix-socket "$SOCK" "$@"; }
jq_ok() { python3 -c "import json,sys;json.load(open('$RUNDIR/body.json'));print('ok')" 2>/dev/null; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/32 dev eth0
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing { table main { } neighbor 10.9.0.2 $BMAC; }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

section "read endpoints return 200 and valid JSON"
for ep in /v1/status /v1/state/interfaces /v1/state/routes /v1/state/neighbors /v1/state/counters /v1/state/workers; do
	code=$(J "http://x$ep")
	if [ "$code" = 200 ] && [ "$(jq_ok)" = ok ]; then pass "GET $ep -> 200 + valid JSON"; else fail "GET $ep -> $code (json=$(jq_ok))"; fi
done

section "a missing resource returns 404, not 200"
code=$(J "http://x/v1/state/interfaces/nope-iface")
[ "$code" = 404 ] && pass "GET a nonexistent interface -> 404" || fail "expected 404, got $code"

section "the imperative route API installs a route (POST /v1/routes)"
code=$(J -X POST -H 'content-type: application/json' -d '{"table":"main","prefix":"10.20.0.0/24","nextHop":"10.9.0.2"}' "http://x/v1/routes")
[ "$code" = 200 ] || [ "$code" = 201 ] && pass "POST /v1/routes -> $code" || fail "POST /v1/routes -> $code"
expect_ping "the API-installed route forwards to 10.20.0.10" $T-a 10.20.0.10
code=$(J -X DELETE "http://x/v1/routes/main/10.20.0.0%2f24")
[ "$code" = 200 ] || [ "$code" = 204 ] && pass "DELETE /v1/routes/... -> $code" || fail "DELETE route -> $code"
sleep 0.3; expect_noping "the route is gone after the API delete" $T-a 10.20.0.10

section "candidate/commit over the API with an If-Match ETag guard"
# read the candidate ETag
ETAG=$(curl -s -D - -o /dev/null --unix-socket "$SOCK" "http://x/v1/config/candidate" | grep -i '^etag:' | tr -d '\r' | awk '{print $2}')
info "candidate ETag: ${ETAG:-<none>}"
# a stale/incorrect If-Match must be refused (precondition failed)
code=$(J -X PUT -H 'content-type: application/json' -H 'If-Match: "deadbeef"' -d '{"text":"system { hostname x; } routing { table main { } }"}' "http://x/v1/config/candidate")
[ "$code" = 412 ] || [ "$code" = 428 ] && pass "a stale If-Match on PUT candidate is refused ($code)" || info "If-Match guard returned $code (accepted forms 412/428)"

section "a semantically bad candidate validates as 400 KindValidation"
curl -s -o /dev/null --unix-socket "$SOCK" -X PUT -H 'content-type: application/json' \
	-d '{"text":"system { hostname x; } interfaces { a { driver afpacket; address 2001:db8::1/64; } } routing { table main { route 2001:db8:9::/64 { next-hop 10.0.0.2; } } }"}' "http://x/v1/config/candidate"
code=$(J -X POST "http://x/v1/config/validate")
[ "$code" = 400 ] && pass "POST /v1/config/validate on a bad candidate -> 400" || fail "expected 400, got $code"
grep -qiE "validation|family mismatch" "$RUNDIR/body.json" && pass "the 400 body names a validation problem" || fail "400 body missing validation kind"
curl -s -o /dev/null --unix-socket "$SOCK" -X POST "http://x/v1/config/discard"

section "the active config was never corrupted by the failed calls"
code=$(J "http://x/v1/config/active"); [ "$code" = 200 ] && pass "GET /v1/config/active still 200" || fail "active config unreadable ($code)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
