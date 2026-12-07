#!/usr/bin/env bash
# 92 — the atomic batch route API (POST /v1/routes:batch, the "ip -batch" use case). A
# batch of route changes is applied all-or-nothing in one commit: a good batch installs
# every route (including an ECMP one — the multipath must survive the batch path too), and
# a batch containing ONE bad route is rejected whole, leaving the table untouched.
#
#   hostA 10.0.0.10 ─ e92a teraplane e92b ─ hostB 10.9.0.2 (owns .20/.21/.22.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e92
SOCK="$RUNDIR/$T.sock"
J() { curl -s -o "$RUNDIR/resp.json" -w '%{http_code}' --unix-socket "$SOCK" "$@"; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.9.0.3/24 dev eth0   # second next-hop for a valid ECMP route
for n in 20 21 22; do innns $T-b ip addr add 10.$n.0.10/32 dev eth0; done
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing { table main { } neighbor 10.9.0.2 $BMAC; neighbor 10.9.0.3 $BMAC; }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "a good batch (including an ECMP route) applies all-or-nothing"
code=$(J -X POST -H 'content-type: application/json' -d '{
  "table":"main",
  "routes":[
    {"prefix":"10.20.0.0/24","nextHop":"10.9.0.2"},
    {"prefix":"10.21.0.0/24","nextHop":"10.9.0.2"},
    {"prefix":"10.22.0.0/24","nextHops":[{"nextHop":"10.9.0.2"},{"nextHop":"10.9.0.3"}]}
  ]}' "http://x/v1/routes:batch")
[ "$code" = 200 ] || [ "$code" = 201 ] && pass "POST /v1/routes:batch -> $code" || fail "batch rejected: $code"
sleep 0.3
expect_ping "batch route 10.20.0.10 forwards" $T-a 10.20.0.10
expect_ping "batch route 10.21.0.10 forwards" $T-a 10.21.0.10
expect_ping "batch route 10.22.0.10 forwards" $T-a 10.22.0.10
expect_show "all three batch routes are in the table" "$SOCK" "10.21.0.0/24" -- show routes

section "a batch with ONE bad route is rejected WHOLE (atomic; table untouched)"
before=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -c "10.2[0-9].0.0/24")
code=$(J -X POST -H 'content-type: application/json' -d '{
  "table":"main",
  "routes":[
    {"prefix":"10.30.0.0/24","nextHop":"10.9.0.2"},
    {"prefix":"not-a-prefix","nextHop":"10.9.0.2"}
  ]}' "http://x/v1/routes:batch")
[ "$code" = 400 ] && pass "the batch with a bad prefix is rejected (400)" || fail "expected 400, got $code"
sleep 0.3
expect_noshow "the good route from the failed batch did NOT leak in (atomic)" "$SOCK" "10.30.0.0/24" -- show routes
after=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -c "10.2[0-9].0.0/24")
[ "$before" -eq "$after" ] && pass "the existing routes are untouched by the failed batch ($before)" || fail "table changed by a failed batch ($before -> $after)"

section "replace mode swaps the whole static route set atomically"
code=$(J -X POST -H 'content-type: application/json' -d '{
  "table":"main","replace":true,
  "routes":[{"prefix":"10.40.0.0/24","nextHop":"10.9.0.2"}]}' "http://x/v1/routes:batch")
[ "$code" = 200 ] || [ "$code" = 201 ] && pass "replace batch -> $code" || fail "replace batch failed: $code"
sleep 0.3
expect_show   "the replacement route is present"        "$SOCK" "10.40.0.0/24" -- show routes
expect_noshow "the old routes were replaced out"        "$SOCK" "10.20.0.0/24" -- show routes
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
