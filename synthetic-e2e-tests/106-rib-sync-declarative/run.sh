#!/usr/bin/env bash
# 106 — the RIB declarative sync endpoint (POST /v1/rib/sources/{name}/routes:sync), the
# level-triggered interface an external speaker (exabgp/gobgp bridge) uses. A `:sync`
# declares the FULL set for a source; the daemon diffs and WITHDRAWS anything no longer
# present — unlike the incremental add (which only adds/replaces). An empty :sync withdraws
# everything AND refreshes the lease (so a re-sync recovers a bridge that lost state).
#
#   hostA 10.0.0.10 ─ e106a teraplane e106b ─ hostB 10.9.0.2 (owns 10.20/10.21/10.22.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e106
SOCK="$RUNDIR/$T.sock"
sync() { curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" -X POST -H 'content-type: application/json' -d "$1" "http://x/v1/rib/sources/bgp/routes:sync"; }
have() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "$1"; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
for n in 20 21 22; do innns $T-b ip addr add 10.$n.0.10/32 dev eth0; done
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing { table main { } neighbor 10.9.0.2 $BMAC; }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1

section "a :sync installs the declared set"
code=$(sync '{"routes":[
  {"table":"main","prefix":"10.20.0.0/24","nextHop":"10.9.0.2"},
  {"table":"main","prefix":"10.21.0.0/24","nextHop":"10.9.0.2"},
  {"table":"main","prefix":"10.22.0.0/24","nextHop":"10.9.0.2"}]}')
[ "$code" = 200 ] && pass "POST routes:sync -> 200" || fail "sync failed: $code"
sleep 0.3
expect_ping "10.20.0.10 reachable via the synced route" $T-a 10.20.0.10
have "10.21.0.0/24" && pass "10.21.0.0/24 is installed" || fail "10.21 missing"
have "10.22.0.0/24" && pass "10.22.0.0/24 is installed" || fail "10.22 missing"

section "a second :sync with fewer prefixes WITHDRAWS the dropped one (diff)"
code=$(sync '{"routes":[
  {"table":"main","prefix":"10.20.0.0/24","nextHop":"10.9.0.2"},
  {"table":"main","prefix":"10.21.0.0/24","nextHop":"10.9.0.2"}]}')
[ "$code" = 200 ] && pass "the reduced :sync -> 200" || fail "reduced sync failed: $code"
sleep 0.3
have "10.22.0.0/24" && fail "10.22 was NOT withdrawn by the diff" || pass "10.22.0.0/24 was withdrawn (level-triggered diff)"
expect_ping   "10.20.0.10 still reachable (kept in the set)" $T-a 10.20.0.10
expect_noping "10.22.0.10 is now unreachable (withdrawn)"     $T-a 10.22.0.10

section "contrast: incremental add does NOT withdraw the others"
rc "$SOCK" rib add bgp 10.23.0.0/24 10.9.0.2 >/dev/null 2>&1; sleep 0.3
have "10.20.0.0/24" && have "10.21.0.0/24" && have "10.23.0.0/24" && pass "an incremental add left the existing routes in place (add != sync)" || fail "incremental add disturbed the set"

section "an empty :sync withdraws everything the source pushed (and refreshes the lease)"
code=$(sync '{"routes":[]}')
[ "$code" = 200 ] && pass "empty :sync -> 200" || fail "empty sync failed: $code"
sleep 0.3
have "10.2[0-3].0.0/24" && fail "some bgp routes survived an empty sync" || pass "all bgp routes withdrawn by the empty :sync"
expect_show "the source is still registered after the empty sync (lease refreshed)" "$SOCK" "bgp" -- rib sources
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
