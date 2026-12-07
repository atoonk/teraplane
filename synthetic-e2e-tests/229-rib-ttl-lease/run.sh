#!/usr/bin/env bash
# 229 — the RIB agent TTL lease (dead-agent cleanup). A source registered with a TTL must have ALL its
# routes withdrawn if it stops refreshing - a crashed BGP bridge cannot leave stale routes behind. A
# source that keeps refreshing (any write refreshes the lease) keeps its routes. This pins both: an
# unrefreshed lease expires and withdraws; a refreshed lease survives past its original deadline.
#
#   hostA 10.0.0.10 ─ e229a teraplane e229b ─ nextB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e229
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
    }
    neighbor 10.9.0.2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "A. an unrefreshed lease expires and withdraws the routes (dead agent)"
rc "$SOCK" rib register bgp -ttl 4s >/dev/null 2>&1
rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
_lease_visible() { rc "$SOCK" rib sources 2>/dev/null | grep -qE "4s|bgp"; }
wait_for 10 _lease_visible
expect_show "rib sources shows a TTL lease for bgp" "$SOCK" "4s|bgp" -- rib sources
expect_ping "the injected route works while the lease is fresh" $T-a 10.20.0.10
info "not refreshing - waiting out the 4s lease ..."
# Expiry is an event that HAPPENS, so poll for it: the 4s lease plus a fixed 3s
# margin was really "4s plus however long this box needs", and the margin is the
# part that flakes.
_lease_expired() { rc "$SOCK" show route 10.20.0.5 2>/dev/null | grep -qE "no-route|no match"; }
wait_for 20 _lease_expired
info "lease expiry observed after ${WAIT_ELAPSED_MS}ms"
expect_show   "show route reports no-route after the lease expired" "$SOCK" "no-route|no match" -- show route 10.20.0.5
expect_noping "10.20.0.10 is unreachable - the dead agent's route was withdrawn" $T-a 10.20.0.10

section "B. a refreshed lease keeps the routes alive past the original deadline"
rc "$SOCK" rib register web -ttl 4s >/dev/null 2>&1
rc "$SOCK" rib add web 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
# refresh every ~1.5s for ~7s (well past the original 4s deadline); each write refreshes the lease
end=$((SECONDS+7))
while [ $SECONDS -lt $end ]; do sleep 1.5; rc "$SOCK" rib add web 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1; done
expect_show "show route still selects the refreshed route" "$SOCK" "selected: web" -- show route 10.20.0.5
expect_ping "the refreshed route still works past its original deadline" $T-a 10.20.0.10

section "and it too expires once refreshing stops"
info "stopping refresh - waiting out the lease ..."
_web_expired() { rc "$SOCK" show route 10.20.0.5 2>/dev/null | grep -qE "no-route|no match"; }
wait_for 20 _web_expired
info "withdrawal observed after ${WAIT_ELAPSED_MS}ms"
expect_noping "the route is withdrawn once the refreshing stops" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
