#!/usr/bin/env bash
# 241 — RIB flap convergence. Rapidly adding and withdrawing the same route must always converge to the
# correct FINAL state - a fast flap must not leave a stuck route (installed after a final withdraw) or a
# missing one (absent after a final add). Incremental reconcile that reuses prior installed state is
# exactly where flapping bugs hide, so this pins convergence in both directions.
#
#   hostA 10.0.0.10 ─ e241a teraplane e241b ─ nextB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e241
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
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1

section "flap ending on WITHDRAW: converges to no-route"
for k in $(seq 1 25); do rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1; rc "$SOCK" rib del bgp 10.20.0.0/24 >/dev/null 2>&1; done
sleep 0.4
expect_show   "show route is no-route after a flap ending on withdraw" "$SOCK" "no-route|no match" -- show route 10.20.0.5
expect_noping "10.20.0.10 is unreachable (no stuck route)" $T-a 10.20.0.10

section "a single add converges UP: reachable"
rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
sleep 0.4
expect_ping "10.20.0.10 is reachable after adding it back" $T-a 10.20.0.10

section "flap ending on ADD: converges to reachable"
for k in $(seq 1 25); do rc "$SOCK" rib del bgp 10.20.0.0/24 >/dev/null 2>&1; rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1; done
sleep 0.4
expect_show "show route selects the route after a flap ending on add" "$SOCK" "selected: bgp" -- show route 10.20.0.5
expect_ping "10.20.0.10 is reachable (no missing route)" $T-a 10.20.0.10

section "a single withdraw converges DOWN: no-route"
rc "$SOCK" rib del bgp 10.20.0.0/24 >/dev/null 2>&1
sleep 0.4
expect_noping "10.20.0.10 is unreachable after the final withdraw" $T-a 10.20.0.10
[ "$(rc "$SOCK" rib sources 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="bgp"{print $3+0}')" = 0 ] && pass "the source reports 0 routes (no leaked candidate)" || fail "a candidate leaked after flapping"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
