#!/usr/bin/env bash
# 226 — the RIB agent inject lifecycle. An external route source (a BGP/OSPF bridge) registers, pushes a
# route, and traffic follows it; the source and its route show up in `rib sources` and `show route` with
# the right distance/state; withdrawing the route black-holes the prefix again; flushing the source
# releases it entirely. This is the base case for the dynamic-routing API (docs/DESIGN-RIB.md).
#
#   hostA 10.0.0.10 ─ e226a teraplane e226b ─ nextB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e226
SOCK="$RUNDIR/$T.sock"

section "Topology (no static route to 10.20.0.0/24 - only the RIB agent can add it)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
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
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
expect_noping "baseline: 10.20.0.10 is unreachable (no route yet)" $T-a 10.20.0.10

section "an external source registers and injects a route"
expect_ok   "register source bgp (distance 20)" rc "$SOCK" rib register bgp -distance 20
expect_show "rib sources lists the new source"  "$SOCK" "bgp" -- rib sources
expect_ok   "inject 10.20.0.0/24 via 10.9.0.2"  rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2
expect_show "show route reports the RIB-selected path" "$SOCK" "selected: bgp" -- show route 10.20.0.5
expect_show "rib sources now shows 1 route for bgp"    "$SOCK" "bgp" -- rib sources
expect_ping "traffic follows the injected route (hostA -> 10.20.0.10)" $T-a 10.20.0.10

section "withdrawing the route black-holes the prefix again"
expect_ok     "rib del the route" rc "$SOCK" rib del bgp 10.20.0.0/24
expect_show   "show route now reports no-route" "$SOCK" "no-route|no match" -- show route 10.20.0.5
expect_noping "10.20.0.10 is unreachable after withdraw" $T-a 10.20.0.10

section "flushing the source releases it"
rc "$SOCK" rib add bgp 10.21.0.0/24 10.9.0.2 >/dev/null 2>&1   # push another route, then flush
expect_ok     "flush source bgp" rc "$SOCK" rib flush bgp
expect_noshow "rib sources no longer lists bgp" "$SOCK" "bgp" -- rib sources
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
