#!/usr/bin/env bash
# 231 — recursive next-hop resolution (a BGP next-hop reachable only via an IGP route). An agent injects
# 10.20.0.0/24 via 192.0.2.1, and 192.0.2.1 is not on-link - it is reachable through a separate route to
# 192.0.2.0/24 via 10.9.0.2. teraplane must resolve the chain (10.20/24 -> 192.0.2.1 -> 192.0.2.0/24 ->
# 10.9.0.2) and forward. When the underlay route disappears the recursive route must go UNRESOLVED (not
# stale/black-hole), and it must re-resolve when the underlay returns.
#
#   hostA 10.0.0.10 ─ e231a teraplane e231b ─ nextB 10.9.0.2 (owns 10.20.0.10)   [192.0.2.0/24 via 10.9.0.2]
source "$(dirname "$0")/../lib/common.sh"
T=e231
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology (an underlay route to 192.0.2.0/24; the agent's next-hop lives there)"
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
        route 192.0.2.0/24 { next-hop 10.9.0.2; }
    }
    neighbor 10.9.0.2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "the agent injects a route whose next-hop resolves recursively"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
expect_ok   "inject 10.20.0.0/24 via the off-link 192.0.2.1" rc "$SOCK" rib add bgp 10.20.0.0/24 192.0.2.1
sleep 0.4
expect_show "show route selects the bgp route via 192.0.2.1" "$SOCK" "192.0.2.1|selected: bgp" -- show route 10.20.0.5
expect_ping "traffic resolves the chain and reaches 10.20.0.10" $T-a 10.20.0.10

section "remove the underlay: the recursive route goes UNRESOLVED (not a stale black-hole)"
rc "$SOCK" delete routing table main route 192.0.2.0/24 >/dev/null 2>&1
expect_ok     "commit the underlay removal" rc "$SOCK" commit
sleep 0.5
expect_show   "show route shows the recursive route as unresolved / no-route" "$SOCK" "unresolved|no-route|no match" -- show route 10.20.0.5
expect_noping "10.20.0.10 is unreachable while the next-hop is unresolved" $T-a 10.20.0.10

section "restore the underlay: the recursive route re-resolves"
rc "$SOCK" set routing table main route 192.0.2.0/24 next-hop 10.9.0.2 >/dev/null 2>&1
expect_ok   "commit the underlay restore" rc "$SOCK" commit
sleep 0.5
expect_ping "traffic reaches 10.20.0.10 again (re-resolved)" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
