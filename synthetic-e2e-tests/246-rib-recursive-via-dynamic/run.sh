#!/usr/bin/env bash
# 246 — recursive resolution where BOTH routes are dynamic. One agent (igp) injects the underlay to the
# next-hop's subnet, another (bgp) injects an overlay route whose next-hop lives in that subnet. teraplane
# must resolve the chain across sources (bgp -> igp -> connected), and when the IGP source withdraws its
# underlay the overlay route must go unresolved - and re-resolve when the underlay returns. This exercises
# cross-source recursion, the hardest reselection case.
#
#   hostA 10.0.0.10 ─ e246a teraplane e246b ─ nextB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e246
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

section "both the underlay and the overlay are injected by agents"
rc "$SOCK" rib register igp -distance 110 >/dev/null 2>&1
rc "$SOCK" rib register bgp -distance 20  >/dev/null 2>&1
rc "$SOCK" rib add igp 192.0.2.0/24 10.9.0.2   >/dev/null 2>&1   # underlay (dynamic)
rc "$SOCK" rib add bgp 10.20.0.0/24 192.0.2.1  >/dev/null 2>&1   # overlay, recursive via the underlay
sleep 0.5
expect_show "the overlay resolves via the off-link 192.0.2.1" "$SOCK" "192.0.2.1|selected: bgp" -- show route 10.20.0.5
expect_ping "traffic resolves the cross-source chain to 10.20.0.10" $T-a 10.20.0.10

section "the IGP source withdraws its underlay: the overlay unresolves"
rc "$SOCK" rib del igp 192.0.2.0/24 >/dev/null 2>&1
sleep 0.5
expect_noping "10.20.0.10 is unreachable while the recursive next-hop is unresolved" $T-a 10.20.0.10

section "the underlay returns: the overlay re-resolves (no manual re-push of the overlay)"
rc "$SOCK" rib add igp 192.0.2.0/24 10.9.0.2 >/dev/null 2>&1
sleep 0.5
expect_ping "10.20.0.10 is reachable again, purely from restoring the underlay" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
