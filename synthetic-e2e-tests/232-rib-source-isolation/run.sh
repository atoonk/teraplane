#!/usr/bin/env bash
# 232 — RIB source isolation. Flushing one route source must withdraw ONLY its routes and leave every
# other source's routes untouched, with per-source route counts staying accurate; re-registering a
# flushed source is a clean slate (no ghost routes resurrect). This guards the multi-speaker case (a BGP
# bridge and an OSPF bridge sharing the daemon).
#
#   hostA 10.0.0.10 ─ e232a teraplane e232b ─ nextB 10.9.0.2 (owns 10.20.0.10 + 10.21.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e232
SOCK="$RUNDIR/$T.sock"
routes_of() { rc "$SOCK" rib sources 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v s="$1" '$1==s{print $3+0}'; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0; innns $T-b ip addr add 10.21.0.10/24 dev eth0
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

section "two independent sources each inject a route"
rc "$SOCK" rib register bgp  -distance 20  >/dev/null 2>&1
rc "$SOCK" rib register ospf -distance 110 >/dev/null 2>&1
rc "$SOCK" rib add bgp  10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
rc "$SOCK" rib add ospf 10.21.0.0/24 10.9.0.2 >/dev/null 2>&1
sleep 0.4
expect_ping "bgp's route reaches 10.20.0.10"  $T-a 10.20.0.10
expect_ping "ospf's route reaches 10.21.0.10" $T-a 10.21.0.10
[ "$(routes_of bgp)" = 1 ] && [ "$(routes_of ospf)" = 1 ] && pass "each source reports 1 route" || fail "wrong per-source route counts (bgp=$(routes_of bgp) ospf=$(routes_of ospf))"

section "flushing bgp withdraws ONLY bgp's route"
expect_ok     "flush source bgp" rc "$SOCK" rib flush bgp
sleep 0.4
expect_noshow "bgp is gone from rib sources" "$SOCK" "bgp" -- rib sources
expect_noping "bgp's route (10.20.0.10) is withdrawn" $T-a 10.20.0.10
expect_ping   "ospf's route (10.21.0.10) is UNAFFECTED" $T-a 10.21.0.10
[ "$(routes_of ospf)" = 1 ] && pass "ospf still reports its 1 route" || fail "ospf route count changed by bgp's flush ($(routes_of ospf))"

section "re-registering bgp is a clean slate (no ghost route)"
expect_ok     "re-register bgp" rc "$SOCK" rib register bgp -distance 20
[ "$(routes_of bgp)" = 0 ] && pass "re-registered bgp has 0 routes (clean slate)" || fail "a ghost route resurrected ($(routes_of bgp))"
expect_noping "10.20.0.10 is still unreachable after re-register" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
