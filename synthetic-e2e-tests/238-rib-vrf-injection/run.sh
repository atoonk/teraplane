#!/usr/bin/env bash
# 238 — RIB agent routes into VRF tables. An agent can target a specific routing table with `-table`, and
# a route injected into one VRF must be scoped to it: visible and forwarding in that table, invisible in
# another. This pins per-VRF dynamic routing and isolation (a BGP speaker feeding customer VRFs).
#
#   hostR 10.10.0.10 (table red)  ─ e238r teraplane e238n ─ nextR 10.11.0.2 (owns 10.50.0.10, table red)
#   hostM 10.30.0.10 (table main) ─ e238m teraplane
source "$(dirname "$0")/../lib/common.sh"
T=e238
SOCK="$RUNDIR/$T.sock"

section "Topology (a red VRF and the main table)"
nsadd $T-r; nsadd $T-n; nsadd $T-m
vlink ${T}r $T-r eth0; vlink ${T}n $T-n eth0; vlink ${T}m $T-m eth0
innns $T-r ip addr add 10.10.0.10/24 dev eth0; innns $T-r ip route add default via 10.10.0.1
innns $T-n ip addr add 10.11.0.2/24 dev eth0; innns $T-n ip route add default via 10.11.0.1; innns $T-n ip addr add 10.50.0.10/24 dev eth0
innns $T-m ip addr add 10.30.0.10/24 dev eth0; innns $T-m ip route add default via 10.30.0.1
MN=$(innns $T-n cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}r { driver afpacket; table red;  address 10.10.0.1/24; }
    ${T}n { driver afpacket; table red;  address 10.11.0.1/24; }
    ${T}m { driver afpacket; table main; address 10.30.0.1/24; }
}
routing {
    table red {
    }
    table main {
    }
    neighbor 10.11.0.2 $MN;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.10.0.1 >/dev/null 2>&1; innns $T-m ping -c1 -W1 10.30.0.1 >/dev/null 2>&1

section "inject a route into the red VRF only"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
expect_ok   "inject 10.50.0.0/24 via 10.11.0.2 into table red" rc "$SOCK" rib add bgp 10.50.0.0/24 10.11.0.2 -table red
sleep 0.4
expect_show   "the route is in the red table"       "$SOCK" "10.50.0.0/24" -- show routes -table red
expect_noshow "the route is NOT in the main table"  "$SOCK" "10.50.0.0/24" -- show routes -table main

section "the route forwards in red but is isolated from main"
expect_ping   "red customer reaches 10.50.0.10 via the injected route" $T-r 10.50.0.10
expect_noping "main customer canNOT reach 10.50.0.10 (VRF isolation)"   $T-m 10.50.0.10

section "withdrawing it clears the red table only"
expect_ok     "rib del the red route" rc "$SOCK" rib del bgp 10.50.0.0/24 -table red
sleep 0.4
expect_noping "red customer can no longer reach 10.50.0.10" $T-r 10.50.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
