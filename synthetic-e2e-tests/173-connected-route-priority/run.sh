#!/usr/bin/env bash
# 173 — how a static route interacts with a directly-connected route. Two rules combine:
#   - Longest-prefix wins FIRST: a more-specific static /32 inside a connected /24 IS used, so that
#     one host can be redirected elsewhere even though the /24 is connected.
#   - For the SAME prefix, admin distance breaks the tie: a static /24 (distance 1) cannot override
#     the connected /24 (distance 0); the connected route stays selected and the static is shadowed.
# Together: you can steer a single host off a connected subnet, but you cannot hijack the whole
# subnet with a same-prefix static. This pins that precedence.
#
#   hostA 10.0.0.10 ─ e173a teraplane ├─ e173b ─ hostB 10.1.0.10 (connected 10.1.0.0/24)
#                                 └─ e173c ─ hostC 10.2.0.10 (also owns 10.1.0.55)
source "$(dirname "$0")/../lib/common.sh"
T=e173
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.1.0.10/24 dev eth0; innns $T-b ip route add default via 10.1.0.1
innns $T-c ip addr add 10.2.0.10/24 dev eth0; innns $T-c ip route add default via 10.2.0.1
innns $T-c ip addr add 10.1.0.55/24 dev eth0   # hostC also answers for the /32-redirected host
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
    ${T}c { driver afpacket; address 10.2.0.1/24; }
}
routing {
    table main {
        route 10.1.0.0/24  { next-hop 10.2.0.10; }
        route 10.1.0.55/32 { next-hop 10.2.0.10; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for h in a b c; do innns $T-$h ping -c1 -W1 10.$( [ $h = a ] && echo 0 || ([ $h = b ] && echo 1 || echo 2) ).0.1 >/dev/null 2>&1; done

section "same-prefix static does NOT override the connected /24 (distance breaks the tie)"
expect_show "the connected route is selected for 10.1.0.0/24, the static shadowed" "$SOCK" "connected|distance 0|dev ${T}b" -- show route 10.1.0.10
expect_ping "hostA -> hostB (10.1.0.10) reaches the CONNECTED interface, not the static next-hop" $T-a 10.1.0.10
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "icmp" "$CAP"
innns $T-a ping -c2 -i0.3 -W2 10.1.0.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "the traffic egressed the connected port e173b to hostB" "$CAP" "10\.0\.0\.10 > 10\.1\.0\.10"

section "the more-specific /32 static DOES win (longest-prefix beats connected)"
expect_show "show route 10.1.0.55 selects the /32 static via 10.2.0.10" "$SOCK" "10.2.0.10|dev ${T}c" -- show route 10.1.0.55
expect_ping "hostA -> 10.1.0.55 is redirected to hostC via the /32 static" $T-a 10.1.0.55
CAP2="$RUNDIR/c.pcap"; capture $T-c eth0 "icmp" "$CAP2"
innns $T-a ping -c2 -i0.3 -W2 10.1.0.55 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "the /32 traffic egressed e173c toward hostC, not the connected e173b" "$CAP2" "10\.0\.0\.10 > 10\.1\.0\.55"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
