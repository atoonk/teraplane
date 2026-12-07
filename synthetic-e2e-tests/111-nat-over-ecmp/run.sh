#!/usr/bin/env bash
# 111 — NAT composed with ECMP. An inside host's flows are masqueraded to one external
# address AND load-shared over TWO WAN uplinks (equal-cost default route). The masqueraded
# frames must spread across both uplinks, and a round trip must still complete (the NAT
# session un-translates the return regardless of which uplink it took). A dual-homed edge.
#
#   inside 10.0.0.10 ─ e111i (nat inside) teraplane ┬ e111a ─ 10.1.0.2 ┐
#                                               └ e111b ─ 10.2.0.2 ┴ wan (owns 203.0.113.2)
#   masquerade 10.0.0.0/24 -> 198.51.100.1 ; default route ECMP via .1/.2
source "$(dirname "$0")/../lib/common.sh"
T=e111
SOCK="$RUNDIR/$T.sock"

section "Topology (one inside host, two WAN uplinks to a dual-homed wan)"
nsadd $T-in; nsadd $T-wan
vlink ${T}i $T-in eth0
# wan is dual-homed: eth0 <-> e111a, eth1 <-> e111b
vlink ${T}a $T-wan eth0
ip link add ${T}b type veth peer name ${T}b-p 2>/dev/null; _LINK+=(${T}b)
ip link set ${T}b-p netns $T-wan name eth1
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; innns $T-wan ethtool -K eth1 tx off rx off >/dev/null 2>&1
ip link set ${T}b up; innns $T-wan ip link set eth1 up
innns $T-in ip addr add 10.0.0.10/24 dev eth0; innns $T-in ip route add default via 10.0.0.1
innns $T-wan ip addr add 10.1.0.2/24 dev eth0; innns $T-wan ip addr add 10.2.0.2/24 dev eth1
innns $T-wan ip addr add 203.0.113.2/32 dev eth0
innns $T-wan ip route add 198.51.100.1/32 via 10.1.0.1   # return path for the masq address
WMAC0=$(innns $T-wan cat /sys/class/net/eth0/address); WMAC1=$(innns $T-wan cat /sys/class/net/eth1/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24;  nat inside; }
    ${T}a { driver afpacket; address 10.1.0.1/24;  nat outside; }
    ${T}b { driver afpacket; address 10.2.0.1/24;  nat outside; }
}
routing {
    table main { route 203.0.113.0/24 { next-hop 10.1.0.2; next-hop 10.2.0.2; } }
    neighbor 10.1.0.2 $WMAC0; neighbor 10.2.0.2 $WMAC1;
}
nat { masquerade lan { from 10.0.0.0/24; to 198.51.100.1; } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
IMAC=$(cat /sys/class/net/${T}i/address)

section "masqueraded flows spread across BOTH uplinks"
ip netns exec $T-wan tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/u1.pcap" "udp and src host 198.51.100.1" >/dev/null 2>&1 & Q1=$!; _PIDS+=("$Q1")
ip netns exec $T-wan tcpdump -i eth1 -n --immediate-mode -w "$RUNDIR/u2.pcap" "udp and src host 198.51.100.1" >/dev/null 2>&1 & Q2=$!; _PIDS+=("$Q2")
sleep 0.5
innns $T-in python3 -c "from scapy.all import Ether,IP,UDP,Raw,sendp
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=20000+i,dport=9999)/Raw(b'x') for i in range(60)], iface='eth0', verbose=0)" 2>/dev/null
sleep 0.5
kill $Q1 $Q2 2>/dev/null; wait $Q1 $Q2 2>/dev/null
n1=$(tcpdump -n -r "$RUNDIR/u1.pcap" 2>/dev/null | grep -c "198.51.100.1")
n2=$(tcpdump -n -r "$RUNDIR/u2.pcap" 2>/dev/null | grep -c "198.51.100.1")
info "uplink A=$n1  uplink B=$n2 (masqueraded flows)"
[ "$n1" -ge 1 ] && [ "$n2" -ge 1 ] && pass "masqueraded traffic load-shared across both uplinks ($n1/$n2)" || fail "not spread over ECMP ($n1/$n2)"
tot=$((n1+n2)); [ "$tot" -ge 55 ] && pass "≈all 60 flows egressed as the masq address 198.51.100.1" || fail "only $tot masqueraded"

section "a full round trip still completes (session un-NATs the return)"
http_server $T-wan 203.0.113.2 80 "wan"
innns $T-wan ping -c1 -W1 10.1.0.1 >/dev/null 2>&1
expect_http "inside -> 203.0.113.2:80 over the NAT+ECMP edge" $T-in "http://203.0.113.2/"

section "show"
expect_show "show nat has the masquerade"     "$SOCK" "lan|198.51.100.1" -- show nat
expect_show "the route is ECMP over both uplinks" "$SOCK" "10.1.0.2, 10.2.0.2|ecmp" -- show routes
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
