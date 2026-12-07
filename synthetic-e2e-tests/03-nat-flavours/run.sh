#!/usr/bin/env bash
# 03 — NAT: static-nat (1:1), port-forward (DNAT), masquerade (PAT), and the
# local-destination exclusion. Verifies the translated source/destination on the
# wire (tcpdump) and the session table, for all flavours.
#
#   inside1 10.0.0.10 ┐
#   inside2 10.0.0.11 ┤ e03i (10.0.0.1, nat inside) teraplane e03o (203.0.113.1/30, nat outside) ┤ wan 203.0.113.2
#
#   static-nat host10 : 10.0.0.10 <-> 198.51.100.10
#   port-forward web  : 203.0.113.1:8080 -> 10.0.0.11:80
#   masquerade lan    : 10.0.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e03
SOCK="$RUNDIR/$T.sock"

section "Topology (two inside hosts, one wan host)"
nsadd $T-i1; nsadd $T-i2; nsadd $T-wan
vlink ${T}i1 $T-i1 eth0
vlink ${T}i2 $T-i2 eth0
vlink ${T}o  $T-wan eth0
# teraplane's inside is a bridge of the two inside veths? No — keep it simple: two
# separate inside ports on the same subnet is awkward; instead give each inside
# host its own /24-in-the-same-subnet via a small bridge in the root netns.
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br)
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link set ${T}br up
ip link add ${T}i type veth peer name ${T}ibr; _LINK+=(${T}i)
ip link set ${T}ibr master ${T}br up
ip link set ${T}i up
ethtool -K ${T}i tx off rx off >/dev/null 2>&1; ethtool -K ${T}ibr tx off rx off >/dev/null 2>&1
# move the two inside host veths onto the bridge instead of teraplane
ip link set ${T}i1 master ${T}br up
ip link set ${T}i2 master ${T}br up

innns $T-i1 ip addr add 10.0.0.10/24 dev eth0
innns $T-i1 ip route add default via 10.0.0.1
innns $T-i2 ip addr add 10.0.0.11/24 dev eth0
innns $T-i2 ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
# the NAT external block is routed to the router from the wan side
innns $T-wan ip route add 198.51.100.0/24 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24;    nat inside;  }
    ${T}o { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat {
    static-nat host10 { internal 10.0.0.10; external 198.51.100.10; }
    port-forward web  { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.11 port 80; }
    masquerade lan    { from 10.0.0.0/24; to 203.0.113.1; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Outbound NAT source selection (static-nat wins over masquerade)"
# inside1 (10.0.0.10) has a 1:1 static-nat -> egresses as 198.51.100.10.
# inside2 (10.0.0.11) has none -> masqueraded to the interface IP 203.0.113.1.
CAP="$RUNDIR/wan.pcap"
capture $T-wan eth0 "icmp" "$CAP"
_ping $T-i1 "" 203.0.113.2 >/dev/null 2>&1
_ping $T-i2 "" 203.0.113.2 >/dev/null 2>&1
stop_capture
expect_ping "inside1 -> wan (v4, ICMP through NAT)" $T-i1 203.0.113.2
expect_ping "inside2 -> wan (v4, ICMP through NAT)" $T-i2 203.0.113.2
pcap_has  "inside1 egresses as its 1:1 external 198.51.100.10" "$CAP" "198\.51\.100\.10 > 203\.0\.113\.2: ICMP echo request"
pcap_has  "inside2 egresses masqueraded as 203.0.113.1"        "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2: ICMP echo request"
pcap_lacks "no private 10.0.0.x source leaks to the wan"       "$CAP" "10\.0\.0\.1[01] >"

section "static-nat 1:1 inbound (wan reaches the external, delivered inside)"
expect_ping "wan -> 198.51.100.10 reaches inside1 (DNAT 1:1)" $T-wan 198.51.100.10

section "port-forward (DNAT): 203.0.113.1:8080 -> inside2:80"
http_server $T-i2 10.0.0.11 80
expect_http "wan curl 203.0.113.1:8080 hits inside2:80" $T-wan "http://203.0.113.1:8080/"
expect_tcp_refused "wan -> 203.0.113.1:9999 (no rule)" $T-wan 203.0.113.1 9999

section "Bug-2 regression: pinging the gateway is NOT masqueraded"
expect_ping "inside1 -> gateway 10.0.0.1" $T-i1 10.0.0.1

section "show nat / show nat sessions"
expect_show "show nat lists the masquerade rule" "$SOCK" "lan|masquerade" -- show nat
expect_show "show nat lists static-nat"          "$SOCK" "host10|static" -- show nat
expect_show "session: inside1 flow present"      "$SOCK" "10.0.0.1[01]" -- show nat sessions
# the gateway ping must NOT create a masquerade session (remote = the gateway)
expect_noshow "no NAT session for the gateway"   "$SOCK" "10.0.0.1:0|10.0.0.1 " -- show nat sessions

finish
