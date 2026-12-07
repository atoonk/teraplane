#!/usr/bin/env bash
# 158 — all three NAT flavours on ONE box at once, each selecting the right inside host. A server
# gets a 1:1 static-nat to a public address; a web host is published by an inbound port-forward; and
# everyone else is masqueraded to the WAN address. The masquerade `from` prefix covers the static
# host too, so this also checks precedence: static-nat wins over masquerade for that host's outbound
# (it egresses as its own public IP, not the shared one). Scenarios 76/58/03 covered each flavour
# alone; this pins that they compose without cross-talk.
#
#   srv1 10.0.0.10 (static 1:1 -> 198.51.100.10) ┐
#   web  10.0.0.20 (port-forward :8080 -> :80)   ┼ e158i (nat inside) teraplane e158w (nat outside 203.0.113.1) ─ W 203.0.113.2
#   cli  10.0.0.30 (masquerade -> 203.0.113.1)   ┘
source "$(dirname "$0")/../lib/common.sh"
T=e158
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-s; nsadd $T-web; nsadd $T-cli; nsadd $T-w
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}i type veth peer name ${T}ip; _LINK+=(${T}i)
ip link set ${T}ip master ${T}br up; ip link set ${T}i up
ethtool -K ${T}i tx off rx off >/dev/null 2>&1; ethtool -K ${T}ip tx off rx off >/dev/null 2>&1
for pair in "s:10" "web:20" "cli:30"; do
	ns=${pair%%:*}; ip=${pair#*:}
	vlink ${T}p$ip $T-$ns eth0; ip link set ${T}p$ip master ${T}br up
	innns $T-$ns ip addr add 10.0.0.$ip/24 dev eth0; innns $T-$ns ip route add default via 10.0.0.1
done
vlink ${T}w $T-w eth0
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
innns $T-w ip route add 198.51.100.0/24 via 203.0.113.1   # the WAN reaches the static public range via teraplane
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i {
        driver afpacket;
        address 10.0.0.1/24;
        nat inside;
    }
    ${T}w {
        driver afpacket;
        address 203.0.113.1/30;
        nat outside;
    }
}
nat {
    static-nat srv1 {
        internal 10.0.0.10;
        external 198.51.100.10;
    }
    port-forward web {
        protocol tcp;
        external 203.0.113.1 port 8080;
        internal 10.0.0.20 port 80;
    }
    masquerade lan {
        from 10.0.0.0/24;
        to 203.0.113.1;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-s   10.0.0.10 80 "srv1"
http_server $T-web 10.0.0.20 80 "webhost"
http_server $T-w   203.0.113.2 80 "wan"
for h in s web cli; do innns $T-$h ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; done
IMAC=$(cat /sys/class/net/${T}i/address)

section "the static-nat host egresses as its OWN public IP (static wins over masquerade)"
CAP="$RUNDIR/s.pcap"; capture $T-w eth0 "icmp" "$CAP"
innns $T-s ping -c2 -i0.3 -W2 203.0.113.2 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has  "srv1 is sourced as 198.51.100.10 (static 1:1, not masqueraded)" "$CAP" "198\.51\.100\.10 > 203\.0\.113\.2"
pcap_lacks "srv1 did NOT use the masquerade address"                       "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2"

section "the masqueraded client egresses as the shared WAN address"
CAP2="$RUNDIR/c.pcap"; capture $T-w eth0 "icmp" "$CAP2"
innns $T-cli ping -c2 -i0.3 -W2 203.0.113.2 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "the client is masqueraded to 203.0.113.1" "$CAP2" "203\.0\.113\.1 > 203\.0\.113\.2"

section "inbound: each published path reaches the right host"
expect_http "WAN -> 198.51.100.10 (static DNAT) reaches srv1"          $T-w "http://198.51.100.10/"
expect_http "WAN -> 203.0.113.1:8080 (port-forward) reaches web:80"    $T-w "http://203.0.113.1:8080/"
if innns $T-w nc -w3 -z 203.0.113.1 80 >/dev/null 2>&1; then fail "WAN -> 203.0.113.1:80 should have no mapping"; else pass "WAN -> 203.0.113.1:80 (unmapped) is not reachable"; fi

section "show + sanity"
expect_show "show nat lists all three flavours" "$SOCK" "srv1|web|lan" -- show nat
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
