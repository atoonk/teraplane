#!/usr/bin/env bash
# 47 — a UDP VIP composed with an ingress ACL. The load balancer distributes UDP flows
# (DSR-L2) across backends; the ACL runs BEFORE the balancer, so a source the ACL denies
# never reaches a backend at all (the deny term counts the hits), while an allowed source
# is spread across the backend set. Proves UDP VIPs work and ACL+LB compose in order.
#
#   cliOK  10.0.9.10 ┐
#   cliBAD 10.0.9.20 ┼ e47c (ingress-acl guard) teraplane e47b ─ bridge ─ be1/be2 (lo VIP)
#   VIP 10.0.8.100:9999 udp dsr-l2 ; ACL denies udp from 10.0.9.20
source "$(dirname "$0")/../lib/common.sh"
T=e47
SOCK="$RUNDIR/$T.sock"
VIP=10.0.8.100; VPORT=9999

section "Topology (two clients, UDP DSR VIP, ingress ACL)"
nsadd $T-ok; nsadd $T-bad; nsadd $T-b1; nsadd $T-b2
# client segment: both clients share the teraplane client port via a bridge
ip link add ${T}cbr type bridge 2>/dev/null; _LINK+=(${T}cbr); ip link set ${T}cbr up
ip link set ${T}cbr type bridge stp_state 0 forward_delay 0
ip link add ${T}c type veth peer name ${T}cbrp; _LINK+=(${T}c)
ip link set ${T}cbrp master ${T}cbr up; ip link set ${T}c up
ethtool -K ${T}c tx off rx off >/dev/null 2>&1; ethtool -K ${T}cbrp tx off rx off >/dev/null 2>&1
for pair in "ok:10.0.9.10" "bad:10.0.9.20"; do
	ns=${pair%%:*}; ip=${pair##*:}
	vlink ${T}$ns $T-$ns eth0; ip link set ${T}$ns master ${T}cbr up
	innns $T-$ns ip addr add $ip/24 dev eth0; innns $T-$ns ip route add default via 10.0.9.1
done
# backend L2 segment
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}b type veth peer name ${T}bbr; _LINK+=(${T}b)
ip link set ${T}bbr master ${T}br up; ip link set ${T}b up
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; ethtool -K ${T}bbr tx off rx off >/dev/null 2>&1
i=1
for ns in $T-b1 $T-b2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.8.1$i/24 dev eth0; innns $ns ip route add default via 10.0.8.1
	innns $ns sysctl -qw net.ipv4.conf.all.arp_ignore=1 2>/dev/null
	innns $ns ip addr add $VIP/32 dev lo
	i=$((i+1))
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.8.1/24; }
}
acl { filter guard {
    term block-bad { protocol udp; source 10.0.9.20/32; action deny; }
    default-action permit;
} }
routing { table main { } }
loadbalancer {
    vip udpsvc { address $VIP; protocol udp; port $VPORT; mode dsr-l2; backend 10.0.8.11; backend 10.0.8.12; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-b1 ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; innns $T-b2 ping -c1 -W1 10.0.8.1 >/dev/null 2>&1  # warm ARP
innns $T-ok ping -c1 -W1 10.0.9.1 >/dev/null 2>&1

# send N UDP flows (distinct src ports) from <ns> to the VIP; capture arrivals on be1/be2.
BE1=0; BE2=0
udp_probe() { # <ns>
	ip netns exec $T-b1 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/be1.pcap" "udp and dst host $VIP and dst port $VPORT" >/dev/null 2>&1 & local q1=$!
	ip netns exec $T-b2 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/be2.pcap" "udp and dst host $VIP and dst port $VPORT" >/dev/null 2>&1 & local q2=$!
	sleep 0.5
	innns "$1" python3 -c "from scapy.all import IP,UDP,send
for i in range(60): send(IP(dst='$VIP')/UDP(sport=20000+i,dport=$VPORT)/b'x', verbose=0)" 2>/dev/null
	sleep 0.4
	kill $q1 $q2 2>/dev/null; wait $q1 $q2 2>/dev/null
	BE1=$(tcpdump -n -r "$RUNDIR/be1.pcap" 2>/dev/null | grep -c "$VIP.$VPORT")
	BE2=$(tcpdump -n -r "$RUNDIR/be2.pcap" 2>/dev/null | grep -c "$VIP.$VPORT")
}

section "the allowed client's UDP flows are distributed across both backends"
udp_probe $T-ok
info "cliOK distribution: be1=$BE1 be2=$BE2"
[ "${BE1:-0}" -ge 1 ] && [ "${BE2:-0}" -ge 1 ] && pass "UDP VIP spread 60 flows across be1 AND be2" || fail "UDP distribution missing (be1=$BE1 be2=$BE2)"
expect_show "show loadbalancer lists the UDP VIP" "$SOCK" "udpsvc|$VIP" -- show loadbalancer

section "the ACL-denied client never reaches a backend (ACL runs before LB)"
h=$(acl_hits "$SOCK" block-bad)
udp_probe $T-bad
info "cliBAD leakage: be1=$BE1 be2=$BE2"
expect_acl_hit "the denied client's UDP hit the deny term" "$SOCK" block-bad "$h"
[ "${BE1:-0}" -eq 0 ] && [ "${BE2:-0}" -eq 0 ] && pass "the denied client reached NEITHER backend (dropped before LB)" || fail "denied traffic leaked to a backend (be1=$BE1 be2=$BE2)"

section "the allowed client still works after the denied burst"
udp_probe $T-ok
[ "$(( ${BE1:-0} + ${BE2:-0} ))" -ge 1 ] && pass "cliOK still balanced after the deny burst" || fail "cliOK stopped working"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
