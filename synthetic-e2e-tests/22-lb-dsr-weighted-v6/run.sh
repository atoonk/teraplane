#!/usr/bin/env bash
# 22 — Maglev load balancer in DSR-L2 mode (the default). The balancer rewrites
# only the destination MAC to the chosen backend and keeps the VIP as the dst IP;
# the backend owns the VIP on lo and replies DIRECTLY to the client (direct server
# return). Validates a full DSR round-trip, weighted distribution (3:1), and an
# IPv6 VIP (v6 supports DSR-L2 only).
#
#   client 10.0.9.10 ─ e22c teraplane e22b ─ bridge ─ be1 10.0.8.11 (lo VIP), be2 10.0.8.12 (lo VIP)
#   VIP 10.0.8.100:80 dsr-l2, backends weighted 3:1 ; VIP6 2001:db8:ff::100:80 dsr-l2
source "$(dirname "$0")/../lib/common.sh"
T=e22
SOCK="$RUNDIR/$T.sock"
V4=10.0.8.100; V6=2001:db8:ff::100

section "Topology (routed client + two DSR backends on a bridge)"
nsadd $T-cli; nsadd $T-b1; nsadd $T-b2
vlink ${T}c $T-cli eth0
# backend L2 segment
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}b type veth peer name ${T}bbr; _LINK+=(${T}b)
ip link set ${T}bbr master ${T}br up; ip link set ${T}b up
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; ethtool -K ${T}bbr tx off rx off >/dev/null 2>&1
i=1
for ns in $T-b1 $T-b2; do
	vlink ${T}p$i $ns eth0
	ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.8.1$i/24 dev eth0
	innns $ns ip -6 addr add 2001:db8:ff::1$i/64 dev eth0 nodad
	innns $ns ip route add default via 10.0.8.1
	innns $ns ip -6 route add default via 2001:db8:ff::1
	# the VIP lives on lo; don't answer ARP/ND for it out eth0 (classic DSR)
	innns $ns sysctl -qw net.ipv4.conf.all.arp_ignore=1 2>/dev/null
	innns $ns sysctl -qw net.ipv6.conf.all.forwarding=0 2>/dev/null
	innns $ns ip addr add $V4/32 dev lo
	innns $ns ip -6 addr add $V6/128 dev lo nodad
	i=$((i+1))
done
innns $T-cli ip addr add 10.0.9.10/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1
innns $T-cli ip -6 addr add 2001:db8:9::10/64 dev eth0 nodad; innns $T-cli ip -6 route add default via 2001:db8:9::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; address 2001:db8:9::1/64; }
    ${T}b { driver afpacket; address 10.0.8.1/24; address 2001:db8:ff::1/64; }
}
routing { table main { } }
loadbalancer {
    vip web  { address $V4; protocol tcp; port 80; mode dsr-l2; backend 10.0.8.11 weight 3; backend 10.0.8.12 weight 1; }
    vip web6 { address $V6; protocol tcp; port 80; mode dsr-l2; backend 2001:db8:ff::11; backend 2001:db8:ff::12; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-b1 $V4 80 "be1"; http_server $T-b2 $V4 80 "be2"
# warm teraplane's ARP to the backends so the first DSR frame is not lost
innns $T-b1 ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; innns $T-b2 ping -c1 -W1 10.0.8.1 >/dev/null 2>&1

section "DSR round-trip: client reaches the VIP, backend returns directly"
expect_http "client -> VIP:80 served by a backend" $T-cli "http://$V4/"

section "Weighted distribution (3:1) across flows, per-backend counters"
seen=""
for n in $(seq 1 40); do
	r=$(innns $T-cli curl -s -m2 "http://$V4/" 2>/dev/null)
	case "$r" in be1|be2) seen="$seen $r";; esac
done
c1=$(echo $seen | tr ' ' '\n' | grep -c be1); c2=$(echo $seen | tr ' ' '\n' | grep -c be2)
info "be1=$c1 be2=$c2 (weights 3:1)"
[ "${c1:-0}" -gt 0 ] && [ "${c2:-0}" -gt 0 ] && pass "both backends served (distribution)" || fail "distribution missing be1=$c1 be2=$c2"
[ "${c1:-0}" -gt "${c2:-0}" ] && pass "the weight-3 backend served more than the weight-1 ($c1 > $c2)" || fail "weighting not reflected ($c1 vs $c2)"
expect_show "show loadbalancer: be1 took traffic" "$SOCK" "10.0.8.11 .* [1-9]" -- show loadbalancer

section "On the wire: DSR keeps the VIP as dst IP, only the MAC changes"
# the DSR'd frame arrives at a backend with dst IP = the VIP (only the MAC changed)
C1="$RUNDIR/b1.pcap"; capture $T-b1 eth0 "tcp port 80 and dst host $V4" "$C1"; PA=$_CAP_PID
C2="$RUNDIR/b2.pcap"; capture $T-b2 eth0 "tcp port 80 and dst host $V4" "$C2"; PB=$_CAP_PID
for n in $(seq 1 8); do innns $T-cli curl -s -m2 "http://$V4/" >/dev/null 2>&1; done
kill $PA $PB 2>/dev/null; wait $PA $PB 2>/dev/null
if tcpdump -n -r "$C1" 2>/dev/null | grep -qE "> 10\.0\.8\.100\.80" || tcpdump -n -r "$C2" 2>/dev/null | grep -qE "> 10\.0\.8\.100\.80"; then
	pass "the DSR'd frame reaches a backend with dst IP = the VIP (only the MAC was rewritten)"
else fail "no VIP-dst frame seen at the backends"; fi

section "IPv6 VIP (DSR-L2 only for v6)"
http_server $T-b1 $V6 80 "be1-v6"
http_server $T-b2 $V6 80 "be2-v6"
innns $T-b1 ping -6 -c1 -W1 2001:db8:ff::1 >/dev/null 2>&1; innns $T-b2 ping -6 -c1 -W1 2001:db8:ff::1 >/dev/null 2>&1
expect_http "client -> VIP6:80 served (v6 DSR-L2)" $T-cli "http://[$V6]/"
expect_show "show loadbalancer lists the v6 VIP" "$SOCK" "web6|$V6" -- show loadbalancer
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
