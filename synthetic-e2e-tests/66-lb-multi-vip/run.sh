#!/usr/bin/env bash
# 66 — a VIP is keyed by the tuple (address, protocol, port), so ONE address can host
# several independent services on different ports/protocols, each with its own backend
# set. tcp:80, tcp:8080 and udp:53 on the same VIP address route to three different
# backends without cross-talk.
#
#   client ─ e66c teraplane e66b ─ bridge ─ web(.11) api(.12) dns(.13) ; all own VIP on lo
#   VIP 10.0.8.100 : tcp/80 -> web, tcp/8080 -> api, udp/53 -> dns
source "$(dirname "$0")/../lib/common.sh"
T=e66
SOCK="$RUNDIR/$T.sock"
VIP=10.0.8.100

section "Topology (client + three service backends on one VIP address)"
nsadd $T-cli; nsadd $T-web; nsadd $T-api; nsadd $T-dns
vlink ${T}c $T-cli eth0
innns $T-cli ip addr add 10.0.9.10/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}b type veth peer name ${T}bbr; _LINK+=(${T}b)
ip link set ${T}bbr master ${T}br up; ip link set ${T}b up
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; ethtool -K ${T}bbr tx off rx off >/dev/null 2>&1
i=1
for pair in "web:11" "api:12" "dns:13"; do
	ns=${pair%%:*}; h=${pair##*:}
	vlink ${T}p$i $T-$ns eth0; ip link set ${T}p$i master ${T}br up
	innns $T-$ns ip addr add 10.0.8.$h/24 dev eth0; innns $T-$ns ip route add default via 10.0.8.1
	innns $T-$ns sysctl -qw net.ipv4.conf.all.arp_ignore=1 2>/dev/null
	innns $T-$ns ip addr add $VIP/32 dev lo
	i=$((i+1))
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; }
    ${T}b { driver afpacket; address 10.0.8.1/24; }
}
routing { table main { } }
loadbalancer {
    vip web { address $VIP; protocol tcp; port 80;   mode dsr-l2; backend 10.0.8.11; }
    vip api { address $VIP; protocol tcp; port 8080; mode dsr-l2; backend 10.0.8.12; }
    vip dns { address $VIP; protocol udp; port 53;   mode dsr-l2; backend 10.0.8.13; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-web $VIP 80   "web-svc"
http_server $T-api $VIP 8080 "api-svc"
for b in web api dns; do innns $T-$b ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; done

section "the two TCP ports on the same VIP address reach DIFFERENT backends"
w=$(innns $T-cli curl -s -m3 "http://$VIP:80/" 2>/dev/null)
a=$(innns $T-cli curl -s -m3 "http://$VIP:8080/" 2>/dev/null)
info "VIP:80 -> '$w' ; VIP:8080 -> '$a'"
[ "$w" = "web-svc" ] && pass "VIP:80 routes to the web backend (.11)"  || fail "VIP:80 got '$w'"
[ "$a" = "api-svc" ] && pass "VIP:8080 routes to the api backend (.12)" || fail "VIP:8080 got '$a'"

section "the UDP service on the same address reaches its OWN backend (proto keys the VIP)"
CAP="$RUNDIR/dns.pcap"; capture $T-dns eth0 "udp and dst host $VIP and dst port 53" "$CAP"
innns $T-cli python3 -c "from scapy.all import *; send(IP(dst='$VIP')/UDP(sport=40000,dport=53)/Raw(b'q'), count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_has "VIP udp:53 reached the dns backend (.13), not web/api" "$CAP" "> $VIP\.53"
# and web/api did NOT see the udp
CAPw="$RUNDIR/web.pcap"; capture $T-web eth0 "udp and dst port 53" "$CAPw"
innns $T-cli python3 -c "from scapy.all import *; send(IP(dst='$VIP')/UDP(sport=40001,dport=53)/Raw(b'q'), count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_lacks "the web backend did not receive the udp:53 traffic" "$CAPw" "> $VIP\.53"

section "an unconfigured port on the VIP address is not balanced"
expect_tcp_refused "VIP:9999 (no vip) does not open" $T-cli $VIP 9999

section "show lists all three VIPs on the one address"
expect_show "show loadbalancer has the web VIP" "$SOCK" "web" -- show loadbalancer
expect_show "show loadbalancer has the api VIP" "$SOCK" "api" -- show loadbalancer
expect_show "show loadbalancer has the dns VIP" "$SOCK" "dns" -- show loadbalancer
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
