#!/usr/bin/env bash
# 58 — port-forward (DNAT) in depth: several forwards at once — two TCP forwards to
# DIFFERENT internal backends (one with a port remap 8080->80), a UDP forward, an
# unforwarded port that must NOT open, and outbound masquerade coexisting with the
# inbound forwards. Proves DNAT demuxes by (protocol, external port) to the right backend
# and the reverse translation makes replies appear to come from the VIP.
#
#   wan 203.0.113.2 ─ e58w (nat outside) teraplane e58l (nat inside) ─ br ─ web1 .11:80, web2 .12:80, dns .13:53
#   pf: tcp 203.0.113.1:80 -> .11:80 ; tcp :8080 -> .12:80 ; udp :53 -> .13:53
source "$(dirname "$0")/../lib/common.sh"
T=e58
SOCK="$RUNDIR/$T.sock"
EXT=203.0.113.1

section "Topology (wan client + three internal servers on a LAN bridge)"
nsadd $T-wan; nsadd $T-w1; nsadd $T-w2; nsadd $T-dns
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via $EXT
# LAN bridge
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}l type veth peer name ${T}lbr 2>/dev/null; _LINK+=(${T}l)
ip link set ${T}lbr master ${T}br up; ip link set ${T}l up
ethtool -K ${T}l tx off rx off >/dev/null 2>&1; ethtool -K ${T}lbr tx off rx off >/dev/null 2>&1
i=1
for pair in "w1:11" "w2:12" "dns:13"; do
	ns=${pair%%:*}; h=${pair##*:}
	vlink ${T}p$i $T-$ns eth0; ip link set ${T}p$i master ${T}br up
	innns $T-$ns ip addr add 10.0.0.$h/24 dev eth0; innns $T-$ns ip route add default via 10.0.0.1
	i=$((i+1))
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}w { driver afpacket; address $EXT/30; nat outside; }
    ${T}l { driver afpacket; address 10.0.0.1/24; nat inside; }
}
routing { table main { } }
nat {
    port-forward web1 { protocol tcp; external $EXT port 80;   internal 10.0.0.11 port 80; }
    port-forward web2 { protocol tcp; external $EXT port 8080; internal 10.0.0.12 port 80; }
    port-forward dns  { protocol udp; external $EXT port 53;   internal 10.0.0.13 port 53; }
    masquerade lan    { from 10.0.0.0/24; to $EXT; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-w1 10.0.0.11 80 "web1"
http_server $T-w2 10.0.0.12 80 "web2"
for s in w1 w2 dns; do innns $T-$s ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; done

section "two TCP forwards demux to DIFFERENT backends (one with a port remap)"
r80=$(innns $T-wan curl -s -m3 "http://$EXT:80/" 2>/dev/null)
r88=$(innns $T-wan curl -s -m3 "http://$EXT:8080/" 2>/dev/null)
info "port 80 -> '$r80' ; port 8080 -> '$r88'"
[ "$r80" = "web1" ] && pass "tcp :80 forwards to web1 (.11:80)" || fail "port 80 got '$r80'"
[ "$r88" = "web2" ] && pass "tcp :8080 forwards to web2 (.12:80, port remapped)" || fail "port 8080 got '$r88'"

section "the UDP forward reaches the internal DNS server (translated dst)"
CAP="$RUNDIR/dns.pcap"; capture $T-dns eth0 "udp and dst port 53" "$CAP"
innns $T-wan python3 -c "from scapy.all import *; send(IP(dst='$EXT')/UDP(sport=40000,dport=53)/Raw(b'q'), count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_has "udp :53 was DNAT'd to the dns server 10.0.0.13:53" "$CAP" "> 10\.0\.0\.13\.53"

section "an unforwarded external port does NOT open"
expect_tcp_refused "tcp :9999 has no forward and is refused/closed" $T-wan $EXT 9999

section "outbound masquerade still works alongside the inbound forwards"
http_server $T-wan 203.0.113.2 8000 "wan-server"
expect_http "an internal host reaches the wan (masqueraded) while forwards are active" $T-w1 "http://203.0.113.2:8000/"

section "show nat lists the forwards and a session"
expect_show "show nat lists web1 forward"   "$SOCK" "web1|10.0.0.11" -- show nat
expect_show "show nat lists web2 forward"   "$SOCK" "web2|10.0.0.12" -- show nat
expect_show "show nat lists the dns forward" "$SOCK" "dns|10.0.0.13" -- show nat
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
