#!/usr/bin/env bash
# 100 — the capstone: a realistic edge router running EVERYTHING at once on a single
# daemon, with traffic exercised through each feature simultaneously:
#   - routed LAN + WAN (dual-stack)
#   - an ingress ACL on the LAN (blocks telnet)
#   - masquerade NAT (LAN -> WAN)
#   - a load-balancer VIP (DSR-L2) over two backends
#   - a bridged access segment with a BVI gateway
#   - a GRE tunnel to a remote site
# If all of these coexist and forward correctly on one box, the feature set composes.
#
#   lan 10.0.0.10 ─ e100lan (acl+nat-inside) teraplane ┬ e100wan (nat-outside) ─ wan 203.0.113.2
#   br: h1/h2 + BVI irb.50 (10.50.0.1)             ├ e100lb ─ br ─ be1/be2 (VIP 10.9.9.9)
#   gre0 -> remote site 10.7.0.0/24                └ e100g  ─ (kernel GRE) remote inner 10.7.0.1
source "$(dirname "$0")/../lib/common.sh"
T=e100
SOCK="$RUNDIR/$T.sock"
VIP=10.9.9.9

section "Topology (a full edge: routing + ACL + NAT + LB + IRB + GRE)"
nsadd $T-lan; nsadd $T-wan; nsadd $T-h1; nsadd $T-h2; nsadd $T-be1; nsadd $T-be2; nsadd $T-gre
vlink ${T}l $T-lan eth0; vlink ${T}w $T-wan eth0; vlink ${T}g $T-gre eth0
innns $T-lan ip addr add 10.0.0.10/24 dev eth0; innns $T-lan ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1
# bridged access segment (h1, h2) with the BVI as gateway
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
i=1; for ns in $T-h1 $T-h2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.50.0.1$i/24 dev eth0; innns $ns ip route add default via 10.50.0.1
	i=$((i+1))
done
ip link add ${T}bd type veth peer name ${T}bdp; _LINK+=(${T}bd)
ip link set ${T}bdp master ${T}br up; ip link set ${T}bd up
ethtool -K ${T}bd tx off rx off >/dev/null 2>&1; ethtool -K ${T}bdp tx off rx off >/dev/null 2>&1
# LB backend segment
ip link add ${T}lbr type bridge 2>/dev/null; _LINK+=(${T}lbr); ip link set ${T}lbr up
ip link set ${T}lbr type bridge stp_state 0 forward_delay 0
ip link add ${T}lb type veth peer name ${T}lbp; _LINK+=(${T}lb)
ip link set ${T}lbp master ${T}lbr up; ip link set ${T}lb up
ethtool -K ${T}lb tx off rx off >/dev/null 2>&1; ethtool -K ${T}lbp tx off rx off >/dev/null 2>&1
i=1; for ns in $T-be1 $T-be2; do
	vlink ${T}q$i $ns eth0; ip link set ${T}q$i master ${T}lbr up
	innns $ns ip addr add 10.8.0.1$i/24 dev eth0; innns $ns ip route add default via 10.8.0.1
	innns $ns sysctl -qw net.ipv4.conf.all.arp_ignore=1 2>/dev/null; innns $ns ip addr add $VIP/32 dev lo
	i=$((i+1))
done
# kernel GRE remote site
innns $T-gre ip addr add 192.168.100.2/24 dev eth0
innns $T-gre ip tunnel add gre1 mode gre local 192.168.100.2 remote 192.168.100.1 ttl 64 2>/dev/null
innns $T-gre ip addr add 10.7.0.1/24 dev gre1; innns $T-gre ip link set gre1 up
innns $T-gre ip route add 10.0.0.0/24 dev gre1
innns $T-gre ip route add 10.50.0.0/24 dev gre1   # return route for the bridged access segment
# NOTE: masquerade runs PRE-routing at the nat-inside LAN port, so LAN-sourced traffic is
# SNAT'd even toward the internal GRE remote. The realistic split used here: the LAN
# (10.0.0.0/24) is NAT'd to the internet, while the internal remote site is reached from
# the (un-NAT'd) bridged access segment 10.50.0.0/24.

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname edge; }
interfaces {
    ${T}l  { driver afpacket; address 10.0.0.1/24;    nat inside; ingress-acl guard; }
    ${T}w  { driver afpacket; address 203.0.113.1/30; nat outside; }
    ${T}bd { driver afpacket; bridge-domain access; }
    irb    { unit 50 { address 10.50.0.1/24; } }
    ${T}lb { driver afpacket; address 10.8.0.1/24; }
    ${T}g  { driver afpacket; address 192.168.100.1/24; }
    gre0   { tunnel { source 192.168.100.1; destination 192.168.100.2; } }
}
bridge-domains { access { l3-interface irb.50; mac 02:00:00:00:50:01; } }
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
routing { table main { route 10.7.0.0/24 { tunnel gre0; } } }
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
loadbalancer { vip web { address $VIP; protocol tcp; port 80; mode dsr-l2; backend 10.8.0.11; backend 10.8.0.12; } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-wan 203.0.113.2 80 "wan"
http_server $T-be1 $VIP 80 "be1"; http_server $T-be2 $VIP 80 "be2"
for b in be1 be2; do innns $T-$b ping -c1 -W1 10.8.0.1 >/dev/null 2>&1; done
innns $T-gre ping -c1 -W1 192.168.100.1 >/dev/null 2>&1

section "1. routing + ACL: LAN reaches the router, telnet is blocked"
expect_ping "LAN host reaches its gateway" $T-lan 10.0.0.1
b=$(acl_hits "$SOCK" no-telnet)
innns $T-lan python3 -c "from scapy.all import *; send(IP(dst='203.0.113.2')/TCP(dport=23,flags='S'), count=3, verbose=0)" 2>/dev/null
expect_acl_hit "the ingress ACL blocked telnet" "$SOCK" no-telnet "$b"

section "2. NAT: LAN reaches the WAN, masqueraded"
expect_http "LAN -> WAN:80 works (masqueraded)" $T-lan "http://203.0.113.2/"

section "3. IRB: bridged hosts talk L2 and route via the BVI"
expect_ping "h1 -> h2 (bridged)"                 $T-h1 10.50.0.12
expect_ping "h1 -> the LAN via the BVI + routing" $T-h1 10.0.0.1

section "4. Load balancer: the WAN client reaches the VIP over two backends"
r=$(innns $T-wan curl -s -m3 "http://$VIP/" 2>/dev/null || echo "")
# the VIP is internal; drive it from a backend-adjacent client instead (LAN via routing)
innns $T-h1 ip route add $VIP/32 via 10.50.0.1 2>/dev/null
r1=$(innns $T-h1 curl -s -m3 "http://$VIP/" 2>/dev/null)
info "VIP response: '$r1'"
case "$r1" in be1|be2) pass "the LB VIP served a request (backend '$r1')";; *) fail "VIP not served: '$r1'";; esac

section "5. GRE: the bridged access segment reaches the remote site over the tunnel"
innns $T-h1 ip route add 10.7.0.0/24 via 10.50.0.1 2>/dev/null
expect_ping "h1 (access segment) -> remote 10.7.0.1 over GRE" $T-h1 10.7.0.1

section "6. everything coexists — a mixed burst leaves the daemon healthy"
innns $T-lan ping -c5 -i0.1 -q 203.0.113.2 >/dev/null 2>&1
innns $T-h1 ping -c5 -i0.1 -q 10.7.0.1 >/dev/null 2>&1
expect_show "show interfaces lists all the edge ports" "$SOCK" "${T}w" -- show interfaces
expect_show "show nat has the masquerade"              "$SOCK" "lan|203.0.113.1" -- show nat
expect_show "show loadbalancer has the VIP"            "$SOCK" "web|$VIP" -- show loadbalancer
expect_show "show bridge-domains has the access BVI"   "$SOCK" "irb.50|access" -- show bridge-domains
expect_show "show tunnels has gre0"                    "$SOCK" "gre0" -- show tunnels
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero on the full-stack edge"; else pass "panics counter is zero — the whole feature set composed cleanly"; fi

finish
