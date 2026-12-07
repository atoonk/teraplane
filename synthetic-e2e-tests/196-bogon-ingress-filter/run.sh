#!/usr/bin/env bash
# 196 — a real-world BCP 38 / bogon ingress filter at an internet edge. Traffic arriving from the WAN
# must never have a source in a private, loopback, link-local, multicast, or reserved range - such a
# source is spoofed. Three of those ranges (0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4) can never be a
# sender at all, and ip4-input drops them on every interface before the ACL runs, counted as
# `martian-source` (scenario 124). The rest are ordinary addresses that are merely wrong on this
# link, so the operator writes them as an ingress ACL. This scenario builds the full bogon deny-list
# and proves every bogon source is blocked and counted, by the input check or by its ACL term, while
# a legitimate public source passes. (The ACL keeps its terms for the three martian ranges, as a
# real deny-list would; they count nothing.)
#
#   internet (various sources) ─ e196w (bogon-in) teraplane e196l ─ server 10.0.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e196
SOCK="$RUNDIR/$T.sock"

section "Topology (a WAN edge with a bogon ingress filter)"
nsadd $T-w; nsadd $T-l
vlink ${T}w $T-w eth0; vlink ${T}l $T-l eth0
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}w { driver afpacket; address 203.0.113.1/30; ingress-acl bogon-in; }
    ${T}l { driver afpacket; address 10.0.0.1/24; }
}
acl {
    filter bogon-in {
        term this-net    { source 0.0.0.0/8;        count b0;   action deny; }
        term loopback    { source 127.0.0.0/8;      count b127; action deny; }
        term rfc1918-10  { source 10.0.0.0/8;       count b10;  action deny; }
        term rfc1918-172 { source 172.16.0.0/12;    count b172; action deny; }
        term rfc1918-192 { source 192.168.0.0/16;   count b192; action deny; }
        term linklocal   { source 169.254.0.0/16;   count bll;  action deny; }
        term multicast   { source 224.0.0.0/4;      count bmc;  action deny; }
        term reserved    { source 240.0.0.0/4;      count bre;  action deny; }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-l 10.0.0.10 80 "server"
innns $T-w ping -c1 -W1 203.0.113.1 >/dev/null 2>&1; innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
WMAC=$(cat /sys/class/net/${T}w/address)

drops() { rc "$SOCK" show counters 2>/dev/null | awk -v n="$1" '$1=="drop" && $2==n {v=$3} END{print v+0}'; }
# bogon <source> <tag>: three echo requests from that source; none may reach the server
bogon() {
	CAP="$RUNDIR/$2.pcap"; capture $T-l eth0 "icmp" "$CAP"
	innns $T-w python3 -c "from scapy.all import *; sendp(Ether(dst='$WMAC')/IP(src='$1',dst='10.0.0.10')/ICMP(), iface='eth0', count=3, verbose=0)" 2>/dev/null
	sleep 0.25; stop_capture
	pcap_lacks "the bogon source $1 did not reach the server" "$CAP" "$1 >"
}

section "sources that can never be a sender are dropped at input (before the ACL)"
for spec in "0.1.2.3:this-net" "127.0.0.1:loopback" "224.0.0.5:multicast"; do
	src=${spec%%:*}; term=${spec#*:}
	d=$(drops martian-source)
	bogon "$src" "$term"
	n=$(( $(drops martian-source) - d ))
	[ "$n" -eq 3 ] && pass "bogon $src dropped as martian-source (3 packets)" || fail "bogon $src: martian-source counted $n of 3"
	[ "$(acl_hits "$SOCK" $term)" -eq 0 ] && pass "ACL term $term saw nothing" || fail "ACL term $term counted $(acl_hits "$SOCK" $term) hits"
done

section "every other bogon source arriving from the WAN is blocked by its ACL term (and counted)"
for spec in "10.1.2.3:rfc1918-10" "172.20.1.1:rfc1918-172" "192.168.5.5:rfc1918-192" "169.254.1.1:linklocal" "240.1.2.3:reserved"; do
	src=${spec%%:*}; term=${spec#*:}
	h=$(acl_hits "$SOCK" $term)
	bogon "$src" "$term"
	[ "$(acl_hits "$SOCK" $term)" -gt "${h:-0}" ] && pass "bogon $src blocked (term $term)" || fail "bogon $src NOT blocked ($term)"
done

section "a legitimate public source passes"
CAP="$RUNDIR/ok.pcap"; capture $T-l eth0 "icmp" "$CAP"
innns $T-w python3 -c "from scapy.all import *; sendp(Ether(dst='$WMAC')/IP(src='198.51.100.7',dst='10.0.0.10')/ICMP(), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_has "a legitimate public source reaches the server" "$CAP" "198\.51\.100\.7 > 10\.0\.0\.10"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
