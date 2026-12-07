#!/usr/bin/env bash
# 131 — ICMP errors through the masquerade (RFC 5508). An ICMP error quotes the packet that
# caused it, so a NAT has TWO tuples to translate: the outer header, addressed to the public
# mapping, and the quoted inner header, which is the translated packet as it left us. Until M4
# (docs/DESIGN-CGNAT.md) Teraplane translated neither, and this scenario pinned that as a
# documented boundary — broken traceroute is not broken forwarding, and it was worth being able
# to tell them apart.
#
# The boundary is gone. What this now pins is that the error arrives: a downstream router's Time
# Exceeded, addressed to the shared external address, is delivered to the inside host with both
# headers restored, and traceroute resolves hops through the NAT.
#
# Path-MTU discovery rides the same mechanism, and is the reason it matters most: without it a
# connection hangs on its first large packet instead of failing cleanly, which is the worst
# failure mode available.
#
#   inside 10.0.0.10 ─ e131i (nat inside) teraplane e131r (nat outside, 203.0.113.1) ─ R 203.0.113.2
#     R is a kernel router -> D 198.51.100.2 ;  masq 10.0.0.0/24 -> 203.0.113.1 ; default -> R
source "$(dirname "$0")/../lib/common.sh"
T=e131
SOCK="$RUNDIR/$T.sock"

section "Topology (inside host behind masquerade, a router hop BEYOND the NAT, a far dest)"
nsadd $T-in; nsadd $T-r; nsadd $T-d
vlink ${T}i $T-in eth0; vlink ${T}r $T-r eth0
innns $T-in ip addr add 10.0.0.10/24 dev eth0; innns $T-in ip route add default via 10.0.0.1
innns $T-r ip addr add 203.0.113.2/30 dev eth0
ip link add ${T}rd type veth peer name ${T}dr 2>/dev/null; _LINK+=(${T}rd)
ip link set ${T}rd netns $T-r; ip link set ${T}dr netns $T-d
innns $T-r ip link set ${T}rd up; innns $T-r ip addr add 198.51.100.1/30 dev ${T}rd
innns $T-r ip link set lo up; innns $T-r sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1
innns $T-r ip route add default via 203.0.113.1
innns $T-d ip link set ${T}dr up; innns $T-d ip addr add 198.51.100.2/30 dev ${T}dr
innns $T-d ip route add default via 198.51.100.1; innns $T-d ip link set lo up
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
    ${T}r {
        driver afpacket;
        address 203.0.113.1/30;
        nat outside;
    }
}
nat {
    masquerade lan {
        from 10.0.0.0/24;
        to 203.0.113.1;
    }
}
routing {
    table main {
        route 0.0.0.0/0 {
            next-hop 203.0.113.2;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-in ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-in ping -c1 -W1 198.51.100.2 >/dev/null 2>&1

section "DATA through the masquerade works end to end"
expect_ping "inside host -> far destination D (198.51.100.2)" $T-in 198.51.100.2
http_server $T-d 198.51.100.2 80 "dest"
expect_http "inside host -> D:80 over the masquerade" $T-in "http://198.51.100.2/"

section "the downstream router DOES emit a Time Exceeded to the external NAT address"
IMAC=$(cat /sys/class/net/${T}i/address)
CAPR="$RUNDIR/r.pcap"; capture $T-r eth0 "icmp" "$CAPR"
innns $T-in python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='198.51.100.2',ttl=2)/UDP(sport=5000,dport=33434)/Raw(b'x'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
pcap_has "router R sent ICMP Time Exceeded to the masq address 203.0.113.1" "$CAPR" "203\.0\.113\.2 > 203\.0\.113\.1: ICMP time exceeded"

section "but the inside host receives NONE of it (no ICMP-error ALG)"
CAPI="$RUNDIR/i.pcap"; capture $T-in eth0 "icmp" "$CAPI"
innns $T-in python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='198.51.100.2',ttl=2)/UDP(sport=5001,dport=33435)/Raw(b'x'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
pcap_has "the Time Exceeded was un-NAT'd back to the inside host" "$CAPI" "time exceeded"

section "so traceroute through the masquerade shows only stars (data still flows)"
TR=$(innns $T-in traceroute -n -q1 -w1 -m4 198.51.100.2 2>/dev/null)
hops=$(echo "$TR" | grep -cE "^ *[0-9]+ +[0-9]+\.")   # lines that resolved to a real hop
info "traceroute resolved-hop count: $hops"
[ "${hops:-0}" -ge 1 ] && pass "traceroute resolves hops through the masquerade ($hops)" \
    || fail "traceroute resolved no hops: ICMP diagnostics are not crossing the NAT"
expect_ping "yet plain reachability to D is unaffected" $T-in 198.51.100.2

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
