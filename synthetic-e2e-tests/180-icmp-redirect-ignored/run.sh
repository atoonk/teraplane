#!/usr/bin/env bash
# 180 — a router must NOT honor received ICMP Redirects, and teraplane doesn't. An attacker who could
# make a router install an attacker-chosen gateway by sending it an ICMP Redirect (type 5 / v6 type
# 137) would hijack traffic. teraplane has no redirect processing on the input path: a redirect addressed
# to it is dropped as ordinary local-delivery-with-no-handler, and its forwarding table is unchanged.
# This pins that teraplane's routes cannot be rewritten by an on-link ICMP Redirect.
#
#   hostA 10.0.0.10 ─ e180a teraplane e180b ─ hostB 10.9.0.2 (owns 10.20.0.0/24); route 10.20.0.0/24 -> 10.9.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e180
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
        route 10.20.0.0/24 { next-hop 10.9.0.2; }
    }
    neighbor 10.9.0.2 $BMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}b/address)

section "baseline: 10.20.0.10 is forwarded via the configured next-hop 10.9.0.2"
expect_ping "hostA -> 10.20.0.10" $T-a 10.20.0.10
expect_show "show route 10.20.0.10 resolves via 10.9.0.2" "$SOCK" "10.9.0.2" -- show route 10.20.0.10

section "ATTACK: an ICMP Redirect tells teraplane to use gateway 10.9.0.99 for 10.20.0.10"
innns $T-b python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC',src='$BMAC')/IP(src='10.9.0.2',dst='10.9.0.1')/ICMP(type=5,code=1,gw='10.9.0.99')/IP(src='10.0.0.10',dst='10.20.0.10')/UDP(sport=1,dport=9), iface='eth0', count=4, verbose=0)" 2>/dev/null
sleep 0.4

section "teraplane ignored the redirect: the route is unchanged, no bogus gateway installed"
expect_show "show route 10.20.0.10 STILL resolves via 10.9.0.2 (not 10.9.0.99)" "$SOCK" "10.9.0.2" -- show route 10.20.0.10
expect_noshow "no neighbor was installed for the attacker's gateway 10.9.0.99" "$SOCK" "10.9.0.99" -- show neighbors
# and the on-the-wire path is unchanged: traffic to 10.20.0.10 still egresses toward 10.9.0.2's MAC
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "icmp and dst 10.20.0.10" "$CAP"
innns $T-a ping -c2 -i0.3 -W2 10.20.0.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "traffic to 10.20.0.10 still forwards out the real path" "$CAP" "10\.0\.0\.10 > 10\.20\.0\.10"
expect_ping "hostA -> 10.20.0.10 still works (not hijacked)" $T-a 10.20.0.10

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
