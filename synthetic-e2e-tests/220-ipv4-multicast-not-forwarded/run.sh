#!/usr/bin/env bash
# 220 — IPv4 multicast is never forwarded by the unicast FIB. teraplane has no multicast routing (no
# IGMP, no mroute), so a packet to 224.0.0.0/4 is dropped at ip4-input and counted as
# `multicast-not-routed`, whatever the routing table holds. The router here has a default route
# through hostB, which would carry a multicast destination like any other address if the FIB were
# asked (and did, until the input check: this lab then ran without the default route and noted the
# gap as a boundary). Link-local (224.0.0.x), well-known, source-specific (232.x) and
# administratively-scoped (239.x) groups are all dropped; a unicast destination that only the
# default route covers is forwarded, which shows the route is live.
#
#   hostA 10.0.0.10 ─ e220a teraplane e220b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e220
SOCK="$RUNDIR/$T.sock"

section "Topology (a default route through hostB covers every destination)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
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
        route 0.0.0.0/0 { next-hop 10.9.0.10; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

drops() { rc "$SOCK" show counters 2>/dev/null | awk -v n="$1" '$1=="drop" && $2==n {v=$3} END{print v+0}'; }

section "control: a unicast destination only the default route covers is forwarded to hostB"
CAP="$RUNDIR/ctl.pcap"; capture $T-b eth0 "udp port 5555" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='198.51.100.9')/UDP(sport=1,dport=5555)/Raw(b'uc')]*3, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
pcap_has "198.51.100.9 followed the default route" "$CAP" "10\.0\.0\.10\.1 > 198\.51\.100\.9\.5555"

section "multicast destinations are NOT forwarded toward the unicast next-hop"
before=$(drops multicast-not-routed)
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "udp port 5555" "$CAP"
for grp in 224.0.0.22 224.1.2.3 239.1.1.1 232.9.9.9; do
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='$grp')/UDP(sport=1,dport=5555)/Raw(b'mc')]*3, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
done
sleep 0.5; stop_capture
leaked=$(tcpdump -nr "$CAP" 2>/dev/null | grep -cE "22[49]\.|23[29]\.")
info "multicast datagrams forwarded to hostB: $leaked (must be 0)"
[ "$leaked" -eq 0 ] && pass "no multicast destination was unicast-forwarded to hostB" || fail "a multicast packet was forwarded ($leaked)"
n=$(( $(drops multicast-not-routed) - before ))
# (at least: the host's own IGMP or mDNS chatter lands in the same counter)
[ "$n" -ge 12 ] && pass "all 12 datagrams were counted as multicast-not-routed ($n)" || fail "multicast-not-routed counted $n of 12"

section "ordinary unicast still flows"
expect_ping "hostA -> hostB unicast still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
