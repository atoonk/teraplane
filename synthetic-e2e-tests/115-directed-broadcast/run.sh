#!/usr/bin/env bash
# 115 — directed broadcasts are NOT forwarded (anti-smurf, RFC 2644). A subnet-directed
# broadcast (10.0.1.255) or the all-ones broadcast (255.255.255.255) arriving on one port
# must not be flooded out another — it is dropped, so the router can't be used as a smurf
# amplifier. Ordinary unicast to the same subnet is unaffected.
#
#   hostA 10.0.0.10 ─ e115a teraplane e115b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e115
SOCK="$RUNDIR/$T.sock"
dropc() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}'; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "a subnet-directed broadcast is NOT forwarded to the target subnet"
CAP="$RUNDIR/b1.pcap"; capture $T-b eth0 "udp" "$CAP"
# 12 copies: the glean parks up to 8 awaiting (never-coming) ARP for .255;
# the overflow drops immediately, so the drop counter advances in-window.
d0=$(dropc)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.0.1.255')/UDP(sport=1,dport=9)/Raw(b'x'), iface='eth0', count=12, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the 10.0.1.255 directed broadcast did NOT reach hostB" "$CAP" "10\.0\.1\.255"
[ "$(dropc)" -gt "$d0" ] && pass "the directed broadcast was dropped (not amplified)" || fail "no drop recorded for the directed broadcast"

section "the all-ones broadcast (255.255.255.255) is not forwarded either"
CAP2="$RUNDIR/b2.pcap"; capture $T-b eth0 "udp" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/IP(dst='255.255.255.255')/UDP(sport=1,dport=9)/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the 255.255.255.255 broadcast did NOT reach hostB" "$CAP2" "255\.255\.255\.255"

section "ordinary unicast to the same subnet is unaffected"
CAP3="$RUNDIR/u.pcap"; capture $T-b eth0 "icmp" "$CAP3"
innns $T-a ping -c2 -i0.3 -W1 10.0.1.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "a normal unicast ping still reaches hostB" "$CAP3" "10\.0\.0\.10 > 10\.0\.1\.10"
expect_ping "hostA still reaches hostB" $T-a 10.0.1.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
