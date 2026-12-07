#!/usr/bin/env bash
# 194 — Fraggle, the UDP cousin of the Smurf attack: a spoofed UDP packet to a subnet's directed
# broadcast on a responder port (echo/7, chargen/19) elicits a reply from every host, amplified back
# at the spoofed victim. teraplane does not forward directed broadcasts (anti-smurf, scenario 115) and
# does not itself answer a broadcast UDP, so it is not a Fraggle amplifier. This pins the UDP-side of
# the broadcast-amplification defense (174 covered the ICMP/Smurf side).
#
#   hostA 10.0.0.10 ─ e194a teraplane e194b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e194
SOCK="$RUNDIR/$T.sock"
dropc() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}'; }

section "Topology"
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
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "a spoofed UDP flood to a subnet-directed broadcast (echo/chargen) is NOT forwarded"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "udp" "$CAP"; d0=$(dropc)
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='198.51.100.5',dst='10.9.0.255')/UDP(sport=1,dport=p)/Raw(b'x') for p in (7,19)]*20, iface='eth0', verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the directed UDP broadcast did NOT reach the target subnet (no amplification)" "$CAP" "10\.9\.0\.255"
[ "$(dropc)" -gt "$d0" ] && pass "the directed broadcast was dropped (not fanned out to every host)" || fail "no drop recorded for the directed UDP broadcast"

section "the all-ones broadcast is not forwarded either"
CAP2="$RUNDIR/b2.pcap"; capture $T-b eth0 "udp" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/IP(src='198.51.100.5',dst='255.255.255.255')/UDP(sport=1,dport=7)/Raw(b'x'), iface='eth0', count=5, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the 255.255.255.255 UDP broadcast was not forwarded" "$CAP2" "255\.255\.255\.255"

section "sanity"
expect_ping "ordinary unicast forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
