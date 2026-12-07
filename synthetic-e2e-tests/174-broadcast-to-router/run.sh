#!/usr/bin/env bash
# 174 — the router does not answer a BROADCAST ping. An ICMP echo sent to the subnet broadcast
# (10.0.0.255) or the all-ones broadcast (255.255.255.255) must NOT draw an echo reply from the
# router: a device that replies to broadcast echoes is a smurf amplifier (one request -> many
# replies). teraplane has no host stack that claims the broadcast address, so it stays silent - while a
# normal UNICAST ping to its own address is answered. Complements 115 (directed-broadcast forwarding)
# and 130 (router stays silent); this is the broadcast-echo-to-self corner.
#
#   hostA 10.0.0.10 ─ e174a teraplane
source "$(dirname "$0")/../lib/common.sh"
T=e174
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a
vlink ${T}a $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "a UNICAST ping to the router's own address IS answered (control)"
expect_ping "hostA -> 10.0.0.1 (unicast) gets a reply" $T-a 10.0.0.1

section "a ping to the SUBNET broadcast draws no reply from the router (anti-smurf)"
CAP="$RUNDIR/sb.pcap"; capture $T-a eth0 "icmp" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/IP(src='10.0.0.10',dst='10.0.0.255')/ICMP(id=0x9911), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "no echo reply from the router for the 10.0.0.255 broadcast" "$CAP" "10\.0\.0\.1 > 10\.0\.0\.10: ICMP echo reply"

section "a ping to the ALL-ONES broadcast draws no reply either"
CAP2="$RUNDIR/ab.pcap"; capture $T-a eth0 "icmp" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/IP(src='10.0.0.10',dst='255.255.255.255')/ICMP(id=0x9922), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "no echo reply from the router for the 255.255.255.255 broadcast" "$CAP2" "ICMP echo reply"

section "the router still answers ordinary unicast after the broadcast probes"
expect_ping "hostA -> 10.0.0.1 (unicast) still answered" $T-a 10.0.0.1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
