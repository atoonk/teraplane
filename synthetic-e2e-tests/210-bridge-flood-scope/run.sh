#!/usr/bin/env bash
# 210 — L2 flood containment. Broadcast and unknown-unicast frames must flood ONLY within their bridge
# domain, never leaking to a routed (non-member) port. Two VLAN-10 hosts share bridge domain bd10; a
# third host lives on an ordinary routed port. A broadcast and an unknown-unicast from one bridged host
# reach the other bridged host but NEVER the routed host - the flood is scoped to the domain.
#
#   h1 10.5.0.11 (vlan10) ┐
#                          ├─ e210a/e210b  bd10   teraplane
#   h2 10.5.0.12 (vlan10) ┘
#   h3 10.9.0.10 ─ e210c (routed, NOT in bd10)
source "$(dirname "$0")/../lib/common.sh"
T=e210
SOCK="$RUNDIR/$T.sock"

section "Topology (two bridged VLAN-10 hosts + one routed host)"
nsadd $T-1; nsadd $T-2; nsadd $T-3
vlink ${T}a $T-1 eth0; vlink ${T}b $T-2 eth0; vlink ${T}c $T-3 eth0
for h in 1 2; do
	innns $T-$h ip link add link eth0 name eth0.10 type vlan id 10
	innns $T-$h ip link set eth0.10 up
done
innns $T-1 ip addr add 10.5.0.11/24 dev eth0.10
innns $T-2 ip addr add 10.5.0.12/24 dev eth0.10
innns $T-3 ip addr add 10.9.0.10/24 dev eth0; innns $T-3 ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; vlan 10 { bridge-domain bd10; } }
    ${T}b { driver afpacket; vlan 10 { bridge-domain bd10; } }
    ${T}c { driver afpacket; address 10.9.0.1/24; }
}
bridge-domains { bd10 { mac 02:00:00:00:10:01; } }
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
expect_ping "baseline: bridged h1 -> h2 (same domain)" $T-1 10.5.0.12
H1MAC=$(innns $T-1 cat /sys/class/net/eth0.10/address)

section "a broadcast from h1 floods to h2 (member) but NOT to h3 (routed port)"
C2="$RUNDIR/h2.pcap"; C3="$RUNDIR/h3.pcap"
ip netns exec $T-2 tcpdump -ln -e -i eth0.10 -w "$C2" "arp or udp port 7777" >/dev/null 2>&1 & Q2=$!
ip netns exec $T-3 tcpdump -ln -e -i eth0 -w "$C3" "arp or udp port 7777" >/dev/null 2>&1 & Q3=$!
sleep 0.4
innns $T-1 python3 -c "from scapy.all import *; sendp(Ether(src='$H1MAC',dst='ff:ff:ff:ff:ff:ff')/IP(src='10.5.0.11',dst='10.5.0.255')/UDP(sport=1,dport=7777)/Raw(b'bcast'), iface='eth0.10', count=4, verbose=0)" 2>/dev/null
sleep 0.6; kill $Q2 $Q3 2>/dev/null; wait $Q2 $Q3 2>/dev/null
b2=$(tcpdump -nr "$C2" 2>/dev/null | grep -c 7777); b3=$(tcpdump -nr "$C3" 2>/dev/null | grep -c 7777)
info "broadcast reached h2 (member): $b2 ; h3 (routed): $b3"
[ "$b2" -ge 1 ] && pass "the broadcast flooded to the other bridge member (h2)" || fail "the broadcast did not reach h2"
[ "$b3" -eq 0 ] && pass "the broadcast did NOT leak to the routed port (h3)" || fail "the broadcast leaked to h3 ($b3)"

section "an unknown-unicast from h1 floods within the domain but NOT to the routed port"
C2b="$RUNDIR/h2b.pcap"; C3b="$RUNDIR/h3b.pcap"
ip netns exec $T-2 tcpdump -ln -e -i eth0.10 -w "$C2b" "udp port 8888" >/dev/null 2>&1 & Q2=$!
ip netns exec $T-3 tcpdump -ln -e -i eth0 -w "$C3b" "udp port 8888" >/dev/null 2>&1 & Q3=$!
sleep 0.4
# destination MAC never learned anywhere -> unknown unicast -> floods within bd10 only
innns $T-1 python3 -c "from scapy.all import *; sendp(Ether(src='$H1MAC',dst='02:00:00:de:ad:99')/IP(src='10.5.0.11',dst='10.5.0.99')/UDP(sport=1,dport=8888)/Raw(b'unk'), iface='eth0.10', count=4, verbose=0)" 2>/dev/null
sleep 0.6; kill $Q2 $Q3 2>/dev/null; wait $Q2 $Q3 2>/dev/null
u2=$(tcpdump -nr "$C2b" 2>/dev/null | grep -c 8888); u3=$(tcpdump -nr "$C3b" 2>/dev/null | grep -c 8888)
info "unknown-unicast reached h2: $u2 ; h3 (routed): $u3"
[ "$u2" -ge 1 ] && pass "the unknown-unicast flooded within the domain (h2)" || fail "the unknown-unicast did not reach h2"
[ "$u3" -eq 0 ] && pass "the unknown-unicast did NOT leak to the routed port (h3)" || fail "the unknown-unicast leaked to h3 ($u3)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
