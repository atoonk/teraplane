#!/usr/bin/env bash
# 136 — 802.1p priority (PCP) across a routed VLAN hop. When teraplane ROUTES between two VLAN
# subinterfaces it builds a fresh egress L2 header, so the ingress PCP is not carried onto the
# egress tag (it comes out priority 0) - the L3 DSCP is the marking that survives a routed hop
# (scenario 133), not the L2 PCP. This pins that behavior so an operator does not assume CoS is
# transparent through a router. (The IP-layer DSCP inside the frame is still preserved.)
#
#   hostA eth0.10 10.10.0.10 (PCP 5) ┐ trunk bridge ─ e136t teraplane (vlan 10 / vlan 20 subifs)
#   hostB eth0.20 10.20.0.10          ┘
source "$(dirname "$0")/../lib/common.sh"
T=e136
SOCK="$RUNDIR/$T.sock"

section "Topology (two VLAN hosts on one trunk into a router-on-a-stick)"
nsadd $T-a; nsadd $T-b
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}t type veth peer name ${T}tp; _LINK+=(${T}t)
ip link set ${T}tp master ${T}br up; ip link set ${T}t up
ethtool -K ${T}t tx off rx off >/dev/null 2>&1; ethtool -K ${T}tp tx off rx off >/dev/null 2>&1
vlink ${T}pa $T-a eth0; ip link set ${T}pa master ${T}br up
vlink ${T}pb $T-b eth0; ip link set ${T}pb master ${T}br up
innns $T-a ip link add link eth0 name eth0.10 type vlan id 10; innns $T-a ip link set eth0.10 up
innns $T-a ip addr add 10.10.0.10/24 dev eth0.10; innns $T-a ip route add default via 10.10.0.1
innns $T-b ip link add link eth0 name eth0.20 type vlan id 20; innns $T-b ip link set eth0.20 up
innns $T-b ip addr add 10.20.0.10/24 dev eth0.20; innns $T-b ip route add default via 10.20.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}t {
        driver afpacket;
        vlan 10 {
            address 10.10.0.1/24;
        }
        vlan 20 {
            address 10.20.0.1/24;
        }
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.10.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.20.0.1 >/dev/null 2>&1
TMAC=$(cat /sys/class/net/${T}t/address)

section "inter-VLAN routing works (control)"
expect_ping "hostA (VLAN10) -> hostB (VLAN20) across the router" $T-a 10.20.0.10

section "a PCP-5 frame on ingress egresses the other VLAN with priority reset (not preserved)"
# craft a VLAN-10 frame with PCP 5 carrying DSCP 0xb8, dst = hostB; capture the egress VLAN-20 frame
CAP="$RUNDIR/eg.pcap"; capture $T-b eth0 "vlan 20" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$TMAC')/Dot1Q(vlan=10,prio=5)/IP(src='10.10.0.10',dst='10.20.0.10',tos=0xb8)/ICMP()/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
info "egress tags seen: $(tcpdump -e -n -r "$CAP" 2>/dev/null | grep -oE 'vlan 20, p [0-9]' | sort -u | tr '\n' ' ')"
pcap_has_l2 "the egress frame is VLAN-20 tagged (routed onto the other VLAN)" "$CAP" "vlan 20"
if tcpdump -e -n -r "$CAP" 2>/dev/null | grep -qE "vlan 20, p [1-9]"; then fail "egress PCP was carried over (expected reset to 0)"; else pass "egress PCP is 0 (ingress priority not preserved across the routed hop)"; fi

section "but the L3 DSCP inside the frame IS preserved"
innns $T-b python3 -c "
from scapy.all import *
pk=sniff(iface='eth0.20',timeout=3,count=1,filter='icmp')
for p in pk:
    if IP in p: print('DSCP 0x%02x' % p[IP].tos)" >"$RUNDIR/d.txt" 2>/dev/null & SN=$!
sleep 0.6
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$TMAC')/Dot1Q(vlan=10,prio=5)/IP(src='10.10.0.10',dst='10.20.0.10',tos=0xb8)/ICMP()/Raw(b'y'), iface='eth0', count=4, verbose=0)" 2>/dev/null
wait $SN 2>/dev/null
grep -q "0xb8" "$RUNDIR/d.txt" && pass "the IP DSCP 0xb8 survived the routed VLAN hop ($(cat "$RUNDIR/d.txt"))" || fail "DSCP not preserved ($(cat "$RUNDIR/d.txt"))"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
