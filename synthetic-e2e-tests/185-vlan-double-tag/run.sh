#!/usr/bin/env bash
# 185 — VLAN hopping via double-tagging. The classic switch attack sends a frame with TWO 802.1Q
# tags: a switch with a NATIVE VLAN strips the outer tag and then switches the frame on the INNER
# tag, letting an attacker on one VLAN inject into another. teraplane has no native/untagged VLAN, so it
# demuxes strictly on the OUTER tag; the inner tag is just payload of the outer VLAN's frame (and,
# being a 0x8100 ethertype rather than IP, it is not a routable packet). So a frame double-tagged
# (outer VLAN 10, inner VLAN 20) does NOT reach the VLAN-20 host - no hopping. Legit single-tagged
# traffic on both VLANs is unaffected.
#
#   hostA eth0.10 10.10.0.10 / hostB eth0.20 10.20.0.10 ─ trunk ─ e185t teraplane
source "$(dirname "$0")/../lib/common.sh"
T=e185
SOCK="$RUNDIR/$T.sock"

section "Topology (two VLAN hosts on one trunk)"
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
        vlan 10 { address 10.10.0.1/24; }
        vlan 20 { address 10.20.0.1/24; }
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

section "baseline: normal single-tagged inter-VLAN routing works"
expect_ping "hostA (VLAN10) -> hostB (VLAN20) via the router" $T-a 10.20.0.10

section "a DOUBLE-TAGGED frame (outer VLAN10, inner VLAN20) does NOT hop to VLAN 20"
# capture INCOMING on hostB (VLAN20): a hop would deliver the injected packet here
ip netns exec $T-b tcpdump -ln -Q in -i eth0.20 -w "$RUNDIR/b.pcap" "icmp" >/dev/null 2>&1 & QC=$!
sleep 0.3
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$TMAC')/Dot1Q(vlan=10)/Dot1Q(vlan=20)/IP(src='10.10.0.10',dst='10.20.0.10')/ICMP(id=0xDEAD), iface='eth0', count=4, verbose=0)" 2>/dev/null
sleep 0.5; kill $QC 2>/dev/null; wait $QC 2>/dev/null
pcap_lacks "the double-tagged injection did NOT reach the VLAN-20 host (no hopping)" "$RUNDIR/b.pcap" "id 0xdead\|10.10.0.10 > 10.20.0.10"

section "both VLANs still work normally after the injection attempt"
expect_ping "hostA (VLAN10) -> hostB (VLAN20) still routes" $T-a 10.20.0.10
expect_ping "hostB (VLAN20) -> hostA (VLAN10) still routes" $T-b 10.10.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
