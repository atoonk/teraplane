#!/usr/bin/env bash
# 258 — a VLAN trunk over a bond. bond0 carries two routed 802.1Q subinterfaces (bond0.100, bond0.200);
# the members trunk both VLANs into a Linux bridge. A host on VLAN 100 and a host on VLAN 200 sit behind
# the bridge; teraplane routes BETWEEN the VLANs through the bond. This exercises the whole new path: a tagged
# frame RX on any member classifies as the right subinterface, gets routed, and egresses the OTHER
# subinterface tagged with the bond MAC and load-balanced across the members. Proves aggregated-trunk
# (LAG + tagged VLANs), the classic reason to run a bond.
#
#   host-a eth0.100 10.0.100.10 ┐               ┌ bond0.100 10.0.100.1
#   host-b eth0.200 10.0.200.10 ┼ (bridge) ┬ m0 ┤  teraplane bond0
#                                          └ m1 ┘ bond0.200 10.0.200.1
source "$(dirname "$0")/../lib/common.sh"
T=e258
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology (bond trunks VLAN 100 + 200; a host on each VLAN behind the bridge)"
nsadd $T-a; nsadd $T-b
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
# host-a on VLAN 100
vlink ${T}a $T-a eth0; ip link set ${T}a master $BR up
innns $T-a ip link add link eth0 name eth0.100 type vlan id 100
innns $T-a ip link set eth0 up; innns $T-a ip link set eth0.100 up
innns $T-a ip addr add 10.0.100.10/24 dev eth0.100
innns $T-a ip route add 10.0.200.0/24 via 10.0.100.1
# host-b on VLAN 200
vlink ${T}b $T-b eth0; ip link set ${T}b master $BR up
innns $T-b ip link add link eth0 name eth0.200 type vlan id 200
innns $T-b ip link set eth0 up; innns $T-b ip link set eth0.200 up
innns $T-b ip addr add 10.0.200.10/24 dev eth0.200
innns $T-b ip route add 10.0.100.0/24 via 10.0.200.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  {
        bond { member ${T}m0; member ${T}m1; }
        vlan 100 { address 10.0.100.1/24; }
        vlan 200 { address 10.0.200.1/24; }
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.100.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.0.200.1 >/dev/null 2>&1

section "each VLAN reaches its gateway on the bond, and the bond routes between them"
expect_ping "host-a (VLAN 100) reaches its gateway bond0.100" $T-a 10.0.100.1
expect_ping "host-b (VLAN 200) reaches its gateway bond0.200" $T-b 10.0.200.1
expect_ping "host-a (VLAN 100) reaches host-b (VLAN 200) routed through the bond" $T-a 10.0.200.10
expect_ping "and the reverse (VLAN 200 -> VLAN 100)"                              $T-b 10.0.100.10

section "the inter-VLAN traffic egresses tagged (VLAN 200) and spreads across both members"
AMAC=$(innns $T-a cat /sys/class/net/eth0/address)
BMAC=$(innns $T-a ip neigh show 10.0.100.1 dev eth0.100 | awk '{print $3; exit}')   # bond0.100 MAC (ARP-resolved)
info "bond0.100 MAC (from host-a ARP): $BMAC"
C0="$RUNDIR/s0.pcap"; C1="$RUNDIR/s1.pcap"
tcpdump -ln -i ${T}m0b --immediate-mode -w "$C0" "vlan 200 and ip dst 10.0.200.10" >/dev/null 2>&1 & q0=$!
tcpdump -ln -i ${T}m1b --immediate-mode -w "$C1" "vlan 200 and ip dst 10.0.200.10" >/dev/null 2>&1 & q1=$!
sleep 0.4
# 300 UDP flows host-a(VLAN100) -> host-b(VLAN200), varying source port; addressed to the bond MAC so
# teraplane routes them (the kernel would do the same for real traffic; we send raw to control the 5-tuple).
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$BMAC',src='$AMAC')/Dot1Q(vlan=100)/IP(src='10.0.100.10',dst='10.0.200.10')/UDP(sport=20000+i,dport=9)/Raw(b'x') for i in range(300)], iface='eth0', inter=0.002, verbose=0)" 2>/dev/null
sleep 0.7; kill $q0 $q1 2>/dev/null; wait $q0 $q1 2>/dev/null
# the capture BPF ("vlan 200 and ip dst 10.0.200.10") already guarantees every stored frame is tagged for
# VLAN 200 and headed to host-b, so counting the stored frames per member IS the tagged-egress split.
n0=$(tcpdump -nr "$C0" 2>/dev/null | grep -c "10.0.200.10.9"); n1=$(tcpdump -nr "$C1" 2>/dev/null | grep -c "10.0.200.10.9")
info "tagged-egress split across members: m0=$n0 m1=$n1"
[ "$n0" -ge 1 ] && [ "$n1" -ge 1 ] && pass "the routed VLAN-200 egress load-balances across both members" || fail "tagged egress not spread (m0=$n0 m1=$n1)"
[ $((n0+n1)) -ge 250 ] && pass "nearly all flows egressed tagged for VLAN 200 ($((n0+n1))/300)" || fail "too few tagged frames egressed ($((n0+n1)))"

section "the box is healthy"
[ "$(rc "$SOCK" show bond 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -c "${T}m")" -eq 2 ] && pass "show bond lists both members" || fail "show bond member count wrong"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
