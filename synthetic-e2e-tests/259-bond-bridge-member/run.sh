#!/usr/bin/env bash
# 259 — a bond as an L2 bridge member. bond0 joins bridge-domain "lan" (pure switching, no L3 of its own)
# alongside a plain access port. A host behind the bond (via the members into a Linux bridge) and a host on
# the access port share one L2 domain; teraplane switches between them. This proves the bond works as a bridge
# member: a frame RX on any member is bridged, and bridge egress toward the bond load-balances across the
# members (each flow hashed to one). The classic "LAG uplink into a switch" case.
#
#   host-A 10.0.5.10 ─ (Linux bridge) ┬ m0 ┐ teraplane bridge-domain "lan": { bond0(m0,m1), e259acc }
#                                     └ m1 ┘ e259acc ─ host-B 10.0.5.20
source "$(dirname "$0")/../lib/common.sh"
T=e259
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology (bond0 + an access port in one L2 bridge domain)"
nsadd $T-a; nsadd $T-b
# bond members trunk into a Linux bridge that host-A sits on
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}ha $T-a eth0; ip link set ${T}ha master $BR up
innns $T-a ip addr add 10.0.5.10/24 dev eth0
# access port: a direct veth to host-B
vlink ${T}acc $T-b eth0
innns $T-b ip addr add 10.0.5.20/24 dev eth0
ethtool -K ${T}acc tx off rx off >/dev/null 2>&1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}m0  { driver afpacket; }
    ${T}m1  { driver afpacket; }
    bond0   { bond { member ${T}m0; member ${T}m1; } bridge-domain lan; }
    ${T}acc { driver afpacket; bridge-domain lan; }
}
bridge-domains {
    lan { }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.5.20 >/dev/null 2>&1   # prime ARP/learning both ways
innns $T-b ping -c1 -W1 10.0.5.10 >/dev/null 2>&1

section "the two hosts are in one L2 domain, switched through the bond"
expect_ping "host-A (behind the bond) reaches host-B (access port), L2-switched" $T-a 10.0.5.20
expect_ping "host-B reaches host-A across the bond"                              $T-b 10.0.5.10

section "bridge egress toward the bond load-balances across the members"
BMAC=$(innns $T-b ip neigh show 10.0.5.10 dev eth0 | awk '{print $3; exit}')  # host-A MAC (learned via teraplane)
SMAC=$(innns $T-b cat /sys/class/net/eth0/address)
info "host-A MAC (as seen by host-B through the bond): $BMAC"
C0="$RUNDIR/s0.pcap"; C1="$RUNDIR/s1.pcap"
tcpdump -ln -i ${T}m0b --immediate-mode -w "$C0" "ip dst 10.0.5.10 and udp" >/dev/null 2>&1 & q0=$!
tcpdump -ln -i ${T}m1b --immediate-mode -w "$C1" "ip dst 10.0.5.10 and udp" >/dev/null 2>&1 & q1=$!
sleep 0.4
# 300 UDP flows host-B -> host-A (same L2 subnet, varying source port), addressed to host-A's MAC so teraplane
# bridges them out the bond; the bond hashes each 5-tuple to a member.
innns $T-b python3 -c "from scapy.all import *; sendp([Ether(dst='$BMAC',src='$SMAC')/IP(src='10.0.5.20',dst='10.0.5.10')/UDP(sport=20000+i,dport=9)/Raw(b'x') for i in range(300)], iface='eth0', inter=0.002, verbose=0)" 2>/dev/null
sleep 0.7; kill $q0 $q1 2>/dev/null; wait $q0 $q1 2>/dev/null
n0=$(tcpdump -nr "$C0" 2>/dev/null | grep -c "10.0.5.10.9"); n1=$(tcpdump -nr "$C1" 2>/dev/null | grep -c "10.0.5.10.9")
info "bridged-egress split across bond members: m0=$n0 m1=$n1"
[ "$n0" -ge 1 ] && [ "$n1" -ge 1 ] && pass "the L2 bond load-balances bridge egress across both members" || fail "bridged egress not spread (m0=$n0 m1=$n1)"
[ $((n0+n1)) -ge 250 ] && pass "nearly all flows egressed via the bond ($((n0+n1))/300)" || fail "too few flows egressed the bond ($((n0+n1)))"

section "the box is healthy"
[ "$(rc "$SOCK" show bond 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -c "${T}m")" -eq 2 ] && pass "show bond lists both members" || fail "show bond member count wrong"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
