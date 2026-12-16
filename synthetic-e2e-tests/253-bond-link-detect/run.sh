#!/usr/bin/env bash
# 253 — bond link up/down detection (Phase 3). A bond only load-balances over member links that are
# actually UP. Bringing a member's link down must shift its flows to the surviving member within the
# monitor's poll (reachability holds via the survivor); bringing it back up must re-add it. Downing ALL
# members takes the bond down (traffic drops); one coming back restores it. `show bond` reports each
# member's live link state.
#
#   gen 10.0.0.10 ─ e253i teraplane ┬ e253m0 ┐ (bridge) ─ host 10.0.9.10
#                    bond0 10.0.9.1 └ e253m1 ┘   (members brought up/down)
source "$(dirname "$0")/../lib/common.sh"
T=e253
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology (bond0 over two members into a Linux bridge)"
nsadd $T-g; nsadd $T-h
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}h $T-h eth0
ip link set ${T}h master $BR up
innns $T-h ip addr add 10.0.9.10/24 dev eth0; innns $T-h ip route add default via 10.0.9.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1
innns $T-g ping -c1 -W1 10.0.9.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}i/address) # the router port the host sends to

# capture the egress split of 300 UDP flows across the two members
split() {
	local C0="$RUNDIR/s0.pcap" C1="$RUNDIR/s1.pcap" q0 q1
	tcpdump -ln -i ${T}m0b --immediate-mode -w "$C0" "udp and dst 10.0.9.10" >/dev/null 2>&1 & q0=$!
	tcpdump -ln -i ${T}m1b --immediate-mode -w "$C1" "udp and dst 10.0.9.10" >/dev/null 2>&1 & q1=$!
	sleep 0.4
	innns $T-g python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.9.10')/UDP(sport=20000+i,dport=9)/Raw(b'x') for i in range(300)], iface='eth0', inter=0.002, verbose=0)" 2>/dev/null
	sleep 0.7; kill $q0 $q1 2>/dev/null; wait $q0 $q1 2>/dev/null
	echo "$(tcpdump -nr "$C0" 2>/dev/null | grep -c '10.0.9.10.9') $(tcpdump -nr "$C1" 2>/dev/null | grep -c '10.0.9.10.9')"
}
linkstate() { rc "$SOCK" show bond 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v m="$1" '$3==m{print $5}'; }

section "baseline: both member links are up and carry traffic"
read n0 n1 < <(split); info "baseline split: m0=$n0 m1=$n1"
[ "$n0" -ge 1 ] && [ "$n1" -ge 1 ] && pass "both members carry traffic while up" || fail "a member is idle at baseline (m0=$n0 m1=$n1)"
[ "$(linkstate ${T}m0)" = up ] && [ "$(linkstate ${T}m1)" = up ] && pass "show bond reports both members up" || fail "show bond link state wrong at baseline"

section "member m0 link goes DOWN: its flows shift to m1"
ip link set ${T}m0 down
sleep 1.0   # let the link monitor poll (250ms) and reprogram
read d0 d1 < <(split); info "after m0 down: m0=$d0 m1=$d1"
[ "$d0" -eq 0 ] && pass "no traffic egresses the down member m0" || fail "traffic still on the down m0 ($d0)"
[ "$d1" -ge 100 ] && pass "all traffic shifted to the surviving member m1 ($d1)" || fail "traffic did not shift to m1 ($d1)"
[ "$(linkstate ${T}m0)" = down ] && pass "show bond reports m0 down" || fail "show bond still shows m0 up"
expect_ping "reachability holds over the surviving member" $T-g 10.0.9.10

section "member m0 link comes back UP: it rejoins the load-balance"
ip link set ${T}m0 up
sleep 1.0
read u0 u1 < <(split); info "after m0 up: m0=$u0 m1=$u1"
[ "$u0" -ge 1 ] && pass "m0 rejoined and carries traffic again ($u0)" || fail "m0 did not rejoin ($u0)"
[ "$(linkstate ${T}m0)" = up ] && pass "show bond reports m0 up again" || fail "show bond still shows m0 down"

section "ALL members down: the bond is down (traffic drops); one back up restores it"
ip link set ${T}m0 down; ip link set ${T}m1 down
sleep 1.0
expect_noping "the destination is unreachable while every member is down" $T-g 10.0.9.10
ip link set ${T}m1 up
sleep 1.0
expect_ping "reachability restored once a member is back up" $T-g 10.0.9.10
ip link set ${T}m0 up
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
