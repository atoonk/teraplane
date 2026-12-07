#!/usr/bin/env bash
# 227 — RIB administrative-distance selection and failover. Two sources advertise the SAME prefix via
# different next-hops with different distances; the lower distance wins and traffic egresses its path.
# When the winner withdraws, the runner-up must be PROMOTED into the FIB (not black-holed) and traffic
# must shift to its path. This exercises best-path recompute on withdraw - a classic control-plane
# failure point.
#
#   hostA ─ e227a teraplane ┬ e227b nextB 10.9.0.2  (ospf, distance 110)
#                       └ e227c nextC 10.8.0.2  (bgp,  distance 20)   [both advertise 10.20.0.0/24]
source "$(dirname "$0")/../lib/common.sh"
T=e227
SOCK="$RUNDIR/$T.sock"

section "Topology (two egress paths, static neighbors so no ARP is needed)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-c ip addr add 10.8.0.2/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address); MC=$(innns $T-c cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
    ${T}c { driver afpacket; address 10.8.0.1/24; }
}
routing {
    table main {
    }
    neighbor 10.9.0.2 $MB;
    neighbor 10.8.0.2 $MC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
# which egress port carries traffic to 10.20.0.5?
egress() {
	local CB="$RUNDIR/b.pcap" CC="$RUNDIR/c.pcap"
	ip netns exec $T-b tcpdump -n --immediate-mode -i eth0 -w "$CB" "dst net 10.20.0.0/24" >/dev/null 2>&1 & local qb=$!
	ip netns exec $T-c tcpdump -n --immediate-mode -i eth0 -w "$CC" "dst net 10.20.0.0/24" >/dev/null 2>&1 & local qc=$!
	sleep 0.4
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.5')/ICMP()]*5, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
	sleep 0.4; kill $qb $qc 2>/dev/null; wait $qb $qc 2>/dev/null
	local nb nc; nb=$(tcpdump -nr "$CB" 2>/dev/null | grep -c 10.20.0.5); nc=$(tcpdump -nr "$CC" 2>/dev/null | grep -c 10.20.0.5)
	if [ "$nc" -gt "$nb" ]; then echo C; elif [ "$nb" -gt "$nc" ]; then echo B; else echo none; fi
}

section "both sources advertise the prefix; the lower distance (bgp 20) wins"
rc "$SOCK" rib register ospf -distance 110 >/dev/null 2>&1
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add ospf 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
rc "$SOCK" rib add bgp  10.20.0.0/24 10.8.0.2 >/dev/null 2>&1
sleep 0.4
expect_show "show route selects bgp (distance 20)"     "$SOCK" "selected: bgp" -- show route 10.20.0.5
expect_show "the ospf route is shadowed (higher distance)" "$SOCK" "shadow|ospf" -- show route 10.20.0.5
e1=$(egress); info "egress path with both routes present: $e1"
[ "$e1" = C ] && pass "traffic egresses the bgp path (port C, distance 20)" || fail "traffic did not take the winning bgp path (got $e1)"

section "withdraw the winner: the runner-up (ospf) is promoted, traffic fails over"
rc "$SOCK" rib del bgp 10.20.0.0/24 >/dev/null 2>&1
sleep 0.5
expect_show "show route now selects ospf (distance 110)" "$SOCK" "selected: ospf" -- show route 10.20.0.5
e2=$(egress); info "egress path after withdrawing bgp: $e2"
[ "$e2" = B ] && pass "traffic FAILED OVER to the ospf path (port B) - no black-hole" || fail "failover did not shift to ospf (got $e2)"

section "withdraw the last route: the prefix is finally black-holed"
rc "$SOCK" rib del ospf 10.20.0.0/24 >/dev/null 2>&1
sleep 0.4
expect_show "show route reports no-route once both are gone" "$SOCK" "no-route|no match" -- show route 10.20.0.5
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
