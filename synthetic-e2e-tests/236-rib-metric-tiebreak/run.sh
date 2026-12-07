#!/usr/bin/env bash
# 236 — RIB best-path tiebreak by metric. When two candidates for a prefix have the SAME administrative
# distance, the lower metric wins (distance first, then metric - docs/DESIGN-RIB.md). This pushes the
# same prefix from two equal-distance sources with different metrics and confirms the lower-metric path
# is selected and carried, and that raising the winner's metric flips the selection.
#
#   hostA ─ e236a teraplane ┬ e236b 10.9.0.2 (src a, metric 50)
#                       └ e236c 10.8.0.2 (src b, metric 200)   [both distance 20, prefix 10.20.0.0/24]
source "$(dirname "$0")/../lib/common.sh"
T=e236
SOCK="$RUNDIR/$T.sock"

section "Topology"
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
egress() {
	local CB="$RUNDIR/b.pcap" CC="$RUNDIR/c.pcap"
	ip netns exec $T-b tcpdump -n --immediate-mode -i eth0 -w "$CB" "dst net 10.20.0.0/24" >/dev/null 2>&1 & local qb=$!
	ip netns exec $T-c tcpdump -n --immediate-mode -i eth0 -w "$CC" "dst net 10.20.0.0/24" >/dev/null 2>&1 & local qc=$!
	sleep 0.4
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.5')/ICMP()]*5, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
	sleep 0.4; kill $qb $qc 2>/dev/null; wait $qb $qc 2>/dev/null
	local nb nc; nb=$(tcpdump -nr "$CB" 2>/dev/null | grep -c 10.20.0.5); nc=$(tcpdump -nr "$CC" 2>/dev/null | grep -c 10.20.0.5)
	if [ "$nb" -gt "$nc" ]; then echo B; elif [ "$nc" -gt "$nb" ]; then echo C; else echo none; fi
}

section "same distance, different metric: the lower metric (path B, 50) wins"
rc "$SOCK" rib register a -distance 20 >/dev/null 2>&1
rc "$SOCK" rib register b -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add a 10.20.0.0/24 10.9.0.2 -metric 50  >/dev/null 2>&1
rc "$SOCK" rib add b 10.20.0.0/24 10.8.0.2 -metric 200 >/dev/null 2>&1
sleep 0.4
e1=$(egress); info "egress with metric 50 vs 200: $e1"
[ "$e1" = B ] && pass "the lower-metric path (B, metric 50) is selected" || fail "metric tiebreak did not pick the lower metric (got $e1)"

section "raise the winner's metric above the other: selection flips to path C"
rc "$SOCK" rib add a 10.20.0.0/24 10.9.0.2 -metric 300 >/dev/null 2>&1  # a is now worse than b (200)
sleep 0.4
e2=$(egress); info "egress after raising a's metric to 300: $e2"
[ "$e2" = C ] && pass "selection flipped to path C (now the lower metric)" || fail "raising the metric did not flip selection (got $e2)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
