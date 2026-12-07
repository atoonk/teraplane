#!/usr/bin/env bash
# 228 — config-static vs RIB-ephemeral precedence. A committed static route (distance 1) and an agent-
# injected route (distance 20) for the SAME prefix compete by administrative distance: the static wins.
# When the operator removes the static via commit, the dynamic route must take over the FIB; re-adding
# the static reclaims it. This pins that config and dynamic routes share one RIB and are ranked by
# distance, with correct handoff in both directions.
#
#   hostA ─ e228a teraplane ┬ e228b 10.9.0.2  (static path, distance 1)
#                       └ e228c 10.8.0.2  (bgp path, distance 20)   [both for 10.20.0.0/24]
source "$(dirname "$0")/../lib/common.sh"
T=e228
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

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
        route 10.20.0.0/24 { next-hop 10.9.0.2; }
    }
    neighbor 10.9.0.2 $MB;
    neighbor 10.8.0.2 $MC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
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

section "the static (distance 1) wins over the agent route (distance 20)"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add bgp 10.20.0.0/24 10.8.0.2 >/dev/null 2>&1
sleep 0.4
expect_show "show route selects the static route" "$SOCK" "selected: static" -- show route 10.20.0.5
e1=$(egress); info "egress with both present: $e1"
[ "$e1" = B ] && pass "traffic takes the static path (port B, distance 1)" || fail "static did not win (got $e1)"

section "remove the static via commit: the agent route takes over"
rc "$SOCK" delete routing table main route 10.20.0.0/24 >/dev/null 2>&1
expect_ok "commit the static removal" rc "$SOCK" commit
sleep 0.5
expect_show "show route now selects the bgp agent route" "$SOCK" "selected: bgp" -- show route 10.20.0.5
e2=$(egress); info "egress after removing the static: $e2"
[ "$e2" = C ] && pass "traffic handed over to the bgp path (port C, distance 20)" || fail "the dynamic route did not take over (got $e2)"

section "re-add the static: it reclaims the FIB"
rc "$SOCK" set routing table main route 10.20.0.0/24 next-hop 10.9.0.2 >/dev/null 2>&1
expect_ok "commit the static re-add" rc "$SOCK" commit
sleep 0.5
expect_show "show route selects the static again" "$SOCK" "selected: static" -- show route 10.20.0.5
e3=$(egress); info "egress after re-adding the static: $e3"
[ "$e3" = B ] && pass "traffic reclaimed by the static path (port B)" || fail "the static did not reclaim (got $e3)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
