#!/usr/bin/env bash
# 234 — documented boundary: the RIB agent push API is single-next-hop per (source, prefix). Re-pushing
# the same prefix REPLACES the next-hop (it does not accumulate a multipath), and one prefix resolves to
# exactly one egress - the agent seat does not offer ECMP (that is a config-static capability, scenarios
# 209/224). This pins the boundary so a future multipath agent API is a conscious change, not a silent
# behavior shift.
#
#   hostA ─ e234a teraplane ┬ e234b 10.9.0.2 (path B)
#                       └ e234c 10.8.0.2 (path C)   [one agent, one prefix 10.20.0.0/24]
source "$(dirname "$0")/../lib/common.sh"
T=e234
SOCK="$RUNDIR/$T.sock"

section "Topology (two possible egress paths)"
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
# count egress packets on each port for a burst of DISTINCT flows (would spread if it were ECMP)
paths() {
	local CB="$RUNDIR/b.pcap" CC="$RUNDIR/c.pcap"
	ip netns exec $T-b tcpdump -n --immediate-mode -i eth0 -w "$CB" "dst net 10.20.0.0/24" >/dev/null 2>&1 & local qb=$!
	ip netns exec $T-c tcpdump -n --immediate-mode -i eth0 -w "$CC" "dst net 10.20.0.0/24" >/dev/null 2>&1 & local qc=$!
	sleep 0.4
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.%d'%(1+i))/UDP(sport=1000+i,dport=80)/Raw(b'x') for i in range(60)], iface='eth0', inter=0.003, verbose=0)" 2>/dev/null
	sleep 0.5; kill $qb $qc 2>/dev/null; wait $qb $qc 2>/dev/null
	echo "$(tcpdump -nr "$CB" 2>/dev/null | grep -c 10.20.0) $(tcpdump -nr "$CC" 2>/dev/null | grep -c 10.20.0)"
}

section "an agent pushes the prefix via path B"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
sleep 0.4
read nb nc < <(paths); info "path B=$nb path C=$nc"
[ "$nb" -gt 0 ] && [ "$nc" -eq 0 ] && pass "all flows egress path B (single path)" || fail "unexpected spread (B=$nb C=$nc)"

section "re-pushing the SAME prefix via path C REPLACES the next-hop (not an added path)"
rc "$SOCK" rib add bgp 10.20.0.0/24 10.8.0.2 >/dev/null 2>&1
sleep 0.4
expect_show "show route shows exactly one selected path" "$SOCK" "selected: bgp" -- show route 10.20.0.5
read nb nc < <(paths); info "path B=$nb path C=$nc"
[ "$nc" -gt 0 ] && [ "$nb" -eq 0 ] && pass "the re-push REPLACED the path (all flows now egress C, not split)" || fail "the re-push did not replace to a single path (B=$nb C=$nc)"

section "the agent route count stays 1 (a re-push is not a second route)"
n=$(rc "$SOCK" rib sources 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="bgp"{print $3+0}')
[ "$n" = 1 ] && pass "the source still reports exactly 1 route (single-path boundary)" || fail "route count is $n, expected 1"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
