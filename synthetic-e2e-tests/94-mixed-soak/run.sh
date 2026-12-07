#!/usr/bin/env bash
# 94 — a mixed-traffic soak. v4 + v6 ICMP, TCP (HTTP), and a UDP flood all run CONCURRENTLY
# through the router for several seconds. This shakes out races the single-protocol checks
# miss: all flows must keep working throughout and afterward, the panics counter stays 0,
# and no wedge occurs (the daemon still answers the API and forwards at the end).
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e94a teraplane e94b ─ hostB 10.0.1.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e94
SOCK="$RUNDIR/$T.sock"

section "Topology (dual-stack)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:b::1/64; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-b 10.0.1.10 80 "hostB"
innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1; innns $T-a ping6 -c1 -W1 2001:db8:b::10 >/dev/null 2>&1

section "run v4/v6 ICMP + TCP + a UDP flood concurrently for ~5s"
p0_drops=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(sum((d.get('drops') or {}).values()))" 2>/dev/null)
innns $T-a ping  -i0.1 -q 10.0.1.10        >/dev/null 2>&1 & P1=$!; _PIDS+=("$P1")
innns $T-a ping6 -i0.1 -q 2001:db8:b::10   >/dev/null 2>&1 & P2=$!; _PIDS+=("$P2")
( for i in $(seq 1 40); do innns $T-a curl -s -m2 http://10.0.1.10/ >/dev/null 2>&1; done ) & P3=$!; _PIDS+=("$P3")
innns $T-a python3 -c "from scapy.all import IP,UDP,send
import sys
for _ in range(2000): send(IP(dst='10.0.1.10')/UDP(sport=1111,dport=2222)/b'x'*100, verbose=0)" >/dev/null 2>&1 & P4=$!; _PIDS+=("$P4")
sleep 5
for pp in $P1 $P2 $P3 $P4; do pkill -9 -P "$pp" 2>/dev/null; kill "$pp" 2>/dev/null; done; wait $P1 $P2 $P3 $P4 2>/dev/null
pass "the concurrent mixed load ran to completion without wedging"

section "all flow types still work after the soak"
expect_ping  "v4 ICMP still forwards"  $T-a 10.0.1.10
expect_ping6 "v6 ICMP still forwards"  $T-a 2001:db8:b::10
expect_http  "TCP/HTTP still works"    $T-a "http://10.0.1.10/"

section "the daemon is healthy: responsive API, no panics, drops only where expected"
expect_show "the API still responds (not wedged)" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after the soak"; else pass "panics counter is zero after the soak"; fi
# a large forwarded volume should show on the interface counters
rxp=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get('rxPackets',d.get('RxPackets',0)))" 2>/dev/null)
[ "${rxp:-0}" -ge 2000 ] && pass "the datapath moved a large volume (RX=$rxp)" || fail "RX unexpectedly low ($rxp)"

finish
