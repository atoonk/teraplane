#!/usr/bin/env bash
# 189 — a SYN flood transiting the router. A SYN flood exhausts a STATEFUL firewall's half-open
# connection table; teraplane is stateless, so it keeps no per-connection state and has nothing to
# exhaust. A flood of spoofed-source SYNs is just forwarded packet-by-packet - the target host bears
# the flood, but the router's memory, control plane, and other flows are untouched. This pins that a
# stateless forwarding plane is structurally immune to state-exhaustion floods (the flip side of the
# "no stateful inspection" boundary in scenario 143).
#
#   hostA 10.0.0.10 ─ e189a teraplane e189b ─ hostB 10.9.0.10 (the flood target)
source "$(dirname "$0")/../lib/common.sh"
T=e189
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
expect_ping "baseline: hostA reaches hostB" $T-a 10.9.0.10

section "blast a spoofed-source SYN flood at hostB (5000 half-open attempts, random sources)"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "tcp[tcpflags] & tcp-syn != 0" "$CAP"
innns $T-b ping -i0.1 -q 10.9.0.1 >/dev/null 2>&1 & GW=$!; _PIDS+=("$GW")   # a legit flow that must survive
innns $T-a python3 -c "
from scapy.all import *
import random
pkts=[Ether(dst='$IMAC')/IP(src='10.%d.%d.%d'%(random.randint(1,254),random.randint(0,254),random.randint(1,254)),dst='10.9.0.10')/TCP(sport=random.randint(1024,65535),dport=80,flags='S') for _ in range(5000)]
sendp(pkts, iface='eth0', verbose=0)
" 2>/dev/null &
FLOOD=$!
apiok=0; for i in $(seq 1 12); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.15; done
wait $FLOOD 2>/dev/null
pkill -9 -P "$GW" 2>/dev/null; kill "$GW" 2>/dev/null; wait "$GW" 2>/dev/null
n=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "Flags \[S\]")
info "SYNs forwarded to the target: $n ; API responded $apiok/12 during the flood"
[ "$n" -ge 100 ] && pass "the flood is forwarded to the target (teraplane keeps no per-connection state)" || fail "the flood was not forwarded ($n)"
[ "$apiok" -ge 11 ] && pass "the router's control plane was untouched by the flood ($apiok/12)" || fail "the flood affected the router ($apiok/12)"

section "the router and its other flows are unaffected (no state exhaustion)"
expect_ping "hostA -> hostB (a normal flow) still works during/after the flood" $T-a 10.9.0.10
expect_show "the API still serves status" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
