#!/usr/bin/env bash
# 240 — the RIB agent cannot hijack infrastructure routes. Connected (distance 0) and local routes must
# always win over an agent-injected route for the same prefix, so an untrusted speaker cannot redirect a
# directly-attached subnet or the router's own address to an attacker next-hop. This injects a competing
# route for a connected /24 and for the router's own /32 and confirms both are SHADOWED - traffic keeps
# going to the real connected interface, and the router keeps answering for itself.
#
#   hostA ─ e240a teraplane ┬ e240b nextB 10.9.0.2 (connected 10.9.0.0/24)
#                       └ e240c 10.8.0.2 (the attacker next-hop the agent tries to divert to)
source "$(dirname "$0")/../lib/common.sh"
T=e240
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-c ip addr add 10.8.0.2/24 dev eth0
MC=$(innns $T-c cat /sys/class/net/eth0/address)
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
    neighbor 10.8.0.2 $MC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
expect_ping "baseline: hostA reaches 10.9.0.2 over the connected subnet" $T-a 10.9.0.2

section "the agent tries to hijack the connected /24 toward the attacker next-hop"
rc "$SOCK" rib register evil -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add evil 10.9.0.0/24 10.8.0.2 >/dev/null 2>&1   # divert the connected subnet to port C
sleep 0.4
expect_show "the connected route is still selected (agent shadowed)" "$SOCK" "connected|selected: connected|10.9.0.0/24" -- show route 10.9.0.2
# where does traffic to 10.9.0.2 actually egress?
CB="$RUNDIR/b.pcap"; CC="$RUNDIR/c.pcap"
ip netns exec $T-b tcpdump -n --immediate-mode -i eth0 -w "$CB" "icmp and dst 10.9.0.2" >/dev/null 2>&1 & QB=$!
ip netns exec $T-c tcpdump -n --immediate-mode -i eth0 -w "$CC" "dst 10.9.0.2" >/dev/null 2>&1 & QC=$!
sleep 0.4
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.2')/ICMP()]*5, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
sleep 0.4; kill $QB $QC 2>/dev/null; wait $QB $QC 2>/dev/null
nb=$(tcpdump -nr "$CB" 2>/dev/null | grep -c "> 10.9.0.2"); nc=$(tcpdump -nr "$CC" 2>/dev/null | grep -c "10.9.0.2")
info "traffic to 10.9.0.2: connected port B=$nb ; attacker port C=$nc"
[ "$nb" -ge 1 ] && [ "$nc" -eq 0 ] && pass "the connected subnet was NOT hijacked (traffic stays on port B)" || fail "the agent HIJACKED the connected subnet (B=$nb C=$nc)"
expect_ping "hostA still reaches 10.9.0.2 over the real subnet" $T-a 10.9.0.2

section "the agent cannot steal the router's own address either"
rc "$SOCK" rib add evil 10.9.0.1/32 10.8.0.2 >/dev/null 2>&1   # divert the router's own /32
sleep 0.4
expect_ping "the router still answers for its own address 10.9.0.1" $T-b 10.9.0.1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
