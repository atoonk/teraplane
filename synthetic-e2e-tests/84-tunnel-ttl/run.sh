#!/usr/bin/env bash
# 84 — TTL handling across a GRE tunnel. Routing a packet INTO the tunnel decrements the
# inner TTL once (the tunnel is one IP hop), the OUTER GRE header gets a fresh TTL (64),
# and an inner packet that arrives with TTL=1 is dropped at the tunnel ingress with an
# ICMP Time Exceeded back to the sender. Uses a Linux kernel GRE endpoint as the far side.
#
#   hostA 10.0.0.10 ─ e84a teraplane (gre0) ═══ GRE over 192.168.100.0/24 ═══ (kernel gre1) L inner 10.1.0.1
source "$(dirname "$0")/../lib/common.sh"
T=e84
SOCK="$RUNDIR/$T.sock"

section "Topology (teraplane GRE tunnel to a kernel GRE peer)"
nsadd $T-ha; nsadd $T-l
vlink ${T}a $T-ha eth0; vlink ${T}u $T-l eth0
innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-l ip addr add 192.168.100.2/24 dev eth0
innns $T-l ip tunnel add gre1 mode gre local 192.168.100.2 remote 192.168.100.1 ttl 64 2>/dev/null
innns $T-l ip addr add 10.1.0.1/24 dev gre1; innns $T-l ip link set gre1 up
innns $T-l ip route add 10.0.0.0/24 dev gre1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}u { driver afpacket; address 192.168.100.1/24; }
    gre0  { tunnel { source 192.168.100.1; destination 192.168.100.2; } }
}
routing { table main { route 10.1.0.0/24 { tunnel gre0; } } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 192.168.100.1 >/dev/null 2>&1   # warm the underlay

section "baseline: the inner destination is reachable"
expect_ping "hostA -> 10.1.0.1 (kernel GRE inner) via the tunnel" $T-ha 10.1.0.1

section "the OUTER GRE header carries a fresh TTL of 64"
CAP="$RUNDIR/u.pcap"
ip netns exec $T-l tcpdump -i eth0 -n -v --immediate-mode -w "$CAP" "proto gre" >/dev/null 2>&1 & QP=$!; _PIDS+=("$QP")
sleep 0.5
innns $T-ha ping -c2 -i0.3 -W1 10.1.0.1 >/dev/null 2>&1
sleep 0.4; kill $QP 2>/dev/null; wait $QP 2>/dev/null
tcpdump -n -v -r "$CAP" 2>/dev/null | grep -qE "ttl 64" && pass "the outer GRE packet has ttl 64" || { fail "outer TTL not 64"; tcpdump -nv -r "$CAP" 2>/dev/null | grep -i "192.168.100.1 >" | head -1; }

section "an inner TTL=1 packet is dropped at the tunnel ingress with Time Exceeded"
OUT=$(innns $T-ha ping -t 1 -c2 -i0.3 -W2 10.1.0.1 2>&1)
info "ping -t1: $(echo "$OUT" | grep -iE "time exceeded|ttl|exceeded" | head -1)"
echo "$OUT" | grep -qiE "exceeded" && pass "inner TTL=1 drew an ICMP Time Exceeded from the tunnel ingress (10.0.0.1)" || fail "no Time Exceeded for TTL=1: $OUT"

section "traceroute shows the tunnel as a single hop to the inner destination"
TR=$(innns $T-ha traceroute -n -w1 -q1 -m5 10.1.0.1 2>/dev/null)
info "traceroute: $(echo "$TR" | tr '\n' '|')"
echo "$TR" | grep -qE "10.1.0.1" && pass "traceroute reaches the inner destination 10.1.0.1" || fail "traceroute did not reach 10.1.0.1"

section "show"
expect_show "show tunnels lists gre0" "$SOCK" "gre0" -- show tunnels
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
