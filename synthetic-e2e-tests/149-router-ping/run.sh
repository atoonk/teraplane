#!/usr/bin/env bash
# 149 — a ROUTER-sourced ping. `teractl ping` originates ICMP echo from the dataplane itself (not
# from a host behind it), driving the worker-owned send path: it resolves the next-hop by ARP, emits
# the echo from the egress interface's own address, stamps the round-trip time, and reports
# sent/received. Every traceroute/ping scenario so far was host-sourced; this exercises the router as
# an ICMP *source*. It must reach a connected neighbor and a routed destination, report loss for an
# unreachable one, and honor the -table (VRF) selector.
#
#   hostA 10.0.0.10 ─ e149a teraplane e149b ─ hostB 10.9.0.2 (owns 10.20.0.0/24)
source "$(dirname "$0")/../lib/common.sh"
T=e149
SOCK="$RUNDIR/$T.sock"
recv() { rc "$SOCK" ping "$1" -count "${2:-3}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '/sent,/ && /received/{for(i=1;i<=NF;i++) if($i=="received,") print $(i-1)}'; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
    }
}
routing {
    table main {
        route 10.20.0.0/24 {
            next-hop 10.9.0.2;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1

section "the router pings a directly-connected neighbor"
r=$(recv 10.0.0.10); info "router ping 10.0.0.10: $r/3 received"
[ "${r:-0}" -ge 1 ] && pass "router -> connected hostA got replies ($r/3)" || fail "router ping to hostA got nothing"

section "the router pings a ROUTED destination (next-hop resolved by ARP)"
r=$(recv 10.20.0.10); info "router ping 10.20.0.10: $r/3 received"
[ "${r:-0}" -ge 1 ] && pass "router -> 10.20.0.10 via the next-hop got replies ($r/3)" || fail "router ping to the routed dest got nothing"

section "the router-sourced echo really leaves from the router's own interface address"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "icmp" "$CAP"
rc "$SOCK" ping 10.9.0.2 -count 3 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_has "the echo request is sourced from the router's interface IP 10.9.0.1" "$CAP" "10\.9\.0\.1 > 10\.9\.0\.2: ICMP echo request"

section "an unreachable destination reports full loss (no crash)"
r=$(recv 198.18.7.7); info "router ping 198.18.7.7 (no route): ${r:-0}/3 received"
[ "${r:-0}" -eq 0 ] && pass "router ping to a no-route dest received nothing (reported as loss)" || fail "unexpected replies from an unroutable dest ($r)"

section "the -table selector is honored"
out=$(rc "$SOCK" ping 10.0.0.10 -table main -count 2 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
echo "$out" | grep -qE "table main" && pass "the router ping ran in the named table (main)" || fail "ping did not report the table selector"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
