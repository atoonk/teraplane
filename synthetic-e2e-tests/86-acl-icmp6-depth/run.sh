#!/usr/bin/env bash
# 86 — ICMPv6 filtering. Blocking IPv6 echo-request (type 128) must NOT take down Neighbor
# Discovery (NS/NA, types 135/136) — a naive "drop all icmpv6" breaks v6 entirely. So a
# type-128 deny stops ping6 while ND still resolves and other v6 traffic (TCP) flows. The
# v6 analogue of scenario 04's icmp-type match, with the ND-safety caveat.
#
#   hostA 2001:db8:a::10 ─ e86a (ingress-acl guard) teraplane e86b ─ hostB 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e86
SOCK="$RUNDIR/$T.sock"
D6=2001:db8:b::10

section "Topology (IPv6)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; ingress-acl guard; }
    ${T}b { driver afpacket; address 2001:db8:b::1/64; }
}
acl { filter guard {
    term no-ping6 { family inet6; protocol icmpv6; icmp-type 128; action deny; }   # echo request
    default-action permit;
} }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-b "$D6" 80 "hostB6"

section "IPv6 echo-request (ping6) is blocked"
b=$(acl_hits "$SOCK" no-ping6)
expect_noping6 "hostA cannot ping6 hostB (type 128 denied)" $T-a "$D6"
expect_acl_hit "the no-ping6 term fired for the echo request" "$SOCK" no-ping6 "$b"

section "Neighbor Discovery still works (NS/NA not caught by the type-128 term)"
# hostA resolves the gateway and forwards despite ping6 being blocked; a TCP round trip
# proves ND + forwarding are intact.
expect_http "hostA -> hostB:80 over IPv6 still works (ND + TCP unaffected)" $T-a "http://[$D6]/"
expect_show "show neighbors resolved hostA's ND entry" "$SOCK" "2001:db8:a::10" -- show neighbors

section "the router itself is still reachable over v6 (its own ND answers)"
# hostB pinging its gateway is not filtered (guard is only on e86a)
expect_ping6 "hostB reaches its gateway 2001:db8:b::1" $T-b 2001:db8:b::1

section "a different ICMPv6 type is not caught by the type-128 term"
h=$(acl_hits "$SOCK" no-ping6)
innns $T-a python3 -c "from scapy.all import *; send(IPv6(dst='$D6')/ICMPv6EchoReply(), count=3, verbose=0)" 2>/dev/null; sleep 0.3
[ "$(acl_hits "$SOCK" no-ping6)" = "$h" ] && pass "an echo REPLY (type 129) is not matched by the type-128 term" || fail "type-128 term wrongly matched a different type"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
