#!/usr/bin/env bash
# 110 — traffic addressed to the ROUTER ITSELF (local delivery), not through it. The router
# answers ICMP echo on every one of its addresses (primary + secondary, v4 + v6), but it is
# not a host: a TCP/UDP connection to a random port on it does not open (nothing listens),
# and self-addressed traffic is delivered locally, never forwarded out another port.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e110a teraplane e110b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e110
SOCK="$RUNDIR/$T.sock"

section "Topology (router with a secondary v4 address + v6)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 10.0.0.2/24; address 2001:db8:a::1/64; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "the router answers ICMP echo on ALL its addresses"
expect_ping  "primary v4 address 10.0.0.1"   $T-a 10.0.0.1
expect_ping  "secondary v4 address 10.0.0.2" $T-a 10.0.0.2
expect_ping6 "v6 address 2001:db8:a::1"       $T-a 2001:db8:a::1
expect_ping  "the far-side address 10.0.1.1 (routed to, then local)" $T-a 10.0.1.1

section "the router is not a host: a random TCP/UDP port does not open"
expect_tcp_refused "TCP to the router:9999 does not connect" $T-a 10.0.0.1 9999
# a UDP probe to a closed router port gets no service (nc -u -z returns non-open)
if innns $T-a nc -u -z -w2 10.0.0.1 9999 >/dev/null 2>&1 && innns $T-a bash -c 'exec 3<>/dev/udp/10.0.0.1/9999 && echo hi >&3 && read -t1 -u3 x' 2>/dev/null; then fail "a router UDP port unexpectedly served"; else pass "UDP to the router:9999 has no service"; fi

section "ICMP echo to a router address is NOT forwarded out another port"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "icmp" "$CAP"
innns $T-a ping -c2 -i0.3 -W1 10.0.0.1 >/dev/null 2>&1   # to the router's own address
sleep 0.3; stop_capture
pcap_lacks "a ping to the router's own address never egressed the other port" "$CAP" "> 10\.0\.0\.1"

section "self-addressed does not disturb through-forwarding"
expect_ping "hostA still reaches hostB through the router" $T-a 10.0.1.10
expect_show "show neighbors learned hostA" "$SOCK" "10.0.0.10" -- show neighbors
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
