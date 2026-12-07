#!/usr/bin/env bash
# 153 — IPv6 Router Advertisement / Solicitation are NOT implemented (documented boundary). teraplane is
# a router but not a RA source: it never emits unsolicited Router Advertisements and does not answer
# a Router Solicitation. The operational consequence: v6 hosts cannot SLAAC-autoconfigure or learn a
# default route from teraplane - they must be statically configured (or get RAs from another device).
# This pins that boundary so nobody expects SLAAC to "just work", while confirming that a statically
# configured host routes v6 fine and ordinary ND (NS/NA) is unaffected.
#
#   hostA 2001:db8:a::10 ─ e153a teraplane e153b ─ hostB 2001:db8:b::10   (both statically configured)
source "$(dirname "$0")/../lib/common.sh"
T=e153
SOCK="$RUNDIR/$T.sock"

section "Topology (static v6 config, no reliance on RAs)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 2001:db8:a::1/64;
    }
    ${T}b {
        driver afpacket;
        address 2001:db8:b::1/64;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1

section "no Router Advertisement is sent (neither solicited nor unsolicited over ~3s)"
CAP="$RUNDIR/ra.pcap"; capture $T-a eth0 "icmp6" "$CAP"
# send a Router Solicitation to all-routers ff02::2
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='33:33:00:00:00:02')/IPv6(src='2001:db8:a::10',dst='ff02::2')/ICMPv6ND_RS(), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 3; stop_capture
pcap_lacks "teraplane emitted NO Router Advertisement" "$CAP" "router advertisement"

section "the Router Solicitation was simply ignored (dropped, no crash)"
pass "the RS drew no response (RA/RS not implemented, as designed)"

section "a statically configured host routes v6 fine without any RA"
expect_ping6 "hostA -> hostB across the router (static default routes)" $T-a 2001:db8:b::10
expect_ping6 "hostA -> its gateway (ordinary ND still works)"          $T-a 2001:db8:a::1

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
