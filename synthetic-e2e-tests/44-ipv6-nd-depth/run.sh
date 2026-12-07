#!/usr/bin/env bash
# 44 — IPv6 Neighbor Discovery in depth. Beyond plain reachability: teraplane must answer
# a Neighbor Solicitation for its own address (NA), and it must GLEAN — when it has to
# forward toward an unresolved next-hop it emits its own NS to resolve that next-hop
# on the wire (the v6 analogue of ARP-pending). show neighbors then lists the ND cache.
#
#   hostA 2001:db8:a::10 ─ e44a teraplane e44b ─ hostB 2001:db8:b::2 (also owns 2001:db8:c::10)
#   route 2001:db8:c::/64 { next-hop 2001:db8:b::2; }   (next-hop resolved by glean)
source "$(dirname "$0")/../lib/common.sh"
T=e44
SOCK="$RUNDIR/$T.sock"

section "Topology (IPv6)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::2/64 dev eth0 nodad;  innns $T-b ip -6 route add default via 2001:db8:b::1
innns $T-b ip -6 addr add 2001:db8:c::10/64 dev eth0 nodad   # the remote dst hostB answers for

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; }
    ${T}b { driver afpacket; address 2001:db8:b::1/64; }
}
routing { table main { route 2001:db8:c::/64 { next-hop 2001:db8:b::2; } } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "cold forward: teraplane answers ND for its own address AND gleans the next-hop"
# One cold ping to the REMOTE 2001:db8:c::10 drives both at once, on a fresh daemon:
#  - hostA solicits the gateway 2001:db8:a::1 -> teraplane replies with an NA   (capture on A)
#  - teraplane must forward toward the unresolved next-hop 2001:db8:b::2 -> it
#    emits its OWN NS to glean it                                          (capture on B)
# Two concurrent captures: background ip-netns-exec directly (a backgrounded shell
# function's tcpdump does not capture here).
ip netns exec $T-a tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/na.pcap"    icmp6 >/dev/null 2>&1 & PA=$!; _PIDS+=("$PA")
ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/glean.pcap" icmp6 >/dev/null 2>&1 & PB=$!; _PIDS+=("$PB")
sleep 0.6
innns $T-a ping6 -c2 -i0.3 -W2 2001:db8:c::10 >/dev/null 2>&1
sleep 0.4
kill $PA $PB 2>/dev/null; wait $PA $PB 2>/dev/null
pcap_has "teraplane answered the gateway NS with a Neighbor Advertisement (tgt 2001:db8:a::1)" "$RUNDIR/na.pcap"    "neighbor advertisement.*2001:db8:a::1|tgt is 2001:db8:a::1"
pcap_has "teraplane emitted its own Neighbor Solicitation to GLEAN next-hop 2001:db8:b::2"     "$RUNDIR/glean.pcap" "neighbor solicitation.*2001:db8:b::2|who has 2001:db8:b::2"

section "the gleaned next-hop now forwards end-to-end"
expect_ping6 "hostA reaches the remote 2001:db8:c::10 via the gleaned next-hop" $T-a 2001:db8:c::10
expect_ping6 "hostA reaches the directly-connected hostB 2001:db8:b::2"         $T-a 2001:db8:b::2

section "show neighbors lists the resolved ND cache"
expect_show "show neighbors has hostA 2001:db8:a::10"       "$SOCK" "2001:db8:a::10" -- show neighbors
expect_show "show neighbors has the next-hop 2001:db8:b::2" "$SOCK" "2001:db8:b::2" -- show neighbors

section "show route resolves the v6 next-hop out the right port"
expect_show "show route 2001:db8:c::10 resolves via 2001:db8:b::2 out ${T}b" "$SOCK" "2001:db8:b::2|dev ${T}b" -- show route 2001:db8:c::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
