#!/usr/bin/env bash
# 249 — RIB next-hop ARP glean. A route injected by an agent with a next-hop that has NOT been resolved
# yet must trigger teraplane to ARP for that next-hop (glean) on the first packet and forward once the
# neighbor answers - dynamic routes resolve their next-hops on the wire like any other route. This injects
# a route to an unresolved next-hop, confirms teraplane emits the ARP request, and that traffic flows after
# resolution and appears in show neighbors.
#
#   hostA 10.0.0.10 ─ e249a teraplane e249b ─ nextB 10.9.0.2 (owns 10.20.0.10; NO static neighbor)
source "$(dirname "$0")/../lib/common.sh"
T=e249
SOCK="$RUNDIR/$T.sock"

section "Topology (no static neighbor - the next-hop must be gleaned)"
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
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "an agent injects a route to an as-yet-unresolved next-hop"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
# capture ARP on the egress while the first traffic triggers a glean for 10.9.0.2
CAP="$RUNDIR/arp.pcap"; capture $T-b eth0 "arp" "$CAP"
rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
innns $T-a ping -c2 -W1 10.20.0.10 >/dev/null 2>&1   # kick the glean
sleep 0.6; stop_capture
pcap_has "teraplane ARPs for the unresolved next-hop 10.9.0.2 (who-has)" "$CAP" "Request who-has 10.9.0.2"

section "once the neighbor answers, traffic flows and the entry is learned"
expect_ping "hostA reaches 10.20.0.10 after the next-hop is gleaned" $T-a 10.20.0.10
expect_show "show neighbors now has the gleaned 10.9.0.2" "$SOCK" "10.9.0.2" -- show neighbors
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
