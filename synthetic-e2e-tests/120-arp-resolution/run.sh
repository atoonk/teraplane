#!/usr/bin/env bash
# 120 — dynamic next-hop resolution. Most scenarios hand teraplane a static `neighbor` MAC, but the
# real datapath must resolve a next-hop by ARP on its own: the first packet to an unresolved
# next-hop triggers an ARP request, the reply populates the neighbor table, and forwarding then
# flows. This test uses NO static neighbor for the transit next-hop and proves teraplane ARPs for it,
# learns it, and the entry appears in `show neighbors`. It also pins the failure mode: a route to
# a next-hop that nobody answers drops safely (no crash, panics=0) while the resolvable path is
# unaffected.
#
#   hostA 10.0.0.10 ─ e120a teraplane e120b ─ hostB 10.9.0.2 (owns 10.20.0.0/24)
#   route 10.20.0.0/24 -> 10.9.0.2  (resolved by ARP) ; route 10.30.0.0/24 -> 10.9.0.99 (unanswered)
source "$(dirname "$0")/../lib/common.sh"
T=e120
SOCK="$RUNDIR/$T.sock"

section "Topology (no static neighbor for the transit next-hop)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0   # hostB owns the destination subnet
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing { table main {
    route 10.20.0.0/24 { next-hop 10.9.0.2; }
    route 10.30.0.0/24 { next-hop 10.9.0.99; }
} }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)

section "teraplane ARPs for the transit next-hop and forwards (dynamic resolution)"
# sniff the transit segment for teraplane's own ARP request for 10.9.0.2
CAP="$RUNDIR/arp.pcap"; capture $T-b eth0 "arp" "$CAP"
innns $T-a ping -c2 -i0.3 -W2 10.20.0.10 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_has "teraplane sent an ARP request for the next-hop 10.9.0.2" "$CAP" "who-has 10\.9\.0\.2"
expect_ping "hostA reaches 10.20.0.10 via the dynamically-resolved next-hop" $T-a 10.20.0.10

section "the learned neighbor is in the table with hostB's real MAC"
expect_show "show neighbors has 10.9.0.2 -> $BMAC (learned, not configured)" "$SOCK" "10.9.0.2.*$BMAC|$BMAC.*10.9.0.2" -- show neighbors

section "a route to an UNANSWERED next-hop drops safely (no crash)"
d0=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}')
innns $T-a ping -c2 -i0.3 -W1 10.30.0.10 >/dev/null 2>&1   # next-hop 10.9.0.99 answers nobody
expect_noping "hostA cannot reach 10.30.0.10 (next-hop unresolvable)" $T-a 10.30.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "unresolved next-hop caused a panic"; else pass "unresolved next-hop did not crash the daemon (panics=0)"; fi

section "the resolvable path is unaffected by the unresolvable one"
expect_ping "hostA still reaches 10.20.0.10 after the failed resolution" $T-a 10.20.0.10
expect_show "show route 10.20.0.10 resolves through 10.9.0.2" "$SOCK" "10.9.0.2" -- show route 10.20.0.10
finish
