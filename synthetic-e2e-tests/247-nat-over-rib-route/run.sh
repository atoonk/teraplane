#!/usr/bin/env bash
# 247 — NAT over a dynamic (RIB-injected) route. An inside LAN is masqueraded to the internet, but the
# route to the internet is learned from a routing agent, not statically configured. Masquerade must work
# across a dynamic egress route: the inside host reaches the internet with a correct external source, and
# when the agent withdraws the route the LAN loses reachability and regains it when re-injected. This
# pins the NAT + dynamic-routing interaction (a BGP-fed default is the common real case).
#
#   inside 10.0.0.10 ─ e247l (nat inside) teraplane e247w (nat outside) ─ wan 203.0.113.2 (owns 198.51.100.10)
source "$(dirname "$0")/../lib/common.sh"
T=e247
SOCK="$RUNDIR/$T.sock"

section "Topology (masquerade; the route to the internet is agent-injected)"
nsadd $T-l; nsadd $T-w
vlink ${T}l $T-l eth0; vlink ${T}w $T-w eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
innns $T-w ip addr add 198.51.100.10/24 dev eth0
MW=$(innns $T-w cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
routing {
    table main {
    }
    neighbor 203.0.113.2 $MW;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-w ping -c1 -W1 203.0.113.1 >/dev/null 2>&1
LMAC=$(cat /sys/class/net/${T}l/address)
expect_noping "baseline: the internet is unreachable (no route yet)" $T-l 198.51.100.10

section "an agent injects the route to the internet; masquerade works over it"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add bgp 198.51.100.0/24 203.0.113.2 >/dev/null 2>&1
sleep 0.4
expect_ping "the inside host reaches the internet over the dynamic route" $T-l 198.51.100.10
CAP="$RUNDIR/w.pcap"; capture $T-w eth0 "icmp" "$CAP"
innns $T-l ping -c3 -W1 198.51.100.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has   "the inside host is masqueraded to the edge address on the WAN" "$CAP" "203\.0\.113\.1 > 198\.51\.100\.10"
pcap_lacks "the inside RFC1918 address never leaks" "$CAP" "10\.0\.0\.10"

section "withdrawing the dynamic route drops internet reachability"
rc "$SOCK" rib del bgp 198.51.100.0/24 >/dev/null 2>&1
sleep 0.4
expect_noping "the LAN loses the internet when the agent withdraws the route" $T-l 198.51.100.10

section "re-injecting restores it"
rc "$SOCK" rib add bgp 198.51.100.0/24 203.0.113.2 >/dev/null 2>&1
sleep 0.4
expect_ping "the LAN regains the internet once the route returns" $T-l 198.51.100.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
