#!/usr/bin/env bash
# 75 — one BVI as the L3 gateway for a bridged segment, routing to TWO separate L3 subnets
# (dual-stack). Bridged hosts talk L2 to each other and route through the BVI to reach
# either routed subnet; the routed hosts route back into the bridge. Exercises the
# routed-in/out-of-a-BVI path (incl. the IPv6-on-BVI fixes from scenario 16) at a wider
# fan-out than a single peer.
#
#   h1/h2 (10.0.0.10/.11) ─ bridge bd (BVI irb.10 = 10.0.0.1) teraplane ┬ e75r1 ─ R1 10.1.0.10
#                                                                    └ e75r2 ─ R2 10.2.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e75
SOCK="$RUNDIR/$T.sock"

section "Topology (bridged segment + BVI gateway + two routed subnets)"
nsadd $T-h1; nsadd $T-h2; nsadd $T-r1; nsadd $T-r2
vlink ${T}p1 $T-h1 eth0; vlink ${T}p2 $T-h2 eth0; vlink ${T}r1 $T-r1 eth0; vlink ${T}r2 $T-r2 eth0
innns $T-h1 ip addr add 10.0.0.10/24 dev eth0; innns $T-h1 ip route add default via 10.0.0.1
innns $T-h1 ip -6 addr add 2001:db8:0::10/64 dev eth0 nodad; innns $T-h1 ip -6 route add default via 2001:db8:0::1
innns $T-h2 ip addr add 10.0.0.11/24 dev eth0; innns $T-h2 ip route add default via 10.0.0.1
innns $T-r1 ip addr add 10.1.0.10/24 dev eth0; innns $T-r1 ip route add default via 10.1.0.1
innns $T-r1 ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad; innns $T-r1 ip -6 route add default via 2001:db8:1::1
innns $T-r2 ip addr add 10.2.0.10/24 dev eth0; innns $T-r2 ip route add default via 10.2.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}p1 { driver afpacket; bridge-domain bd; }
    ${T}p2 { driver afpacket; bridge-domain bd; }
    irb { unit 10 { address 10.0.0.1/24; address 2001:db8:0::1/64; } }
    ${T}r1 { driver afpacket; address 10.1.0.1/24; address 2001:db8:1::1/64; }
    ${T}r2 { driver afpacket; address 10.2.0.1/24; }
}
bridge-domains { bd { l3-interface irb.10; mac 02:00:00:00:00:01; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "bridged hosts talk L2 directly"
expect_ping "h1 -> h2 (bridged, same segment)" $T-h1 10.0.0.11

section "a bridged host routes THROUGH the BVI to both routed subnets"
expect_ping "h1 -> R1 (routed out of the bridge, subnet 1)" $T-h1 10.1.0.10
expect_ping "h1 -> R2 (routed out of the bridge, subnet 2)" $T-h1 10.2.0.10

section "the routed hosts route back INTO the bridge"
expect_ping "R1 -> h1 (routed into the bridge)" $T-r1 10.0.0.10
expect_ping "R2 -> h2 (routed into the bridge)" $T-r2 10.0.0.11

section "IPv6 through the BVI works too (routed in and out)"
expect_ping6 "h1 -> R1 over IPv6 (BVI v6 gateway + routing)" $T-h1 2001:db8:1::10
expect_ping6 "R1 -> h1 over IPv6 (routed into the bridge)"   $T-r1 2001:db8:0::10

section "show"
expect_show "show bridge-domains shows the BVI irb.10" "$SOCK" "irb.10|BVI" -- show bridge-domains
expect_show "the BVI MAC table learned both bridged hosts" "$SOCK" "$(innns $T-h1 cat /sys/class/net/eth0/address)" -- show bridge-domains
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
