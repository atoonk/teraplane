#!/usr/bin/env bash
# 72 — the default route. 0.0.0.0/0 (and ::/0) is a catch-all: any destination with no
# more-specific route follows it, while a specific route still wins by longest-prefix
# match. Proven both ways for v4 and v6 by which egress next-hop each destination resolves
# to, and by real reachability.
#
#   hostA ─ e72a teraplane ┬ e72d ─ hostDef  10.1.0.2  (default next-hop, owns 10.99.0.10 / 2001:db8:99::10)
#                      └ e72s ─ hostSpec 10.2.0.2  (specific next-hop, owns 10.20.0.10 / 2001:db8:20::10)
source "$(dirname "$0")/../lib/common.sh"
T=e72
SOCK="$RUNDIR/$T.sock"

section "Topology (default egress + specific egress)"
nsadd $T-a; nsadd $T-d; nsadd $T-s
vlink ${T}a $T-a eth0; vlink ${T}d $T-d eth0; vlink ${T}s $T-s eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-d ip addr add 10.1.0.2/24 dev eth0; innns $T-d ip route add default via 10.1.0.1
innns $T-d ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad; innns $T-d ip -6 route add default via 2001:db8:1::1
innns $T-d ip addr add 10.99.0.10/32 dev eth0; innns $T-d ip -6 addr add 2001:db8:99::10/128 dev eth0 nodad
innns $T-s ip addr add 10.2.0.2/24 dev eth0; innns $T-s ip route add default via 10.2.0.1
innns $T-s ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad; innns $T-s ip -6 route add default via 2001:db8:2::1
innns $T-s ip addr add 10.20.0.10/32 dev eth0; innns $T-s ip -6 addr add 2001:db8:20::10/128 dev eth0 nodad
DMAC=$(innns $T-d cat /sys/class/net/eth0/address); SMAC=$(innns $T-s cat /sys/class/net/eth0/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    ${T}d { driver afpacket; address 10.1.0.1/24; address 2001:db8:1::1/64; }
    ${T}s { driver afpacket; address 10.2.0.1/24; address 2001:db8:2::1/64; }
}
routing {
    table main {
        route 0.0.0.0/0        { next-hop 10.1.0.2; }        # v4 default via hostDef
        route ::/0             { next-hop 2001:db8:1::2; }   # v6 default via hostDef
        route 10.20.0.0/24     { next-hop 10.2.0.2; }        # specific via hostSpec
        route 2001:db8:20::/64 { next-hop 2001:db8:2::2; }   # specific via hostSpec
    }
    neighbor 10.1.0.2 $DMAC; neighbor 2001:db8:1::2 $DMAC;
    neighbor 10.2.0.2 $SMAC; neighbor 2001:db8:2::2 $SMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "a specific route wins over the default (LPM)"
expect_show "10.20.0.10 resolves via the specific next-hop 10.2.0.2" "$SOCK" "10.2.0.2|dev ${T}s" -- show route 10.20.0.10
expect_ping "hostA reaches the specific 10.20.0.10 (via hostSpec)"    $T-a 10.20.0.10
expect_show "2001:db8:20::10 resolves via the specific v6 next-hop"   "$SOCK" "2001:db8:2::2|dev ${T}s" -- show route 2001:db8:20::10
expect_ping6 "hostA reaches the specific v6 dst (via hostSpec)"       $T-a 2001:db8:20::10

section "everything else follows the default route (catch-all)"
expect_show "10.99.0.10 resolves via the DEFAULT next-hop 10.1.0.2" "$SOCK" "0.0.0.0/0|10.1.0.2|dev ${T}d" -- show route 10.99.0.10
expect_ping "hostA reaches 10.99.0.10 via the default (hostDef)"     $T-a 10.99.0.10
expect_show "an unrelated dst also resolves via the default"        "$SOCK" "0.0.0.0/0|10.1.0.2" -- show route 8.8.8.8
expect_show "the v6 default catches 2001:db8:99::10"                "$SOCK" "::/0|2001:db8:1::2|dev ${T}d" -- show route 2001:db8:99::10
expect_ping6 "hostA reaches 2001:db8:99::10 via the v6 default"     $T-a 2001:db8:99::10

section "removing the default makes an uncovered dst unreachable"
rc "$SOCK" route del 0.0.0.0/0 >/dev/null 2>&1; sleep 0.3
expect_noping "with no default, 10.99.0.10 is unreachable" $T-a 10.99.0.10
expect_ping   "but the specific route still forwards"      $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
