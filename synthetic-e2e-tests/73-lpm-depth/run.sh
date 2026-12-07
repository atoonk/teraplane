#!/usr/bin/env bash
# 73 — longest-prefix-match depth. Overlapping routes at /8 /16 /24 /32 (v4) and
# /32 /48 /64 /128 (v6) must each be selected for the addresses they most specifically
# cover, and an address outside the covering block resolves to none. scenario 02 checked
# /24-over-/16; this exercises the full mtrie depth on both stacks, plus a real forwarding
# check that a /32 host route beats its covering /24 via a different next-hop.
#
#   hostA ─ e73a teraplane ┬ e73x ─ hostX 10.9.0.2   (catch-all next-hop for the LPM ladder)
#                      └ e73y ─ hostY 10.8.0.2   (the /32's distinct next-hop, owns 10.1.2.3)
source "$(dirname "$0")/../lib/common.sh"
T=e73
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-x; nsadd $T-y
vlink ${T}a $T-a eth0; vlink ${T}x $T-x eth0; vlink ${T}y $T-y eth0
innns $T-a ip addr add 172.16.0.10/24 dev eth0; innns $T-a ip route add default via 172.16.0.1
innns $T-x ip addr add 10.9.0.2/24 dev eth0; innns $T-x ip route add default via 10.9.0.1
innns $T-x ip -6 addr add 2001:db8:9::2/64 dev eth0 nodad
innns $T-y ip addr add 10.8.0.2/24 dev eth0; innns $T-y ip route add default via 10.8.0.1
innns $T-y ip addr add 10.1.2.3/32 dev eth0
XMAC=$(innns $T-x cat /sys/class/net/eth0/address); YMAC=$(innns $T-y cat /sys/class/net/eth0/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 172.16.0.1/24; }
    ${T}x { driver afpacket; address 10.9.0.1/24; address 2001:db8:9::1/64; }
    ${T}y { driver afpacket; address 10.8.0.1/24; }
}
routing {
    table main {
        route 10.0.0.0/8        { next-hop 10.9.0.2; }
        route 10.1.0.0/16       { next-hop 10.9.0.2; }
        route 10.1.2.0/24       { next-hop 10.9.0.2; }
        route 10.1.2.3/32       { next-hop 10.8.0.2; }        # distinct next-hop (hostY)
        route 2001:db8::/32     { next-hop 2001:db8:9::2; }
        route 2001:db8:1::/48   { next-hop 2001:db8:9::2; }
        route 2001:db8:1:2::/64 { next-hop 2001:db8:9::2; }
        route 2001:db8:1:2::3/128 { next-hop 2001:db8:9::2; }
    }
    neighbor 10.9.0.2 $XMAC; neighbor 2001:db8:9::2 $XMAC; neighbor 10.8.0.2 $YMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "IPv4: each address selects its most specific prefix"
expect_show "10.1.2.3 -> /32"  "$SOCK" "10.1.2.3/32"  -- show route 10.1.2.3
expect_show "10.1.2.4 -> /24"  "$SOCK" "10.1.2.0/24"  -- show route 10.1.2.4
expect_show "10.1.9.9 -> /16"  "$SOCK" "10.1.0.0/16"  -- show route 10.1.9.9
expect_show "10.9.9.9 -> /8"   "$SOCK" "10.0.0.0/8"   -- show route 10.9.9.9
expect_noshow "11.0.0.1 (outside /8) matches none of the ladder" "$SOCK" "10\.[0-9]+\.0\.0/(8|16|24)" -- show route 11.0.0.1

section "IPv4: the /32 host route wins over the covering /24 and uses its own next-hop"
expect_show "10.1.2.3 resolves out hostY (10.8.0.2), not hostX" "$SOCK" "10.8.0.2|dev ${T}y" -- show route 10.1.2.3
expect_ping "hostA reaches 10.1.2.3 via the /32's next-hop (hostY)" $T-a 10.1.2.3

section "IPv6: each address selects its most specific prefix"
expect_show "2001:db8:1:2::3 -> /128"       "$SOCK" "2001:db8:1:2::3/128"  -- show route 2001:db8:1:2::3
expect_show "2001:db8:1:2::9 -> /64"        "$SOCK" "2001:db8:1:2::/64"    -- show route 2001:db8:1:2::9
expect_show "2001:db8:1:9::9 -> /48"        "$SOCK" "2001:db8:1::/48"      -- show route 2001:db8:1:9::9
expect_show "2001:db8:5::9 -> /32"          "$SOCK" "2001:db8::/32"        -- show route 2001:db8:5::9
expect_noshow "2001:dead::1 (outside /32) matches none" "$SOCK" "2001:db8" -- show route 2001:dead::1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
