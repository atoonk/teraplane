#!/usr/bin/env bash
# 243 — dual-stack RIB agent. One source injects both IPv4 and IPv6 routes; each installs into its own
# family's FIB and forwards, the per-source count spans both, and withdrawing one family's route leaves
# the other untouched. A real BGP speaker carries both AFIs on one session, so the agent seat must too.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e243a teraplane e243b ─ nextB 10.9.0.2 / 2001:db8:b::2
#                                                          (owns 10.20.0.10 + 2001:db8:20::10)
source "$(dirname "$0")/../lib/common.sh"
T=e243
SOCK="$RUNDIR/$T.sock"

section "Topology (dual-stack, static neighbors both families)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip -6 addr add 2001:db8:b::2/64 dev eth0; innns $T-b ip -6 route add default via 2001:db8:b::1
innns $T-b ip addr add 10.20.0.10/24 dev eth0; innns $T-b ip -6 addr add 2001:db8:20::10/64 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    ${T}b { driver afpacket; address 10.9.0.1/24; address 2001:db8:b::1/64; }
}
routing {
    table main {
    }
    neighbor 10.9.0.2 $MB;
    neighbor 2001:db8:b::2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1

section "one source injects both a v4 and a v6 route"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
expect_ok "inject the v4 route" rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2
expect_ok "inject the v6 route" rc "$SOCK" rib add bgp 2001:db8:20::/64 2001:db8:b::2
sleep 0.4
[ "$(rc "$SOCK" rib sources 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="bgp"{print $3+0}')" = 2 ] && pass "the source reports 2 routes (v4 + v6)" || fail "wrong route count for a dual-stack source"
expect_ping  "the v4 route reaches 10.20.0.10"        $T-a 10.20.0.10
expect_ping6 "the v6 route reaches 2001:db8:20::10"   $T-a 2001:db8:20::10

section "withdrawing the v4 route leaves the v6 route untouched"
expect_ok     "withdraw only the v4 route" rc "$SOCK" rib del bgp 10.20.0.0/24
sleep 0.4
expect_noping "the v4 destination is now unreachable" $T-a 10.20.0.10
expect_ping6  "the v6 route is UNAFFECTED"            $T-a 2001:db8:20::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
