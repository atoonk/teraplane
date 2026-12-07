#!/usr/bin/env bash
# 233 — RIB agent scale + clean teardown. A source pushes many routes; they all install and forward, the
# per-source count is accurate, and flushing withdraws every one with no leak (no ghost route left
# resolving). This exercises the bulk path an internet-table bridge would drive.
#
#   hostA 10.0.0.10 ─ e233a teraplane e233b ─ nextB 10.9.0.2 (owns 10.130.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e233
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.130.0.10/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address)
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
    neighbor 10.9.0.2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "push 60 routes from one source"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
for i in $(seq 100 159); do rc "$SOCK" rib add bgp 10.$i.0.0/24 10.9.0.2 >/dev/null 2>&1; done
n=$(rc "$SOCK" rib sources 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="bgp"{print $3+0}')
info "routes reported for bgp: $n"
[ "$n" = 60 ] && pass "all 60 routes are tracked for the source" || fail "wrong route count ($n, want 60)"
expect_show "show routes lists a mid-batch prefix (10.130.0.0/24)" "$SOCK" "10.130.0.0/24" -- show route 10.130.0.5
expect_ping "traffic follows a bulk-installed route (10.130.0.10)" $T-a 10.130.0.10
expect_show "another bulk route resolves (10.155.0.0/24)" "$SOCK" "10.155.0.0/24|selected: bgp" -- show route 10.155.0.5

section "flush withdraws every route with no leak"
expect_ok     "flush the source" rc "$SOCK" rib flush bgp
sleep 0.4
expect_noshow "the source is gone" "$SOCK" "bgp" -- rib sources
expect_show   "the mid-batch prefix is no longer routed" "$SOCK" "no-route|no match" -- show route 10.130.0.5
expect_noping "10.130.0.10 is unreachable after flush" $T-a 10.130.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
