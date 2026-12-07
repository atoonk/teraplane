#!/usr/bin/env bash
# 248 — RIB observability. An operator debugging dynamic routing must be able to SEE each candidate's
# state: which route won, which is shadowed by a lower distance, and which is unresolved (next-hop not
# reachable). This sets up all three states and confirms `show route` explains each, `show routes` and
# `rib sources` list them, and every `-json` variant is valid parseable output.
#
#   hostA 10.0.0.10 ─ e248a teraplane e248b ─ nextB 10.9.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e248
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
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

section "set up a selected+shadowed prefix and an unresolved prefix"
rc "$SOCK" rib register bgp  -distance 20  >/dev/null 2>&1
rc "$SOCK" rib register ospf -distance 110 >/dev/null 2>&1
rc "$SOCK" rib add bgp  10.20.0.0/24 10.9.0.2   >/dev/null 2>&1   # winner
rc "$SOCK" rib add ospf 10.20.0.0/24 10.9.0.2   >/dev/null 2>&1   # shadowed (higher distance)
rc "$SOCK" rib add bgp  10.30.0.0/24 192.0.2.99 >/dev/null 2>&1   # unresolved (no route to 192.0.2.99)
sleep 0.4

section "show route explains each candidate's state"
expect_show "the winning candidate is marked selected (bgp)"      "$SOCK" "selected: bgp"       -- show route 10.20.0.5
expect_show "the losing candidate is marked shadowed (ospf)"      "$SOCK" "shadow"              -- show route 10.20.0.5
expect_show "the unresolvable prefix shows unresolved / no-route" "$SOCK" "unresolved|no-route|no match" -- show route 10.30.0.5

section "the list views and rib sources show the routes"
expect_show "show routes lists the resolved prefix" "$SOCK" "10.20.0.0/24" -- show routes
expect_show "rib sources lists both sources"        "$SOCK" "bgp"          -- rib sources
expect_show "rib sources shows ospf too"            "$SOCK" "ospf"         -- rib sources

section "every -json variant is valid, parseable output"
jsonok() { rc "$SOCK" -json "$@" 2>/dev/null | python3 -c "import json,sys; json.load(sys.stdin)" 2>/dev/null; }
jsonok show route 10.20.0.5 && pass "show route -json is valid JSON"   || fail "show route -json invalid"
jsonok show routes          && pass "show routes -json is valid JSON"  || fail "show routes -json invalid"
jsonok rib sources          && pass "rib sources -json is valid JSON"  || fail "rib sources -json invalid"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
