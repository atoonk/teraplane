#!/usr/bin/env bash
# 237 — RIB capstone: a dual-homed dynamic-routing edge under load. A destination is reachable via two
# providers; a bgp source (distance 20) prefers provider B, an ospf source (distance 110) backs it up via
# provider C. Under a continuous flow, withdrawing the primary must fail over to the backup with the
# destination staying reachable; re-injecting reclaims the primary. A malformed push mid-stream is
# rejected without disturbing anything, and the daemon never panics.
#
#   hostA ─ e237a teraplane ┬ e237b provB 10.9.0.2 (owns 10.20.0.10) ── bgp,  distance 20
#                       └ e237c provC 10.8.0.2 (owns 10.20.0.10) ── ospf, distance 110
source "$(dirname "$0")/../lib/common.sh"
T=e237
SOCK="$RUNDIR/$T.sock"

section "Topology (destination dual-homed behind two providers)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1; innns $T-b ip addr add 10.20.0.10/24 dev eth0
innns $T-c ip addr add 10.8.0.2/24 dev eth0; innns $T-c ip route add default via 10.8.0.1; innns $T-c ip addr add 10.20.0.10/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address); MC=$(innns $T-c cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
    ${T}c { driver afpacket; address 10.8.0.1/24; }
}
routing {
    table main {
    }
    neighbor 10.9.0.2 $MB;
    neighbor 10.8.0.2 $MC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "both providers advertise; the primary (bgp/provB) is selected"
rc "$SOCK" rib register bgp  -distance 20  >/dev/null 2>&1
rc "$SOCK" rib register ospf -distance 110 >/dev/null 2>&1
rc "$SOCK" rib add bgp  10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
rc "$SOCK" rib add ospf 10.20.0.0/24 10.8.0.2 >/dev/null 2>&1
sleep 0.4
expect_show "the primary (bgp) is selected" "$SOCK" "selected: bgp" -- show route 10.20.0.5
expect_ping "the destination is reachable" $T-a 10.20.0.10

section "under a continuous flow, fail the primary over to the backup"
innns $T-a ping -i0.1 -q 10.20.0.10 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
sleep 0.5
# a malformed push mid-stream must be rejected without disruption
if rc "$SOCK" rib add bgp 10.20.0.0/24 0.0.0.0 >/dev/null 2>&1; then fail "a malformed mid-stream push was accepted"; else pass "the malformed mid-stream push was rejected"; fi
rc "$SOCK" rib del bgp 10.20.0.0/24 >/dev/null 2>&1   # withdraw the primary
sleep 0.6
expect_show "the backup (ospf) is now selected" "$SOCK" "selected: ospf" -- show route 10.20.0.5
expect_ping "the destination is STILL reachable after failover" $T-a 10.20.0.10

section "re-inject the primary: it reclaims selection"
rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
sleep 0.6
expect_show "the primary (bgp) reclaims selection" "$SOCK" "selected: bgp" -- show route 10.20.0.5
expect_ping "the destination remains reachable" $T-a 10.20.0.10
apiok=0; for i in $(seq 1 8); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.1; done
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
[ "$apiok" -ge 7 ] && pass "the management API stayed responsive throughout ($apiok/8)" || fail "the API faltered ($apiok/8)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero - the dynamic edge stands"; fi
finish
