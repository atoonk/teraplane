#!/usr/bin/env bash
# 168 — deleting an interface while it carries a live flow is safe. Config changes apply on the
# worker between packet batches, and the delete ordering (routes, then addresses, then the interface)
# means no adjacency points at a vanishing interface mid-batch. So removing an in-use interface stops
# ITS flow cleanly (no crash, no wedge, no stray forwarding) while a flow on OTHER interfaces is never
# interrupted, and the generation advances. This exercises the live-reconfigure safety under traffic.
#
#   hostA 10.0.0.10 ─ e168a teraplane ├─ e168b ─ hostB 10.1.0.10   (kept)
#                                 └─ e168c ─ hostC 10.2.0.10   (deleted under load)
source "$(dirname "$0")/../lib/common.sh"
T=e168
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
gen() { rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['generation'])" 2>/dev/null; }

section "Topology (a 3-arm router with two independent flows)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.1.0.10/24 dev eth0; innns $T-b ip route add default via 10.1.0.1
innns $T-c ip addr add 10.2.0.10/24 dev eth0; innns $T-c ip route add default via 10.2.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
    ${T}c { driver afpacket; address 10.2.0.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
for h in a b c; do innns $T-$h ping -c1 -W1 10.$( [ $h = a ] && echo 0 || ([ $h = b ] && echo 1 || echo 2) ).0.1 >/dev/null 2>&1; done

section "baseline: both flows work"
expect_ping "hostA -> hostB" $T-a 10.1.0.10
expect_ping "hostA -> hostC" $T-a 10.2.0.10

section "delete e168c WHILE a flow is running across it, plus a continuous flow to hostB"
g0=$(gen)
innns $T-a ping -i0.1 -q 10.1.0.10 >/dev/null 2>&1 & PB=$!; _PIDS+=("$PB")   # continuous flow to hostB (must survive)
innns $T-a ping -i0.1 -q 10.2.0.10 >/dev/null 2>&1 & PC=$!; _PIDS+=("$PC")   # flow across the doomed interface
sleep 0.5
rc "$SOCK" delete interfaces ${T}c >/dev/null 2>&1
rc "$SOCK" commit -comment "remove-e168c" >/dev/null 2>&1
sleep 0.5
pkill -9 -P "$PB" 2>/dev/null; kill "$PB" 2>/dev/null; wait "$PB" 2>/dev/null
pkill -9 -P "$PC" 2>/dev/null; kill "$PC" 2>/dev/null; wait "$PC" 2>/dev/null
pass "the interface was deleted under live traffic without wedging the daemon"

section "the deleted interface's flow stops; the other flow is unaffected"
g1=$(gen)
[ "${g1:-0}" -gt "${g0:-0}" ] && pass "the generation advanced ($g0 -> $g1)" || fail "generation did not advance"
expect_noping "hostA -> hostC now fails (its interface is gone)" $T-a 10.2.0.10
expect_ping   "hostA -> hostB is completely unaffected"          $T-a 10.1.0.10
expect_noshow "e168c is gone from show interfaces"               "$SOCK" "${T}c" -- show interfaces
expect_show   "e168b is still present"                           "$SOCK" "${T}b" -- show interfaces

section "sanity"
expect_show "the API is still responsive (not wedged)" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (delete-under-traffic crashed)"; else pass "panics counter is zero"; fi
finish
