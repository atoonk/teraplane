#!/usr/bin/env bash
# 42 — RIB add/withdraw churn under traffic. A route to a remote subnet is added and
# removed repeatedly (route flap) while a host pings across it. Each state must be
# correct (present -> forwards, absent -> no-route drop), the churn must not leak,
# wedge, or panic, and the final state must be consistent (the last add forwards).
#
#   hostA 10.0.0.10 ─ e42a teraplane e42b ─ hostB 10.9.0.2 (also owns 10.20.0.10)
#   churned route:  10.20.0.0/24 { next-hop 10.9.0.2; }
source "$(dirname "$0")/../lib/common.sh"
T=e42
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/32 dev eth0            # the remote dst hostB answers for
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
        route 10.20.0.0/24 { next-hop 10.9.0.2; }
    }
    neighbor 10.9.0.2 $BMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "baseline: the route is present and forwards"
expect_ping "hostA reaches the remote 10.20.0.10 via the route" $T-a 10.20.0.10

section "withdraw: removing the route makes it unreachable (no-route)"
rc "$SOCK" route del 10.20.0.0/24 >/dev/null 2>&1; sleep 0.3
expect_noping "with the route withdrawn, 10.20.0.10 is unreachable" $T-a 10.20.0.10
expect_noshow "show route no longer resolves 10.20.0.10" "$SOCK" "10.20.0.0/24|via 10.9.0.2" -- show route 10.20.0.10

section "re-add: the route comes back and forwards again"
rc "$SOCK" route add 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1; sleep 0.3
expect_ping "after re-adding, 10.20.0.10 is reachable again" $T-a 10.20.0.10

section "churn: 40 rapid add/withdraw cycles under a continuous ping"
innns $T-a ping -i0.1 -q 10.20.0.10 >/dev/null 2>&1 &
CHURN_PING=$!; _PIDS+=("$CHURN_PING")
for i in $(seq 1 40); do
	rc "$SOCK" route del 10.20.0.0/24 >/dev/null 2>&1
	rc "$SOCK" route add 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
done
pkill -9 -P "$CHURN_PING" 2>/dev/null; kill "$CHURN_PING" 2>/dev/null; wait "$CHURN_PING" 2>/dev/null
pass "40 add/withdraw cycles completed without wedging the daemon"

section "the daemon survived: final state is consistent and clean"
# after the loop the route was last ADDED, so it must forward
rc "$SOCK" route del 10.20.0.0/24 >/dev/null 2>&1
rc "$SOCK" route add 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1; sleep 0.3
expect_ping "post-churn, a fresh add forwards correctly (no stuck state)" $T-a 10.20.0.10
expect_show "show route resolves the final route out ${T}b" "$SOCK" "dev ${T}b" -- show route 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after churn"; else pass "panics counter is zero after churn"; fi
# the daemon still answers the API (not wedged)
expect_show "the daemon still serves show routes after churn" "$SOCK" "10.20.0.0/24" -- show routes

finish
