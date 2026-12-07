#!/usr/bin/env bash
# 71 — configuration rollback in depth. Several commits build up state; `rollback N` loads
# the N-th previous committed config back into the candidate, and committing it makes that
# the active config again — with the real forwarding effect (routes that existed then work,
# later ones do not). The commit history records every step, and rolling forward again
# restores the newer state. Deeper than scenario 26's single rollback.
#
#   hostA 10.0.0.10 ─ e71a teraplane e71b ─ hostB 10.9.0.2 (owns 10.21/10.22/10.23.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e71
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
for n in 21 22 23; do innns $T-b ip addr add 10.$n.0.10/32 dev eth0; done
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing { table main { } neighbor 10.9.0.2 $BMAC; }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
addroute() { rc "$SOCK" set routing table main route 10.$1.0.0/24 next-hop 10.9.0.2 >/dev/null 2>&1; rc "$SOCK" commit -comment "add-$1" >/dev/null 2>&1; }

section "build up state over three commits"
addroute 21; addroute 22; addroute 23
expect_ping "route 21 reachable" $T-a 10.21.0.10
expect_ping "route 22 reachable" $T-a 10.22.0.10
expect_ping "route 23 reachable" $T-a 10.23.0.10
expect_show "show commits records all three adds" "$SOCK" "add-23" -- show commits

section "rollback 1 UNDOES the last commit (route 23 removed, the rest kept)"
rc "$SOCK" rollback 1 >/dev/null 2>&1
rc "$SOCK" commit -comment rb-undo >/dev/null 2>&1
sleep 0.3
expect_ping   "21 still reachable after the undo"          $T-a 10.21.0.10
expect_ping   "22 still reachable after the undo"          $T-a 10.22.0.10
expect_noping "23 (the last add) is gone after rollback 1" $T-a 10.23.0.10
expect_noshow "active config no longer has 10.23.0.0/24"   "$SOCK" "10.23.0.0/24" -- show config

section "rollback 1 again REDOES it (the prior generation, all three, comes back)"
rc "$SOCK" rollback 1 >/dev/null 2>&1
rc "$SOCK" commit -comment rb-redo >/dev/null 2>&1
sleep 0.3
expect_ping "23 is restored (rollback of the rollback)" $T-a 10.23.0.10
expect_ping "21 still reachable"                        $T-a 10.21.0.10
expect_show "active config has 10.23.0.0/24 again"      "$SOCK" "10.23.0.0/24" -- show config

section "the commit history records every step"
expect_show "show commits still lists the add-23 commit"  "$SOCK" "add-23" -- show commits
expect_show "show commits lists the undo rollback commit" "$SOCK" "rb-undo" -- show commits
expect_show "show commits lists the redo rollback commit" "$SOCK" "rb-redo" -- show commits

section "the daemon stayed healthy across all the config churn"
expect_ping "forwarding is fully functional after the rollback dance" $T-a 10.22.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
