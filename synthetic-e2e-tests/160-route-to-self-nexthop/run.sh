#!/usr/bin/env bash
# 160 — a static route whose next-hop is the router's OWN interface address. There is no self-next-hop
# rejection at config time (the next-hop is on-link, so validation passes), but at forwarding time it
# resolves to an adjacency that ARPs for the router's own address - which nothing answers - so packets
# to that route simply drop as arp-pending. The important properties: it does NOT loop, does NOT
# crash, and does NOT disturb any other route. A safe, if pointless, misconfiguration.
#
#   hostA 10.0.0.10 ─ e160a (10.0.0.1) teraplane e160b ─ hostB 10.9.0.10
#   route 10.20.0.0/24 -> 10.0.0.1   (next-hop is teraplane's own address)
source "$(dirname "$0")/../lib/common.sh"
T=e160
SOCK="$RUNDIR/$T.sock"
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}'; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
    }
}
routing {
    table main {
        route 10.20.0.0/24 {
            next-hop 10.0.0.1;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane rejected a self-next-hop route (expected accept)"; finish; exit 1; }
pass "teraplane accepted the self-next-hop route and booted"
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1

section "packets to the self-next-hop route drop safely (no loop, no crash)"
d0=$(drops)
expect_noping "hostA cannot reach 10.20.0.10 (next-hop resolves to the router itself)" $T-a 10.20.0.10
[ "$(drops)" -gt "$d0" ] && pass "the traffic was dropped (counted), not looped" || fail "no drop recorded for the self-next-hop route"

section "the misconfiguration does not disturb the rest of the router"
expect_ping "hostA -> hostB (a normal directly-connected path) still works" $T-a 10.9.0.10
expect_show "the API is still responsive (not wedged)" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero (no crash from the self-loop route)"; fi
finish
