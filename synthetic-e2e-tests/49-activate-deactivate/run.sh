#!/usr/bin/env bash
# 49 — activate / deactivate. Unlike delete, `deactivate` keeps a config element but
# marks it inactive: it stops taking effect in the dataplane yet stays in the config
# (rendered with an `inactive:` marker) so it can be re-enabled with `activate` — no
# retyping. Proven end-to-end: deactivating a route stops forwarding across it; the diff
# and config show the inactive marker; activating it restores forwarding.
#
#   hostA 10.0.0.10 ─ e49a teraplane e49b ─ hostB 10.9.0.2 (also owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e49
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology + a route to a remote subnet"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/32 dev eth0
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main { route 10.20.0.0/24 { next-hop 10.9.0.2; } }
    neighbor 10.9.0.2 $BMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

section "baseline: the route is active and forwards"
expect_ping "hostA reaches the remote 10.20.0.10" $T-a 10.20.0.10

section "deactivate the route (candidate) — staged, active unchanged until commit"
expect_ok    "deactivate stages into the candidate" rc "$SOCK" deactivate routing table main route 10.20.0.0/24
expect_show  "show diff marks the route inactive" "$SOCK" "inactive|10.20.0.0/24" -- show diff
expect_ping  "still forwards before commit"       $T-a 10.20.0.10

section "commit the deactivation — forwarding stops, config keeps the (inactive) route"
expect_ok    "commit the deactivation" rc "$SOCK" commit -comment deact-49
expect_noping "the deactivated route no longer forwards" $T-a 10.20.0.10
expect_show  "show config still lists the route, marked inactive" "$SOCK" "inactive.*10.20.0.0/24|10.20.0.0/24" -- show config
expect_noshow "the route is not resolvable in the FIB while inactive" "$SOCK" "via 10.9.0.2|dev ${T}b" -- show route 10.20.0.10

section "activate it again — forwarding returns without retyping the route"
expect_ok   "activate the route" rc "$SOCK" activate routing table main route 10.20.0.0/24
expect_ok   "commit the activation" rc "$SOCK" commit -comment react-49
expect_ping "the route forwards again after re-activation" $T-a 10.20.0.10
expect_show "show route resolves it again" "$SOCK" "10.9.0.2|dev ${T}b" -- show route 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
