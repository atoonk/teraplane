#!/usr/bin/env bash
# 235 — RIB agent routes persist across unrelated config commits. A dynamic (ephemeral) route injected by
# an agent must NOT be wiped when the operator commits an unrelated config change - the config plane and
# the dynamic RIB share one table but are managed independently (docs/DESIGN-RIB.md: ephemeral routes
# survive candidate/commit cycles untouched). This injects a route, commits several unrelated changes,
# and confirms the dynamic route keeps forwarding throughout.
#
#   hostA 10.0.0.10 ─ e235a teraplane e235b ─ nextB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e235
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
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
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "inject a dynamic route, confirm it forwards"
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
sleep 0.3
expect_ping "the injected route reaches 10.20.0.10" $T-a 10.20.0.10

section "unrelated config commits do not disturb the dynamic route"
rc "$SOCK" set system hostname e235-renamed >/dev/null 2>&1
expect_ok   "commit an unrelated hostname change" rc "$SOCK" commit
sleep 0.3
expect_ping "the dynamic route still forwards after commit #1" $T-a 10.20.0.10
expect_show "show route still selects the bgp route"           "$SOCK" "selected: bgp" -- show route 10.20.0.5

rc "$SOCK" set routing table main route 10.30.0.0/24 next-hop 10.9.0.2 >/dev/null 2>&1
expect_ok   "commit an unrelated static route (10.30.0.0/24)" rc "$SOCK" commit
sleep 0.3
expect_ping "the dynamic route STILL forwards after commit #2" $T-a 10.20.0.10
expect_show "rib sources still shows bgp with its route" "$SOCK" "bgp" -- rib sources

rc "$SOCK" delete routing table main route 10.30.0.0/24 >/dev/null 2>&1
expect_ok   "commit removing the unrelated static" rc "$SOCK" commit
sleep 0.3
expect_ping "the dynamic route survives the third commit too" $T-a 10.20.0.10

section "the dynamic route is still the operator's to withdraw"
expect_ok     "rib del the dynamic route" rc "$SOCK" rib del bgp 10.20.0.0/24
expect_noping "10.20.0.10 unreachable once the agent withdraws it" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
