#!/usr/bin/env bash
# 167 — the smallest useful config boots, and the router grows from there by commit. A config with a
# single interface + address and an empty routing table is enough to come up and act as a one-armed
# router: it answers ARP and pings on its own address. Then a live commit ADDS a second interface,
# and inter-subnet routing between the two starts working immediately - no restart. This pins that
# there is no hidden minimum config and that interfaces can be grown into a running daemon.
#
#   hostA 10.0.0.10 ─ e167a teraplane   (then add) e167b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e167
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology (both veths pre-created; only the first is configured at boot)"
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
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "the minimal config did not boot"; finish; exit 1; }
pass "the minimal one-interface config booted"

section "the minimal router works on its single interface"
expect_ping "hostA reaches the router's own address 10.0.0.1" $T-a 10.0.0.1
expect_show "show interfaces lists exactly the one interface" "$SOCK" "${T}a" -- show interfaces
expect_noshow "the second interface is not present yet"       "$SOCK" "${T}b" -- show interfaces

section "grow the config by commit: add a second interface"
rc "$SOCK" set interfaces ${T}b driver afpacket >/dev/null 2>&1
rc "$SOCK" set interfaces ${T}b address 10.9.0.1/24 >/dev/null 2>&1
rc "$SOCK" commit -comment "add-second-interface" >/dev/null 2>&1
expect_show "show interfaces now lists the second interface too" "$SOCK" "${T}b" -- show interfaces
innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1

section "inter-subnet routing between the two interfaces now works"
expect_ping "hostB reaches its new gateway 10.9.0.1"          $T-b 10.9.0.1
expect_ping "hostA -> hostB across the grown router (routed)" $T-a 10.9.0.10

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
